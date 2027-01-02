//! Cross-target `LIR -> ASM -> OIR -> ELF .o` tests across all 5 targets plus native
//! hardware execution tests compiling real C programs to freestanding executables and comparing
//! CPU exit status against `MirInterpreter`.

use stratum_arena::Interner;
use stratum_c_bridge::CDataModel;
use stratum_c_lexer::Dialect;
use stratum_diagnostics::{FileId, Span};
use stratum_lir::{
    AbiLocation, AddrMode, Allocation, CallArg, CallRet, FloatBinOp, FloatPred, FloatUnOp,
    FrameSlot, FrameSlotRole, FuncRetSpec, IntBinOp, IntPred, IntUnOp, IntWidth, LirBridge as _,
    LirCallee, LirDataItem, LirFloatKind, LirFunction, LirGlobal, LirInstKind, LirModule,
    LirSection, LirStage, LirSymbolRef, LirTarget, LirTerm, LirType, MemSize, MirLirBridge,
    PhysReg, RegClass, RegRole, compile_lir, emit_elf_bytes, emit_executable_bytes, emit_object,
    lower_to_asm,
};
use stratum_mir::{
    AtomicOrdering, AtomicRmwOp, HirMirBridge, Linkage, LowerOptions, MirModule, OptLevel, optimize,
};
use stratum_oir::{BinaryFormat, ObjectKind};

fn sp() -> Span {
    Span::new(FileId::from_raw(0), 10, 20)
}

#[expect(clippy::unwrap_used, reason = "test helper")]
fn c_to_mir(src: &str, target: LirTarget) -> MirModule {
    let dl = target.data_layout();
    let dm = if target == LirTarget::X86_64Win64 {
        CDataModel::llp64()
    } else {
        CDataModel::lp64()
    };
    let mut interner = Interner::new();
    let lexed = stratum_c_lexer::lex(src, FileId::from_raw(0), &mut interner).unwrap();
    assert!(!lexed.has_errors(), "{:?}", lexed.diagnostics);
    let fin = stratum_c_parser::finalize_with_dialect(&lexed.tokens, &mut interner, Dialect::C23);
    assert!(fin.diagnostics.is_empty(), "{:?}", fin.diagnostics);
    let parsed = stratum_c_parser::parse_with_dialect(&fin.tokens, interner, Dialect::C23).unwrap();
    assert!(!parsed.has_errors(), "{:?}", parsed.diagnostics);
    let lowered = stratum_c_bridge::lower_with_data_model(&parsed.ast, dm).unwrap();
    assert!(!lowered.has_errors(), "{:?}", lowered.diagnostics);
    let sema = stratum_hir::resolve_with_layout(
        &lowered.hir,
        Some(dl.hir_resolve_layout_for(&lowered.hir)),
    )
    .unwrap();
    let bridge = HirMirBridge {
        options: LowerOptions {
            data_layout: Some(dl),
        },
    };
    let mut mir = bridge.lower_resolved(&lowered.hir, &sema).unwrap();
    let _ = optimize(&mut mir, OptLevel::O2).unwrap();
    stratum_mir::verify_module(&mir).unwrap();
    mir
}

/// Builds a comprehensive module exercising EVERY legal `LirInstKind` and `LirTerm` variant
/// within `target`'s native scalar integer/float widths (including all ALU/cmp/unary ops,
/// legal widths, atomics, memops, spills, calls, tailcalls, switches, and traps) so every ISA
/// emitter path is tested end-to-end.
#[derive(Clone, Copy)]
enum OpsSlice {
    All,
    IntBinAlu,
    IntBinDiv,
    IntBinRem,
    IntUnCmp,
    MiscMem,
    MiscAtomicCall,
}

#[expect(
    clippy::too_many_lines,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helper exhaustively exercising every legal LIR instruction and terminator across all 103 ISA targets"
)]
fn build_all_ops_module(target: LirTarget, slice: OpsSlice) -> LirModule {
    let (max_int_bits, max_float_bits): (u32, u32) = match target {
        LirTarget::Wasm32 => (64, 64),
        LirTarget::X86Linux
        | LirTarget::X86Windows
        | LirTarget::X86Darwin
        | LirTarget::ArmLinux
        | LirTarget::ArmBeLinux
        | LirTarget::Riscv32Linux => (32, 64),
        _ => {
            let nb = u32::from(target.ptr_bytes()) * 8;
            (nb, if nb >= 32 { nb } else { 0 })
        }
    };
    let w_max = match max_int_bits {
        8 => IntWidth::I8,
        16 => IntWidth::I16,
        32 => IntWidth::I32,
        _ => IntWidth::I64,
    };
    let ty_max = w_max.to_lir_type();
    let sz_max = w_max.to_mem_size();
    let ptr_int_w = target.ptr_int_width();

    let mut m = LirModule::new(target);

    let g_ro_n = m.intern("k_ro").unwrap();
    let g_ro = m
        .add_global(LirGlobal {
            name: g_ro_n,
            linkage: Linkage::Internal,
            section: LirSection::RoData,
            size: 8,
            align: 8,
            items: Some(vec![LirDataItem::Bytes(42_u64.to_le_bytes().to_vec())]),
            span: sp(),
        })
        .unwrap();

    let g_bss_n = m.intern("k_bss").unwrap();
    let _g_bss = m
        .add_global(LirGlobal {
            name: g_bss_n,
            linkage: Linkage::Common,
            section: LirSection::Bss,
            size: 16,
            align: 16,
            items: Some(vec![LirDataItem::Zero(16)]),
            span: sp(),
        })
        .unwrap();

    let helper_n = m.intern("helper").unwrap();
    let helper_fid = m
        .add_func(LirFunction::new(helper_n, Linkage::External, sp()))
        .unwrap();
    {
        let f = m.func_mut(helper_fid);
        let p0 = f.add_vreg(ty_max, RegRole::General).unwrap();
        let loc0 = target.assign_arg_locations(&[RegClass::Gpr])[0];
        f.params = vec![CallArg {
            vreg: p0,
            loc: loc0,
        }];
        let rloc = target.assign_ret_location(RegClass::Gpr);
        f.returns = vec![FuncRetSpec {
            ty: ty_max,
            loc: rloc,
        }];
        let bb = f.add_block(None, sp()).unwrap();
        f.entry = Some(bb);
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: p0,
                loc: rloc,
            }]),
        );
    }

    let ptr_w = target.ptr_bytes();
    let g_rel_n = m.intern("k_rel").unwrap();
    let _g_rel = m
        .add_global(LirGlobal {
            name: g_rel_n,
            linkage: Linkage::External,
            section: LirSection::Data,
            size: u64::from(ptr_w) * 2,
            align: u32::from(ptr_w),
            items: Some(vec![
                LirDataItem::Reloc {
                    target: LirSymbolRef::Global(g_ro),
                    addend: 0,
                    width: ptr_w,
                },
                LirDataItem::Reloc {
                    target: LirSymbolRef::Func(helper_fid),
                    addend: 0,
                    width: ptr_w,
                },
            ]),
            span: sp(),
        })
        .unwrap();

    let fn_n = m.intern("all_ops").unwrap();
    let fid = m
        .add_func(LirFunction::new(fn_n, Linkage::External, sp()))
        .unwrap();
    {
        let f = m.func_mut(fid);
        let slot = f
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 64,
                align: 16,
                fp_offset: None,
                role: FrameSlotRole::Local,
                span: sp(),
            })
            .unwrap();
        let big_slot = f
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 512,
                align: 16,
                fp_offset: None,
                role: FrameSlotRole::Local,
                span: sp(),
            })
            .unwrap();
        let spill_slot = f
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

        let p_i = f.add_vreg(ty_max, RegRole::General).unwrap();
        let p_f_opt = if max_float_bits >= 64 {
            Some(f.add_vreg(LirType::F64, RegRole::General).unwrap())
        } else if max_float_bits >= 32 {
            Some(f.add_vreg(LirType::F32, RegRole::General).unwrap())
        } else {
            None
        };
        let arg_locs = if p_f_opt.is_some() {
            target.assign_arg_locations(&[RegClass::Gpr, RegClass::Fpr])
        } else {
            target.assign_arg_locations(&[RegClass::Gpr])
        };
        f.params.push(CallArg {
            vreg: p_i,
            loc: arg_locs[0],
        });
        if let Some(pf) = p_f_opt {
            f.params.push(CallArg {
                vreg: pf,
                loc: arg_locs[1],
            });
        }
        let rloc = target.assign_ret_location(RegClass::Gpr);
        f.returns = vec![FuncRetSpec {
            ty: ty_max,
            loc: rloc,
        }];

        let v_i8 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let v_i16 =
            (max_int_bits >= 16).then(|| f.add_vreg(LirType::I16, RegRole::General).unwrap());
        let v_i32 =
            (max_int_bits >= 32).then(|| f.add_vreg(LirType::I32, RegRole::General).unwrap());
        let v_i64 =
            (max_int_bits >= 64).then(|| f.add_vreg(LirType::I64, RegRole::General).unwrap());
        let v_max = match w_max {
            IntWidth::I8 => v_i8,
            IntWidth::I16 => v_i16.unwrap(),
            IntWidth::I32 => v_i32.unwrap(),
            IntWidth::I64 => v_i64.unwrap(),
        };
        let v_ptr_int = match ptr_int_w {
            IntWidth::I8 => v_i8,
            IntWidth::I16 => v_i16.unwrap(),
            IntWidth::I32 => v_i32.unwrap(),
            IntWidth::I64 => v_i64.unwrap(),
        };
        let v_ptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let flt32_r =
            (max_float_bits >= 32).then(|| f.add_vreg(LirType::F32, RegRole::General).unwrap());
        let flt64_r =
            (max_float_bits >= 64).then(|| f.add_vreg(LirType::F64, RegRole::General).unwrap());
        let v_fn = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();

        let bb0 = f.add_block(None, sp()).unwrap();
        let bb1 = f.add_block(None, sp()).unwrap();
        let bb2 = f.add_block(None, sp()).unwrap();
        let bb3 = f.add_block(None, sp()).unwrap();
        let bb4 = f.add_block(None, sp()).unwrap();
        let bb5 = f.add_block(None, sp()).unwrap();
        f.entry = Some(bb0);

        // Constants across all legal widths
        f.append_inst(
            bb0,
            LirInstKind::ConstInt {
                dst: v_i8,
                value: 7,
            },
            sp(),
        )
        .unwrap();
        if let Some(v) = v_i16 {
            f.append_inst(bb0, LirInstKind::ConstInt { dst: v, value: 300 }, sp())
                .unwrap();
        }
        if let Some(v) = v_i32 {
            f.append_inst(
                bb0,
                LirInstKind::ConstInt {
                    dst: v,
                    value: 70_000,
                },
                sp(),
            )
            .unwrap();
        }
        if let Some(v) = v_i64 {
            f.append_inst(
                bb0,
                LirInstKind::ConstInt {
                    dst: v,
                    value: 0x0123_4567_89ab_cdef,
                },
                sp(),
            )
            .unwrap();
        }
        if let Some(fv) = flt32_r {
            f.append_inst(
                bb0,
                LirInstKind::ConstFloat32 {
                    dst: fv,
                    bits: 3.5_f32.to_bits(),
                },
                sp(),
            )
            .unwrap();
        }
        if let Some(dv) = flt64_r {
            f.append_inst(
                bb0,
                LirInstKind::ConstFloat64 {
                    dst: dv,
                    bits: 7.25_f64.to_bits(),
                },
                sp(),
            )
            .unwrap();
        }
        f.append_inst(bb0, LirInstKind::FrameAddr { dst: v_ptr, slot }, sp())
            .unwrap();
        f.append_inst(
            bb0,
            LirInstKind::FrameAddr {
                dst: v_ptr,
                slot: big_slot,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb0,
            LirInstKind::GlobalAddr {
                dst: v_ptr,
                global: g_ro,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb0,
            LirInstKind::FuncAddr {
                dst: v_fn,
                func: helper_fid,
            },
            sp(),
        )
        .unwrap();

        // All IntBinOp, IntUnOp, IntPred across all legal integer widths
        let inc_int_alu = matches!(slice, OpsSlice::All | OpsSlice::IntBinAlu);
        let inc_int_div = matches!(slice, OpsSlice::All | OpsSlice::IntBinDiv);
        let inc_int_rem = matches!(slice, OpsSlice::All | OpsSlice::IntBinRem);
        let inc_int_uncmp = matches!(slice, OpsSlice::All | OpsSlice::IntUnCmp);
        if inc_int_alu || inc_int_div || inc_int_rem || inc_int_uncmp {
            let mut int_widths = vec![(IntWidth::I8, v_i8)];
            if let Some(v) = v_i16 {
                int_widths.push((IntWidth::I16, v));
            }
            if let Some(v) = v_i32 {
                int_widths.push((IntWidth::I32, v));
            }
            if let Some(v) = v_i64 {
                int_widths.push((IntWidth::I64, v));
            }
            for (w, v) in int_widths {
                if inc_int_alu {
                    for op in [
                        IntBinOp::Add,
                        IntBinOp::Sub,
                        IntBinOp::Mul,
                        IntBinOp::And,
                        IntBinOp::Or,
                        IntBinOp::Xor,
                        IntBinOp::Shl,
                        IntBinOp::LShr,
                        IntBinOp::AShr,
                    ] {
                        f.append_inst(
                            bb0,
                            LirInstKind::IntBin {
                                op,
                                width: w,
                                dst: v,
                                lhs: v,
                                rhs: v,
                            },
                            sp(),
                        )
                        .unwrap();
                    }
                }
                if inc_int_div {
                    for op in [IntBinOp::UDiv, IntBinOp::SDiv] {
                        f.append_inst(
                            bb0,
                            LirInstKind::IntBin {
                                op,
                                width: w,
                                dst: v,
                                lhs: v,
                                rhs: v,
                            },
                            sp(),
                        )
                        .unwrap();
                    }
                }
                if inc_int_rem {
                    for op in [IntBinOp::URem, IntBinOp::SRem] {
                        f.append_inst(
                            bb0,
                            LirInstKind::IntBin {
                                op,
                                width: w,
                                dst: v,
                                lhs: v,
                                rhs: v,
                            },
                            sp(),
                        )
                        .unwrap();
                    }
                }
                if inc_int_uncmp {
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
                            bb0,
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
                            bb0,
                            LirInstKind::IntCmp {
                                pred,
                                width: w,
                                dst: v_i8,
                                lhs: v,
                                rhs: v,
                            },
                            sp(),
                        )
                        .unwrap();
                    }
                }
            }
        }

        // All FloatBinOp, FloatUnOp, FloatPred across legal float kinds
        let mut float_kinds = Vec::new();
        if let Some(fv) = flt32_r {
            float_kinds.push((LirFloatKind::F32, fv));
        }
        if let Some(dv) = flt64_r {
            float_kinds.push((LirFloatKind::F64, dv));
        }
        for (fk, fv) in float_kinds {
            for op in [
                FloatBinOp::FAdd,
                FloatBinOp::FSub,
                FloatBinOp::FMul,
                FloatBinOp::FDiv,
                FloatBinOp::FMin,
                FloatBinOp::FMax,
            ] {
                f.append_inst(
                    bb0,
                    LirInstKind::FloatBin {
                        op,
                        kind: fk,
                        dst: fv,
                        lhs: fv,
                        rhs: fv,
                    },
                    sp(),
                )
                .unwrap();
            }
            for op in [FloatUnOp::FNeg, FloatUnOp::FAbs, FloatUnOp::FSqrt] {
                f.append_inst(
                    bb0,
                    LirInstKind::FloatUnary {
                        op,
                        kind: fk,
                        dst: fv,
                        src: fv,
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
                        kind: fk,
                        dst: v_i8,
                        lhs: fv,
                        rhs: fv,
                    },
                    sp(),
                )
                .unwrap();
            }
        }

        // Select (GPR & legal FPR), extensions, truncs, float casts, int<->float, bitcasts
        let mut misc = vec![LirInstKind::Select {
            dst: v_max,
            cond: v_i8,
            then_val: p_i,
            else_val: v_max,
        }];
        if let (Some(pf), Some(fv)) = (p_f_opt, flt64_r.or(flt32_r)) {
            misc.push(LirInstKind::Select {
                dst: fv,
                cond: v_i8,
                then_val: pf,
                else_val: fv,
            });
        }
        // Emit IntTrunc BEFORE IntExtend so peephole does not fold trunc(extend(..)) before codegen.
        if let Some(v16) = v_i16 {
            misc.push(LirInstKind::IntTrunc {
                from: IntWidth::I16,
                to: IntWidth::I8,
                dst: v_i8,
                src: v16,
            });
        }
        if let (Some(v16), Some(v32)) = (v_i16, v_i32) {
            misc.push(LirInstKind::IntTrunc {
                from: IntWidth::I32,
                to: IntWidth::I16,
                dst: v16,
                src: v32,
            });
        }
        if let (Some(v32), Some(v64)) = (v_i32, v_i64) {
            misc.push(LirInstKind::IntTrunc {
                from: IntWidth::I64,
                to: IntWidth::I32,
                dst: v32,
                src: v64,
            });
        }
        if let Some(v16) = v_i16 {
            misc.extend([
                LirInstKind::IntExtend {
                    signed: true,
                    from: IntWidth::I8,
                    to: IntWidth::I16,
                    dst: v16,
                    src: v_i8,
                },
                LirInstKind::IntExtend {
                    signed: false,
                    from: IntWidth::I8,
                    to: IntWidth::I16,
                    dst: v16,
                    src: v_i8,
                },
            ]);
        }
        if let (Some(v16), Some(v32)) = (v_i16, v_i32) {
            misc.extend([
                LirInstKind::IntExtend {
                    signed: true,
                    from: IntWidth::I16,
                    to: IntWidth::I32,
                    dst: v32,
                    src: v16,
                },
                LirInstKind::IntExtend {
                    signed: false,
                    from: IntWidth::I16,
                    to: IntWidth::I32,
                    dst: v32,
                    src: v16,
                },
            ]);
        }
        if let (Some(v16), Some(v32), Some(v64)) = (v_i16, v_i32, v_i64) {
            misc.extend([
                LirInstKind::IntExtend {
                    signed: true,
                    from: IntWidth::I8,
                    to: IntWidth::I64,
                    dst: v64,
                    src: v_i8,
                },
                LirInstKind::IntExtend {
                    signed: true,
                    from: IntWidth::I32,
                    to: IntWidth::I64,
                    dst: v64,
                    src: v32,
                },
                LirInstKind::IntExtend {
                    signed: false,
                    from: IntWidth::I8,
                    to: IntWidth::I64,
                    dst: v64,
                    src: v_i8,
                },
                LirInstKind::IntExtend {
                    signed: false,
                    from: IntWidth::I16,
                    to: IntWidth::I64,
                    dst: v64,
                    src: v16,
                },
                LirInstKind::IntExtend {
                    signed: false,
                    from: IntWidth::I32,
                    to: IntWidth::I64,
                    dst: v64,
                    src: v32,
                },
            ]);
        }
        if let (Some(f32v), Some(f64v)) = (flt32_r, flt64_r) {
            misc.extend([
                LirInstKind::FloatCast {
                    from: LirFloatKind::F32,
                    to: LirFloatKind::F64,
                    dst: f64v,
                    src: f32v,
                },
                LirInstKind::FloatCast {
                    from: LirFloatKind::F64,
                    to: LirFloatKind::F32,
                    dst: f32v,
                    src: f64v,
                },
            ]);
        }
        if let (Some(v32), Some(f32v)) = (v_i32, flt32_r) {
            misc.extend([
                LirInstKind::IntToFloat {
                    signed: true,
                    from: IntWidth::I32,
                    to: LirFloatKind::F32,
                    dst: f32v,
                    src: v32,
                },
                LirInstKind::IntToFloat {
                    signed: false,
                    from: IntWidth::I32,
                    to: LirFloatKind::F32,
                    dst: f32v,
                    src: v32,
                },
                LirInstKind::FloatToInt {
                    signed: true,
                    from: LirFloatKind::F32,
                    to: IntWidth::I32,
                    dst: v32,
                    src: f32v,
                },
                LirInstKind::FloatToInt {
                    signed: false,
                    from: LirFloatKind::F32,
                    to: IntWidth::I32,
                    dst: v32,
                    src: f32v,
                },
                LirInstKind::BitCast {
                    dst: v32,
                    src: f32v,
                },
                LirInstKind::BitCast {
                    dst: f32v,
                    src: v32,
                },
            ]);
        }
        if let (Some(v64), Some(f64v)) = (v_i64, flt64_r) {
            misc.extend([
                LirInstKind::IntToFloat {
                    signed: true,
                    from: IntWidth::I64,
                    to: LirFloatKind::F64,
                    dst: f64v,
                    src: v64,
                },
                LirInstKind::IntToFloat {
                    signed: false,
                    from: IntWidth::I64,
                    to: LirFloatKind::F64,
                    dst: f64v,
                    src: v64,
                },
                LirInstKind::FloatToInt {
                    signed: true,
                    from: LirFloatKind::F64,
                    to: IntWidth::I64,
                    dst: v64,
                    src: f64v,
                },
                LirInstKind::BitCast {
                    dst: v64,
                    src: f64v,
                },
                LirInstKind::BitCast {
                    dst: f64v,
                    src: v64,
                },
            ]);
        }
        misc.extend([
            LirInstKind::PtrAdd {
                dst: v_ptr,
                base: v_ptr,
                offset: v_ptr_int,
            },
            LirInstKind::PtrAddImm {
                dst: v_ptr,
                base: v_ptr,
                offset: 16,
            },
            LirInstKind::PtrAddImm {
                dst: v_ptr,
                base: v_ptr,
                offset: 0x1_0000_0008,
            },
            LirInstKind::Load {
                dst: v_i8,
                addr: AddrMode::FrameOffset { slot, offset: 0 },
                size: MemSize::B1,
                volatile: false,
            },
            LirInstKind::Store {
                addr: AddrMode::FrameOffset { slot, offset: 0 },
                val: v_i8,
                size: MemSize::B1,
                volatile: false,
            },
        ]);
        if let Some(v16) = v_i16 {
            misc.extend([
                LirInstKind::Load {
                    dst: v16,
                    addr: AddrMode::FrameOffset { slot, offset: 2 },
                    size: MemSize::B2,
                    volatile: false,
                },
                LirInstKind::Store {
                    addr: AddrMode::FrameOffset { slot, offset: 2 },
                    val: v16,
                    size: MemSize::B2,
                    volatile: false,
                },
            ]);
        }
        if let Some(v32) = v_i32 {
            misc.extend([
                LirInstKind::Load {
                    dst: v32,
                    addr: AddrMode::FrameOffset { slot, offset: 4 },
                    size: MemSize::B4,
                    volatile: false,
                },
                LirInstKind::Store {
                    addr: AddrMode::FrameOffset { slot, offset: 4 },
                    val: v32,
                    size: MemSize::B4,
                    volatile: false,
                },
            ]);
        }
        misc.push(LirInstKind::Load {
            dst: v_max,
            addr: AddrMode::FrameOffset {
                slot: big_slot,
                offset: 300,
            },
            size: sz_max,
            volatile: false,
        });
        if let Some(f32v) = flt32_r {
            misc.extend([
                LirInstKind::Load {
                    dst: f32v,
                    addr: AddrMode::BaseOffset {
                        base: v_ptr,
                        offset: 4,
                    },
                    size: MemSize::B4,
                    volatile: false,
                },
                LirInstKind::Store {
                    addr: AddrMode::FrameOffset { slot, offset: 8 },
                    val: f32v,
                    size: MemSize::B4,
                    volatile: false,
                },
            ]);
        }
        if let Some(f64v) = flt64_r {
            misc.extend([
                LirInstKind::Load {
                    dst: f64v,
                    addr: AddrMode::GlobalOffset {
                        global: g_ro,
                        offset: 0,
                    },
                    size: MemSize::B8,
                    volatile: false,
                },
                LirInstKind::Store {
                    addr: AddrMode::FrameOffset { slot, offset: 16 },
                    val: f64v,
                    size: MemSize::B8,
                    volatile: false,
                },
            ]);
        }
        misc.extend([
            LirInstKind::MemCopy {
                dst: v_ptr,
                src: v_ptr,
                len: v_ptr_int,
                volatile: false,
            },
            LirInstKind::MemMove {
                dst: v_ptr,
                src: v_ptr,
                len: v_ptr_int,
                volatile: false,
            },
            LirInstKind::MemSet {
                dst: v_ptr,
                byte: v_i8,
                len: v_ptr_int,
                volatile: false,
            },
            LirInstKind::StackSave { dst: v_ptr },
            LirInstKind::DynAlloca {
                dst: v_ptr,
                bytes: v_ptr_int,
                align: 16,
            },
            LirInstKind::StackRestore { ptr: v_ptr },
        ]);
        let mut atomic_call = vec![
            LirInstKind::AtomicLoad {
                dst: v_max,
                ptr: v_ptr,
                size: sz_max,
                ordering: AtomicOrdering::SeqCst,
            },
            LirInstKind::AtomicStore {
                ptr: v_ptr,
                val: v_max,
                size: sz_max,
                ordering: AtomicOrdering::SeqCst,
            },
            LirInstKind::AtomicRmw {
                op: AtomicRmwOp::Add,
                dst: v_max,
                ptr: v_ptr,
                val: v_max,
                size: sz_max,
                ordering: AtomicOrdering::SeqCst,
            },
            LirInstKind::AtomicRmw {
                op: AtomicRmwOp::Sub,
                dst: v_max,
                ptr: v_ptr,
                val: v_max,
                size: sz_max,
                ordering: AtomicOrdering::SeqCst,
            },
            LirInstKind::AtomicRmw {
                op: AtomicRmwOp::Xchg,
                dst: v_max,
                ptr: v_ptr,
                val: v_max,
                size: sz_max,
                ordering: AtomicOrdering::SeqCst,
            },
            LirInstKind::AtomicRmw {
                op: AtomicRmwOp::And,
                dst: v_max,
                ptr: v_ptr,
                val: v_max,
                size: sz_max,
                ordering: AtomicOrdering::SeqCst,
            },
            LirInstKind::AtomicRmw {
                op: AtomicRmwOp::Or,
                dst: v_max,
                ptr: v_ptr,
                val: v_max,
                size: sz_max,
                ordering: AtomicOrdering::SeqCst,
            },
            LirInstKind::AtomicRmw {
                op: AtomicRmwOp::Xor,
                dst: v_max,
                ptr: v_ptr,
                val: v_max,
                size: sz_max,
                ordering: AtomicOrdering::SeqCst,
            },
            LirInstKind::AtomicRmw {
                op: AtomicRmwOp::Nand,
                dst: v_max,
                ptr: v_ptr,
                val: v_max,
                size: sz_max,
                ordering: AtomicOrdering::SeqCst,
            },
            LirInstKind::AtomicRmw {
                op: AtomicRmwOp::SMax,
                dst: v_max,
                ptr: v_ptr,
                val: v_max,
                size: sz_max,
                ordering: AtomicOrdering::SeqCst,
            },
            LirInstKind::AtomicRmw {
                op: AtomicRmwOp::SMin,
                dst: v_max,
                ptr: v_ptr,
                val: v_max,
                size: sz_max,
                ordering: AtomicOrdering::SeqCst,
            },
            LirInstKind::AtomicRmw {
                op: AtomicRmwOp::UMax,
                dst: v_max,
                ptr: v_ptr,
                val: v_max,
                size: sz_max,
                ordering: AtomicOrdering::SeqCst,
            },
            LirInstKind::AtomicRmw {
                op: AtomicRmwOp::UMin,
                dst: v_max,
                ptr: v_ptr,
                val: v_max,
                size: sz_max,
                ordering: AtomicOrdering::SeqCst,
            },
            LirInstKind::AtomicCmpXchg {
                old_dst: v_max,
                ok_dst: v_i8,
                ptr: v_ptr,
                expected: v_max,
                desired: p_i,
                size: sz_max,
                success: AtomicOrdering::SeqCst,
                failure: AtomicOrdering::Acquire,
            },
            LirInstKind::Fence {
                ordering: AtomicOrdering::SeqCst,
            },
            LirInstKind::Call {
                callee: LirCallee::Direct(helper_fid),
                args: vec![CallArg {
                    vreg: v_max,
                    loc: arg_locs[0],
                }],
                rets: vec![CallRet {
                    vreg: v_max,
                    loc: rloc,
                }],
                clobbers: target.caller_saved_clobbers(),
            },
            LirInstKind::Call {
                callee: if matches!(
                    target,
                    LirTarget::BpfEl | LirTarget::BpfEb | LirTarget::M6805Elf | LirTarget::Mcs48Elf
                ) {
                    LirCallee::Direct(helper_fid)
                } else {
                    LirCallee::Indirect(v_fn)
                },
                args: vec![CallArg {
                    vreg: v_max,
                    loc: arg_locs[0],
                }],
                rets: vec![CallRet {
                    vreg: v_max,
                    loc: rloc,
                }],
                clobbers: target.caller_saved_clobbers(),
            },
            LirInstKind::Spill {
                slot: spill_slot,
                src: v_max,
            },
            LirInstKind::Reload {
                dst: v_max,
                slot: spill_slot,
            },
        ];
        if let Some(fv) = flt64_r.or(flt32_r) {
            atomic_call.extend([
                LirInstKind::Spill {
                    slot: spill_slot,
                    src: fv,
                },
                LirInstKind::Reload {
                    dst: fv,
                    slot: spill_slot,
                },
            ]);
        }
        if let Some(v32) = v_i32
            && w_max == IntWidth::I64
        {
            atomic_call.push(LirInstKind::AtomicRmw {
                op: AtomicRmwOp::Sub,
                dst: v32,
                ptr: v_ptr,
                val: v32,
                size: MemSize::B4,
                ordering: AtomicOrdering::SeqCst,
            });
        }
        if matches!(slice, OpsSlice::All | OpsSlice::MiscMem) {
            for inst in misc {
                f.append_inst(bb0, inst, sp()).unwrap();
            }
        }
        if matches!(slice, OpsSlice::All | OpsSlice::MiscAtomicCall) {
            for inst in atomic_call {
                f.append_inst(bb0, inst, sp()).unwrap();
            }
        }

        f.set_terminator(
            bb0,
            LirTerm::CondBranch {
                cond: v_i8,
                then_bb: bb1,
                else_bb: bb2,
            },
        );
        f.set_terminator(
            bb1,
            LirTerm::SwitchTable {
                scrutinee: v_max,
                default_bb: bb2,
                cases: vec![(0, bb3), (1, bb4)],
            },
        );
        f.set_terminator(
            bb2,
            LirTerm::TailCall {
                callee: LirCallee::Direct(helper_fid),
                args: vec![CallArg {
                    vreg: v_max,
                    loc: arg_locs[0],
                }],
            },
        );
        f.set_terminator(
            bb3,
            LirTerm::TailCall {
                callee: if matches!(
                    target,
                    LirTarget::BpfEl | LirTarget::BpfEb | LirTarget::M6805Elf | LirTarget::Mcs48Elf
                ) {
                    LirCallee::Direct(helper_fid)
                } else {
                    LirCallee::Indirect(v_fn)
                },
                args: vec![CallArg {
                    vreg: v_max,
                    loc: arg_locs[0],
                }],
            },
        );
        f.set_terminator(bb4, LirTerm::Trap(1));
        f.set_terminator(
            bb5,
            LirTerm::Return(vec![CallRet {
                vreg: v_max,
                loc: rloc,
            }]),
        );
    }

    m
}

#[test]
fn all_five_targets_lower_to_asm_oir_and_elf_objects() {
    let mut failures: Vec<String> = Vec::new();
    for &target in LirTarget::ALL {
        // On targets whose monolithic all-ops function physically exceeds the hardware code
        // address space (M6809 > 64 KiB, MCS-48 > 2 KiB ROM, IP2K > 16 KiB PMEM), verify the
        // monolithic module is rejected cleanly rather than silently truncating branch targets,
        // and lower all integer ops + all memory/atomic/call/control-flow ops in two ROM-sized halves.
        let splits: &[OpsSlice] = if matches!(
            target,
            LirTarget::M6809Elf | LirTarget::Mcs48Elf | LirTarget::Ip2kElf
        ) {
            let mut full = build_all_ops_module(target, OpsSlice::All);
            compile_lir(&mut full).unwrap();
            assert!(
                matches!(lower_to_asm(&full), Err(stratum_lir::Error::Codegen(_))),
                "{target:?}: oversized monolithic function must fail with Error::Codegen"
            );
            &[
                OpsSlice::IntBinAlu,
                OpsSlice::IntBinDiv,
                OpsSlice::IntBinRem,
                OpsSlice::IntUnCmp,
                OpsSlice::MiscMem,
                OpsSlice::MiscAtomicCall,
            ]
        } else {
            &[OpsSlice::All]
        };

        for &slice in splits {
            let mut m = build_all_ops_module(target, slice);
            // Unframed emission must fail cleanly.
            assert!(lower_to_asm(&m).is_err());

            compile_lir(&mut m).unwrap();

            let asm = match lower_to_asm(&m) {
                Ok(asm) => asm,
                Err(err) => {
                    failures.push(format!("{target:?}: lower_to_asm failed: {err}"));
                    continue;
                }
            };
            assert_ne!(asm.dump(), "");
            assert_ne!(asm.debug().lines(), []);
            assert_ne!(asm.debug().functions(), []);

            let fmt = target.default_format();
            if fmt == BinaryFormat::Wasm {
                let oir = emit_object(&m, BinaryFormat::Wasm).unwrap();
                assert_eq!(oir.format(), BinaryFormat::Wasm);
                let wasm_bytes = stratum_lir::emit_native_object_bytes(&m).unwrap();
                assert!(wasm_bytes.starts_with(b"\0asm"));
            } else {
                let oir = match emit_object(&m, BinaryFormat::Elf) {
                    Ok(oir) => oir,
                    Err(err) => {
                        failures.push(format!("{target:?}: emit_object(Elf) failed: {err}"));
                        continue;
                    }
                };
                assert_eq!(oir.kind(), ObjectKind::Relocatable);

                let has_elf_machine = !matches!(
                    target.oir_target().arch,
                    stratum_oir::Architecture::M6800
                        | stratum_oir::Architecture::M6805
                        | stratum_oir::Architecture::M6809
                        | stratum_oir::Architecture::I8085
                        | stratum_oir::Architecture::Mos6502
                        | stratum_oir::Architecture::Wdc65816
                        | stratum_oir::Architecture::Pdp11
                        | stratum_oir::Architecture::Tic30
                        | stratum_oir::Architecture::Tic4x
                        | stratum_oir::Architecture::Tic54x
                        | stratum_oir::Architecture::Z8k
                );
                if has_elf_machine {
                    let elf_bytes = match emit_elf_bytes(&m) {
                        Ok(b) => b,
                        Err(err) => {
                            failures.push(format!("{target:?}: emit_elf_bytes failed: {err}"));
                            continue;
                        }
                    };
                    assert!(elf_bytes.starts_with(b"\x7fELF"));
                    let parsed = stratum_elf::read(&elf_bytes).unwrap();
                    assert_eq!(parsed.target().arch, target.oir_target().arch);

                    // Also verify target-native container serialization (ELF, Mach-O, or PE).
                    let native_bytes = match stratum_lir::emit_native_object_bytes(&m) {
                        Ok(b) => b,
                        Err(err) => {
                            failures.push(format!(
                                "{target:?}: emit_native_object_bytes failed: {err}"
                            ));
                            continue;
                        }
                    };
                    let sniffed = stratum_object_driver::sniff(&native_bytes);
                    assert_eq!(sniffed, Some(fmt), "native format mismatch for {target}");
                } else {
                    assert!(emit_elf_bytes(&m).is_err());
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} targets failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn freestanding_executables_validate_for_darwin_and_linux_targets() {
    let src = "
        int g = 10;
        int add_g(int x) { return x + g; }
        int main(void) { return add_g(32); }
    ";

    for target in [
        LirTarget::Aarch64Darwin,
        LirTarget::Aarch64Linux,
        LirTarget::X86_64SysV,
    ] {
        let mir = c_to_mir(src, target);
        let mut lir = MirLirBridge::new(target).lower_from_mir(&mir).unwrap();
        compile_lir(&mut lir).unwrap();
        let bytes = emit_executable_bytes(&lir, "main").unwrap();
        if target == LirTarget::Aarch64Darwin {
            let parsed = stratum_macho::read(&bytes).unwrap();
            assert_eq!(parsed.target().arch, target.oir_target().arch);
        } else {
            let parsed = stratum_elf::read(&bytes).unwrap();
            assert_eq!(parsed.target().arch, target.oir_target().arch);
        }
        // Missing entry fails cleanly.
        assert!(emit_executable_bytes(&lir, "no_such_entry").is_err());
    }

    // Unsupported targets for freestanding executable fail cleanly.
    for target in [LirTarget::X86_64Win64, LirTarget::Riscv64Linux] {
        let mir = c_to_mir(src, target);
        let mut lir = MirLirBridge::new(target).lower_from_mir(&mir).unwrap();
        compile_lir(&mut lir).unwrap();
        assert!(emit_executable_bytes(&lir, "main").is_err());
    }
}

#[cfg(any(
    all(target_os = "macos", target_arch = "aarch64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "linux", target_arch = "x86_64")
))]
#[test]
#[expect(
    clippy::panic,
    clippy::too_many_lines,
    reason = "compiles and executes 7 real C programs natively on the host CPU and compares against MirInterpreter"
)]
fn native_hardware_execution_matches_mir_interpreter() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::Command;
    use stratum_mir::{InterpConfig, InterpValue, MirInterpreter};

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    let host_target = LirTarget::Aarch64Darwin;
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    let host_target = LirTarget::Aarch64Linux;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    let host_target = LirTarget::X86_64SysV;

    let cases: &[(&str, &str)] = &[
        (
            "arith_div_rem",
            "
            int main(void) {
                int a = -73;
                int b = 7;
                unsigned int u = 200u;
                unsigned int v = 9u;
                int r = (a / b) + (a % b) + (int)(u / v) + (int)(u % v);
                return (r + 100) & 0xff;
            }
            ",
        ),
        (
            "recursion_fib_fact",
            "
            int fib(int n) { return n <= 1 ? n : fib(n - 1) + fib(n - 2); }
            int fact(int n) { return n <= 1 ? 1 : n * fact(n - 1); }
            int main(void) { return (fib(10) + fact(5)) & 0xff; }
            ",
        ),
        (
            "globals_relocs_fnptr",
            "
            const int BASE = 17;
            int vals[4] = {3, 5, 7, 11};
            int *vp = &vals[2];
            int twice(int x) { return x * 2; }
            int (*fp)(int) = twice;
            int main(void) {
                vals[0] += 4;
                return (fp(*vp + BASE) + vals[0]) & 0xff;
            }
            ",
        ),
        (
            "structs_bitfields_sret",
            "
            struct Pair { int a; int b; };
            struct Bits { signed int s : 6; unsigned int u : 5; };
            struct Pair make_pair(int x, int y) {
                struct Pair p;
                p.a = x + 3;
                p.b = y * 4;
                return p;
            }
            int add_pair(struct Pair p) { return p.a + p.b; }
            int main(void) {
                struct Pair p = make_pair(9, 6);
                struct Bits bf;
                bf.s = -7;
                bf.u = 19u;
                return (add_pair(p) + bf.s + (int)bf.u) & 0xff;
            }
            ",
        ),
        (
            "floats_and_casts",
            "
            int main(void) {
                double a = 25.5;
                double b = 4.5;
                float f = (float)(a + b) / 2.0f;
                double d = (double)f * 3.0 - 2.0;
                int cmp = (d > 40.0) + (d == 43.0) + (a != b);
                return ((int)d + cmp) & 0xff;
            }
            ",
        ),
        (
            "switch_and_loop_swap",
            "
            int pick(int x) {
                switch (x) {
                    case -1: return 9;
                    case 0: return 13;
                    case 2: return 27;
                    default: return 2;
                }
            }
            int main(void) {
                int a = 1, b = 2, c = 3, sum = 0;
                for (int i = -1; i <= 3; i++) {
                    sum += pick(i);
                    int t = a; a = b; b = c; c = t + 1;
                }
                return (sum + a * 10 + b * 3 + c) & 0xff;
            }
            ",
        ),
        (
            "stack_args_and_spills",
            "
            int sum12(int a, int b, int c, int d, int e, int f, int g, int h, int i, int j, int k, int l) {
                return a + b + c + d + e + f + g + h + i + j + k + l;
            }
            int bump(int x) { return x + 1; }
            int main(void) {
                int v0=bump(0), v1=bump(1), v2=bump(2), v3=bump(3), v4=bump(4);
                int v5=bump(5), v6=bump(6), v7=bump(7), v8=bump(8), v9=bump(9);
                int v10=bump(10), v11=bump(11), v12=bump(12), v13=bump(13), v14=bump(14);
                int v15=bump(15), v16=bump(16), v17=bump(17), v18=bump(18), v19=bump(19);
                int s12 = sum12(v0,v1,v2,v3,v4,v5,v6,v7,v8,v9,v10,v11);
                int rest = v12+v13+v14+v15+v16+v17+v18+v19;
                return (s12 + rest) & 0xff;
            }
            ",
        ),
    ];

    let pid = std::process::id();
    for (name, src) in cases {
        let mir = c_to_mir(src, host_target);
        let cfg = InterpConfig {
            layout: host_target.data_layout(),
            ..InterpConfig::default()
        };
        let main_fid = mir.find_func("main").unwrap();
        let mut interp = MirInterpreter::new(&mir, cfg).unwrap();
        let mir_ret = match interp.call(main_fid, &[]).unwrap().value {
            InterpValue::Int { value, .. } => i32::try_from(value & 0xff).unwrap(),
            other => panic!("unexpected MIR return {other:?}"),
        };

        let mut lir = MirLirBridge::new(host_target).lower_from_mir(&mir).unwrap();
        compile_lir(&mut lir).unwrap();
        let exe_bytes = emit_executable_bytes(&lir, "main").unwrap();

        let bin_path = std::env::temp_dir().join(format!("stratum-lir-exec-{name}-{pid}"));
        fs::write(&bin_path, &exe_bytes).unwrap();
        let mut perms = fs::metadata(&bin_path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&bin_path, perms).unwrap();

        let status = Command::new(&bin_path).status().unwrap();
        fs::remove_file(&bin_path).unwrap();
        assert_eq!(
            status.code(),
            Some(mir_ret),
            "native execution mismatch for case `{name}` on {host_target}"
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers weak/decl symbols, multiple rodata/data/bss sections, Zero/Reloc widths, and executable errors"
)]
fn emit_asm_and_exec_cover_sections_linkages_and_errors() {
    let mut m = LirModule::new(LirTarget::X86_64SysV);
    // Declaration function + weak function
    let ext_fn_n = m.intern("ext_fn").unwrap();
    m.add_func(LirFunction::new(ext_fn_n, Linkage::External, sp()))
        .unwrap();
    let weak_n = m.intern("weak_fn").unwrap();
    let weak_fid = m
        .add_func(LirFunction::new(weak_n, Linkage::Weak, sp()))
        .unwrap();
    {
        let f = m.func_mut(weak_fid);
        let bb = f.add_block(None, sp()).unwrap();
        f.entry = Some(bb);
        f.set_terminator(bb, LirTerm::Return(vec![]));
    }

    // Declaration global
    let ext_g_n = m.intern("ext_g").unwrap();
    m.add_global(LirGlobal {
        name: ext_g_n,
        linkage: Linkage::External,
        section: LirSection::Data,
        size: 8,
        align: 8,
        items: None,
        span: sp(),
    })
    .unwrap();
    // Two .rodata globals (align 1 and align 8)
    let ro1_n = m.intern("ro1").unwrap();
    let ro1_id = m
        .add_global(LirGlobal {
            name: ro1_n,
            linkage: Linkage::External,
            section: LirSection::RoData,
            size: 1,
            align: 1,
            items: Some(vec![LirDataItem::Bytes(vec![1])]),
            span: sp(),
        })
        .unwrap();
    let ro2_n = m.intern("ro2").unwrap();
    m.add_global(LirGlobal {
        name: ro2_n,
        linkage: Linkage::External,
        section: LirSection::RoData,
        size: 4,
        align: 4,
        items: Some(vec![LirDataItem::Bytes(vec![2, 3, 4, 5])]),
        span: sp(),
    })
    .unwrap();
    // Two .data globals (with Zero(0), Zero(4), Reloc width 4 & 8)
    let d1_n = m.intern("d1").unwrap();
    m.add_global(LirGlobal {
        name: d1_n,
        linkage: Linkage::External,
        section: LirSection::Data,
        size: 16,
        align: 8,
        items: Some(vec![
            LirDataItem::Zero(0),
            LirDataItem::Zero(4),
            LirDataItem::Reloc {
                target: LirSymbolRef::Global(ro1_id),
                addend: 0,
                width: 4,
            },
            LirDataItem::Reloc {
                target: LirSymbolRef::Func(weak_fid),
                addend: 0,
                width: 8,
            },
        ]),
        span: sp(),
    })
    .unwrap();
    let d2_n = m.intern("d2").unwrap();
    m.add_global(LirGlobal {
        name: d2_n,
        linkage: Linkage::External,
        section: LirSection::Data,
        size: 4,
        align: 4,
        items: Some(vec![LirDataItem::Bytes(vec![9, 8, 7, 6])]),
        span: sp(),
    })
    .unwrap();
    // Two non-Common .bss globals (size 0 and size 16)
    let b1_n = m.intern("b1").unwrap();
    m.add_global(LirGlobal {
        name: b1_n,
        linkage: Linkage::External,
        section: LirSection::Bss,
        size: 0,
        align: 4,
        items: Some(vec![]),
        span: sp(),
    })
    .unwrap();
    let b2_n = m.intern("b2").unwrap();
    m.add_global(LirGlobal {
        name: b2_n,
        linkage: Linkage::External,
        section: LirSection::Bss,
        size: 16,
        align: 8,
        items: Some(vec![LirDataItem::Zero(16)]),
        span: sp(),
    })
    .unwrap();

    compile_lir(&mut m).unwrap();
    let elf = emit_elf_bytes(&m).unwrap();
    assert_eq!(
        stratum_elf::read(&elf).unwrap().kind(),
        ObjectKind::Relocatable
    );
    // Unresolved extern function error in freestanding executable
    assert!(emit_executable_bytes(&m, "weak_fn").is_err());

    // Module with only unresolved extern global -> error
    let mut mg = LirModule::new(LirTarget::X86_64SysV);
    let mn = mg.intern("main").unwrap();
    let mf = mg
        .add_func(LirFunction::new(mn, Linkage::External, sp()))
        .unwrap();
    {
        let f = mg.func_mut(mf);
        let bb = f.add_block(None, sp()).unwrap();
        f.entry = Some(bb);
        f.set_terminator(bb, LirTerm::Return(vec![]));
    }
    let egn = mg.intern("eg").unwrap();
    mg.add_global(LirGlobal {
        name: egn,
        linkage: Linkage::External,
        section: LirSection::Data,
        size: 8,
        align: 8,
        items: None,
        span: sp(),
    })
    .unwrap();
    compile_lir(&mut mg).unwrap();
    assert!(emit_executable_bytes(&mg, "main").is_err());

    // Global-less executable on Aarch64Darwin & X86_64SysV (data == None)
    for target in [LirTarget::Aarch64Darwin, LirTarget::X86_64SysV] {
        let mut m0 = LirModule::new(target);
        let mn = m0.intern("main").unwrap();
        let mf = m0
            .add_func(LirFunction::new(mn, Linkage::External, sp()))
            .unwrap();
        let f = m0.func_mut(mf);
        let bb = f.add_block(None, sp()).unwrap();
        f.entry = Some(bb);
        f.set_terminator(bb, LirTerm::Return(vec![]));
        compile_lir(&mut m0).unwrap();
        let exe = emit_executable_bytes(&m0, "main").unwrap();
        assert_ne!(exe.len(), 0);
    }

    // Executable with globals (Zero + Reloc width 4 & 8) on X86_64SysV and Aarch64Linux
    for target in [LirTarget::X86_64SysV, LirTarget::Aarch64Linux] {
        let mut m1 = LirModule::new(target);
        let mn = m1.intern("main").unwrap();
        let mf = m1
            .add_func(LirFunction::new(mn, Linkage::External, sp()))
            .unwrap();
        {
            let f = m1.func_mut(mf);
            let bb = f.add_block(None, sp()).unwrap();
            f.entry = Some(bb);
            f.set_terminator(bb, LirTerm::Return(vec![]));
        }
        let g1_n = m1.intern("g1").unwrap();
        let g1_id = m1
            .add_global(LirGlobal {
                name: g1_n,
                linkage: Linkage::External,
                section: LirSection::Data,
                size: 1,
                align: 1,
                items: Some(vec![LirDataItem::Bytes(vec![7])]),
                span: sp(),
            })
            .unwrap();
        let g2_n = m1.intern("g2").unwrap();
        m1.add_global(LirGlobal {
            name: g2_n,
            linkage: Linkage::External,
            section: LirSection::Data,
            size: 16,
            align: 8,
            items: Some(vec![
                LirDataItem::Zero(4),
                LirDataItem::Reloc {
                    target: LirSymbolRef::Global(g1_id),
                    addend: 0,
                    width: 4,
                },
                LirDataItem::Reloc {
                    target: LirSymbolRef::Func(mf),
                    addend: 0,
                    width: 8,
                },
            ]),
            span: sp(),
        })
        .unwrap();
        compile_lir(&mut m1).unwrap();
        let exe = emit_executable_bytes(&m1, "main").unwrap();
        assert_ne!(exe.len(), 0);
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::indexing_slicing,
    reason = "exhaustively exercises large frames, spills, reg-swap cycles, float returns, atomics, and REX/SIB paths across all targets"
)]
fn isel_covers_large_frames_spills_cycles_and_all_isa_edges() {
    for &target in &[
        LirTarget::X86_64SysV,
        LirTarget::X86_64Win64,
        LirTarget::Aarch64Linux,
        LirTarget::Aarch64Darwin,
        LirTarget::Riscv64Linux,
    ] {
        let mut m = LirModule::new(target);
        m.set_stage(LirStage::Framed);

        let g_regs = target.gpr_arg_regs();
        let f_regs = target.fpr_arg_regs();
        let g_ret = target.gpr_ret_regs()[0];
        let f_ret = target.fpr_ret_regs()[0];
        let (gr0, gr1, gr2) = (g_regs[0], g_regs[1], g_regs[2]);
        let (fr0, fr1, fr2) = (f_regs[0], f_regs[1], f_regs[2]);

        // Helper 1: returns F32 in FPR ret reg (with dst != src move)
        let h1_n = m.intern("ret_f32").unwrap();
        let h1_fid = m
            .add_func(LirFunction::new(h1_n, Linkage::External, sp()))
            .unwrap();
        {
            let f = m.func_mut(h1_fid);
            let bb = f.add_block(None, sp()).unwrap();
            f.entry = Some(bb);
            let vf = f.add_vreg(LirType::F32, RegRole::General).unwrap();
            f.vreg_mut(vf).assigned = Some(Allocation::Reg(fr1));
            f.append_inst(
                bb,
                LirInstKind::ConstFloat32 {
                    dst: vf,
                    bits: 1.5_f32.to_bits(),
                },
                sp(),
            )
            .unwrap();
            f.returns = vec![FuncRetSpec {
                ty: LirType::F32,
                loc: AbiLocation::Reg(f_ret),
            }];
            f.set_terminator(
                bb,
                LirTerm::Return(vec![CallRet {
                    vreg: vf,
                    loc: AbiLocation::Reg(f_ret),
                }]),
            );
            f.frame.finalize(target.stack_align()).unwrap();
        }

        // Helper 2: takes GPR/FPR reg + stack params, returns F64 in FPR + I64 on Stack
        let h2_n = m.intern("callee_mix").unwrap();
        let h2_fid = m
            .add_func(LirFunction::new(h2_n, Linkage::External, sp()))
            .unwrap();
        {
            let f = m.func_mut(h2_fid);
            let bb = f.add_block(None, sp()).unwrap();
            f.entry = Some(bb);
            let p_g0 = f.add_vreg(LirType::I64, RegRole::Arg(0)).unwrap();
            let p_g1 = f.add_vreg(LirType::I64, RegRole::Arg(1)).unwrap();
            let p_g2 = f.add_vreg(LirType::I64, RegRole::Arg(2)).unwrap();
            let p_f0 = f.add_vreg(LirType::F64, RegRole::Arg(3)).unwrap();
            let p_f1 = f.add_vreg(LirType::F64, RegRole::Arg(4)).unwrap();
            let p_f2 = f.add_vreg(LirType::F64, RegRole::Arg(5)).unwrap();
            let p_sg = f.add_vreg(LirType::I64, RegRole::Arg(6)).unwrap();
            let p_sf = f.add_vreg(LirType::F64, RegRole::Arg(7)).unwrap();
            for (v, r) in [
                (p_g0, gr0),
                (p_g1, gr1),
                (p_g2, gr2),
                (p_f0, fr0),
                (p_f1, fr1),
                (p_f2, fr2),
                (p_sg, gr0),
                (p_sf, fr1),
            ] {
                f.vreg_mut(v).assigned = Some(Allocation::Reg(r));
            }
            f.params = vec![
                CallArg {
                    vreg: p_g0,
                    loc: AbiLocation::Reg(gr0),
                },
                CallArg {
                    vreg: p_g1,
                    loc: AbiLocation::Reg(gr1),
                },
                CallArg {
                    vreg: p_g2,
                    loc: AbiLocation::Reg(gr2),
                },
                CallArg {
                    vreg: p_f0,
                    loc: AbiLocation::Reg(fr0),
                },
                CallArg {
                    vreg: p_f1,
                    loc: AbiLocation::Reg(fr1),
                },
                CallArg {
                    vreg: p_f2,
                    loc: AbiLocation::Reg(fr2),
                },
                CallArg {
                    vreg: p_sg,
                    loc: AbiLocation::Stack(0),
                },
                CallArg {
                    vreg: p_sf,
                    loc: AbiLocation::Stack(8),
                },
            ];
            f.returns = vec![
                FuncRetSpec {
                    ty: LirType::F64,
                    loc: AbiLocation::Reg(f_ret),
                },
                FuncRetSpec {
                    ty: LirType::I64,
                    loc: AbiLocation::Stack(0),
                },
            ];
            f.set_terminator(
                bb,
                LirTerm::Return(vec![
                    CallRet {
                        vreg: p_sf,
                        loc: AbiLocation::Reg(f_ret),
                    },
                    CallRet {
                        vreg: p_sg,
                        loc: AbiLocation::Stack(0),
                    },
                ]),
            );
            f.frame.finalize(target.stack_align()).unwrap();
        }

        // Main test function with >4096-byte frame, spilled GPR & FPR vregs, all ISA edge cases.
        let main_n = m.intern("edges").unwrap();
        let main_fid = m
            .add_func(LirFunction::new(main_n, Linkage::External, sp()))
            .unwrap();
        {
            let f = m.func_mut(main_fid);
            let _big = f
                .frame
                .add_slot(FrameSlot {
                    name: None,
                    size: 5000,
                    align: 16,
                    fp_offset: None,
                    role: FrameSlotRole::Local,
                    span: sp(),
                })
                .unwrap();
            let s_g1 = f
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
            let s_g2 = f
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
            let s_g3 = f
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
            let s_f32 = f
                .frame
                .add_slot(FrameSlot {
                    name: None,
                    size: 4,
                    align: 4,
                    fp_offset: None,
                    role: FrameSlotRole::Spill,
                    span: sp(),
                })
                .unwrap();
            let s_f64 = f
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
            f.frame.finalize(target.stack_align()).unwrap();

            let bb0 = f.add_block(None, sp()).unwrap();
            let bb1 = f.add_block(None, sp()).unwrap();
            f.entry = Some(bb0);

            let v_g0 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
            let v_g1 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
            let v_g2 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
            let v_i8 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
            let v_i16 = f.add_vreg(LirType::I16, RegRole::General).unwrap();
            let v_i32 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
            let v_ptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
            let v_f0 = f.add_vreg(LirType::F64, RegRole::General).unwrap();
            let v_f1 = f.add_vreg(LirType::F64, RegRole::General).unwrap();
            let v_f2 = f.add_vreg(LirType::F64, RegRole::General).unwrap();
            let v_f32_0 = f.add_vreg(LirType::F32, RegRole::General).unwrap();
            let v_f32_1 = f.add_vreg(LirType::F32, RegRole::General).unwrap();
            let v_sg1 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
            let v_sg2 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
            let v_sg3 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
            let v_sf32 = f.add_vreg(LirType::F32, RegRole::General).unwrap();
            let v_sf64 = f.add_vreg(LirType::F64, RegRole::General).unwrap();

            for (v, alloc) in [
                (v_g0, Allocation::Reg(gr0)),
                (v_g1, Allocation::Reg(gr1)),
                (v_g2, Allocation::Reg(gr2)),
                (v_i8, Allocation::Reg(gr0)),
                (v_i16, Allocation::Reg(gr1)),
                (v_i32, Allocation::Reg(gr2)),
                (v_ptr, Allocation::Reg(gr0)),
                (v_f0, Allocation::Reg(fr0)),
                (v_f1, Allocation::Reg(fr1)),
                (v_f2, Allocation::Reg(fr2)),
                (v_f32_0, Allocation::Reg(fr0)),
                (v_f32_1, Allocation::Reg(fr1)),
                (v_sg1, Allocation::Stack(s_g1)),
                (v_sg2, Allocation::Stack(s_g2)),
                (v_sg3, Allocation::Stack(s_g3)),
                (v_sf32, Allocation::Stack(s_f32)),
                (v_sf64, Allocation::Stack(s_f64)),
            ] {
                f.vreg_mut(v).assigned = Some(alloc);
            }

            let insts = vec![
                // Constants (including RISC-V lo >= 0x800 and large 64-bit)
                LirInstKind::ConstInt {
                    dst: v_g0,
                    value: 0x0000_0F00,
                },
                LirInstKind::ConstInt {
                    dst: v_g1,
                    value: 0x0001_0000,
                },
                LirInstKind::ConstInt {
                    dst: v_sg1,
                    value: 11,
                },
                LirInstKind::ConstInt {
                    dst: v_sg2,
                    value: 3,
                },
                LirInstKind::ConstFloat32 {
                    dst: v_sf32,
                    bits: 2.0_f32.to_bits(),
                },
                LirInstKind::ConstFloat64 {
                    dst: v_sf64,
                    bits: 3.0_f64.to_bits(),
                },
                // Spilled <-> reg & FPR moves (both F32 and F64, dst != src)
                LirInstKind::Move {
                    dst: v_f32_1,
                    src: v_f32_0,
                },
                LirInstKind::Move {
                    dst: v_f1,
                    src: v_f0,
                },
                LirInstKind::Move {
                    dst: v_sf32,
                    src: v_f32_0,
                },
                LirInstKind::Move {
                    dst: v_sf64,
                    src: v_f0,
                },
                LirInstKind::Move {
                    dst: v_f32_0,
                    src: v_sf32,
                },
                LirInstKind::Move {
                    dst: v_f0,
                    src: v_sf64,
                },
                LirInstKind::Move {
                    dst: v_sg3,
                    src: v_sg1,
                },
                LirInstKind::Move {
                    dst: v_g2,
                    src: v_sg3,
                },
                // PtrAddImm with offset 0
                LirInstKind::PtrAddImm {
                    dst: v_ptr,
                    base: v_ptr,
                    offset: 0,
                },
                // Spilled SRem/URem paths (hits AArch64 IP1 and x0-borrow paths + RISC-V T6 load_gpr >2047)
                LirInstKind::IntBin {
                    op: IntBinOp::SRem,
                    width: IntWidth::I64,
                    dst: v_sg3,
                    lhs: v_sg1,
                    rhs: v_g1,
                },
                LirInstKind::IntBin {
                    op: IntBinOp::SRem,
                    width: IntWidth::I64,
                    dst: v_sg3,
                    lhs: v_sg1,
                    rhs: v_sg2,
                },
                LirInstKind::IntBin {
                    op: IntBinOp::URem,
                    width: IntWidth::I64,
                    dst: v_g0,
                    lhs: v_g0,
                    rhs: v_g1,
                },
                LirInstKind::IntBin {
                    op: IntBinOp::SRem,
                    width: IntWidth::I64,
                    dst: v_g1,
                    lhs: v_g0,
                    rhs: v_g1,
                },
                // IntExtend/IntToFloat/FloatToInt/BitCast uncovered variants
                LirInstKind::IntExtend {
                    signed: true,
                    from: IntWidth::I16,
                    to: IntWidth::I64,
                    dst: v_g0,
                    src: v_i16,
                },
                LirInstKind::IntExtend {
                    signed: true,
                    from: IntWidth::I8,
                    to: IntWidth::I32,
                    dst: v_i32,
                    src: v_i8,
                },
                LirInstKind::IntToFloat {
                    signed: true,
                    from: IntWidth::I8,
                    to: LirFloatKind::F64,
                    dst: v_sf64,
                    src: v_i8,
                },
                LirInstKind::IntToFloat {
                    signed: false,
                    from: IntWidth::I8,
                    to: LirFloatKind::F64,
                    dst: v_f0,
                    src: v_i8,
                },
                LirInstKind::IntToFloat {
                    signed: true,
                    from: IntWidth::I16,
                    to: LirFloatKind::F32,
                    dst: v_sf32,
                    src: v_i16,
                },
                LirInstKind::IntToFloat {
                    signed: false,
                    from: IntWidth::I16,
                    to: LirFloatKind::F32,
                    dst: v_f32_0,
                    src: v_i16,
                },
                LirInstKind::IntToFloat {
                    signed: true,
                    from: IntWidth::I32,
                    to: LirFloatKind::F32,
                    dst: v_f32_0,
                    src: v_i32,
                },
                LirInstKind::FloatToInt {
                    signed: true,
                    from: LirFloatKind::F64,
                    to: IntWidth::I8,
                    dst: v_i8,
                    src: v_sf64,
                },
                LirInstKind::FloatToInt {
                    signed: false,
                    from: LirFloatKind::F64,
                    to: IntWidth::I16,
                    dst: v_i16,
                    src: v_f0,
                },
                LirInstKind::FloatToInt {
                    signed: false,
                    from: LirFloatKind::F64,
                    to: IntWidth::I64,
                    dst: v_g0,
                    src: v_f0,
                },
                LirInstKind::FloatToInt {
                    signed: true,
                    from: LirFloatKind::F32,
                    to: IntWidth::I32,
                    dst: v_i32,
                    src: v_f32_0,
                },
                LirInstKind::BitCast {
                    dst: v_ptr,
                    src: v_g0,
                },
                LirInstKind::BitCast {
                    dst: v_f1,
                    src: v_f0,
                },
                // AtomicLoad / AtomicStore / AtomicCmpXchg across B1, B2, B4
                LirInstKind::AtomicLoad {
                    dst: v_i8,
                    ptr: v_ptr,
                    size: MemSize::B1,
                    ordering: AtomicOrdering::Acquire,
                },
                LirInstKind::AtomicLoad {
                    dst: v_i16,
                    ptr: v_ptr,
                    size: MemSize::B2,
                    ordering: AtomicOrdering::Acquire,
                },
                LirInstKind::AtomicLoad {
                    dst: v_i32,
                    ptr: v_ptr,
                    size: MemSize::B4,
                    ordering: AtomicOrdering::Acquire,
                },
                LirInstKind::AtomicStore {
                    ptr: v_ptr,
                    val: v_i8,
                    size: MemSize::B1,
                    ordering: AtomicOrdering::Release,
                },
                LirInstKind::AtomicStore {
                    ptr: v_ptr,
                    val: v_i16,
                    size: MemSize::B2,
                    ordering: AtomicOrdering::Release,
                },
                LirInstKind::AtomicStore {
                    ptr: v_ptr,
                    val: v_i32,
                    size: MemSize::B4,
                    ordering: AtomicOrdering::Release,
                },
                LirInstKind::AtomicCmpXchg {
                    old_dst: v_i8,
                    ok_dst: v_i8,
                    ptr: v_ptr,
                    expected: v_i8,
                    desired: v_i8,
                    size: MemSize::B1,
                    success: AtomicOrdering::SeqCst,
                    failure: AtomicOrdering::Acquire,
                },
                LirInstKind::AtomicCmpXchg {
                    old_dst: v_i16,
                    ok_dst: v_i8,
                    ptr: v_ptr,
                    expected: v_i16,
                    desired: v_i16,
                    size: MemSize::B2,
                    success: AtomicOrdering::SeqCst,
                    failure: AtomicOrdering::Acquire,
                },
                LirInstKind::AtomicCmpXchg {
                    old_dst: v_i32,
                    ok_dst: v_i8,
                    ptr: v_ptr,
                    expected: v_i32,
                    desired: v_i32,
                    size: MemSize::B4,
                    success: AtomicOrdering::SeqCst,
                    failure: AtomicOrdering::Acquire,
                },
                // Call 1: 3-way GPR cycle + 3-way FPR cycle + stack GPR & FPR args + stack return
                LirInstKind::Call {
                    callee: LirCallee::Direct(h2_fid),
                    args: vec![
                        CallArg {
                            vreg: v_g1,
                            loc: AbiLocation::Reg(gr0),
                        },
                        CallArg {
                            vreg: v_g2,
                            loc: AbiLocation::Reg(gr1),
                        },
                        CallArg {
                            vreg: v_g0,
                            loc: AbiLocation::Reg(gr2),
                        },
                        CallArg {
                            vreg: v_f1,
                            loc: AbiLocation::Reg(fr0),
                        },
                        CallArg {
                            vreg: v_f2,
                            loc: AbiLocation::Reg(fr1),
                        },
                        CallArg {
                            vreg: v_f0,
                            loc: AbiLocation::Reg(fr2),
                        },
                        CallArg {
                            vreg: v_sg1,
                            loc: AbiLocation::Stack(0),
                        },
                        CallArg {
                            vreg: v_sf64,
                            loc: AbiLocation::Stack(8),
                        },
                    ],
                    rets: vec![
                        CallRet {
                            vreg: v_sf64,
                            loc: AbiLocation::Reg(f_ret),
                        },
                        CallRet {
                            vreg: v_sg3,
                            loc: AbiLocation::Stack(0),
                        },
                    ],
                    clobbers: vec![],
                },
                // Call 2: indirect call passing spilled GPR & FPR into reg ABI locs + self-matched arg (dst == src)
                LirInstKind::FuncAddr {
                    dst: v_ptr,
                    func: h1_fid,
                },
                LirInstKind::Call {
                    callee: LirCallee::Indirect(v_ptr),
                    args: vec![
                        CallArg {
                            vreg: v_sg1,
                            loc: AbiLocation::Reg(gr0),
                        },
                        CallArg {
                            vreg: v_g1,
                            loc: AbiLocation::Reg(gr1),
                        },
                        CallArg {
                            vreg: v_sf64,
                            loc: AbiLocation::Reg(fr0),
                        },
                        CallArg {
                            vreg: v_f1,
                            loc: AbiLocation::Reg(fr1),
                        },
                    ],
                    rets: vec![CallRet {
                        vreg: v_f32_0,
                        loc: AbiLocation::Reg(f_ret),
                    }],
                    clobbers: vec![],
                },
            ];

            for k in insts {
                f.append_inst(bb0, k, sp()).unwrap();
            }
            f.set_terminator(bb0, LirTerm::Jump(bb1));
            f.returns = vec![FuncRetSpec {
                ty: LirType::I64,
                loc: AbiLocation::Reg(g_ret),
            }];
            f.set_terminator(
                bb1,
                LirTerm::Return(vec![CallRet {
                    vreg: v_g0,
                    loc: AbiLocation::Reg(g_ret),
                }]),
            );
        }

        let elf = emit_elf_bytes(&m).unwrap();
        assert_eq!(
            stratum_elf::read(&elf).unwrap().kind(),
            ObjectKind::Relocatable
        );
    }

    // x86-64 specific REX / SIB / b==5 ModRM coverage
    let mut xm = LirModule::new(LirTarget::X86_64SysV);
    xm.set_stage(LirStage::Framed);
    let xn = xm.intern("x64_rex_sib").unwrap();
    let xfid = xm
        .add_func(LirFunction::new(xn, Linkage::External, sp()))
        .unwrap();
    {
        let f = xm.func_mut(xfid);
        let bb0 = f.add_block(None, sp()).unwrap();
        let bb1 = f.add_block(None, sp()).unwrap();
        let bb2 = f.add_block(None, sp()).unwrap();
        f.entry = Some(bb0);
        let rax_b = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let rdi_b = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let rcx_w = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let r8_w = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let rax_q = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let rax_p = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let r8_p = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let r12_p = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let r13_p = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        for (v, idx) in [
            (rax_b, 0),
            (rdi_b, 7),
            (rcx_w, 1),
            (r8_w, 8),
            (rax_q, 0),
            (rax_p, 0),
            (r8_p, 8),
            (r12_p, 12),
            (r13_p, 13),
        ] {
            f.vreg_mut(v).assigned = Some(Allocation::Reg(PhysReg::gpr(idx)));
        }
        for k in [
            // Store B1 across all 4 (src>=4, base>=8) combos
            LirInstKind::Store {
                addr: AddrMode::BaseOffset {
                    base: rax_p,
                    offset: 0,
                },
                val: rax_b,
                size: MemSize::B1,
                volatile: false,
            },
            LirInstKind::Store {
                addr: AddrMode::BaseOffset {
                    base: r8_p,
                    offset: 0,
                },
                val: rax_b,
                size: MemSize::B1,
                volatile: false,
            },
            LirInstKind::Store {
                addr: AddrMode::BaseOffset {
                    base: rax_p,
                    offset: 0,
                },
                val: rdi_b,
                size: MemSize::B1,
                volatile: false,
            },
            // emit_mask_width I8 with reg < 4 and reg >= 4
            LirInstKind::IntTrunc {
                from: IntWidth::I64,
                to: IntWidth::I8,
                dst: rax_b,
                src: rax_q,
            },
            LirInstKind::IntTrunc {
                from: IntWidth::I64,
                to: IntWidth::I8,
                dst: rdi_b,
                src: rax_q,
            },
            // emit_sext_reg & unsigned IntExtend I8 across is64/dst>=8/src>=4
            LirInstKind::IntExtend {
                signed: true,
                from: IntWidth::I8,
                to: IntWidth::I32,
                dst: rcx_w,
                src: rax_b,
            },
            LirInstKind::IntExtend {
                signed: true,
                from: IntWidth::I8,
                to: IntWidth::I32,
                dst: r8_w,
                src: rax_b,
            },
            LirInstKind::IntExtend {
                signed: true,
                from: IntWidth::I8,
                to: IntWidth::I32,
                dst: rcx_w,
                src: rdi_b,
            },
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I8,
                to: IntWidth::I32,
                dst: rcx_w,
                src: rax_b,
            },
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I8,
                to: IntWidth::I32,
                dst: r8_w,
                src: rax_b,
            },
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I8,
                to: IntWidth::I32,
                dst: rcx_w,
                src: rdi_b,
            },
            // Select with cond < 4 and cond >= 4
            LirInstKind::Select {
                dst: rax_q,
                cond: rax_b,
                then_val: rax_q,
                else_val: rax_q,
            },
            LirInstKind::Select {
                dst: rax_q,
                cond: rdi_b,
                then_val: rax_q,
                else_val: rax_q,
            },
            // ModRM SIB (r12, disp 0 / 8 / 300) and b==5 (r13, disp 0)
            LirInstKind::Load {
                dst: rax_q,
                addr: AddrMode::BaseOffset {
                    base: r12_p,
                    offset: 0,
                },
                size: MemSize::B8,
                volatile: false,
            },
            LirInstKind::Load {
                dst: rax_q,
                addr: AddrMode::BaseOffset {
                    base: r12_p,
                    offset: 8,
                },
                size: MemSize::B8,
                volatile: false,
            },
            LirInstKind::Load {
                dst: rax_q,
                addr: AddrMode::BaseOffset {
                    base: r12_p,
                    offset: 300,
                },
                size: MemSize::B8,
                volatile: false,
            },
            LirInstKind::Load {
                dst: rax_q,
                addr: AddrMode::BaseOffset {
                    base: r13_p,
                    offset: 0,
                },
                size: MemSize::B8,
                volatile: false,
            },
        ] {
            f.append_inst(bb0, k, sp()).unwrap();
        }
        // CondBranch with c < 4 and c >= 4
        f.set_terminator(
            bb0,
            LirTerm::CondBranch {
                cond: rax_b,
                then_bb: bb1,
                else_bb: bb2,
            },
        );
        f.set_terminator(
            bb1,
            LirTerm::CondBranch {
                cond: rdi_b,
                then_bb: bb2,
                else_bb: bb2,
            },
        );
        f.set_terminator(bb2, LirTerm::Return(vec![]));
        f.frame
            .finalize(LirTarget::X86_64SysV.stack_align())
            .unwrap();
    }
    let elf = emit_elf_bytes(&xm).unwrap();
    assert_eq!(
        stratum_elf::read(&elf).unwrap().kind(),
        ObjectKind::Relocatable
    );
}

#[cfg(any(
    all(target_os = "macos", target_arch = "aarch64"),
    all(target_os = "linux", target_arch = "aarch64")
))]
#[test]
#[expect(
    clippy::panic,
    clippy::too_many_lines,
    reason = "live AArch64 regression test for spilled i8/i16 Shl/LShr/AShr shift counts"
)]
fn aarch64_spilled_i8_and_i16_shifts_execute_matching_lir_interpreter() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::Command;

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    let host_target = LirTarget::Aarch64Darwin;
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    let host_target = LirTarget::Aarch64Linux;

    let mut m = LirModule::new(host_target);
    m.set_stage(LirStage::Framed);
    let main_n = m.intern("main").unwrap();
    let fid = m
        .add_func(LirFunction::new(main_n, Linkage::External, sp()))
        .unwrap();
    {
        let f = m.func_mut(fid);
        let slot_sh8_a = f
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
        let slot_sh8_b = f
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
        let slot_sh16_a = f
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
        let slot_sh16_b = f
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
        f.frame.finalize(16).unwrap();

        let sh8_1 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let sh8_9 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let sh16_2 = f.add_vreg(LirType::I16, RegRole::General).unwrap();
        let sh16_18 = f.add_vreg(LirType::I16, RegRole::General).unwrap();
        f.vreg_mut(sh8_1).assigned = Some(Allocation::Stack(slot_sh8_a));
        f.vreg_mut(sh8_9).assigned = Some(Allocation::Stack(slot_sh8_b));
        f.vreg_mut(sh16_2).assigned = Some(Allocation::Stack(slot_sh16_a));
        f.vreg_mut(sh16_18).assigned = Some(Allocation::Stack(slot_sh16_b));

        let lhs8_a = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let lhs8_b = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let lhs8_c = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let r8_shl = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let r8_logical_r = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let r8_arith_r = f.add_vreg(LirType::I8, RegRole::General).unwrap();

        let lhs16_a = f.add_vreg(LirType::I16, RegRole::General).unwrap();
        let lhs16_b = f.add_vreg(LirType::I16, RegRole::General).unwrap();
        let lhs16_c = f.add_vreg(LirType::I16, RegRole::General).unwrap();
        let r16_shl = f.add_vreg(LirType::I16, RegRole::General).unwrap();
        let r16_logical_r = f.add_vreg(LirType::I16, RegRole::General).unwrap();
        let r16_arith_r = f.add_vreg(LirType::I16, RegRole::General).unwrap();

        let acc = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let tmp = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let mask_v = f.add_vreg(LirType::I32, RegRole::General).unwrap();

        for (v, idx) in [
            (lhs8_a, 0),
            (lhs8_b, 1),
            (lhs8_c, 2),
            (r8_shl, 3),
            (r8_logical_r, 4),
            (r8_arith_r, 5),
            (lhs16_a, 6),
            (lhs16_b, 7),
            (lhs16_c, 8),
            (r16_shl, 9),
            (r16_logical_r, 10),
            (r16_arith_r, 11),
            (acc, 0),
            (tmp, 12),
            (mask_v, 13),
        ] {
            f.vreg_mut(v).assigned = Some(Allocation::Reg(PhysReg::gpr(idx)));
        }

        let rloc = host_target.assign_ret_location(RegClass::Gpr);
        f.returns = vec![FuncRetSpec {
            ty: LirType::I32,
            loc: rloc,
        }];

        let bb = f.add_block(None, sp()).unwrap();
        f.entry = Some(bb);
        for inst in [
            // Spilled shift counts: 1, 9 (= 1 mod 8), 2, 18 (= 2 mod 16).
            // Clobbering IP1 with 7/15 would produce completely different results on every shift.
            LirInstKind::ConstInt {
                dst: sh8_1,
                value: 1,
            },
            LirInstKind::ConstInt {
                dst: sh8_9,
                value: 9,
            },
            LirInstKind::ConstInt {
                dst: sh16_2,
                value: 2,
            },
            LirInstKind::ConstInt {
                dst: sh16_18,
                value: 18,
            },
            LirInstKind::ConstInt {
                dst: lhs8_a,
                value: 0x13,
            },
            LirInstKind::ConstInt {
                dst: lhs8_b,
                value: 0x84,
            },
            LirInstKind::ConstInt {
                dst: lhs8_c,
                value: 0x80,
            },
            LirInstKind::IntBin {
                op: IntBinOp::Shl,
                width: IntWidth::I8,
                dst: r8_shl,
                lhs: lhs8_a,
                rhs: sh8_1,
            },
            LirInstKind::IntBin {
                op: IntBinOp::LShr,
                width: IntWidth::I8,
                dst: r8_logical_r,
                lhs: lhs8_b,
                rhs: sh8_1,
            },
            LirInstKind::IntBin {
                op: IntBinOp::AShr,
                width: IntWidth::I8,
                dst: r8_arith_r,
                lhs: lhs8_c,
                rhs: sh8_9,
            },
            LirInstKind::ConstInt {
                dst: lhs16_a,
                value: 0x0103,
            },
            LirInstKind::ConstInt {
                dst: lhs16_b,
                value: 0x8004,
            },
            LirInstKind::ConstInt {
                dst: lhs16_c,
                value: 0x8000,
            },
            LirInstKind::IntBin {
                op: IntBinOp::Shl,
                width: IntWidth::I16,
                dst: r16_shl,
                lhs: lhs16_a,
                rhs: sh16_2,
            },
            LirInstKind::IntBin {
                op: IntBinOp::LShr,
                width: IntWidth::I16,
                dst: r16_logical_r,
                lhs: lhs16_b,
                rhs: sh16_2,
            },
            LirInstKind::IntBin {
                op: IntBinOp::AShr,
                width: IntWidth::I16,
                dst: r16_arith_r,
                lhs: lhs16_c,
                rhs: sh16_18,
            },
            // Combine all 6 shift results into an 8-bit exit status.
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I8,
                to: IntWidth::I32,
                dst: acc,
                src: r8_shl,
            },
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I8,
                to: IntWidth::I32,
                dst: tmp,
                src: r8_logical_r,
            },
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I32,
                dst: acc,
                lhs: acc,
                rhs: tmp,
            },
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I8,
                to: IntWidth::I32,
                dst: tmp,
                src: r8_arith_r,
            },
            LirInstKind::IntBin {
                op: IntBinOp::Xor,
                width: IntWidth::I32,
                dst: acc,
                lhs: acc,
                rhs: tmp,
            },
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I16,
                to: IntWidth::I32,
                dst: tmp,
                src: r16_shl,
            },
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I32,
                dst: acc,
                lhs: acc,
                rhs: tmp,
            },
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I16,
                to: IntWidth::I32,
                dst: tmp,
                src: r16_logical_r,
            },
            LirInstKind::IntBin {
                op: IntBinOp::Xor,
                width: IntWidth::I32,
                dst: acc,
                lhs: acc,
                rhs: tmp,
            },
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I16,
                to: IntWidth::I32,
                dst: tmp,
                src: r16_arith_r,
            },
            LirInstKind::ConstInt {
                dst: mask_v,
                value: 8,
            },
            LirInstKind::IntBin {
                op: IntBinOp::LShr,
                width: IntWidth::I32,
                dst: tmp,
                lhs: tmp,
                rhs: mask_v,
            },
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I32,
                dst: acc,
                lhs: acc,
                rhs: tmp,
            },
            LirInstKind::ConstInt {
                dst: mask_v,
                value: 0xff,
            },
            LirInstKind::IntBin {
                op: IntBinOp::And,
                width: IntWidth::I32,
                dst: acc,
                lhs: acc,
                rhs: mask_v,
            },
        ] {
            f.append_inst(bb, inst, sp()).unwrap();
        }
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: acc,
                loc: rloc,
            }]),
        );
    }

    let expected = match stratum_lir::interpret(&m, "main", &[]).unwrap() {
        stratum_lir::LirInterpResult::Return(vals) => match vals.first().copied().unwrap() {
            stratum_lir::LirVal::I32(v) => i32::try_from(v & 0xff).unwrap(),
            other => panic!("unexpected return: {other:?}"),
        },
        other => panic!("unexpected interp outcome: {other:?}"),
    };
    let expected_math = (((((0x26_u32 + 0x42) ^ 0xC0) + 0x040C) ^ 0x2001) + 0xE0) & 0xff;
    assert_eq!(expected, i32::try_from(expected_math).unwrap());

    let exe_bytes = emit_executable_bytes(&m, "main").unwrap();
    let bin_path = std::env::temp_dir().join(format!(
        "stratum-lir-a64-spilled-shifts-{}",
        std::process::id()
    ));
    fs::write(&bin_path, &exe_bytes).unwrap();
    let mut perms = fs::metadata(&bin_path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&bin_path, perms).unwrap();

    let status = Command::new(&bin_path).status().unwrap();
    fs::remove_file(&bin_path).unwrap();
    assert_eq!(
        status.code(),
        Some(expected),
        "AArch64 spilled i8/i16 shifts mismatched LirInterpreter"
    );
}

#[test]
#[expect(
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::too_many_lines,
    reason = "simulates emitted x86-64/x86-32 SSE2 FMin/FMax machine bytes across NaN and signed-zero pairs"
)]
fn x86_64_and_x86_32_fmin_fmax_handle_nan_and_signed_zero() {
    fn sim_x86_sse_fn(code: &[u8], is_64bit_mode: bool, a_bits: u64, b_bits: u64) -> u64 {
        let mut xmm = [0_u64; 16];
        xmm[0] = a_bits;
        xmm[1] = b_bits;
        let (mut zf, mut pf, mut cf) = (false, false, false);
        let mut pc = 0_usize;
        let mut steps = 0_usize;
        while pc < code.len() {
            steps += 1;
            assert!(steps < 64, "runaway loop in simulated x86 FMin/FMax");
            match code[pc] {
                0x55 | 0x5D | 0xC9 => pc += 1, // push/pop rbp/ebp, leave
                0xC3 => return xmm[0],         // ret
                0x48 if is_64bit_mode && code[pc + 1] == 0x89 => pc += 3, // mov rbp,rsp / mov rsp,rbp
                0x89 if !is_64bit_mode => pc += 2, // mov ebp,esp / mov esp,ebp
                0x7A | 0x74 | 0x72 | 0x77 | 0x7B | 0xEB => {
                    let op = code[pc];
                    let rel = code[pc + 1] as i8;
                    let taken = match op {
                        0x7A => pf,
                        0x74 => zf,
                        0x72 => cf,
                        0x77 => !cf && !zf,
                        0x7B => !pf,
                        _ => true, // 0xEB jmp
                    };
                    pc = if taken {
                        ((pc as isize) + 2 + isize::from(rel)) as usize
                    } else {
                        pc + 2
                    };
                }
                _ => {
                    let mut cur = pc;
                    let mut pfx = 0_u8;
                    if matches!(code[cur], 0x66 | 0xF2 | 0xF3) {
                        pfx = code[cur];
                        cur += 1;
                    }
                    let mut rex = 0_u8;
                    if is_64bit_mode && (0x40..=0x4F).contains(&code[cur]) {
                        rex = code[cur];
                        cur += 1;
                    }
                    assert_eq!(code[cur], 0x0F, "expected 0x0F SSE2 escape at pc={pc:#x}");
                    let opc = code[cur + 1];
                    let modrm = code[cur + 2];
                    assert_eq!(modrm >> 6, 3, "expected reg-reg ModRM at pc={pc:#x}");
                    let reg = usize::from(((modrm >> 3) & 7) | ((rex & 4) << 1));
                    let rm = usize::from((modrm & 7) | ((rex & 1) << 3));
                    match (pfx, opc) {
                        (0xF3, 0x10) => {
                            // movss reg, rm
                            xmm[reg] = (xmm[reg] & !0xffff_ffff) | (xmm[rm] & 0xffff_ffff);
                        }
                        (0xF2, 0x10) => {
                            // movsd reg, rm
                            xmm[reg] = xmm[rm];
                        }
                        (0x00, 0x2E) => {
                            // ucomiss reg, rm
                            let fa = f32::from_bits(xmm[reg] as u32);
                            let fb = f32::from_bits(xmm[rm] as u32);
                            if fa.is_nan() || fb.is_nan() {
                                (zf, pf, cf) = (true, true, true);
                            } else if fa < fb {
                                (zf, pf, cf) = (false, false, true);
                            } else if fa > fb {
                                (zf, pf, cf) = (false, false, false);
                            } else {
                                (zf, pf, cf) = (true, false, false);
                            }
                        }
                        (0x66, 0x2E) => {
                            // ucomisd reg, rm
                            let fa = f64::from_bits(xmm[reg]);
                            let fb = f64::from_bits(xmm[rm]);
                            if fa.is_nan() || fb.is_nan() {
                                (zf, pf, cf) = (true, true, true);
                            } else if fa < fb {
                                (zf, pf, cf) = (false, false, true);
                            } else if fa > fb {
                                (zf, pf, cf) = (false, false, false);
                            } else {
                                (zf, pf, cf) = (true, false, false);
                            }
                        }
                        (0x00 | 0x66, 0x56) => {
                            // orps / orpd
                            xmm[reg] |= xmm[rm];
                        }
                        (0x00 | 0x66, 0x54) => {
                            // andps / andpd
                            xmm[reg] &= xmm[rm];
                        }
                        other => panic!(
                            "unexpected SSE2 instruction prefix={:#04x} opc={:#04x} at pc={pc:#x}",
                            other.0, other.1
                        ),
                    }
                    pc = cur + 3;
                }
            }
        }
        panic!("simulated x86 function fell off end without ret");
    }

    fn expected_min_max_f32(op: FloatBinOp, a_bits: u32, b_bits: u32) -> u32 {
        let (a, b) = (f32::from_bits(a_bits), f32::from_bits(b_bits));
        if a.is_nan() {
            b_bits
        } else if b.is_nan() {
            a_bits
        } else if a == 0.0 && b == 0.0 {
            if op == FloatBinOp::FMin {
                a_bits | b_bits
            } else {
                a_bits & b_bits
            }
        } else if (a < b) == (op == FloatBinOp::FMin) {
            a_bits
        } else {
            b_bits
        }
    }

    fn expected_min_max_f64(op: FloatBinOp, a_bits: u64, b_bits: u64) -> u64 {
        let (a, b) = (f64::from_bits(a_bits), f64::from_bits(b_bits));
        if a.is_nan() {
            b_bits
        } else if b.is_nan() {
            a_bits
        } else if a == 0.0 && b == 0.0 {
            if op == FloatBinOp::FMin {
                a_bits | b_bits
            } else {
                a_bits & b_bits
            }
        } else if (a < b) == (op == FloatBinOp::FMin) {
            a_bits
        } else {
            b_bits
        }
    }

    let qnan32 = f32::NAN.to_bits();
    let qnan32_b = 0x7FC0_0042_u32;
    let neg0_32 = (-0.0_f32).to_bits();
    let pos0_32 = 0.0_f32.to_bits();
    let f32_pairs: &[(u32, u32)] = &[
        (qnan32, 2.5_f32.to_bits()),
        (2.5_f32.to_bits(), qnan32),
        (qnan32, neg0_32),
        (neg0_32, qnan32),
        (qnan32, qnan32_b),
        (neg0_32, pos0_32),
        (pos0_32, neg0_32),
        (neg0_32, neg0_32),
        (pos0_32, pos0_32),
        (3.5_f32.to_bits(), (-1.5_f32).to_bits()),
        ((-1.5_f32).to_bits(), 3.5_f32.to_bits()),
        (4.25_f32.to_bits(), 4.25_f32.to_bits()),
    ];

    let qnan64 = f64::NAN.to_bits();
    let qnan64_b = 0x7FF8_0000_0000_0042_u64;
    let neg0_64 = (-0.0_f64).to_bits();
    let pos0_64 = 0.0_f64.to_bits();
    let f64_pairs: &[(u64, u64)] = &[
        (qnan64, 2.5_f64.to_bits()),
        (2.5_f64.to_bits(), qnan64),
        (qnan64, neg0_64),
        (neg0_64, qnan64),
        (qnan64, qnan64_b),
        (neg0_64, pos0_64),
        (pos0_64, neg0_64),
        (neg0_64, neg0_64),
        (pos0_64, pos0_64),
        (3.5_f64.to_bits(), (-1.5_f64).to_bits()),
        ((-1.5_f64).to_bits(), 3.5_f64.to_bits()),
        (4.25_f64.to_bits(), 4.25_f64.to_bits()),
    ];

    for target in [
        LirTarget::X86_64SysV,
        LirTarget::X86_64Win64,
        LirTarget::X86Linux,
    ] {
        let is_64bit_mode = target != LirTarget::X86Linux;
        for kind in [LirFloatKind::F32, LirFloatKind::F64] {
            let ty = kind.to_lir_type();
            for op in [FloatBinOp::FMin, FloatBinOp::FMax] {
                let mut m = LirModule::new(target);
                m.set_stage(LirStage::Framed);
                let nm = m.intern("fminmax_fn").unwrap();
                let fid = m
                    .add_func(LirFunction::new(nm, Linkage::External, sp()))
                    .unwrap();
                {
                    let f = m.func_mut(fid);
                    let va = f.add_vreg(ty, RegRole::Arg(0)).unwrap();
                    let vb = f.add_vreg(ty, RegRole::Arg(1)).unwrap();
                    let vr = f.add_vreg(ty, RegRole::Ret(0)).unwrap();
                    f.vreg_mut(va).assigned = Some(Allocation::Reg(PhysReg::fpr(0)));
                    f.vreg_mut(vb).assigned = Some(Allocation::Reg(PhysReg::fpr(1)));
                    f.vreg_mut(vr).assigned = Some(Allocation::Reg(PhysReg::fpr(0)));
                    f.params = vec![
                        CallArg {
                            vreg: va,
                            loc: AbiLocation::Reg(PhysReg::fpr(0)),
                        },
                        CallArg {
                            vreg: vb,
                            loc: AbiLocation::Reg(PhysReg::fpr(1)),
                        },
                    ];
                    f.returns = vec![FuncRetSpec {
                        ty,
                        loc: AbiLocation::Reg(PhysReg::fpr(0)),
                    }];
                    let bb = f.add_block(None, sp()).unwrap();
                    f.entry = Some(bb);
                    f.append_inst(
                        bb,
                        LirInstKind::FloatBin {
                            op,
                            kind,
                            dst: vr,
                            lhs: va,
                            rhs: vb,
                        },
                        sp(),
                    )
                    .unwrap();
                    f.set_terminator(
                        bb,
                        LirTerm::Return(vec![CallRet {
                            vreg: vr,
                            loc: AbiLocation::Reg(PhysReg::fpr(0)),
                        }]),
                    );
                }

                // Disassembly through stratum_asm must succeed.
                let asm = lower_to_asm(&m).unwrap();
                assert_ne!(asm.dump(), "");

                let img = stratum_lir::emit_flat_image(&m, 0, 0x1000).unwrap();
                if kind == LirFloatKind::F32 {
                    for &(a, b) in f32_pairs {
                        let got =
                            sim_x86_sse_fn(&img.code, is_64bit_mode, u64::from(a), u64::from(b))
                                as u32;
                        let exp = expected_min_max_f32(op, a, b);
                        if f32::from_bits(exp).is_nan() {
                            assert!(
                                f32::from_bits(got).is_nan(),
                                "{target} {op:?} f32({a:#010x}, {b:#010x}) expected NaN, got {got:#010x}"
                            );
                        } else {
                            assert_eq!(
                                got, exp,
                                "{target} {op:?} f32({a:#010x}, {b:#010x}) mismatch"
                            );
                        }
                    }
                } else {
                    for &(a, b) in f64_pairs {
                        let got = sim_x86_sse_fn(&img.code, is_64bit_mode, a, b);
                        let exp = expected_min_max_f64(op, a, b);
                        if f64::from_bits(exp).is_nan() {
                            assert!(
                                f64::from_bits(got).is_nan(),
                                "{target} {op:?} f64({a:#018x}, {b:#018x}) expected NaN, got {got:#018x}"
                            );
                        } else {
                            assert_eq!(
                                got, exp,
                                "{target} {op:?} f64({a:#018x}, {b:#018x}) mismatch"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
#[expect(
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::too_many_lines,
    reason = "simulates emitted x86-32 SSE2 unsigned i32 -> f64/f32 machine bytes across odd values >= 2^31"
)]
fn x86_32_u32_to_f64_and_f32_exact_simulation() {
    fn sim_x86_32_utof(code: &[u8], input: u32) -> u64 {
        let mut gpr = [0_u32; 8];
        gpr[0] = input; // eax holds input vreg
        let mut xmm = [0_u64; 8];
        let mut sf = false;
        let mut pc = 0_usize;
        let mut steps = 0_usize;
        while pc < code.len() {
            steps += 1;
            assert!(steps < 64, "runaway loop in simulated x86-32 IntToFloat");
            match code[pc] {
                0x55 | 0x5D | 0xC9 => pc += 1, // push/pop ebp, leave
                0xC3 => return xmm[0],         // ret
                0x89 => {
                    // mov rm32, reg32
                    let m = code[pc + 1];
                    assert_eq!(m >> 6, 3, "expected reg-reg mov at pc={pc:#x}");
                    let reg = usize::from((m >> 3) & 7);
                    let rm = usize::from(m & 7);
                    gpr[rm] = gpr[reg];
                    pc += 2;
                }
                0x85 => {
                    // test rm32, reg32
                    let m = code[pc + 1];
                    let reg = usize::from((m >> 3) & 7);
                    let rm = usize::from(m & 7);
                    sf = ((gpr[rm] & gpr[reg]) & 0x8000_0000) != 0;
                    pc += 2;
                }
                0x79 | 0xEB => {
                    let op = code[pc];
                    let rel = code[pc + 1] as i8;
                    let taken = op == 0xEB || !sf;
                    pc = if taken {
                        ((pc as isize) + 2 + isize::from(rel)) as usize
                    } else {
                        pc + 2
                    };
                }
                0xB8..=0xBF => {
                    // mov reg32, imm32
                    let reg = usize::from(code[pc] - 0xB8);
                    let imm = u32::from_le_bytes([
                        code[pc + 1],
                        code[pc + 2],
                        code[pc + 3],
                        code[pc + 4],
                    ]);
                    gpr[reg] = imm;
                    pc += 5;
                }
                0xD1 => {
                    // shr rm32, 1 (/5)
                    let m = code[pc + 1];
                    assert_eq!((m >> 3) & 7, 5, "expected shr /5 at pc={pc:#x}");
                    let rm = usize::from(m & 7);
                    gpr[rm] >>= 1;
                    pc += 2;
                }
                0x83 => {
                    // and rm32, imm8 (/4)
                    let m = code[pc + 1];
                    assert_eq!((m >> 3) & 7, 4, "expected and /4 at pc={pc:#x}");
                    let rm = usize::from(m & 7);
                    gpr[rm] &= u32::from(code[pc + 2]);
                    pc += 3;
                }
                0x09 => {
                    // or rm32, reg32
                    let m = code[pc + 1];
                    let reg = usize::from((m >> 3) & 7);
                    let rm = usize::from(m & 7);
                    gpr[rm] |= gpr[reg];
                    pc += 2;
                }
                0x66 | 0xF2 | 0xF3 => {
                    let pfx = code[pc];
                    assert_eq!(code[pc + 1], 0x0F, "expected 0x0F escape at pc={pc:#x}");
                    let opc = code[pc + 2];
                    let m = code[pc + 3];
                    assert_eq!(m >> 6, 3, "expected reg-reg ModRM at pc={pc:#x}");
                    let reg = usize::from((m >> 3) & 7);
                    let rm = usize::from(m & 7);
                    match (pfx, opc) {
                        (0xF2, 0x2A) => {
                            // cvtsi2sd xmm, r32
                            xmm[reg] = f64::from(gpr[rm].cast_signed()).to_bits();
                            pc += 4;
                        }
                        (0xF3, 0x2A) => {
                            // cvtsi2ss xmm, r32
                            let bits = (gpr[rm].cast_signed() as f32).to_bits();
                            xmm[reg] = (xmm[reg] & !0xffff_ffff) | u64::from(bits);
                            pc += 4;
                        }
                        (0xF2, 0x58) => {
                            // addsd xmm, xmm
                            let res = f64::from_bits(xmm[reg]) + f64::from_bits(xmm[rm]);
                            xmm[reg] = res.to_bits();
                            pc += 4;
                        }
                        (0xF3, 0x58) => {
                            // addss xmm, xmm
                            let res =
                                f32::from_bits(xmm[reg] as u32) + f32::from_bits(xmm[rm] as u32);
                            xmm[reg] = (xmm[reg] & !0xffff_ffff) | u64::from(res.to_bits());
                            pc += 4;
                        }
                        (0x66, 0x6E) => {
                            // movd xmm, r32 (zero-extends to 128 bits)
                            xmm[reg] = u64::from(gpr[rm]);
                            pc += 4;
                        }
                        (0x66, 0x73) => {
                            // psllq xmm, imm8 (/6)
                            assert_eq!(reg, 6, "expected psllq /6 at pc={pc:#x}");
                            let sh = code[pc + 4];
                            xmm[rm] = if sh >= 64 { 0 } else { xmm[rm] << sh };
                            pc += 5;
                        }
                        other => panic!(
                            "unexpected SSE2 op prefix={:#04x} opc={:#04x} at pc={pc:#x}",
                            other.0, other.1
                        ),
                    }
                }
                other => panic!("unexpected x86-32 opcode {other:#04x} at pc={pc:#x}"),
            }
        }
        panic!("simulated x86-32 function fell off end without ret");
    }

    let test_vals: &[u32] = &[
        0,
        1,
        42,
        0x7FFF_FFFF,
        0x8000_0000,
        0x8000_0001,
        0x8000_0003,
        0x8000_0005,
        0xAAAA_AAAB,
        0xFFFF_FFFD,
        0xFFFF_FFFE,
        0xFFFF_FFFF,
    ];

    for target in [
        LirTarget::X86Linux,
        LirTarget::X86Windows,
        LirTarget::X86Darwin,
    ] {
        for to in [LirFloatKind::F64, LirFloatKind::F32] {
            let mut m = LirModule::new(target);
            m.set_stage(LirStage::Framed);
            let nm = m.intern("u32_to_fp").unwrap();
            let fid = m
                .add_func(LirFunction::new(nm, Linkage::External, sp()))
                .unwrap();
            {
                let f = m.func_mut(fid);
                let va = f.add_vreg(LirType::I32, RegRole::Arg(0)).unwrap();
                let vr = f.add_vreg(to.to_lir_type(), RegRole::Ret(0)).unwrap();
                f.vreg_mut(va).assigned = Some(Allocation::Reg(PhysReg::gpr(0))); // eax
                f.vreg_mut(vr).assigned = Some(Allocation::Reg(PhysReg::fpr(0))); // xmm0
                f.params = vec![CallArg {
                    vreg: va,
                    loc: AbiLocation::Reg(PhysReg::gpr(0)),
                }];
                f.returns = vec![FuncRetSpec {
                    ty: to.to_lir_type(),
                    loc: AbiLocation::Reg(PhysReg::fpr(0)),
                }];
                let bb = f.add_block(None, sp()).unwrap();
                f.entry = Some(bb);
                f.append_inst(
                    bb,
                    LirInstKind::IntToFloat {
                        signed: false,
                        from: IntWidth::I32,
                        to,
                        dst: vr,
                        src: va,
                    },
                    sp(),
                )
                .unwrap();
                f.set_terminator(
                    bb,
                    LirTerm::Return(vec![CallRet {
                        vreg: vr,
                        loc: AbiLocation::Reg(PhysReg::fpr(0)),
                    }]),
                );
            }

            let asm = lower_to_asm(&m).unwrap();
            assert_ne!(asm.dump(), "");

            let img = stratum_lir::emit_flat_image(&m, 0, 0x1000).unwrap();
            for &x in test_vals {
                let got = sim_x86_32_utof(&img.code, x);
                let interp_res =
                    stratum_lir::interpret(&m, "u32_to_fp", &[stratum_lir::LirVal::I32(x)])
                        .unwrap();
                if to == LirFloatKind::F64 {
                    let expected = f64::from(x).to_bits();
                    assert_eq!(
                        got,
                        expected,
                        "{target} u32->f64 mismatch for x={x:#010x}: got {} ({got:#018x}), expected {} ({expected:#018x})",
                        f64::from_bits(got),
                        f64::from_bits(expected)
                    );
                    assert_eq!(
                        interp_res,
                        stratum_lir::LirInterpResult::Return(vec![stratum_lir::LirVal::F64(
                            expected
                        )])
                    );
                } else {
                    let expected = (x as f32).to_bits();
                    assert_eq!(
                        got as u32, expected,
                        "{target} u32->f32 mismatch for x={x:#010x}"
                    );
                    assert_eq!(
                        interp_res,
                        stratum_lir::LirInterpResult::Return(vec![stratum_lir::LirVal::F32(
                            expected
                        )])
                    );
                }
            }
        }
    }
}

#[test]
fn arm32_unaligned_fpr_spill_reload_folds_offset_into_r9() {
    for (ty, slot_size, expected_sz_bit) in [
        (LirType::F32, 4_u32, 0_u32),
        (LirType::F64, 8_u32, 0x100_u32),
    ] {
        let mut m = LirModule::new(LirTarget::ArmLinux);
        m.set_stage(LirStage::Framed);
        let nm = m.intern("unaligned_fpr_spill").unwrap();
        let fid = m
            .add_func(LirFunction::new(nm, Linkage::External, sp()))
            .unwrap();
        {
            let f = m.func_mut(fid);
            // Unaligned fp_offset = -5 lies inside -255..=255 but is NOT 4-byte aligned, so both
            // VSTR (Spill) and VLDR (Reload) must pre-fold [fp - 5] into r9 with imm8 == 0.
            let slot = f
                .frame
                .add_slot(FrameSlot {
                    name: None,
                    size: slot_size,
                    align: 1,
                    fp_offset: Some(-5),
                    role: FrameSlotRole::Spill,
                    span: sp(),
                })
                .unwrap();
            f.frame.total_size = 16;

            let va = f.add_vreg(ty, RegRole::Arg(0)).unwrap();
            let vr = f.add_vreg(ty, RegRole::Ret(0)).unwrap();
            f.vreg_mut(va).assigned = Some(Allocation::Reg(PhysReg::fpr(0)));
            f.vreg_mut(vr).assigned = Some(Allocation::Reg(PhysReg::fpr(0)));
            f.params = vec![CallArg {
                vreg: va,
                loc: AbiLocation::Reg(PhysReg::fpr(0)),
            }];
            f.returns = vec![FuncRetSpec {
                ty,
                loc: AbiLocation::Reg(PhysReg::fpr(0)),
            }];
            let bb = f.add_block(None, sp()).unwrap();
            f.entry = Some(bb);
            f.append_inst(bb, LirInstKind::Spill { slot, src: va }, sp())
                .unwrap();
            f.append_inst(bb, LirInstKind::Reload { dst: vr, slot }, sp())
                .unwrap();
            f.set_terminator(
                bb,
                LirTerm::Return(vec![CallRet {
                    vreg: vr,
                    loc: AbiLocation::Reg(PhysReg::fpr(0)),
                }]),
            );
        }

        let asm = lower_to_asm(&m).unwrap();
        assert_ne!(asm.dump(), "");

        let img = stratum_lir::emit_flat_image(&m, 0, 0x1000).unwrap();
        assert_eq!(img.code.len() % 4, 0);
        let words: Vec<u32> = img
            .code
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_le_bytes(*c))
            .collect();

        // Exact encodings for `sub r9, fp(r11), #5` followed by `vstr`/`vldr d0/s0, [r9, #0]`.
        let sub_r9_fp_5 = 0xE24B_9005_u32;
        let vstr_r9_0 = 0xED89_0A00_u32 | expected_sz_bit;
        let vldr_r9_0 = 0xED99_0A00_u32 | expected_sz_bit;
        assert!(
            words.windows(2).any(|w| w == [sub_r9_fp_5, vstr_r9_0]),
            "expected `sub r9, fp, #5; vstr ..., [r9, #0]` for {ty}, got {words:#010x?}"
        );
        assert!(
            words.windows(2).any(|w| w == [sub_r9_fp_5, vldr_r9_0]),
            "expected `sub r9, fp, #5; vldr ..., [r9, #0]` for {ty}, got {words:#010x?}"
        );
        // Ensure no truncated `vstr/vldr [fp, #-4]` (imm8 = 1, U = 0, Rn = 11) was emitted.
        let truncated_vstr = 0xED0B_0A01_u32 | expected_sz_bit;
        assert!(
            !words.contains(&truncated_vstr),
            "must not emit truncated unaligned VSTR [fp, #-4] for {ty}"
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies F32/F64 AtomicLoad/AtomicStore/AtomicCmpXchg across all 6 dedicated ISA selectors (register-allocated and spilled) plus 32-bit F64 rejection"
)]
fn dedicated_targets_float_atomics_reg_spilled_and_32bit_f64_rejection() {
    let build_float_atomic_module = |target: LirTarget, ty: LirType, spilled: bool| -> LirModule {
        let size = if ty == LirType::F64 {
            MemSize::B8
        } else {
            MemSize::B4
        };
        let mut m = LirModule::new(target);
        m.set_stage(LirStage::Framed);
        let nm = m.intern("fatomic").unwrap();
        let fid = m
            .add_func(LirFunction::new(nm, Linkage::External, sp()))
            .unwrap();
        {
            let f = m.func_mut(fid);
            let slot_mem = f
                .frame
                .add_slot(FrameSlot {
                    name: None,
                    size: 8,
                    align: 8,
                    fp_offset: Some(-8),
                    role: FrameSlotRole::Local,
                    span: sp(),
                })
                .unwrap();
            // Place spill slots past both AArch64's +-255 and RISC-V's +-2047 immediate ranges
            // so large-offset FPR spill/reload scratch handling is also exercised.
            let slot_val = f
                .frame
                .add_slot(FrameSlot {
                    name: None,
                    size: 8,
                    align: 8,
                    fp_offset: Some(-2200),
                    role: FrameSlotRole::Spill,
                    span: sp(),
                })
                .unwrap();
            let slot_exp = f
                .frame
                .add_slot(FrameSlot {
                    name: None,
                    size: 8,
                    align: 8,
                    fp_offset: Some(-2208),
                    role: FrameSlotRole::Spill,
                    span: sp(),
                })
                .unwrap();
            let slot_des = f
                .frame
                .add_slot(FrameSlot {
                    name: None,
                    size: 8,
                    align: 8,
                    fp_offset: Some(-2216),
                    role: FrameSlotRole::Spill,
                    span: sp(),
                })
                .unwrap();
            let slot_old = f
                .frame
                .add_slot(FrameSlot {
                    name: None,
                    size: 8,
                    align: 8,
                    fp_offset: Some(-2224),
                    role: FrameSlotRole::Spill,
                    span: sp(),
                })
                .unwrap();
            let slot_ok = f
                .frame
                .add_slot(FrameSlot {
                    name: None,
                    size: 8,
                    align: 8,
                    fp_offset: Some(-2232),
                    role: FrameSlotRole::Spill,
                    span: sp(),
                })
                .unwrap();
            f.frame.total_size = 2240;

            let gprs = target.allocatable_gprs();
            let fprs = target.allocatable_fprs();
            let ptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
            let v_val = f.add_vreg(ty, RegRole::General).unwrap();
            let v_loaded = f.add_vreg(ty, RegRole::General).unwrap();
            let v_exp = f.add_vreg(ty, RegRole::General).unwrap();
            let v_des = f.add_vreg(ty, RegRole::General).unwrap();
            let v_old = f.add_vreg(ty, RegRole::General).unwrap();
            let v_ok = f.add_vreg(LirType::I8, RegRole::General).unwrap();

            f.vreg_mut(ptr).assigned = Some(Allocation::Reg(*gprs.first().unwrap()));
            if spilled {
                f.vreg_mut(v_val).assigned = Some(Allocation::Stack(slot_val));
                f.vreg_mut(v_loaded).assigned = Some(Allocation::Stack(slot_val));
                f.vreg_mut(v_exp).assigned = Some(Allocation::Stack(slot_exp));
                f.vreg_mut(v_des).assigned = Some(Allocation::Stack(slot_des));
                f.vreg_mut(v_old).assigned = Some(Allocation::Stack(slot_old));
                f.vreg_mut(v_ok).assigned = Some(Allocation::Stack(slot_ok));
            } else {
                f.vreg_mut(v_val).assigned = Some(Allocation::Reg(*fprs.first().unwrap()));
                f.vreg_mut(v_loaded).assigned = Some(Allocation::Reg(*fprs.get(1).unwrap()));
                f.vreg_mut(v_exp).assigned = Some(Allocation::Reg(*fprs.get(2).unwrap()));
                f.vreg_mut(v_des).assigned = Some(Allocation::Reg(*fprs.get(3).unwrap()));
                f.vreg_mut(v_old).assigned = Some(Allocation::Reg(*fprs.get(1).unwrap()));
                f.vreg_mut(v_ok).assigned = Some(Allocation::Reg(*gprs.get(1).unwrap()));
            }

            let bb = f.add_block(None, sp()).unwrap();
            f.entry = Some(bb);
            f.append_inst(
                bb,
                LirInstKind::FrameAddr {
                    dst: ptr,
                    slot: slot_mem,
                },
                sp(),
            )
            .unwrap();
            let const_inst = |dst, bits: u64| {
                if ty == LirType::F64 {
                    LirInstKind::ConstFloat64 { dst, bits }
                } else {
                    LirInstKind::ConstFloat32 {
                        dst,
                        bits: u32::try_from(bits).unwrap(),
                    }
                }
            };
            let b_init = if ty == LirType::F64 {
                1.5_f64.to_bits()
            } else {
                u64::from(1.5_f32.to_bits())
            };
            let b_des = if ty == LirType::F64 {
                2.5_f64.to_bits()
            } else {
                u64::from(2.5_f32.to_bits())
            };
            f.append_inst(bb, const_inst(v_val, b_init), sp()).unwrap();
            f.append_inst(bb, const_inst(v_exp, b_init), sp()).unwrap();
            f.append_inst(bb, const_inst(v_des, b_des), sp()).unwrap();
            f.append_inst(
                bb,
                LirInstKind::AtomicStore {
                    ptr,
                    val: v_val,
                    size,
                    ordering: AtomicOrdering::SeqCst,
                },
                sp(),
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::AtomicLoad {
                    dst: v_loaded,
                    ptr,
                    size,
                    ordering: AtomicOrdering::SeqCst,
                },
                sp(),
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::AtomicCmpXchg {
                    old_dst: v_old,
                    ok_dst: v_ok,
                    ptr,
                    expected: v_exp,
                    desired: v_des,
                    size,
                    success: AtomicOrdering::SeqCst,
                    failure: AtomicOrdering::Acquire,
                },
                sp(),
            )
            .unwrap();
            f.set_terminator(bb, LirTerm::Return(vec![]));
        }
        m
    };

    // 1. 64-bit dedicated targets support both F32 and F64 atomics (reg-allocated & spilled).
    for target in [
        LirTarget::X86_64SysV,
        LirTarget::X86_64Win64,
        LirTarget::Aarch64Darwin,
        LirTarget::Aarch64Linux,
        LirTarget::Riscv64Linux,
    ] {
        for ty in [LirType::F32, LirType::F64] {
            for spilled in [false, true] {
                let m = build_float_atomic_module(target, ty, spilled);
                let asm = lower_to_asm(&m).unwrap();
                assert_ne!(asm.dump(), "");
                let elf = emit_elf_bytes(&m).unwrap();
                assert_eq!(
                    stratum_elf::read(&elf).unwrap().kind(),
                    ObjectKind::Relocatable
                );
            }
        }
    }

    // 2. 32-bit dedicated targets support F32 atomics (reg-allocated & spilled) and reject F64
    //    atomics cleanly with Error::Unsupported rather than truncating to 32-bit or RV64 ops.
    for target in [
        LirTarget::X86Linux,
        LirTarget::ArmLinux,
        LirTarget::Riscv32Linux,
    ] {
        for spilled in [false, true] {
            let m = build_float_atomic_module(target, LirType::F32, spilled);
            let asm = lower_to_asm(&m).unwrap();
            assert_ne!(asm.dump(), "");
            let elf = emit_elf_bytes(&m).unwrap();
            assert_eq!(
                stratum_elf::read(&elf).unwrap().kind(),
                ObjectKind::Relocatable
            );
        }

        for op_kind in 0_u8..3 {
            let mut m = LirModule::new(target);
            let nm = m.intern("f64_atomic").unwrap();
            let fid = m
                .add_func(LirFunction::new(nm, Linkage::External, sp()))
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
                        role: FrameSlotRole::Local,
                        span: sp(),
                    })
                    .unwrap();
                let ptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
                let v0 = f.add_vreg(LirType::F64, RegRole::General).unwrap();
                let v1 = f.add_vreg(LirType::F64, RegRole::General).unwrap();
                let ok = f.add_vreg(LirType::I8, RegRole::General).unwrap();
                let bb = f.add_block(None, sp()).unwrap();
                f.entry = Some(bb);
                f.append_inst(bb, LirInstKind::FrameAddr { dst: ptr, slot }, sp())
                    .unwrap();
                f.append_inst(
                    bb,
                    LirInstKind::ConstFloat64 {
                        dst: v0,
                        bits: 1.0_f64.to_bits(),
                    },
                    sp(),
                )
                .unwrap();
                match op_kind {
                    0 => {
                        f.append_inst(
                            bb,
                            LirInstKind::AtomicLoad {
                                dst: v1,
                                ptr,
                                size: MemSize::B8,
                                ordering: AtomicOrdering::SeqCst,
                            },
                            sp(),
                        )
                        .unwrap();
                    }
                    1 => {
                        f.append_inst(
                            bb,
                            LirInstKind::AtomicStore {
                                ptr,
                                val: v0,
                                size: MemSize::B8,
                                ordering: AtomicOrdering::SeqCst,
                            },
                            sp(),
                        )
                        .unwrap();
                    }
                    _ => {
                        f.append_inst(
                            bb,
                            LirInstKind::AtomicCmpXchg {
                                old_dst: v1,
                                ok_dst: ok,
                                ptr,
                                expected: v0,
                                desired: v0,
                                size: MemSize::B8,
                                success: AtomicOrdering::SeqCst,
                                failure: AtomicOrdering::Acquire,
                            },
                            sp(),
                        )
                        .unwrap();
                    }
                }
                f.set_terminator(bb, LirTerm::Return(vec![]));
            }
            compile_lir(&mut m).unwrap();
            assert!(
                matches!(lower_to_asm(&m), Err(stratum_lir::Error::Unsupported(_))),
                "{target} must reject 8-byte F64 atomic op {op_kind}"
            );
        }
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "executes live F32/F64 atomic load/store/cmpxchg (register-allocated and spilled, including -0.0/+0.0 and NaN bit-pattern CAS) on Aarch64Darwin and wasmtime"
)]
fn live_execution_atomic_float_and_double_on_aarch64_and_wasmtime() {
    use std::fs;
    use std::process::Command;

    let build_live_module = |target: LirTarget, force_spill_all: bool| -> LirModule {
        let mut m = LirModule::new(target);
        let nm = m.intern("main").unwrap();
        let mut f = LirFunction::new(nm, Linkage::External, sp());
        let ret_reg = *target.gpr_ret_regs().first().unwrap();
        f.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(ret_reg),
        });
        let slot_f32 = f
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 8,
                align: 8,
                fp_offset: None,
                role: FrameSlotRole::Local,
                span: sp(),
            })
            .unwrap();
        let slot_f64 = f
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 8,
                align: 8,
                fp_offset: None,
                role: FrameSlotRole::Local,
                span: sp(),
            })
            .unwrap();
        let bb = f.add_block(None, sp()).unwrap();
        f.entry = Some(bb);

        let p32 = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let p64 = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::FrameAddr {
                dst: p32,
                slot: slot_f32,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::FrameAddr {
                dst: p64,
                slot: slot_f64,
            },
            sp(),
        )
        .unwrap();

        // Accumulate pass bits into `score` (expected: 0x3F = 63).
        let score = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: score,
                value: 0,
            },
            sp(),
        )
        .unwrap();

        // Helper closure: score |= ((cond_i8 as i32) << bit)
        let add_check = |f: &mut LirFunction, cond_i8, bit: u64| {
            let ext = f.add_vreg(LirType::I32, RegRole::General).unwrap();
            let sh = f.add_vreg(LirType::I32, RegRole::General).unwrap();
            let shifted = f.add_vreg(LirType::I32, RegRole::General).unwrap();
            f.append_inst(
                bb,
                LirInstKind::IntExtend {
                    signed: false,
                    from: IntWidth::I8,
                    to: IntWidth::I32,
                    dst: ext,
                    src: cond_i8,
                },
                sp(),
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::ConstInt {
                    dst: sh,
                    value: bit,
                },
                sp(),
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::IntBin {
                    op: IntBinOp::Shl,
                    width: IntWidth::I32,
                    dst: shifted,
                    lhs: ext,
                    rhs: sh,
                },
                sp(),
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::IntBin {
                    op: IntBinOp::Or,
                    width: IntWidth::I32,
                    dst: score,
                    lhs: score,
                    rhs: shifted,
                },
                sp(),
            )
            .unwrap();
        };

        // --- F32 atomics ---
        // Bit 0: AtomicStore(-0.0f) + AtomicLoad -> bit pattern == 0x8000_0000
        let f32_neg0 = f.add_vreg(LirType::F32, RegRole::General).unwrap();
        let f32_pos0 = f.add_vreg(LirType::F32, RegRole::General).unwrap();
        let f32_nan = f.add_vreg(LirType::F32, RegRole::General).unwrap();
        let f32_two = f.add_vreg(LirType::F32, RegRole::General).unwrap();
        let f32_ld = f.add_vreg(LirType::F32, RegRole::General).unwrap();
        let f32_old1 = f.add_vreg(LirType::F32, RegRole::General).unwrap();
        let f32_old2 = f.add_vreg(LirType::F32, RegRole::General).unwrap();
        let f32_old3 = f.add_vreg(LirType::F32, RegRole::General).unwrap();
        let ok1 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let ok2 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let ok3 = f.add_vreg(LirType::I8, RegRole::General).unwrap();

        let neg0_32 = (-0.0_f32).to_bits();
        let pos0_32 = 0.0_f32.to_bits();
        let nan_32 = 0x7FC0_1234_u32;
        let two_32 = 2.0_f32.to_bits();

        f.append_inst(
            bb,
            LirInstKind::ConstFloat32 {
                dst: f32_neg0,
                bits: neg0_32,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstFloat32 {
                dst: f32_pos0,
                bits: pos0_32,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstFloat32 {
                dst: f32_nan,
                bits: nan_32,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstFloat32 {
                dst: f32_two,
                bits: two_32,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::AtomicStore {
                ptr: p32,
                val: f32_neg0,
                size: MemSize::B4,
                ordering: AtomicOrdering::SeqCst,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::AtomicLoad {
                dst: f32_ld,
                ptr: p32,
                size: MemSize::B4,
                ordering: AtomicOrdering::SeqCst,
            },
            sp(),
        )
        .unwrap();
        let ld32_bits = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let exp_neg0_32 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let c0 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::BitCast {
                dst: ld32_bits,
                src: f32_ld,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: exp_neg0_32,
                value: u64::from(neg0_32),
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntCmp {
                pred: IntPred::Eq,
                width: IntWidth::I32,
                dst: c0,
                lhs: ld32_bits,
                rhs: exp_neg0_32,
            },
            sp(),
        )
        .unwrap();
        add_check(&mut f, c0, 0);

        // Bit 1: CAS(-0.0f expecting +0.0f -> NaN) MUST FAIL (ok1 == 0, old1 == -0.0f)
        f.append_inst(
            bb,
            LirInstKind::AtomicCmpXchg {
                old_dst: f32_old1,
                ok_dst: ok1,
                ptr: p32,
                expected: f32_pos0,
                desired: f32_nan,
                size: MemSize::B4,
                success: AtomicOrdering::SeqCst,
                failure: AtomicOrdering::Acquire,
            },
            sp(),
        )
        .unwrap();
        let old1_bits = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let c1_old = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let zero8 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let c1_ok = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let c1 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::BitCast {
                dst: old1_bits,
                src: f32_old1,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntCmp {
                pred: IntPred::Eq,
                width: IntWidth::I32,
                dst: c1_old,
                lhs: old1_bits,
                rhs: exp_neg0_32,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: zero8,
                value: 0,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntCmp {
                pred: IntPred::Eq,
                width: IntWidth::I8,
                dst: c1_ok,
                lhs: ok1,
                rhs: zero8,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::And,
                width: IntWidth::I8,
                dst: c1,
                lhs: c1_old,
                rhs: c1_ok,
            },
            sp(),
        )
        .unwrap();
        add_check(&mut f, c1, 1);

        // Bit 2: CAS(-0.0f expecting -0.0f -> NaN) succeeds; then CAS(NaN expecting NaN -> 2.0f) succeeds!
        f.append_inst(
            bb,
            LirInstKind::AtomicCmpXchg {
                old_dst: f32_old2,
                ok_dst: ok2,
                ptr: p32,
                expected: f32_neg0,
                desired: f32_nan,
                size: MemSize::B4,
                success: AtomicOrdering::SeqCst,
                failure: AtomicOrdering::Acquire,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::AtomicCmpXchg {
                old_dst: f32_old3,
                ok_dst: ok3,
                ptr: p32,
                expected: f32_nan,
                desired: f32_two,
                size: MemSize::B4,
                success: AtomicOrdering::SeqCst,
                failure: AtomicOrdering::Acquire,
            },
            sp(),
        )
        .unwrap();
        let old3_bits = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let exp_nan_32 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let c2_old = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let c2_ok = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let c2 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::BitCast {
                dst: old3_bits,
                src: f32_old3,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: exp_nan_32,
                value: u64::from(nan_32),
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntCmp {
                pred: IntPred::Eq,
                width: IntWidth::I32,
                dst: c2_old,
                lhs: old3_bits,
                rhs: exp_nan_32,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::And,
                width: IntWidth::I8,
                dst: c2_ok,
                lhs: ok2,
                rhs: ok3,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::And,
                width: IntWidth::I8,
                dst: c2,
                lhs: c2_old,
                rhs: c2_ok,
            },
            sp(),
        )
        .unwrap();
        add_check(&mut f, c2, 2);

        // --- F64 atomics ---
        let f64_neg0 = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        let f64_pos0 = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        let f64_nan = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        let f64_pi = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        let f64_ld = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        let f64_old1 = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        let f64_old2 = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        let f64_old3 = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        let ok4 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let ok5 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let ok6 = f.add_vreg(LirType::I8, RegRole::General).unwrap();

        let neg0_64 = (-0.0_f64).to_bits();
        let pos0_64 = 0.0_f64.to_bits();
        let nan_64 = 0x7FF8_0000_DEAD_BEEF_u64;
        let pi_64 = 3.25_f64.to_bits();

        f.append_inst(
            bb,
            LirInstKind::ConstFloat64 {
                dst: f64_neg0,
                bits: neg0_64,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstFloat64 {
                dst: f64_pos0,
                bits: pos0_64,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstFloat64 {
                dst: f64_nan,
                bits: nan_64,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstFloat64 {
                dst: f64_pi,
                bits: pi_64,
            },
            sp(),
        )
        .unwrap();

        // Bit 3: AtomicStore(-0.0) + AtomicLoad == -0.0 bit pattern
        f.append_inst(
            bb,
            LirInstKind::AtomicStore {
                ptr: p64,
                val: f64_neg0,
                size: MemSize::B8,
                ordering: AtomicOrdering::SeqCst,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::AtomicLoad {
                dst: f64_ld,
                ptr: p64,
                size: MemSize::B8,
                ordering: AtomicOrdering::SeqCst,
            },
            sp(),
        )
        .unwrap();
        let ld64_bits = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let exp_neg0_64 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let c3 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::BitCast {
                dst: ld64_bits,
                src: f64_ld,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: exp_neg0_64,
                value: neg0_64,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntCmp {
                pred: IntPred::Eq,
                width: IntWidth::I64,
                dst: c3,
                lhs: ld64_bits,
                rhs: exp_neg0_64,
            },
            sp(),
        )
        .unwrap();
        add_check(&mut f, c3, 3);

        // Bit 4: CAS(-0.0 expecting +0.0 -> NaN) fails (ok4 == 0, old1 == -0.0)
        f.append_inst(
            bb,
            LirInstKind::AtomicCmpXchg {
                old_dst: f64_old1,
                ok_dst: ok4,
                ptr: p64,
                expected: f64_pos0,
                desired: f64_nan,
                size: MemSize::B8,
                success: AtomicOrdering::SeqCst,
                failure: AtomicOrdering::Acquire,
            },
            sp(),
        )
        .unwrap();
        let old4_bits = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let c4_old = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let c4_ok = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let c4 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::BitCast {
                dst: old4_bits,
                src: f64_old1,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntCmp {
                pred: IntPred::Eq,
                width: IntWidth::I64,
                dst: c4_old,
                lhs: old4_bits,
                rhs: exp_neg0_64,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntCmp {
                pred: IntPred::Eq,
                width: IntWidth::I8,
                dst: c4_ok,
                lhs: ok4,
                rhs: zero8,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::And,
                width: IntWidth::I8,
                dst: c4,
                lhs: c4_old,
                rhs: c4_ok,
            },
            sp(),
        )
        .unwrap();
        add_check(&mut f, c4, 4);

        // Bit 5: CAS(-0.0 -> NaN) succeeds; CAS(NaN -> 3.25) succeeds; final AtomicLoad == 3.25
        f.append_inst(
            bb,
            LirInstKind::AtomicCmpXchg {
                old_dst: f64_old2,
                ok_dst: ok5,
                ptr: p64,
                expected: f64_neg0,
                desired: f64_nan,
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
                old_dst: f64_old3,
                ok_dst: ok6,
                ptr: p64,
                expected: f64_nan,
                desired: f64_pi,
                size: MemSize::B8,
                success: AtomicOrdering::SeqCst,
                failure: AtomicOrdering::Acquire,
            },
            sp(),
        )
        .unwrap();
        let f64_final = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::AtomicLoad {
                dst: f64_final,
                ptr: p64,
                size: MemSize::B8,
                ordering: AtomicOrdering::SeqCst,
            },
            sp(),
        )
        .unwrap();
        let fin64_bits = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let exp_pi_64 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let c5_fin = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let c5_ok = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let c5 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::BitCast {
                dst: fin64_bits,
                src: f64_final,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: exp_pi_64,
                value: pi_64,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntCmp {
                pred: IntPred::Eq,
                width: IntWidth::I64,
                dst: c5_fin,
                lhs: fin64_bits,
                rhs: exp_pi_64,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::And,
                width: IntWidth::I8,
                dst: c5_ok,
                lhs: ok5,
                rhs: ok6,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::And,
                width: IntWidth::I8,
                dst: c5,
                lhs: c5_fin,
                rhs: c5_ok,
            },
            sp(),
        )
        .unwrap();
        add_check(&mut f, c5, 5);

        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: score,
                loc: AbiLocation::Reg(ret_reg),
            }]),
        );
        let fid = m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();

        if force_spill_all {
            // Re-assign every FPR vreg to a fresh stack spill slot so live execution also verifies
            // the spilled-FPR paths in AtomicLoad/AtomicStore/AtomicCmpXchg.
            let func = m.func_mut(fid);
            // Place spill slots past AArch64's signed 9-bit immediate range (-256..=255) so
            // live hardware execution exercises both spilled FPRs and large-offset scratch paths.
            let mut next_off = -i32::try_from(func.frame.total_size.max(304)).unwrap();
            let fpr_vregs: Vec<_> = func
                .vregs
                .iter()
                .filter(|(_, vd)| vd.class == RegClass::Fpr)
                .map(|(v, _)| v)
                .collect();
            for v in fpr_vregs {
                next_off -= 8;
                let s = func
                    .frame
                    .add_slot(FrameSlot {
                        name: None,
                        size: 8,
                        align: 8,
                        fp_offset: Some(next_off),
                        role: FrameSlotRole::Spill,
                        span: sp(),
                    })
                    .unwrap();
                func.vreg_mut(v).assigned = Some(Allocation::Stack(s));
            }
            let raw_sz = u32::try_from(-next_off).unwrap();
            func.frame.total_size = (raw_sz + 15) & !15;
        }

        m
    };

    // 1. Live execution on Apple Silicon host (both reg-allocated and all-FPR-spilled!).
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        use std::os::unix::fs::PermissionsExt as _;

        let pid = std::process::id();
        for (tag, force_spill) in [("reg", false), ("spill", true)] {
            let m = build_live_module(LirTarget::Aarch64Darwin, force_spill);
            assert_eq!(
                stratum_lir::interpret(&m, "main", &[]).unwrap(),
                stratum_lir::LirInterpResult::Return(vec![stratum_lir::LirVal::I32(0x3F)])
            );
            let exe = emit_executable_bytes(&m, "main").unwrap();
            let path = std::env::temp_dir().join(format!("stratum-lir-fatomic-{tag}-{pid}"));
            fs::write(&path, &exe).unwrap();
            let mut perms = fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&path, perms).unwrap();
            let status = Command::new(&path).status().unwrap();
            fs::remove_file(&path).unwrap();
            assert_eq!(
                status.code(),
                Some(0x3F),
                "Aarch64Darwin live float atomic test ({tag}) failed"
            );
        }
    }

    // 2. Live execution on Wasm32 via wasmtime (plus Wasm64 binary/ASM validation).
    {
        let m32 = build_live_module(LirTarget::Wasm32, false);
        assert_eq!(
            stratum_lir::interpret(&m32, "main", &[]).unwrap(),
            stratum_lir::LirInterpResult::Return(vec![stratum_lir::LirVal::I32(0x3F)])
        );
        let wasm32 = stratum_lir::emit_native_object_bytes(&m32).unwrap();
        assert_ne!(lower_to_asm(&m32).unwrap().dump(), "");

        let wt_candidates = ["/Users/brianheineman/.wasmtime/bin/wasmtime", "wasmtime"];
        if let Some(wt) = wt_candidates.into_iter().find(|p| {
            Command::new(p)
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
        }) {
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("stratum-lir-fatomic-{pid}.wasm"));
            fs::write(&path, &wasm32).unwrap();
            let out = Command::new(wt)
                .arg("run")
                .arg("--invoke")
                .arg("main")
                .arg(&path)
                .output()
                .unwrap();
            fs::remove_file(&path).unwrap();
            assert!(
                out.status.success(),
                "wasmtime float atomic failed: {out:?}"
            );
            let val: i32 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
            assert_eq!(val, 0x3F, "wasmtime float atomic score mismatch");
        }

        let m64 = build_live_module(LirTarget::Wasm64, false);
        let wasm64 = stratum_lir::emit_native_object_bytes(&m64).unwrap();
        assert!(wasm64.starts_with(b"\0asm"));
        assert_ne!(lower_to_asm(&m64).unwrap().dump(), "");
    }
}

/// R-1 regression: `lower_to_asm` on `Aarch64BeLinux` (`aarch64_be`) decodes little-endian A64
/// instruction words with real A64 mnemonics while preserving big-endian target metadata and
/// little-endian `.text` instruction bytes.
#[test]
fn aarch64_be_lower_to_asm_decodes_little_endian_a64_instructions() {
    let mir = c_to_mir(
        "long add_vals(long a, long b) { return a + b; }\n\
         int main(void) { return (int)add_vals(19, 23); }\n",
        LirTarget::Aarch64BeLinux,
    );
    let mut lir = MirLirBridge::new(LirTarget::Aarch64BeLinux)
        .lower_from_mir(&mir)
        .unwrap();
    compile_lir(&mut lir).unwrap();

    let asm = lower_to_asm(&lir).unwrap();
    assert_eq!(
        asm.target().spec,
        Some(stratum_oir::TargetSpec::aarch64_be()),
        "AsmModule target spec must stay big-endian aarch64_be"
    );

    let mut mnemonics = Vec::new();
    let mut encodings = Vec::new();
    for (_, sec) in asm.sections() {
        if asm.resolve(sec.name).unwrap() == ".text" {
            for &item_id in &sec.items {
                if let stratum_asm::AsmItem::Instruction(insn) = asm.item(item_id) {
                    let mnem = asm.resolve(insn.mnemonic).unwrap().to_string();
                    let bytes = insn.encoding.as_ref().unwrap().bytes.clone();
                    mnemonics.push(mnem);
                    encodings.push(bytes);
                }
            }
        }
    }

    assert!(
        !mnemonics.is_empty(),
        "expected decoded A64 instructions in .text"
    );
    assert!(
        mnemonics.iter().any(|m| m == "stp"),
        "expected decoded `stp` prologue mnemonic, got: {mnemonics:?}"
    );
    assert!(
        mnemonics.iter().any(|m| m == "ret"),
        "expected decoded `ret` epilogue mnemonic, got: {mnemonics:?}"
    );
    assert!(
        !mnemonics.iter().any(|m| m == "insn"),
        "A64 instructions must not fall back to byte-swapped raw `insn`, got: {mnemonics:?}"
    );

    // Verify exact little-endian A64 words are preserved on the decoded instructions.
    assert!(
        encodings
            .iter()
            .any(|b| b.as_slice() == 0xA9BF_7BFD_u32.to_le_bytes().as_slice()),
        "expected LE `stp x29, x30, [sp, #-16]!` bytes"
    );
    assert!(
        encodings
            .iter()
            .any(|b| b.as_slice() == 0xD65F_03C0_u32.to_le_bytes().as_slice()),
        "expected LE `ret` bytes"
    );

    // Verify ELF emission stays big-endian (ELFDATA2MSB) with little-endian `.text` bytes.
    let elf = emit_elf_bytes(&lir).unwrap();
    assert_eq!(elf.get(5).copied(), Some(2), "ELF must be ELFDATA2MSB");
    let obj = emit_object(&lir, BinaryFormat::Elf).unwrap();
    let text_sec = obj
        .sections()
        .find(|(_, s)| obj.resolve(s.name).ok() == Some(".text"))
        .map(|(_, s)| s)
        .unwrap();
    assert!(
        text_sec
            .data
            .as_chunks::<4>()
            .0
            .iter()
            .any(|w| *w == 0xD65F_03C0_u32.to_le_bytes()),
        "ELF .text must contain little-endian A64 `ret`"
    );
}
