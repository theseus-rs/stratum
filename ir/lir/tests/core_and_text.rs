//! Core model, target ABI, verifier, and canonical text dump/parse round-trip tests.

use stratum_diagnostics::{FileId, Span};
use stratum_lir::{
    AbiLocation, AddrMode, Allocation, CallArg, CallRet, Error, FloatBinOp, FloatPred, FloatUnOp,
    FrameSlot, FrameSlotId, FrameSlotRole, FuncRetSpec, IntBinOp, IntPred, IntUnOp, IntWidth,
    LirBlockId, LirCallee, LirDataItem, LirDebugLocation, LirDebugScope, LirDebugVar, LirFloatKind,
    LirFunction, LirGlobal, LirInstKind, LirModule, LirSection, LirStage, LirSymbolRef, LirTarget,
    LirTerm, LirType, LirVal, MemSize, PhysReg, RegClass, RegRole, VReg, parse_module,
    verify_function, verify_module,
};
use stratum_mir::{AtomicOrdering, AtomicRmwOp, DataLayout, Linkage};
use stratum_oir::BinaryFormat;

fn sp(start: u32, end: u32) -> Span {
    Span::new(FileId::from_raw(0), start, end)
}

#[test]
fn target_profiles_ab_locations_and_register_names() {
    assert_eq!(LirTarget::ALL.len(), 103);
    assert_eq!(LirTarget::from_name("x86_64"), Some(LirTarget::X86_64SysV));
    assert_eq!(LirTarget::from_name("win64"), Some(LirTarget::X86_64Win64));
    assert_eq!(
        LirTarget::from_name("aarch64"),
        Some(LirTarget::Aarch64Linux)
    );
    assert_eq!(
        LirTarget::from_name("arm64-macos"),
        Some(LirTarget::Aarch64Darwin)
    );
    assert_eq!(
        LirTarget::from_name("riscv64"),
        Some(LirTarget::Riscv64Linux)
    );
    assert_eq!(LirTarget::from_name("unknown-triple"), None);

    for &t in LirTarget::ALL {
        assert_eq!(LirTarget::from_name(t.name()), Some(t));
        assert_eq!(t.to_string(), t.name());
        assert!(t.stack_align() >= 1 && t.stack_align().is_power_of_two());
        assert!(t.is_valid_phys_reg(t.frame_ptr_reg()));
        assert!(t.is_valid_phys_reg(t.stack_ptr_reg()));
        assert!(!t.is_valid_phys_reg(PhysReg::gpr(99)));
        assert_eq!(t.reg_name(PhysReg::gpr(99)), None);
        assert_eq!(t.parse_reg_name("not_a_reg"), None);
        for &r in t.allocatable_gprs() {
            assert!(t.is_valid_phys_reg(r));
            let rn = t.reg_name(r).unwrap();
            assert_eq!(t.parse_reg_name(rn), Some(r));
        }
        for &r in t.allocatable_fprs() {
            assert!(t.is_valid_phys_reg(r));
            let rn = t.reg_name(r).unwrap();
            assert_eq!(t.parse_reg_name(rn), Some(r));
        }
        for &r in t.callee_saved_regs() {
            assert!(t.is_callee_saved(r));
        }
        assert_ne!(t.caller_saved_clobbers(), Vec::<PhysReg>::new());
        let g_scr = t.scratch_regs(RegClass::Gpr);
        let f_scr = t.scratch_regs(RegClass::Fpr);
        assert_ne!(g_scr[0], g_scr[1]);
        assert_ne!(f_scr[0], f_scr[1]);

        // Exercise register + stack overflow arguments for both GPR and FPR.
        let classes = [
            RegClass::Gpr,
            RegClass::Fpr,
            RegClass::Gpr,
            RegClass::Fpr,
            RegClass::Gpr,
            RegClass::Gpr,
            RegClass::Gpr,
            RegClass::Gpr,
            RegClass::Gpr,
            RegClass::Gpr,
            RegClass::Gpr,
            RegClass::Fpr,
            RegClass::Fpr,
            RegClass::Fpr,
            RegClass::Fpr,
            RegClass::Fpr,
            RegClass::Fpr,
            RegClass::Fpr,
            RegClass::Fpr,
        ];
        let locs = t.assign_arg_locations(&classes);
        assert_eq!(locs.len(), classes.len());
        assert!(locs.iter().any(|l| matches!(l, AbiLocation::Stack(_))));
        assert!(matches!(
            t.assign_ret_location(RegClass::Gpr),
            AbiLocation::Reg(r) if r.class == RegClass::Gpr
        ));
        assert!(matches!(
            t.assign_ret_location(RegClass::Fpr),
            AbiLocation::Reg(r) if r.class == RegClass::Fpr
        ));
    }

    assert_eq!(LirTarget::X86_64Win64.data_layout(), DataLayout::llp64());
    assert_eq!(LirTarget::X86_64Win64.call_shadow_bytes(), 32);
    assert!(LirTarget::X86_64Win64.positional_arg_regs());
    assert_eq!(LirTarget::X86_64Win64.default_format(), BinaryFormat::Pe);
    assert_eq!(LirTarget::Aarch64Darwin.symbol_prefix(), "_");
    assert_eq!(
        LirTarget::Aarch64Darwin.default_format(),
        BinaryFormat::MachO
    );
    assert_eq!(LirTarget::X86_64SysV.default_format(), BinaryFormat::Elf);
    assert_eq!(LirTarget::Riscv64Linux.symbol_prefix(), "");
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exhaustively exercises every enum spelling and error display conversion"
)]
fn enum_spellings_and_scalar_helpers_round_trip() {
    for rc in [RegClass::Gpr, RegClass::Fpr] {
        assert_eq!(RegClass::from_name(rc.name()), Some(rc));
        assert_eq!(rc.to_string(), rc.name());
    }
    assert_eq!(RegClass::from_name("bad"), None);

    for st in [LirStage::Virtual, LirStage::Allocated, LirStage::Framed] {
        assert_eq!(LirStage::from_name(st.name()), Some(st));
    }
    assert_eq!(LirStage::from_name("bad"), None);

    for sec in [
        LirSection::RoData,
        LirSection::Data,
        LirSection::Bss,
        LirSection::TData,
        LirSection::TBss,
    ] {
        assert_eq!(LirSection::from_name(sec.name()), Some(sec));
    }
    assert_eq!(LirSection::from_name("bad"), None);

    for role in [
        FrameSlotRole::Local,
        FrameSlotRole::Spill,
        FrameSlotRole::IncomingArg,
        FrameSlotRole::OutgoingArg,
        FrameSlotRole::CalleeSave,
    ] {
        assert_eq!(FrameSlotRole::from_name(role.name()), Some(role));
    }
    assert_eq!(FrameSlotRole::from_name("bad"), None);

    for w in [IntWidth::I8, IntWidth::I16, IntWidth::I32, IntWidth::I64] {
        assert_eq!(IntWidth::from_name(w.name()), Some(w));
        assert_eq!(w.to_string(), w.name());
        assert_eq!(w.bytes() * 8, w.bits());
        assert_eq!(w.to_lir_type().as_int_width(), Some(w));
        assert_eq!(w.sext(w.mask()), -1);
    }
    assert_eq!(IntWidth::from_name("i128"), None);

    for sz in [MemSize::B1, MemSize::B2, MemSize::B4, MemSize::B8] {
        assert_eq!(MemSize::from_name(sz.name()), Some(sz));
        assert!(sz.bytes() >= 1);
    }
    assert_eq!(MemSize::from_name("b16"), None);

    for fk in [LirFloatKind::F32, LirFloatKind::F64] {
        assert_eq!(LirFloatKind::from_name(fk.name()), Some(fk));
        assert_eq!(fk.to_string(), fk.name());
        assert_eq!(fk.to_lir_type().as_float_kind(), Some(fk));
    }
    assert_eq!(LirFloatKind::from_name("f128"), None);

    for ty in [
        LirType::I8,
        LirType::I16,
        LirType::I32,
        LirType::I64,
        LirType::Ptr,
        LirType::F32,
        LirType::F64,
    ] {
        assert_eq!(LirType::from_name(ty.name()), Some(ty));
        assert_eq!(ty.to_string(), ty.name());
        assert_eq!(u32::from(ty.mem_size().bytes()), ty.byte_size());
        let val = LirVal::from_bits(ty, 0x1234_5678);
        assert_eq!(LirVal::from_bits(ty, val.to_bits()), val);
    }
    assert_eq!(LirType::from_name("void"), None);
    assert_eq!(LirType::Ptr.as_int_width(), Some(IntWidth::I64));
    assert_eq!(LirType::F64.as_int_width(), None);
    assert_eq!(LirType::Ptr.as_float_kind(), None);

    for op in [
        IntBinOp::Add,
        IntBinOp::Sub,
        IntBinOp::Mul,
        IntBinOp::UDiv,
        IntBinOp::SDiv,
        IntBinOp::URem,
        IntBinOp::SRem,
        IntBinOp::And,
        IntBinOp::Or,
        IntBinOp::Xor,
        IntBinOp::Shl,
        IntBinOp::LShr,
        IntBinOp::AShr,
    ] {
        assert_eq!(IntBinOp::from_name(op.name()), Some(op));
    }
    assert_eq!(IntBinOp::from_name("nope"), None);

    for op in [
        IntUnOp::Neg,
        IntUnOp::Not,
        IntUnOp::Clz,
        IntUnOp::Ctz,
        IntUnOp::Popcnt,
        IntUnOp::Bswap,
        IntUnOp::BitReverse,
    ] {
        assert_eq!(IntUnOp::from_name(op.name()), Some(op));
    }
    assert_eq!(IntUnOp::from_name("nope"), None);

    for op in [
        FloatBinOp::FAdd,
        FloatBinOp::FSub,
        FloatBinOp::FMul,
        FloatBinOp::FDiv,
        FloatBinOp::FMin,
        FloatBinOp::FMax,
    ] {
        assert_eq!(FloatBinOp::from_name(op.name()), Some(op));
    }
    assert_eq!(FloatBinOp::from_name("nope"), None);

    for op in [FloatUnOp::FNeg, FloatUnOp::FAbs, FloatUnOp::FSqrt] {
        assert_eq!(FloatUnOp::from_name(op.name()), Some(op));
    }
    assert_eq!(FloatUnOp::from_name("nope"), None);

    for p in [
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
        assert_eq!(IntPred::from_name(p.name()), Some(p));
    }
    assert_eq!(IntPred::from_name("nope"), None);

    for p in [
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
        assert_eq!(FloatPred::from_name(p.name()), Some(p));
    }
    assert_eq!(FloatPred::from_name("nope"), None);

    // Exercise Error Display & From impls.
    let errs = [
        Error::from(stratum_arena::Error::ArenaFull),
        Error::from(stratum_mir::Error::Verify("m".to_string())),
        Error::from(stratum_asm::Error::from(stratum_arena::Error::ArenaFull)),
        Error::from(stratum_oir::Error::Unsupported("o")),
        Error::Verify("v".to_string()),
        Error::Parse {
            line: 3,
            message: "p".to_string(),
        },
        Error::Bridge("b".to_string()),
        Error::RegAlloc("r".to_string()),
        Error::Codegen("c".to_string()),
        Error::Interp("i".to_string()),
        Error::Unsupported("u"),
    ];
    for e in errs {
        assert_ne!(e.to_string(), "");
    }
}

/// Builds a rich module containing every LIR instruction, terminator, global item, and debug
/// metadata record to exercise canonical `dump` / `dump_compact` / `parse_module` round-tripping.
#[expect(
    clippy::too_many_lines,
    clippy::unwrap_used,
    reason = "test helper constructing a kitchen-sink LIR module containing every instruction, terminator, and debug record"
)]
fn build_kitchen_sink_module() -> LirModule {
    let mut m = LirModule::new(LirTarget::X86_64SysV);
    m.set_stage(LirStage::Framed);

    let g_ext_n = m.intern("ext_glob").unwrap();
    let _g_ext = m
        .add_global(LirGlobal {
            name: g_ext_n,
            linkage: Linkage::External,
            section: LirSection::Data,
            size: 8,
            align: 8,
            items: None,
            span: sp(1, 5),
        })
        .unwrap();

    let g_ro_n = m.intern("ro_data").unwrap();
    let g_ro = m
        .add_global(LirGlobal {
            name: g_ro_n,
            linkage: Linkage::Internal,
            section: LirSection::RoData,
            size: 16,
            align: 8,
            items: Some(vec![
                LirDataItem::Bytes(vec![0xde, 0xad, 0xbe, 0xef]),
                LirDataItem::Zero(4),
                LirDataItem::Bytes(vec![1, 2, 3, 4, 5, 6, 7, 8]),
            ]),
            span: sp(6, 10),
        })
        .unwrap();

    let ext_fn_n = m.intern("ext_printf").unwrap();
    let mut ext_fn = LirFunction::new(ext_fn_n, Linkage::External, sp(11, 15));
    let p_fmt = ext_fn
        .add_vreg(LirType::Ptr, RegRole::Fixed(PhysReg::gpr(7)))
        .unwrap();
    ext_fn.params.push(CallArg {
        vreg: p_fmt,
        loc: AbiLocation::Reg(PhysReg::gpr(7)),
    });
    ext_fn.variadic = true;
    ext_fn.returns.push(FuncRetSpec {
        ty: LirType::I32,
        loc: AbiLocation::Reg(PhysReg::gpr(0)),
    });
    let ext_fid = m.add_func(ext_fn).unwrap();

    let g_rel_n = m.intern("rel_table").unwrap();
    let _g_rel = m
        .add_global(LirGlobal {
            name: g_rel_n,
            linkage: Linkage::Weak,
            section: LirSection::Data,
            size: 16,
            align: 8,
            items: Some(vec![
                LirDataItem::Reloc {
                    target: LirSymbolRef::Global(g_ro),
                    addend: 4,
                    width: 8,
                },
                LirDataItem::Reloc {
                    target: LirSymbolRef::Func(ext_fid),
                    addend: 0,
                    width: 8,
                },
            ]),
            span: sp(16, 20),
        })
        .unwrap();

    let fn_n = m.intern("kitchen").unwrap();
    let slot_n = m.intern("loc\"\\\n\r\t").unwrap();
    let bb0_n = m.intern("entry").unwrap();
    let fid = m
        .add_func(LirFunction::new(fn_n, Linkage::External, sp(21, 90)))
        .unwrap();

    let (slot0, slot_spill, int64_r, flt64_r, ptr_r);
    {
        let f = m.func_mut(fid);
        f.frame.total_size = 32;
        f.frame.outgoing_arg_size = 16;
        f.frame.has_dynamic_alloca = true;
        f.frame.has_calls = true;
        f.frame.saved_regs = vec![PhysReg::gpr(3)];

        slot0 = f
            .frame
            .add_slot(FrameSlot {
                name: Some(slot_n),
                size: 16,
                align: 8,
                fp_offset: Some(-16),
                role: FrameSlotRole::Local,
                span: sp(22, 24),
            })
            .unwrap();
        slot_spill = f
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 8,
                align: 8,
                fp_offset: Some(-24),
                role: FrameSlotRole::Spill,
                span: sp(25, 26),
            })
            .unwrap();

        let p0 = f
            .add_vreg(LirType::I64, RegRole::Fixed(PhysReg::gpr(7)))
            .unwrap();
        let p1 = f.add_vreg(LirType::F64, RegRole::Arg(1)).unwrap();
        let p_stk = f.add_vreg(LirType::I32, RegRole::Arg(2)).unwrap();
        f.vreg_mut(p0).assigned = Some(Allocation::Reg(PhysReg::gpr(7)));
        f.vreg_mut(p1).assigned = Some(Allocation::Reg(PhysReg::fpr(0)));
        f.vreg_mut(p_stk).assigned = Some(Allocation::Stack(slot_spill));
        f.params = vec![
            CallArg {
                vreg: p0,
                loc: AbiLocation::Reg(PhysReg::gpr(7)),
            },
            CallArg {
                vreg: p1,
                loc: AbiLocation::Reg(PhysReg::fpr(0)),
            },
            CallArg {
                vreg: p_stk,
                loc: AbiLocation::Stack(16),
            },
        ];
        f.returns = vec![FuncRetSpec {
            ty: LirType::I64,
            loc: AbiLocation::Reg(PhysReg::gpr(0)),
        }];

        let byte_r = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let word_r = f.add_vreg(LirType::I32, RegRole::Ret(0)).unwrap();
        int64_r = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        ptr_r = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let flt32_r = f.add_vreg(LirType::F32, RegRole::General).unwrap();
        flt64_r = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        for (v, alloc) in [
            (byte_r, Allocation::Reg(PhysReg::gpr(0))),
            (word_r, Allocation::Reg(PhysReg::gpr(0))),
            (int64_r, Allocation::Reg(PhysReg::gpr(3))),
            (ptr_r, Allocation::Reg(PhysReg::gpr(6))),
            (flt32_r, Allocation::Reg(PhysReg::fpr(1))),
            (flt64_r, Allocation::Reg(PhysReg::fpr(2))),
        ] {
            f.vreg_mut(v).assigned = Some(alloc);
        }

        let bb0 = f.add_block(Some(bb0_n), sp(30, 31)).unwrap();
        let bb1 = f.add_block(None, sp(32, 33)).unwrap();
        let bb2 = f.add_block(None, sp(34, 35)).unwrap();
        let bb3 = f.add_block(None, sp(36, 37)).unwrap();
        let bb4 = f.add_block(None, sp(38, 39)).unwrap();
        let bb5 = f.add_block(None, sp(40, 41)).unwrap();
        f.entry = Some(bb0);

        let all_insts = vec![
            LirInstKind::ConstInt {
                dst: int64_r,
                value: 42,
            },
            LirInstKind::ConstFloat32 {
                dst: flt32_r,
                bits: 1.5_f32.to_bits(),
            },
            LirInstKind::ConstFloat64 {
                dst: flt64_r,
                bits: 2.5_f64.to_bits(),
            },
            LirInstKind::FrameAddr {
                dst: ptr_r,
                slot: slot0,
            },
            LirInstKind::GlobalAddr {
                dst: ptr_r,
                global: g_ro,
            },
            LirInstKind::FuncAddr {
                dst: ptr_r,
                func: ext_fid,
            },
            LirInstKind::Move {
                dst: int64_r,
                src: p0,
            },
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I64,
                dst: int64_r,
                lhs: p0,
                rhs: int64_r,
            },
            LirInstKind::IntUnary {
                op: IntUnOp::Neg,
                width: IntWidth::I64,
                dst: int64_r,
                src: int64_r,
            },
            LirInstKind::FloatBin {
                op: FloatBinOp::FAdd,
                kind: LirFloatKind::F64,
                dst: flt64_r,
                lhs: p1,
                rhs: flt64_r,
            },
            LirInstKind::FloatUnary {
                op: FloatUnOp::FAbs,
                kind: LirFloatKind::F64,
                dst: flt64_r,
                src: flt64_r,
            },
            LirInstKind::IntCmp {
                pred: IntPred::SLt,
                width: IntWidth::I64,
                dst: byte_r,
                lhs: p0,
                rhs: int64_r,
            },
            LirInstKind::FloatCmp {
                pred: FloatPred::OLt,
                kind: LirFloatKind::F64,
                dst: byte_r,
                lhs: p1,
                rhs: flt64_r,
            },
            LirInstKind::Select {
                dst: int64_r,
                cond: byte_r,
                then_val: p0,
                else_val: int64_r,
            },
            LirInstKind::IntExtend {
                signed: true,
                from: IntWidth::I8,
                to: IntWidth::I64,
                dst: int64_r,
                src: byte_r,
            },
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I8,
                to: IntWidth::I32,
                dst: word_r,
                src: byte_r,
            },
            LirInstKind::IntTrunc {
                from: IntWidth::I64,
                to: IntWidth::I32,
                dst: word_r,
                src: int64_r,
            },
            LirInstKind::FloatCast {
                from: LirFloatKind::F32,
                to: LirFloatKind::F64,
                dst: flt64_r,
                src: flt32_r,
            },
            LirInstKind::IntToFloat {
                signed: true,
                from: IntWidth::I64,
                to: LirFloatKind::F64,
                dst: flt64_r,
                src: int64_r,
            },
            LirInstKind::IntToFloat {
                signed: false,
                from: IntWidth::I32,
                to: LirFloatKind::F32,
                dst: flt32_r,
                src: word_r,
            },
            LirInstKind::FloatToInt {
                signed: true,
                from: LirFloatKind::F64,
                to: IntWidth::I64,
                dst: int64_r,
                src: flt64_r,
            },
            LirInstKind::FloatToInt {
                signed: false,
                from: LirFloatKind::F32,
                to: IntWidth::I32,
                dst: word_r,
                src: flt32_r,
            },
            LirInstKind::BitCast {
                dst: int64_r,
                src: flt64_r,
            },
            LirInstKind::PtrAdd {
                dst: ptr_r,
                base: ptr_r,
                offset: int64_r,
            },
            LirInstKind::PtrAddImm {
                dst: ptr_r,
                base: ptr_r,
                offset: -8,
            },
            LirInstKind::Load {
                dst: int64_r,
                addr: AddrMode::BaseOffset {
                    base: ptr_r,
                    offset: 8,
                },
                size: MemSize::B8,
                volatile: false,
            },
            LirInstKind::Load {
                dst: int64_r,
                addr: AddrMode::FrameOffset {
                    slot: slot0,
                    offset: 0,
                },
                size: MemSize::B8,
                volatile: true,
            },
            LirInstKind::Store {
                addr: AddrMode::GlobalOffset {
                    global: g_ro,
                    offset: 0,
                },
                val: int64_r,
                size: MemSize::B8,
                volatile: true,
            },
            LirInstKind::MemCopy {
                dst: ptr_r,
                src: ptr_r,
                len: int64_r,
                volatile: false,
            },
            LirInstKind::MemMove {
                dst: ptr_r,
                src: ptr_r,
                len: int64_r,
                volatile: true,
            },
            LirInstKind::MemSet {
                dst: ptr_r,
                byte: byte_r,
                len: int64_r,
                volatile: false,
            },
            LirInstKind::DynAlloca {
                dst: ptr_r,
                bytes: int64_r,
                align: 16,
            },
            LirInstKind::StackSave { dst: ptr_r },
            LirInstKind::StackRestore { ptr: ptr_r },
            LirInstKind::AtomicLoad {
                dst: int64_r,
                ptr: ptr_r,
                size: MemSize::B8,
                ordering: AtomicOrdering::Acquire,
            },
            LirInstKind::AtomicStore {
                ptr: ptr_r,
                val: int64_r,
                size: MemSize::B8,
                ordering: AtomicOrdering::Release,
            },
            LirInstKind::AtomicRmw {
                op: AtomicRmwOp::Add,
                dst: int64_r,
                ptr: ptr_r,
                val: int64_r,
                size: MemSize::B8,
                ordering: AtomicOrdering::SeqCst,
            },
            LirInstKind::AtomicCmpXchg {
                old_dst: int64_r,
                ok_dst: byte_r,
                ptr: ptr_r,
                expected: int64_r,
                desired: p0,
                size: MemSize::B8,
                success: AtomicOrdering::AcqRel,
                failure: AtomicOrdering::Acquire,
            },
            LirInstKind::Fence {
                ordering: AtomicOrdering::SeqCst,
            },
            LirInstKind::Call {
                callee: LirCallee::Direct(ext_fid),
                args: vec![CallArg {
                    vreg: ptr_r,
                    loc: AbiLocation::Reg(PhysReg::gpr(7)),
                }],
                rets: vec![CallRet {
                    vreg: word_r,
                    loc: AbiLocation::Reg(PhysReg::gpr(0)),
                }],
                clobbers: vec![PhysReg::gpr(0), PhysReg::fpr(0)],
            },
            LirInstKind::Call {
                callee: LirCallee::Indirect(ptr_r),
                args: vec![],
                rets: vec![],
                clobbers: vec![],
            },
            LirInstKind::Spill {
                slot: slot_spill,
                src: int64_r,
            },
            LirInstKind::Reload {
                dst: int64_r,
                slot: slot_spill,
            },
        ];

        for kind in all_insts {
            // Exercise `for_each_use` / `for_each_def` too.
            let mut u = 0;
            let mut d = 0;
            kind.for_each_use(|_| u += 1);
            kind.for_each_def(|_| d += 1);
            assert!(u + d <= 16);
            f.append_inst(bb0, kind, sp(50, 55)).unwrap();
        }

        f.set_terminator(
            bb0,
            LirTerm::CondBranch {
                cond: byte_r,
                then_bb: bb1,
                else_bb: bb2,
            },
        );
        f.set_terminator(
            bb1,
            LirTerm::SwitchTable {
                scrutinee: int64_r,
                default_bb: bb2,
                cases: vec![(0, bb3), (-1, bb4)],
            },
        );
        f.set_terminator(bb2, LirTerm::Jump(bb5));
        f.set_terminator(
            bb3,
            LirTerm::TailCall {
                callee: LirCallee::Direct(fid),
                args: vec![
                    CallArg {
                        vreg: p0,
                        loc: AbiLocation::Reg(PhysReg::gpr(7)),
                    },
                    CallArg {
                        vreg: p1,
                        loc: AbiLocation::Reg(PhysReg::fpr(0)),
                    },
                    CallArg {
                        vreg: p_stk,
                        loc: AbiLocation::Stack(16),
                    },
                ],
            },
        );
        f.set_terminator(bb4, LirTerm::Trap(7));
        f.set_terminator(
            bb5,
            LirTerm::Return(vec![CallRet {
                vreg: int64_r,
                loc: AbiLocation::Reg(PhysReg::gpr(0)),
            }]),
        );
        let bb6 = f.add_block(None, sp(42, 43)).unwrap();
        f.set_terminator(bb6, LirTerm::Unreachable);
    }

    // Add debug scopes, vars, and all 4 binding kinds.
    let s0 = m
        .debug_mut()
        .add_scope(LirDebugScope {
            parent: None,
            span: sp(1, 90),
        })
        .unwrap();
    let s1 = m
        .debug_mut()
        .add_scope(LirDebugScope {
            parent: Some(s0),
            span: sp(20, 80),
        })
        .unwrap();
    let vn0 = m.intern("x").unwrap();
    let vn1 = m.intern("y").unwrap();
    let var0 = m
        .debug_mut()
        .add_var(LirDebugVar {
            name: vn0,
            func: fid,
            scope: Some(s1),
            span: sp(21, 22),
        })
        .unwrap();
    let var1 = m
        .debug_mut()
        .add_var(LirDebugVar {
            name: vn1,
            func: fid,
            scope: None,
            span: sp(23, 24),
        })
        .unwrap();
    m.debug_mut().bind(var0, LirDebugLocation::FrameSlot(slot0));
    m.debug_mut().bind(var0, LirDebugLocation::VReg(int64_r));
    m.debug_mut()
        .bind(var1, LirDebugLocation::PhysReg(PhysReg::fpr(2)));
    m.debug_mut().bind(var1, LirDebugLocation::FrameOffset(-16));
    let _ = (flt64_r, ptr_r);

    m
}

#[test]
fn canonical_dump_and_parse_round_trip_is_lossless() {
    let m = build_kitchen_sink_module();
    verify_module(&m).unwrap();

    let text = m.dump();
    let reparsed = parse_module(&text).unwrap();
    verify_module(&reparsed).unwrap();
    assert_eq!(reparsed.dump(), text);

    let compact = m.dump_compact();
    assert!(!compact.contains("!span"));
    assert!(!compact.contains("!scope"));
    let reparsed_compact = parse_module(&compact).unwrap();
    verify_module(&reparsed_compact).unwrap();
    assert_eq!(reparsed_compact.dump_compact(), compact);

    // Also round-trip Virtual stage with ParallelCopy!
    let mut vm = LirModule::new(LirTarget::Aarch64Linux);
    let fname = vm.intern("swap").unwrap();
    let fid = vm
        .add_func(LirFunction::new(fname, Linkage::External, sp(0, 0)))
        .unwrap();
    {
        let f = vm.func_mut(fid);
        let a = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let b = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let bb = f.add_block(None, sp(0, 0)).unwrap();
        f.entry = Some(bb);
        f.append_inst(bb, LirInstKind::ConstInt { dst: a, value: 1 }, sp(0, 0))
            .unwrap();
        f.append_inst(bb, LirInstKind::ConstInt { dst: b, value: 2 }, sp(0, 0))
            .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ParallelCopy(vec![(a, b), (b, a)]),
            sp(0, 0),
        )
        .unwrap();
        f.set_terminator(bb, LirTerm::Return(vec![]));
    }
    let vtext = vm.dump();
    assert_eq!(parse_module(&vtext).unwrap().dump(), vtext);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercises every structural and stage invariant checked by verify_module"
)]
fn verifier_catches_structural_and_stage_violations() {
    // Duplicate global name
    {
        let mut m = LirModule::new(LirTarget::X86_64SysV);
        let n = m.intern("g").unwrap();
        for _ in 0..2 {
            m.add_global(LirGlobal {
                name: n,
                linkage: Linkage::External,
                section: LirSection::Bss,
                size: 4,
                align: 4,
                items: None,
                span: sp(0, 0),
            })
            .unwrap();
        }
        assert!(verify_module(&m).is_err());
    }
    // Invalid global align (0 or non-power-of-two), size mismatch, bad reloc width, bad reloc id
    for (align, size, items) in [
        (0, 4, None),
        (3, 4, None),
        (4, 8, Some(vec![LirDataItem::Zero(4)])),
        (
            4,
            3,
            Some(vec![LirDataItem::Reloc {
                target: LirSymbolRef::Global(stratum_arena::Id::from_raw(0)),
                addend: 0,
                width: 3,
            }]),
        ),
        (
            8,
            8,
            Some(vec![LirDataItem::Reloc {
                target: LirSymbolRef::Global(stratum_arena::Id::from_raw(99)),
                addend: 0,
                width: 8,
            }]),
        ),
        (
            8,
            8,
            Some(vec![LirDataItem::Reloc {
                target: LirSymbolRef::Func(stratum_arena::Id::from_raw(99)),
                addend: 0,
                width: 8,
            }]),
        ),
    ] {
        let mut m = LirModule::new(LirTarget::X86_64SysV);
        let n = m.intern("g").unwrap();
        m.add_global(LirGlobal {
            name: n,
            linkage: Linkage::External,
            section: LirSection::Data,
            size,
            align,
            items,
            span: sp(0, 0),
        })
        .unwrap();
        assert!(verify_module(&m).is_err());
    }

    // Duplicate function name
    {
        let mut m = LirModule::new(LirTarget::X86_64SysV);
        let n = m.intern("f").unwrap();
        m.add_func(LirFunction::new(n, Linkage::External, sp(0, 0)))
            .unwrap();
        m.add_func(LirFunction::new(n, Linkage::External, sp(0, 0)))
            .unwrap();
        assert!(verify_module(&m).is_err());
    }

    // Invalid function id
    {
        let m = LirModule::new(LirTarget::X86_64SysV);
        assert!(verify_function(&m, stratum_arena::Id::from_raw(99)).is_err());
    }

    // Unallocated vreg in Allocated stage, missing fp_offset / bad total_size / bad saved_reg in Framed
    {
        let mut m = LirModule::new(LirTarget::X86_64SysV);
        m.set_stage(LirStage::Allocated);
        let n = m.intern("f").unwrap();
        let fid = m
            .add_func(LirFunction::new(n, Linkage::External, sp(0, 0)))
            .unwrap();
        let f = m.func_mut(fid);
        let _v = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let bb = f.add_block(None, sp(0, 0)).unwrap();
        f.entry = Some(bb);
        f.set_terminator(bb, LirTerm::Return(vec![]));
        assert!(verify_module(&m).is_err());
    }

    // Declaration with blocks, missing terminator, bad class, bad phys reg, bad slot
    {
        let mut m = LirModule::new(LirTarget::X86_64SysV);
        let n = m.intern("f").unwrap();
        let fid = m
            .add_func(LirFunction::new(n, Linkage::External, sp(0, 0)))
            .unwrap();
        let _bb = m.func_mut(fid).add_block(None, sp(0, 0)).unwrap();
        assert!(verify_module(&m).is_err()); // decl with blocks

        m.func_mut(fid).entry = Some(LirBlockId::from_raw(0));
        assert!(verify_module(&m).is_err()); // missing terminator

        m.func_mut(fid)
            .set_terminator(LirBlockId::from_raw(0), LirTerm::Return(vec![]));
        // Bad vreg class
        let v = m
            .func_mut(fid)
            .add_vreg(LirType::I64, RegRole::General)
            .unwrap();
        m.func_mut(fid).vreg_mut(v).class = RegClass::Fpr;
        assert!(verify_module(&m).is_err());
        m.func_mut(fid).vreg_mut(v).class = RegClass::Gpr;

        // Invalid physical reg index & wrong class
        m.func_mut(fid).vreg_mut(v).role = RegRole::Fixed(PhysReg::gpr(99));
        assert!(verify_module(&m).is_err());
        m.func_mut(fid).vreg_mut(v).role = RegRole::Fixed(PhysReg::fpr(0));
        assert!(verify_module(&m).is_err());
        m.func_mut(fid).vreg_mut(v).role = RegRole::General;

        // Bad allocation stack slot
        m.func_mut(fid).vreg_mut(v).assigned = Some(Allocation::Stack(FrameSlotId::from_raw(9)));
        assert!(verify_module(&m).is_err());
        m.func_mut(fid).vreg_mut(v).assigned = Some(Allocation::Reg(PhysReg::gpr(0)));

        // Framed checks: non-callee-saved reg, unaligned total_size, zero slot size/align, missing fp_offset
        m.set_stage(LirStage::Framed);
        m.func_mut(fid).frame.saved_regs = vec![PhysReg::gpr(0)];
        assert!(verify_module(&m).is_err());
        m.func_mut(fid).frame.saved_regs.clear();

        m.func_mut(fid).frame.total_size = 12;
        assert!(verify_module(&m).is_err());
        m.func_mut(fid).frame.total_size = 16;

        let bad_slot = m
            .func_mut(fid)
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 0,
                align: 8,
                fp_offset: Some(-8),
                role: FrameSlotRole::Local,
                span: sp(0, 0),
            })
            .unwrap();
        assert!(verify_module(&m).is_err());
        m.func_mut(fid).frame.slot_mut(bad_slot).size = 8;
        m.func_mut(fid).frame.slot_mut(bad_slot).align = 3;
        assert!(verify_module(&m).is_err());
        m.func_mut(fid).frame.slot_mut(bad_slot).align = 8;
        m.func_mut(fid).frame.slot_mut(bad_slot).fp_offset = None;
        assert!(verify_module(&m).is_err());
        m.func_mut(fid).frame.slot_mut(bad_slot).fp_offset = Some(-8);

        // ParallelCopy forbidden in Allocated/Framed stage
        m.func_mut(fid)
            .append_inst(
                LirBlockId::from_raw(0),
                LirInstKind::ParallelCopy(vec![]),
                sp(0, 0),
            )
            .unwrap();
        assert!(verify_module(&m).is_err());
    }
}

#[test]
fn parser_rejects_malformed_inputs() {
    let bad_inputs = [
        "target bad_target\n",
        "stage bad_stage\n",
        "unexpected top\n",
        "func external @f() -> ()\n",
        "func external @f() -> () {\n",
        "global bad\n",
        "global nope data align 4 size 4 @g\n",
        "global external nope align 4 size 4 @g\n",
        "global external data align bad size 4 @g\n",
        "global external data align 4 size bad @g\n",
        "global external data align 4 size 4 g\n",
        "global external data align 4 size 4 @g = [bytes zz]\n",
        "global external data align 4 size 4 @g = [bytes a]\n",
        "global external data align 4 size 4 @g = [zero bad]\n",
        "global external data align 4 size 4 @g = [reloc bad @x 0 width 8]\n",
        "global external data align 4 size 4 @g = [unknown 1]\n",
        "func external @f() -> () {\n  bb1:\n    ret ()\n}\n",
        "func external @f() -> () {\n  bb0:\n    unknown.op %v0\n    ret ()\n}\n",
        "func external @f() -> () {\n  vreg %v1 : i64 role general\n  bb0:\n    ret ()\n}\n",
        "func external @f() -> () {\n  slot %s1 local size 8 align 8\n  bb0:\n    ret ()\n}\n",
        "func external @f() -> () {\n  frame bad\n  bb0:\n    ret ()\n}\n",
        "!scope bad\n",
        "!var bad\n",
        "!bind bad\n",
        "!unknown foo\n",
    ];
    for text in bad_inputs {
        assert!(
            parse_module(text).is_err(),
            "expected parse error for:\n{text}"
        );
    }

    // Comment lines and invalid vreg reference in verify.
    let ok = parse_module("; comment\ntarget x86_64-linux-gnu\nstage virtual\n\nfunc external @f() -> () {\n  bb0:\n    ret ()\n}\n").unwrap();
    assert!(ok.find_func("f").is_some());
    assert_eq!(ok.find_global("missing"), None);
    assert_eq!(VReg::from_raw(0).index(), 0);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers frame, debug, inst, model, dump, and peephole edge cases"
)]
fn coverage_for_frame_debug_inst_model_dump_and_peephole_edges() {
    use stratum_lir::{LirDebugInfo, LirDebugVarId, StackFrame, align_up_u32, peephole_optimize};

    // inst.rs to_mem_size helpers
    for (w, m) in [
        (IntWidth::I8, MemSize::B1),
        (IntWidth::I16, MemSize::B2),
        (IntWidth::I32, MemSize::B4),
        (IntWidth::I64, MemSize::B8),
    ] {
        assert_eq!(w.to_mem_size(), m);
    }
    assert_eq!(LirFloatKind::F32.to_mem_size(), MemSize::B4);
    assert_eq!(LirFloatKind::F64.to_mem_size(), MemSize::B8);

    // FrameSlotRole::AllocaSave, align_up_u32(v, 1), IncomingArg, and all 5 finalize overflow errors
    assert_eq!(FrameSlotRole::AllocaSave.name(), "alloca_save");
    assert_eq!(
        FrameSlotRole::from_name("alloca_save"),
        Some(FrameSlotRole::AllocaSave)
    );
    assert_eq!(align_up_u32(7, 1), Some(7));

    let mut frame_ok = StackFrame::new();
    frame_ok
        .add_slot(FrameSlot {
            name: None,
            size: 8,
            align: 8,
            fp_offset: Some(16),
            role: FrameSlotRole::IncomingArg,
            span: sp(0, 0),
        })
        .unwrap();
    frame_ok
        .add_slot(FrameSlot {
            name: None,
            size: 4,
            align: 4,
            fp_offset: None,
            role: FrameSlotRole::AllocaSave,
            span: sp(0, 0),
        })
        .unwrap();
    assert_eq!(frame_ok.finalize(16).unwrap(), 16);

    // Overflow 1: checked_add slot size
    let mut f1 = StackFrame::new();
    for sz in [16_u32, u32::MAX] {
        f1.add_slot(FrameSlot {
            name: None,
            size: sz,
            align: 1,
            fp_offset: None,
            role: FrameSlotRole::Local,
            span: sp(0, 0),
        })
        .unwrap();
    }
    assert!(f1.finalize(16).is_err());

    // Overflow 2: align_up_u32 slot align
    let mut f2 = StackFrame::new();
    f2.add_slot(FrameSlot {
        name: None,
        size: u32::MAX,
        align: 16,
        fp_offset: None,
        role: FrameSlotRole::Local,
        span: sp(0, 0),
    })
    .unwrap();
    assert!(f2.finalize(16).is_err());

    // Overflow 3: offset exceeds i32
    let mut f3 = StackFrame::new();
    f3.add_slot(FrameSlot {
        name: None,
        size: (i32::MAX as u32) + 1,
        align: 1,
        fp_offset: None,
        role: FrameSlotRole::Local,
        span: sp(0, 0),
    })
    .unwrap();
    assert!(f3.finalize(16).is_err());

    // Overflow 4: outgoing_arg_size overflow
    let mut f4 = StackFrame::new();
    f4.add_slot(FrameSlot {
        name: None,
        size: 16,
        align: 8,
        fp_offset: None,
        role: FrameSlotRole::Local,
        span: sp(0, 0),
    })
    .unwrap();
    f4.outgoing_arg_size = u32::MAX;
    assert!(f4.finalize(16).is_err());

    // Overflow 5: final align overflow
    let mut f5 = StackFrame::new();
    f5.outgoing_arg_size = u32::MAX - 1;
    assert!(f5.finalize(16).is_err());

    // debug.rs: is_empty short-circuit branches (empty, vars-only, bindings-only)
    let mut dbg_v = LirDebugInfo::new();
    assert!(dbg_v.is_empty());
    let mut dummy_m = LirModule::new(LirTarget::X86_64SysV);
    assert_eq!(dummy_m.interner().len(), 0);
    let fn_sym = dummy_m.intern("f").unwrap();
    let fid = dummy_m
        .add_func(LirFunction::new(fn_sym, Linkage::External, sp(0, 0)))
        .unwrap();
    let var_sym = dummy_m.intern("x").unwrap();
    let _ = dbg_v
        .add_var(LirDebugVar {
            name: var_sym,
            func: fid,
            scope: None,
            span: sp(0, 0),
        })
        .unwrap();
    assert!(!dbg_v.is_empty());
    let mut dbg_b = LirDebugInfo::new();
    dbg_b.bind(
        LirDebugVarId::from_raw(0),
        LirDebugLocation::FrameOffset(-8),
    );
    assert!(!dbg_b.is_empty());

    // dump.rs edge cases: invalid PhysReg fallback, 0-arg variadic decl with 2 return specs,
    // block without terminator, memcpy.volatile, memmove (non-volatile), memset.volatile.
    let mut dm = LirModule::new(LirTarget::X86_64SysV);
    let vdecl_n = dm.intern("vdecl").unwrap();
    let mut vdecl = LirFunction::new(vdecl_n, Linkage::External, sp(0, 0));
    vdecl.variadic = true;
    vdecl.returns = vec![
        FuncRetSpec {
            ty: LirType::I64,
            loc: AbiLocation::Reg(PhysReg::gpr(99)),
        },
        FuncRetSpec {
            ty: LirType::I64,
            loc: AbiLocation::Reg(PhysReg::gpr(2)),
        },
    ];
    dm.add_func(vdecl).unwrap();
    let df_n = dm.intern("df").unwrap();
    let dfid = dm
        .add_func(LirFunction::new(df_n, Linkage::External, sp(0, 0)))
        .unwrap();
    {
        let f = dm.func_mut(dfid);
        let p = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let b = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let n = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let bb = f.add_block(None, sp(0, 0)).unwrap();
        f.entry = Some(bb);
        f.append_inst(
            bb,
            LirInstKind::MemCopy {
                dst: p,
                src: p,
                len: n,
                volatile: true,
            },
            sp(0, 0),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::MemMove {
                dst: p,
                src: p,
                len: n,
                volatile: false,
            },
            sp(0, 0),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::MemSet {
                dst: p,
                byte: b,
                len: n,
                volatile: true,
            },
            sp(0, 0),
        )
        .unwrap();
        // Deliberately leave terminator as None to exercise dump without terminator.
    }
    let dumped = dm.dump();
    assert!(dumped.contains("gpr99"));
    assert!(dumped.contains("(...)"));
    assert!(dumped.contains("memcpy.volatile"));
    assert!(dumped.contains("memset.volatile"));

    // peephole.rs edge cases: decl skipped, partially-redundant pcopy, GlobalAddr + PtrAddImm,
    // Base + PtrAddImm + PtrAddImm + redef invalidation + overflow offset + Load BaseOffset fold.
    let mut pm = LirModule::new(LirTarget::X86_64SysV);
    let gn = pm.intern("glob").unwrap();
    let gid = pm
        .add_global(LirGlobal {
            name: gn,
            linkage: Linkage::External,
            section: LirSection::Data,
            size: 16,
            align: 8,
            items: Some(vec![LirDataItem::Zero(16)]),
            span: sp(0, 0),
        })
        .unwrap();
    let decl_n = pm.intern("ext").unwrap();
    pm.add_func(LirFunction::new(decl_n, Linkage::External, sp(0, 0)))
        .unwrap();
    let pf_n = pm.intern("pf").unwrap();
    let pfid = pm
        .add_func(LirFunction::new(pf_n, Linkage::External, sp(0, 0)))
        .unwrap();
    {
        let f = pm.func_mut(pfid);
        let base_p = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        f.params = vec![CallArg {
            vreg: base_p,
            loc: AbiLocation::Reg(PhysReg::gpr(7)),
        }];
        let g0 = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let g1 = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let b1 = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let b2 = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let b_ovf = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let out = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let out2 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        f.returns = vec![FuncRetSpec {
            ty: LirType::I64,
            loc: AbiLocation::Reg(PhysReg::gpr(0)),
        }];
        let bb = f.add_block(None, sp(0, 0)).unwrap();
        f.entry = Some(bb);
        // Partially redundant pcopy
        f.append_inst(
            bb,
            LirInstKind::ParallelCopy(vec![(base_p, base_p), (out, out2)]),
            sp(0, 0),
        )
        .unwrap();
        // GlobalAddr + PtrAddImm + Load
        f.append_inst(
            bb,
            LirInstKind::GlobalAddr {
                dst: g0,
                global: gid,
            },
            sp(0, 0),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::PtrAddImm {
                dst: g1,
                base: g0,
                offset: 8,
            },
            sp(0, 0),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Load {
                dst: out,
                addr: AddrMode::BaseOffset {
                    base: g1,
                    offset: 0,
                },
                size: MemSize::B8,
                volatile: false,
            },
            sp(0, 0),
        )
        .unwrap();
        // Base + PtrAddImm + PtrAddImm + Load (BaseOffset fold) + overflow + redef base_p
        f.append_inst(
            bb,
            LirInstKind::PtrAddImm {
                dst: b1,
                base: base_p,
                offset: 4,
            },
            sp(0, 0),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::PtrAddImm {
                dst: b2,
                base: b1,
                offset: 4,
            },
            sp(0, 0),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Load {
                dst: out2,
                addr: AddrMode::BaseOffset {
                    base: b2,
                    offset: 0,
                },
                size: MemSize::B8,
                volatile: false,
            },
            sp(0, 0),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::PtrAddImm {
                dst: b_ovf,
                base: b1,
                offset: i64::MAX,
            },
            sp(0, 0),
        )
        .unwrap();
        // Redefine base_p so `tracked.retain` invalidates tracked base entries!
        f.append_inst(
            bb,
            LirInstKind::Move {
                dst: base_p,
                src: b_ovf,
            },
            sp(0, 0),
        )
        .unwrap();
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: out2,
                loc: AbiLocation::Reg(PhysReg::gpr(0)),
            }]),
        );
    }
    assert!(peephole_optimize(&mut pm).unwrap());
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::similar_names,
    reason = "exhaustively verifies every negative check in `verify.rs`"
)]
fn verifier_exhaustively_rejects_all_malformed_constructs() {
    use stratum_arena::Id;

    // Helper: base module with one valid global `g0` and one defined function `f0`.
    let make_base = || {
        let mut m = LirModule::new(LirTarget::X86_64SysV);
        let gn = m.intern("g0").unwrap();
        let gid = m
            .add_global(LirGlobal {
                name: gn,
                linkage: Linkage::External,
                section: LirSection::Data,
                size: 8,
                align: 8,
                items: Some(vec![LirDataItem::Zero(8)]),
                span: sp(0, 0),
            })
            .unwrap();
        let fn_n = m.intern("f0").unwrap();
        let fid = m
            .add_func(LirFunction::new(fn_n, Linkage::External, sp(0, 0)))
            .unwrap();
        let (bb0, v_i8, v_i32, v_i64, v_f32, v_f64, v_ptr, slot4) = {
            let f = m.func_mut(fid);
            let bb0 = f.add_block(None, sp(0, 0)).unwrap();
            f.entry = Some(bb0);
            f.set_terminator(bb0, LirTerm::Return(vec![]));
            let v_i8 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
            let v_i32 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
            let v_i64 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
            let v_f32 = f.add_vreg(LirType::F32, RegRole::General).unwrap();
            let v_f64 = f.add_vreg(LirType::F64, RegRole::General).unwrap();
            let v_ptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
            let slot4 = f
                .frame
                .add_slot(FrameSlot {
                    name: None,
                    size: 4,
                    align: 4,
                    fp_offset: None,
                    role: FrameSlotRole::Local,
                    span: sp(0, 0),
                })
                .unwrap();
            (bb0, v_i8, v_i32, v_i64, v_f32, v_f64, v_ptr, slot4)
        };
        (
            m, gid, fid, bb0, v_i8, v_i32, v_i64, v_f32, v_f64, v_ptr, slot4,
        )
    };

    // 1. Global initializer size overflow
    {
        let (mut m, _, _, _, _, _, _, _, _, _, _) = make_base();
        let gn = m.intern("ovf").unwrap();
        m.add_global(LirGlobal {
            name: gn,
            linkage: Linkage::External,
            section: LirSection::Data,
            size: 0,
            align: 8,
            items: Some(vec![LirDataItem::Zero(u64::MAX), LirDataItem::Zero(1)]),
            span: sp(0, 0),
        })
        .unwrap();
        assert!(verify_module(&m).is_err());
    }

    // 2. Invalid instruction id in block
    {
        let (mut m, _, fid, bb0, _, _, _, _, _, _, _) = make_base();
        m.func_mut(fid).block_mut(bb0).insts.push(Id::from_raw(999));
        assert!(verify_module(&m).is_err());
    }

    // 3. Slot align == 0 and non-pow2 (align == 3)
    for bad_align in [0_u32, 3_u32] {
        let (mut m, _, fid, _, _, _, _, _, _, _, _) = make_base();
        m.func_mut(fid)
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 8,
                align: bad_align,
                fp_offset: None,
                role: FrameSlotRole::Local,
                span: sp(0, 0),
            })
            .unwrap();
        assert!(verify_module(&m).is_err());
    }

    // 4. saved_regs invalid phys reg AND valid non-callee-saved reg
    for bad_reg in [PhysReg::gpr(99), PhysReg::gpr(0)] {
        let (mut m, _, fid, _, _, _, _, _, _, _, _) = make_base();
        m.func_mut(fid).frame.saved_regs.push(bad_reg);
        assert!(verify_module(&m).is_err());
    }

    // 5. All invalid instruction cases
    let bad_vreg = VReg::from_raw(999);
    let bad_gid = Id::from_raw(999);
    let bad_fid = Id::from_raw(999);
    let (_, _, _, _, v_i8, v_i32, v_i64, v_f32, v_f64, v_ptr, slot4) = make_base();
    let bad_insts: Vec<LirInstKind> = vec![
        LirInstKind::ConstInt {
            dst: bad_vreg,
            value: 0,
        },
        LirInstKind::ConstInt {
            dst: v_f64,
            value: 0,
        },
        LirInstKind::ConstFloat32 {
            dst: v_i32,
            bits: 0,
        },
        LirInstKind::GlobalAddr {
            dst: v_ptr,
            global: bad_gid,
        },
        LirInstKind::FuncAddr {
            dst: v_ptr,
            func: bad_fid,
        },
        LirInstKind::Load {
            dst: v_i64,
            addr: AddrMode::GlobalOffset {
                global: bad_gid,
                offset: 0,
            },
            size: MemSize::B8,
            volatile: false,
        },
        LirInstKind::Load {
            dst: v_i64,
            addr: AddrMode::BaseOffset {
                base: v_ptr,
                offset: 0,
            },
            size: MemSize::B4,
            volatile: false,
        },
        LirInstKind::IntBin {
            op: IntBinOp::Add,
            width: IntWidth::I64,
            dst: v_i32,
            lhs: v_i64,
            rhs: v_i64,
        },
        LirInstKind::IntUnary {
            op: IntUnOp::Neg,
            width: IntWidth::I64,
            dst: v_i32,
            src: v_i64,
        },
        LirInstKind::IntCmp {
            pred: IntPred::Eq,
            width: IntWidth::I64,
            dst: v_i8,
            lhs: v_i32,
            rhs: v_i64,
        },
        LirInstKind::IntExtend {
            signed: false,
            from: IntWidth::I32,
            to: IntWidth::I32,
            dst: v_i32,
            src: v_i32,
        },
        LirInstKind::IntExtend {
            signed: false,
            from: IntWidth::I8,
            to: IntWidth::I64,
            dst: v_i64,
            src: v_i32,
        },
        LirInstKind::IntExtend {
            signed: false,
            from: IntWidth::I8,
            to: IntWidth::I64,
            dst: v_i32,
            src: v_i8,
        },
        LirInstKind::IntTrunc {
            from: IntWidth::I32,
            to: IntWidth::I32,
            dst: v_i32,
            src: v_i32,
        },
        LirInstKind::IntTrunc {
            from: IntWidth::I64,
            to: IntWidth::I8,
            dst: v_i8,
            src: v_i32,
        },
        LirInstKind::IntTrunc {
            from: IntWidth::I64,
            to: IntWidth::I8,
            dst: v_i32,
            src: v_i64,
        },
        LirInstKind::FloatCast {
            from: LirFloatKind::F32,
            to: LirFloatKind::F32,
            dst: v_f32,
            src: v_f32,
        },
        LirInstKind::IntToFloat {
            signed: true,
            from: IntWidth::I64,
            to: LirFloatKind::F64,
            dst: v_f64,
            src: v_i32,
        },
        LirInstKind::FloatToInt {
            signed: true,
            from: LirFloatKind::F64,
            to: IntWidth::I64,
            dst: v_i32,
            src: v_f64,
        },
        LirInstKind::BitCast {
            dst: v_i64,
            src: v_i32,
        },
        LirInstKind::DynAlloca {
            dst: v_ptr,
            bytes: v_i64,
            align: 0,
        },
        LirInstKind::DynAlloca {
            dst: v_ptr,
            bytes: v_i64,
            align: 3,
        },
        LirInstKind::Call {
            callee: LirCallee::Direct(bad_fid),
            args: vec![],
            rets: vec![],
            clobbers: vec![],
        },
        LirInstKind::Call {
            callee: LirCallee::Indirect(v_ptr),
            args: vec![],
            rets: vec![],
            clobbers: vec![PhysReg::gpr(99)],
        },
        LirInstKind::Spill {
            slot: slot4,
            src: v_i64,
        },
        LirInstKind::Reload {
            dst: v_i64,
            slot: slot4,
        },
    ];
    for bad_kind in bad_insts {
        let (mut m, _, fid, bb0, _, _, _, _, _, _, _) = make_base();
        m.func_mut(fid)
            .append_inst(bb0, bad_kind, sp(0, 0))
            .unwrap();
        assert!(verify_module(&m).is_err());
    }

    // 6. Invalid terminator cases
    {
        let (mut m, _, fid, bb0, _, _, _, _, _, _, _) = make_base();
        m.func_mut(fid)
            .set_terminator(bb0, LirTerm::Jump(LirBlockId::from_raw(999)));
        assert!(verify_module(&m).is_err());
    }
    {
        let (mut m, _, fid, bb0, _, _, _, _, v_f64, _, _) = make_base();
        m.func_mut(fid).set_terminator(
            bb0,
            LirTerm::SwitchTable {
                scrutinee: v_f64,
                default_bb: bb0,
                cases: vec![],
            },
        );
        assert!(verify_module(&m).is_err());
    }
    {
        let (mut m, _, fid, bb0, _, _, v_i64, _, _, _, _) = make_base();
        m.func_mut(fid).set_terminator(
            bb0,
            LirTerm::SwitchTable {
                scrutinee: v_i64,
                default_bb: bb0,
                cases: vec![(1, bb0), (1, bb0)],
            },
        );
        assert!(verify_module(&m).is_err());
    }
    {
        let (mut m, _, fid, bb0, _, _, v_i64, _, _, _, _) = make_base();
        m.func_mut(fid).returns = vec![FuncRetSpec {
            ty: LirType::I64,
            loc: AbiLocation::Reg(PhysReg::gpr(0)),
        }];
        m.func_mut(fid).set_terminator(bb0, LirTerm::Return(vec![]));
        assert!(verify_module(&m).is_err());

        // Mismatched return ABI location
        m.func_mut(fid).set_terminator(
            bb0,
            LirTerm::Return(vec![CallRet {
                vreg: v_i64,
                loc: AbiLocation::Reg(PhysReg::gpr(1)),
            }]),
        );
        assert!(verify_module(&m).is_err());
    }

    // 7. Invalid debug records
    {
        let (mut m, _, _, _, _, _, _, _, _, _, _) = make_base();
        m.debug_mut()
            .add_scope(LirDebugScope {
                parent: Some(Id::from_raw(999)),
                span: sp(0, 0),
            })
            .unwrap();
        assert!(verify_module(&m).is_err());
    }
    {
        let (mut m, _, _, _, _, _, _, _, _, _, _) = make_base();
        let vn = m.intern("x").unwrap();
        m.debug_mut()
            .add_var(LirDebugVar {
                name: vn,
                func: Id::from_raw(999),
                scope: None,
                span: sp(0, 0),
            })
            .unwrap();
        assert!(verify_module(&m).is_err());
    }
    {
        let (mut m, _, fid, _, _, _, _, _, _, _, _) = make_base();
        let vn = m.intern("x").unwrap();
        m.debug_mut()
            .add_var(LirDebugVar {
                name: vn,
                func: fid,
                scope: Some(Id::from_raw(999)),
                span: sp(0, 0),
            })
            .unwrap();
        assert!(verify_module(&m).is_err());
    }
    {
        let (mut m, _, _, _, _, _, _, _, _, _, _) = make_base();
        m.debug_mut()
            .bind(Id::from_raw(999), LirDebugLocation::FrameOffset(-8));
        assert!(verify_module(&m).is_err());
    }
    for bad_loc in [
        LirDebugLocation::FrameSlot(FrameSlotId::from_raw(999)),
        LirDebugLocation::VReg(VReg::from_raw(999)),
        LirDebugLocation::PhysReg(PhysReg::gpr(99)),
    ] {
        let (mut m, _, fid, _, _, _, _, _, _, _, _) = make_base();
        let vn = m.intern("x").unwrap();
        let vid = m
            .debug_mut()
            .add_var(LirDebugVar {
                name: vn,
                func: fid,
                scope: None,
                span: sp(0, 0),
            })
            .unwrap();
        m.debug_mut().bind(vid, bad_loc);
        assert!(verify_module(&m).is_err());
    }
}

#[test]
fn parse_covers_remaining_syntax_and_error_edges() {
    // Valid syntax edge cases: empty global init `= []`, uppercase hex `bytes 0A1F`,
    // empty switch `[]`, empty pcopy `[]`, memcpy.volatile, memmove, memset.volatile.
    let valid_text = "\
target x86_64-linux-gnu
stage virtual
global external data align 4 size 0 @empty = []
global external data align 4 size 2 @hex = [bytes 0A1F]
func external @edge() -> () {
  frame total 0 outgoing 0 dyn 0 calls 0 saved []
  vreg %v0 : ptr role general
  vreg %v1 : i8 role general
  vreg %v2 : i64 role general
bb0:
  pcopy []
  memcpy.volatile %v0, %v0, %v2
  memmove %v0, %v0, %v2
  memset.volatile %v0, %v1, %v2
  switch %v2, default bb0, []
}
";
    let parsed = parse_module(valid_text).unwrap();
    verify_module(&parsed).unwrap();

    // Targeted parse errors covering every remaining branch and monomorphized helper (`u8`/`u32`/`u64`/`i32`/`i64`/`usize`, `expect_len`, `expect_min_len`, `expect_eq`, `req`, `req_fmt`, `hex_nibble`).
    let bad_inputs = [
        // expect_eq failure in global
        "global external data bad 4 size 4 @g",
        // parse_num::<u32> failure
        "global external data align xxx size 4 @g",
        // parse_num::<u64> failure
        "global external data align 4 size xxx @g",
        // hex_nibble failure
        "global external data align 4 size 1 @g = [bytes ZZ]",
        // parse_num::<i64> failure (reloc addend)
        "global external data align 8 size 8 @g = [reloc global @g bad width 8]",
        // parse_num::<u8> failure (reloc width)
        "global external data align 8 size 8 @g = [reloc global @g 0 width bad]",
        // parse_abi_loc invalid location
        "decl external @f(i64 %v0 bogus) -> ()",
        // parse_num::<i32> failure (stack arg offset)
        "decl external @f(i64 %v0 [sp+bad]) -> ()",
        // decl param vreg non-sequential
        "decl external @f(i64 %v1 @rdi) -> ()",
        // invalid escape in quoted string
        "func external @f() -> () {\nbb0 \"\\z\":\n  ret ()\n}",
        // starts_with("bb") && !ends_with(':') + unknown non-dotted instruction
        "func external @f() -> () {\nbb0:\n  bb_unknown %v0\n}",
        // instruction outside basic block
        "func external @f() -> () {\n  mov %v0, %v0\nbb0:\n  ret ()\n}",
        // expect_min_len failure in slot & vreg
        "func external @f() -> () {\n  slot %s0\nbb0:\n  ret ()\n}",
        "func external @f() -> () {\n  vreg %v0\nbb0:\n  ret ()\n}",
        // slot with 8 tokens bad kw, and slot with 7 tokens
        "func external @f() -> () {\n  slot %s0 local size 8 align 8 bad 0\nbb0:\n  ret ()\n}",
        "func external @f() -> () {\n  slot %s0 local size 8 align 8 extra\nbb0:\n  ret ()\n}",
        // vreg with 7 tokens bad kw, 6 tokens, invalid role
        "func external @f() -> () {\n  vreg %v0 : i64 role general bad @rax\nbb0:\n  ret ()\n}",
        "func external @f() -> () {\n  vreg %v0 : i64 role general extra\nbb0:\n  ret ()\n}",
        "func external @f() -> () {\n  vreg %v0 : i64 role bogus\nbb0:\n  ret ()\n}",
        // invalid address base
        "func external @f() -> () {\nbb0:\n  load.8 %v0, [bogus + 0]\n}",
        // 3-dot unknown op
        "func external @f() -> () {\nbb0:\n  foo.i32.i64 %v0, %v1\n}",
        // unknown !bind kind + parse_num::<usize> failure
        "!scope bad parent none span 0:0-0",
        "!scope 0 parent none span 0:0-0\ndecl external @f() -> ()\n!var 0 \"x\" func @f scope 0 span 0:0-0\n!bind 0 bogus %v0",
    ];
    for bad in bad_inputs {
        assert!(
            parse_module(bad).is_err(),
            "expected parse error for:\n{bad}"
        );
    }
}

/// R-2 & R-5 regressions: `verify_module` restricts `AtomicRmw` operand types/ops (matching MIR:
/// integers for all ops, `Ptr` only for `Xchg`, never `F32`/`F64`) and validates atomic orderings
/// on `AtomicLoad`, `AtomicStore`, and `AtomicCmpXchg`.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exhaustively verifies all AtomicRmw type/op pairs and all AtomicOrdering combinations"
)]
fn verifier_enforces_atomic_rmw_types_and_atomic_orderings() {
    let all_orderings = [
        AtomicOrdering::Relaxed,
        AtomicOrdering::Acquire,
        AtomicOrdering::Release,
        AtomicOrdering::AcqRel,
        AtomicOrdering::SeqCst,
    ];

    // 1. R-2: AtomicRmw operand type and op validation.
    let make_rmw_mod = |ty: LirType, size: MemSize, op: AtomicRmwOp| {
        let mut m = LirModule::new(LirTarget::X86_64SysV);
        let fname = m.intern("rmw_check").unwrap();
        let fid = m
            .add_func(LirFunction::new(fname, Linkage::External, sp(0, 0)))
            .unwrap();
        let f = m.func_mut(fid);
        let ptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let val = f.add_vreg(ty, RegRole::General).unwrap();
        let dst = f.add_vreg(ty, RegRole::General).unwrap();
        let bb = f.add_block(None, sp(0, 0)).unwrap();
        f.entry = Some(bb);
        f.append_inst(
            bb,
            LirInstKind::AtomicRmw {
                op,
                dst,
                ptr,
                val,
                size,
                ordering: AtomicOrdering::SeqCst,
            },
            sp(0, 0),
        )
        .unwrap();
        f.set_terminator(bb, LirTerm::Return(vec![]));
        m
    };

    // Valid: all integer widths with any op, and Ptr with Xchg.
    for (ty, size, op) in [
        (LirType::I8, MemSize::B1, AtomicRmwOp::Add),
        (LirType::I16, MemSize::B2, AtomicRmwOp::Xor),
        (LirType::I32, MemSize::B4, AtomicRmwOp::SMax),
        (LirType::I64, MemSize::B8, AtomicRmwOp::Nand),
        (LirType::Ptr, MemSize::B8, AtomicRmwOp::Xchg),
    ] {
        let m = make_rmw_mod(ty, size, op);
        assert!(
            verify_module(&m).is_ok(),
            "expected AtomicRmw {op:?} on {ty} to verify"
        );
    }

    // Invalid: F32/F64 with any op, and Ptr with non-Xchg ops.
    for (ty, size, op) in [
        (LirType::F32, MemSize::B4, AtomicRmwOp::Xchg),
        (LirType::F32, MemSize::B4, AtomicRmwOp::Add),
        (LirType::F64, MemSize::B8, AtomicRmwOp::Xchg),
        (LirType::F64, MemSize::B8, AtomicRmwOp::Add),
        (LirType::Ptr, MemSize::B8, AtomicRmwOp::Add),
        (LirType::Ptr, MemSize::B8, AtomicRmwOp::Sub),
        (LirType::Ptr, MemSize::B8, AtomicRmwOp::And),
        (LirType::Ptr, MemSize::B8, AtomicRmwOp::SMax),
    ] {
        let m = make_rmw_mod(ty, size, op);
        assert!(
            matches!(verify_module(&m), Err(Error::Verify(_))),
            "expected AtomicRmw {op:?} on {ty} to be rejected by verifier"
        );
    }

    // 2. R-5: AtomicLoad ordering validation.
    for ord in all_orderings {
        let mut m = LirModule::new(LirTarget::X86_64SysV);
        let fname = m.intern("aload").unwrap();
        let fid = m
            .add_func(LirFunction::new(fname, Linkage::External, sp(0, 0)))
            .unwrap();
        let f = m.func_mut(fid);
        let ptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let dst = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let bb = f.add_block(None, sp(0, 0)).unwrap();
        f.entry = Some(bb);
        f.append_inst(
            bb,
            LirInstKind::AtomicLoad {
                dst,
                ptr,
                size: MemSize::B4,
                ordering: ord,
            },
            sp(0, 0),
        )
        .unwrap();
        f.set_terminator(bb, LirTerm::Return(vec![]));

        let should_pass = !matches!(ord, AtomicOrdering::Release | AtomicOrdering::AcqRel);
        assert_eq!(
            verify_module(&m).is_ok(),
            should_pass,
            "AtomicLoad with {ord:?} expected ok={should_pass}"
        );
    }

    // 3. R-5: AtomicStore ordering validation.
    for ord in all_orderings {
        let mut m = LirModule::new(LirTarget::X86_64SysV);
        let fname = m.intern("astore").unwrap();
        let fid = m
            .add_func(LirFunction::new(fname, Linkage::External, sp(0, 0)))
            .unwrap();
        let f = m.func_mut(fid);
        let ptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let val = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let bb = f.add_block(None, sp(0, 0)).unwrap();
        f.entry = Some(bb);
        f.append_inst(
            bb,
            LirInstKind::AtomicStore {
                ptr,
                val,
                size: MemSize::B4,
                ordering: ord,
            },
            sp(0, 0),
        )
        .unwrap();
        f.set_terminator(bb, LirTerm::Return(vec![]));

        let should_pass = !matches!(ord, AtomicOrdering::Acquire | AtomicOrdering::AcqRel);
        assert_eq!(
            verify_module(&m).is_ok(),
            should_pass,
            "AtomicStore with {ord:?} expected ok={should_pass}"
        );
    }

    // 4. R-5: AtomicCmpXchg (success, failure) ordering validation across all 25 pairs.
    for success in all_orderings {
        for failure in all_orderings {
            let mut m = LirModule::new(LirTarget::X86_64SysV);
            let fname = m.intern("acx").unwrap();
            let fid = m
                .add_func(LirFunction::new(fname, Linkage::External, sp(0, 0)))
                .unwrap();
            let f = m.func_mut(fid);
            let ptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
            let exp = f.add_vreg(LirType::I32, RegRole::General).unwrap();
            let des = f.add_vreg(LirType::I32, RegRole::General).unwrap();
            let old = f.add_vreg(LirType::I32, RegRole::General).unwrap();
            let ok = f.add_vreg(LirType::I8, RegRole::General).unwrap();
            let bb = f.add_block(None, sp(0, 0)).unwrap();
            f.entry = Some(bb);
            f.append_inst(
                bb,
                LirInstKind::AtomicCmpXchg {
                    old_dst: old,
                    ok_dst: ok,
                    ptr,
                    expected: exp,
                    desired: des,
                    size: MemSize::B4,
                    success,
                    failure,
                },
                sp(0, 0),
            )
            .unwrap();
            f.set_terminator(bb, LirTerm::Return(vec![]));

            let should_pass = match success {
                AtomicOrdering::Relaxed | AtomicOrdering::Release => {
                    matches!(failure, AtomicOrdering::Relaxed)
                }
                AtomicOrdering::Acquire | AtomicOrdering::AcqRel => {
                    matches!(failure, AtomicOrdering::Relaxed | AtomicOrdering::Acquire)
                }
                AtomicOrdering::SeqCst => matches!(
                    failure,
                    AtomicOrdering::Relaxed | AtomicOrdering::Acquire | AtomicOrdering::SeqCst
                ),
            };
            assert_eq!(
                verify_module(&m).is_ok(),
                should_pass,
                "AtomicCmpXchg ({success:?}, {failure:?}) expected ok={should_pass}"
            );
        }
    }
}
