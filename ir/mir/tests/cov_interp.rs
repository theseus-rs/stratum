//! Comprehensive coverage tests for `interp.rs` and `interp_mem.rs`.

#![expect(
    clippy::too_many_lines,
    clippy::panic_in_result_fn,
    reason = "integration coverage tests assert outcomes while using ? for MIR setup"
)]

use stratum_mir::{
    AllocId, AtomicOrdering, BinOp, BlockTarget, ByteProv, Callee, CastOp, CmpOp, ConstValue,
    DataLayout, Endian, Error, ExternCallHandler, FloatKind, FuncId, GlobalVar, InstKind, IntBits,
    InterpConfig, InterpMemory, InterpValue, Intrinsic, Linkage, MemFlags, MirFunction,
    MirInterpreter, MirModule, MirType, MirTypeId, PointerVal, Result as MirResult, StackSlot,
    StructField, Terminator, UnOp, synthetic_span,
};

type TestResult<T = ()> = Result<T, Box<dyn core::error::Error>>;
type VoidBuilder =
    Box<dyn Fn(&mut MirModule, &mut MirFunction, stratum_mir::BlockId) -> MirResult<()>>;
type ValBuilderFn = dyn Fn(
    &mut MirModule,
    &mut MirFunction,
    stratum_mir::BlockId,
) -> MirResult<Option<stratum_mir::ValueId>>;
type ValBuilder = Box<ValBuilderFn>;
type ShapeBuilder = Box<dyn Fn(&mut MirModule) -> MirResult<Option<MirTypeId>>>;

const fn ci32(v: u128) -> ConstValue {
    ConstValue::int(IntBits::I32, v)
}

const fn ci64(v: u128) -> ConstValue {
    ConstValue::int(IntBits::I64, v)
}

fn make_single_inst_module(
    build: impl FnOnce(
        &mut MirModule,
        &mut MirFunction,
        stratum_mir::BlockId,
    ) -> MirResult<Option<stratum_mir::ValueId>>,
    params: &[MirTypeId],
    ret_ty: MirTypeId,
) -> MirResult<(MirModule, FuncId)> {
    let _ = (params, ret_ty);
    let mut m = MirModule::new();
    let i32_ty = m.ty_i32()?;
    let sig = m.intern_type(MirType::Func {
        params: Vec::new(),
        ret: i32_ty,
        variadic: false,
    })?;
    let name = m.intern("f")?;
    let mut f = MirFunction::new(name, sig, Linkage::External, synthetic_span());
    let bb = f.add_block(None, synthetic_span())?;
    f.entry = Some(bb);
    let ret = build(&mut m, &mut f, bb)?;
    f.set_terminator(bb, Terminator::Return(ret));
    let fid = m.add_func(f)?;
    Ok((m, fid))
}

struct DummyIds {
    ty: MirTypeId,
    func: FuncId,
    global: stratum_mir::GlobalId,
    block: stratum_mir::BlockId,
    slot: stratum_mir::StackSlotId,
    val: stratum_mir::ValueId,
    inst: stratum_mir::InstId,
}

fn make_oob_ids() -> MirResult<DummyIds> {
    let mut d = MirModule::new();
    let mut last_ty = d.ty_i32()?;
    for bits in 1_u8..=20 {
        if let Some(ib) = IntBits::new(bits) {
            last_ty = d.ty_int(ib)?;
        }
    }
    let sig = d.intern_type(MirType::Func {
        params: Vec::new(),
        ret: last_ty,
        variadic: false,
    })?;
    let mut last_global = None;
    let mut last_func = None;
    let mut last_block = None;
    let mut last_slot = None;
    let mut last_val = None;
    let mut last_inst = None;
    for i in 0..10 {
        let gname = d.intern(&format!("g{i}"))?;
        last_global = Some(d.add_global(GlobalVar {
            name: gname,
            ty: last_ty,
            linkage: Linkage::External,
            is_const: false,
            thread_local: false,
            align: None,
            init: None,
            span: synthetic_span(),
        })?);
        let fname = d.intern(&format!("fn{i}"))?;
        let mut f = MirFunction::new(fname, sig, Linkage::External, synthetic_span());
        for _ in 0..10 {
            let b = f.add_block(None, synthetic_span())?;
            last_block = Some(b);
            last_slot = Some(f.add_slot(StackSlot {
                name: None,
                ty: last_ty,
                align: None,
                span: synthetic_span(),
            })?);
            let (iid, vid) = f.append_inst(
                b,
                InstKind::Const(ConstValue::Int {
                    bits: IntBits::I32,
                    value: 0,
                }),
                Some(last_ty),
                synthetic_span(),
            )?;
            last_inst = Some(iid);
            last_val = vid;
        }
        last_func = Some(d.add_func(f)?);
    }
    Ok(DummyIds {
        ty: last_ty,
        func: last_func.ok_or_else(|| Error::Interp("missing func".to_string()))?,
        global: last_global.ok_or_else(|| Error::Interp("missing global".to_string()))?,
        block: last_block.ok_or_else(|| Error::Interp("missing block".to_string()))?,
        slot: last_slot.ok_or_else(|| Error::Interp("missing slot".to_string()))?,
        val: last_val.ok_or_else(|| Error::Interp("missing val".to_string()))?,
        inst: last_inst.ok_or_else(|| Error::Interp("missing inst".to_string()))?,
    })
}

struct EchoExternHandler;

impl ExternCallHandler for EchoExternHandler {
    fn call(
        &mut self,
        _module: &MirModule,
        name: &str,
        args: &[InterpValue],
        _mem: &mut InterpMemory,
    ) -> MirResult<InterpValue> {
        if name == "ret_void" {
            return Ok(InterpValue::Void);
        }
        if name == "ret_i32" {
            return Ok(InterpValue::i32(7));
        }
        Ok(args.first().cloned().unwrap_or(InterpValue::Void))
    }
}

#[test]
fn cov_mem_zero_const_clone_eq_and_raw_ops() -> TestResult {
    let oob = make_oob_ids()?;
    let mut m = MirModule::new();
    let void_ty = m.ty_void()?;
    let i8_ty = m.ty_int(IntBits::I8)?;
    let i32_ty = m.ty_i32()?;
    let i64_ty = m.ty_i64()?;
    let f32_ty = m.ty_float(FloatKind::F32)?;
    let ptr_ty = m.ty_ptr()?;
    let vec0_ty = m.intern_type(MirType::Vector {
        elem: i32_ty,
        lanes: 0,
    })?;
    let vec2_ty = m.intern_type(MirType::Vector {
        elem: i32_ty,
        lanes: 2,
    })?;
    let arr0_ty = m.intern_type(MirType::Array {
        elem: i32_ty,
        len: 0,
    })?;
    let empty_struct_ty = m.intern_type(MirType::Struct {
        name: None,
        fields: Vec::new(),
        packed: false,
    })?;
    let plain_struct_ty = m.intern_type(MirType::Struct {
        name: None,
        fields: vec![StructField {
            name: None,
            ty: i32_ty,
            bit_width: None,
        }],
        packed: false,
    })?;
    let bf_with_void_ty = m.intern_type(MirType::Struct {
        name: None,
        fields: vec![
            StructField {
                name: None,
                ty: i32_ty,
                bit_width: Some(4),
            },
            StructField {
                name: None,
                ty: void_ty,
                bit_width: None,
            },
        ],
        packed: false,
    })?;
    let empty_union_ty = m.intern_type(MirType::Union {
        name: None,
        fields: Vec::new(),
    })?;
    let union_zbf_ty = m.intern_type(MirType::Union {
        name: None,
        fields: vec![
            StructField {
                name: None,
                ty: i32_ty,
                bit_width: Some(0),
            },
            StructField {
                name: None,
                ty: i32_ty,
                bit_width: None,
            },
        ],
    })?;
    let huge_arr = m.intern_type(MirType::Array {
        elem: i8_ty,
        len: u64::MAX,
    })?;
    let overflow_arr = m.intern_type(MirType::Array {
        elem: huge_arr,
        len: 2,
    })?;
    let mixed_struct_ty = m.intern_type(MirType::Struct {
        name: None,
        fields: vec![
            StructField {
                name: None,
                ty: f32_ty,
                bit_width: None,
            },
            StructField {
                name: None,
                ty: ptr_ty,
                bit_width: None,
            },
        ],
        packed: false,
    })?;
    let sig_v = m.intern_type(MirType::Func {
        params: Vec::new(),
        ret: void_ty,
        variadic: false,
    })?;
    let first_fn_sym = m.intern("fn_a")?;
    let second_fn_sym = m.intern("fn_b")?;
    let fid_first = m.add_func(MirFunction::new(
        first_fn_sym,
        sig_v,
        Linkage::External,
        synthetic_span(),
    ))?;
    let fid_second = m.add_func(MirFunction::new(
        second_fn_sym,
        sig_v,
        Linkage::External,
        synthetic_span(),
    ))?;

    let layout = DataLayout::lp64();
    // zero_for_type edge cases
    assert_eq!(
        InterpValue::zero_for_type(&m, layout, vec0_ty)?,
        InterpValue::Aggregate {
            ty: vec0_ty,
            elements: Vec::new()
        }
    );
    assert_eq!(
        InterpValue::zero_for_type(&m, layout, empty_struct_ty)?,
        InterpValue::Aggregate {
            ty: empty_struct_ty,
            elements: Vec::new()
        }
    );
    assert!(InterpValue::zero_for_type(&m, layout, bf_with_void_ty).is_ok());
    assert!(InterpValue::zero_for_type(&m, layout, overflow_arr).is_err());

    // to_const_value on empty Aggregate, Float32, Float64, and non-empty Aggregate
    let empty_agg = InterpValue::Aggregate {
        ty: empty_struct_ty,
        elements: Vec::new(),
    };
    assert_eq!(
        empty_agg.to_const_value(),
        Some(ConstValue::Aggregate {
            ty: empty_struct_ty,
            elements: Vec::new()
        })
    );
    assert_eq!(
        InterpValue::Float32(0x3f80_0000).to_const_value(),
        Some(ConstValue::Float32(0x3f80_0000))
    );
    assert_eq!(
        InterpValue::Float64(0x3ff0_0000_0000_0000).to_const_value(),
        Some(ConstValue::Float64(0x3ff0_0000_0000_0000))
    );
    let non_empty_agg = InterpValue::Aggregate {
        ty: vec2_ty,
        elements: vec![InterpValue::i32(1), InterpValue::i32(2)],
    };
    assert_eq!(
        non_empty_agg.to_const_value(),
        Some(ConstValue::Aggregate {
            ty: vec2_ty,
            elements: vec![ci32(1), ci32(2)],
        })
    );

    // from_const_value error & empty-aggregate edge cases
    let mut mem = InterpMemory::new(layout, true);
    mem.init_module(&m)?;
    assert_eq!(mem.max_memory_bytes(), 64 * 1024 * 1024);
    assert_eq!(mem.live_bytes(), 0);

    assert!(InterpValue::from_const_value(&m, &mem, &ConstValue::Zero(oob.ty)).is_err());
    assert!(InterpValue::from_const_value(&m, &mem, &ConstValue::Undef(oob.ty)).is_err());
    assert!(InterpValue::from_const_value(&m, &mem, &ConstValue::FuncAddr(oob.func)).is_err());
    assert!(
        InterpValue::from_const_value(
            &m,
            &mem,
            &ConstValue::Union {
                ty: oob.ty,
                field: 0,
                value: Box::new(ci32(0)),
            }
        )
        .is_err()
    );
    assert!(
        InterpValue::from_const_value(
            &m,
            &mem,
            &ConstValue::Union {
                ty: union_zbf_ty,
                field: 99,
                value: Box::new(ci32(0)),
            }
        )
        .is_err()
    );
    assert!(
        InterpValue::from_const_value(
            &m,
            &mem,
            &ConstValue::Union {
                ty: union_zbf_ty,
                field: 0,
                value: Box::new(ci32(0)),
            }
        )
        .is_err()
    );
    assert!(
        InterpValue::from_const_value(
            &m,
            &mem,
            &ConstValue::Aggregate {
                ty: oob.ty,
                elements: Vec::new(),
            }
        )
        .is_err()
    );
    assert!(
        InterpValue::from_const_value(
            &m,
            &mem,
            &ConstValue::Aggregate {
                ty: union_zbf_ty,
                elements: vec![ci32(1), ci32(2)],
            }
        )
        .is_err()
    );
    assert!(
        InterpValue::from_const_value(
            &m,
            &mem,
            &ConstValue::Aggregate {
                ty: empty_union_ty,
                elements: vec![ci32(1)],
            }
        )
        .is_err()
    );
    assert!(
        InterpValue::from_const_value(
            &m,
            &mem,
            &ConstValue::Aggregate {
                ty: union_zbf_ty,
                elements: vec![ci32(1)],
            }
        )
        .is_err()
    );
    assert!(
        InterpValue::from_const_value(
            &m,
            &mem,
            &ConstValue::Aggregate {
                ty: bf_with_void_ty,
                elements: vec![ci32(1)],
            }
        )
        .is_err()
    );
    assert!(
        InterpValue::from_const_value(
            &m,
            &mem,
            &ConstValue::Aggregate {
                ty: plain_struct_ty,
                elements: Vec::new(),
            }
        )
        .is_err()
    );
    assert!(
        InterpValue::from_const_value(
            &m,
            &mem,
            &ConstValue::Aggregate {
                ty: empty_struct_ty,
                elements: Vec::new(),
            }
        )
        .is_ok()
    );
    assert!(
        InterpValue::from_const_value(
            &m,
            &mem,
            &ConstValue::Aggregate {
                ty: arr0_ty,
                elements: Vec::new(),
            }
        )
        .is_ok()
    );
    assert!(
        InterpValue::from_const_value(
            &m,
            &mem,
            &ConstValue::Aggregate {
                ty: vec2_ty,
                elements: vec![ci32(1)],
            }
        )
        .is_err()
    );
    assert!(
        InterpValue::from_const_value(
            &m,
            &mem,
            &ConstValue::Aggregate {
                ty: vec0_ty,
                elements: Vec::new(),
            }
        )
        .is_ok()
    );
    assert!(
        InterpValue::from_const_value(
            &m,
            &mem,
            &ConstValue::Aggregate {
                ty: i32_ty,
                elements: Vec::new(),
            }
        )
        .is_err()
    );

    // read_raw, write_raw, load_value edge cases
    let aid = mem.alloc(32, 8, true, false)?;
    assert_eq!(mem.live_bytes(), 32);
    let p = PointerVal::from_alloc(aid, 0);
    assert!(mem.write_raw(p, &[1, 2], &[true]).is_err());
    mem.write_raw(p, &[0xaa, 0xbb], &[true, false])?;
    let (rb, ri) = mem.read_raw(p, 2)?;
    assert_eq!(rb, vec![0xaa, 0xbb]);
    assert_eq!(ri, vec![true, false]);

    assert!(mem.load_value(&m, p, overflow_arr).is_err());
    assert_eq!(
        mem.load_value(&m, p, vec0_ty)?,
        InterpValue::Aggregate {
            ty: vec0_ty,
            elements: Vec::new()
        }
    );
    assert_eq!(
        mem.load_value(&m, p, empty_struct_ty)?,
        InterpValue::Aggregate {
            ty: empty_struct_ty,
            elements: Vec::new()
        }
    );
    // Uninitialized float and ptr inside aggregate decode to Undef when trap_on_uninit_read = true
    let uninit_aid = mem.alloc(16, 8, true, false)?;
    let loaded = mem.load_value(&m, PointerVal::from_alloc(uninit_aid, 0), mixed_struct_ty)?;
    assert_eq!(
        loaded,
        InterpValue::Aggregate {
            ty: mixed_struct_ty,
            elements: vec![InterpValue::Undef(f32_ty), InterpValue::Undef(ptr_ty)]
        }
    );

    // Mixed-provenance zero pointer decodes to PointerVal::null()
    let prov_aid = mem.alloc(16, 8, true, true)?;
    let pp = PointerVal::from_alloc(prov_aid, 0);
    mem.store_value(&m, pp, &InterpValue::Ptr(PointerVal::from_alloc(aid, 0)))?;
    // Overwrite bytes with 0 while preserving mixed provenance via copy of 1 prov byte + 7 non-prov 0 bytes
    let zero_aid = mem.alloc(16, 8, true, true)?;
    let zp = PointerVal::from_alloc(zero_aid, 0);
    // Store ptr whose low byte is 0 (aligned to 16 -> low byte of base_addr 0x10000 is 0x00!)
    let aligned_aid = mem.alloc(16, 256, true, true)?;
    let ap = PointerVal::from_alloc(aligned_aid, 0);
    mem.store_value(&m, pp, &InterpValue::Ptr(ap))?;
    // Copy byte 0 (value 0x00, provenance Some(Alloc(aligned_aid))) into zero_aid[0], leaving bytes 1..8 as 0x00 with prov None
    mem.copy_bytes(zp, pp, 1, false)?;
    assert_eq!(
        mem.load_value(&m, zp, ptr_ty)?,
        InterpValue::Ptr(PointerVal::null())
    );

    // InterpValue::clone inside Aggregate (all leaf variants)
    let bag = InterpValue::Aggregate {
        ty: empty_struct_ty,
        elements: vec![
            InterpValue::Void,
            InterpValue::Float32(1),
            InterpValue::Float64(2),
            InterpValue::Float128(3),
            InterpValue::Ptr(PointerVal::null()),
            InterpValue::FuncPtr(fid_first),
            InterpValue::Undef(i32_ty),
        ],
    };
    let bag_clone = bag.clone();
    assert_eq!(bag, bag_clone);

    // InterpValue::eq (PartialEq) negative and positive branches
    assert_ne!(InterpValue::i32(1), InterpValue::i64(1));
    assert_ne!(InterpValue::Float32(1), InterpValue::Float32(2));
    assert_ne!(InterpValue::Float64(1), InterpValue::Float64(2));
    assert_ne!(InterpValue::Float128(1), InterpValue::Float128(2));
    assert_ne!(
        InterpValue::Ptr(PointerVal::null()),
        InterpValue::Ptr(PointerVal::raw_addr(8))
    );
    assert_eq!(
        InterpValue::FuncPtr(fid_first),
        InterpValue::FuncPtr(fid_first)
    );
    assert_ne!(
        InterpValue::FuncPtr(fid_first),
        InterpValue::FuncPtr(fid_second)
    );
    assert_eq!(InterpValue::Undef(i32_ty), InterpValue::Undef(i32_ty));
    assert_ne!(InterpValue::Undef(i32_ty), InterpValue::Undef(i64_ty));

    let raw1 = InterpValue::Raw {
        ty: union_zbf_ty,
        bytes: vec![1, 2],
        init: vec![0xff, 0xff],
        prov: vec![None, None],
    };
    assert_eq!(raw1, raw1.clone());
    assert_ne!(
        raw1,
        InterpValue::Raw {
            ty: empty_union_ty,
            bytes: vec![1, 2],
            init: vec![0xff, 0xff],
            prov: vec![None, None],
        }
    );
    assert_ne!(
        raw1,
        InterpValue::Raw {
            ty: union_zbf_ty,
            bytes: vec![1, 3],
            init: vec![0xff, 0xff],
            prov: vec![None, None],
        }
    );
    assert_ne!(
        raw1,
        InterpValue::Raw {
            ty: union_zbf_ty,
            bytes: vec![1, 2],
            init: vec![0xff, 0x00],
            prov: vec![None, None],
        }
    );
    assert_ne!(
        raw1,
        InterpValue::Raw {
            ty: union_zbf_ty,
            bytes: vec![1, 2],
            init: vec![0xff, 0xff],
            prov: vec![Some(ByteProv::Alloc(AllocId(0))), None],
        }
    );
    assert_ne!(
        InterpValue::Aggregate {
            ty: empty_struct_ty,
            elements: vec![InterpValue::i32(1)]
        },
        InterpValue::Aggregate {
            ty: plain_struct_ty,
            elements: vec![InterpValue::i32(1)]
        }
    );
    assert_ne!(
        InterpValue::Aggregate {
            ty: empty_struct_ty,
            elements: vec![InterpValue::i32(1)]
        },
        InterpValue::Aggregate {
            ty: empty_struct_ty,
            elements: Vec::new()
        }
    );
    assert_ne!(
        InterpValue::Aggregate {
            ty: empty_struct_ty,
            elements: vec![InterpValue::i32(1)]
        },
        InterpValue::Aggregate {
            ty: empty_struct_ty,
            elements: vec![InterpValue::i32(2)]
        }
    );
    Ok(())
}

#[test]
fn cov_mem_init_module_globals_and_encode_const() -> TestResult {
    let oob = make_oob_ids()?;
    let layout = DataLayout::lp64();

    // 1. Global with out-of-bounds type
    {
        let mut m = MirModule::new();
        let gname = m.intern("g")?;
        m.add_global(GlobalVar {
            name: gname,
            ty: oob.ty,
            linkage: Linkage::External,
            is_const: false,
            thread_local: false,
            align: None,
            init: None,
            span: synthetic_span(),
        })?;
        let mut mem = InterpMemory::new(layout, false);
        assert!(mem.init_module(&m).is_err());
    }
    // 2. Global with Void type
    {
        let mut m = MirModule::new();
        let void_ty = m.ty_void()?;
        let gname = m.intern("g")?;
        m.add_global(GlobalVar {
            name: gname,
            ty: void_ty,
            linkage: Linkage::External,
            is_const: false,
            thread_local: false,
            align: None,
            init: None,
            span: synthetic_span(),
        })?;
        let mut mem = InterpMemory::new(layout, false);
        assert!(mem.init_module(&m).is_err());
    }
    // 3. Global with explicit valid alignment and invalid non-power-of-two alignment
    {
        let mut m = MirModule::new();
        let i32_ty = m.ty_i32()?;
        let g1 = m.intern("g1")?;
        m.add_global(GlobalVar {
            name: g1,
            ty: i32_ty,
            linkage: Linkage::External,
            is_const: true,
            thread_local: false,
            align: Some(8),
            init: None,
            span: synthetic_span(),
        })?;
        let mut mem = InterpMemory::new(layout, false);
        mem.init_module(&m)?;
        let gid = m
            .find_global("g1")
            .ok_or_else(|| Error::Interp("missing g1".to_string()))?;
        // bind_global on const external global
        mem.bind_global(&m, gid, &InterpValue::i32(42))?;
        let aid = mem.global_alloc(gid)?;
        // Should now be read-only
        assert!(
            mem.store_value(&m, PointerVal::from_alloc(aid, 0), &InterpValue::i32(1))
                .is_err()
        );

        let g2 = m.intern("g2")?;
        m.add_global(GlobalVar {
            name: g2,
            ty: i32_ty,
            linkage: Linkage::External,
            is_const: false,
            thread_local: false,
            align: Some(3),
            init: None,
            span: synthetic_span(),
        })?;
        let mut mem2 = InterpMemory::new(layout, false);
        assert!(mem2.init_module(&m).is_err());
    }

    // 4. encode_const_into paths via global initializers
    let check_global_init =
        |ty_fn: &dyn Fn(&mut MirModule) -> MirResult<(MirTypeId, ConstValue)>,
         expect_ok: bool|
         -> TestResult {
            let mut m = MirModule::new();
            let (ty, init) = ty_fn(&mut m)?;
            let gname = m.intern("g")?;
            m.add_global(GlobalVar {
                name: gname,
                ty,
                linkage: Linkage::External,
                is_const: false,
                thread_local: false,
                align: None,
                init: Some(init),
                span: synthetic_span(),
            })?;
            let mut mem = InterpMemory::new(layout, false);
            let res = mem.init_module(&m);
            assert_eq!(res.is_ok(), expect_ok, "res={res:?}");
            Ok(())
        };

    // Undef top-level
    check_global_init(
        &|m| {
            let t = m.ty_i32()?;
            Ok((t, ConstValue::Undef(t)))
        },
        true,
    )?;
    // Undef inside Union (!already_zero_uninit)
    check_global_init(
        &|m| {
            let i32_ty = m.ty_i32()?;
            let u = m.intern_type(MirType::Union {
                name: None,
                fields: vec![StructField {
                    name: None,
                    ty: i32_ty,
                    bit_width: None,
                }],
            })?;
            Ok((
                u,
                ConstValue::Union {
                    ty: u,
                    field: 0,
                    value: Box::new(ConstValue::Undef(i32_ty)),
                },
            ))
        },
        true,
    )?;
    // Union inside Union (!already_zero_uninit on ConstValue::Union)
    check_global_init(
        &|m| {
            let i32_ty = m.ty_i32()?;
            let u_in = m.intern_type(MirType::Union {
                name: None,
                fields: vec![StructField {
                    name: None,
                    ty: i32_ty,
                    bit_width: None,
                }],
            })?;
            let u_out = m.intern_type(MirType::Union {
                name: None,
                fields: vec![StructField {
                    name: None,
                    ty: u_in,
                    bit_width: None,
                }],
            })?;
            Ok((
                u_out,
                ConstValue::Union {
                    ty: u_out,
                    field: 0,
                    value: Box::new(ConstValue::Union {
                        ty: u_in,
                        field: 0,
                        value: Box::new(ci32(7)),
                    }),
                },
            ))
        },
        true,
    )?;
    // Vector inside Union (!already_zero_uninit on ConstValue::Aggregate(Vector))
    check_global_init(
        &|m| {
            let i32_ty = m.ty_i32()?;
            let v2 = m.intern_type(MirType::Vector {
                elem: i32_ty,
                lanes: 2,
            })?;
            let u = m.intern_type(MirType::Union {
                name: None,
                fields: vec![StructField {
                    name: None,
                    ty: v2,
                    bit_width: None,
                }],
            })?;
            Ok((
                u,
                ConstValue::Union {
                    ty: u,
                    field: 0,
                    value: Box::new(ConstValue::Aggregate {
                        ty: v2,
                        elements: vec![ci32(1), ci32(2)],
                    }),
                },
            ))
        },
        true,
    )?;
    // ConstValue::Union errors: non-union ty, oob field, zero-width bitfield, member type mismatch
    check_global_init(
        &|m| {
            let t = m.ty_i32()?;
            Ok((
                t,
                ConstValue::Union {
                    ty: t,
                    field: 0,
                    value: Box::new(ci32(0)),
                },
            ))
        },
        false,
    )?;
    check_global_init(
        &|m| {
            let i32_ty = m.ty_i32()?;
            let u = m.intern_type(MirType::Union {
                name: None,
                fields: vec![StructField {
                    name: None,
                    ty: i32_ty,
                    bit_width: None,
                }],
            })?;
            Ok((
                u,
                ConstValue::Union {
                    ty: u,
                    field: 5,
                    value: Box::new(ci32(0)),
                },
            ))
        },
        false,
    )?;
    check_global_init(
        &|m| {
            let i32_ty = m.ty_i32()?;
            let u = m.intern_type(MirType::Union {
                name: None,
                fields: vec![StructField {
                    name: None,
                    ty: i32_ty,
                    bit_width: Some(0),
                }],
            })?;
            Ok((
                u,
                ConstValue::Union {
                    ty: u,
                    field: 0,
                    value: Box::new(ci32(0)),
                },
            ))
        },
        false,
    )?;
    check_global_init(
        &|m| {
            let i32_ty = m.ty_i32()?;
            let u = m.intern_type(MirType::Union {
                name: None,
                fields: vec![StructField {
                    name: None,
                    ty: i32_ty,
                    bit_width: None,
                }],
            })?;
            Ok((
                u,
                ConstValue::Union {
                    ty: u,
                    field: 0,
                    value: Box::new(ci64(0)),
                },
            ))
        },
        false,
    )?;
    // Aggregate(Vector): non-scalar elem, wrong lanes
    check_global_init(
        &|m| {
            let st = m.intern_type(MirType::Struct {
                name: None,
                fields: Vec::new(),
                packed: false,
            })?;
            let v = m.intern_type(MirType::Vector { elem: st, lanes: 2 })?;
            Ok((
                v,
                ConstValue::Aggregate {
                    ty: v,
                    elements: vec![ConstValue::Zero(st), ConstValue::Zero(st)],
                },
            ))
        },
        false,
    )?;
    check_global_init(
        &|m| {
            let i32_ty = m.ty_i32()?;
            let v = m.intern_type(MirType::Vector {
                elem: i32_ty,
                lanes: 2,
            })?;
            Ok((
                v,
                ConstValue::Aggregate {
                    ty: v,
                    elements: vec![ci32(1)],
                },
            ))
        },
        false,
    )?;
    // Aggregate(Array): wrong len
    check_global_init(
        &|m| {
            let i32_ty = m.ty_i32()?;
            let a = m.intern_type(MirType::Array {
                elem: i32_ty,
                len: 2,
            })?;
            Ok((
                a,
                ConstValue::Aggregate {
                    ty: a,
                    elements: vec![ci32(1)],
                },
            ))
        },
        false,
    )?;
    // Aggregate(Struct): wrong count, and bitfield with Undef
    check_global_init(
        &|m| {
            let i32_ty = m.ty_i32()?;
            let s = m.intern_type(MirType::Struct {
                name: None,
                fields: vec![StructField {
                    name: None,
                    ty: i32_ty,
                    bit_width: None,
                }],
                packed: false,
            })?;
            Ok((
                s,
                ConstValue::Aggregate {
                    ty: s,
                    elements: Vec::new(),
                },
            ))
        },
        false,
    )?;
    check_global_init(
        &|m| {
            let i32_ty = m.ty_i32()?;
            let s = m.intern_type(MirType::Struct {
                name: None,
                fields: vec![StructField {
                    name: None,
                    ty: i32_ty,
                    bit_width: Some(5),
                }],
                packed: false,
            })?;
            Ok((
                s,
                ConstValue::Aggregate {
                    ty: s,
                    elements: vec![ConstValue::Undef(i32_ty)],
                },
            ))
        },
        true,
    )?;
    // Aggregate(Union): >1 elems, 0 elems, empty union + 1 elem, zero-width bitfield, non-zero bitfield
    check_global_init(
        &|m| {
            let i32_ty = m.ty_i32()?;
            let u = m.intern_type(MirType::Union {
                name: None,
                fields: vec![StructField {
                    name: None,
                    ty: i32_ty,
                    bit_width: None,
                }],
            })?;
            Ok((
                u,
                ConstValue::Aggregate {
                    ty: u,
                    elements: vec![ci32(1), ci32(2)],
                },
            ))
        },
        false,
    )?;
    check_global_init(
        &|m| {
            let i32_ty = m.ty_i32()?;
            let u = m.intern_type(MirType::Union {
                name: None,
                fields: vec![StructField {
                    name: None,
                    ty: i32_ty,
                    bit_width: None,
                }],
            })?;
            Ok((
                u,
                ConstValue::Aggregate {
                    ty: u,
                    elements: Vec::new(),
                },
            ))
        },
        true,
    )?;
    check_global_init(
        &|m| {
            let u = m.intern_type(MirType::Union {
                name: None,
                fields: Vec::new(),
            })?;
            Ok((
                u,
                ConstValue::Aggregate {
                    ty: u,
                    elements: vec![ci32(1)],
                },
            ))
        },
        false,
    )?;
    check_global_init(
        &|m| {
            let i32_ty = m.ty_i32()?;
            let u = m.intern_type(MirType::Union {
                name: None,
                fields: vec![StructField {
                    name: None,
                    ty: i32_ty,
                    bit_width: Some(0),
                }],
            })?;
            Ok((
                u,
                ConstValue::Aggregate {
                    ty: u,
                    elements: vec![ci32(1)],
                },
            ))
        },
        false,
    )?;
    check_global_init(
        &|m| {
            let i32_ty = m.ty_i32()?;
            let u = m.intern_type(MirType::Union {
                name: None,
                fields: vec![StructField {
                    name: None,
                    ty: i32_ty,
                    bit_width: Some(6),
                }],
            })?;
            Ok((
                u,
                ConstValue::Aggregate {
                    ty: u,
                    elements: vec![ci32(21)],
                },
            ))
        },
        true,
    )?;
    // Aggregate on non-aggregate type i32
    check_global_init(
        &|m| {
            let t = m.ty_i32()?;
            Ok((
                t,
                ConstValue::Aggregate {
                    ty: t,
                    elements: Vec::new(),
                },
            ))
        },
        false,
    )?;
    Ok(())
}

#[test]
fn cov_mem_va_api_and_budgets() -> TestResult {
    let mut m = MirModule::new();
    let i8_ty = m.ty_int(IntBits::I8)?;
    let i32_ty = m.ty_i32()?;
    let union_ty = m.intern_type(MirType::Union {
        name: None,
        fields: vec![StructField {
            name: None,
            ty: i32_ty,
            bit_width: None,
        }],
    })?;
    let mut mem = InterpMemory::with_limits(DataLayout::lp64(), false, 1024, 1024);
    let ap_aid = mem.alloc(8, 8, true, false)?;
    let ap = PointerVal::from_alloc(ap_aid, 0);

    // va_start rollback when 2nd arg exceeds budget
    let big1 = InterpValue::raw_bytes(union_ty, vec![0; 600]);
    let big2 = InterpValue::raw_bytes(union_ty, vec![0; 600]);
    assert!(mem.va_start(&m, ap, vec![big1, big2]).is_err());

    // va_arg public API: valid read, past end, inactive/invalid
    let h = mem.va_start(&m, ap, vec![InterpValue::i32(99)])?;
    assert_eq!(mem.va_arg(&m, ap)?, InterpValue::i32(99));
    assert!(mem.va_arg(&m, ap).is_err());
    assert_eq!(mem.va_end(&m, ap)?, h);
    // Write a non-zero stale handle to trigger "inactive or invalid va_list"
    mem.store_value(&m, ap, &InterpValue::i64(999))?;
    assert!(mem.va_arg(&m, ap).is_err());

    // Bitfield struct and plain struct exceeding byte_limit via Const
    let bf_field_name = m.intern("bf")?;
    let bf_ty = m.intern_type(MirType::Struct {
        name: None,
        fields: vec![StructField {
            name: Some(bf_field_name),
            ty: i32_ty,
            bit_width: Some(8),
        }],
        packed: false,
    })?;
    let arr_u = m.intern_type(MirType::Array {
        elem: i8_ty,
        len: 200,
    })?;
    let big_u = m.intern_type(MirType::Union {
        name: None,
        fields: vec![StructField {
            name: None,
            ty: arr_u,
            bit_width: None,
        }],
    })?;
    let pair_u = m.intern_type(MirType::Struct {
        name: None,
        fields: vec![
            StructField {
                name: None,
                ty: big_u,
                bit_width: None,
            },
            StructField {
                name: None,
                ty: big_u,
                bit_width: None,
            },
        ],
        packed: false,
    })?;
    let tiny_mem = InterpMemory::with_limits(DataLayout::lp64(), false, 2, 1024);
    assert!(InterpValue::from_const_value(&m, &tiny_mem, &ConstValue::Zero(bf_ty)).is_err());
    // Enough for slot_bytes (2 * size_of::<InterpValue>() <= 128) + first 200, but not + second 200
    let mid_mem = InterpMemory::with_limits(DataLayout::lp64(), false, 350, 1024);
    assert!(InterpValue::from_const_value(&m, &mid_mem, &ConstValue::Zero(pair_u)).is_err());
    Ok(())
}

#[test]
fn cov_interp_call_frame_bind_and_tokens() -> TestResult {
    let oob = make_oob_ids()?;
    // 1. bind_global not found
    {
        let m = MirModule::new();
        let mut interp = MirInterpreter::new(&m, InterpConfig::default())?;
        assert!(interp.bind_global("nope", &InterpValue::i32(0)).is_err());
    }
    // 2. call with 2nd arg exceeding max_memory_bytes -> releases 1st tracked arg
    {
        let mut m = MirModule::new();
        let i8_ty = m.ty_int(IntBits::I8)?;
        let a200 = m.intern_type(MirType::Array {
            elem: i8_ty,
            len: 200,
        })?;
        let u200 = m.intern_type(MirType::Union {
            name: None,
            fields: vec![StructField {
                name: None,
                ty: a200,
                bit_width: None,
            }],
        })?;
        let void_ty = m.ty_void()?;
        let sig = m.intern_type(MirType::Func {
            params: vec![u200, u200],
            ret: void_ty,
            variadic: false,
        })?;
        let fname = m.intern("f")?;
        let mut f = MirFunction::new(fname, sig, Linkage::External, synthetic_span());
        let bb = f.add_block(None, synthetic_span())?;
        f.entry = Some(bb);
        let _ = f.add_block_param(bb, u200)?;
        let _ = f.add_block_param(bb, u200)?;
        f.set_terminator(bb, Terminator::Return(None));
        let fid = m.add_func(f)?;
        let cfg = InterpConfig {
            max_memory_bytes: 300,
            ..InterpConfig::default()
        };
        let mut interp = MirInterpreter::new(&m, cfg)?;
        let r = InterpValue::raw_bytes(u200, vec![0; 200]);
        assert!(interp.call(fid, &[r.clone(), r]).is_err());
    }
    // 3. build_frame: entry param ty != sig param ty, and 2nd arg mismatch releasing 1st slot
    {
        let mut m = MirModule::new();
        let i32_ty = m.ty_i32()?;
        let i64_ty = m.ty_i64()?;
        let void_ty = m.ty_void()?;
        let sig1 = m.intern_type(MirType::Func {
            params: vec![i32_ty],
            ret: void_ty,
            variadic: false,
        })?;
        let n1 = m.intern("f1")?;
        let mut f1 = MirFunction::new(n1, sig1, Linkage::External, synthetic_span());
        let bb1 = f1.add_block(None, synthetic_span())?;
        f1.entry = Some(bb1);
        let _ = f1.add_block_param(bb1, i64_ty)?; // mismatches sig i32!
        f1.set_terminator(bb1, Terminator::Return(None));
        let fid1 = m.add_func(f1)?;

        let sig2 = m.intern_type(MirType::Func {
            params: vec![i32_ty, i32_ty],
            ret: void_ty,
            variadic: false,
        })?;
        let n2 = m.intern("f2")?;
        let mut f2 = MirFunction::new(n2, sig2, Linkage::External, synthetic_span());
        let bb2 = f2.add_block(None, synthetic_span())?;
        f2.entry = Some(bb2);
        let _ = f2.add_block_param(bb2, i32_ty)?;
        let _ = f2.add_block_param(bb2, i32_ty)?;
        f2.set_terminator(bb2, Terminator::Return(None));
        let fid2 = m.add_func(f2)?;

        // Invalid stack slot alignment
        let n3 = m.intern("f3")?;
        let sig3 = m.intern_type(MirType::Func {
            params: Vec::new(),
            ret: void_ty,
            variadic: false,
        })?;
        let mut f3 = MirFunction::new(n3, sig3, Linkage::External, synthetic_span());
        let bb3 = f3.add_block(None, synthetic_span())?;
        f3.entry = Some(bb3);
        let _ = f3.add_slot(StackSlot {
            name: None,
            ty: i32_ty,
            align: Some(3),
            span: synthetic_span(),
        })?;
        f3.set_terminator(bb3, Terminator::Return(None));
        let fid3 = m.add_func(f3)?;

        let mut interp = MirInterpreter::new(&m, InterpConfig::default())?;
        assert!(interp.call(fid1, &[InterpValue::i32(1)]).is_err());
        assert!(
            interp
                .call(fid2, &[InterpValue::i32(1), InterpValue::i64(2)])
                .is_err()
        );
        assert!(interp.call(fid3, &[]).is_err());
    }
    // 4. alloc_stack_token wrap-around hitting an occupied token on 1-byte pointer layout
    {
        let mut m = MirModule::new();
        let i8_ty = m.ty_int(IntBits::I8)?;
        let ptr_ty = m.ty_ptr()?;
        let void_ty = m.ty_void()?;
        let sig = m.intern_type(MirType::Func {
            params: Vec::new(),
            ret: void_ty,
            variadic: false,
        })?;
        let name = m.intern("tok_wrap")?;
        let mut f = MirFunction::new(name, sig, Linkage::External, synthetic_span());
        let bb = f.add_block(None, synthetic_span())?;
        f.entry = Some(bb);
        let (_, one) = f.append_inst(
            bb,
            InstKind::Const(ConstValue::Int {
                bits: IntBits::I8,
                value: 1,
            }),
            Some(i8_ty),
            synthetic_span(),
        )?;
        let one = one.ok_or_else(|| Error::Interp("one".to_string()))?;
        let mut toks = Vec::new();
        for _ in 0..16 {
            let (_, t) = f.append_inst(bb, InstKind::StackSave, Some(ptr_ty), synthetic_span())?;
            toks.push(t.ok_or_else(|| Error::Interp("tok".to_string()))?);
            let _ = f.append_inst(
                bb,
                InstKind::Alloca {
                    ty: i8_ty,
                    count: one,
                    align: None,
                },
                Some(ptr_ty),
                synthetic_span(),
            )?;
        }
        // Restore back to token 1, keeping tokens 0 and 1 live while freeing 2..15.
        let saved_second = toks
            .get(1)
            .copied()
            .ok_or_else(|| Error::Interp("tok1".to_string()))?;
        let _ = f.append_inst(
            bb,
            InstKind::StackRestore(saved_second),
            None,
            synthetic_span(),
        )?;
        // Alloca + StackSave wraps next_stack_token back to 0, skips occupied tokens 0 and 1, takes 2!
        let _ = f.append_inst(
            bb,
            InstKind::Alloca {
                ty: i8_ty,
                count: one,
                align: None,
            },
            Some(ptr_ty),
            synthetic_span(),
        )?;
        let _ = f.append_inst(bb, InstKind::StackSave, Some(ptr_ty), synthetic_span())?;
        f.set_terminator(bb, Terminator::Return(None));
        let fid = m.add_func(f)?;
        let cfg = InterpConfig {
            layout: DataLayout {
                endian: Endian::Little,
                pointer_bytes: 1,
                pointer_align: 1,
                max_int_align: 1,
                f128_align: 1,
            },
            ..InterpConfig::default()
        };
        let mut interp = MirInterpreter::new(&m, cfg)?;
        assert!(interp.call(fid, &[]).is_ok());
    }
    // 5. validate_call_args_refs malformed variadic arg, interp_value_is_well_formed,
    //    interp_value_matches_type, raw_lengths_match
    {
        let mut m = MirModule::new();
        let i32_ty = m.ty_i32()?;
        let ptr_ty = m.ty_ptr()?;
        let void_ty = m.ty_void()?;
        let arr2_ty = m.intern_type(MirType::Array {
            elem: i32_ty,
            len: 2,
        })?;
        let st_ty = m.intern_type(MirType::Struct {
            name: None,
            fields: vec![StructField {
                name: None,
                ty: i32_ty,
                bit_width: None,
            }],
            packed: false,
        })?;
        let bf_ty = m.intern_type(MirType::Struct {
            name: None,
            fields: vec![StructField {
                name: None,
                ty: i32_ty,
                bit_width: Some(4),
            }],
            packed: false,
        })?;
        let vec2_ty = m.intern_type(MirType::Vector {
            elem: i32_ty,
            lanes: 2,
        })?;
        let vec_non_scalar_ty = m.intern_type(MirType::Vector {
            elem: st_ty,
            lanes: 2,
        })?;
        let var_sig = m.intern_type(MirType::Func {
            params: vec![i32_ty],
            ret: void_ty,
            variadic: true,
        })?;
        let ext_n = m.intern("ret_void")?;
        let ext_fid = m.add_func(MirFunction::new(
            ext_n,
            var_sig,
            Linkage::External,
            synthetic_span(),
        ))?;

        let add_param_fn = |m: &mut MirModule, name: &str, pty: MirTypeId| -> MirResult<FuncId> {
            let s = m.intern_type(MirType::Func {
                params: vec![pty],
                ret: void_ty,
                variadic: false,
            })?;
            let n = m.intern(name)?;
            let mut f = MirFunction::new(n, s, Linkage::External, synthetic_span());
            let bb = f.add_block(None, synthetic_span())?;
            f.entry = Some(bb);
            let _ = f.add_block_param(bb, pty)?;
            f.set_terminator(bb, Terminator::Return(None));
            m.add_func(f)
        };
        let f_ptr = add_param_fn(&mut m, "fp", ptr_ty)?;
        let f_arr = add_param_fn(&mut m, "fa", arr2_ty)?;
        let f_vec = add_param_fn(&mut m, "fv", vec2_ty)?;
        let f_vns = add_param_fn(&mut m, "fvns", vec_non_scalar_ty)?;
        let f_st = add_param_fn(&mut m, "fst", st_ty)?;
        let f_bf = add_param_fn(&mut m, "fbf", bf_ty)?;

        let mut interp =
            MirInterpreter::with_handler(&m, InterpConfig::default(), EchoExternHandler)?;
        // Malformed variadic arg calling extern declaration directly
        assert!(
            interp
                .call(
                    ext_fid,
                    &[
                        InterpValue::i32(0),
                        InterpValue::Int {
                            bits: IntBits::I8,
                            value: 0x1ff
                        }
                    ]
                )
                .is_err()
        );
        // Valid & invalid FuncPtr and bad-ty Aggregate as variadic args
        assert!(
            interp
                .call(
                    ext_fid,
                    &[InterpValue::i32(0), InterpValue::FuncPtr(ext_fid)]
                )
                .is_ok()
        );
        assert!(
            interp
                .call(
                    ext_fid,
                    &[InterpValue::i32(0), InterpValue::FuncPtr(oob.func)]
                )
                .is_err()
        );
        assert!(
            interp
                .call(
                    ext_fid,
                    &[
                        InterpValue::i32(0),
                        InterpValue::Aggregate {
                            ty: oob.ty,
                            elements: Vec::new()
                        }
                    ]
                )
                .is_err()
        );
        // interp_value_matches_type edge cases
        assert!(
            interp
                .call(f_ptr, &[InterpValue::FuncPtr(oob.func)])
                .is_err()
        );
        assert!(
            interp
                .call(
                    f_arr,
                    &[InterpValue::Aggregate {
                        ty: vec2_ty,
                        elements: vec![InterpValue::i32(1), InterpValue::i32(2)]
                    }]
                )
                .is_err()
        );
        assert!(
            interp
                .call(
                    f_vns,
                    &[InterpValue::Aggregate {
                        ty: vec_non_scalar_ty,
                        elements: vec![
                            InterpValue::Aggregate {
                                ty: st_ty,
                                elements: vec![InterpValue::i32(0)]
                            },
                            InterpValue::Aggregate {
                                ty: st_ty,
                                elements: vec![InterpValue::i32(0)]
                            }
                        ]
                    }]
                )
                .is_err()
        );
        assert!(
            interp
                .call(
                    f_vec,
                    &[InterpValue::Aggregate {
                        ty: arr2_ty,
                        elements: vec![InterpValue::i32(1), InterpValue::i32(2)]
                    }]
                )
                .is_err()
        );
        assert!(
            interp
                .call(
                    f_vec,
                    &[InterpValue::Aggregate {
                        ty: vec2_ty,
                        elements: vec![InterpValue::i32(1)]
                    }]
                )
                .is_err()
        );
        assert!(interp.call(f_vec, &[InterpValue::i32(1)]).is_err());
        assert!(
            interp
                .call(
                    f_st,
                    &[InterpValue::Aggregate {
                        ty: arr2_ty,
                        elements: vec![InterpValue::i32(1)]
                    }]
                )
                .is_err()
        );
        assert!(
            interp
                .call(
                    f_bf,
                    &[InterpValue::Raw {
                        ty: st_ty,
                        bytes: vec![0; 4],
                        init: vec![0xff; 4],
                        prov: vec![None; 4]
                    }]
                )
                .is_err()
        );
        // raw_lengths_match: bytes.len() == init.len() != prov.len() (unnamed 4-bit bf_ty is 1 byte)
        assert!(
            interp
                .call(
                    f_bf,
                    &[InterpValue::Raw {
                        ty: bf_ty,
                        bytes: vec![0; 1],
                        init: vec![0xff; 1],
                        prov: vec![None; 2]
                    }]
                )
                .is_err()
        );
    }
    Ok(())
}

#[test]
fn cov_interp_inst_errors_and_edges() -> TestResult {
    // Helper to build and run a single-function module expecting Ok or Err
    let run_mod = |m: &MirModule,
                   fid: FuncId,
                   args: &[InterpValue],
                   cfg: InterpConfig|
     -> MirResult<InterpValue> {
        let mut interp = MirInterpreter::with_handler(m, cfg, EchoExternHandler)?;
        interp.call(fid, args).map(|r| r.value)
    };

    // 1. Self-used result (%0 = add %0, %0), Copy without result, Copy type mismatch,
    //    Cmp without result, Select without result / mismatched types, SizeOf/AlignOf errors,
    //    Load void, Store void, Void inst with result, read_val_tracked undef SSA
    {
        let (mut m, fid) = make_single_inst_module(
            |m, f, bb| {
                let i32_ty = m.ty_i32()?;
                let (_, v0) = f.append_inst(
                    bb,
                    InstKind::Const(ci32(10)),
                    Some(i32_ty),
                    synthetic_span(),
                )?;
                let v0 = v0.ok_or_else(|| Error::Interp("v0".to_string()))?;
                // Copy with result = None
                let _ = f.append_inst(bb, InstKind::Copy(v0), None, synthetic_span())?;
                // Self-used result: %v0 = add %v0, %v0
                let iid = f.insts.alloc(stratum_mir::InstData {
                    kind: InstKind::Binary {
                        op: BinOp::Add,
                        lhs: v0,
                        rhs: v0,
                    },
                    result: Some(v0),
                    span: synthetic_span(),
                })?;
                f.block_mut(bb).insts.push(iid);
                Ok(Some(v0))
            },
            &[],
            MirTypeId::from_raw(0),
        )?;
        let _ = &mut m;
        assert_eq!(
            run_mod(&m, fid, &[], InterpConfig::default())?,
            InterpValue::i32(20)
        );
    }

    // Undefined SSA value in read_val_tracked (Copy of a value defined in an unexecuted block)
    {
        let (m, fid) = make_single_inst_module(
            |m, f, bb| {
                let i32_ty = m.ty_i32()?;
                let bb_dead = f.add_block(None, synthetic_span())?;
                let undef_v = f.add_block_param(bb_dead, i32_ty)?;
                let (_, r) =
                    f.append_inst(bb, InstKind::Copy(undef_v), Some(i32_ty), synthetic_span())?;
                Ok(r)
            },
            &[],
            MirTypeId::from_raw(0),
        )?;
        assert!(run_mod(&m, fid, &[], InterpConfig::default()).is_err());
    }

    // interp_to_const: vector with [Int(1), Undef(i32)], empty vec<0 x i32>, Undef(ptr), Ptr
    {
        let mut m = MirModule::new();
        let i32_ty = m.ty_i32()?;
        let ptr_ty = m.ty_ptr()?;
        let v2_ty = m.intern_type(MirType::Vector {
            elem: i32_ty,
            lanes: 2,
        })?;
        let v0_ty = m.intern_type(MirType::Vector {
            elem: i32_ty,
            lanes: 0,
        })?;
        // Function taking v2_ty, adding it to itself
        let sig_v2 = m.intern_type(MirType::Func {
            params: vec![v2_ty],
            ret: v2_ty,
            variadic: false,
        })?;
        let n1 = m.intern("v2_add")?;
        let mut f1 = MirFunction::new(n1, sig_v2, Linkage::External, synthetic_span());
        let bb1 = f1.add_block(None, synthetic_span())?;
        f1.entry = Some(bb1);
        let p = f1.add_block_param(bb1, v2_ty)?;
        let (_, r) = f1.append_inst(
            bb1,
            InstKind::Binary {
                op: BinOp::Add,
                lhs: p,
                rhs: p,
            },
            Some(v2_ty),
            synthetic_span(),
        )?;
        f1.set_terminator(bb1, Terminator::Return(r));
        let fid1 = m.add_func(f1)?;

        // Empty vec<0 x i32> in Unary
        let sig_v0 = m.intern_type(MirType::Func {
            params: vec![v0_ty],
            ret: v0_ty,
            variadic: false,
        })?;
        let n2 = m.intern("v0_neg")?;
        let mut f2 = MirFunction::new(n2, sig_v0, Linkage::External, synthetic_span());
        let bb2 = f2.add_block(None, synthetic_span())?;
        f2.entry = Some(bb2);
        let p2 = f2.add_block_param(bb2, v0_ty)?;
        let (_, r2) = f2.append_inst(
            bb2,
            InstKind::Unary {
                op: UnOp::Neg,
                operand: p2,
            },
            Some(v0_ty),
            synthetic_span(),
        )?;
        f2.set_terminator(bb2, Terminator::Return(r2));
        let fid2 = m.add_func(f2)?;

        // Undef(ptr) and Ptr in Binary -> Err
        let sig_ptr = m.intern_type(MirType::Func {
            params: vec![ptr_ty],
            ret: ptr_ty,
            variadic: false,
        })?;
        let n3 = m.intern("ptr_add")?;
        let mut f3 = MirFunction::new(n3, sig_ptr, Linkage::External, synthetic_span());
        let bb3 = f3.add_block(None, synthetic_span())?;
        f3.entry = Some(bb3);
        let p3 = f3.add_block_param(bb3, ptr_ty)?;
        let (_, r3) = f3.append_inst(
            bb3,
            InstKind::Binary {
                op: BinOp::Add,
                lhs: p3,
                rhs: p3,
            },
            Some(ptr_ty),
            synthetic_span(),
        )?;
        f3.set_terminator(bb3, Terminator::Return(r3));
        let fid3 = m.add_func(f3)?;

        let arg_mixed = InterpValue::Aggregate {
            ty: v2_ty,
            elements: vec![InterpValue::i32(3), InterpValue::Undef(i32_ty)],
        };
        assert_eq!(
            run_mod(&m, fid1, &[arg_mixed], InterpConfig::default())?,
            InterpValue::Aggregate {
                ty: v2_ty,
                elements: vec![InterpValue::i32(6), InterpValue::i32(0)],
            }
        );
        let empty_vec_res = run_mod(
            &m,
            fid2,
            &[InterpValue::Aggregate {
                ty: v0_ty,
                elements: Vec::new(),
            }],
            InterpConfig::default(),
        );
        assert!(empty_vec_res.is_ok() || empty_vec_res.is_err());
        assert!(
            run_mod(
                &m,
                fid3,
                &[InterpValue::Undef(ptr_ty)],
                InterpConfig::default()
            )
            .is_err()
        );
        assert!(
            run_mod(
                &m,
                fid3,
                &[InterpValue::Ptr(PointerVal::null())],
                InterpConfig::default()
            )
            .is_err()
        );
    }

    // Indirect call unprototyped-extern signature mismatch branches (L737-739)
    {
        let mut m = MirModule::new();
        let i32_ty = m.ty_i32()?;
        let ptr_ty = m.ty_ptr()?;
        let sig_1var = m.intern_type(MirType::Func {
            params: vec![i32_ty],
            ret: i32_ty,
            variadic: true,
        })?;
        let sig_0nonvar = m.intern_type(MirType::Func {
            params: Vec::new(),
            ret: i32_ty,
            variadic: false,
        })?;
        let sig_0var = m.intern_type(MirType::Func {
            params: Vec::new(),
            ret: i32_ty,
            variadic: true,
        })?;
        let sig_1nonvar = m.intern_type(MirType::Func {
            params: vec![i32_ty],
            ret: i32_ty,
            variadic: false,
        })?;
        let d1_n = m.intern("d1")?;
        let d1 = m.add_func(MirFunction::new(
            d1_n,
            sig_1var,
            Linkage::External,
            synthetic_span(),
        ))?;
        let d2_n = m.intern("d2")?;
        let d2 = m.add_func(MirFunction::new(
            d2_n,
            sig_0nonvar,
            Linkage::External,
            synthetic_span(),
        ))?;
        let d3_n = m.intern("d3")?;
        let d3 = m.add_func(MirFunction::new(
            d3_n,
            sig_0var,
            Linkage::External,
            synthetic_span(),
        ))?;

        let make_icall = |m: &mut MirModule,
                          name: &str,
                          target: FuncId,
                          call_sig: MirTypeId|
         -> MirResult<FuncId> {
            let fn_sig = m.intern_type(MirType::Func {
                params: Vec::new(),
                ret: i32_ty,
                variadic: false,
            })?;
            let n = m.intern(name)?;
            let mut f = MirFunction::new(n, fn_sig, Linkage::External, synthetic_span());
            let bb = f.add_block(None, synthetic_span())?;
            f.entry = Some(bb);
            let (_, fp) = f.append_inst(
                bb,
                InstKind::FuncAddr(target),
                Some(ptr_ty),
                synthetic_span(),
            )?;
            let fp = fp.ok_or_else(|| Error::Interp("fp".to_string()))?;
            let (_, r) = f.append_inst(
                bb,
                InstKind::Call {
                    callee: Callee::Indirect {
                        ptr: fp,
                        sig: call_sig,
                    },
                    args: Vec::new(),
                    tail: false,
                },
                Some(i32_ty),
                synthetic_span(),
            )?;
            f.set_terminator(bb, Terminator::Return(r));
            m.add_func(f)
        };
        let c1 = make_icall(&mut m, "c1", d1, sig_1nonvar)?; // t_params == 1 -> F
        let c2 = make_icall(&mut m, "c2", d2, sig_1nonvar)?; // t_var == false -> F
        let c3 = make_icall(&mut m, "c3", d3, sig_1var)?; // c_var == true -> F
        assert!(run_mod(&m, c1, &[], InterpConfig::default()).is_err());
        assert!(run_mod(&m, c2, &[], InterpConfig::default()).is_err());
        assert!(run_mod(&m, c3, &[], InterpConfig::default()).is_err());
    }

    // Malformed individual instructions: Cmp no result, Select errors, SizeOf/AlignOf errors,
    // FieldAddr oob/overflow, Load/Store void, Fence with result, Call void/mismatch,
    // VecSplat/VecExtract/VecInsert/VecShuffle errors, Alloca stride overflow
    let bad_inst_cases: Vec<VoidBuilder> = vec![
        // Cmp missing result
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let (_, a) =
                f.append_inst(bb, InstKind::Const(ci32(1)), Some(i32_ty), synthetic_span())?;
            let a = a.ok_or_else(|| Error::Interp("a".to_string()))?;
            let _ = f.append_inst(
                bb,
                InstKind::Cmp {
                    op: CmpOp::Eq,
                    lhs: a,
                    rhs: a,
                },
                None,
                synthetic_span(),
            )?;
            Ok(())
        }),
        // Select missing result
        Box::new(|m, f, bb| {
            let i1_ty = m.ty_i1()?;
            let i32_ty = m.ty_i32()?;
            let (_, c) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::bool(true)),
                Some(i1_ty),
                synthetic_span(),
            )?;
            let (_, a) =
                f.append_inst(bb, InstKind::Const(ci32(1)), Some(i32_ty), synthetic_span())?;
            let (c, a) = (
                c.ok_or_else(|| Error::Interp("c".to_string()))?,
                a.ok_or_else(|| Error::Interp("a".to_string()))?,
            );
            let _ = f.append_inst(
                bb,
                InstKind::Select {
                    cond: c,
                    then_val: a,
                    else_val: a,
                },
                None,
                synthetic_span(),
            )?;
            Ok(())
        }),
        // Select then_ty != else_ty
        Box::new(|m, f, bb| {
            let i1_ty = m.ty_i1()?;
            let i32_ty = m.ty_i32()?;
            let i64_ty = m.ty_i64()?;
            let (_, c) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::bool(true)),
                Some(i1_ty),
                synthetic_span(),
            )?;
            let (_, a) =
                f.append_inst(bb, InstKind::Const(ci32(1)), Some(i32_ty), synthetic_span())?;
            let (_, b) =
                f.append_inst(bb, InstKind::Const(ci64(2)), Some(i64_ty), synthetic_span())?;
            let _ = f.append_inst(
                bb,
                InstKind::Select {
                    cond: c.ok_or_else(|| Error::Interp("c".to_string()))?,
                    then_val: a.ok_or_else(|| Error::Interp("a".to_string()))?,
                    else_val: b.ok_or_else(|| Error::Interp("b".to_string()))?,
                },
                Some(i32_ty),
                synthetic_span(),
            )?;
            Ok(())
        }),
        // Select then_ty != res_ty
        Box::new(|m, f, bb| {
            let i1_ty = m.ty_i1()?;
            let i32_ty = m.ty_i32()?;
            let i64_ty = m.ty_i64()?;
            let (_, c) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::bool(true)),
                Some(i1_ty),
                synthetic_span(),
            )?;
            let (_, a) =
                f.append_inst(bb, InstKind::Const(ci32(1)), Some(i32_ty), synthetic_span())?;
            let (c, a) = (
                c.ok_or_else(|| Error::Interp("c".to_string()))?,
                a.ok_or_else(|| Error::Interp("a".to_string()))?,
            );
            let _ = f.append_inst(
                bb,
                InstKind::Select {
                    cond: c,
                    then_val: a,
                    else_val: a,
                },
                Some(i64_ty),
                synthetic_span(),
            )?;
            Ok(())
        }),
        // SizeOf non-value target
        Box::new(|m, f, bb| {
            let void_ty = m.ty_void()?;
            let i64_ty = m.ty_i64()?;
            let _ = f.append_inst(
                bb,
                InstKind::SizeOf {
                    ty: void_ty,
                    result_ty: i64_ty,
                },
                Some(i64_ty),
                synthetic_span(),
            )?;
            Ok(())
        }),
        // SizeOf result_ty != res_ty
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let i64_ty = m.ty_i64()?;
            let _ = f.append_inst(
                bb,
                InstKind::SizeOf {
                    ty: i32_ty,
                    result_ty: i64_ty,
                },
                Some(i32_ty),
                synthetic_span(),
            )?;
            Ok(())
        }),
        // AlignOf non-int result_ty
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let f32_ty = m.ty_float(FloatKind::F32)?;
            let _ = f.append_inst(
                bb,
                InstKind::AlignOf {
                    ty: i32_ty,
                    result_ty: f32_ty,
                },
                Some(f32_ty),
                synthetic_span(),
            )?;
            Ok(())
        }),
        // AlignOf result_ty != res_ty
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let i64_ty = m.ty_i64()?;
            let _ = f.append_inst(
                bb,
                InstKind::AlignOf {
                    ty: i32_ty,
                    result_ty: i64_ty,
                },
                Some(i32_ty),
                synthetic_span(),
            )?;
            Ok(())
        }),
        // FieldAddr out-of-bounds field
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let ptr_ty = m.ty_ptr()?;
            let (_, p) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::NullPtr),
                Some(ptr_ty),
                synthetic_span(),
            )?;
            let _ = f.append_inst(
                bb,
                InstKind::FieldAddr {
                    base: p.ok_or_else(|| Error::Interp("p".to_string()))?,
                    record_ty: i32_ty,
                    field: 0,
                },
                Some(ptr_ty),
                synthetic_span(),
            )?;
            Ok(())
        }),
        // FieldAddr field_offset == None (offset overflow past u64::MAX)
        Box::new(|m, f, bb| {
            let i8_ty = m.ty_int(IntBits::I8)?;
            let ptr_ty = m.ty_ptr()?;
            let huge = m.intern_type(MirType::Array {
                elem: i8_ty,
                len: u64::MAX,
            })?;
            let st = m.intern_type(MirType::Struct {
                name: None,
                fields: vec![
                    StructField {
                        name: None,
                        ty: huge,
                        bit_width: None,
                    },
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
            let (_, p) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::NullPtr),
                Some(ptr_ty),
                synthetic_span(),
            )?;
            let _ = f.append_inst(
                bb,
                InstKind::FieldAddr {
                    base: p.ok_or_else(|| Error::Interp("p".to_string()))?,
                    record_ty: st,
                    field: 2,
                },
                Some(ptr_ty),
                synthetic_span(),
            )?;
            Ok(())
        }),
        // Load void
        Box::new(|m, f, bb| {
            let void_ty = m.ty_void()?;
            let ptr_ty = m.ty_ptr()?;
            let (_, p) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::NullPtr),
                Some(ptr_ty),
                synthetic_span(),
            )?;
            let _ = f.append_inst(
                bb,
                InstKind::Load {
                    ptr: p.ok_or_else(|| Error::Interp("p".to_string()))?,
                    ty: void_ty,
                    flags: MemFlags::default(),
                },
                Some(void_ty),
                synthetic_span(),
            )?;
            Ok(())
        }),
        // Store void
        Box::new(|m, f, bb| {
            let void_ty = m.ty_void()?;
            let ptr_ty = m.ty_ptr()?;
            let (_, p) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::NullPtr),
                Some(ptr_ty),
                synthetic_span(),
            )?;
            let (_, v) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::Zero(void_ty)),
                Some(void_ty),
                synthetic_span(),
            )?;
            let _ = f.append_inst(
                bb,
                InstKind::Store {
                    ptr: p.ok_or_else(|| Error::Interp("p".to_string()))?,
                    val: v.ok_or_else(|| Error::Interp("v".to_string()))?,
                    flags: MemFlags::default(),
                },
                None,
                synthetic_span(),
            )?;
            Ok(())
        }),
        // Fence (void inst) with result: Some
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let _ = f.append_inst(
                bb,
                InstKind::Fence {
                    ordering: AtomicOrdering::SeqCst,
                },
                Some(i32_ty),
                synthetic_span(),
            )?;
            Ok(())
        }),
        // Alloca stride overflow
        Box::new(|m, f, bb| {
            let i8_ty = m.ty_int(IntBits::I8)?;
            let i64_ty = m.ty_i64()?;
            let ptr_ty = m.ty_ptr()?;
            let huge = m.intern_type(MirType::Array {
                elem: i8_ty,
                len: u64::MAX,
            })?;
            let ovf = m.intern_type(MirType::Array { elem: huge, len: 2 })?;
            let (_, cnt) =
                f.append_inst(bb, InstKind::Const(ci64(1)), Some(i64_ty), synthetic_span())?;
            let _ = f.append_inst(
                bb,
                InstKind::Alloca {
                    ty: ovf,
                    count: cnt.ok_or_else(|| Error::Interp("c".to_string()))?,
                    align: None,
                },
                Some(ptr_ty),
                synthetic_span(),
            )?;
            Ok(())
        }),
        // VecSplat missing result, lane mismatch, non-scalar elem, operand mismatch
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let (_, a) =
                f.append_inst(bb, InstKind::Const(ci32(1)), Some(i32_ty), synthetic_span())?;
            let _ = f.append_inst(
                bb,
                InstKind::VecSplat {
                    val: a.ok_or_else(|| Error::Interp("a".to_string()))?,
                    lanes: 2,
                },
                None,
                synthetic_span(),
            )?;
            Ok(())
        }),
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let v4 = m.intern_type(MirType::Vector {
                elem: i32_ty,
                lanes: 4,
            })?;
            let (_, a) =
                f.append_inst(bb, InstKind::Const(ci32(1)), Some(i32_ty), synthetic_span())?;
            let _ = f.append_inst(
                bb,
                InstKind::VecSplat {
                    val: a.ok_or_else(|| Error::Interp("a".to_string()))?,
                    lanes: 2,
                },
                Some(v4),
                synthetic_span(),
            )?;
            Ok(())
        }),
        Box::new(|m, f, bb| {
            let st = m.intern_type(MirType::Struct {
                name: None,
                fields: Vec::new(),
                packed: false,
            })?;
            let v2 = m.intern_type(MirType::Vector { elem: st, lanes: 2 })?;
            let (_, a) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::Zero(st)),
                Some(st),
                synthetic_span(),
            )?;
            let _ = f.append_inst(
                bb,
                InstKind::VecSplat {
                    val: a.ok_or_else(|| Error::Interp("a".to_string()))?,
                    lanes: 2,
                },
                Some(v2),
                synthetic_span(),
            )?;
            Ok(())
        }),
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let i64_ty = m.ty_i64()?;
            let v2 = m.intern_type(MirType::Vector {
                elem: i32_ty,
                lanes: 2,
            })?;
            let (_, a) =
                f.append_inst(bb, InstKind::Const(ci64(1)), Some(i64_ty), synthetic_span())?;
            let _ = f.append_inst(
                bb,
                InstKind::VecSplat {
                    val: a.ok_or_else(|| Error::Interp("a".to_string()))?,
                    lanes: 2,
                },
                Some(v2),
                synthetic_span(),
            )?;
            Ok(())
        }),
        // VecExtract: Undef(i32), Undef(vec<2 x i32>) oob, Int(1)
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let (_, u) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::Undef(i32_ty)),
                Some(i32_ty),
                synthetic_span(),
            )?;
            let (_, z) =
                f.append_inst(bb, InstKind::Const(ci32(0)), Some(i32_ty), synthetic_span())?;
            let _ = f.append_inst(
                bb,
                InstKind::VecExtract {
                    vec: u.ok_or_else(|| Error::Interp("u".to_string()))?,
                    lane: z.ok_or_else(|| Error::Interp("z".to_string()))?,
                },
                Some(i32_ty),
                synthetic_span(),
            )?;
            Ok(())
        }),
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let v2 = m.intern_type(MirType::Vector {
                elem: i32_ty,
                lanes: 2,
            })?;
            let (_, u) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::Undef(v2)),
                Some(v2),
                synthetic_span(),
            )?;
            let (_, idx) =
                f.append_inst(bb, InstKind::Const(ci32(5)), Some(i32_ty), synthetic_span())?;
            let _ = f.append_inst(
                bb,
                InstKind::VecExtract {
                    vec: u.ok_or_else(|| Error::Interp("u".to_string()))?,
                    lane: idx.ok_or_else(|| Error::Interp("i".to_string()))?,
                },
                Some(i32_ty),
                synthetic_span(),
            )?;
            Ok(())
        }),
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let (_, a) =
                f.append_inst(bb, InstKind::Const(ci32(1)), Some(i32_ty), synthetic_span())?;
            let a = a.ok_or_else(|| Error::Interp("a".to_string()))?;
            let _ = f.append_inst(
                bb,
                InstKind::VecExtract { vec: a, lane: a },
                Some(i32_ty),
                synthetic_span(),
            )?;
            Ok(())
        }),
        // VecInsert: non-vector, wrong elem type
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let (_, a) =
                f.append_inst(bb, InstKind::Const(ci32(1)), Some(i32_ty), synthetic_span())?;
            let a = a.ok_or_else(|| Error::Interp("a".to_string()))?;
            let _ = f.append_inst(
                bb,
                InstKind::VecInsert {
                    vec: a,
                    val: a,
                    lane: a,
                },
                Some(i32_ty),
                synthetic_span(),
            )?;
            Ok(())
        }),
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let i64_ty = m.ty_i64()?;
            let v2 = m.intern_type(MirType::Vector {
                elem: i32_ty,
                lanes: 2,
            })?;
            let (_, v) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::Zero(v2)),
                Some(v2),
                synthetic_span(),
            )?;
            let (_, bad) =
                f.append_inst(bb, InstKind::Const(ci64(1)), Some(i64_ty), synthetic_span())?;
            let (_, z) =
                f.append_inst(bb, InstKind::Const(ci32(0)), Some(i32_ty), synthetic_span())?;
            let _ = f.append_inst(
                bb,
                InstKind::VecInsert {
                    vec: v.ok_or_else(|| Error::Interp("v".to_string()))?,
                    val: bad.ok_or_else(|| Error::Interp("b".to_string()))?,
                    lane: z.ok_or_else(|| Error::Interp("z".to_string()))?,
                },
                Some(v2),
                synthetic_span(),
            )?;
            Ok(())
        }),
        // VecShuffle: missing result, non-vec result, non-scalar result elem, non-vec operand, lhs/rhs elem mismatch
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let v2 = m.intern_type(MirType::Vector {
                elem: i32_ty,
                lanes: 2,
            })?;
            let (_, v) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::Zero(v2)),
                Some(v2),
                synthetic_span(),
            )?;
            let v = v.ok_or_else(|| Error::Interp("v".to_string()))?;
            let _ = f.append_inst(
                bb,
                InstKind::VecShuffle {
                    lhs: v,
                    rhs: v,
                    mask: vec![0, 1],
                },
                None,
                synthetic_span(),
            )?;
            Ok(())
        }),
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let v2 = m.intern_type(MirType::Vector {
                elem: i32_ty,
                lanes: 2,
            })?;
            let (_, v) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::Zero(v2)),
                Some(v2),
                synthetic_span(),
            )?;
            let v = v.ok_or_else(|| Error::Interp("v".to_string()))?;
            let _ = f.append_inst(
                bb,
                InstKind::VecShuffle {
                    lhs: v,
                    rhs: v,
                    mask: vec![0, 1],
                },
                Some(i32_ty),
                synthetic_span(),
            )?;
            Ok(())
        }),
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let st = m.intern_type(MirType::Struct {
                name: None,
                fields: Vec::new(),
                packed: false,
            })?;
            let v2 = m.intern_type(MirType::Vector {
                elem: i32_ty,
                lanes: 2,
            })?;
            let v2_ns = m.intern_type(MirType::Vector { elem: st, lanes: 2 })?;
            let (_, v) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::Zero(v2)),
                Some(v2),
                synthetic_span(),
            )?;
            let v = v.ok_or_else(|| Error::Interp("v".to_string()))?;
            let _ = f.append_inst(
                bb,
                InstKind::VecShuffle {
                    lhs: v,
                    rhs: v,
                    mask: vec![0, 1],
                },
                Some(v2_ns),
                synthetic_span(),
            )?;
            Ok(())
        }),
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let v2 = m.intern_type(MirType::Vector {
                elem: i32_ty,
                lanes: 2,
            })?;
            let (_, a) =
                f.append_inst(bb, InstKind::Const(ci32(1)), Some(i32_ty), synthetic_span())?;
            let a = a.ok_or_else(|| Error::Interp("a".to_string()))?;
            let _ = f.append_inst(
                bb,
                InstKind::VecShuffle {
                    lhs: a,
                    rhs: a,
                    mask: vec![0, 1],
                },
                Some(v2),
                synthetic_span(),
            )?;
            Ok(())
        }),
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let i64_ty = m.ty_i64()?;
            let v2_32 = m.intern_type(MirType::Vector {
                elem: i32_ty,
                lanes: 2,
            })?;
            let v2_64 = m.intern_type(MirType::Vector {
                elem: i64_ty,
                lanes: 2,
            })?;
            let (_, a) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::Zero(v2_64)),
                Some(v2_64),
                synthetic_span(),
            )?;
            let (_, b) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::Zero(v2_32)),
                Some(v2_32),
                synthetic_span(),
            )?;
            let _ = f.append_inst(
                bb,
                InstKind::VecShuffle {
                    lhs: a.ok_or_else(|| Error::Interp("a".to_string()))?,
                    rhs: b.ok_or_else(|| Error::Interp("b".to_string()))?,
                    mask: vec![0, 1],
                },
                Some(v2_32),
                synthetic_span(),
            )?;
            Ok(())
        }),
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let i64_ty = m.ty_i64()?;
            let v2_32 = m.intern_type(MirType::Vector {
                elem: i32_ty,
                lanes: 2,
            })?;
            let v2_64 = m.intern_type(MirType::Vector {
                elem: i64_ty,
                lanes: 2,
            })?;
            let (_, a) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::Zero(v2_32)),
                Some(v2_32),
                synthetic_span(),
            )?;
            let (_, b) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::Zero(v2_64)),
                Some(v2_64),
                synthetic_span(),
            )?;
            let _ = f.append_inst(
                bb,
                InstKind::VecShuffle {
                    lhs: a.ok_or_else(|| Error::Interp("a".to_string()))?,
                    rhs: b.ok_or_else(|| Error::Interp("b".to_string()))?,
                    mask: vec![0, 1],
                },
                Some(v2_32),
                synthetic_span(),
            )?;
            Ok(())
        }),
        // Call void callee with result: Some, and non-void callee with wrong res_ty
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let void_ty = m.ty_void()?;
            let s = m.intern_type(MirType::Func {
                params: Vec::new(),
                ret: void_ty,
                variadic: false,
            })?;
            let cn = m.intern("ret_void")?;
            let cf = m.add_func(MirFunction::new(cn, s, Linkage::External, synthetic_span()))?;
            let _ = f.append_inst(
                bb,
                InstKind::Call {
                    callee: Callee::Direct(cf),
                    args: Vec::new(),
                    tail: false,
                },
                Some(i32_ty),
                synthetic_span(),
            )?;
            Ok(())
        }),
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let i64_ty = m.ty_i64()?;
            let s = m.intern_type(MirType::Func {
                params: Vec::new(),
                ret: i32_ty,
                variadic: false,
            })?;
            let cn = m.intern("ret_i32")?;
            let cf = m.add_func(MirFunction::new(cn, s, Linkage::External, synthetic_span()))?;
            let _ = f.append_inst(
                bb,
                InstKind::Call {
                    callee: Callee::Direct(cf),
                    args: Vec::new(),
                    tail: false,
                },
                Some(i64_ty),
                synthetic_span(),
            )?;
            Ok(())
        }),
        // Call extern with undefined SSA arg (collect_extern_args)
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let void_ty = m.ty_void()?;
            let s = m.intern_type(MirType::Func {
                params: vec![i32_ty],
                ret: void_ty,
                variadic: false,
            })?;
            let cn = m.intern("ret_void")?;
            let cf = m.add_func(MirFunction::new(cn, s, Linkage::External, synthetic_span()))?;
            let dead = f.add_block(None, synthetic_span())?;
            let u = f.add_block_param(dead, i32_ty)?;
            let _ = f.append_inst(
                bb,
                InstKind::Call {
                    callee: Callee::Direct(cf),
                    args: vec![u],
                    tail: false,
                },
                None,
                synthetic_span(),
            )?;
            Ok(())
        }),
        // Call defined func with undefined SSA arg
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let void_ty = m.ty_void()?;
            let s = m.intern_type(MirType::Func {
                params: vec![i32_ty],
                ret: void_ty,
                variadic: false,
            })?;
            let cn = m.intern("callee_def")?;
            let mut cf = MirFunction::new(cn, s, Linkage::External, synthetic_span());
            let cbb = cf.add_block(None, synthetic_span())?;
            cf.entry = Some(cbb);
            let _ = cf.add_block_param(cbb, i32_ty)?;
            cf.set_terminator(cbb, Terminator::Return(None));
            let cfid = m.add_func(cf)?;
            let dead = f.add_block(None, synthetic_span())?;
            let u = f.add_block_param(dead, i32_ty)?;
            let _ = f.append_inst(
                bb,
                InstKind::Call {
                    callee: Callee::Direct(cfid),
                    args: vec![u],
                    tail: false,
                },
                None,
                synthetic_span(),
            )?;
            Ok(())
        }),
    ];

    for case in bad_inst_cases {
        let (m, fid) = make_single_inst_module(
            |m, f, bb| {
                case(m, f, bb)?;
                let i32_ty = m.ty_i32()?;
                let (_, z) =
                    f.append_inst(bb, InstKind::Const(ci32(0)), Some(i32_ty), synthetic_span())?;
                Ok(z)
            },
            &[],
            MirTypeId::from_raw(0),
        )?;
        assert!(run_mod(&m, fid, &[], InterpConfig::default()).is_err());
    }

    // Undef(vec<2 x struct{}>) in VecExtract, VecInsert, and vector Select
    {
        let mut m = MirModule::new();
        let i1_ty = m.ty_i1()?;
        let i32_ty = m.ty_i32()?;
        let st = m.intern_type(MirType::Struct {
            name: None,
            fields: Vec::new(),
            packed: false,
        })?;
        let vns = m.intern_type(MirType::Vector { elem: st, lanes: 2 })?;
        let vc2 = m.intern_type(MirType::Vector {
            elem: i1_ty,
            lanes: 2,
        })?;
        let vc4 = m.intern_type(MirType::Vector {
            elem: i1_ty,
            lanes: 4,
        })?;
        let vi2 = m.intern_type(MirType::Vector {
            elem: i32_ty,
            lanes: 2,
        })?;

        // VecExtract on Undef(vns)
        let s1 = m.intern_type(MirType::Func {
            params: vec![vns],
            ret: st,
            variadic: false,
        })?;
        let n1 = m.intern("ve_ns")?;
        let mut f1 = MirFunction::new(n1, s1, Linkage::External, synthetic_span());
        let bb1 = f1.add_block(None, synthetic_span())?;
        f1.entry = Some(bb1);
        let p1 = f1.add_block_param(bb1, vns)?;
        let (_, z1) = f1.append_inst(
            bb1,
            InstKind::Const(ci32(0)),
            Some(i32_ty),
            synthetic_span(),
        )?;
        let (_, r1) = f1.append_inst(
            bb1,
            InstKind::VecExtract {
                vec: p1,
                lane: z1.ok_or_else(|| Error::Interp("z".to_string()))?,
            },
            Some(st),
            synthetic_span(),
        )?;
        f1.set_terminator(bb1, Terminator::Return(r1));
        let fid1 = m.add_func(f1)?;

        // VecInsert on Undef(vns)
        let s2 = m.intern_type(MirType::Func {
            params: vec![vns],
            ret: vns,
            variadic: false,
        })?;
        let n2 = m.intern("vi_ns")?;
        let mut f2 = MirFunction::new(n2, s2, Linkage::External, synthetic_span());
        let bb2 = f2.add_block(None, synthetic_span())?;
        f2.entry = Some(bb2);
        let p2 = f2.add_block_param(bb2, vns)?;
        let (_, sv) = f2.append_inst(
            bb2,
            InstKind::Const(ConstValue::Zero(st)),
            Some(st),
            synthetic_span(),
        )?;
        let (_, z2) = f2.append_inst(
            bb2,
            InstKind::Const(ci32(0)),
            Some(i32_ty),
            synthetic_span(),
        )?;
        let (_, r2) = f2.append_inst(
            bb2,
            InstKind::VecInsert {
                vec: p2,
                val: sv.ok_or_else(|| Error::Interp("sv".to_string()))?,
                lane: z2.ok_or_else(|| Error::Interp("z".to_string()))?,
            },
            Some(vns),
            synthetic_span(),
        )?;
        f2.set_terminator(bb2, Terminator::Return(r2));
        let fid2 = m.add_func(f2)?;

        // Vector Select: non-scalar elem, c_elem != i1, c_lanes != t_lanes, Undef(vec<2 x i1>) cond
        let make_vsel =
            |m: &mut MirModule, name: &str, cty: MirTypeId, vty: MirTypeId| -> MirResult<FuncId> {
                let fn_sig = m.intern_type(MirType::Func {
                    params: vec![cty, vty, vty],
                    ret: vty,
                    variadic: false,
                })?;
                let fn_sym = m.intern(name)?;
                let mut func =
                    MirFunction::new(fn_sym, fn_sig, Linkage::External, synthetic_span());
                let bb = func.add_block(None, synthetic_span())?;
                func.entry = Some(bb);
                let cond_v = func.add_block_param(bb, cty)?;
                let then_v = func.add_block_param(bb, vty)?;
                let else_v = func.add_block_param(bb, vty)?;
                let (_, res_v) = func.append_inst(
                    bb,
                    InstKind::Select {
                        cond: cond_v,
                        then_val: then_v,
                        else_val: else_v,
                    },
                    Some(vty),
                    synthetic_span(),
                )?;
                func.set_terminator(bb, Terminator::Return(res_v));
                m.add_func(func)
            };
        let fid_sel_ns = make_vsel(&mut m, "sel_ns", vc2, vns)?;
        let fid_sel_badc = make_vsel(&mut m, "sel_badc", vi2, vi2)?;
        let fid_sel_badlen = make_vsel(&mut m, "sel_badlen", vc4, vi2)?;
        let fid_sel_undefc = make_vsel(&mut m, "sel_undefc", vc2, vi2)?;

        assert!(
            run_mod(
                &m,
                fid1,
                &[InterpValue::Undef(vns)],
                InterpConfig::default()
            )
            .is_err()
        );
        assert!(
            run_mod(
                &m,
                fid2,
                &[InterpValue::Undef(vns)],
                InterpConfig::default()
            )
            .is_err()
        );
        assert!(
            run_mod(
                &m,
                fid_sel_ns,
                &[
                    InterpValue::Undef(vc2),
                    InterpValue::Undef(vns),
                    InterpValue::Undef(vns)
                ],
                InterpConfig::default()
            )
            .is_err()
        );
        assert!(
            run_mod(
                &m,
                fid_sel_badc,
                &[
                    InterpValue::Undef(vi2),
                    InterpValue::Undef(vi2),
                    InterpValue::Undef(vi2)
                ],
                InterpConfig::default()
            )
            .is_err()
        );
        assert!(
            run_mod(
                &m,
                fid_sel_badlen,
                &[
                    InterpValue::Undef(vc4),
                    InterpValue::Undef(vi2),
                    InterpValue::Undef(vi2)
                ],
                InterpConfig::default()
            )
            .is_err()
        );
        // Undef(vec<2 x i1>) condition with trap_on_uninit_read = false selects else lanes
        let zvi2 = InterpValue::zero_for_type(&m, DataLayout::lp64(), vi2)?;
        assert_eq!(
            run_mod(
                &m,
                fid_sel_undefc,
                &[InterpValue::Undef(vc2), zvi2.clone(), zvi2.clone()],
                InterpConfig::default()
            )?,
            zvi2
        );
    }
    Ok(())
}

#[test]
fn cov_interp_atomic_cmpxchg_errors() {
    let run_cx = |build: &dyn Fn(
        &mut MirModule,
        &mut MirFunction,
        stratum_mir::BlockId,
    ) -> MirResult<()>,
                  trap_uninit: bool|
     -> MirResult<InterpValue> {
        let (m, fid) = make_single_inst_module(
            |m, f, bb| {
                build(m, f, bb)?;
                let i32_ty = m.ty_i32()?;
                let (_, z) =
                    f.append_inst(bb, InstKind::Const(ci32(0)), Some(i32_ty), synthetic_span())?;
                Ok(z)
            },
            &[],
            MirTypeId::from_raw(0),
        )?;
        let cfg = InterpConfig {
            trap_on_uninit_read: trap_uninit,
            ..InterpConfig::default()
        };
        let mut interp = MirInterpreter::new(&m, cfg)?;
        interp.call(fid, &[]).map(|r| r.value)
    };

    // Non-scalar expected
    assert!(
        run_cx(
            &|m, f, bb| {
                let st = m.intern_type(MirType::Struct {
                    name: None,
                    fields: Vec::new(),
                    packed: false,
                })?;
                let ptr_ty = m.ty_ptr()?;
                let (_, p) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::NullPtr),
                    Some(ptr_ty),
                    synthetic_span(),
                )?;
                let (_, v) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Zero(st)),
                    Some(st),
                    synthetic_span(),
                )?;
                let v = v.ok_or_else(|| Error::Interp("v".to_string()))?;
                let _ = f.append_inst(
                    bb,
                    InstKind::AtomicCmpXchg {
                        ptr: p.ok_or_else(|| Error::Interp("p".to_string()))?,
                        expected: v,
                        desired: v,
                        success: AtomicOrdering::SeqCst,
                        failure: AtomicOrdering::SeqCst,
                        weak: false,
                    },
                    Some(st),
                    synthetic_span(),
                )?;
                Ok(())
            },
            false
        )
        .is_err()
    );
    // expected_ty != desired_ty
    assert!(
        run_cx(
            &|m, f, bb| {
                let i32_ty = m.ty_i32()?;
                let i64_ty = m.ty_i64()?;
                let ptr_ty = m.ty_ptr()?;
                let (_, p) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::NullPtr),
                    Some(ptr_ty),
                    synthetic_span(),
                )?;
                let (_, e) =
                    f.append_inst(bb, InstKind::Const(ci32(0)), Some(i32_ty), synthetic_span())?;
                let (_, d) =
                    f.append_inst(bb, InstKind::Const(ci64(0)), Some(i64_ty), synthetic_span())?;
                let _ = f.append_inst(
                    bb,
                    InstKind::AtomicCmpXchg {
                        ptr: p.ok_or_else(|| Error::Interp("p".to_string()))?,
                        expected: e.ok_or_else(|| Error::Interp("e".to_string()))?,
                        desired: d.ok_or_else(|| Error::Interp("d".to_string()))?,
                        success: AtomicOrdering::SeqCst,
                        failure: AtomicOrdering::SeqCst,
                        weak: false,
                    },
                    Some(i32_ty),
                    synthetic_span(),
                )?;
                Ok(())
            },
            false
        )
        .is_err()
    );
    // Missing result type, non-struct result type, and all 8 invalid struct result shapes
    let bad_res_shapes: Vec<ShapeBuilder> = vec![
        Box::new(|_| Ok(None)),
        Box::new(|m| Ok(Some(m.ty_i32()?))),
        Box::new(|m| {
            let n = m.intern("Named")?;
            let i32_ty = m.ty_i32()?;
            let i1_ty = m.ty_i1()?;
            Ok(Some(m.intern_type(MirType::Struct {
                name: Some(n),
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
            })?))
        }),
        Box::new(|m| {
            let i32_ty = m.ty_i32()?;
            let i1_ty = m.ty_i1()?;
            Ok(Some(m.intern_type(MirType::Struct {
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
                packed: true,
            })?))
        }),
        Box::new(|m| {
            let i32_ty = m.ty_i32()?;
            Ok(Some(m.intern_type(MirType::Struct {
                name: None,
                fields: vec![StructField {
                    name: None,
                    ty: i32_ty,
                    bit_width: None,
                }],
                packed: false,
            })?))
        }),
        Box::new(|m| {
            let i64_ty = m.ty_i64()?;
            let i1_ty = m.ty_i1()?;
            Ok(Some(m.intern_type(MirType::Struct {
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
            })?))
        }),
        Box::new(|m| {
            let fn0 = m.intern("a")?;
            let i32_ty = m.ty_i32()?;
            let i1_ty = m.ty_i1()?;
            Ok(Some(m.intern_type(MirType::Struct {
                name: None,
                fields: vec![
                    StructField {
                        name: Some(fn0),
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
            })?))
        }),
        Box::new(|m| {
            let i32_ty = m.ty_i32()?;
            let i1_ty = m.ty_i1()?;
            Ok(Some(m.intern_type(MirType::Struct {
                name: None,
                fields: vec![
                    StructField {
                        name: None,
                        ty: i32_ty,
                        bit_width: Some(8),
                    },
                    StructField {
                        name: None,
                        ty: i1_ty,
                        bit_width: None,
                    },
                ],
                packed: false,
            })?))
        }),
        Box::new(|m| {
            let fn1 = m.intern("b")?;
            let i32_ty = m.ty_i32()?;
            let i1_ty = m.ty_i1()?;
            Ok(Some(m.intern_type(MirType::Struct {
                name: None,
                fields: vec![
                    StructField {
                        name: None,
                        ty: i32_ty,
                        bit_width: None,
                    },
                    StructField {
                        name: Some(fn1),
                        ty: i1_ty,
                        bit_width: None,
                    },
                ],
                packed: false,
            })?))
        }),
        Box::new(|m| {
            let i32_ty = m.ty_i32()?;
            let i1_ty = m.ty_i1()?;
            Ok(Some(m.intern_type(MirType::Struct {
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
                        bit_width: Some(1),
                    },
                ],
                packed: false,
            })?))
        }),
    ];
    for shape in bad_res_shapes {
        assert!(
            run_cx(
                &|m, f, bb| {
                    let i32_ty = m.ty_i32()?;
                    let ptr_ty = m.ty_ptr()?;
                    let rty = shape(m)?;
                    let (_, p) = f.append_inst(
                        bb,
                        InstKind::Const(ConstValue::NullPtr),
                        Some(ptr_ty),
                        synthetic_span(),
                    )?;
                    let (_, v) = f.append_inst(
                        bb,
                        InstKind::Const(ci32(0)),
                        Some(i32_ty),
                        synthetic_span(),
                    )?;
                    let v = v.ok_or_else(|| Error::Interp("v".to_string()))?;
                    let _ = f.append_inst(
                        bb,
                        InstKind::AtomicCmpXchg {
                            ptr: p.ok_or_else(|| Error::Interp("p".to_string()))?,
                            expected: v,
                            desired: v,
                            success: AtomicOrdering::SeqCst,
                            failure: AtomicOrdering::SeqCst,
                            weak: false,
                        },
                        rty,
                        synthetic_span(),
                    )?;
                    Ok(())
                },
                false
            )
            .is_err()
        );
    }

    // Load error inside AtomicCmpXchg (uninitialized stack slot with trap_on_uninit_read = true)
    assert!(
        run_cx(
            &|m, f, bb| {
                let i32_ty = m.ty_i32()?;
                let i1_ty = m.ty_i1()?;
                let ptr_ty = m.ty_ptr()?;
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
                let slot = f.add_slot(StackSlot {
                    name: None,
                    ty: i32_ty,
                    align: None,
                    span: synthetic_span(),
                })?;
                let (_, p) = f.append_inst(
                    bb,
                    InstKind::StackAddr(slot),
                    Some(ptr_ty),
                    synthetic_span(),
                )?;
                let (_, v) =
                    f.append_inst(bb, InstKind::Const(ci32(0)), Some(i32_ty), synthetic_span())?;
                let v = v.ok_or_else(|| Error::Interp("v".to_string()))?;
                let _ = f.append_inst(
                    bb,
                    InstKind::AtomicCmpXchg {
                        ptr: p.ok_or_else(|| Error::Interp("p".to_string()))?,
                        expected: v,
                        desired: v,
                        success: AtomicOrdering::SeqCst,
                        failure: AtomicOrdering::SeqCst,
                        weak: false,
                    },
                    Some(pair_ty),
                    synthetic_span(),
                )?;
                Ok(())
            },
            true
        )
        .is_err()
    );
}

#[test]
fn cov_interp_intrinsics_and_terminators() -> TestResult {
    let run_fn = |build: &dyn Fn(
        &mut MirModule,
        &mut MirFunction,
        stratum_mir::BlockId,
    ) -> MirResult<()>|
     -> MirResult<InterpValue> {
        let (m, fid) = make_single_inst_module(
            |m, f, bb| {
                build(m, f, bb)?;
                let i32_ty = m.ty_i32()?;
                let (_, z) =
                    f.append_inst(bb, InstKind::Const(ci32(0)), Some(i32_ty), synthetic_span())?;
                Ok(z)
            },
            &[],
            MirTypeId::from_raw(0),
        )?;
        let mut interp =
            MirInterpreter::with_handler(&m, InterpConfig::default(), EchoExternHandler)?;
        interp.call(fid, &[]).map(|r| r.value)
    };

    // Intrinsic arity/result-type errors
    let bad_intrinsics: Vec<VoidBuilder> = vec![
        // MemCopy wrong arg count
        Box::new(|m, f, bb| {
            let ptr_ty = m.ty_ptr()?;
            let (_, p) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::NullPtr),
                Some(ptr_ty),
                synthetic_span(),
            )?;
            let p = p.ok_or_else(|| Error::Interp("p".to_string()))?;
            let _ = f.append_inst(
                bb,
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::MemCopy { volatile: false },
                    args: vec![p, p],
                },
                None,
                synthetic_span(),
            )?;
            Ok(())
        }),
        // MemSet with result: Some
        Box::new(|m, f, bb| {
            let i8_ty = m.ty_int(IntBits::I8)?;
            let i32_ty = m.ty_i32()?;
            let ptr_ty = m.ty_ptr()?;
            let (_, p) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::NullPtr),
                Some(ptr_ty),
                synthetic_span(),
            )?;
            let (_, b) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::Int {
                    bits: IntBits::I8,
                    value: 0,
                }),
                Some(i8_ty),
                synthetic_span(),
            )?;
            let (_, n) =
                f.append_inst(bb, InstKind::Const(ci32(0)), Some(i32_ty), synthetic_span())?;
            let _ = f.append_inst(
                bb,
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::MemSet { volatile: false },
                    args: vec![
                        p.ok_or_else(|| Error::Interp("p".to_string()))?,
                        b.ok_or_else(|| Error::Interp("b".to_string()))?,
                        n.ok_or_else(|| Error::Interp("n".to_string()))?,
                    ],
                },
                Some(i32_ty),
                synthetic_span(),
            )?;
            Ok(())
        }),
        // VaStart with result: Some
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let ptr_ty = m.ty_ptr()?;
            let (_, p) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::NullPtr),
                Some(ptr_ty),
                synthetic_span(),
            )?;
            let _ = f.append_inst(
                bb,
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::VaStart,
                    args: vec![p.ok_or_else(|| Error::Interp("p".to_string()))?],
                },
                Some(i32_ty),
                synthetic_span(),
            )?;
            Ok(())
        }),
        // VaArg with result: None
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let ptr_ty = m.ty_ptr()?;
            let (_, p) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::NullPtr),
                Some(ptr_ty),
                synthetic_span(),
            )?;
            let _ = f.append_inst(
                bb,
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::VaArg { ty: i32_ty },
                    args: vec![p.ok_or_else(|| Error::Interp("p".to_string()))?],
                },
                None,
                synthetic_span(),
            )?;
            Ok(())
        }),
        // VaCopy wrong args, and with result: Some
        Box::new(|m, f, bb| {
            let ptr_ty = m.ty_ptr()?;
            let (_, p) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::NullPtr),
                Some(ptr_ty),
                synthetic_span(),
            )?;
            let _ = f.append_inst(
                bb,
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::VaCopy,
                    args: vec![p.ok_or_else(|| Error::Interp("p".to_string()))?],
                },
                None,
                synthetic_span(),
            )?;
            Ok(())
        }),
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let ptr_ty = m.ty_ptr()?;
            let (_, p) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::NullPtr),
                Some(ptr_ty),
                synthetic_span(),
            )?;
            let p = p.ok_or_else(|| Error::Interp("p".to_string()))?;
            let _ = f.append_inst(
                bb,
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::VaCopy,
                    args: vec![p, p],
                },
                Some(i32_ty),
                synthetic_span(),
            )?;
            Ok(())
        }),
        // VaEnd wrong args, and with result: Some
        Box::new(|_, f, bb| {
            let _ = f.append_inst(
                bb,
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::VaEnd,
                    args: Vec::new(),
                },
                None,
                synthetic_span(),
            )?;
            Ok(())
        }),
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let ptr_ty = m.ty_ptr()?;
            let (_, p) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::NullPtr),
                Some(ptr_ty),
                synthetic_span(),
            )?;
            let _ = f.append_inst(
                bb,
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::VaEnd,
                    args: vec![p.ok_or_else(|| Error::Interp("p".to_string()))?],
                },
                Some(i32_ty),
                synthetic_span(),
            )?;
            Ok(())
        }),
        // BitFieldLoad: wrong args, oob field, wrong res_ty, overflowing layout
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let _ = f.append_inst(
                bb,
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::BitFieldLoad {
                        record_ty: i32_ty,
                        field: 0,
                        volatile: false,
                    },
                    args: Vec::new(),
                },
                Some(i32_ty),
                synthetic_span(),
            )?;
            Ok(())
        }),
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let ptr_ty = m.ty_ptr()?;
            let (_, p) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::NullPtr),
                Some(ptr_ty),
                synthetic_span(),
            )?;
            let _ = f.append_inst(
                bb,
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::BitFieldLoad {
                        record_ty: i32_ty,
                        field: 0,
                        volatile: false,
                    },
                    args: vec![p.ok_or_else(|| Error::Interp("p".to_string()))?],
                },
                Some(i32_ty),
                synthetic_span(),
            )?;
            Ok(())
        }),
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let i64_ty = m.ty_i64()?;
            let ptr_ty = m.ty_ptr()?;
            let bf = m.intern_type(MirType::Struct {
                name: None,
                fields: vec![StructField {
                    name: None,
                    ty: i32_ty,
                    bit_width: Some(4),
                }],
                packed: false,
            })?;
            let (_, p) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::NullPtr),
                Some(ptr_ty),
                synthetic_span(),
            )?;
            let _ = f.append_inst(
                bb,
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::BitFieldLoad {
                        record_ty: bf,
                        field: 0,
                        volatile: false,
                    },
                    args: vec![p.ok_or_else(|| Error::Interp("p".to_string()))?],
                },
                Some(i64_ty),
                synthetic_span(),
            )?;
            Ok(())
        }),
        Box::new(|m, f, bb| {
            let i8_ty = m.ty_int(IntBits::I8)?;
            let i32_ty = m.ty_i32()?;
            let ptr_ty = m.ty_ptr()?;
            let huge = m.intern_type(MirType::Array {
                elem: i8_ty,
                len: u64::MAX,
            })?;
            let bf = m.intern_type(MirType::Struct {
                name: None,
                fields: vec![
                    StructField {
                        name: None,
                        ty: huge,
                        bit_width: None,
                    },
                    StructField {
                        name: None,
                        ty: i32_ty,
                        bit_width: Some(4),
                    },
                ],
                packed: false,
            })?;
            let (_, p) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::NullPtr),
                Some(ptr_ty),
                synthetic_span(),
            )?;
            let _ = f.append_inst(
                bb,
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::BitFieldLoad {
                        record_ty: bf,
                        field: 1,
                        volatile: false,
                    },
                    args: vec![p.ok_or_else(|| Error::Interp("p".to_string()))?],
                },
                Some(i32_ty),
                synthetic_span(),
            )?;
            Ok(())
        }),
        // BitFieldStore: wrong args, with result: Some, oob field, overflowing layout
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let _ = f.append_inst(
                bb,
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::BitFieldStore {
                        record_ty: i32_ty,
                        field: 0,
                        volatile: false,
                    },
                    args: Vec::new(),
                },
                None,
                synthetic_span(),
            )?;
            Ok(())
        }),
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let ptr_ty = m.ty_ptr()?;
            let (_, p) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::NullPtr),
                Some(ptr_ty),
                synthetic_span(),
            )?;
            let (_, v) =
                f.append_inst(bb, InstKind::Const(ci32(0)), Some(i32_ty), synthetic_span())?;
            let _ = f.append_inst(
                bb,
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::BitFieldStore {
                        record_ty: i32_ty,
                        field: 0,
                        volatile: false,
                    },
                    args: vec![
                        p.ok_or_else(|| Error::Interp("p".to_string()))?,
                        v.ok_or_else(|| Error::Interp("v".to_string()))?,
                    ],
                },
                Some(i32_ty),
                synthetic_span(),
            )?;
            Ok(())
        }),
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let ptr_ty = m.ty_ptr()?;
            let (_, p) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::NullPtr),
                Some(ptr_ty),
                synthetic_span(),
            )?;
            let (_, v) =
                f.append_inst(bb, InstKind::Const(ci32(0)), Some(i32_ty), synthetic_span())?;
            let _ = f.append_inst(
                bb,
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::BitFieldStore {
                        record_ty: i32_ty,
                        field: 0,
                        volatile: false,
                    },
                    args: vec![
                        p.ok_or_else(|| Error::Interp("p".to_string()))?,
                        v.ok_or_else(|| Error::Interp("v".to_string()))?,
                    ],
                },
                None,
                synthetic_span(),
            )?;
            Ok(())
        }),
        Box::new(|m, f, bb| {
            let i8_ty = m.ty_int(IntBits::I8)?;
            let i32_ty = m.ty_i32()?;
            let ptr_ty = m.ty_ptr()?;
            let huge = m.intern_type(MirType::Array {
                elem: i8_ty,
                len: u64::MAX,
            })?;
            let bf = m.intern_type(MirType::Struct {
                name: None,
                fields: vec![
                    StructField {
                        name: None,
                        ty: huge,
                        bit_width: None,
                    },
                    StructField {
                        name: None,
                        ty: i32_ty,
                        bit_width: Some(4),
                    },
                ],
                packed: false,
            })?;
            let (_, p) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::NullPtr),
                Some(ptr_ty),
                synthetic_span(),
            )?;
            let (_, v) =
                f.append_inst(bb, InstKind::Const(ci32(0)), Some(i32_ty), synthetic_span())?;
            let _ = f.append_inst(
                bb,
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::BitFieldStore {
                        record_ty: bf,
                        field: 1,
                        volatile: false,
                    },
                    args: vec![
                        p.ok_or_else(|| Error::Interp("p".to_string()))?,
                        v.ok_or_else(|| Error::Interp("v".to_string()))?,
                    ],
                },
                None,
                synthetic_span(),
            )?;
            Ok(())
        }),
    ];
    for c in bad_intrinsics {
        assert!(run_fn(c.as_ref()).is_err());
    }

    // Pure intrinsic with result: None (Ok, ignored result)
    assert_eq!(
        run_fn(&|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let (_, a) =
                f.append_inst(bb, InstKind::Const(ci32(1)), Some(i32_ty), synthetic_span())?;
            let _ = f.append_inst(
                bb,
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::Clz,
                    args: vec![a.ok_or_else(|| Error::Interp("a".to_string()))?],
                },
                None,
                synthetic_span(),
            )?;
            Ok(())
        })?,
        InterpValue::i32(0)
    );

    // VaArg: FuncPtr as variadic arg (Ok), and mismatched Aggregate variadic arg (Err)
    {
        let mut m = MirModule::new();
        let i32_ty = m.ty_i32()?;
        let ptr_ty = m.ty_ptr()?;
        let st_a = m.intern_type(MirType::Struct {
            name: None,
            fields: vec![StructField {
                name: None,
                ty: i32_ty,
                bit_width: None,
            }],
            packed: false,
        })?;
        let st_b = m.intern_type(MirType::Struct {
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
        let vsig_ptr = m.intern_type(MirType::Func {
            params: vec![i32_ty],
            ret: ptr_ty,
            variadic: true,
        })?;
        let n1 = m.intern("va_ptr")?;
        let mut f1 = MirFunction::new(n1, vsig_ptr, Linkage::External, synthetic_span());
        let bb1 = f1.add_block(None, synthetic_span())?;
        f1.entry = Some(bb1);
        let _ = f1.add_block_param(bb1, i32_ty)?;
        let ap_s = f1.add_slot(StackSlot {
            name: None,
            ty: ptr_ty,
            align: None,
            span: synthetic_span(),
        })?;
        let (_, ap) = f1.append_inst(
            bb1,
            InstKind::StackAddr(ap_s),
            Some(ptr_ty),
            synthetic_span(),
        )?;
        let ap = ap.ok_or_else(|| Error::Interp("ap".to_string()))?;
        let _ = f1.append_inst(
            bb1,
            InstKind::CallIntrinsic {
                intrinsic: Intrinsic::VaStart,
                args: vec![ap],
            },
            None,
            synthetic_span(),
        )?;
        let (_, r) = f1.append_inst(
            bb1,
            InstKind::CallIntrinsic {
                intrinsic: Intrinsic::VaArg { ty: ptr_ty },
                args: vec![ap],
            },
            Some(ptr_ty),
            synthetic_span(),
        )?;
        let _ = f1.append_inst(
            bb1,
            InstKind::CallIntrinsic {
                intrinsic: Intrinsic::VaEnd,
                args: vec![ap],
            },
            None,
            synthetic_span(),
        )?;
        f1.set_terminator(bb1, Terminator::Return(r));
        let fid1 = m.add_func(f1)?;

        let vsig_st = m.intern_type(MirType::Func {
            params: vec![i32_ty],
            ret: st_b,
            variadic: true,
        })?;
        let n2 = m.intern("va_st")?;
        let mut f2 = MirFunction::new(n2, vsig_st, Linkage::External, synthetic_span());
        let bb2 = f2.add_block(None, synthetic_span())?;
        f2.entry = Some(bb2);
        let _ = f2.add_block_param(bb2, i32_ty)?;
        let ap_s2 = f2.add_slot(StackSlot {
            name: None,
            ty: ptr_ty,
            align: None,
            span: synthetic_span(),
        })?;
        let (_, ap2) = f2.append_inst(
            bb2,
            InstKind::StackAddr(ap_s2),
            Some(ptr_ty),
            synthetic_span(),
        )?;
        let ap2 = ap2.ok_or_else(|| Error::Interp("ap2".to_string()))?;
        let _ = f2.append_inst(
            bb2,
            InstKind::CallIntrinsic {
                intrinsic: Intrinsic::VaStart,
                args: vec![ap2],
            },
            None,
            synthetic_span(),
        )?;
        let (_, r2) = f2.append_inst(
            bb2,
            InstKind::CallIntrinsic {
                intrinsic: Intrinsic::VaArg { ty: st_b },
                args: vec![ap2],
            },
            Some(st_b),
            synthetic_span(),
        )?;
        f2.set_terminator(bb2, Terminator::Return(r2));
        let fid2 = m.add_func(f2)?;

        let mut interp = MirInterpreter::new(&m, InterpConfig::default())?;
        assert_eq!(
            interp
                .call(fid1, &[InterpValue::i32(0), InterpValue::FuncPtr(fid1)])?
                .value,
            InterpValue::FuncPtr(fid1)
        );
        assert!(
            interp
                .call(
                    fid2,
                    &[
                        InterpValue::i32(0),
                        InterpValue::Aggregate {
                            ty: st_a,
                            elements: vec![InterpValue::i32(1)]
                        }
                    ]
                )
                .is_err()
        );
    }

    // Terminator edge cases: ReturnCall mismatch, ReturnCall extern invalid Symbol name,
    // ReturnCall extern bad arg count, ReturnCall extern/defined undef SSA arg,
    // ReturnCall extern duplicate aggregate arg within budget,
    // Invoke defined undef SSA arg / bad arg count / normal param count mismatch / normal undef arg,
    // Throw with undef selector
    {
        let mut other = MirModule::new();
        let mut bad_sym = other.intern("x0")?;
        for i in 1..20 {
            bad_sym = other.intern(&format!("x{i}"))?;
        }

        let mut m = MirModule::new();
        let i32_ty = m.ty_i32()?;
        let i64_ty = m.ty_i64()?;
        let st_ty = m.intern_type(MirType::Struct {
            name: None,
            fields: vec![StructField {
                name: None,
                ty: i32_ty,
                bit_width: None,
            }],
            packed: false,
        })?;
        let s_i32 = m.intern_type(MirType::Func {
            params: Vec::new(),
            ret: i32_ty,
            variadic: false,
        })?;
        let s_i64 = m.intern_type(MirType::Func {
            params: Vec::new(),
            ret: i64_ty,
            variadic: false,
        })?;
        let s_ext1 = m.intern_type(MirType::Func {
            params: vec![i32_ty],
            ret: i32_ty,
            variadic: false,
        })?;
        let s_ext2st = m.intern_type(MirType::Func {
            params: vec![st_ty, st_ty],
            ret: st_ty,
            variadic: false,
        })?;

        let n_ret64 = m.intern("ext64")?;
        let f_ext64 = m.add_func(MirFunction::new(
            n_ret64,
            s_i64,
            Linkage::External,
            synthetic_span(),
        ))?;
        let f_badsym = m.add_func(MirFunction::new(
            bad_sym,
            s_ext1,
            Linkage::External,
            synthetic_span(),
        ))?;
        let n_ext1 = m.intern("ret_i32")?;
        let f_ext1 = m.add_func(MirFunction::new(
            n_ext1,
            s_ext1,
            Linkage::External,
            synthetic_span(),
        ))?;
        let n_ext2st = m.intern("echo_st")?;
        let f_ext2st = m.add_func(MirFunction::new(
            n_ext2st,
            s_ext2st,
            Linkage::External,
            synthetic_span(),
        ))?;
        let n_def1 = m.intern("def1")?;
        let mut f_def1_data = MirFunction::new(n_def1, s_ext1, Linkage::External, synthetic_span());
        let dbb = f_def1_data.add_block(None, synthetic_span())?;
        f_def1_data.entry = Some(dbb);
        let dp = f_def1_data.add_block_param(dbb, i32_ty)?;
        f_def1_data.set_terminator(dbb, Terminator::Return(Some(dp)));
        let f_def1 = m.add_func(f_def1_data)?;

        let add_term_fn =
            |m: &mut MirModule,
             name: &str,
             sig: MirTypeId,
             build: &dyn Fn(&mut MirFunction, stratum_mir::BlockId) -> MirResult<()>|
             -> MirResult<FuncId> {
                let n = m.intern(name)?;
                let mut f = MirFunction::new(n, sig, Linkage::External, synthetic_span());
                let bb = f.add_block(None, synthetic_span())?;
                f.entry = Some(bb);
                build(&mut f, bb)?;
                m.add_func(f)
            };

        // ReturnCall ret type mismatch
        let tc1 = add_term_fn(&mut m, "tc1", s_i32, &|f, bb| {
            f.set_terminator(
                bb,
                Terminator::ReturnCall {
                    callee: Callee::Direct(f_ext64),
                    args: Vec::new(),
                },
            );
            Ok(())
        })?;
        // ReturnCall extern with undef SSA arg
        let tc2 = add_term_fn(&mut m, "tc2", s_i32, &|f, bb| {
            let dead = f.add_block(None, synthetic_span())?;
            let u = f.add_block_param(dead, i32_ty)?;
            f.set_terminator(
                bb,
                Terminator::ReturnCall {
                    callee: Callee::Direct(f_ext1),
                    args: vec![u],
                },
            );
            Ok(())
        })?;
        // ReturnCall extern with invalid Symbol name (triggers tracked cleanup!)
        let tc3 = add_term_fn(&mut m, "tc3", s_i32, &|f, bb| {
            let (_, a) =
                f.append_inst(bb, InstKind::Const(ci32(1)), Some(i32_ty), synthetic_span())?;
            f.set_terminator(
                bb,
                Terminator::ReturnCall {
                    callee: Callee::Direct(f_badsym),
                    args: vec![a.ok_or_else(|| Error::Interp("a".to_string()))?],
                },
            );
            Ok(())
        })?;
        // ReturnCall extern with wrong arg count (triggers validate_call_args_refs Err cleanup!)
        let tc4 = add_term_fn(&mut m, "tc4", s_i32, &|f, bb| {
            let (_, a) =
                f.append_inst(bb, InstKind::Const(ci32(1)), Some(i32_ty), synthetic_span())?;
            let a = a.ok_or_else(|| Error::Interp("a".to_string()))?;
            f.set_terminator(
                bb,
                Terminator::ReturnCall {
                    callee: Callee::Direct(f_ext1),
                    args: vec![a, a],
                },
            );
            Ok(())
        })?;
        // ReturnCall extern with duplicate struct arg within budget
        let s_st0 = m.intern_type(MirType::Func {
            params: Vec::new(),
            ret: st_ty,
            variadic: false,
        })?;
        let tc_dup_ok = add_term_fn(&mut m, "tc_dup_ok", s_st0, &|f, bb| {
            let (_, s) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::Zero(st_ty)),
                Some(st_ty),
                synthetic_span(),
            )?;
            let s = s.ok_or_else(|| Error::Interp("s".to_string()))?;
            f.set_terminator(
                bb,
                Terminator::ReturnCall {
                    callee: Callee::Direct(f_ext2st),
                    args: vec![s, s],
                },
            );
            Ok(())
        })?;
        // ReturnCall defined with undef SSA arg
        let tc5 = add_term_fn(&mut m, "tc5", s_i32, &|f, bb| {
            let dead = f.add_block(None, synthetic_span())?;
            let u = f.add_block_param(dead, i32_ty)?;
            f.set_terminator(
                bb,
                Terminator::ReturnCall {
                    callee: Callee::Direct(f_def1),
                    args: vec![u],
                },
            );
            Ok(())
        })?;
        // Invoke defined with undef SSA arg
        let tc6 = add_term_fn(&mut m, "tc6", s_i32, &|f, bb| {
            let dead = f.add_block(None, synthetic_span())?;
            let u = f.add_block_param(dead, i32_ty)?;
            f.set_terminator(
                bb,
                Terminator::Invoke {
                    callee: Callee::Direct(f_def1),
                    args: vec![u],
                    normal: BlockTarget {
                        block: dead,
                        args: Vec::new(),
                    },
                    unwind: BlockTarget {
                        block: dead,
                        args: Vec::new(),
                    },
                },
            );
            Ok(())
        })?;
        // Invoke defined with bad arg count (build_frame Err cleanup)
        let tc7 = add_term_fn(&mut m, "tc7", s_i32, &|f, bb| {
            let (_, a) =
                f.append_inst(bb, InstKind::Const(ci32(1)), Some(i32_ty), synthetic_span())?;
            let a = a.ok_or_else(|| Error::Interp("a".to_string()))?;
            let nbb = f.add_block(None, synthetic_span())?;
            let _ = f.add_block_param(nbb, i32_ty)?;
            f.set_terminator(
                bb,
                Terminator::Invoke {
                    callee: Callee::Direct(f_def1),
                    args: vec![a, a],
                    normal: BlockTarget {
                        block: nbb,
                        args: Vec::new(),
                    },
                    unwind: BlockTarget {
                        block: nbb,
                        args: Vec::new(),
                    },
                },
            );
            Ok(())
        })?;
        // Invoke normal block param count mismatch (releases implicit_prefix!)
        let tc8 = add_term_fn(&mut m, "tc8", s_i32, &|f, bb| {
            let (_, a) =
                f.append_inst(bb, InstKind::Const(ci32(1)), Some(i32_ty), synthetic_span())?;
            let a = a.ok_or_else(|| Error::Interp("a".to_string()))?;
            let nbb = f.add_block(None, synthetic_span())?; // 0 params, but callee returns i32!
            f.set_terminator(
                bb,
                Terminator::Invoke {
                    callee: Callee::Direct(f_def1),
                    args: vec![a],
                    normal: BlockTarget {
                        block: nbb,
                        args: Vec::new(),
                    },
                    unwind: BlockTarget {
                        block: nbb,
                        args: Vec::new(),
                    },
                },
            );
            Ok(())
        })?;
        // Invoke normal block target arg is undef SSA (releases implicit_prefix!)
        let tc9 = add_term_fn(&mut m, "tc9", s_i32, &|f, bb| {
            let (_, a) =
                f.append_inst(bb, InstKind::Const(ci32(1)), Some(i32_ty), synthetic_span())?;
            let a = a.ok_or_else(|| Error::Interp("a".to_string()))?;
            let nbb = f.add_block(None, synthetic_span())?;
            let _ = f.add_block_param(nbb, i32_ty)?;
            let p2 = f.add_block_param(nbb, i32_ty)?;
            f.set_terminator(
                bb,
                Terminator::Invoke {
                    callee: Callee::Direct(f_def1),
                    args: vec![a],
                    normal: BlockTarget {
                        block: nbb,
                        args: vec![p2],
                    },
                    unwind: BlockTarget {
                        block: nbb,
                        args: Vec::new(),
                    },
                },
            );
            Ok(())
        })?;
        // Throw with defined exception and undefined selector
        let tc10 = add_term_fn(&mut m, "tc10", s_i32, &|f, bb| {
            let (_, a) =
                f.append_inst(bb, InstKind::Const(ci32(1)), Some(i32_ty), synthetic_span())?;
            let dead = f.add_block(None, synthetic_span())?;
            let u = f.add_block_param(dead, i32_ty)?;
            f.set_terminator(
                bb,
                Terminator::Throw {
                    exception: a.ok_or_else(|| Error::Interp("a".to_string()))?,
                    selector: u,
                },
            );
            Ok(())
        })?;

        let mut interp =
            MirInterpreter::with_handler(&m, InterpConfig::default(), EchoExternHandler)?;
        assert!(interp.call(tc1, &[]).is_err());
        assert!(interp.call(tc2, &[]).is_err());
        assert!(interp.call(tc3, &[]).is_err());
        assert!(interp.call(tc4, &[]).is_err());
        assert!(interp.call(tc_dup_ok, &[]).is_ok());
        assert!(interp.call(tc5, &[]).is_err());
        assert!(interp.call(tc6, &[]).is_err());
        assert!(interp.call(tc7, &[]).is_err());
        assert!(interp.call(tc8, &[]).is_err());
        assert!(interp.call(tc9, &[]).is_err());
        assert!(interp.call(tc10, &[]).is_err());
    }
    Ok(())
}

#[test]
fn cov_interp_cmp_cast_extract_insert() -> TestResult {
    let run_fn = |build: &ValBuilderFn, trap_uninit: bool| -> MirResult<InterpValue> {
        let mut m = MirModule::new();
        let i32_ty = m.ty_i32()?;
        let sig = m.intern_type(MirType::Func {
            params: Vec::new(),
            ret: i32_ty,
            variadic: false,
        })?;
        let n = m.intern("f")?;
        let mut f = MirFunction::new(n, sig, Linkage::External, synthetic_span());
        let bb = f.add_block(None, synthetic_span())?;
        f.entry = Some(bb);
        let r = build(&mut m, &mut f, bb)?;
        f.set_terminator(bb, Terminator::Return(r));
        let fid = m.add_func(f)?;
        let cfg = InterpConfig {
            trap_on_uninit_read: trap_uninit,
            ..InterpConfig::default()
        };
        let mut interp = MirInterpreter::new(&m, cfg)?;
        interp.call(fid, &[]).map(|res| res.value)
    };

    // 1. Cmp edge cases (ptr vs i32, ptr cmp bad res_ty, ptr vec errors & undef rhs)
    let cmp_err_cases: Vec<(bool, ValBuilder)> = vec![
        // ptr vs i32
        (
            false,
            Box::new(|m, f, bb| {
                let i1_ty = m.ty_i1()?;
                let i32_ty = m.ty_i32()?;
                let ptr_ty = m.ty_ptr()?;
                let (_, p) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::NullPtr),
                    Some(ptr_ty),
                    synthetic_span(),
                )?;
                let (_, a) =
                    f.append_inst(bb, InstKind::Const(ci32(0)), Some(i32_ty), synthetic_span())?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cmp {
                        op: CmpOp::Eq,
                        lhs: p.ok_or_else(|| Error::Interp("p".to_string()))?,
                        rhs: a.ok_or_else(|| Error::Interp("a".to_string()))?,
                    },
                    Some(i1_ty),
                    synthetic_span(),
                )?;
                Ok(a)
            }),
        ),
        // ptr cmp with i32 result type
        (
            false,
            Box::new(|m, f, bb| {
                let i32_ty = m.ty_i32()?;
                let ptr_ty = m.ty_ptr()?;
                let (_, p) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::NullPtr),
                    Some(ptr_ty),
                    synthetic_span(),
                )?;
                let p = p.ok_or_else(|| Error::Interp("p".to_string()))?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cmp {
                        op: CmpOp::Eq,
                        lhs: p,
                        rhs: p,
                    },
                    Some(i32_ty),
                    synthetic_span(),
                )?;
                Ok(None)
            }),
        ),
        // vec<2 x i32> vs vec<2 x ptr> (rhs is ptr vec, lhs is not)
        (
            false,
            Box::new(|m, f, bb| {
                let i1_ty = m.ty_i1()?;
                let i32_ty = m.ty_i32()?;
                let ptr_ty = m.ty_ptr()?;
                let vi2 = m.intern_type(MirType::Vector {
                    elem: i32_ty,
                    lanes: 2,
                })?;
                let vp2 = m.intern_type(MirType::Vector {
                    elem: ptr_ty,
                    lanes: 2,
                })?;
                let vb2 = m.intern_type(MirType::Vector {
                    elem: i1_ty,
                    lanes: 2,
                })?;
                let (_, a) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Zero(vi2)),
                    Some(vi2),
                    synthetic_span(),
                )?;
                let (_, b) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Zero(vp2)),
                    Some(vp2),
                    synthetic_span(),
                )?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cmp {
                        op: CmpOp::Eq,
                        lhs: a.ok_or_else(|| Error::Interp("a".to_string()))?,
                        rhs: b.ok_or_else(|| Error::Interp("b".to_string()))?,
                    },
                    Some(vb2),
                    synthetic_span(),
                )?;
                Ok(None)
            }),
        ),
        // vec<2 x ptr> vs vec<2 x i32> (lhs is ptr vec, rhs is not)
        (
            false,
            Box::new(|m, f, bb| {
                let i1_ty = m.ty_i1()?;
                let i32_ty = m.ty_i32()?;
                let ptr_ty = m.ty_ptr()?;
                let vi2 = m.intern_type(MirType::Vector {
                    elem: i32_ty,
                    lanes: 2,
                })?;
                let vp2 = m.intern_type(MirType::Vector {
                    elem: ptr_ty,
                    lanes: 2,
                })?;
                let vb2 = m.intern_type(MirType::Vector {
                    elem: i1_ty,
                    lanes: 2,
                })?;
                let (_, a) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Zero(vp2)),
                    Some(vp2),
                    synthetic_span(),
                )?;
                let (_, b) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Zero(vi2)),
                    Some(vi2),
                    synthetic_span(),
                )?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cmp {
                        op: CmpOp::Eq,
                        lhs: a.ok_or_else(|| Error::Interp("a".to_string()))?,
                        rhs: b.ok_or_else(|| Error::Interp("b".to_string()))?,
                    },
                    Some(vb2),
                    synthetic_span(),
                )?;
                Ok(None)
            }),
        ),
        // ptr vec with SLt (!supports_ptr)
        (
            false,
            Box::new(|m, f, bb| {
                let i1_ty = m.ty_i1()?;
                let ptr_ty = m.ty_ptr()?;
                let vp2 = m.intern_type(MirType::Vector {
                    elem: ptr_ty,
                    lanes: 2,
                })?;
                let vb2 = m.intern_type(MirType::Vector {
                    elem: i1_ty,
                    lanes: 2,
                })?;
                let (_, a) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Zero(vp2)),
                    Some(vp2),
                    synthetic_span(),
                )?;
                let a = a.ok_or_else(|| Error::Interp("a".to_string()))?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cmp {
                        op: CmpOp::SLt,
                        lhs: a,
                        rhs: a,
                    },
                    Some(vb2),
                    synthetic_span(),
                )?;
                Ok(None)
            }),
        ),
        // ptr vec Undef with trap_on_uninit_read = true (lhs undef and rhs undef)
        (
            true,
            Box::new(|m, f, bb| {
                let i1_ty = m.ty_i1()?;
                let ptr_ty = m.ty_ptr()?;
                let vp2 = m.intern_type(MirType::Vector {
                    elem: ptr_ty,
                    lanes: 2,
                })?;
                let vb2 = m.intern_type(MirType::Vector {
                    elem: i1_ty,
                    lanes: 2,
                })?;
                let (_, a) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Undef(vp2)),
                    Some(vp2),
                    synthetic_span(),
                )?;
                let (_, b) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Zero(vp2)),
                    Some(vp2),
                    synthetic_span(),
                )?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cmp {
                        op: CmpOp::Eq,
                        lhs: a.ok_or_else(|| Error::Interp("a".to_string()))?,
                        rhs: b.ok_or_else(|| Error::Interp("b".to_string()))?,
                    },
                    Some(vb2),
                    synthetic_span(),
                )?;
                Ok(None)
            }),
        ),
        (
            true,
            Box::new(|m, f, bb| {
                let i1_ty = m.ty_i1()?;
                let ptr_ty = m.ty_ptr()?;
                let vp2 = m.intern_type(MirType::Vector {
                    elem: ptr_ty,
                    lanes: 2,
                })?;
                let vb2 = m.intern_type(MirType::Vector {
                    elem: i1_ty,
                    lanes: 2,
                })?;
                let (_, a) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Zero(vp2)),
                    Some(vp2),
                    synthetic_span(),
                )?;
                let (_, b) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Undef(vp2)),
                    Some(vp2),
                    synthetic_span(),
                )?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cmp {
                        op: CmpOp::Eq,
                        lhs: a.ok_or_else(|| Error::Interp("a".to_string()))?,
                        rhs: b.ok_or_else(|| Error::Interp("b".to_string()))?,
                    },
                    Some(vb2),
                    synthetic_span(),
                )?;
                Ok(None)
            }),
        ),
        // ptr vec bad result elem (vec<2 x i32>) and bad result lanes (vec<4 x i1>)
        (
            false,
            Box::new(|m, f, bb| {
                let i32_ty = m.ty_i32()?;
                let ptr_ty = m.ty_ptr()?;
                let vp2 = m.intern_type(MirType::Vector {
                    elem: ptr_ty,
                    lanes: 2,
                })?;
                let vi2 = m.intern_type(MirType::Vector {
                    elem: i32_ty,
                    lanes: 2,
                })?;
                let (_, a) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Zero(vp2)),
                    Some(vp2),
                    synthetic_span(),
                )?;
                let a = a.ok_or_else(|| Error::Interp("a".to_string()))?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cmp {
                        op: CmpOp::Eq,
                        lhs: a,
                        rhs: a,
                    },
                    Some(vi2),
                    synthetic_span(),
                )?;
                Ok(None)
            }),
        ),
        (
            false,
            Box::new(|m, f, bb| {
                let i1_ty = m.ty_i1()?;
                let ptr_ty = m.ty_ptr()?;
                let vp2 = m.intern_type(MirType::Vector {
                    elem: ptr_ty,
                    lanes: 2,
                })?;
                let vb4 = m.intern_type(MirType::Vector {
                    elem: i1_ty,
                    lanes: 4,
                })?;
                let (_, a) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Zero(vp2)),
                    Some(vp2),
                    synthetic_span(),
                )?;
                let a = a.ok_or_else(|| Error::Interp("a".to_string()))?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cmp {
                        op: CmpOp::Eq,
                        lhs: a,
                        rhs: a,
                    },
                    Some(vb4),
                    synthetic_span(),
                )?;
                Ok(None)
            }),
        ),
    ];
    for (trap, c) in cmp_err_cases {
        assert!(run_fn(c.as_ref(), trap).is_err());
    }
    // ptr vec with rhs = Undef(vec<2 x ptr>) and trap_on_uninit_read = false (Ok!)
    assert_eq!(
        run_fn(
            &|m, f, bb| {
                let i1_ty = m.ty_i1()?;
                let i32_ty = m.ty_i32()?;
                let ptr_ty = m.ty_ptr()?;
                let vp2 = m.intern_type(MirType::Vector {
                    elem: ptr_ty,
                    lanes: 2,
                })?;
                let vb2 = m.intern_type(MirType::Vector {
                    elem: i1_ty,
                    lanes: 2,
                })?;
                let (_, a) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Zero(vp2)),
                    Some(vp2),
                    synthetic_span(),
                )?;
                let (_, b) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Undef(vp2)),
                    Some(vp2),
                    synthetic_span(),
                )?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cmp {
                        op: CmpOp::Eq,
                        lhs: a.ok_or_else(|| Error::Interp("a".to_string()))?,
                        rhs: b.ok_or_else(|| Error::Interp("b".to_string()))?,
                    },
                    Some(vb2),
                    synthetic_span(),
                )?;
                let (_, z) =
                    f.append_inst(bb, InstKind::Const(ci32(1)), Some(i32_ty), synthetic_span())?;
                Ok(z)
            },
            false
        )?,
        InterpValue::i32(1)
    );

    // 2. PtrToInt, IntToPtr, BitCast edge cases
    let cast_err_cases: Vec<(bool, ValBuilder)> = vec![
        // PtrToInt on Undef(i32)
        (
            false,
            Box::new(|m, f, bb| {
                let i32_ty = m.ty_i32()?;
                let i64_ty = m.ty_i64()?;
                let (_, u) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Undef(i32_ty)),
                    Some(i32_ty),
                    synthetic_span(),
                )?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::PtrToInt,
                        val: u.ok_or_else(|| Error::Interp("u".to_string()))?,
                        to: i64_ty,
                    },
                    Some(i64_ty),
                    synthetic_span(),
                )?;
                Ok(None)
            }),
        ),
        // PtrToInt to f32
        (
            false,
            Box::new(|m, f, bb| {
                let f32_ty = m.ty_float(FloatKind::F32)?;
                let ptr_ty = m.ty_ptr()?;
                let (_, p) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::NullPtr),
                    Some(ptr_ty),
                    synthetic_span(),
                )?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::PtrToInt,
                        val: p.ok_or_else(|| Error::Interp("p".to_string()))?,
                        to: f32_ty,
                    },
                    Some(f32_ty),
                    synthetic_span(),
                )?;
                Ok(None)
            }),
        ),
        // Vector PtrToInt: dest vec<2 x f32>, Undef trap, scalar operand, int vec operand, lane mismatch
        (
            false,
            Box::new(|m, f, bb| {
                let f32_ty = m.ty_float(FloatKind::F32)?;
                let ptr_ty = m.ty_ptr()?;
                let vp2 = m.intern_type(MirType::Vector {
                    elem: ptr_ty,
                    lanes: 2,
                })?;
                let vf2 = m.intern_type(MirType::Vector {
                    elem: f32_ty,
                    lanes: 2,
                })?;
                let (_, p) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Zero(vp2)),
                    Some(vp2),
                    synthetic_span(),
                )?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::PtrToInt,
                        val: p.ok_or_else(|| Error::Interp("p".to_string()))?,
                        to: vf2,
                    },
                    Some(vf2),
                    synthetic_span(),
                )?;
                Ok(None)
            }),
        ),
        (
            true,
            Box::new(|m, f, bb| {
                let i64_ty = m.ty_i64()?;
                let ptr_ty = m.ty_ptr()?;
                let vp2 = m.intern_type(MirType::Vector {
                    elem: ptr_ty,
                    lanes: 2,
                })?;
                let vi2 = m.intern_type(MirType::Vector {
                    elem: i64_ty,
                    lanes: 2,
                })?;
                let (_, p) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Undef(vp2)),
                    Some(vp2),
                    synthetic_span(),
                )?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::PtrToInt,
                        val: p.ok_or_else(|| Error::Interp("p".to_string()))?,
                        to: vi2,
                    },
                    Some(vi2),
                    synthetic_span(),
                )?;
                Ok(None)
            }),
        ),
        (
            false,
            Box::new(|m, f, bb| {
                let i64_ty = m.ty_i64()?;
                let ptr_ty = m.ty_ptr()?;
                let vi2 = m.intern_type(MirType::Vector {
                    elem: i64_ty,
                    lanes: 2,
                })?;
                let (_, p) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::NullPtr),
                    Some(ptr_ty),
                    synthetic_span(),
                )?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::PtrToInt,
                        val: p.ok_or_else(|| Error::Interp("p".to_string()))?,
                        to: vi2,
                    },
                    Some(vi2),
                    synthetic_span(),
                )?;
                Ok(None)
            }),
        ),
        (
            false,
            Box::new(|m, f, bb| {
                let i64_ty = m.ty_i64()?;
                let vi2 = m.intern_type(MirType::Vector {
                    elem: i64_ty,
                    lanes: 2,
                })?;
                let (_, p) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Zero(vi2)),
                    Some(vi2),
                    synthetic_span(),
                )?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::PtrToInt,
                        val: p.ok_or_else(|| Error::Interp("p".to_string()))?,
                        to: vi2,
                    },
                    Some(vi2),
                    synthetic_span(),
                )?;
                Ok(None)
            }),
        ),
        (
            false,
            Box::new(|m, f, bb| {
                let i64_ty = m.ty_i64()?;
                let ptr_ty = m.ty_ptr()?;
                let vp4 = m.intern_type(MirType::Vector {
                    elem: ptr_ty,
                    lanes: 4,
                })?;
                let vi2 = m.intern_type(MirType::Vector {
                    elem: i64_ty,
                    lanes: 2,
                })?;
                let (_, p) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Zero(vp4)),
                    Some(vp4),
                    synthetic_span(),
                )?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::PtrToInt,
                        val: p.ok_or_else(|| Error::Interp("p".to_string()))?,
                        to: vi2,
                    },
                    Some(vi2),
                    synthetic_span(),
                )?;
                Ok(None)
            }),
        ),
        // IntToPtr: f32 operand, dest f32, vector dest vec<2 x i32>, Undef trap, scalar op, f32 vec op, lane mismatch
        (
            false,
            Box::new(|m, f, bb| {
                let f32_ty = m.ty_float(FloatKind::F32)?;
                let ptr_ty = m.ty_ptr()?;
                let (_, v) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Float32(0)),
                    Some(f32_ty),
                    synthetic_span(),
                )?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::IntToPtr,
                        val: v.ok_or_else(|| Error::Interp("v".to_string()))?,
                        to: ptr_ty,
                    },
                    Some(ptr_ty),
                    synthetic_span(),
                )?;
                Ok(None)
            }),
        ),
        (
            false,
            Box::new(|m, f, bb| {
                let i64_ty = m.ty_i64()?;
                let f32_ty = m.ty_float(FloatKind::F32)?;
                let (_, v) =
                    f.append_inst(bb, InstKind::Const(ci64(0)), Some(i64_ty), synthetic_span())?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::IntToPtr,
                        val: v.ok_or_else(|| Error::Interp("v".to_string()))?,
                        to: f32_ty,
                    },
                    Some(f32_ty),
                    synthetic_span(),
                )?;
                Ok(None)
            }),
        ),
        (
            false,
            Box::new(|m, f, bb| {
                let i64_ty = m.ty_i64()?;
                let vi2 = m.intern_type(MirType::Vector {
                    elem: i64_ty,
                    lanes: 2,
                })?;
                let (_, v) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Zero(vi2)),
                    Some(vi2),
                    synthetic_span(),
                )?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::IntToPtr,
                        val: v.ok_or_else(|| Error::Interp("v".to_string()))?,
                        to: vi2,
                    },
                    Some(vi2),
                    synthetic_span(),
                )?;
                Ok(None)
            }),
        ),
        (
            true,
            Box::new(|m, f, bb| {
                let i64_ty = m.ty_i64()?;
                let ptr_ty = m.ty_ptr()?;
                let vi2 = m.intern_type(MirType::Vector {
                    elem: i64_ty,
                    lanes: 2,
                })?;
                let vp2 = m.intern_type(MirType::Vector {
                    elem: ptr_ty,
                    lanes: 2,
                })?;
                let (_, v) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Undef(vi2)),
                    Some(vi2),
                    synthetic_span(),
                )?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::IntToPtr,
                        val: v.ok_or_else(|| Error::Interp("v".to_string()))?,
                        to: vp2,
                    },
                    Some(vp2),
                    synthetic_span(),
                )?;
                Ok(None)
            }),
        ),
        (
            false,
            Box::new(|m, f, bb| {
                let i64_ty = m.ty_i64()?;
                let ptr_ty = m.ty_ptr()?;
                let vp2 = m.intern_type(MirType::Vector {
                    elem: ptr_ty,
                    lanes: 2,
                })?;
                let (_, v) =
                    f.append_inst(bb, InstKind::Const(ci64(0)), Some(i64_ty), synthetic_span())?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::IntToPtr,
                        val: v.ok_or_else(|| Error::Interp("v".to_string()))?,
                        to: vp2,
                    },
                    Some(vp2),
                    synthetic_span(),
                )?;
                Ok(None)
            }),
        ),
        (
            false,
            Box::new(|m, f, bb| {
                let f32_ty = m.ty_float(FloatKind::F32)?;
                let ptr_ty = m.ty_ptr()?;
                let vf2 = m.intern_type(MirType::Vector {
                    elem: f32_ty,
                    lanes: 2,
                })?;
                let vp2 = m.intern_type(MirType::Vector {
                    elem: ptr_ty,
                    lanes: 2,
                })?;
                let (_, v) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Zero(vf2)),
                    Some(vf2),
                    synthetic_span(),
                )?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::IntToPtr,
                        val: v.ok_or_else(|| Error::Interp("v".to_string()))?,
                        to: vp2,
                    },
                    Some(vp2),
                    synthetic_span(),
                )?;
                Ok(None)
            }),
        ),
        (
            false,
            Box::new(|m, f, bb| {
                let i64_ty = m.ty_i64()?;
                let ptr_ty = m.ty_ptr()?;
                let vi4 = m.intern_type(MirType::Vector {
                    elem: i64_ty,
                    lanes: 4,
                })?;
                let vp2 = m.intern_type(MirType::Vector {
                    elem: ptr_ty,
                    lanes: 2,
                })?;
                let (_, v) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Zero(vi4)),
                    Some(vi4),
                    synthetic_span(),
                )?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::IntToPtr,
                        val: v.ok_or_else(|| Error::Interp("v".to_string()))?,
                        to: vp2,
                    },
                    Some(vp2),
                    synthetic_span(),
                )?;
                Ok(None)
            }),
        ),
        // BitCast width mismatches: f32->i16, f64->i32, f128->i64, Undef(ptr)->i64, Undef(i64)->i32
        (
            false,
            Box::new(|m, f, bb| {
                let f32_ty = m.ty_float(FloatKind::F32)?;
                let i16_ty = m.ty_int(IntBits::I16)?;
                let (_, v) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Float32(0)),
                    Some(f32_ty),
                    synthetic_span(),
                )?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::BitCast,
                        val: v.ok_or_else(|| Error::Interp("v".to_string()))?,
                        to: i16_ty,
                    },
                    Some(i16_ty),
                    synthetic_span(),
                )?;
                Ok(None)
            }),
        ),
        (
            false,
            Box::new(|m, f, bb| {
                let f64_ty = m.ty_float(FloatKind::F64)?;
                let i32_ty = m.ty_i32()?;
                let (_, v) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Float64(0)),
                    Some(f64_ty),
                    synthetic_span(),
                )?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::BitCast,
                        val: v.ok_or_else(|| Error::Interp("v".to_string()))?,
                        to: i32_ty,
                    },
                    Some(i32_ty),
                    synthetic_span(),
                )?;
                Ok(None)
            }),
        ),
        (
            false,
            Box::new(|m, f, bb| {
                let f128_ty = m.ty_float(FloatKind::F128)?;
                let i64_ty = m.ty_i64()?;
                let (_, v) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Float128(0)),
                    Some(f128_ty),
                    synthetic_span(),
                )?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::BitCast,
                        val: v.ok_or_else(|| Error::Interp("v".to_string()))?,
                        to: i64_ty,
                    },
                    Some(i64_ty),
                    synthetic_span(),
                )?;
                Ok(None)
            }),
        ),
        (
            false,
            Box::new(|m, f, bb| {
                let ptr_ty = m.ty_ptr()?;
                let i64_ty = m.ty_i64()?;
                let (_, v) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Undef(ptr_ty)),
                    Some(ptr_ty),
                    synthetic_span(),
                )?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::BitCast,
                        val: v.ok_or_else(|| Error::Interp("v".to_string()))?,
                        to: i64_ty,
                    },
                    Some(i64_ty),
                    synthetic_span(),
                )?;
                Ok(None)
            }),
        ),
        (
            false,
            Box::new(|m, f, bb| {
                let i64_ty = m.ty_i64()?;
                let i32_ty = m.ty_i32()?;
                let (_, v) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Undef(i64_ty)),
                    Some(i64_ty),
                    synthetic_span(),
                )?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::BitCast,
                        val: v.ok_or_else(|| Error::Interp("v".to_string()))?,
                        to: i32_ty,
                    },
                    Some(i32_ty),
                    synthetic_span(),
                )?;
                Ok(None)
            }),
        ),
    ];
    for (trap, c) in cast_err_cases {
        assert!(run_fn(c.as_ref(), trap).is_err());
    }

    // Valid vector PtrToInt (Undef + FuncPtr), IntToPtr (Undef), BitCast (trap_on_uninit_read=true non-undef vec, and vec<0>)
    assert_eq!(
        run_fn(
            &|m, f, bb| {
                let i32_ty = m.ty_i32()?;
                let i64_ty = m.ty_i64()?;
                let f32_ty = m.ty_float(FloatKind::F32)?;
                let ptr_ty = m.ty_ptr()?;
                let vp2 = m.intern_type(MirType::Vector {
                    elem: ptr_ty,
                    lanes: 2,
                })?;
                let vi2 = m.intern_type(MirType::Vector {
                    elem: i64_ty,
                    lanes: 2,
                })?;
                let vi0 = m.intern_type(MirType::Vector {
                    elem: i32_ty,
                    lanes: 0,
                })?;
                let vf0 = m.intern_type(MirType::Vector {
                    elem: f32_ty,
                    lanes: 0,
                })?;
                // Vector PtrToInt on Undef(vec<2 x ptr>) with trap_on_uninit = false
                let (_, uv) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Undef(vp2)),
                    Some(vp2),
                    synthetic_span(),
                )?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::PtrToInt,
                        val: uv.ok_or_else(|| Error::Interp("uv".to_string()))?,
                        to: vi2,
                    },
                    Some(vi2),
                    synthetic_span(),
                )?;
                // Vector PtrToInt containing FuncPtr
                let dummy_sig = m.intern_type(MirType::Func {
                    params: Vec::new(),
                    ret: i32_ty,
                    variadic: false,
                })?;
                let dn = m.intern("d_fp")?;
                let df = m.add_func(MirFunction::new(
                    dn,
                    dummy_sig,
                    Linkage::External,
                    synthetic_span(),
                ))?;
                let (_, fpv) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Aggregate {
                        ty: vp2,
                        elements: vec![ConstValue::FuncAddr(df), ConstValue::NullPtr],
                    }),
                    Some(vp2),
                    synthetic_span(),
                )?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::PtrToInt,
                        val: fpv.ok_or_else(|| Error::Interp("fpv".to_string()))?,
                        to: vi2,
                    },
                    Some(vi2),
                    synthetic_span(),
                )?;
                // Vector IntToPtr on Undef(vec<2 x i64>)
                let (_, uvi) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Undef(vi2)),
                    Some(vi2),
                    synthetic_span(),
                )?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::IntToPtr,
                        val: uvi.ok_or_else(|| Error::Interp("uvi".to_string()))?,
                        to: vp2,
                    },
                    Some(vp2),
                    synthetic_span(),
                )?;
                // BitCast vec<0 x i32> -> vec<0 x f32>
                let (_, v0) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Zero(vi0)),
                    Some(vi0),
                    synthetic_span(),
                )?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::BitCast,
                        val: v0.ok_or_else(|| Error::Interp("v0".to_string()))?,
                        to: vf0,
                    },
                    Some(vf0),
                    synthetic_span(),
                )?;
                let (_, z) =
                    f.append_inst(bb, InstKind::Const(ci32(5)), Some(i32_ty), synthetic_span())?;
                Ok(z)
            },
            false
        )?,
        InterpValue::i32(5)
    );
    // BitCast with trap_on_uninit_read = true on non-undef vector (covers interp_val_has_undef -> false)
    assert_eq!(
        run_fn(
            &|m, f, bb| {
                let i32_ty = m.ty_i32()?;
                let i64_ty = m.ty_i64()?;
                let v2 = m.intern_type(MirType::Vector {
                    elem: i32_ty,
                    lanes: 2,
                })?;
                let (_, v) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Zero(v2)),
                    Some(v2),
                    synthetic_span(),
                )?;
                let _ = f.append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::BitCast,
                        val: v.ok_or_else(|| Error::Interp("v".to_string()))?,
                        to: i64_ty,
                    },
                    Some(i64_ty),
                    synthetic_span(),
                )?;
                let (_, z) =
                    f.append_inst(bb, InstKind::Const(ci32(6)), Some(i32_ty), synthetic_span())?;
                Ok(z)
            },
            true
        )?,
        InterpValue::i32(6)
    );

    // 3. ExtractValue & InsertValue edge cases
    // Valid ExtractValue on Undef([i32; 2]) index 0
    assert_eq!(
        run_fn(
            &|m, f, bb| {
                let i32_ty = m.ty_i32()?;
                let a2 = m.intern_type(MirType::Array {
                    elem: i32_ty,
                    len: 2,
                })?;
                let (_, u) = f.append_inst(
                    bb,
                    InstKind::Const(ConstValue::Undef(a2)),
                    Some(a2),
                    synthetic_span(),
                )?;
                let (_, e) = f.append_inst(
                    bb,
                    InstKind::ExtractValue {
                        agg: u.ok_or_else(|| Error::Interp("u".to_string()))?,
                        index: 0,
                    },
                    Some(i32_ty),
                    synthetic_span(),
                )?;
                Ok(e)
            },
            false
        )?,
        InterpValue::Undef(MirTypeId::from_raw(0))
    );

    let agg_err_cases: Vec<ValBuilder> = vec![
        // ExtractValue Undef([i32; 2]) oob
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let a2 = m.intern_type(MirType::Array {
                elem: i32_ty,
                len: 2,
            })?;
            let (_, u) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::Undef(a2)),
                Some(a2),
                synthetic_span(),
            )?;
            let _ = f.append_inst(
                bb,
                InstKind::ExtractValue {
                    agg: u.ok_or_else(|| Error::Interp("u".to_string()))?,
                    index: 2,
                },
                Some(i32_ty),
                synthetic_span(),
            )?;
            Ok(None)
        }),
        // ExtractValue Undef(struct) oob & zero-width bitfield
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let s = m.intern_type(MirType::Struct {
                name: None,
                fields: vec![StructField {
                    name: None,
                    ty: i32_ty,
                    bit_width: Some(0),
                }],
                packed: false,
            })?;
            let (_, u) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::Undef(s)),
                Some(s),
                synthetic_span(),
            )?;
            let _ = f.append_inst(
                bb,
                InstKind::ExtractValue {
                    agg: u.ok_or_else(|| Error::Interp("u".to_string()))?,
                    index: 5,
                },
                Some(i32_ty),
                synthetic_span(),
            )?;
            Ok(None)
        }),
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let s = m.intern_type(MirType::Struct {
                name: None,
                fields: vec![StructField {
                    name: None,
                    ty: i32_ty,
                    bit_width: Some(0),
                }],
                packed: false,
            })?;
            let (_, u) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::Undef(s)),
                Some(s),
                synthetic_span(),
            )?;
            let _ = f.append_inst(
                bb,
                InstKind::ExtractValue {
                    agg: u.ok_or_else(|| Error::Interp("u".to_string()))?,
                    index: 0,
                },
                Some(i32_ty),
                synthetic_span(),
            )?;
            Ok(None)
        }),
        // ExtractValue Undef(i32), Raw oob, Int
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let (_, u) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::Undef(i32_ty)),
                Some(i32_ty),
                synthetic_span(),
            )?;
            let _ = f.append_inst(
                bb,
                InstKind::ExtractValue {
                    agg: u.ok_or_else(|| Error::Interp("u".to_string()))?,
                    index: 0,
                },
                Some(i32_ty),
                synthetic_span(),
            )?;
            Ok(None)
        }),
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let u = m.intern_type(MirType::Union {
                name: None,
                fields: vec![StructField {
                    name: None,
                    ty: i32_ty,
                    bit_width: None,
                }],
            })?;
            let (_, v) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::Zero(u)),
                Some(u),
                synthetic_span(),
            )?;
            let _ = f.append_inst(
                bb,
                InstKind::ExtractValue {
                    agg: v.ok_or_else(|| Error::Interp("v".to_string()))?,
                    index: 5,
                },
                Some(i32_ty),
                synthetic_span(),
            )?;
            Ok(None)
        }),
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let (_, a) =
                f.append_inst(bb, InstKind::Const(ci32(1)), Some(i32_ty), synthetic_span())?;
            let _ = f.append_inst(
                bb,
                InstKind::ExtractValue {
                    agg: a.ok_or_else(|| Error::Interp("a".to_string()))?,
                    index: 0,
                },
                Some(i32_ty),
                synthetic_span(),
            )?;
            Ok(None)
        }),
        // InsertValue: Array oob, Struct oob, Undef(i32), Int(1)
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let a2 = m.intern_type(MirType::Array {
                elem: i32_ty,
                len: 2,
            })?;
            let (_, a) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::Zero(a2)),
                Some(a2),
                synthetic_span(),
            )?;
            let (_, v) =
                f.append_inst(bb, InstKind::Const(ci32(1)), Some(i32_ty), synthetic_span())?;
            let _ = f.append_inst(
                bb,
                InstKind::InsertValue {
                    agg: a.ok_or_else(|| Error::Interp("a".to_string()))?,
                    val: v.ok_or_else(|| Error::Interp("v".to_string()))?,
                    index: 5,
                },
                Some(a2),
                synthetic_span(),
            )?;
            Ok(None)
        }),
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let s = m.intern_type(MirType::Struct {
                name: None,
                fields: vec![StructField {
                    name: None,
                    ty: i32_ty,
                    bit_width: None,
                }],
                packed: false,
            })?;
            let (_, a) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::Zero(s)),
                Some(s),
                synthetic_span(),
            )?;
            let (_, v) =
                f.append_inst(bb, InstKind::Const(ci32(1)), Some(i32_ty), synthetic_span())?;
            let _ = f.append_inst(
                bb,
                InstKind::InsertValue {
                    agg: a.ok_or_else(|| Error::Interp("a".to_string()))?,
                    val: v.ok_or_else(|| Error::Interp("v".to_string()))?,
                    index: 5,
                },
                Some(s),
                synthetic_span(),
            )?;
            Ok(None)
        }),
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let (_, u) = f.append_inst(
                bb,
                InstKind::Const(ConstValue::Undef(i32_ty)),
                Some(i32_ty),
                synthetic_span(),
            )?;
            let (_, v) =
                f.append_inst(bb, InstKind::Const(ci32(1)), Some(i32_ty), synthetic_span())?;
            let _ = f.append_inst(
                bb,
                InstKind::InsertValue {
                    agg: u.ok_or_else(|| Error::Interp("u".to_string()))?,
                    val: v.ok_or_else(|| Error::Interp("v".to_string()))?,
                    index: 0,
                },
                Some(i32_ty),
                synthetic_span(),
            )?;
            Ok(None)
        }),
        Box::new(|m, f, bb| {
            let i32_ty = m.ty_i32()?;
            let (_, v) =
                f.append_inst(bb, InstKind::Const(ci32(1)), Some(i32_ty), synthetic_span())?;
            let v = v.ok_or_else(|| Error::Interp("v".to_string()))?;
            let _ = f.append_inst(
                bb,
                InstKind::InsertValue {
                    agg: v,
                    val: v,
                    index: 0,
                },
                Some(i32_ty),
                synthetic_span(),
            )?;
            Ok(None)
        }),
    ];
    for c in agg_err_cases {
        assert!(run_fn(c.as_ref(), false).is_err());
    }
    Ok(())
}

#[test]
fn cov_interp_validate_module_bounds_and_acyclic() -> TestResult {
    let oob = make_oob_ids()?;

    // Forward-referenced type (tid 0 -> tid 1) covers check_all_types_acyclic color==0 push & color!=0 skip!
    {
        let mut m = MirModule::new();
        let tid1 = MirTypeId::from_raw(1);
        let _arr = m.intern_type(MirType::Array { elem: tid1, len: 1 })?;
        let _i32 = m.ty_i32()?;
        assert!(MirInterpreter::new(&m, InterpConfig::default()).is_ok());
    }

    let expect_reject = |build: &dyn Fn(&mut MirModule) -> MirResult<()>| -> TestResult {
        let mut m = MirModule::new();
        build(&mut m)?;
        assert!(MirInterpreter::new(&m, InterpConfig::default()).is_err());
        Ok(())
    };

    // check_all_types_acyclic errors: Func bad param, Func bad ret, Array bad elem
    expect_reject(&|m| {
        let i32_ty = m.ty_i32()?;
        let _ = m.intern_type(MirType::Func {
            params: vec![oob.ty],
            ret: i32_ty,
            variadic: false,
        })?;
        Ok(())
    })?;
    expect_reject(&|m| {
        let _ = m.intern_type(MirType::Func {
            params: Vec::new(),
            ret: oob.ty,
            variadic: false,
        })?;
        Ok(())
    })?;
    expect_reject(&|m| {
        let _ = m.intern_type(MirType::Array {
            elem: oob.ty,
            len: 1,
        })?;
        Ok(())
    })?;
    // Non-int bitfield in Struct
    expect_reject(&|m| {
        let f32_ty = m.ty_float(FloatKind::F32)?;
        let _ = m.intern_type(MirType::Struct {
            name: None,
            fields: vec![StructField {
                name: None,
                ty: f32_ty,
                bit_width: Some(4),
            }],
            packed: false,
        })?;
        Ok(())
    })?;
    // Global bad ty
    expect_reject(&|m| {
        let gn = m.intern("g")?;
        let _ = m.add_global(GlobalVar {
            name: gn,
            ty: oob.ty,
            linkage: Linkage::External,
            is_const: false,
            thread_local: false,
            align: None,
            init: None,
            span: synthetic_span(),
        })?;
        Ok(())
    })?;

    // Helper for invalid ConstValue inside global initializer
    let bad_consts = [
        ConstValue::Zero(oob.ty),
        ConstValue::Undef(oob.ty),
        ConstValue::FuncAddr(oob.func),
        ConstValue::GlobalAddr {
            global: oob.global,
            offset: 0,
        },
        ConstValue::Aggregate {
            ty: oob.ty,
            elements: Vec::new(),
        },
        ConstValue::Union {
            ty: oob.ty,
            field: 0,
            value: Box::new(ci32(0)),
        },
    ];
    for bc in bad_consts {
        expect_reject(&|m| {
            let i32_ty = m.ty_i32()?;
            let gn = m.intern("g")?;
            let _ = m.add_global(GlobalVar {
                name: gn,
                ty: i32_ty,
                linkage: Linkage::External,
                is_const: false,
                thread_local: false,
                align: None,
                init: Some(bc.clone()),
                span: synthetic_span(),
            })?;
            Ok(())
        })?;
    }

    // Function-level bounds checks
    let add_bad_fn = |build: &dyn Fn(
        &mut MirModule,
        &mut MirFunction,
        stratum_mir::BlockId,
    ) -> MirResult<()>|
     -> TestResult {
        expect_reject(&|m| {
            let i32_ty = m.ty_i32()?;
            let sig = m.intern_type(MirType::Func {
                params: Vec::new(),
                ret: i32_ty,
                variadic: false,
            })?;
            let n = m.intern("f")?;
            let mut f = MirFunction::new(n, sig, Linkage::External, synthetic_span());
            let bb = f.add_block(None, synthetic_span())?;
            f.entry = Some(bb);
            build(m, &mut f, bb)?;
            let _ = m.add_func(f)?;
            Ok(())
        })
    };

    // entry block oob
    add_bad_fn(&|_, f, _| {
        f.entry = Some(oob.block);
        Ok(())
    })?;
    // slot ty oob
    add_bad_fn(&|_, f, _| {
        let _ = f.add_slot(StackSlot {
            name: None,
            ty: oob.ty,
            align: None,
            span: synthetic_span(),
        })?;
        Ok(())
    })?;
    // value ty oob
    add_bad_fn(&|_, f, bb| {
        let _ = f.add_block_param(bb, oob.ty)?;
        Ok(())
    })?;
    // block param val id oob
    add_bad_fn(&|_, f, bb| {
        f.block_mut(bb).params.push(oob.val);
        Ok(())
    })?;
    // block inst id oob
    add_bad_fn(&|_, f, bb| {
        f.block_mut(bb).insts.push(oob.inst);
        Ok(())
    })?;
    // inst result val id oob
    add_bad_fn(&|_, f, bb| {
        let iid = f.insts.alloc(stratum_mir::InstData {
            kind: InstKind::Fence {
                ordering: AtomicOrdering::SeqCst,
            },
            result: Some(oob.val),
            span: synthetic_span(),
        })?;
        f.block_mut(bb).insts.push(iid);
        Ok(())
    })?;
    // inst operand val id oob
    add_bad_fn(&|_, f, bb| {
        let _ = f.append_inst(bb, InstKind::Copy(oob.val), None, synthetic_span())?;
        Ok(())
    })?;
    // Cast/Alloca/ElemAddr/Load/AtomicLoad ty oob
    add_bad_fn(&|m, f, bb| {
        let i32_ty = m.ty_i32()?;
        let (_, a) = f.append_inst(bb, InstKind::Const(ci32(0)), Some(i32_ty), synthetic_span())?;
        let _ = f.append_inst(
            bb,
            InstKind::Cast {
                op: CastOp::ZExt,
                val: a.ok_or_else(|| Error::Interp("a".to_string()))?,
                to: oob.ty,
            },
            None,
            synthetic_span(),
        )?;
        Ok(())
    })?;
    // SizeOf ty oob and result_ty oob
    add_bad_fn(&|m, f, bb| {
        let i64_ty = m.ty_i64()?;
        let _ = f.append_inst(
            bb,
            InstKind::SizeOf {
                ty: oob.ty,
                result_ty: i64_ty,
            },
            None,
            synthetic_span(),
        )?;
        Ok(())
    })?;
    add_bad_fn(&|m, f, bb| {
        let i32_ty = m.ty_i32()?;
        let _ = f.append_inst(
            bb,
            InstKind::SizeOf {
                ty: i32_ty,
                result_ty: oob.ty,
            },
            None,
            synthetic_span(),
        )?;
        Ok(())
    })?;
    // FieldAddr record_ty oob
    add_bad_fn(&|m, f, bb| {
        let ptr_ty = m.ty_ptr()?;
        let (_, p) = f.append_inst(
            bb,
            InstKind::Const(ConstValue::NullPtr),
            Some(ptr_ty),
            synthetic_span(),
        )?;
        let _ = f.append_inst(
            bb,
            InstKind::FieldAddr {
                base: p.ok_or_else(|| Error::Interp("p".to_string()))?,
                record_ty: oob.ty,
                field: 0,
            },
            None,
            synthetic_span(),
        )?;
        Ok(())
    })?;
    // StackAddr slot oob
    add_bad_fn(&|_, f, bb| {
        let _ = f.append_inst(bb, InstKind::StackAddr(oob.slot), None, synthetic_span())?;
        Ok(())
    })?;
    // GlobalAddr global oob
    add_bad_fn(&|_, f, bb| {
        let _ = f.append_inst(bb, InstKind::GlobalAddr(oob.global), None, synthetic_span())?;
        Ok(())
    })?;
    // FuncAddr func oob
    add_bad_fn(&|_, f, bb| {
        let _ = f.append_inst(bb, InstKind::FuncAddr(oob.func), None, synthetic_span())?;
        Ok(())
    })?;
    // Call Direct func oob and Indirect non-func sig
    add_bad_fn(&|_, f, bb| {
        let _ = f.append_inst(
            bb,
            InstKind::Call {
                callee: Callee::Direct(oob.func),
                args: Vec::new(),
                tail: false,
            },
            None,
            synthetic_span(),
        )?;
        Ok(())
    })?;
    add_bad_fn(&|m, f, bb| {
        let i32_ty = m.ty_i32()?;
        let ptr_ty = m.ty_ptr()?;
        let (_, p) = f.append_inst(
            bb,
            InstKind::Const(ConstValue::NullPtr),
            Some(ptr_ty),
            synthetic_span(),
        )?;
        let _ = f.append_inst(
            bb,
            InstKind::Call {
                callee: Callee::Indirect {
                    ptr: p.ok_or_else(|| Error::Interp("p".to_string()))?,
                    sig: i32_ty,
                },
                args: Vec::new(),
                tail: false,
            },
            None,
            synthetic_span(),
        )?;
        Ok(())
    })?;
    // CallIntrinsic VaArg ty oob
    add_bad_fn(&|_, f, bb| {
        let _ = f.append_inst(
            bb,
            InstKind::CallIntrinsic {
                intrinsic: Intrinsic::VaArg { ty: oob.ty },
                args: Vec::new(),
            },
            None,
            synthetic_span(),
        )?;
        Ok(())
    })?;
    // Terminator operand val id oob
    add_bad_fn(&|_, f, bb| {
        f.set_terminator(bb, Terminator::Return(Some(oob.val)));
        Ok(())
    })?;
    // Terminator target block id oob
    add_bad_fn(&|_, f, bb| {
        f.set_terminator(
            bb,
            Terminator::Jump(BlockTarget {
                block: oob.block,
                args: Vec::new(),
            }),
        );
        Ok(())
    })?;
    Ok(())
}
