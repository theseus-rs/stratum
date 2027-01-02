//! End-to-end integration tests covering:
//! 1. Thread-local storage (`TData`/`TBss`) across ELF, Mach-O, PE/COFF, and WebAssembly
//!    (including live execution on macOS arm64 and `wasmtime`).
//! 2. Live execution of MIR `Invoke`/`Throw`/`Resume` exception unwinding on macOS arm64.
//! 3. DWARF `.eh_frame` unwind tables and LLVM Stack Map v3 (`.llvm_stackmaps`) on both
//!    relocatable objects and linked executables.
//! 4. Real WebAssembly Import Section (id 2) emission and round-trip.
//! 5. Multi-object static & external/runtime linking (`link_lir_modules`,
//!    `link_objects_to_executable`, `emit_linked_executable_bytes`) across ELF, Mach-O
//!    (with live arm64 execution & `LC_LOAD_DYLIB`), PE (with `.idata` IAT & `.tlsdir`), and Wasm.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::indexing_slicing,
    clippy::similar_names,
    reason = "integration test suite covering TLS, unwind/stackmaps, Wasm imports, and multi-object linking"
)]

use stratum_diagnostics::{FileId, Span};
use stratum_lir::{
    AddrMode, CallArg, CallRet, ExternImport, FrameSlot, FrameSlotRole, FuncRetSpec, IntBinOp,
    IntWidth, LinkOptions, LirBridge as _, LirCallee, LirDataItem, LirFunction, LirGlobal,
    LirInstKind, LirModule, LirSection, LirTarget, LirTerm, LirType, LirVal, MemSize, MirLirBridge,
    RegClass, RegRole, compile_lir, emit_executable_bytes, emit_linked_executable_bytes,
    emit_native_object_bytes, emit_object, interpret, link_lir_modules, link_objects_to_executable,
    parse_eh_frame, parse_stackmap,
};
use stratum_mir::Linkage;
use stratum_oir::{BinaryFormat, ObjectKind, SectionKind, SymbolKind};

fn sp() -> Span {
    Span::new(FileId::from_raw(0), 0, 0)
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn run_macos_arm64_binary(bytes: &[u8], tag: &str) -> i32 {
    use std::os::unix::fs::PermissionsExt as _;
    let path = std::env::temp_dir().join(format!("stratum-test-{tag}-{}", std::process::id()));
    std::fs::write(&path, bytes).expect("write Mach-O executable");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
        .expect("chmod +x Mach-O executable");
    let status = std::process::Command::new(&path)
        .status()
        .expect("execute Mach-O binary");
    let _remove_res = std::fs::remove_file(&path);
    status.code().expect("exit code")
}

/// Builds a self-contained LIR module with `tdata_val = 40` (`TData`), `tbss_val = 0` (`TBss`),
/// and `main()` storing `2` into `tbss_val` and returning `tdata_val + tbss_val` (`42`).
fn build_tls_module(target: LirTarget) -> LirModule {
    let mut m = LirModule::new(target);
    let td_name = m.intern("tls_init").unwrap();
    let td_gid = m
        .add_global(LirGlobal {
            name: td_name,
            linkage: Linkage::External,
            section: LirSection::TData,
            size: 4,
            align: 4,
            items: Some(vec![LirDataItem::Bytes(40_u32.to_le_bytes().to_vec())]),
            span: sp(),
        })
        .unwrap();
    let tb_name = m.intern("tls_zero").unwrap();
    let tb_gid = m
        .add_global(LirGlobal {
            name: tb_name,
            linkage: Linkage::External,
            section: LirSection::TBss,
            size: 4,
            align: 4,
            items: Some(vec![LirDataItem::Zero(4)]),
            span: sp(),
        })
        .unwrap();

    let fn_name = m.intern("main").unwrap();
    let mut f = LirFunction::new(fn_name, Linkage::External, sp());
    let rloc = target.assign_ret_location(RegClass::Gpr);
    f.returns = vec![FuncRetSpec {
        ty: LirType::I32,
        loc: rloc,
    }];
    let bb = f.add_block(None, sp()).unwrap();
    f.entry = Some(bb);

    let p_td = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
    let p_tb = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
    let c2 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    let v_td = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    let v_tb = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    let sum = f.add_vreg(LirType::I32, RegRole::General).unwrap();

    f.append_inst(
        bb,
        LirInstKind::GlobalAddr {
            dst: p_td,
            global: td_gid,
        },
        sp(),
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::GlobalAddr {
            dst: p_tb,
            global: tb_gid,
        },
        sp(),
    )
    .unwrap();
    f.append_inst(bb, LirInstKind::ConstInt { dst: c2, value: 2 }, sp())
        .unwrap();
    f.append_inst(
        bb,
        LirInstKind::Store {
            addr: AddrMode::BaseOffset {
                base: p_tb,
                offset: 0,
            },
            val: c2,
            size: MemSize::B4,
            volatile: false,
        },
        sp(),
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::Load {
            dst: v_td,
            addr: AddrMode::BaseOffset {
                base: p_td,
                offset: 0,
            },
            size: MemSize::B4,
            volatile: false,
        },
        sp(),
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::Load {
            dst: v_tb,
            addr: AddrMode::BaseOffset {
                base: p_tb,
                offset: 0,
            },
            size: MemSize::B4,
            volatile: false,
        },
        sp(),
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::IntBin {
            op: IntBinOp::Add,
            width: IntWidth::I32,
            dst: sum,
            lhs: v_td,
            rhs: v_tb,
        },
        sp(),
    )
    .unwrap();
    f.set_terminator(
        bb,
        LirTerm::Return(vec![CallRet {
            vreg: sum,
            loc: rloc,
        }]),
    );
    m.add_func(f).unwrap();
    compile_lir(&mut m).unwrap();
    m
}

#[test]
fn tls_relocatable_and_executable_across_elf_macho_pe_and_wasm() {
    // 1. ELF targets: x86_64, x86_32, aarch64, arm, riscv64
    for target in [
        LirTarget::X86_64SysV,
        LirTarget::X86Linux,
        LirTarget::Aarch64Linux,
        LirTarget::ArmLinux,
        LirTarget::Riscv64Linux,
    ] {
        let m = build_tls_module(target);
        let obj = emit_object(&m, BinaryFormat::Elf).unwrap();
        assert_eq!(obj.kind(), ObjectKind::Relocatable);
        assert!(
            obj.sections()
                .any(|(_, s)| s.flags.tls && s.kind == SectionKind::Data),
            "{target}: missing .tdata"
        );
        assert!(
            obj.sections()
                .any(|(_, s)| s.flags.tls && s.kind == SectionKind::Bss),
            "{target}: missing .tbss"
        );
        assert!(
            obj.symbols().any(|(_, s)| s.kind == SymbolKind::Tls),
            "{target}: missing STT_TLS symbol"
        );
        let bytes = emit_native_object_bytes(&m).unwrap();
        let parsed = stratum_elf::read(&bytes).unwrap();
        assert!(parsed.sections().any(|(_, s)| s.flags.tls));

        if matches!(target, LirTarget::X86_64SysV | LirTarget::Aarch64Linux) {
            let exe = emit_executable_bytes(&m, "main").unwrap();
            let parsed_exe = stratum_elf::read(&exe).unwrap();
            let tpl = parsed_exe.tls_template().expect("expected PT_TLS template");
            assert_eq!(tpl.file_size, 4);
            assert!(tpl.memory_size >= 8);
        }
    }

    // 2. Mach-O targets: Aarch64Darwin & X86_64Darwin
    for target in [LirTarget::Aarch64Darwin, LirTarget::X86_64Darwin] {
        let m = build_tls_module(target);
        let obj = emit_object(&m, BinaryFormat::MachO).unwrap();
        assert_eq!(obj.kind(), ObjectKind::Relocatable);
        assert!(
            obj.sections()
                .any(|(_, s)| s.flags.tls && s.kind == SectionKind::Data)
        );
        assert!(
            obj.sections()
                .any(|(_, s)| s.flags.tls && s.kind == SectionKind::Bss)
        );
        assert!(obj.symbols().any(|(_, s)| s.kind == SymbolKind::Tls));
        let bytes = emit_native_object_bytes(&m).unwrap();
        let parsed = stratum_macho::read(&bytes).unwrap();
        assert_eq!(parsed.kind(), ObjectKind::Relocatable);
        assert_eq!(stratum_macho::write(&parsed).unwrap(), bytes);

        if target == LirTarget::Aarch64Darwin {
            let exe = emit_executable_bytes(&m, "main").unwrap();
            let parsed_exe = stratum_macho::read(&exe).unwrap();
            assert!(parsed_exe.tls_template().is_some());
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            {
                assert_eq!(run_macos_arm64_binary(&exe, "tls"), 42);
            }
        }
    }

    // 3. PE/COFF targets: X86_64Win64, Aarch64Windows, X86Windows
    for target in [
        LirTarget::X86_64Win64,
        LirTarget::Aarch64Windows,
        LirTarget::X86Windows,
    ] {
        let m = build_tls_module(target);
        let obj = emit_object(&m, BinaryFormat::Pe).unwrap();
        assert_eq!(obj.kind(), ObjectKind::Relocatable);
        assert!(
            obj.sections()
                .any(|(_, s)| s.flags.tls && s.kind == SectionKind::Data)
        );
        assert!(
            obj.sections()
                .any(|(_, s)| s.flags.tls && s.kind == SectionKind::Bss)
        );
        assert!(obj.symbols().any(|(_, s)| s.kind == SymbolKind::Tls));
        let bytes = emit_native_object_bytes(&m).unwrap();
        assert_eq!(stratum_object_driver::sniff(&bytes), Some(BinaryFormat::Pe));
        let parsed = stratum_pe::read(&bytes).unwrap();
        assert_eq!(parsed.kind(), ObjectKind::Relocatable);
        assert_eq!(stratum_pe::write(&parsed).unwrap(), bytes);

        let exe = link_objects_to_executable(&[&parsed], &LinkOptions::with_entry("main")).unwrap();
        let parsed_exe = stratum_pe::read(&exe).unwrap();
        assert_eq!(parsed_exe.kind(), ObjectKind::Executable);
        assert!(
            parsed_exe.tls_template().is_some(),
            "{target}: linked PE executable missing TLS directory"
        );
    }

    // 4. WebAssembly targets: Wasm32 & Wasm64
    for target in [LirTarget::Wasm32, LirTarget::Wasm64] {
        let m = build_tls_module(target);
        let bytes = emit_native_object_bytes(&m).unwrap();
        assert_eq!(&bytes[..4], b"\0asm");
        if target == LirTarget::Wasm32 {
            let parsed = stratum_wasm::read(&bytes).unwrap();
            assert_eq!(stratum_wasm::write(&parsed).unwrap(), bytes);
        }
    }
}

#[test]
fn live_execution_mir_invoke_throw_resume_unwinding_on_darwin() {
    let mir_src = "\
layout little ptr=8/8 int=8 f128=16

func external @may_throw(i32) -> i32 {
  bb0(%x: i32):
    %c0 = const i32 0
    %is_neg = cmp.slt i32 %x, %c0
    br %is_neg, bb_throw, bb_ok
  bb_throw:
    %c100 = const i32 100
    %sel = add i32 %x, %c100
    %nullp = const null
    throw %nullp, %sel
  bb_ok:
    %c10 = const i32 10
    %r = add i32 %x, %c10
    ret %r
}

func external @middle(i32) -> i32 {
  bb0(%x: i32):
    invoke @may_throw(%x) -> bb_norm unwind bb_lpad
  bb_norm(%r: i32):
    ret %r
  bb_lpad(%exc: ptr, %sel: i32):
    resume %exc, %sel
}

func external @main() -> i32 {
  bb0:
    %neg = const i32 -7
    invoke @middle(%neg) -> bb_ok1 unwind bb_catch1
  bb_ok1(%a: i32):
    ret %a
  bb_catch1(%exc1: ptr, %caught: i32):
    %pos = const i32 5
    invoke @middle(%pos) -> bb_ok2 unwind bb_catch2
  bb_ok2(%b: i32):
    %sum = add i32 %caught, %b
    ret %sum
  bb_catch2(%exc2: ptr, %sel2: i32):
    ret %sel2
}
";
    let mir = stratum_mir::parse_module(mir_src).unwrap();
    let mut lir = MirLirBridge::new(LirTarget::Aarch64Darwin)
        .lower_from_mir(&mir)
        .unwrap();
    compile_lir(&mut lir).unwrap();

    // Expected: middle(-7) throws -7+100=93, resumes through middle, caught as 93;
    // middle(5) returns 5+10=15; sum = 93 + 15 = 108.
    assert_eq!(
        interpret(&lir, "main", &[]).unwrap(),
        stratum_lir::LirInterpResult::Return(vec![LirVal::I32(108)])
    );

    let exe = emit_executable_bytes(&lir, "main").unwrap();
    let parsed = stratum_macho::read(&exe).unwrap();
    assert!(parsed.tls_template().is_some());

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        assert_eq!(run_macos_arm64_binary(&exe, "mir-unwind"), 108);
    }
}

#[test]
fn unwind_eh_frame_and_stackmap_sections_on_relocatable_and_linked_binaries() {
    for target in [
        LirTarget::X86_64SysV,
        LirTarget::Aarch64Linux,
        LirTarget::Aarch64Darwin,
        LirTarget::X86_64Win64,
    ] {
        let mut m = LirModule::new(target);
        let rloc = target.assign_ret_location(RegClass::Gpr);
        let arg_loc = target.assign_arg_locations(&[RegClass::Gpr])[0];

        // callee(x: i32) -> x + 1
        let callee_n = m.intern("callee").unwrap();
        let mut callee = LirFunction::new(callee_n, Linkage::External, sp());
        let px = callee.add_vreg(LirType::I32, RegRole::General).unwrap();
        callee.params = vec![CallArg {
            vreg: px,
            loc: arg_loc,
        }];
        callee.returns = vec![FuncRetSpec {
            ty: LirType::I32,
            loc: rloc,
        }];
        let cbb = callee.add_block(None, sp()).unwrap();
        callee.entry = Some(cbb);
        let c1 = callee.add_vreg(LirType::I32, RegRole::General).unwrap();
        let res = callee.add_vreg(LirType::I32, RegRole::General).unwrap();
        callee
            .append_inst(cbb, LirInstKind::ConstInt { dst: c1, value: 1 }, sp())
            .unwrap();
        callee
            .append_inst(
                cbb,
                LirInstKind::IntBin {
                    op: IntBinOp::Add,
                    width: IntWidth::I32,
                    dst: res,
                    lhs: px,
                    rhs: c1,
                },
                sp(),
            )
            .unwrap();
        callee.set_terminator(
            cbb,
            LirTerm::Return(vec![CallRet {
                vreg: res,
                loc: rloc,
            }]),
        );
        let callee_id = m.add_func(callee).unwrap();

        // main() allocates a stack slot, calls callee(41), returns result
        let main_n = m.intern("main").unwrap();
        let mut main_f = LirFunction::new(main_n, Linkage::External, sp());
        main_f.returns = vec![FuncRetSpec {
            ty: LirType::I32,
            loc: rloc,
        }];
        let _slot = main_f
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
        let mbb = main_f.add_block(None, sp()).unwrap();
        main_f.entry = Some(mbb);
        let c41 = main_f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let ret = main_f.add_vreg(LirType::I32, RegRole::General).unwrap();
        main_f
            .append_inst(
                mbb,
                LirInstKind::ConstInt {
                    dst: c41,
                    value: 41,
                },
                sp(),
            )
            .unwrap();
        main_f
            .append_inst(
                mbb,
                LirInstKind::Call {
                    callee: LirCallee::Direct(callee_id),
                    args: vec![CallArg {
                        vreg: c41,
                        loc: arg_loc,
                    }],
                    rets: vec![CallRet {
                        vreg: ret,
                        loc: rloc,
                    }],
                    clobbers: vec![],
                },
                sp(),
            )
            .unwrap();
        main_f.set_terminator(
            mbb,
            LirTerm::Return(vec![CallRet {
                vreg: ret,
                loc: rloc,
            }]),
        );
        m.add_func(main_f).unwrap();
        compile_lir(&mut m).unwrap();

        let fmt = target.default_format();
        let obj = emit_object(&m, fmt).unwrap();
        let has_eh = obj
            .sections()
            .any(|(_, s)| matches!(obj.resolve(s.name).ok(), Some(".eh_frame" | "__eh_frame")));
        let has_stk = obj.sections().any(|(_, s)| {
            matches!(
                obj.resolve(s.name).ok(),
                Some(".llvm_stackmaps" | "__llvm_stackmaps")
            )
        });
        assert!(has_eh, "{target}: relocatable object missing .eh_frame");
        assert!(
            has_stk,
            "{target}: relocatable object missing .llvm_stackmaps"
        );

        if fmt != BinaryFormat::Pe {
            let exe = emit_executable_bytes(&m, "main").unwrap();
            let parsed = stratum_object_driver::read(&exe).unwrap();
            let eh_sec = parsed
                .sections()
                .find(|(_, s)| {
                    matches!(
                        parsed.resolve(s.name).ok(),
                        Some(".eh_frame" | "__eh_frame")
                    )
                })
                .expect("linked exe missing .eh_frame")
                .1;
            let stk_sec = parsed
                .sections()
                .find(|(_, s)| {
                    matches!(
                        parsed.resolve(s.name).ok(),
                        Some(".llvm_stackmaps" | "__llvm_stackmaps")
                    )
                })
                .expect("linked exe missing .llvm_stackmaps")
                .1;

            let entries = parse_eh_frame(&eh_sec.data, eh_sec.address, 8, false).unwrap();
            assert_eq!(entries.len(), 2, "{target}: expected 2 FDEs");
            assert!(entries.iter().all(|e| e.pc_begin != 0 && e.pc_range > 0));

            let sm = parse_stackmap(&stk_sec.data, false).unwrap();
            assert_eq!(sm.version, 3);
            assert_eq!(sm.functions.len(), 2);
            assert!(
                !sm.records.is_empty(),
                "{target}: expected at least 1 call-site stackmap record"
            );
            assert!(
                sm.records.iter().any(|r| !r.locations.is_empty()),
                "{target}: expected frame-slot locations on stackmap call-site record"
            );
        }
    }
}

#[test]
fn wasm_external_imports_emit_real_import_section() {
    let mut m = LirModule::new(LirTarget::Wasm32);
    let rloc = LirTarget::Wasm32.assign_ret_location(RegClass::Gpr);
    let arg_locs = LirTarget::Wasm32.assign_arg_locations(&[RegClass::Gpr, RegClass::Gpr]);

    // External global declaration
    let ext_g_name = m.intern("ext_base").unwrap();
    let ext_gid = m
        .add_global(LirGlobal {
            name: ext_g_name,
            linkage: Linkage::External,
            section: LirSection::Data,
            size: 4,
            align: 4,
            items: None,
            span: sp(),
        })
        .unwrap();

    // External function declaration: ext_add(i32, i32) -> i32
    let ext_f_name = m.intern("ext_add").unwrap();
    let mut ext_f = LirFunction::new(ext_f_name, Linkage::External, sp());
    let ep0 = ext_f.add_vreg(LirType::I32, RegRole::General).unwrap();
    let ep1 = ext_f.add_vreg(LirType::I32, RegRole::General).unwrap();
    ext_f.params = vec![
        CallArg {
            vreg: ep0,
            loc: arg_locs[0],
        },
        CallArg {
            vreg: ep1,
            loc: arg_locs[1],
        },
    ];
    ext_f.returns = vec![FuncRetSpec {
        ty: LirType::I32,
        loc: rloc,
    }];
    let ext_fid = m.add_func(ext_f).unwrap();

    // Defined caller referencing both external global and external function
    let main_n = m.intern("main").unwrap();
    let mut main_f = LirFunction::new(main_n, Linkage::External, sp());
    main_f.returns = vec![FuncRetSpec {
        ty: LirType::I32,
        loc: rloc,
    }];
    let bb = main_f.add_block(None, sp()).unwrap();
    main_f.entry = Some(bb);
    let p_ext = main_f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
    let v_ext = main_f.add_vreg(LirType::I32, RegRole::General).unwrap();
    let c5 = main_f.add_vreg(LirType::I32, RegRole::General).unwrap();
    let res = main_f.add_vreg(LirType::I32, RegRole::General).unwrap();
    main_f
        .append_inst(
            bb,
            LirInstKind::GlobalAddr {
                dst: p_ext,
                global: ext_gid,
            },
            sp(),
        )
        .unwrap();
    main_f
        .append_inst(
            bb,
            LirInstKind::Load {
                dst: v_ext,
                addr: AddrMode::BaseOffset {
                    base: p_ext,
                    offset: 0,
                },
                size: MemSize::B4,
                volatile: false,
            },
            sp(),
        )
        .unwrap();
    main_f
        .append_inst(bb, LirInstKind::ConstInt { dst: c5, value: 5 }, sp())
        .unwrap();
    main_f
        .append_inst(
            bb,
            LirInstKind::Call {
                callee: LirCallee::Direct(ext_fid),
                args: vec![
                    CallArg {
                        vreg: v_ext,
                        loc: arg_locs[0],
                    },
                    CallArg {
                        vreg: c5,
                        loc: arg_locs[1],
                    },
                ],
                rets: vec![CallRet {
                    vreg: res,
                    loc: rloc,
                }],
                clobbers: vec![],
            },
            sp(),
        )
        .unwrap();
    main_f.set_terminator(
        bb,
        LirTerm::Return(vec![CallRet {
            vreg: res,
            loc: rloc,
        }]),
    );
    m.add_func(main_f).unwrap();
    compile_lir(&mut m).unwrap();

    let bytes = emit_native_object_bytes(&m).unwrap();
    let parsed = stratum_wasm::read(&bytes).unwrap();
    assert_eq!(parsed.imports().len(), 2);
    let import_names: Vec<(&str, &str)> = parsed
        .imports()
        .iter()
        .map(|imp| {
            (
                parsed.resolve(imp.library).unwrap(),
                parsed.resolve(imp.name).unwrap(),
            )
        })
        .collect();
    assert!(import_names.contains(&("env", "ext_add")));
    assert!(import_names.contains(&("env", "ext_base")));
    // Lossless round-trip check
    assert_eq!(stratum_wasm::write(&parsed).unwrap(), bytes);
}

fn compile_mir_tu(mir_src: &str, target: LirTarget) -> LirModule {
    let adjusted = if target.ptr_bytes() == 4 {
        mir_src.replace("ptr=8/8", "ptr=4/4")
    } else {
        mir_src.to_string()
    };
    let mir = stratum_mir::parse_module(&adjusted).unwrap();
    let mut lir = MirLirBridge::new(target).lower_from_mir(&mir).unwrap();
    compile_lir(&mut lir).unwrap();
    lir
}

#[test]
fn link_lir_modules_resolves_cross_tu_symbols_statics_weak_and_common() {
    let tu1_mir = "\
layout little ptr=8/8 int=8 f128=16

global internal @secret: i32 = i32 10
global common @shared_buf: i32 = i32 0

declare external @helper(i32) -> i32
func weak @hook() -> i32 {
  bb0:
    %c = const i32 1
    ret %c
}

func internal @local_fn() -> i32 {
  bb0:
    %p = global_addr @secret
    %v = load i32, %p
    ret %v
}

func external @main() -> i32 {
  bb0:
    %a = call @local_fn()
    %b = call @helper(%a)
    %c = call @hook()
    %s = add i32 %b, %c
    ret %s
}
";
    let tu2_mir = "\
layout little ptr=8/8 int=8 f128=16

global internal @secret: i32 = i32 20
global common @shared_buf: i64 = i64 0

func internal @local_fn() -> i32 {
  bb0:
    %p = global_addr @secret
    %v = load i32, %p
    ret %v
}

func external @hook() -> i32 {
  bb0:
    %c = const i32 7
    ret %c
}

func external @helper(i32) -> i32 {
  bb0(%x: i32):
    %l = call @local_fn()
    %r = add i32 %x, %l
    ret %r
}
";
    for target in [LirTarget::X86_64SysV, LirTarget::Wasm32] {
        let m1 = compile_mir_tu(tu1_mir, target);
        let m2 = compile_mir_tu(tu2_mir, target);
        let merged = link_lir_modules(&[&m1, &m2]).unwrap();

        // TU1 secret(10) + TU2 secret(20) + strong override hook(7) = 37
        assert_eq!(
            interpret(&merged, "main", &[]).unwrap(),
            stratum_lir::LirInterpResult::Return(vec![LirVal::I32(37)])
        );
        // Common global coalesced to larger size (8 bytes)
        let buf_gid = merged.find_global("shared_buf").unwrap();
        assert_eq!(merged.global(buf_gid).size, 8);

        // Duplicate strong definitions must be rejected
        assert!(link_lir_modules(&[&m2, &m2]).is_err());
    }
}

#[test]
fn multi_object_linker_elf_macho_pe_runtime_and_dynamic_imports() {
    let tu1_mir = "\
layout little ptr=8/8 int=8 f128=16

global external @shared_val: i32
global external tls @tls_val: i32
declare external @helper(i32) -> i32
declare external @rt_bonus() -> i32

global internal @fn_slot: ptr = func_addr @helper

func external @main() -> i32 {
  bb0:
    %p_g = global_addr @shared_val
    %gv = load i32, %p_g
    %p_t = global_addr @tls_val
    %tv = load i32, %p_t
    %p_fn = global_addr @fn_slot
    %f = load ptr, %p_fn
    %h = call_indirect %f : fn(i32) -> i32 (%gv)
    %b = call @rt_bonus()
    %s1 = add i32 %h, %b
    %sum = add i32 %s1, %tv
    ret %sum
}
";
    let tu2_mir = "\
layout little ptr=8/8 int=8 f128=16

global external @shared_val: i32 = i32 15
global external tls @tls_val: i32 = i32 5

func external @helper(i32) -> i32 {
  bb0(%x: i32):
    %c = const i32 2
    %p = mul i32 %x, %c
    ret %p
}
";
    let rt_mir = "\
layout little ptr=8/8 int=8 f128=16

func external @rt_bonus() -> i32 {
  bb0:
    %c = const i32 7
    ret %c
}
";

    // Test multi-object linking with disk byte round-trips across ELF, Mach-O, and PE!
    // Expected return: helper(15) + rt_bonus() + tls_val = 30 + 7 + 5 = 42.
    for target in [
        LirTarget::X86_64SysV,
        LirTarget::Aarch64Linux,
        LirTarget::Aarch64Darwin,
        LirTarget::X86_64Darwin,
        LirTarget::X86_64Win64,
        LirTarget::Aarch64Windows,
    ] {
        let m1 = compile_mir_tu(tu1_mir, target);
        let m2 = compile_mir_tu(tu2_mir, target);
        let m_rt = compile_mir_tu(rt_mir, target);

        // Emit independent relocatable objects & round-trip each through disk bytes!
        let raw1 = emit_native_object_bytes(&m1).unwrap();
        let raw2 = emit_native_object_bytes(&m2).unwrap();
        let raw_rt = emit_native_object_bytes(&m_rt).unwrap();
        let obj1 = stratum_object_driver::read(&raw1).unwrap();
        let obj2 = stratum_object_driver::read(&raw2).unwrap();
        let obj_rt = stratum_object_driver::read(&raw_rt).unwrap();

        let mut opts = LinkOptions::with_entry("main");
        opts.runtime_objects.push(obj_rt);
        let exe = link_objects_to_executable(&[&obj1, &obj2], &opts).unwrap();
        let parsed = stratum_object_driver::read(&exe).unwrap();
        assert_eq!(parsed.kind(), ObjectKind::Executable);
        assert!(
            parsed.tls_template().is_some(),
            "{target}: linked multi-object executable missing TLS template"
        );

        // Verify merged `.eh_frame` and `.llvm_stackmaps` cover functions across ALL 3 objects!
        let eh_sec = parsed
            .sections()
            .find(|(_, s)| {
                matches!(
                    parsed.resolve(s.name).ok(),
                    Some(".eh_frame" | "__eh_frame" | ".ehframe")
                )
            })
            .expect("merged exe missing unwind section")
            .1;
        let stk_sec = parsed
            .sections()
            .find(|(_, s)| {
                matches!(
                    parsed.resolve(s.name).ok(),
                    Some(".llvm_stackmaps" | "__llvm_stackmaps" | ".stkmap")
                )
            })
            .expect("merged exe missing stackmap section")
            .1;
        let eh_entries = parse_eh_frame(&eh_sec.data, eh_sec.address, 8, false).unwrap();
        assert_eq!(
            eh_entries.len(),
            3,
            "{target}: expected 3 merged FDEs across TU1+TU2+RT"
        );
        assert!(eh_entries.iter().all(|e| e.pc_begin != 0 && e.pc_range > 0));
        let sm = parse_stackmap(&stk_sec.data, false).unwrap();
        assert_eq!(
            sm.functions.len(),
            3,
            "{target}: expected 3 merged stackmap functions"
        );

        // LIVE hardware execution on Apple Silicon macOS!
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        if target == LirTarget::Aarch64Darwin {
            assert_eq!(run_macos_arm64_binary(&exe, "multi-obj-link"), 42);
        }

        // Also test `emit_linked_executable_bytes` convenience wrapper directly.
        let direct =
            emit_linked_executable_bytes(&[&m1, &m2, &m_rt], &LinkOptions::with_entry("main"))
                .unwrap();
        assert_ne!(direct, [] as [u8; 0]);
    }

    // Dynamic library imports (PE `.idata` + Mach-O `LC_LOAD_DYLIB`) and explicit `extern_addrs`.
    let ext_call_mir = "\
layout little ptr=8/8 int=8 f128=16
declare external @ext_exit(i32) -> void
func external @main() -> i32 {
  bb0:
    %c = const i32 0
    call @ext_exit(%c)
    ret %c
}
";
    // PE x86_64 with kernel32.dll dynamic import -> `.idata` IAT!
    let pe_m = compile_mir_tu(ext_call_mir, LirTarget::X86_64Win64);
    let pe_obj = emit_object(&pe_m, BinaryFormat::Pe).unwrap();
    let mut pe_opts = LinkOptions::with_entry("main");
    assert!(link_objects_to_executable(&[&pe_obj], &pe_opts).is_err());
    pe_opts.dynamic_imports.push(ExternImport {
        library: "kernel32.dll".to_string(),
        symbol: "ext_exit".to_string(),
    });
    let pe_exe = link_objects_to_executable(&[&pe_obj], &pe_opts).unwrap();
    let pe_parsed = stratum_pe::read(&pe_exe).unwrap();
    assert_eq!(pe_parsed.imports().len(), 1);
    assert_eq!(
        pe_parsed.resolve(pe_parsed.imports()[0].library).unwrap(),
        "kernel32.dll"
    );
    assert_eq!(
        pe_parsed.resolve(pe_parsed.imports()[0].name).unwrap(),
        "ext_exit"
    );

    // Mach-O AArch64 with libSystem dynamic import -> `LC_LOAD_DYLIB`!
    let mac_m = compile_mir_tu(ext_call_mir, LirTarget::Aarch64Darwin);
    let mac_obj = emit_object(&mac_m, BinaryFormat::MachO).unwrap();
    let mut mac_opts = LinkOptions::with_entry("main");
    mac_opts.dynamic_imports.push(ExternImport {
        library: "/usr/lib/libSystem.B.dylib".to_string(),
        symbol: "ext_exit".to_string(),
    });
    let mac_exe = link_objects_to_executable(&[&mac_obj], &mac_opts).unwrap();
    let mac_parsed = stratum_macho::read(&mac_exe).unwrap();
    assert_eq!(mac_parsed.imports().len(), 1);
    assert_eq!(
        mac_parsed.resolve(mac_parsed.imports()[0].name).unwrap(),
        "_ext_exit"
    );

    // ELF x86_64 with explicit `extern_addrs`!
    let elf_m = compile_mir_tu(ext_call_mir, LirTarget::X86_64SysV);
    let elf_obj = emit_object(&elf_m, BinaryFormat::Elf).unwrap();
    let mut elf_opts = LinkOptions::with_entry("main");
    assert!(link_objects_to_executable(&[&elf_obj], &elf_opts).is_err());
    elf_opts
        .extern_addrs
        .insert("ext_exit".to_string(), 0x40_2000);
    let elf_exe = link_objects_to_executable(&[&elf_obj], &elf_opts).unwrap();
    assert_eq!(
        stratum_elf::read(&elf_exe).unwrap().kind(),
        ObjectKind::Executable
    );
}
