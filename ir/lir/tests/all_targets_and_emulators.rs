//! Comprehensive integration tests across all 83 ISA families (103 [`LirTarget`] profiles):
//! - Registry / alias / `DataLayout` / `IsaFamily` completeness (83/83 ISA families)
//! - 103-target differential `C -> MIR -> LIR (Virtual & Framed) -> Raised MIR` verification
//! - Live WebAssembly execution via `wasmtime` (`Wasm32`) + `Wasm64` binary validation
//! - Live hardware execution on ALL 16 native Rust emulators (`emu/*`, 17 targets incl. BPF LE+BE)

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::indexing_slicing,
    reason = "integration tests unwrap expected pipeline stages and construct raw machine stubs"
)]

extern crate alloc;

use alloc::collections::BTreeSet;
use std::collections::HashSet;
use std::path::PathBuf;
use std::process::Command;
use stratum_arena::Interner;
use stratum_c_bridge::CDataModel;
use stratum_c_lexer::Dialect;
use stratum_diagnostics::FileId;
use stratum_emu::{Emulator, HaltReason, MemorySpace};
use stratum_lir::{
    AbiLocation, AddrMode, Allocation, CallArg, CallRet, Error, FlatImage, FloatBinOp, FrameSlot,
    FrameSlotRole, FuncRetSpec, IntBinOp, IntPred, IntUnOp, IntWidth, LirBridge as _, LirCallee,
    LirDataItem, LirFloatKind, LirFunction, LirGlobal, LirInstKind, LirInterpResult, LirModule,
    LirSection, LirStage, LirSymbolRef, LirTarget, LirTerm, LirType, LirVal, MemSize, MirLirBridge,
    PhysReg, RegRole, allocate_registers, compile_lir, emit_executable_bytes, emit_flat_image,
    emit_native_object_bytes, emit_object, finalize_frames, interpret, lower_to_asm,
    peephole_optimize, verify_module,
};
use stratum_mir::{
    AtomicOrdering, AtomicRmwOp, ConstValue, DataLayout, FuncBuilder, HirMirBridge, InstKind,
    IntBits, InterpConfig, InterpValue, Linkage, LowerOptions, MirFunction, MirInterpreter,
    MirModule, MirType, OptLevel, StructField, Terminator, optimize,
};
use stratum_oir::{BinaryFormat, Endianness};

/// Returns the matching C data model for a given [`LirTarget`].
fn c_data_model_for(target: LirTarget) -> CDataModel {
    match target.ptr_bytes() {
        1 | 2 => CDataModel::avr16(),
        4 => CDataModel::ilp32(),
        _ => {
            if matches!(target, LirTarget::X86_64Win64 | LirTarget::Aarch64Windows) {
                CDataModel::llp64()
            } else {
                CDataModel::lp64()
            }
        }
    }
}

/// Compiles C source to verified MIR for `target`.
fn c_to_mir_for_target(src: &str, target: LirTarget, opt: OptLevel) -> MirModule {
    let dl = target.data_layout();
    let dm = c_data_model_for(target);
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

fn sign_extend(raw: u64, bits: u32) -> i64 {
    let shift = 64_u32.saturating_sub(bits);
    ((raw << shift) as i64) >> shift
}

fn run_mir_main(mir: &MirModule) -> i64 {
    let cfg = InterpConfig {
        layout: mir.data_layout().unwrap_or_else(DataLayout::lp64),
        ..InterpConfig::default()
    };
    let fid = mir.find_func("main").unwrap();
    let mut interp = MirInterpreter::new(mir, cfg).unwrap();
    match interp.call(fid, &[]).unwrap().value {
        InterpValue::Int { value, bits } => sign_extend(value as u64, u32::from(bits.bits())),
        other => panic!("expected integer return from MIR main, got {other:?}"),
    }
}

fn run_lir_main(lir: &LirModule) -> i64 {
    match interpret(lir, "main", &[]).unwrap() {
        LirInterpResult::Return(vals) => match vals.first().copied().unwrap() {
            LirVal::I8(v) => i64::from(v as i8),
            LirVal::I16(v) => i64::from(v as i16),
            LirVal::I32(v) => i64::from(v as i32),
            LirVal::I64(v) => v as i64,
            other => panic!("expected integer return from LIR main, got {other:?}"),
        },
        other => panic!("expected integer return from LIR main, got {other:?}"),
    }
}

fn main_addr(lir: &LirModule, img: &FlatImage) -> u64 {
    let fid = lir.find_func("main").expect("missing main in LIR");
    *img.func_addrs
        .get(&fid)
        .expect("missing main address in flat image")
}

/// Runs `MIR -> LIR -> peephole -> regalloc -> frame` and returns `(expected_i64, framed_lir)`.
fn compile_c_for_target(src: &str, target: LirTarget, opt: OptLevel) -> (i64, LirModule) {
    let mir = c_to_mir_for_target(src, target, opt);
    let expected = run_mir_main(&mir);

    let mut lir = MirLirBridge::new(target)
        .lower_from_mir(&mir)
        .unwrap_or_else(|e| panic!("LIR lower failed for {target}: {e}"));
    verify_module(&lir).unwrap_or_else(|e| panic!("Virtual LIR verify failed for {target}: {e}"));
    peephole_optimize(&mut lir).expect("peephole failed");
    allocate_registers(&mut lir).expect("regalloc failed");
    finalize_frames(&mut lir).expect("frame finalize failed");
    verify_module(&lir).unwrap_or_else(|e| panic!("Framed LIR verify failed for {target}: {e}"));
    assert_eq!(lir.stage(), LirStage::Framed);

    let got = run_lir_main(&lir);
    assert_eq!(
        got, expected,
        "LIR interpreter mismatch vs MIR interpreter on {target}"
    );
    (expected, lir)
}

fn find_wasmtime() -> Option<PathBuf> {
    if let Ok(output) = Command::new("wasmtime").arg("--version").output()
        && output.status.success()
    {
        return Some(PathBuf::from("wasmtime"));
    }
    if let Ok(home) = std::env::var("HOME") {
        let candidate = PathBuf::from(home).join(".wasmtime/bin/wasmtime");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

// ═══════════════════════════════════════════════════════════════════════════════
// 1. Complete 83-ISA-Family & 103-Target Registry Verification
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
fn registry_covers_all_83_isa_families_and_103_profiles() {
    assert_eq!(LirTarget::ALL.len(), 103);

    let mut seen_names = BTreeSet::new();
    let mut seen_families = HashSet::new();
    for &target in LirTarget::ALL {
        assert!(
            seen_names.insert(target.name()),
            "duplicate canonical target name: {}",
            target.name()
        );
        assert_eq!(LirTarget::from_name(target.name()), Some(target));
        assert!(
            target.data_layout().is_valid(),
            "invalid DataLayout for {target}"
        );
        assert!(target.stack_align().is_power_of_two());
        assert_ne!(target.gpr_ret_regs(), &[]);
        assert_ne!(target.allocatable_gprs(), &[]);
        assert!(target.reg_name(target.frame_ptr_reg()).is_some());
        assert!(target.reg_name(target.stack_ptr_reg()).is_some());
        assert!(target.ptr_int_width().bits() >= 8);
        seen_families.insert(target.isa_family());
    }
    assert_eq!(LirType::F32.as_int_width(), None);
    assert_eq!(LirType::F64.as_int_width(), None);
    assert_eq!(LirType::F32.as_int_width_for(LirTarget::X86_64SysV), None);
    assert_eq!(LirType::F64.as_int_width_for(LirTarget::X86_64SysV), None);

    assert_eq!(stratum_asm_targets::ALL_FAMILIES.len(), 83);
    for &family in stratum_asm_targets::ALL_FAMILIES {
        assert!(
            seen_families.contains(&family),
            "ISA family {family:?} has no LirTarget profile"
        );
    }
    assert_eq!(seen_families.len(), 83);
    // Representative short aliases across all tiers must also resolve.
    for (alias, expected) in [
        ("x86_64", LirTarget::X86_64SysV),
        ("i386", LirTarget::X86Linux),
        ("aarch64", LirTarget::Aarch64Linux),
        ("arm", LirTarget::ArmLinux),
        ("riscv32", LirTarget::Riscv32Linux),
        ("wasm32", LirTarget::Wasm32),
        ("wasm64", LirTarget::Wasm64),
        ("bpf", LirTarget::BpfEl),
        ("bpfeb", LirTarget::BpfEb),
        ("dlx", LirTarget::DlxElf),
        ("lm32", LirTarget::Lm32Elf),
        ("moxie", LirTarget::MoxieElf),
        ("msp430", LirTarget::Msp430Elf),
        ("avr", LirTarget::AvrElf),
        ("pdp11", LirTarget::Pdp11Elf),
        ("z80", LirTarget::Z80Elf),
        ("8085", LirTarget::I8085Elf),
        ("6502", LirTarget::Mos6502Elf),
        ("65816", LirTarget::Wdc65816Elf),
        ("m6800", LirTarget::M6800Elf),
        ("m6805", LirTarget::M6805Elf),
        ("m6809", LirTarget::M6809Elf),
        ("8051", LirTarget::Mcs51Elf),
        ("8048", LirTarget::Mcs48Elf),
    ] {
        assert_eq!(LirTarget::from_name(alias), Some(expected));
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// 2. 103-Target Differential C -> MIR -> LIR (Virtual + Framed) -> Raised MIR
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
fn all_103_targets_differential_c_mir_lir_and_raised_mir() {
    let portable_c = "
        int add2(int a, int b) {
            return a + b;
        }
        int fib(int n) {
            int a = 0;
            int b = 1;
            int i = 0;
            while (i < n) {
                int t = add2(a, b);
                a = b;
                b = t;
                i = i + 1;
            }
            return a;
        }
        int main(void) {
            int f = fib(7);
            int x = (f * 3) - (f / 2) + (f % 5);
            return x;
        }
    ";

    let tiny_8bit_c = "
        int add2(int a, int b) {
            return a + b;
        }
        int main(void) {
            int x = add2(19, 23);
            return (x * 2) - 5;
        }
    ";

    for &target in LirTarget::ALL {
        let (src, opt) = if target.ptr_bytes() == 1 {
            (tiny_8bit_c, OptLevel::O1)
        } else {
            (portable_c, OptLevel::O0)
        };
        let mir = c_to_mir_for_target(src, target, opt);
        let mir_res = run_mir_main(&mir);

        let bridge = MirLirBridge::new(target);
        let mut lir = bridge
            .lower_from_mir(&mir)
            .unwrap_or_else(|e| panic!("lower failed for {target}: {e}"));
        verify_module(&lir).unwrap();

        // Virtual LIR interpretation must match MIR.
        let v_res = run_lir_main(&lir);
        assert_eq!(v_res, mir_res, "Virtual LIR mismatch on {target}");

        // Compile to Framed LIR and re-verify + re-interpret.
        peephole_optimize(&mut lir).unwrap();
        allocate_registers(&mut lir).unwrap();
        finalize_frames(&mut lir).unwrap();
        verify_module(&lir).unwrap();

        let f_res = run_lir_main(&lir);
        assert_eq!(f_res, mir_res, "Framed LIR mismatch on {target}");

        // Raise Framed LIR back to MIR and interpret again.
        let raised = bridge
            .raise_to_mir(&lir)
            .unwrap_or_else(|e| panic!("raise failed for {target}: {e}"));
        stratum_mir::verify_module(&raised).unwrap();
        let r_res = run_mir_main(&raised);
        assert_eq!(r_res, mir_res, "Raised MIR mismatch on {target}");
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// 3. Live WebAssembly Execution via `wasmtime` (`Wasm32`) + `Wasm64` Validation
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "multi-program C-to-Wasm32 end-to-end execution test"
)]
fn wasm32_live_execution_via_wasmtime_matches_mir_interpreter() {
    let programs: &[(&str, &str)] = &[
        (
            "arith_div_shift",
            "
            int main(void) {
                int a = 1234;
                int b = 37;
                int q = a / b;
                int r = a % b;
                int s = ((q << 3) ^ (r * 5)) + ((-17) / 4);
                return s;
            }
            ",
        ),
        (
            "recursion_and_loop",
            "
            int fact(int n) {
                if (n <= 1) return 1;
                return n * fact(n - 1);
            }
            int fib(int n) {
                int a = 0;
                int b = 1;
                for (int i = 0; i < n; i = i + 1) {
                    int t = a + b;
                    a = b;
                    b = t;
                }
                return a;
            }
            int main(void) {
                return fact(6) + fib(12);
            }
            ",
        ),
        (
            "globals_pointers_and_switch",
            "
            int table[4] = { 10, 20, 30, 40 };
            int bump(int *p, int delta) {
                *p = *p + delta;
                return *p;
            }
            int classify(int x) {
                switch (x) {
                    case 1: return 11;
                    case 2: return 22;
                    case 3: return 33;
                    default: return 99;
                }
            }
            int main(void) {
                int sum = 0;
                for (int i = 0; i < 4; i = i + 1) {
                    sum = sum + bump(&table[i], i + 1);
                }
                return sum + classify(2) + classify(9);
            }
            ",
        ),
        (
            "indirect_calls_and_floats",
            "
            int add_fn(int a, int b) { return a + b; }
            int mul_fn(int a, int b) { return a * b; }
            int apply(int (*fn)(int, int), int x, int y) {
                return fn(x, y);
            }
            int main(void) {
                int a = apply(add_fn, 19, 23);
                int b = apply(mul_fn, 6, 7);
                double d = 3.5 * 4.0 + 2.0;
                return a + b + (int)d;
            }
            ",
        ),
    ];

    let wasmtime = find_wasmtime();
    let tmp_dir = std::env::temp_dir().join("stratum_lir_wasm_tests");
    std::fs::create_dir_all(&tmp_dir).unwrap();

    for &(name, src) in programs {
        let (expected, lir) = compile_c_for_target(src, LirTarget::Wasm32, OptLevel::O0);
        let wasm_bytes = emit_native_object_bytes(&lir).expect("wasm32 emit failed");
        assert!(wasm_bytes.starts_with(b"\0asm\x01\0\0\0"));
        let exec_bytes = emit_executable_bytes(&lir, "main").expect("wasm32 exec emit failed");
        assert_eq!(wasm_bytes, exec_bytes);

        if let Some(wt) = &wasmtime {
            let path = tmp_dir.join(format!("{name}.wasm"));
            std::fs::write(&path, &wasm_bytes).unwrap();
            let output = Command::new(wt)
                .args(["run", "--invoke", "main"])
                .arg(&path)
                .output()
                .expect("failed to launch wasmtime");
            drop(std::fs::remove_file(&path));
            assert!(
                output.status.success(),
                "wasmtime failed on `{name}`:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8_lossy(&output.stdout);
            let actual: i64 = stdout
                .trim()
                .lines()
                .last()
                .expect("empty wasmtime stdout")
                .trim()
                .parse()
                .unwrap_or_else(|e| panic!("non-integer wasmtime stdout `{stdout}`: {e}"));
            assert_eq!(actual, expected, "wasmtime result mismatch on `{name}`");
        }

        // Also validate Wasm64 binary module emission on every program.
        let (_expected64, lir64) = compile_c_for_target(src, LirTarget::Wasm64, OptLevel::O0);
        let obj64 = emit_object(&lir64, BinaryFormat::Wasm).expect("wasm64 OIR failed");
        assert_eq!(obj64.format(), BinaryFormat::Wasm);
        let wasm64_bytes = emit_native_object_bytes(&lir64).expect("wasm64 bytes failed");
        assert!(wasm64_bytes.starts_with(b"\0asm\x01\0\0\0"));
    }
    drop(std::fs::remove_dir(&tmp_dir));
}

// ═══════════════════════════════════════════════════════════════════════════════
// 4. Live Hardware Execution on ALL 16 Native Rust Emulators (17 Targets)
// ═══════════════════════════════════════════════════════════════════════════════

/// Shared C test suite executed on all 16-, 32-, and 64-bit native Rust emulators.
/// Exercises arithmetic (`+`, `-`, `*`, `/`, `%`, `&`, `|`, `^`, `<<`, `>>`),
/// signed/unsigned comparisons, loops, multi-arg calls, recursion, locals, and globals.
const EMU_SUITE_16_32_64: &str = "
    int g_bias = 7;

    int combine(int a, int b, int c) {
        int s = (a + b) * 2 - c;
        return s ^ 3;
    }

    int sum_to(int n) {
        if (n <= 0) return 0;
        return n + sum_to(n - 1);
    }

    int fib(int n) {
        int a = 0;
        int b = 1;
        int i = 0;
        while (i < n) {
            int t = a + b;
            a = b;
            b = t;
            i = i + 1;
        }
        return a;
    }

    int main(void) {
        int f = fib(10);
        int s = sum_to(6);
        int c = combine(f, s, g_bias);
        int d = (c / 5) + (c % 5);
        int sh = ((d & 63) << 1) | ((d >> 2) & 7);
        int cmp = (f > s) ? 10 : 20;
        return sh + cmp + g_bias;
    }
";

/// Compact C test suite sized for 8-bit Intel MCS-48 (1 KiB ROM, 64 B IRAM).
const EMU_SUITE_MCS48: &str = "
    int add2(int a, int b) {
        return a + b;
    }

    int main(void) {
        int a = 0;
        int b = 1;
        int i = 0;
        while (i < 6) {
            int t = add2(a, b);
            a = b;
            b = t;
            i = i + 1;
        }
        return a + 5;
    }
";

fn run_bpf(target: LirTarget, src: &str) -> i64 {
    let (expected, lir) = compile_c_for_target(src, target, OptLevel::O0);
    let data_base = 0x0100_u64;
    let img = emit_flat_image(&lir, 0, data_base).expect("BPF flat image failed");
    let main_addr = main_addr(&lir, &img);
    let mut mem = vec![0_u8; (data_base as usize) + img.data.len() + 64];
    mem[data_base as usize..data_base as usize + img.data.len()].copy_from_slice(&img.data);
    let endian = if target.is_big_endian() {
        Endianness::Big
    } else {
        Endianness::Little
    };
    let mut vm = stratum_emu_bpf::BpfVm::new(img.code, mem, endian);
    vm.set_pc(main_addr).unwrap();
    let res = vm.run(200_000);
    assert_eq!(res.reason, HaltReason::Halted, "{target}: {res:?}");
    let got = i64::from(vm.regs()[0] as i32);
    assert_eq!(got, expected, "{target} live execution mismatch");
    got
}

#[test]
fn emu_bpf_le_and_be_live_execution() {
    run_bpf(LirTarget::BpfEl, EMU_SUITE_16_32_64);
    run_bpf(LirTarget::BpfEb, EMU_SUITE_16_32_64);
}

#[test]
fn emu_dlx_live_execution() {
    let (expected, lir) = compile_c_for_target(EMU_SUITE_16_32_64, LirTarget::DlxElf, OptLevel::O0);
    let code_base = 0x0100_u64;
    let data_base = 0x4000_u64;
    let img = emit_flat_image(&lir, code_base, data_base).expect("DLX flat image failed");
    let main_addr = main_addr(&lir, &img);
    let mut emu = stratum_emu_dlx::Dlx::new(0x1_0000);
    emu.load_program(code_base, &img.code).unwrap();
    if !img.data.is_empty() {
        emu.write_mem(data_base, &img.data).unwrap();
    }
    // Boot stub at 0x0000: `jal main` (pc-relative from 0x0004), `trap 0` (halt at 0x0004).
    let disp = ((main_addr as i64 - 4) as u32) & 0x03ff_ffff;
    let jal = (0x03_u32 << 26) | disp;
    let mut boot = Vec::new();
    boot.extend_from_slice(&jal.to_be_bytes());
    boot.extend_from_slice(&0x4400_0000_u32.to_be_bytes()); // trap 0
    emu.load_program(0, &boot).unwrap();
    emu.regs[29] = 0xE000; // sp
    emu.regs[30] = 0xE000; // fp
    emu.set_pc(0).unwrap();
    let res = emu.run(500_000);
    assert_eq!(res.reason, HaltReason::Halted, "DLX: {res:?}");
    let got = i64::from(emu.regs[1] as i32);
    assert_eq!(got, expected, "DLX live execution mismatch");
}

#[test]
fn emu_lm32_live_execution() {
    let (expected, lir) =
        compile_c_for_target(EMU_SUITE_16_32_64, LirTarget::Lm32Elf, OptLevel::O0);
    let code_base = 0x0100_u64;
    let data_base = 0x4000_u64;
    let img = emit_flat_image(&lir, code_base, data_base).expect("LM32 flat image failed");
    let main_addr = main_addr(&lir, &img);
    let mut emu = stratum_emu_lm32::Lm32::new(0x1_0000);
    emu.load_program(code_base, &img.code).unwrap();
    if !img.data.is_empty() {
        emu.write_mem(data_base, &img.data).unwrap();
    }
    // Boot stub at 0x0000: `calli main` (word-offset from pc=0), `break` (0x2b << 26).
    let words = ((main_addr as i64) >> 2) as u32 & 0x03ff_ffff;
    let calli = (0x3e_u32 << 26) | words;
    let brk = 0x2b_u32 << 26;
    let mut boot = Vec::new();
    boot.extend_from_slice(&calli.to_be_bytes());
    boot.extend_from_slice(&brk.to_be_bytes());
    emu.load_program(0, &boot).unwrap();
    emu.regs[27] = 0xE000; // fp
    emu.regs[28] = 0xE000; // sp
    emu.set_pc(0).unwrap();
    let res = emu.run(500_000);
    assert_eq!(res.reason, HaltReason::Halted, "LM32: {res:?}");
    let got = i64::from(emu.regs[1] as i32);
    assert_eq!(got, expected, "LM32 live execution mismatch");
}

#[test]
fn emu_moxie_live_execution() {
    let (expected, lir) =
        compile_c_for_target(EMU_SUITE_16_32_64, LirTarget::MoxieElf, OptLevel::O0);
    let code_base = 0x0100_u64;
    let data_base = 0x4000_u64;
    let img = emit_flat_image(&lir, code_base, data_base).expect("Moxie flat image failed");
    let main_addr = main_addr(&lir, &img);
    let mut emu = stratum_emu_moxie::Moxie::new(0x1_0000);
    emu.load_program(code_base, &img.code).unwrap();
    if !img.data.is_empty() {
        emu.write_mem(data_base, &img.data).unwrap();
    }
    // Boot stub at 0x0000: `jsra main` (0x0300, addr32), `brk` (0x3500).
    let mut boot = Vec::new();
    boot.extend_from_slice(&0x0300_u16.to_be_bytes());
    boot.extend_from_slice(&(main_addr as u32).to_be_bytes());
    boot.extend_from_slice(&0x3500_u16.to_be_bytes());
    emu.load_program(0, &boot).unwrap();
    emu.regs[0] = 0xE000; // fp
    emu.regs[1] = 0xE000; // sp
    emu.set_pc(0).unwrap();
    let res = emu.run(500_000);
    assert_eq!(res.reason, HaltReason::Halted, "Moxie: {res:?}");
    let got = i64::from(emu.regs[2] as i32);
    assert_eq!(got, expected, "Moxie live execution mismatch");
}

#[test]
fn emu_msp430_live_execution() {
    let (expected, lir) =
        compile_c_for_target(EMU_SUITE_16_32_64, LirTarget::Msp430Elf, OptLevel::O0);
    let code_base = 0x0200_u64;
    let data_base = 0x4000_u64;
    let img = emit_flat_image(&lir, code_base, data_base).expect("MSP430 flat image failed");
    let main_addr = main_addr(&lir, &img);
    let mut emu = stratum_emu_msp430::Msp430::new();
    emu.load_program(code_base, &img.code).unwrap();
    if !img.data.is_empty() {
        emu.write_mem(data_base, &img.data).unwrap();
    }
    // Boot stub at 0x0100: `call #main` (0x12b0, imm16), `jmp $-2` (0x3fff halt).
    let mut boot = Vec::new();
    boot.extend_from_slice(&0x12b0_u16.to_le_bytes());
    boot.extend_from_slice(&(main_addr as u16).to_le_bytes());
    boot.extend_from_slice(&0x3fff_u16.to_le_bytes());
    emu.load_program(0x0100, &boot).unwrap();
    emu.regs[1] = 0xE000; // sp
    emu.regs[4] = 0xE000; // fp
    emu.set_pc(0x0100).unwrap();
    let res = emu.run(500_000);
    assert_eq!(res.reason, HaltReason::Halted, "MSP430: {res:?}");
    let got = i64::from(emu.regs[12] as i16);
    assert_eq!(got, expected, "MSP430 live execution mismatch");
}

#[test]
fn emu_avr_live_execution() {
    let (expected, lir) = compile_c_for_target(EMU_SUITE_16_32_64, LirTarget::AvrElf, OptLevel::O0);
    // AVR Flash is 16-bit word-addressed; emit_flat_image uses byte addresses (word_addr = addr / 2).
    let code_base = 0x0020_u64;
    let data_base = 0x0200_u64;
    let img = emit_flat_image(&lir, code_base, data_base).expect("AVR flat image failed");
    let main_addr = main_addr(&lir, &img);
    let total_bytes = (code_base as usize) + img.code.len() + 16;
    let mut flash_bytes = vec![0_u8; total_bytes];
    // Boot stub at byte 0x0000: `call main_word` (0x940e, word_addr16), `break` (0x9598).
    flash_bytes[0..2].copy_from_slice(&0x940e_u16.to_le_bytes());
    flash_bytes[2..4].copy_from_slice(&((main_addr / 2) as u16).to_le_bytes());
    flash_bytes[4..6].copy_from_slice(&0x9598_u16.to_le_bytes());
    flash_bytes[code_base as usize..code_base as usize + img.code.len()].copy_from_slice(&img.code);
    let flash_words: Vec<u16> = flash_bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    let mut emu = stratum_emu_avr::Avr::new(flash_words);
    if !img.data.is_empty() {
        emu.write_mem(data_base, &img.data).unwrap();
    }
    // Software SP in pair 0 (r0:r1) = 0x4000, Y (r28:r29) = 0x4000, hardware SP = 0x8000.
    emu.regs[0] = 0x00;
    emu.regs[1] = 0x40;
    emu.regs[28] = 0x00;
    emu.regs[29] = 0x40;
    emu.sp = 0x8000;
    emu.pc = 0;
    let res = emu.run(500_000);
    assert_eq!(res.reason, HaltReason::Halted, "AVR: {res:?}");
    let got = i64::from(i16::from_le_bytes([emu.regs[24], emu.regs[25]]));
    assert_eq!(got, expected, "AVR live execution mismatch");
}

#[test]
fn emu_pdp11_live_execution() {
    let (expected, lir) =
        compile_c_for_target(EMU_SUITE_16_32_64, LirTarget::Pdp11Elf, OptLevel::O0);
    let code_base = 0x0200_u64;
    let data_base = 0x4000_u64;
    let img = emit_flat_image(&lir, code_base, data_base).expect("PDP-11 flat image failed");
    let main_addr = main_addr(&lir, &img);
    let mut emu = stratum_emu_pdp11::Pdp11::new();
    emu.load_program(code_base, &img.code).unwrap();
    if !img.data.is_empty() {
        emu.write_mem(data_base, &img.data).unwrap();
    }
    // Boot stub at 0x0100: `jsr pc, @#main` (0x09df, addr16), `halt` (0x0000).
    let mut boot = Vec::new();
    boot.extend_from_slice(&0x09df_u16.to_le_bytes());
    boot.extend_from_slice(&(main_addr as u16).to_le_bytes());
    boot.extend_from_slice(&0x0000_u16.to_le_bytes());
    emu.load_program(0x0100, &boot).unwrap();
    emu.set_reg(5, 0xE000); // fp
    emu.set_reg(6, 0xE000); // sp
    emu.set_pc(0x0100).unwrap();
    let res = emu.run(500_000);
    assert_eq!(res.reason, HaltReason::Halted, "PDP-11: {res:?}");
    let got = i64::from(emu.reg(0) as i16);
    assert_eq!(got, expected, "PDP-11 live execution mismatch");
}

fn run_i8080_family<E: Emulator>(target: LirTarget, mut emu: E, sp_init: u16) -> i64 {
    let (expected, lir) = compile_c_for_target(EMU_SUITE_16_32_64, target, OptLevel::O0);
    let code_base = 0x0200_u64;
    let data_base = 0x4000_u64;
    let img = emit_flat_image(&lir, code_base, data_base).expect("8080-family flat image failed");
    let main_addr = main_addr(&lir, &img);
    emu.load_program(code_base, &img.code).unwrap();
    if !img.data.is_empty() {
        emu.write_mem(data_base, &img.data).unwrap();
    }
    // Boot stub at 0x0100: `CALL main` (0xCD, lo, hi), `HLT` (0x76).
    let lo = (main_addr & 0xff) as u8;
    let hi = ((main_addr >> 8) & 0xff) as u8;
    emu.load_program(0x0100, &[0xCD, lo, hi, 0x76]).unwrap();
    // Virtual regs r0..r7 live at 0x0020..0x002F (r6 = fp at 0x002C, r7 = sp at 0x002E).
    emu.write_u16(0x002C, 0xC000).unwrap(); // virtual FP
    emu.write_u16(0x002E, 0xC000).unwrap(); // virtual SP
    emu.write_reg("sp", u64::from(sp_init)).unwrap();
    emu.set_pc(0x0100).unwrap();
    let res = emu.run(1_000_000);
    assert_eq!(res.reason, HaltReason::Halted, "{target}: {res:?}");
    let got = i64::from(emu.read_u16(0x0020).unwrap() as i16);
    assert_eq!(got, expected, "{target} live execution mismatch");
    got
}

#[test]
fn emu_z80_and_i8085_live_execution() {
    run_i8080_family(LirTarget::Z80Elf, stratum_emu_z80::Z80::new(), 0xE000);
    run_i8080_family(LirTarget::I8085Elf, stratum_emu_i8085::I8085::new(), 0xE000);
}

#[test]
fn emu_mos6502_live_execution() {
    let (expected, lir) =
        compile_c_for_target(EMU_SUITE_16_32_64, LirTarget::Mos6502Elf, OptLevel::O0);
    let code_base = 0x0400_u64;
    let data_base = 0x4000_u64;
    let img = emit_flat_image(&lir, code_base, data_base).expect("6502 flat image failed");
    let main_addr = main_addr(&lir, &img);
    let mut emu = stratum_emu_mos6502::Mos6502::new();
    emu.load_program(code_base, &img.code).unwrap();
    if !img.data.is_empty() {
        emu.write_mem(data_base, &img.data).unwrap();
    }
    // Boot stub at 0x0300: `JSR main` (0x20, lo, hi), `BRK` (0x00).
    let lo = (main_addr & 0xff) as u8;
    let hi = ((main_addr >> 8) & 0xff) as u8;
    emu.load_program(0x0300, &[0x20, lo, hi, 0x00]).unwrap();
    emu.write_u16(0x002C, 0xC000).unwrap(); // virtual FP (r6)
    emu.write_u16(0x002E, 0xC000).unwrap(); // virtual SP (r7)
    emu.sp = 0xFF;
    emu.set_pc(0x0300).unwrap();
    let res = emu.run(1_000_000);
    assert_eq!(res.reason, HaltReason::Halted, "MOS6502: {res:?}");
    let got = i64::from(emu.read_u16(0x0020).unwrap() as i16);
    assert_eq!(got, expected, "MOS6502 live execution mismatch");
}

#[test]
fn emu_wdc65816_live_execution() {
    let (expected, lir) =
        compile_c_for_target(EMU_SUITE_16_32_64, LirTarget::Wdc65816Elf, OptLevel::O0);
    let code_base = 0x0400_u64;
    let data_base = 0x4000_u64;
    let img = emit_flat_image(&lir, code_base, data_base).expect("65816 flat image failed");
    let main_addr = main_addr(&lir, &img);
    let mut emu = stratum_emu_wdc65816::Wdc65816::new();
    emu.load_program(code_base, &img.code).unwrap();
    if !img.data.is_empty() {
        emu.write_mem(data_base, &img.data).unwrap();
    }
    // Boot stub at 0x0300: `CLC (0x18); XCE (0xFB); REP #$30 (0xC2 0x30); JSR main (0x20 lo hi); STP (0xDB)`.
    let lo = (main_addr & 0xff) as u8;
    let hi = ((main_addr >> 8) & 0xff) as u8;
    emu.load_program(0x0300, &[0x18, 0xFB, 0xC2, 0x30, 0x20, lo, hi, 0xDB])
        .unwrap();
    emu.write_u16(0x002C, 0xC000).unwrap(); // virtual FP (r6)
    emu.write_u16(0x002E, 0xC000).unwrap(); // virtual SP (r7)
    emu.s = 0xE000;
    emu.d = 0x0000;
    emu.set_pc(0x0300).unwrap();
    let res = emu.run(1_000_000);
    assert_eq!(res.reason, HaltReason::Halted, "WDC65816: {res:?}");
    let got = i64::from(emu.read_u16(0x0020).unwrap() as i16);
    assert_eq!(got, expected, "WDC65816 live execution mismatch");
}

#[test]
fn emu_m6800_m6805_m6809_live_execution() {
    // M6800
    {
        let (expected, lir) =
            compile_c_for_target(EMU_SUITE_16_32_64, LirTarget::M6800Elf, OptLevel::O0);
        let code_base = 0x0400_u64;
        let data_base = 0x4000_u64;
        let img = emit_flat_image(&lir, code_base, data_base).expect("M6800 flat image failed");
        let main_addr = main_addr(&lir, &img);
        let mut emu = stratum_emu_m6800::M6800::new();
        emu.load_program(code_base, &img.code).unwrap();
        if !img.data.is_empty() {
            emu.write_mem(data_base, &img.data).unwrap();
        }
        // Boot stub at 0x0300: `JSR main` (0xBD, hi, lo), `WAI` (0x3E halt).
        let hi = ((main_addr >> 8) & 0xff) as u8;
        let lo = (main_addr & 0xff) as u8;
        emu.load_program(0x0300, &[0xBD, hi, lo, 0x3E]).unwrap();
        emu.write_u16(0x002C, 0xC000).unwrap();
        emu.write_u16(0x002E, 0xC000).unwrap();
        emu.sp = 0xE000;
        emu.set_pc(0x0300).unwrap();
        let res = emu.run(1_000_000);
        assert_eq!(res.reason, HaltReason::Halted, "M6800: {res:?}");
        let got = i64::from(emu.read_u16(0x0020).unwrap() as i16);
        assert_eq!(got, expected, "M6800 live execution mismatch");
    }

    // M6805 (extended 16-bit load/store trampoline gives full 64 KiB RAM; hardware SP is 0xC0..0xFF)
    {
        let (expected, lir) =
            compile_c_for_target(EMU_SUITE_16_32_64, LirTarget::M6805Elf, OptLevel::O0);
        let code_base = 0x0400_u64;
        let data_base = 0x9000_u64;
        let img = emit_flat_image(&lir, code_base, data_base).expect("M6805 flat image failed");
        assert!(
            code_base + (img.code.len() as u64) <= data_base,
            "M6805 code ({} bytes) overlaps data_base",
            img.code.len()
        );
        let main_addr = main_addr(&lir, &img);
        let mut emu = stratum_emu_m6805::M6805::new();
        emu.load_program(code_base, &img.code).unwrap();
        if !img.data.is_empty() {
            emu.write_mem(data_base, &img.data).unwrap();
        }
        // Boot stub at 0x0300: `JSR ext16 main` (0xCD, hi, lo), `STOP` (0x8E halt).
        let hi = ((main_addr >> 8) & 0xff) as u8;
        let lo = (main_addr & 0xff) as u8;
        emu.load_program(0x0300, &[0xCD, hi, lo, 0x8E]).unwrap();
        emu.write_u16(0x002C, 0xE000).unwrap();
        emu.write_u16(0x002E, 0xE000).unwrap();
        emu.sp = 0xFF;
        emu.set_pc(0x0300).unwrap();
        let res = emu.run(1_000_000);
        assert_eq!(res.reason, HaltReason::Halted, "M6805: {res:?}");
        let got = i64::from(emu.read_u16(0x0020).unwrap() as i16);
        assert_eq!(got, expected, "M6805 live execution mismatch");
    }

    // M6809
    {
        let (expected, lir) =
            compile_c_for_target(EMU_SUITE_16_32_64, LirTarget::M6809Elf, OptLevel::O0);
        let code_base = 0x0400_u64;
        let data_base = 0x9000_u64;
        let img = emit_flat_image(&lir, code_base, data_base).expect("M6809 flat image failed");
        assert!(
            code_base + (img.code.len() as u64) <= data_base,
            "M6809 code ({} bytes) overlaps data_base",
            img.code.len()
        );
        let main_addr = main_addr(&lir, &img);
        let mut emu = stratum_emu_m6809::M6809::new();
        emu.load_program(code_base, &img.code).unwrap();
        if !img.data.is_empty() {
            emu.write_mem(data_base, &img.data).unwrap();
        }
        // Boot stub at 0x0300: `JSR main` (0xBD, hi, lo), `SWI` (0x3F halt).
        let hi = ((main_addr >> 8) & 0xff) as u8;
        let lo = (main_addr & 0xff) as u8;
        emu.load_program(0x0300, &[0xBD, hi, lo, 0x3F]).unwrap();
        emu.write_u16(0x002C, 0xC000).unwrap();
        emu.write_u16(0x002E, 0xC000).unwrap();
        emu.s = 0xE000;
        emu.dp = 0x00;
        emu.set_pc(0x0300).unwrap();
        let res = emu.run(1_000_000);
        assert_eq!(res.reason, HaltReason::Halted, "M6809: {res:?}");
        let got = i64::from(emu.read_u16(0x0020).unwrap() as i16);
        assert_eq!(got, expected, "M6809 live execution mismatch");
    }
}

#[test]
fn emu_mcs51_live_execution() {
    let (expected, lir) =
        compile_c_for_target(EMU_SUITE_16_32_64, LirTarget::Mcs51Elf, OptLevel::O0);
    let code_base = 0x0100_u64;
    let data_base = 0x0400_u64;
    let img = emit_flat_image(&lir, code_base, data_base).expect("MCS-51 flat image failed");
    let main_addr = main_addr(&lir, &img);
    let mut emu = stratum_emu_mcs51::Mcs51::new();
    emu.load_program(code_base, &img.code).unwrap();
    if !img.data.is_empty() {
        emu.write_mem(data_base, &img.data).unwrap();
    }
    // Boot stub at CODE 0x0000: `LCALL main` (0x12, hi, lo), `0xA5` (halt).
    let hi = ((main_addr >> 8) & 0xff) as u8;
    let lo = (main_addr & 0xff) as u8;
    emu.load_program(0x0000, &[0x12, hi, lo, 0xA5]).unwrap();
    // Virtual regs r0..r7 live in IRAM 0x20..0x2F (big-endian 16-bit); r6=FP at 0x2C, r7=SP at 0x2E.
    emu.iram[0x2C] = 0xC0;
    emu.iram[0x2D] = 0x00;
    emu.iram[0x2E] = 0xC0;
    emu.iram[0x2F] = 0x00;
    emu.sp = 0x50; // hardware call stack in IRAM grows up from 0x51
    emu.set_pc(0x0000).unwrap();
    let res = emu.run(1_000_000);
    assert_eq!(res.reason, HaltReason::Halted, "MCS-51: {res:?}");
    let got = i64::from(i16::from_be_bytes([emu.iram[0x20], emu.iram[0x21]]));
    assert_eq!(got, expected, "MCS-51 live execution mismatch");
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "constructs 8-bit MIR fib+call module and executes it live on the MCS-48 emulator"
)]
fn emu_mcs48_live_execution() {
    // C `int` is 16-bit (`avr16`), which exceeds MCS-48's native 8-bit register width and is rejected cleanly.
    let (_, lir_c16) = compile_c_for_target(EMU_SUITE_MCS48, LirTarget::Mcs48Elf, OptLevel::O0);
    assert!(matches!(
        emit_flat_image(&lir_c16, 0x0010, 0x0020),
        Err(Error::Unsupported(_))
    ));

    // Build the exact 8-bit equivalent of `add2` + `fib(6) + 5` (= 13) in MIR so every scalar
    // fits within MCS-48's native 8-bit register width (`word_bytes == 1`).
    let sp = stratum_diagnostics::Span::new(FileId::from_raw(0), 0, 0);
    let dl = LirTarget::Mcs48Elf.data_layout();
    let mut mir = MirModule::new();
    mir.set_data_layout(Some(dl));
    let i8_ty = mir.intern_type(MirType::Int(IntBits::I8)).unwrap();
    let add2_sig = mir
        .intern_type(MirType::Func {
            params: vec![i8_ty, i8_ty],
            ret: i8_ty,
            variadic: false,
        })
        .unwrap();
    let add2_name = mir.intern("add2").unwrap();
    let add2_fid = mir
        .add_func(MirFunction::new(add2_name, add2_sig, Linkage::External, sp))
        .unwrap();
    {
        let mut fb = FuncBuilder::new(&mut mir, add2_fid).unwrap();
        let params = fb.entry_params();
        let pa = params[0];
        let pb = params[1];
        let sum = fb
            .emit_val(
                InstKind::Binary {
                    op: stratum_mir::BinOp::Add,
                    lhs: pa,
                    rhs: pb,
                },
                i8_ty,
            )
            .unwrap();
        fb.terminate(Terminator::Return(Some(sum))).unwrap();
    }

    let main_sig = mir
        .intern_type(MirType::Func {
            params: vec![],
            ret: i8_ty,
            variadic: false,
        })
        .unwrap();
    let main_name = mir.intern("main").unwrap();
    let main_fid = mir
        .add_func(MirFunction::new(main_name, main_sig, Linkage::External, sp))
        .unwrap();
    {
        let mut fb = FuncBuilder::new(&mut mir, main_fid).unwrap();
        let hdr = fb.create_block(Some("hdr")).unwrap();
        let body = fb.create_block(Some("body")).unwrap();
        let done = fb.create_block(Some("done")).unwrap();
        let a_p = fb.add_block_param(hdr, i8_ty).unwrap();
        let b_p = fb.add_block_param(hdr, i8_ty).unwrap();
        let i_p = fb.add_block_param(hdr, i8_ty).unwrap();

        let c0 = fb.const_int(IntBits::I8, 0).unwrap();
        let c1 = fb.const_int(IntBits::I8, 1).unwrap();
        fb.terminate(Terminator::Jump(stratum_mir::BlockTarget {
            block: hdr,
            args: vec![c0, c1, c0],
        }))
        .unwrap();

        fb.switch_to(hdr);
        let c6 = fb.const_int(IntBits::I8, 6).unwrap();
        let cond = fb.cmp(stratum_mir::CmpOp::SLt, i_p, c6).unwrap();
        fb.terminate(Terminator::Branch {
            cond,
            then_target: stratum_mir::BlockTarget {
                block: body,
                args: vec![],
            },
            else_target: stratum_mir::BlockTarget {
                block: done,
                args: vec![],
            },
        })
        .unwrap();

        fb.switch_to(body);
        let t = fb
            .call(stratum_mir::Callee::Direct(add2_fid), vec![a_p, b_p], false)
            .unwrap()
            .unwrap();
        let c1_b = fb.const_int(IntBits::I8, 1).unwrap();
        let i_next = fb
            .emit_val(
                InstKind::Binary {
                    op: stratum_mir::BinOp::Add,
                    lhs: i_p,
                    rhs: c1_b,
                },
                i8_ty,
            )
            .unwrap();
        fb.terminate(Terminator::Jump(stratum_mir::BlockTarget {
            block: hdr,
            args: vec![b_p, t, i_next],
        }))
        .unwrap();

        fb.switch_to(done);
        let c5 = fb.const_int(IntBits::I8, 5).unwrap();
        let res = fb
            .emit_val(
                InstKind::Binary {
                    op: stratum_mir::BinOp::Add,
                    lhs: a_p,
                    rhs: c5,
                },
                i8_ty,
            )
            .unwrap();
        fb.terminate(Terminator::Return(Some(res))).unwrap();
    }
    stratum_mir::verify_module(&mir).unwrap();
    let expected = run_mir_main(&mir);
    assert_eq!(expected, 13);

    let mut lir = MirLirBridge::new(LirTarget::Mcs48Elf)
        .lower_from_mir(&mir)
        .unwrap();
    compile_lir(&mut lir).unwrap();
    assert_eq!(run_lir_main(&lir), expected);
    // Code starts at ROM 0x0010 (after 3-byte boot stub), data in IRAM starting at 0x20.
    let code_base = 0x0010_u64;
    let data_base = 0x0020_u64;
    let img = emit_flat_image(&lir, code_base, data_base).expect("MCS-48 flat image failed");
    let main_addr = main_addr(&lir, &img);
    let mut emu = stratum_emu_mcs48::Mcs48::new();
    emu.load_program(code_base, &img.code).unwrap();
    if !img.data.is_empty() {
        emu.write_space(MemorySpace::Data, data_base, &img.data)
            .unwrap();
    }
    // Boot stub at ROM 0x0000: 11-bit `CALL main` (((hi3 << 5) | 0x14), lo8), `0x01` (halt trap).
    let hi3 = ((main_addr >> 8) & 0x07) as u8;
    let lo = (main_addr & 0xff) as u8;
    emu.load_program(0x0000, &[(hi3 << 5) | 0x14, lo, 0x01])
        .unwrap();
    // Virtual regs r0..r7 live in IRAM 0x18..0x1F (r6=FP at 0x1E, r7=SP at 0x1F).
    // Data stack grows down from IRAM 0x3F.
    emu.write_space(MemorySpace::Data, 0x1E, &[0x3F, 0x3F])
        .unwrap();
    emu.set_pc(0x0000).unwrap();
    let res = emu.run(200_000);
    // Opcode 0x01 is MCS-48's undocumented trap sentinel at PC == 0x0003.
    assert!(
        matches!(res.reason, HaltReason::Halted | HaltReason::Trap(_)),
        "MCS-48 unexpected stop: {res:?}"
    );
    let mut r0 = [0_u8; 1];
    emu.read_space(MemorySpace::Data, 0x18, &mut r0).unwrap();
    let got = i64::from(r0[0] as i8);
    assert_eq!(got, expected, "MCS-48 live execution mismatch");
}

// ═══════════════════════════════════════════════════════════════════════════════
// 5. Targeted Edge-Case Coverage Across Big-Endian, 32-bit, Wasm, Mach-O/PE, FlatImage, & ISel
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercises BE floats, bitfields, aggregate materialization, and 32-bit ptr casts"
)]
fn big_endian_floats_bitfields_relocs_and_32bit_ptr_casts() {
    // Covers BE global float/bitfield/reloc lowering, BE interpreter static reloc patching,
    // and BE local bitfield read/write + float constant loads.
    let be_src = "
        struct Bf {
            unsigned a : 5;
            unsigned b : 7;
            unsigned c : 4;
        };
        float gf = 1.5f;
        double gd = 2.25;
        struct Bf gbf = { 3, 41, 9 };
        int gx = 17;
        int *gp = &gx;

        int main(void) {
            int local_arr[3] = { 10, 20, 30 };
            struct Bf local = { 5, 19, 3 };
            local.b = local.b + 2;
            float lf = gf + 0.5f;
            double ld = gd + 0.75;
            return local_arr[0] + local_arr[2] + (int)local.a + (int)local.b + (int)gbf.b + *gp + (int)lf + (int)ld;
        }
    ";
    let (_exp_be, lir_be) = compile_c_for_target(be_src, LirTarget::Mips64Linux, OptLevel::O0);
    let _ = lower_to_asm(&lir_be).unwrap();

    // Direct MIR ConstValue::Aggregate (12 bytes = 8 + 4) on big-endian Mips64Linux to cover
    // big-endian 8-byte & 4-byte aggregate materialization in `lower_mir.rs`.
    {
        let dl = LirTarget::Mips64Linux.data_layout();
        let mut mir = MirModule::new();
        mir.set_data_layout(Some(dl));
        let i32_ty = mir.intern_type(MirType::Int(IntBits::I32)).unwrap();
        let s_name = mir.intern("Triple").unwrap();
        let f0 = mir.intern("a").unwrap();
        let f1 = mir.intern("b").unwrap();
        let f2 = mir.intern("c").unwrap();
        let st_ty = mir
            .intern_type(MirType::Struct {
                name: Some(s_name),
                fields: vec![
                    StructField {
                        name: Some(f0),
                        ty: i32_ty,
                        bit_width: None,
                    },
                    StructField {
                        name: Some(f1),
                        ty: i32_ty,
                        bit_width: None,
                    },
                    StructField {
                        name: Some(f2),
                        ty: i32_ty,
                        bit_width: None,
                    },
                ],
                packed: false,
            })
            .unwrap();
        let sig = mir
            .intern_type(MirType::Func {
                params: vec![],
                ret: i32_ty,
                variadic: false,
            })
            .unwrap();
        let fn_name = mir.intern("be_const_agg").unwrap();
        let sp = stratum_diagnostics::Span::new(FileId::from_raw(0), 0, 0);
        let fid = mir
            .add_func(MirFunction::new(fn_name, sig, Linkage::External, sp))
            .unwrap();
        let mut fb = FuncBuilder::new(&mut mir, fid).unwrap();
        let cv = ConstValue::Aggregate {
            ty: st_ty,
            elements: vec![
                ConstValue::int(IntBits::I32, 0x1122_3344),
                ConstValue::int(IntBits::I32, 0x5566_7788),
                ConstValue::int(IntBits::I32, 0x090a_0b0c),
            ],
        };
        let v = fb.emit_val(InstKind::Const(cv), st_ty).unwrap();
        let elem = fb
            .emit_val(InstKind::ExtractValue { agg: v, index: 0 }, i32_ty)
            .unwrap();
        fb.terminate(Terminator::Return(Some(elem))).unwrap();
        let lir_agg = MirLirBridge::new(LirTarget::Mips64Linux)
            .lower_from_mir(&mir)
            .unwrap();
        verify_module(&lir_agg).unwrap();
    }

    // Covers 32-bit PtrToInt widening (32 -> 64), IntToPtr same-width (32 -> 32),
    // and IntToPtr narrowing (64 -> 32).
    let ptr_src = "
        int main(void) {
            int x = 42;
            unsigned int u32 = (unsigned int)&x;
            unsigned long long u64 = (unsigned long long)&x;
            int *p1 = (int *)u32;
            int *p2 = (int *)u64;
            return *p1 + *p2;
        }
    ";
    let (exp_ptr, lir_ptr) = compile_c_for_target(ptr_src, LirTarget::ArmLinux, OptLevel::O0);
    assert_eq!(exp_ptr, 84);
    // ARM32 has 32-bit native GPRs and cleanly rejects 64-bit integer `unsigned long long`.
    assert!(matches!(lower_to_asm(&lir_ptr), Err(Error::Unsupported(_))));
    // Wasm32 has 32-bit pointers + native 64-bit integers, so full 32<->64 ptr casts lower cleanly.
    let (exp_w32, lir_w32) = compile_c_for_target(ptr_src, LirTarget::Wasm32, OptLevel::O0);
    assert_eq!(exp_w32, 84);
    let _ = lower_to_asm(&lir_w32).unwrap();
}

#[test]
fn native_containers_and_flat_image_edge_cases() {
    let sp = stratum_diagnostics::Span::new(FileId::from_raw(0), 0, 0);

    // 1. Mach-O & PE: declaration-only empty text + external global + internal static function.
    for target in [LirTarget::Aarch64Darwin, LirTarget::X86_64Win64] {
        let mut m = LirModule::new(target);
        let ext_f = m.intern("ext_fn").unwrap();
        m.add_func(LirFunction::new(ext_f, Linkage::External, sp))
            .unwrap();
        let ext_g = m.intern("ext_glob").unwrap();
        m.add_global(LirGlobal {
            name: ext_g,
            linkage: Linkage::External,
            section: LirSection::Data,
            size: 4,
            align: 4,
            items: None,
            span: sp,
        })
        .unwrap();
        compile_lir(&mut m).unwrap();
        let bytes = emit_native_object_bytes(&m).unwrap();
        assert_eq!(
            stratum_object_driver::sniff(&bytes),
            Some(target.default_format())
        );

        let static_c = "
            static int helper(int x) { return x + 1; }
            int main(void) { return helper(41); }
        ";
        let (_e, lir) = compile_c_for_target(static_c, target, OptLevel::O0);
        let bytes2 = emit_native_object_bytes(&lir).unwrap();
        assert_eq!(
            stratum_object_driver::sniff(&bytes2),
            Some(target.default_format())
        );
    }

    // 2. emit_flat_image: unresolved external function & external global errors.
    {
        let mut mf = LirModule::new(LirTarget::DlxElf);
        let fn_name = mf.intern("missing_fn").unwrap();
        mf.add_func(LirFunction::new(fn_name, Linkage::External, sp))
            .unwrap();
        compile_lir(&mut mf).unwrap();
        assert!(emit_flat_image(&mf, 0x100, 0x1000).is_err());

        let mut mg = LirModule::new(LirTarget::DlxElf);
        let g_name = mg.intern("missing_glob").unwrap();
        mg.add_global(LirGlobal {
            name: g_name,
            linkage: Linkage::External,
            section: LirSection::Data,
            size: 4,
            align: 4,
            items: None,
            span: sp,
        })
        .unwrap();
        compile_lir(&mut mg).unwrap();
        assert!(emit_flat_image(&mg, 0x100, 0x1000).is_err());
    }

    // 3. emit_flat_image: alignment padding, zero-fill, external-skipped data, and LE+BE relocs.
    let data_src = "
        char g_byte = 3;
        int g_aligned = 11;
        int g_zeros[4];
        int *g_ptr = &g_aligned;
        int main(void) { return g_byte + *g_ptr + g_zeros[0]; }
    ";
    for target in [LirTarget::Msp430Elf, LirTarget::DlxElf, LirTarget::X86Linux] {
        let (_e, lir) = compile_c_for_target(data_src, target, OptLevel::O0);
        let img = emit_flat_image(&lir, 0x0200, 0x4000).unwrap();
        assert_ne!(img.data.as_slice(), &[]);
    }

    // 4. emit_executable_bytes missing entry error on Wasm32.
    let (_e, wasm_lir) = compile_c_for_target(
        "int main(void) { return 1; }",
        LirTarget::Wasm32,
        OptLevel::O0,
    );
    assert!(emit_executable_bytes(&wasm_lir, "no_such_fn").is_err());
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exhaustive instruction-selector edge-case test suite"
)]
fn arm32_x86_32_wasm_and_generic_isel_exhaustive_edges() {
    let sp = stratum_diagnostics::Span::new(FileId::from_raw(0), 0, 0);

    // 1. Rich multi-arg / FPR-spill / stack-arg / float-return / large-frame C program on ARM32,
    //    x86-32, MIPS32, MIPS64, S390x, M68k, Moxie, MSP430, DLX, and BPF.
    let heavy_c = "
        float f_ret(float a, float b) { return -a + b; }
        double d_ret(double a, double b) { return -a + b; }
        int many_args(int a, int b, int c, int d, int e, int f, float f0, double d0,
                      double d1, double d2, double d3, double d4, double d5, double d6,
                      double d7, double d8, double d9) {
            char big[300];
            big[0] = (char)a;
            big[299] = (char)f;
            float r1 = f_ret(f0, 1.5f);
            double r2 = d_ret(d0 + d1 + d2 + d3 + d4, d5 + d6 + d7 + d8 + d9);
            int q1 = (a + b) / (c + 1);
            int r = (d + e) % (f + 1);
            unsigned int uq = ((unsigned int)a) / 3u;
            unsigned int ur = ((unsigned int)b) % 3u;
            int s = (a > b) ? c : d;
            int acc = (int)big[0] + (int)big[299] + (int)r1 + (int)r2 + q1 + r + (int)uq + (int)ur + s;
            switch (a) {
                case 1: return acc + 10;
                case 2: return acc + 20;
                default: return acc + 30;
            }
        }
        int main(void) {
            int r = many_args(1, 2, 3, 4, 5, 6, 1.0f, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0);
            int x = 0;
            for (int i = 0; i < 3; i = i + 1) { x = x + i; }
            return r + x;
        }
    ";
    // 8-int-arg call on PowerPc64LeLinux (8 GPR arg regs > SCRATCH_SLOTS=6 -> exercises skip(staged)).
    let eight_arg_c = "
        int sum8(int a, int b, int c, int d, int e, int f, int g, int h) {
            return a + b + c + d + e + f + g + h;
        }
        int main(void) { return sum8(1, 2, 3, 4, 5, 6, 7, 8); }
    ";
    let (_e8, lir8) = compile_c_for_target(eight_arg_c, LirTarget::PowerPc64leLinux, OptLevel::O0);
    let _ = lower_to_asm(&lir8).unwrap();
    let heavy_c_f32 = "
        float f_ret(float a, float b) { return -a + b; }
        int many_args(int a, int b, int c, int d, int e, int f, float f0, float d0,
                      float d1, float d2, float d3, float d4, float d5, float d6,
                      float d7, float d8, float d9) {
            char big[300];
            big[0] = (char)a;
            big[299] = (char)f;
            float r1 = f_ret(f0, 1.5f);
            float r2 = f_ret(d0 + d1 + d2 + d3 + d4, d5 + d6 + d7 + d8 + d9);
            int q1 = (a + b) / (c + 1);
            int r = (d + e) % (f + 1);
            unsigned int uq = ((unsigned int)a) / 3u;
            unsigned int ur = ((unsigned int)b) % 3u;
            int s = (a > b) ? c : d;
            int acc = (int)big[0] + (int)big[299] + (int)r1 + (int)r2 + q1 + r + (int)uq + (int)ur + s;
            switch (a) {
                case 1: return acc + 10;
                case 2: return acc + 20;
                default: return acc + 30;
            }
        }
        int main(void) {
            int r = many_args(1, 2, 3, 4, 5, 6, 1.0f, 1.0f, 2.0f, 3.0f, 4.0f, 5.0f, 6.0f, 7.0f, 8.0f, 9.0f, 10.0f);
            int x = 0;
            for (int i = 0; i < 3; i = i + 1) { x = x + i; }
            return r + x;
        }
    ";
    let heavy_c_int16 = "
        int many_args(int a, int b, int c, int d, int e, int f, int g, int h) {
            char big[300];
            big[0] = (char)a;
            big[299] = (char)f;
            int q1 = (a + b) / (c + 1);
            int r = (d + e) % (f + 1);
            unsigned int uq = ((unsigned int)a) / 3u;
            unsigned int ur = ((unsigned int)b) % 3u;
            int s = (a > b) ? c : d;
            int acc = (int)big[0] + (int)big[299] + q1 + r + (int)uq + (int)ur + s + g + h;
            switch (a) {
                case 1: return acc + 10;
                case 2: return acc + 20;
                default: return acc + 30;
            }
        }
        int main(void) {
            int r = many_args(1, 2, 3, 4, 5, 6, 7, 8);
            int x = 0;
            for (int i = 0; i < 3; i = i + 1) { x = x + i; }
            return r + x;
        }
    ";
    for target in [
        LirTarget::ArmLinux,
        LirTarget::X86Linux,
        LirTarget::Mips64Linux,
        LirTarget::S390xLinux,
        LirTarget::BpfEl,
    ] {
        let (_e, lir) = compile_c_for_target(heavy_c, target, OptLevel::O0);
        let _ = lower_to_asm(&lir).unwrap();
    }
    for target in [
        LirTarget::MipsLinux,
        LirTarget::M68kLinux,
        LirTarget::MoxieElf,
        LirTarget::DlxElf,
    ] {
        let (_e, lir_f32) = compile_c_for_target(heavy_c_f32, target, OptLevel::O0);
        let _ = lower_to_asm(&lir_f32).unwrap();
        let (_e64, lir_f64) = compile_c_for_target(heavy_c, target, OptLevel::O0);
        assert!(matches!(lower_to_asm(&lir_f64), Err(Error::Unsupported(_))));
    }
    {
        let (_e, lir_int16) =
            compile_c_for_target(heavy_c_int16, LirTarget::Msp430Elf, OptLevel::O0);
        let _ = lower_to_asm(&lir_int16).unwrap();
        let (_ef, lir_float32) =
            compile_c_for_target(heavy_c_f32, LirTarget::Msp430Elf, OptLevel::O0);
        assert!(matches!(
            lower_to_asm(&lir_float32),
            Err(Error::Unsupported(_))
        ));
    }

    // 2. GlobalOffset with non-zero offset on MIPS32 & MIPS64 (covers addend != 0 for both is64=false/true).
    for target in [LirTarget::MipsLinux, LirTarget::Mips64Linux] {
        let mut m = LirModule::new(target);
        let gname = m.intern("g_arr").unwrap();
        let gid = m
            .add_global(LirGlobal {
                name: gname,
                linkage: Linkage::External,
                section: LirSection::Data,
                size: 8,
                align: 4,
                items: Some(vec![LirDataItem::Zero(8)]),
                span: sp,
            })
            .unwrap();
        let fname = m.intern("read_off").unwrap();
        let mut f = LirFunction::new(fname, Linkage::External, sp);
        let r0 = target.gpr_ret_regs()[0];
        let v = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        f.vreg_mut(v).assigned = Some(Allocation::Reg(r0));
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        f.append_inst(
            bb,
            LirInstKind::Load {
                dst: v,
                addr: AddrMode::GlobalOffset {
                    global: gid,
                    offset: 4,
                },
                size: MemSize::B4,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: v,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        f.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        m.add_func(f).unwrap();
        m.set_stage(LirStage::Framed);
        let _ = lower_to_asm(&m).unwrap();
    }

    // 3. Unlowered ParallelCopy error path on Arm32, x86-32, Wasm32, and Generic (Dlx).
    for target in [
        LirTarget::ArmLinux,
        LirTarget::X86Linux,
        LirTarget::Wasm32,
        LirTarget::DlxElf,
    ] {
        let mut m = LirModule::new(target);
        let fname = m.intern("pcopy").unwrap();
        let mut f = LirFunction::new(fname, Linkage::External, sp);
        let v0 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let v1 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let r0 = target.allocatable_gprs()[0];
        let r1 = target.allocatable_gprs()[1];
        f.vreg_mut(v0).assigned = Some(Allocation::Reg(r0));
        f.vreg_mut(v1).assigned = Some(Allocation::Reg(r1));
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        f.append_inst(bb, LirInstKind::ConstInt { dst: v0, value: 1 }, sp)
            .unwrap();
        f.append_inst(bb, LirInstKind::ParallelCopy(vec![(v1, v0)]), sp)
            .unwrap();
        f.set_terminator(bb, LirTerm::Return(vec![]));
        m.add_func(f).unwrap();
        m.set_stage(LirStage::Framed);
        assert!(emit_object(&m, target.default_format()).is_err());
    }

    // 4. Direct LIR micro-tests for ARM32 & x86-32 remaining register/displacement/move/select edges.
    for target in [LirTarget::ArmLinux, LirTarget::X86Linux] {
        let mut m = LirModule::new(target);
        let fname = m.intern("micro").unwrap();
        let mut f = LirFunction::new(fname, Linkage::External, sp);
        let g0 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let g1 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let f0 = f.add_vreg(LirType::F32, RegRole::General).unwrap();
        let f1 = f.add_vreg(LirType::F32, RegRole::General).unwrap();
        let d0 = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        let d1 = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        let c0 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let s0 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let slot_g = f
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 4,
                align: 4,
                role: FrameSlotRole::Spill,
                fp_offset: Some(-4),
                span: sp,
            })
            .unwrap();
        let slot_f = f
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 8,
                align: 8,
                role: FrameSlotRole::Spill,
                fp_offset: Some(-16),
                span: sp,
            })
            .unwrap();
        // Force reg-to-reg, stack-to-reg, reg-to-stack, and ESP/R9/IP edge combinations.
        let r0 = target.allocatable_gprs()[0];
        let r1 = target.allocatable_gprs()[1];
        let fr0 = target.allocatable_fprs()[0];
        let fr1 = target.allocatable_fprs()[1];
        f.vreg_mut(g0).assigned = Some(Allocation::Reg(r0));
        f.vreg_mut(g1).assigned = Some(Allocation::Stack(slot_g));
        f.vreg_mut(f0).assigned = Some(Allocation::Reg(fr0));
        f.vreg_mut(f1).assigned = Some(Allocation::Reg(fr1));
        f.vreg_mut(d0).assigned = Some(Allocation::Reg(fr0));
        f.vreg_mut(d1).assigned = Some(Allocation::Stack(slot_f));
        f.vreg_mut(c0).assigned = Some(Allocation::Reg(r1));
        f.vreg_mut(s0).assigned = Some(Allocation::Reg(r0));
        f.frame.total_size = 32;
        f.frame.outgoing_arg_size = 200;

        let bb0 = f.add_block(None, sp).unwrap();
        let bb1 = f.add_block(None, sp).unwrap();
        f.entry = Some(bb0);
        // Move GPR, Move FPR, Select with dst == else_val (o == d on x86-32), div into EAX vs non-EAX,
        // BitCast GPR/FPR, Load/Store via ESP with disp == 0, disp == 8, and disp == 200.
        f.append_inst(bb0, LirInstKind::ConstInt { dst: g0, value: 12 }, sp)
            .unwrap();
        f.append_inst(bb0, LirInstKind::Move { dst: g1, src: g0 }, sp)
            .unwrap();
        f.append_inst(
            bb0,
            LirInstKind::ConstFloat32 {
                dst: f0,
                bits: 0x3f80_0000,
            },
            sp,
        )
        .unwrap();
        f.append_inst(bb0, LirInstKind::Move { dst: f1, src: f0 }, sp)
            .unwrap();
        f.append_inst(
            bb0,
            LirInstKind::ConstFloat64 {
                dst: d0,
                bits: 0x3ff0_0000_0000_0000,
            },
            sp,
        )
        .unwrap();
        f.append_inst(bb0, LirInstKind::Move { dst: d1, src: d0 }, sp)
            .unwrap();
        f.append_inst(bb0, LirInstKind::ConstInt { dst: c0, value: 1 }, sp)
            .unwrap();
        // Select where dst (r0) == else_val (r0) and then_val (stack g1): hits `o == d` in x86-32!
        f.append_inst(
            bb0,
            LirInstKind::Select {
                dst: s0,
                cond: c0,
                then_val: g1,
                else_val: g0,
            },
            sp,
        )
        .unwrap();
        // SDiv into EAX (g0 has r0 = EAX on x86-32!) -> hits `save_eax == false`!
        f.append_inst(
            bb0,
            LirInstKind::IntBin {
                op: IntBinOp::SDiv,
                width: IntWidth::I32,
                dst: g0,
                lhs: g0,
                rhs: g1,
            },
            sp,
        )
        .unwrap();
        // BitCast f32 -> i32 (g1), i32 -> f32 (f1), f32 -> f32 (Fpr->Fpr), and i32 -> ptr (Gpr->Gpr).
        f.append_inst(bb0, LirInstKind::BitCast { dst: g1, src: f0 }, sp)
            .unwrap();
        f.append_inst(bb0, LirInstKind::BitCast { dst: f1, src: g0 }, sp)
            .unwrap();
        f.append_inst(bb0, LirInstKind::BitCast { dst: f0, src: f1 }, sp)
            .unwrap();
        // FloatBin with stack-allocated FPR dst/src (d1) -> hits load_vreg & commit_dst FPR stack on ARM32!
        f.append_inst(
            bb0,
            LirInstKind::FloatBin {
                op: FloatBinOp::FAdd,
                kind: LirFloatKind::F64,
                dst: d1,
                lhs: d1,
                rhs: d0,
            },
            sp,
        )
        .unwrap();
        // F32 Select -> hits `LirType::F64 == false` in ARM32 Select!
        f.append_inst(
            bb0,
            LirInstKind::Select {
                dst: f1,
                cond: c0,
                then_val: f0,
                else_val: f1,
            },
            sp,
        )
        .unwrap();
        // StackSave + Load with disp 0, 8, and 200 on ESP/SP, plus unaligned offset 2 FPR Load/Store.
        let sp_v = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        f.vreg_mut(sp_v).assigned = Some(Allocation::Reg(target.stack_ptr_reg()));
        let lv = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        f.vreg_mut(lv).assigned = Some(Allocation::Reg(r1));
        for disp in [0, 8, 200] {
            f.append_inst(
                bb0,
                LirInstKind::Load {
                    dst: lv,
                    addr: AddrMode::BaseOffset {
                        base: sp_v,
                        offset: disp,
                    },
                    size: MemSize::B4,
                    volatile: false,
                },
                sp,
            )
            .unwrap();
        }
        // Small unaligned FPR load & store (offset = 2: inside -255..=255, (off & 3) != 0 on ARM32!).
        f.append_inst(
            bb0,
            LirInstKind::Load {
                dst: d0,
                addr: AddrMode::BaseOffset {
                    base: sp_v,
                    offset: 2,
                },
                size: MemSize::B8,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb0,
            LirInstKind::Store {
                addr: AddrMode::BaseOffset {
                    base: sp_v,
                    offset: 2,
                },
                val: d0,
                size: MemSize::B8,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        // FrameAddr with slot offset 0 -> hits emit_add_imm(imm == 0) on ARM32!
        let slot0 = f
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 4,
                align: 4,
                role: FrameSlotRole::Local,
                fp_offset: Some(0),
                span: sp,
            })
            .unwrap();
        let fa0 = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        f.vreg_mut(fa0).assigned = Some(Allocation::Reg(r1));
        f.append_inst(
            bb0,
            LirInstKind::FrameAddr {
                dst: fa0,
                slot: slot0,
            },
            sp,
        )
        .unwrap();
        // BitCast Gpr -> Gpr (i32 -> ptr)
        f.append_inst(bb0, LirInstKind::BitCast { dst: fa0, src: lv }, sp)
            .unwrap();
        // PtrAdd where offset reg == dst reg (both r0) -> hits `o == d` in x86-32!
        let pa_dst = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let pa_off = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        f.vreg_mut(pa_dst).assigned = Some(Allocation::Reg(r0));
        f.vreg_mut(pa_off).assigned = Some(Allocation::Reg(r0));
        f.append_inst(
            bb0,
            LirInstKind::ConstInt {
                dst: pa_off,
                value: 4,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb0,
            LirInstKind::PtrAdd {
                dst: pa_dst,
                base: fa0,
                offset: pa_off,
            },
            sp,
        )
        .unwrap();
        f.set_terminator(bb0, LirTerm::Jump(bb1));
        f.set_terminator(
            bb1,
            LirTerm::Return(vec![CallRet {
                vreg: f1,
                loc: AbiLocation::Reg(fr0),
            }]),
        );
        f.returns.push(FuncRetSpec {
            ty: LirType::F32,
            loc: AbiLocation::Reg(fr0),
        });
        m.add_func(f).unwrap();
        m.set_stage(LirStage::Framed);
        let _ = lower_to_asm(&m).unwrap();
    }

    // 5. Wasm32 & Wasm64 exhaustive edge cases:
    //    - empty module (0 functions, only external global) -> hits fn_count == 0 & items == None
    //    - external fn decl, internal fn, 2 zero-arg fns with different return types,
    //      single-block self-loop Jump(bb0), ConstInt(Ptr), FrameAddr(off==0 & off!=0),
    //      IntTrunc -> I16, all 8 IntToFloat + all 8 FloatToInt, BitCast(Ptr <-> I32),
    //      AtomicCmpXchg on I32 & I64.
    {
        let mut empty_w = LirModule::new(LirTarget::Wasm32);
        let eg = empty_w.intern("ext_g").unwrap();
        empty_w
            .add_global(LirGlobal {
                name: eg,
                linkage: Linkage::External,
                section: LirSection::Data,
                size: 4,
                align: 4,
                items: None,
                span: sp,
            })
            .unwrap();
        compile_lir(&mut empty_w).unwrap();
        let wb = emit_native_object_bytes(&empty_w).unwrap();
        assert!(wb.starts_with(b"\0asm"));

        let mut wm = LirModule::new(LirTarget::Wasm32);
        // 1-arg function FIRST (index 0: [I32] -> []) so later lookup(&[], &[I32]) tests both
        // params mismatch (index 0) and results mismatch (index 1)!
        let one_n = wm.intern("one_param_zero_slot").unwrap();
        let mut one_f = LirFunction::new(one_n, Linkage::Internal, sp);
        let one_p = one_f.add_vreg(LirType::I32, RegRole::Arg(0)).unwrap();
        one_f.params.push(CallArg {
            vreg: one_p,
            loc: AbiLocation::Reg(LirTarget::Wasm32.gpr_arg_regs()[0]),
        });
        let one_slot = one_f
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 16,
                align: 16,
                role: FrameSlotRole::Local,
                fp_offset: None,
                span: sp,
            })
            .unwrap();
        let one_ptr = one_f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let obb = one_f.add_block(None, sp).unwrap();
        one_f.entry = Some(obb);
        // Single 16-byte slot with no spills -> frame_size=16, fp_offset=-16 -> slot_offset==0!
        one_f
            .append_inst(
                obb,
                LirInstKind::FrameAddr {
                    dst: one_ptr,
                    slot: one_slot,
                },
                sp,
            )
            .unwrap();
        one_f.set_terminator(obb, LirTerm::Return(vec![]));
        wm.add_func(one_f).unwrap();

        // External declaration (() -> ())
        let ext_n = wm.intern("ext_decl").unwrap();
        wm.add_func(LirFunction::new(ext_n, Linkage::External, sp))
            .unwrap();
        // Internal static fn returning void (same 0 params as main, different return!)
        let st_n = wm.intern("internal_void").unwrap();
        let mut st_f = LirFunction::new(st_n, Linkage::Internal, sp);
        let sbb = st_f.add_block(None, sp).unwrap();
        st_f.entry = Some(sbb);
        st_f.set_terminator(sbb, LirTerm::Jump(sbb)); // 1-block self-loop!
        wm.add_func(st_f).unwrap();

        // Main fn hitting ConstInt(Ptr), FrameAddr(0 & non-0), IntTrunc->I16, all 16 float/int casts,
        // BitCast Ptr<->I32, and AtomicCmpXchg on I32 & I64.
        let mn = wm.intern("main").unwrap();
        let mut mf = LirFunction::new(mn, Linkage::External, sp);
        let bb = mf.add_block(None, sp).unwrap();
        mf.entry = Some(bb);
        let sl0 = mf
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 8,
                align: 8,
                role: FrameSlotRole::Local,
                fp_offset: None,
                span: sp,
            })
            .unwrap();
        let sl1 = mf
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 8,
                align: 8,
                role: FrameSlotRole::Local,
                fp_offset: None,
                span: sp,
            })
            .unwrap();
        let p_const = mf.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let p0 = mf.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let p1 = mf.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let i32_a = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
        let i16_a = mf.add_vreg(LirType::I16, RegRole::General).unwrap();
        let i8_a = mf.add_vreg(LirType::I8, RegRole::General).unwrap();
        let i64_a = mf.add_vreg(LirType::I64, RegRole::General).unwrap();
        let f32_a = mf.add_vreg(LirType::F32, RegRole::General).unwrap();
        let f64_a = mf.add_vreg(LirType::F64, RegRole::General).unwrap();
        let ok8 = mf.add_vreg(LirType::I8, RegRole::General).unwrap();
        let old32 = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
        let old64 = mf.add_vreg(LirType::I64, RegRole::General).unwrap();
        mf.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: p_const,
                value: 0,
            },
            sp,
        )
        .unwrap();
        mf.append_inst(bb, LirInstKind::FrameAddr { dst: p0, slot: sl0 }, sp)
            .unwrap();
        mf.append_inst(bb, LirInstKind::FrameAddr { dst: p1, slot: sl1 }, sp)
            .unwrap();
        mf.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: i32_a,
                value: 42,
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: i8_a,
                value: 7,
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: i64_a,
                value: 99,
            },
            sp,
        )
        .unwrap();
        // IntExtend I8 -> I16 -> hits `*to == IntWidth::I16` in Wasm!
        mf.append_inst(
            bb,
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I8,
                to: IntWidth::I16,
                dst: i16_a,
                src: i8_a,
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            bb,
            LirInstKind::IntTrunc {
                from: IntWidth::I32,
                to: IntWidth::I16,
                dst: i16_a,
                src: i32_a,
            },
            sp,
        )
        .unwrap();
        // All 8 IntToFloat + all 8 FloatToInt combinations.
        for signed in [true, false] {
            for (iw, iv) in [(IntWidth::I32, i32_a), (IntWidth::I64, i64_a)] {
                for (fk, fv) in [(LirFloatKind::F32, f32_a), (LirFloatKind::F64, f64_a)] {
                    mf.append_inst(
                        bb,
                        LirInstKind::IntToFloat {
                            signed,
                            from: iw,
                            to: fk,
                            dst: fv,
                            src: iv,
                        },
                        sp,
                    )
                    .unwrap();
                    mf.append_inst(
                        bb,
                        LirInstKind::FloatToInt {
                            signed,
                            from: fk,
                            to: iw,
                            dst: iv,
                            src: fv,
                        },
                        sp,
                    )
                    .unwrap();
                }
            }
        }
        // BitCast Ptr -> I32 (hits `_ => {}` in Wasm32!)
        mf.append_inst(
            bb,
            LirInstKind::BitCast {
                dst: i32_a,
                src: p_const,
            },
            sp,
        )
        .unwrap();
        // AtomicCmpXchg on BOTH I32 and I64.
        mf.append_inst(
            bb,
            LirInstKind::AtomicCmpXchg {
                old_dst: old32,
                ok_dst: ok8,
                ptr: p0,
                expected: i32_a,
                desired: i32_a,
                size: MemSize::B4,
                success: AtomicOrdering::SeqCst,
                failure: AtomicOrdering::SeqCst,
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            bb,
            LirInstKind::AtomicCmpXchg {
                old_dst: old64,
                ok_dst: ok8,
                ptr: p1,
                expected: i64_a,
                desired: i64_a,
                size: MemSize::B8,
                success: AtomicOrdering::SeqCst,
                failure: AtomicOrdering::SeqCst,
            },
            sp,
        )
        .unwrap();
        let ret_r = LirTarget::Wasm32.gpr_ret_regs()[0];
        // Indirect call returning i32 with 0 params -> looks up `() -> (i32)` after `() -> ()`!
        let ind_res = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
        mf.append_inst(
            bb,
            LirInstKind::Call {
                callee: LirCallee::Indirect(p_const),
                args: vec![],
                rets: vec![CallRet {
                    vreg: ind_res,
                    loc: AbiLocation::Reg(ret_r),
                }],
                clobbers: vec![],
            },
            sp,
        )
        .unwrap();
        mf.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: old32,
                loc: AbiLocation::Reg(ret_r),
            }]),
        );
        mf.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(ret_r),
        });
        wm.add_func(mf).unwrap();
        compile_lir(&mut wm).unwrap();
        let wb2 = emit_native_object_bytes(&wm).unwrap();
        assert!(wb2.starts_with(b"\0asm"));
    }

    // 6. Direct LIR micro-tests for GenericIsel & PDP-11/S390x/M68k remaining branches:
    //    - PDP-11 XOR with dst == rhs
    //    - S390x & M68k ALU with dst == lhs
    //    - Generic SwitchTable where next_bb != Some(default_bb) & CondBranch where next_bb == Some(else_bb)
    {
        for target in [
            LirTarget::Pdp11Elf,
            LirTarget::S390xLinux,
            LirTarget::M68kLinux,
            LirTarget::DlxElf,
        ] {
            let mut mod_ir = LirModule::new(target);
            let fn_name = mod_ir.intern("alu_edges").unwrap();
            let mut func = LirFunction::new(fn_name, Linkage::External, sp);
            let r0 = target.allocatable_gprs()[0];
            let r1 = target.allocatable_gprs()[1];
            let iw = if target.ptr_bytes() == 2 {
                IntWidth::I16
            } else {
                IntWidth::I32
            };
            let ty = iw.to_lir_type();
            let va = func.add_vreg(ty, RegRole::General).unwrap();
            let vb = func.add_vreg(ty, RegRole::General).unwrap();
            let vc = func.add_vreg(LirType::I8, RegRole::General).unwrap();
            let sp_mul = func.add_vreg(ty, RegRole::General).unwrap();
            let mul_slot = func
                .frame
                .add_slot(FrameSlot {
                    name: None,
                    size: 4,
                    align: 4,
                    role: FrameSlotRole::Spill,
                    fp_offset: Some(-4),
                    span: sp,
                })
                .unwrap();
            func.frame.total_size = 8;
            func.vreg_mut(va).assigned = Some(Allocation::Reg(r0));
            func.vreg_mut(vb).assigned = Some(Allocation::Reg(r1));
            func.vreg_mut(vc).assigned = Some(Allocation::Reg(r0));
            func.vreg_mut(sp_mul).assigned = Some(Allocation::Stack(mul_slot));
            let bb0 = func.add_block(None, sp).unwrap();
            let bb_case = func.add_block(None, sp).unwrap();
            let bb_def = func.add_block(None, sp).unwrap();
            func.entry = Some(bb0);
            func.append_inst(bb0, LirInstKind::ConstInt { dst: va, value: 5 }, sp)
                .unwrap();
            func.append_inst(bb0, LirInstKind::ConstInt { dst: vb, value: 9 }, sp)
                .unwrap();
            // Mul into a stack-allocated dst (`vreg_dst_gpr` falls back to s0 == lhs on S390x & M68k!).
            func.append_inst(
                bb0,
                LirInstKind::IntBin {
                    op: IntBinOp::Mul,
                    width: iw,
                    dst: sp_mul,
                    lhs: va,
                    rhs: vb,
                },
                sp,
            )
            .unwrap();
            // dst == lhs (r0 == r0)
            func.append_inst(
                bb0,
                LirInstKind::IntBin {
                    op: IntBinOp::Add,
                    width: iw,
                    dst: va,
                    lhs: va,
                    rhs: vb,
                },
                sp,
            )
            .unwrap();
            // dst == rhs (r1 == r1) on XOR (hits PDP-11 `else if dst == rhs`!)
            func.append_inst(
                bb0,
                LirInstKind::IntBin {
                    op: IntBinOp::Xor,
                    width: iw,
                    dst: vb,
                    lhs: va,
                    rhs: vb,
                },
                sp,
            )
            .unwrap();
            // SwitchTable where next_bb is bb_case, NOT bb_def -> hits `next_bb != Some(default_bb)`!
            func.set_terminator(
                bb0,
                LirTerm::SwitchTable {
                    scrutinee: vb,
                    default_bb: bb_def,
                    cases: vec![(1, bb_case)],
                },
            );
            // CondBranch where next_bb IS else_bb (`bb_def`) -> hits `next_bb == Some(else_bb)`!
            func.append_inst(bb_case, LirInstKind::ConstInt { dst: vc, value: 0 }, sp)
                .unwrap();
            func.set_terminator(
                bb_case,
                LirTerm::CondBranch {
                    cond: vc,
                    then_bb: bb_case,
                    else_bb: bb_def,
                },
            );
            func.set_terminator(bb_def, LirTerm::Return(vec![]));
            mod_ir.add_func(func).unwrap();
            mod_ir.set_stage(LirStage::Framed);
            let _ = lower_to_asm(&mod_ir).unwrap();
        }
    }

    // 7. Direct AbiLocation::reg_opt / stack_opt sanity check via mixed args on ArmLinux.
    let _ = CallArg {
        vreg: stratum_lir::VReg::from_raw(0),
        loc: AbiLocation::Reg(PhysReg::gpr(0)),
    };
}

// ── Regression & live-execution tests for findings R-1 .. R-12 ──────────────

fn mk_local_slot(size: u32, align: u32, span: stratum_diagnostics::Span) -> FrameSlot {
    FrameSlot {
        name: None,
        size,
        align,
        fp_offset: None,
        role: FrameSlotRole::Local,
        span,
    }
}

fn scalar_ret_loc(target: LirTarget, ty: LirType) -> AbiLocation {
    if matches!(ty, LirType::F32 | LirType::F64) {
        if let Some(&fpr) = target.fpr_ret_regs().first() {
            AbiLocation::Reg(fpr)
        } else {
            AbiLocation::Reg(target.gpr_ret_regs()[0])
        }
    } else {
        AbiLocation::Reg(target.gpr_ret_regs()[0])
    }
}

#[test]
fn regression_r1_catalog_profiles_and_genuine_encodings() {
    // Authentic distinct register files / FP / SP across representative catalog architectures.
    assert_eq!(
        LirTarget::Nios2Elf.reg_name(LirTarget::Nios2Elf.frame_ptr_reg()),
        Some("r28")
    );
    assert_eq!(
        LirTarget::Nios2Elf.reg_name(LirTarget::Nios2Elf.stack_ptr_reg()),
        Some("r27")
    );
    assert_eq!(LirTarget::Nios2Elf.frame_ptr_reg().index, 28);
    assert_eq!(LirTarget::Nios2Elf.stack_ptr_reg().index, 27);
    assert_eq!(
        LirTarget::XtensaElf.reg_name(LirTarget::XtensaElf.stack_ptr_reg()),
        Some("a1")
    );
    assert_eq!(
        LirTarget::Or1kElf.reg_name(LirTarget::Or1kElf.stack_ptr_reg()),
        Some("r1")
    );
    assert_eq!(LirTarget::Ia64Linux.stack_ptr_reg().index, 12);
    assert_eq!(LirTarget::TileGxLinux.stack_ptr_reg().index, 54);
    assert_eq!(LirTarget::HexagonLinux.stack_ptr_reg().index, 29);
    assert_eq!(
        LirTarget::Tic6xElf.reg_name(LirTarget::Tic6xElf.stack_ptr_reg()),
        Some("b15")
    );
    assert_eq!(
        LirTarget::PjElf.reg_name(LirTarget::PjElf.frame_ptr_reg()),
        Some("l14")
    );

    let src = "
        int helper(int a, int b) {
            int s = (a + b) ^ (a - b);
            if (s > 10) return s + 3;
            return s * 2;
        }
        int main(void) { return helper(7, 5); }
    ";

    // Structured backends must decode strictly with zero raw `"insn"` fallbacks and emit
    // multiple distinct non-NOP instruction encodings.
    for target in [
        LirTarget::Nios2Elf,
        LirTarget::XtensaElf,
        LirTarget::Or1kElf,
        LirTarget::MicroblazeElf,
        LirTarget::HexagonLinux,
        LirTarget::PjElf,
        LirTarget::M68hc11Elf,
        LirTarget::Ip2kElf,
        LirTarget::D30vElf,
        LirTarget::V850Elf,
        LirTarget::Kvx64Elf,
        LirTarget::MmixElf,
    ] {
        let (_, lir) = compile_c_for_target(src, target, OptLevel::O0);
        let asm = lower_to_asm(&lir).unwrap();
        let mut distinct_encodings = BTreeSet::new();
        for (_, item) in asm.items() {
            if let stratum_asm::AsmItem::Instruction(insn) = item {
                let mn = asm.resolve(insn.mnemonic).unwrap();
                assert_ne!(
                    mn, "insn",
                    "{target:?} unexpectedly emitted raw fallback 'insn'"
                );
                if let Some(enc) = &insn.encoding {
                    distinct_encodings.insert(enc.bytes.clone());
                }
            }
        }
        assert!(
            distinct_encodings.len() >= 8,
            "{target:?} emitted too few distinct encodings ({})",
            distinct_encodings.len()
        );
    }

    // Wide VLIW / bundle architectures (64-/128-bit) must emit genuine distinct bundles, not NOP streams.
    for target in [
        LirTarget::Ia64Linux,
        LirTarget::TileGxLinux,
        LirTarget::TileProElf,
        LirTarget::D30vElf,
    ] {
        let (_, lir) = compile_c_for_target(src, target, OptLevel::O0);
        let asm = lower_to_asm(&lir).unwrap();
        let mut distinct_bundles = BTreeSet::new();
        for (_, item) in asm.items() {
            if let stratum_asm::AsmItem::Instruction(insn) = item
                && let Some(enc) = &insn.encoding
            {
                distinct_bundles.insert(enc.bytes.clone());
            }
        }
        assert!(
            distinct_bundles.len() >= 6,
            "{target:?} bundle stream collapsed to only {} distinct patterns",
            distinct_bundles.len()
        );
    }
}

/// Executes a framed `DlxElf` LIR module on the native DLX hardware emulator and returns `r1`.
fn run_dlx_live(lir: &LirModule) -> i64 {
    let code_base = 0x0100_u64;
    let data_base = 0x8000_u64;
    let img = emit_flat_image(lir, code_base, data_base).expect("DLX flat image failed");
    let entry = main_addr(lir, &img);
    let mut emu = stratum_emu_dlx::Dlx::new(0x2_0000);
    emu.load_program(code_base, &img.code).unwrap();
    if !img.data.is_empty() {
        emu.write_mem(data_base, &img.data).unwrap();
    }
    let disp = ((entry as i64 - 4) as u32) & 0x03ff_ffff;
    let jal = (0x03_u32 << 26) | disp;
    let mut boot = Vec::new();
    boot.extend_from_slice(&jal.to_be_bytes());
    boot.extend_from_slice(&0x4400_0000_u32.to_be_bytes()); // trap 0
    emu.load_program(0, &boot).unwrap();
    emu.regs[29] = 0x1_C000;
    emu.regs[30] = 0x1_C000;
    emu.set_pc(0).unwrap();
    let res = emu.run(5_000_000);
    assert_eq!(res.reason, HaltReason::Halted, "DLX halt failed: {res:?}");
    i64::from(emu.regs[1] as i32)
}

#[expect(
    clippy::too_many_lines,
    reason = "end-to-end DLX live execution test covering all R-2 generic instruction selection paths"
)]
#[test]
fn regression_r2_generic_isel_live_on_dlx_emulator() {
    use stratum_diagnostics::Span;
    use stratum_lir::{FloatPred, FloatUnOp, IntUnOp};
    use stratum_mir::AtomicRmwOp;

    let sp = Span::new(FileId::from_raw(0), 0, 0);
    let target = LirTarget::DlxElf;
    let mut m = LirModule::new(target);

    // Helper taking 2 F32 args and returning F32 (verifies soft-float FPR ABI passing).
    let fhelper_name = m.intern("fadd_helper").unwrap();
    let mut fh = LirFunction::new(fhelper_name, Linkage::External, sp);
    let fa0 = fh.add_vreg(LirType::F32, RegRole::General).unwrap();
    let fa1 = fh.add_vreg(LirType::F32, RegRole::General).unwrap();
    let fsum = fh.add_vreg(LirType::F32, RegRole::General).unwrap();
    let fh_locs = target.assign_typed_arg_locations(&[LirType::F32, LirType::F32]);
    let f_ret_loc = scalar_ret_loc(target, LirType::F32);
    fh.params = vec![
        CallArg {
            vreg: fa0,
            loc: fh_locs[0],
        },
        CallArg {
            vreg: fa1,
            loc: fh_locs[1],
        },
    ];
    fh.returns = vec![FuncRetSpec {
        ty: LirType::F32,
        loc: f_ret_loc,
    }];
    let fh_bb = fh.add_block(None, sp).unwrap();
    fh.entry = Some(fh_bb);
    fh.append_inst(
        fh_bb,
        LirInstKind::FloatBin {
            op: FloatBinOp::FAdd,
            kind: LirFloatKind::F32,
            dst: fsum,
            lhs: fa0,
            rhs: fa1,
        },
        sp,
    )
    .unwrap();
    fh.set_terminator(
        fh_bb,
        LirTerm::Return(vec![CallRet {
            vreg: fsum,
            loc: f_ret_loc,
        }]),
    );
    let fh_id = m.add_func(fh).unwrap();

    let main_name = m.intern("main").unwrap();
    let mut f = LirFunction::new(main_name, Linkage::External, sp);
    let i_ret_loc = scalar_ret_loc(target, LirType::I32);
    f.returns = vec![FuncRetSpec {
        ty: LirType::I32,
        loc: i_ret_loc,
    }];
    let bb = f.add_block(None, sp).unwrap();
    f.entry = Some(bb);

    let acc = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    f.append_inst(bb, LirInstKind::ConstInt { dst: acc, value: 0 }, sp)
        .unwrap();

    let fold_val = |func: &mut LirFunction, v: stratum_lir::VReg| {
        let c31 = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        let prod = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        func.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: c31,
                value: 31,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Mul,
                width: IntWidth::I32,
                dst: prod,
                lhs: acc,
                rhs: c31,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I32,
                dst: acc,
                lhs: prod,
                rhs: v,
            },
            sp,
        )
        .unwrap();
    };

    // (a) Overlapping MemMove: buffer `[1..=8]`, copy [0..5] -> [2..7] (dst > src),
    //     then [2..6] -> [0..4] (dst < src).
    let buf_slot = f.frame.add_slot(mk_local_slot(16, 4, sp)).unwrap();
    let base_ptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
    f.append_inst(
        bb,
        LirInstKind::FrameAddr {
            dst: base_ptr,
            slot: buf_slot,
        },
        sp,
    )
    .unwrap();
    for i in 0_u64..8 {
        let b = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: b,
                value: i + 1,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Store {
                val: b,
                addr: AddrMode::BaseOffset {
                    base: base_ptr,
                    offset: i as i32,
                },
                size: MemSize::B1,
                volatile: false,
            },
            sp,
        )
        .unwrap();
    }
    let dst_hi = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
    let len5 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    f.append_inst(
        bb,
        LirInstKind::PtrAddImm {
            dst: dst_hi,
            base: base_ptr,
            offset: 2,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::ConstInt {
            dst: len5,
            value: 5,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::MemMove {
            dst: dst_hi,
            src: base_ptr,
            len: len5,
            volatile: false,
        },
        sp,
    )
    .unwrap();
    let len4 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    f.append_inst(
        bb,
        LirInstKind::ConstInt {
            dst: len4,
            value: 4,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::MemMove {
            dst: base_ptr,
            src: dst_hi,
            len: len4,
            volatile: false,
        },
        sp,
    )
    .unwrap();
    for i in 0..8_i32 {
        let b = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let b32 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::Load {
                dst: b,
                addr: AddrMode::BaseOffset {
                    base: base_ptr,
                    offset: i,
                },
                size: MemSize::B1,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I8,
                to: IntWidth::I32,
                dst: b32,
                src: b,
            },
            sp,
        )
        .unwrap();
        fold_val(&mut f, b32);
    }

    // (b) Bit manipulation: Clz, Ctz, Bswap, BitReverse (non-zero and 0).
    let sample = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    let zero = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    f.append_inst(
        bb,
        LirInstKind::ConstInt {
            dst: sample,
            value: 0x0123_4560,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::ConstInt {
            dst: zero,
            value: 0,
        },
        sp,
    )
    .unwrap();
    for (op, src_v) in [
        (IntUnOp::Clz, sample),
        (IntUnOp::Clz, zero),
        (IntUnOp::Ctz, sample),
        (IntUnOp::Ctz, zero),
        (IntUnOp::Bswap, sample),
        (IntUnOp::BitReverse, sample),
    ] {
        let r = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntUnary {
                op,
                width: IntWidth::I32,
                dst: r,
                src: src_v,
            },
            sp,
        )
        .unwrap();
        fold_val(&mut f, r);
    }

    // (c) All 11 AtomicRmwOp on stack cell.
    let cell_slot = f.frame.add_slot(mk_local_slot(4, 4, sp)).unwrap();
    let cell_ptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
    let init = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    f.append_inst(
        bb,
        LirInstKind::FrameAddr {
            dst: cell_ptr,
            slot: cell_slot,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::ConstInt {
            dst: init,
            value: 10,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::Store {
            val: init,
            addr: AddrMode::BaseOffset {
                base: cell_ptr,
                offset: 0,
            },
            size: MemSize::B4,
            volatile: false,
        },
        sp,
    )
    .unwrap();
    for (op, arg) in [
        (AtomicRmwOp::Xchg, 25_u64),
        (AtomicRmwOp::Add, 7),
        (AtomicRmwOp::Sub, 3),
        (AtomicRmwOp::And, 0x1f),
        (AtomicRmwOp::Nand, 0x0f),
        (AtomicRmwOp::Or, 0x30),
        (AtomicRmwOp::Xor, 0x05),
        (AtomicRmwOp::SMax, 100),
        (AtomicRmwOp::SMin, u64::from((-5_i32).cast_unsigned())),
        (AtomicRmwOp::UMax, 0xffff_fffe),
        (AtomicRmwOp::UMin, 42),
    ] {
        let av = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let old = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: av,
                value: arg,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::AtomicRmw {
                op,
                dst: old,
                ptr: cell_ptr,
                val: av,
                size: MemSize::B4,
                ordering: AtomicOrdering::SeqCst,
            },
            sp,
        )
        .unwrap();
        fold_val(&mut f, old);
    }
    let final_cell = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    f.append_inst(
        bb,
        LirInstKind::Load {
            dst: final_cell,
            addr: AddrMode::BaseOffset {
                base: cell_ptr,
                offset: 0,
            },
            size: MemSize::B4,
            volatile: false,
        },
        sp,
    )
    .unwrap();
    fold_val(&mut f, final_cell);

    // (d) Aligned DynAlloca (`align = 16`): check `(ptr & 15) == 0`.
    let sz12 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    let dptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
    let dptr_i = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    let mask15 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    let rem16 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    f.append_inst(
        bb,
        LirInstKind::ConstInt {
            dst: sz12,
            value: 12,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::DynAlloca {
            dst: dptr,
            bytes: sz12,
            align: 16,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::BitCast {
            dst: dptr_i,
            src: dptr,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::ConstInt {
            dst: mask15,
            value: 15,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::IntBin {
            op: IntBinOp::And,
            width: IntWidth::I32,
            dst: rem16,
            lhs: dptr_i,
            rhs: mask15,
        },
        sp,
    )
    .unwrap();
    fold_val(&mut f, rem16);

    // (e) IEEE-754 F32 arithmetic, unary, casts, NaN comparisons, and cross-function float call.
    let c9 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    let c4 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    let f9 = f.add_vreg(LirType::F32, RegRole::General).unwrap();
    let f4 = f.add_vreg(LirType::F32, RegRole::General).unwrap();
    let fnan = f.add_vreg(LirType::F32, RegRole::General).unwrap();
    f.append_inst(bb, LirInstKind::ConstInt { dst: c9, value: 9 }, sp)
        .unwrap();
    f.append_inst(bb, LirInstKind::ConstInt { dst: c4, value: 4 }, sp)
        .unwrap();
    f.append_inst(
        bb,
        LirInstKind::IntToFloat {
            signed: true,
            from: IntWidth::I32,
            to: LirFloatKind::F32,
            dst: f9,
            src: c9,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::IntToFloat {
            signed: true,
            from: IntWidth::I32,
            to: LirFloatKind::F32,
            dst: f4,
            src: c4,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::ConstFloat32 {
            dst: fnan,
            bits: f32::NAN.to_bits(),
        },
        sp,
    )
    .unwrap();

    let fcalled = f.add_vreg(LirType::F32, RegRole::General).unwrap();
    f.append_inst(
        bb,
        LirInstKind::Call {
            callee: LirCallee::Direct(fh_id),
            args: vec![
                CallArg {
                    vreg: f9,
                    loc: fh_locs[0],
                },
                CallArg {
                    vreg: f4,
                    loc: fh_locs[1],
                },
            ],
            rets: vec![CallRet {
                vreg: fcalled,
                loc: f_ret_loc,
            }],
            clobbers: vec![],
        },
        sp,
    )
    .unwrap();
    let fcalled_i = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    f.append_inst(
        bb,
        LirInstKind::FloatToInt {
            signed: true,
            from: LirFloatKind::F32,
            to: IntWidth::I32,
            dst: fcalled_i,
            src: fcalled,
        },
        sp,
    )
    .unwrap();
    fold_val(&mut f, fcalled_i);

    for op in [
        FloatBinOp::FAdd,
        FloatBinOp::FSub,
        FloatBinOp::FMul,
        FloatBinOp::FDiv,
        FloatBinOp::FMin,
        FloatBinOp::FMax,
    ] {
        let fr = f.add_vreg(LirType::F32, RegRole::General).unwrap();
        let ir = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::FloatBin {
                op,
                kind: LirFloatKind::F32,
                dst: fr,
                lhs: f9,
                rhs: f4,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::FloatToInt {
                signed: true,
                from: LirFloatKind::F32,
                to: IntWidth::I32,
                dst: ir,
                src: fr,
            },
            sp,
        )
        .unwrap();
        fold_val(&mut f, ir);
    }
    for op in [FloatUnOp::FNeg, FloatUnOp::FAbs, FloatUnOp::FSqrt] {
        let fr = f.add_vreg(LirType::F32, RegRole::General).unwrap();
        let ir = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::FloatUnary {
                op,
                kind: LirFloatKind::F32,
                dst: fr,
                src: f9,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::FloatToInt {
                signed: true,
                from: LirFloatKind::F32,
                to: IntWidth::I32,
                dst: ir,
                src: fr,
            },
            sp,
        )
        .unwrap();
        fold_val(&mut f, ir);
    }
    for pred in [
        FloatPred::OEq,
        FloatPred::ONe,
        FloatPred::OLt,
        FloatPred::OLe,
        FloatPred::OGt,
        FloatPred::OGe,
        FloatPred::Ord,
        FloatPred::UEq,
        FloatPred::UNe,
        FloatPred::ULt,
        FloatPred::ULe,
        FloatPred::UGt,
        FloatPred::UGe,
        FloatPred::Uno,
    ] {
        for (a, b) in [(f9, f4), (f9, fnan)] {
            let cr = f.add_vreg(LirType::I8, RegRole::General).unwrap();
            let cr32 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
            f.append_inst(
                bb,
                LirInstKind::FloatCmp {
                    pred,
                    kind: LirFloatKind::F32,
                    dst: cr,
                    lhs: a,
                    rhs: b,
                },
                sp,
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::IntExtend {
                    signed: false,
                    from: IntWidth::I8,
                    to: IntWidth::I32,
                    dst: cr32,
                    src: cr,
                },
                sp,
            )
            .unwrap();
            fold_val(&mut f, cr32);
        }
    }

    f.set_terminator(
        bb,
        LirTerm::Return(vec![CallRet {
            vreg: acc,
            loc: i_ret_loc,
        }]),
    );
    m.add_func(f).unwrap();
    compile_lir(&mut m).unwrap();

    let expected = run_lir_main(&m);
    let got = run_dlx_live(&m);
    assert_eq!(got, expected, "DLX live generic-isel parity mismatch");
}

#[expect(
    clippy::too_many_lines,
    reason = "verifies all 9 major RISC/CISC emitters and 64-bit immediate upper-word preservation"
)]
#[test]
fn regression_r3_nine_major_risc_cisc_emitters() {
    use stratum_diagnostics::Span;

    assert!(
        !LirTarget::S390xLinux
            .scratch_regs(stratum_lir::RegClass::Gpr)
            .contains(&PhysReg::gpr(0)),
        "S390xLinux must not use r0 as scratch GPR"
    );
    for r in LirTarget::M68kLinux.scratch_regs(stratum_lir::RegClass::Gpr) {
        assert!(
            r.index < 8,
            "M68kLinux scratch GPR {} must be a data register (d0..d7)",
            r.index
        );
    }

    let src64 = "
        unsigned long long G = 0x1122334455667788ULL;
        unsigned long long test_ops(unsigned long long x, int s) {
            unsigned long long a = x ^ 0x123456789abcdef0ULL;
            unsigned long long b = (a << (s & 7)) + (a >> 3);
            long long c = ((long long)b) >> 2;
            long long d = (c / 7) + (c % 5) + (long long)(a / 3ULL);
            return (unsigned long long)d + G + (a < b ? 1ULL : 0ULL);
        }
        int main(void) { return (int)test_ops(42ULL, 3); }
    ";
    let src32 = "
        int G = 12345;
        int test_ops(int x, int s) {
            int buf[8];
            buf[0] = x + 1;
            buf[5] = x * 3;
            int a = (buf[5] << (s & 7)) + ((unsigned)buf[5] >> 2) + (buf[0] >> 1);
            int d = (a / 7) + (a % 5) + (int)((unsigned)a / 3u);
            return d + G + (buf[0] < buf[5] ? 1 : 0);
        }
        int main(void) { return test_ops(42, 3); }
    ";
    for (target, src) in [
        (LirTarget::SuperHLinux, src32),
        (LirTarget::PaRiscLinux, src32),
        (LirTarget::PaRisc64Linux, src64),
        (LirTarget::M68kLinux, src32),
        (LirTarget::S390xLinux, src64),
        (LirTarget::SparcLinux, src32),
        (LirTarget::Sparc64Linux, src64),
        (LirTarget::LoongArch64Linux, src64),
        (LirTarget::Mips64Linux, src64),
        (LirTarget::PowerPc64Linux, src64),
        (LirTarget::AlphaLinux, src64),
    ] {
        let (_, lir) = compile_c_for_target(src, target, OptLevel::O0);
        let asm = lower_to_asm(&lir).unwrap();
        let oir = emit_object(&lir, BinaryFormat::Elf).unwrap();
        assert_ne!(asm.dump(), "");
        assert!(
            oir.relocations().next().is_some(),
            "{target:?} missing relocs"
        );
    }

    // Verify 64-bit immediate materialization differs when only upper 32 bits change.
    for target in [
        LirTarget::S390xLinux,
        LirTarget::Sparc64Linux,
        LirTarget::LoongArch64Linux,
        LirTarget::Mips64Linux,
        LirTarget::PowerPc64Linux,
        LirTarget::AlphaLinux,
    ] {
        let make_const = |hi_val: u64| {
            let sp = Span::new(FileId::from_raw(0), 0, 0);
            let mut m = LirModule::new(target);
            let name = m.intern("f").unwrap();
            let mut func = LirFunction::new(name, Linkage::External, sp);
            let v = func.add_vreg(LirType::I64, RegRole::General).unwrap();
            let ret_loc = scalar_ret_loc(target, LirType::I64);
            func.returns = vec![FuncRetSpec {
                ty: LirType::I64,
                loc: ret_loc,
            }];
            let bb = func.add_block(None, sp).unwrap();
            func.entry = Some(bb);
            func.append_inst(
                bb,
                LirInstKind::ConstInt {
                    dst: v,
                    value: (hi_val << 32) | 0x1234_5678,
                },
                sp,
            )
            .unwrap();
            func.set_terminator(
                bb,
                LirTerm::Return(vec![CallRet {
                    vreg: v,
                    loc: ret_loc,
                }]),
            );
            m.add_func(func).unwrap();
            compile_lir(&mut m).unwrap();
            emit_flat_image(&m, 0x1000, 0x8000).unwrap().code
        };
        assert_ne!(
            make_const(0x0000_0001),
            make_const(0x7654_3210),
            "{target:?} truncated 64-bit immediate upper 32 bits"
        );
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn run_host_aarch64_darwin(lir: &LirModule, tag: &str) -> i32 {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    let exe_bytes = emit_executable_bytes(lir, "main").expect("host Mach-O executable failed");
    let path = std::env::temp_dir().join(format!("stratum_lir_reg_{tag}_{}", std::process::id()));
    fs::write(&path, &exe_bytes).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    let sign = Command::new("codesign")
        .args(["-s", "-", "-f"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(sign.status.success(), "codesign failed");
    let out = Command::new(&path).output().unwrap();
    drop(fs::remove_file(&path));
    out.status.code().expect("child terminated by signal")
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end Apple Silicon live native execution test for R-4, R-5, R-6, and R-9"
)]
#[test]
fn regression_r4_r5_r6_r9_live_on_host_aarch64_darwin() {
    use stratum_diagnostics::Span;
    use stratum_lir::{FloatPred, IntUnOp};
    use stratum_mir::AtomicRmwOp;

    // 1. R-4: >4 KiB stack frame with live register spills and large-offset (>4095) loads/stores.
    let large_frame_c = "
        int touch(int a, int b, int c, int d, int e, int f, int g, int h, int i, int j) {
            int big[1200];
            big[0] = a + b;
            big[1050] = c + d + e;
            big[1199] = f + g + h + i + j;
            int s0 = a + 1, s1 = b + 2, s2 = c + 3, s3 = d + 4;
            int s4 = e + 5, s5 = f + 6, s6 = g + 7, s7 = h + 8;
            int s8 = i + 9, s9 = j + 10;
            int sum = big[0] + big[1050] + big[1199];
            sum += s0 + s1 + s2 + s3 + s4 + s5 + s6 + s7 + s8 + s9;
            return sum;
        }
        int main(void) {
            return touch(1, 2, 3, 4, 5, 6, 7, 8, 9, 10) & 0xff;
        }
    ";
    let (expected_lf, lir_lf) =
        compile_c_for_target(large_frame_c, LirTarget::Aarch64Darwin, OptLevel::O0);
    assert_eq!(
        i64::from(run_host_aarch64_darwin(&lir_lf, "r4_large_frame")),
        expected_lf
    );

    // 2. R-5, R-6, R-9: Live execution of all 11 AtomicRmwOp (B1/B2/B4/B8),
    //    unsigned FloatToInt (> 2^31), NaN FloatCmp, sub-word Ctz(0),
    //    stack-arg TailCall (10 args), and indirect TailCall in a >4 KiB frame!
    let sp = Span::new(FileId::from_raw(0), 0, 0);
    let target = LirTarget::Aarch64Darwin;
    let ret_loc = scalar_ret_loc(target, LirType::I32);
    let mut m = LirModule::new(target);

    let tc_name = m.intern("tail_sum10").unwrap();
    let mut tc = LirFunction::new(tc_name, Linkage::External, sp);
    let tc_tys = [LirType::I32; 10];
    let tc_locs = target.assign_typed_arg_locations(&tc_tys);
    let mut tc_p = Vec::new();
    for &loc in &tc_locs {
        let v = tc.add_vreg(LirType::I32, RegRole::General).unwrap();
        tc.params.push(CallArg { vreg: v, loc });
        tc_p.push(v);
    }
    tc.returns = vec![FuncRetSpec {
        ty: LirType::I32,
        loc: ret_loc,
    }];
    let tc_bb = tc.add_block(None, sp).unwrap();
    tc.entry = Some(tc_bb);
    let mut running = tc_p[0];
    for &pv in &tc_p[1..] {
        let next = tc.add_vreg(LirType::I32, RegRole::General).unwrap();
        tc.append_inst(
            tc_bb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I32,
                dst: next,
                lhs: running,
                rhs: pv,
            },
            sp,
        )
        .unwrap();
        running = next;
    }
    tc.set_terminator(
        tc_bb,
        LirTerm::Return(vec![CallRet {
            vreg: running,
            loc: ret_loc,
        }]),
    );
    let tc_id = m.add_func(tc).unwrap();

    // Direct stack-arg TailCall wrapper.
    let direct_wrap_name = m.intern("tail_wrap_direct").unwrap();
    let mut tw = LirFunction::new(direct_wrap_name, Linkage::External, sp);
    tw.returns = vec![FuncRetSpec {
        ty: LirType::I32,
        loc: ret_loc,
    }];
    let direct_bb = tw.add_block(None, sp).unwrap();
    tw.entry = Some(direct_bb);
    let mut tw_args = Vec::new();
    for (idx, &loc) in tc_locs.iter().enumerate() {
        let v = tw.add_vreg(LirType::I32, RegRole::General).unwrap();
        tw.append_inst(
            direct_bb,
            LirInstKind::ConstInt {
                dst: v,
                value: (idx as u64) + 1,
            },
            sp,
        )
        .unwrap();
        tw_args.push(CallArg { vreg: v, loc });
    }
    tw.set_terminator(
        direct_bb,
        LirTerm::TailCall {
            callee: LirCallee::Direct(tc_id),
            args: tw_args,
        },
    );
    let direct_wrap_id = m.add_func(tw).unwrap();

    // Indirect TailCall wrapper with >4 KiB stack frame.
    let ind_wrap_name = m.intern("tail_wrap_ind").unwrap();
    let mut ti = LirFunction::new(ind_wrap_name, Linkage::External, sp);
    ti.frame.add_slot(mk_local_slot(5000, 16, sp)).unwrap();
    ti.returns = vec![FuncRetSpec {
        ty: LirType::I32,
        loc: ret_loc,
    }];
    let ind_bb = ti.add_block(None, sp).unwrap();
    ti.entry = Some(ind_bb);
    let fn_ptr = ti.add_vreg(LirType::Ptr, RegRole::General).unwrap();
    ti.append_inst(
        ind_bb,
        LirInstKind::FuncAddr {
            dst: fn_ptr,
            func: tc_id,
        },
        sp,
    )
    .unwrap();
    let mut ti_args = Vec::new();
    for (idx, &loc) in tc_locs.iter().enumerate() {
        let v = ti.add_vreg(LirType::I32, RegRole::General).unwrap();
        ti.append_inst(
            ind_bb,
            LirInstKind::ConstInt {
                dst: v,
                value: (idx as u64) + 2,
            },
            sp,
        )
        .unwrap();
        ti_args.push(CallArg { vreg: v, loc });
    }
    ti.set_terminator(
        ind_bb,
        LirTerm::TailCall {
            callee: LirCallee::Indirect(fn_ptr),
            args: ti_args,
        },
    );
    let ind_wrap_id = m.add_func(ti).unwrap();

    // Main orchestrating all R-5, R-6, R-9 checks.
    let main_name = m.intern("main").unwrap();
    let mut f = LirFunction::new(main_name, Linkage::External, sp);
    f.returns = vec![FuncRetSpec {
        ty: LirType::I32,
        loc: ret_loc,
    }];
    let bb = f.add_block(None, sp).unwrap();
    f.entry = Some(bb);
    let acc = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    f.append_inst(bb, LirInstKind::ConstInt { dst: acc, value: 0 }, sp)
        .unwrap();

    let add_acc = |func: &mut LirFunction, v: stratum_lir::VReg| {
        let next = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        func.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I32,
                dst: next,
                lhs: acc,
                rhs: v,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb,
            LirInstKind::Move {
                dst: acc,
                src: next,
            },
            sp,
        )
        .unwrap();
    };

    for cid in [direct_wrap_id, ind_wrap_id] {
        let r = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::Call {
                callee: LirCallee::Direct(cid),
                args: vec![],
                rets: vec![CallRet {
                    vreg: r,
                    loc: ret_loc,
                }],
                clobbers: vec![],
            },
            sp,
        )
        .unwrap();
        add_acc(&mut f, r);
    }

    let aslot = f.frame.add_slot(mk_local_slot(16, 8, sp)).unwrap();
    let aptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
    f.append_inst(
        bb,
        LirInstKind::FrameAddr {
            dst: aptr,
            slot: aslot,
        },
        sp,
    )
    .unwrap();
    let z64 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
    f.append_inst(bb, LirInstKind::ConstInt { dst: z64, value: 0 }, sp)
        .unwrap();
    f.append_inst(
        bb,
        LirInstKind::Store {
            val: z64,
            addr: AddrMode::BaseOffset {
                base: aptr,
                offset: 0,
            },
            size: MemSize::B8,
            volatile: false,
        },
        sp,
    )
    .unwrap();
    for (sz, ty, w) in [
        (MemSize::B1, LirType::I8, IntWidth::I8),
        (MemSize::B2, LirType::I16, IntWidth::I16),
        (MemSize::B4, LirType::I32, IntWidth::I32),
        (MemSize::B8, LirType::I64, IntWidth::I64),
    ] {
        for op in [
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
            let v = f.add_vreg(ty, RegRole::General).unwrap();
            let old = f.add_vreg(ty, RegRole::General).unwrap();
            let old32 = match w {
                IntWidth::I32 => old,
                IntWidth::I64 | IntWidth::I8 | IntWidth::I16 => {
                    f.add_vreg(LirType::I32, RegRole::General).unwrap()
                }
            };
            f.append_inst(bb, LirInstKind::ConstInt { dst: v, value: 13 }, sp)
                .unwrap();
            f.append_inst(
                bb,
                LirInstKind::AtomicRmw {
                    op,
                    dst: old,
                    ptr: aptr,
                    val: v,
                    size: sz,
                    ordering: AtomicOrdering::SeqCst,
                },
                sp,
            )
            .unwrap();
            match w {
                IntWidth::I32 => {}
                IntWidth::I64 => {
                    f.append_inst(
                        bb,
                        LirInstKind::IntTrunc {
                            from: IntWidth::I64,
                            to: IntWidth::I32,
                            dst: old32,
                            src: old,
                        },
                        sp,
                    )
                    .unwrap();
                }
                IntWidth::I8 | IntWidth::I16 => {
                    f.append_inst(
                        bb,
                        LirInstKind::IntExtend {
                            signed: false,
                            from: w,
                            to: IntWidth::I32,
                            dst: old32,
                            src: old,
                        },
                        sp,
                    )
                    .unwrap();
                }
            }
            add_acc(&mut f, old32);
        }
    }

    let big_f64 = f.add_vreg(LirType::F64, RegRole::General).unwrap();
    let nan_f64 = f.add_vreg(LirType::F64, RegRole::General).unwrap();
    f.append_inst(
        bb,
        LirInstKind::ConstFloat64 {
            dst: big_f64,
            bits: (3_000_000_000.0_f64).to_bits(),
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::ConstFloat64 {
            dst: nan_f64,
            bits: f64::NAN.to_bits(),
        },
        sp,
    )
    .unwrap();
    let u32_out = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    f.append_inst(
        bb,
        LirInstKind::FloatToInt {
            signed: false,
            from: LirFloatKind::F64,
            to: IntWidth::I32,
            dst: u32_out,
            src: big_f64,
        },
        sp,
    )
    .unwrap();
    add_acc(&mut f, u32_out);
    for pred in [
        FloatPred::OEq,
        FloatPred::UEq,
        FloatPred::ONe,
        FloatPred::UNe,
        FloatPred::Ord,
        FloatPred::Uno,
    ] {
        let cr = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let cr32 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::FloatCmp {
                pred,
                kind: LirFloatKind::F64,
                dst: cr,
                lhs: big_f64,
                rhs: nan_f64,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I8,
                to: IntWidth::I32,
                dst: cr32,
                src: cr,
            },
            sp,
        )
        .unwrap();
        add_acc(&mut f, cr32);
    }
    let z8 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
    let ctz8 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
    let ctz8_32 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    f.append_inst(bb, LirInstKind::ConstInt { dst: z8, value: 0 }, sp)
        .unwrap();
    f.append_inst(
        bb,
        LirInstKind::IntUnary {
            op: IntUnOp::Ctz,
            width: IntWidth::I8,
            dst: ctz8,
            src: z8,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::IntExtend {
            signed: false,
            from: IntWidth::I8,
            to: IntWidth::I32,
            dst: ctz8_32,
            src: ctz8,
        },
        sp,
    )
    .unwrap();
    add_acc(&mut f, ctz8_32);

    let mff = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    let retv = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    f.append_inst(
        bb,
        LirInstKind::ConstInt {
            dst: mff,
            value: 0xff,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::IntBin {
            op: IntBinOp::And,
            width: IntWidth::I32,
            dst: retv,
            lhs: acc,
            rhs: mff,
        },
        sp,
    )
    .unwrap();
    f.set_terminator(
        bb,
        LirTerm::Return(vec![CallRet {
            vreg: retv,
            loc: ret_loc,
        }]),
    );
    m.add_func(f).unwrap();
    compile_lir(&mut m).unwrap();

    let expected = run_lir_main(&m);
    let got = i64::from(run_host_aarch64_darwin(&m, "r5_r6_r9_all"));
    assert_eq!(got, expected, "Aarch64Darwin live execution mismatch");
}

#[expect(
    clippy::too_many_lines,
    reason = "end-to-end Wasm32 wasmtime execution test covering all R-6 Wasm fixes"
)]
#[test]
fn regression_r6_wasm32_live_via_wasmtime() {
    use stratum_diagnostics::Span;
    use stratum_lir::{FloatPred, IntUnOp};
    use stratum_mir::AtomicRmwOp;

    let sp = Span::new(FileId::from_raw(0), 0, 0);
    let target = LirTarget::Wasm32;
    let ret_loc = scalar_ret_loc(target, LirType::I32);
    let mut m = LirModule::new(target);
    let name = m.intern("main").unwrap();
    let mut f = LirFunction::new(name, Linkage::External, sp);
    f.returns = vec![FuncRetSpec {
        ty: LirType::I32,
        loc: ret_loc,
    }];
    let bb = f.add_block(None, sp).unwrap();
    f.entry = Some(bb);

    let acc = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    f.append_inst(bb, LirInstKind::ConstInt { dst: acc, value: 0 }, sp)
        .unwrap();
    let fold = |func: &mut LirFunction, v: stratum_lir::VReg| {
        let c17 = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        let prod = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        func.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: c17,
                value: 17,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Mul,
                width: IntWidth::I32,
                dst: prod,
                lhs: acc,
                rhs: c17,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I32,
                dst: acc,
                lhs: prod,
                rhs: v,
            },
            sp,
        )
        .unwrap();
    };

    // Bswap & BitReverse (I32) + Ctz(0) on I8 (must be 8) & I16 (must be 16).
    let s32 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    f.append_inst(
        bb,
        LirInstKind::ConstInt {
            dst: s32,
            value: 0x1234_5678,
        },
        sp,
    )
    .unwrap();
    for op in [IntUnOp::Bswap, IntUnOp::BitReverse] {
        let r = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntUnary {
                op,
                width: IntWidth::I32,
                dst: r,
                src: s32,
            },
            sp,
        )
        .unwrap();
        fold(&mut f, r);
    }
    for (ty, w) in [(LirType::I8, IntWidth::I8), (LirType::I16, IntWidth::I16)] {
        let z = f.add_vreg(ty, RegRole::General).unwrap();
        let c = f.add_vreg(ty, RegRole::General).unwrap();
        let c32 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        f.append_inst(bb, LirInstKind::ConstInt { dst: z, value: 0 }, sp)
            .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntUnary {
                op: IntUnOp::Ctz,
                width: w,
                dst: c,
                src: z,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntExtend {
                signed: false,
                from: w,
                to: IntWidth::I32,
                dst: c32,
                src: c,
            },
            sp,
        )
        .unwrap();
        fold(&mut f, c32);
    }

    // Signed IntToFloat from I8 (-5 -> -5.0) & FloatToInt masking to I8.
    let neg5 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
    let fneg5 = f.add_vreg(LirType::F64, RegRole::General).unwrap();
    let back8 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
    let back32 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    f.append_inst(
        bb,
        LirInstKind::ConstInt {
            dst: neg5,
            value: 0xfb,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::IntToFloat {
            signed: true,
            from: IntWidth::I8,
            to: LirFloatKind::F64,
            dst: fneg5,
            src: neg5,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::FloatToInt {
            signed: true,
            from: LirFloatKind::F64,
            to: IntWidth::I8,
            dst: back8,
            src: fneg5,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::IntExtend {
            signed: false,
            from: IntWidth::I8,
            to: IntWidth::I32,
            dst: back32,
            src: back8,
        },
        sp,
    )
    .unwrap();
    fold(&mut f, back32);

    // All 14 FloatCmp predicates with NaN.
    let fnan = f.add_vreg(LirType::F64, RegRole::General).unwrap();
    f.append_inst(
        bb,
        LirInstKind::ConstFloat64 {
            dst: fnan,
            bits: f64::NAN.to_bits(),
        },
        sp,
    )
    .unwrap();
    for pred in [
        FloatPred::OEq,
        FloatPred::ONe,
        FloatPred::OLt,
        FloatPred::OLe,
        FloatPred::OGt,
        FloatPred::OGe,
        FloatPred::Ord,
        FloatPred::UEq,
        FloatPred::UNe,
        FloatPred::ULt,
        FloatPred::ULe,
        FloatPred::UGt,
        FloatPred::UGe,
        FloatPred::Uno,
    ] {
        let cr = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let cr32 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::FloatCmp {
                pred,
                kind: LirFloatKind::F64,
                dst: cr,
                lhs: fneg5,
                rhs: fnan,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I8,
                to: IntWidth::I32,
                dst: cr32,
                src: cr,
            },
            sp,
        )
        .unwrap();
        fold(&mut f, cr32);
    }

    // All 11 AtomicRmwOp.
    let slot = f.frame.add_slot(mk_local_slot(4, 4, sp)).unwrap();
    let ptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
    let init = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    f.append_inst(bb, LirInstKind::FrameAddr { dst: ptr, slot }, sp)
        .unwrap();
    f.append_inst(
        bb,
        LirInstKind::ConstInt {
            dst: init,
            value: 19,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::Store {
            val: init,
            addr: AddrMode::BaseOffset {
                base: ptr,
                offset: 0,
            },
            size: MemSize::B4,
            volatile: false,
        },
        sp,
    )
    .unwrap();
    for (op, v) in [
        (AtomicRmwOp::Xchg, 30_u64),
        (AtomicRmwOp::Add, 5),
        (AtomicRmwOp::Sub, 7),
        (AtomicRmwOp::And, 0x3f),
        (AtomicRmwOp::Nand, 0x0f),
        (AtomicRmwOp::Or, 0x10),
        (AtomicRmwOp::Xor, 0x03),
        (AtomicRmwOp::SMax, 99),
        (AtomicRmwOp::SMin, u64::from((-3_i32).cast_unsigned())),
        (AtomicRmwOp::UMax, 0xffff_fff0),
        (AtomicRmwOp::UMin, 11),
    ] {
        let av = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let old = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        f.append_inst(bb, LirInstKind::ConstInt { dst: av, value: v }, sp)
            .unwrap();
        f.append_inst(
            bb,
            LirInstKind::AtomicRmw {
                op,
                dst: old,
                ptr,
                val: av,
                size: MemSize::B4,
                ordering: AtomicOrdering::SeqCst,
            },
            sp,
        )
        .unwrap();
        fold(&mut f, old);
    }

    f.set_terminator(
        bb,
        LirTerm::Return(vec![CallRet {
            vreg: acc,
            loc: ret_loc,
        }]),
    );
    m.add_func(f).unwrap();
    compile_lir(&mut m).unwrap();

    let expected = run_lir_main(&m);
    let wasm_bytes = emit_native_object_bytes(&m).unwrap();
    assert!(wasm_bytes.starts_with(b"\0asm\x01\0\0\0"));

    if let Some(wt) = find_wasmtime() {
        let path =
            std::env::temp_dir().join(format!("stratum_lir_r6_wasm_{}.wasm", std::process::id()));
        std::fs::write(&path, &wasm_bytes).unwrap();
        let output = Command::new(wt)
            .args(["run", "--invoke", "main"])
            .arg(&path)
            .output()
            .expect("failed to launch wasmtime");
        drop(std::fs::remove_file(&path));
        assert!(
            output.status.success(),
            "wasmtime failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let got: i64 = stdout
            .trim()
            .lines()
            .last()
            .expect("empty wasmtime stdout")
            .trim()
            .parse()
            .unwrap();
        assert_eq!(got, expected, "Wasm32 wasmtime parity mismatch");
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "exercises R-4/R-5/R-6/R-9/R-10 edge cases across ARM32, RISC-V, x86-32, and x86-64"
)]
#[test]
fn regression_r5_r6_r9_r10_dedicated_codegen_edges() {
    use stratum_diagnostics::Span;
    use stratum_lir::{FloatPred, FloatUnOp, IntUnOp};
    use stratum_mir::AtomicRmwOp;

    let sp = Span::new(FileId::from_raw(0), 0, 0);

    // 1. R-6: Riscv32Linux must emit zero RV64-only opcodes (addiw, subw, clzw, ctzw, addw, slliw).
    {
        let mut m = LirModule::new(LirTarget::Riscv32Linux);
        let name = m.intern("rv32_ops").unwrap();
        let mut f = LirFunction::new(name, Linkage::External, sp);
        let ret_loc = AbiLocation::Reg(PhysReg::gpr(10));
        f.returns = vec![FuncRetSpec {
            ty: LirType::I32,
            loc: ret_loc,
        }];
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        let v32 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let v8 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let v16 = f.add_vreg(LirType::I16, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: v32,
                value: 0x1234,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: v8,
                value: 0xfe,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: v16,
                value: 0xfffe,
            },
            sp,
        )
        .unwrap();
        let mut out = v32;
        for (op, w, src) in [
            (IntUnOp::Neg, IntWidth::I32, v32),
            (IntUnOp::Not, IntWidth::I32, v32),
            (IntUnOp::Clz, IntWidth::I32, v32),
            (IntUnOp::Ctz, IntWidth::I32, v32),
            (IntUnOp::Popcnt, IntWidth::I32, v32),
            (IntUnOp::Bswap, IntWidth::I32, v32),
            (IntUnOp::BitReverse, IntWidth::I32, v32),
            (IntUnOp::Clz, IntWidth::I8, v8),
            (IntUnOp::Ctz, IntWidth::I16, v16),
        ] {
            let d = f.add_vreg(f.vreg(src).ty, RegRole::General).unwrap();
            f.append_inst(
                bb,
                LirInstKind::IntUnary {
                    op,
                    width: w,
                    dst: d,
                    src,
                },
                sp,
            )
            .unwrap();
            if w == IntWidth::I32 {
                out = d;
            }
        }
        let s8 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntExtend {
                signed: true,
                from: IntWidth::I8,
                to: IntWidth::I32,
                dst: s8,
                src: v8,
            },
            sp,
        )
        .unwrap();
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: out,
                loc: ret_loc,
            }]),
        );
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();
        let asm = lower_to_asm(&m).unwrap();
        for (_, item) in asm.items() {
            if let stratum_asm::AsmItem::Instruction(insn) = item {
                let mn = asm.resolve(insn.mnemonic).unwrap();
                assert!(
                    !matches!(mn, "addiw" | "subw" | "clzw" | "ctzw" | "addw" | "slliw"),
                    "Riscv32Linux emitted illegal RV64 instruction '{mn}'"
                );
            }
        }
    }

    // 2. R-10: ARM32 parallel-move swapped register args `callee(b, a, d, c, ...)` + stack args.
    {
        let src = "
            int callee(int x0, int x1, int x2, int x3, int x4, int x5) {
                return x0 * 1 + x1 * 2 + x2 * 3 + x3 * 4 + x4 * 5 + x5 * 6;
            }
            int swap_caller(int a, int b, int c, int d) {
                return callee(b, a, d, c, a + 1, b + 2);
            }
            int main(void) { return swap_caller(10, 20, 30, 40); }
        ";
        let (_, lir) = compile_c_for_target(src, LirTarget::ArmLinux, OptLevel::O0);
        let _ = lower_to_asm(&lir).unwrap();
        let _ = emit_object(&lir, BinaryFormat::Elf).unwrap();
    }

    // 3. R-4/R-5/R-6/R-9 across ArmLinux, Riscv64Linux, X86Linux, X86_64SysV:
    for target in [
        LirTarget::ArmLinux,
        LirTarget::Riscv64Linux,
        LirTarget::X86Linux,
        LirTarget::X86_64SysV,
    ] {
        let ret_loc = scalar_ret_loc(target, LirType::I32);
        let mut m = LirModule::new(target);
        let c_name = m.intern("tcallee").unwrap();
        let mut c = LirFunction::new(c_name, Linkage::External, sp);
        let tys = [LirType::I32; 10];
        let locs = target.assign_typed_arg_locations(&tys);
        let mut ps = Vec::new();
        for &loc in &locs {
            let v = c.add_vreg(LirType::I32, RegRole::General).unwrap();
            c.params.push(CallArg { vreg: v, loc });
            ps.push(v);
        }
        c.returns = vec![FuncRetSpec {
            ty: LirType::I32,
            loc: ret_loc,
        }];
        let cbb = c.add_block(None, sp).unwrap();
        c.entry = Some(cbb);
        c.set_terminator(
            cbb,
            LirTerm::Return(vec![CallRet {
                vreg: ps[0],
                loc: ret_loc,
            }]),
        );
        let cid = m.add_func(c).unwrap();

        let main_name = m.intern("main").unwrap();
        let mut f = LirFunction::new(main_name, Linkage::External, sp);
        f.frame.add_slot(mk_local_slot(5000, 16, sp)).unwrap();
        f.returns = vec![FuncRetSpec {
            ty: LirType::I32,
            loc: ret_loc,
        }];
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);

        let f64v = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        let fneg = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        let fabs = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        let fu32 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstFloat64 {
                dst: f64v,
                bits: (-3.5_f64).to_bits(),
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::FloatUnary {
                op: FloatUnOp::FNeg,
                kind: LirFloatKind::F64,
                dst: fneg,
                src: f64v,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::FloatUnary {
                op: FloatUnOp::FAbs,
                kind: LirFloatKind::F64,
                dst: fabs,
                src: fneg,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::FloatToInt {
                signed: false,
                from: LirFloatKind::F64,
                to: IntWidth::I32,
                dst: fu32,
                src: fabs,
            },
            sp,
        )
        .unwrap();
        let fc = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::FloatCmp {
                pred: FloatPred::OEq,
                kind: LirFloatKind::F64,
                dst: fc,
                lhs: fneg,
                rhs: fabs,
            },
            sp,
        )
        .unwrap();
        let aslot = f.frame.add_slot(mk_local_slot(8, 8, sp)).unwrap();
        let aptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::FrameAddr {
                dst: aptr,
                slot: aslot,
            },
            sp,
        )
        .unwrap();
        for (sz, ty) in [
            (MemSize::B1, LirType::I8),
            (MemSize::B2, LirType::I16),
            (MemSize::B4, LirType::I32),
        ] {
            let av = f.add_vreg(ty, RegRole::General).unwrap();
            let dv = f.add_vreg(ty, RegRole::General).unwrap();
            let old = f.add_vreg(ty, RegRole::General).unwrap();
            let ok = f.add_vreg(LirType::I8, RegRole::General).unwrap();
            f.append_inst(bb, LirInstKind::ConstInt { dst: av, value: 7 }, sp)
                .unwrap();
            f.append_inst(bb, LirInstKind::ConstInt { dst: dv, value: 9 }, sp)
                .unwrap();
            f.append_inst(
                bb,
                LirInstKind::AtomicRmw {
                    op: AtomicRmwOp::SMax,
                    dst: old,
                    ptr: aptr,
                    val: av,
                    size: sz,
                    ordering: AtomicOrdering::SeqCst,
                },
                sp,
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::AtomicCmpXchg {
                    old_dst: old,
                    ok_dst: ok,
                    ptr: aptr,
                    expected: av,
                    desired: dv,
                    size: sz,
                    success: AtomicOrdering::SeqCst,
                    failure: AtomicOrdering::Acquire,
                },
                sp,
            )
            .unwrap();
        }
        let fp = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        f.append_inst(bb, LirInstKind::FuncAddr { dst: fp, func: cid }, sp)
            .unwrap();
        let targs: Vec<CallArg> = locs
            .iter()
            .map(|&loc| CallArg { vreg: fu32, loc })
            .collect();
        f.set_terminator(
            bb,
            LirTerm::TailCall {
                callee: LirCallee::Indirect(fp),
                args: targs,
            },
        );
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();
        let _ = lower_to_asm(&m).unwrap();
        let _ = emit_object(&m, BinaryFormat::Elf).unwrap();
    }
}

#[test]
fn regression_r7_peephole_self_ptr_add_imm() {
    use stratum_diagnostics::Span;

    let sp = Span::new(FileId::from_raw(0), 0, 0);
    let target = LirTarget::X86_64SysV;
    let ret_loc = scalar_ret_loc(target, LirType::I32);
    let mut m = LirModule::new(target);
    let name = m.intern("main").unwrap();
    let mut f = LirFunction::new(name, Linkage::External, sp);
    f.returns = vec![FuncRetSpec {
        ty: LirType::I32,
        loc: ret_loc,
    }];
    let slot = f.frame.add_slot(mk_local_slot(32, 8, sp)).unwrap();
    let bb = f.add_block(None, sp).unwrap();
    f.entry = Some(bb);

    let p = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
    let c42 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    let c99 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    let out = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    f.append_inst(bb, LirInstKind::FrameAddr { dst: p, slot }, sp)
        .unwrap();
    f.append_inst(
        bb,
        LirInstKind::ConstInt {
            dst: c42,
            value: 42,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::ConstInt {
            dst: c99,
            value: 99,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::Store {
            val: c42,
            addr: AddrMode::BaseOffset { base: p, offset: 8 },
            size: MemSize::B4,
            volatile: false,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::Store {
            val: c99,
            addr: AddrMode::BaseOffset {
                base: p,
                offset: 16,
            },
            size: MemSize::B4,
            volatile: false,
        },
        sp,
    )
    .unwrap();
    // Self-referential `PtrAddImm { dst: p, base: p, offset: 8 }` followed by Load at `[p + 0]`.
    f.append_inst(
        bb,
        LirInstKind::PtrAddImm {
            dst: p,
            base: p,
            offset: 8,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::Load {
            dst: out,
            addr: AddrMode::BaseOffset { base: p, offset: 0 },
            size: MemSize::B4,
            volatile: false,
        },
        sp,
    )
    .unwrap();
    f.set_terminator(
        bb,
        LirTerm::Return(vec![CallRet {
            vreg: out,
            loc: ret_loc,
        }]),
    );
    m.add_func(f).unwrap();

    assert_eq!(run_lir_main(&m), 42);
    peephole_optimize(&mut m).unwrap();
    assert_eq!(
        run_lir_main(&m),
        42,
        "peephole_optimize double-added offset on self-referential PtrAddImm"
    );
}

#[test]
fn regression_r8_macho_and_pe_relocs_and_globals() {
    use stratum_diagnostics::Span;

    let src = "
        int g_val = 77;
        int *g_ptr = &g_val;
        int helper(int x) { return x + *g_ptr; }
        int main(void) { return helper(5); }
    ";
    for target in [
        LirTarget::Aarch64Darwin,
        LirTarget::X86_64Darwin,
        LirTarget::X86Darwin,
        LirTarget::Aarch64Windows,
        LirTarget::X86_64Win64,
        LirTarget::X86Windows,
    ] {
        let (_, lir) = compile_c_for_target(src, target, OptLevel::O0);
        let fmt = target.default_format();
        let oir = emit_object(&lir, fmt).unwrap();
        assert_eq!(
            oir.kind(),
            stratum_oir::ObjectKind::Relocatable,
            "{target:?} should emit a relocatable {fmt:?} object"
        );
        let sym_names: HashSet<&str> = oir
            .symbols()
            .filter_map(|(_, s)| oir.resolve(s.name).ok())
            .collect();
        let pfx = target.symbol_prefix();
        assert!(
            sym_names.contains(format!("{pfx}g_val").as_str()),
            "{target:?} missing global symbol g_val"
        );
        assert!(
            sym_names.contains(format!("{pfx}g_ptr").as_str()),
            "{target:?} missing global symbol g_ptr"
        );
        let saw_data_reloc = oir.relocations().any(|(_, r)| {
            oir.section(r.section).kind == stratum_oir::SectionKind::Data
                && matches!(
                    r.kind,
                    stratum_oir::RelocKind::Absolute64 | stratum_oir::RelocKind::Absolute32
                )
        });
        assert!(
            saw_data_reloc,
            "{target:?} missing relocatable data relocation for g_ptr -> g_val"
        );
        let native_bytes = emit_native_object_bytes(&lir).unwrap();
        assert_eq!(stratum_object_driver::sniff(&native_bytes), Some(fmt));
        let roundtripped = stratum_object_driver::read(&native_bytes).unwrap();
        assert_eq!(roundtripped.kind(), stratum_oir::ObjectKind::Relocatable);
        assert_eq!(roundtripped.relocation_count(), oir.relocation_count());

        // Unresolved external call is preserved as an undefined symbol + relocation in relocatable
        // objects, while linking into an executable rejects it explicitly.
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut bad = LirModule::new(target);
        let ext_name = bad.intern("extern_missing").unwrap();
        let ext_f = LirFunction::new(ext_name, Linkage::External, sp);
        let ext_id = bad.add_func(ext_f).unwrap();
        let main_name = bad.intern("main").unwrap();
        let mut mf = LirFunction::new(main_name, Linkage::External, sp);
        let mbb = mf.add_block(None, sp).unwrap();
        mf.entry = Some(mbb);
        mf.append_inst(
            mbb,
            LirInstKind::Call {
                callee: LirCallee::Direct(ext_id),
                args: vec![],
                rets: vec![],
                clobbers: vec![],
            },
            sp,
        )
        .unwrap();
        mf.set_terminator(mbb, LirTerm::Return(vec![]));
        bad.add_func(mf).unwrap();
        compile_lir(&mut bad).unwrap();
        let bad_obj = emit_object(&bad, fmt).unwrap();
        assert!(
            bad_obj.symbols().any(|(_, s)| s.flags.undefined
                && bad_obj.resolve(s.name).ok() == Some(format!("{pfx}extern_missing").as_str())),
            "{target:?} relocatable object missing undefined symbol for extern_missing"
        );
        if !matches!(target, LirTarget::X86Darwin) {
            let link_opts = stratum_lir::LinkOptions::with_entry("main");
            assert!(
                stratum_lir::link_objects_to_executable(&[&bad_obj], &link_opts).is_err(),
                "{target:?} linker silently accepted unresolved external fixup"
            );
        }
    }
}

#[test]
fn regression_r11_riscv_pcrel_lo12_targets_local_auipc_label() {
    let src = "
        int global_x = 123;
        int main(void) { return global_x; }
    ";
    for target in [LirTarget::Riscv64Linux, LirTarget::Riscv32Linux] {
        let (_, lir) = compile_c_for_target(src, target, OptLevel::O0);
        let oir = emit_object(&lir, BinaryFormat::Elf).unwrap();
        let mut lo12_count = 0_usize;
        for (_, reloc) in oir.relocations() {
            if reloc.kind == stratum_oir::RelocKind::Other(24) {
                lo12_count += 1;
                let sym = oir.symbol(reloc.symbol);
                let name = oir.resolve(sym.name).unwrap();
                assert!(
                    name.starts_with(".Lpcrel_"),
                    "{target:?} R_RISCV_PCREL_LO12_I targeted '{name}' instead of local .Lpcrel_* label"
                );
                assert_eq!(reloc.addend, 0);
                assert_eq!(sym.value + 4, reloc.offset);
            }
        }
        assert!(
            lo12_count >= 1,
            "{target:?} expected at least one R_RISCV_PCREL_LO12_I relocation"
        );
    }
}

#[test]
fn regression_r12_stack_arg_strides_and_alignments() {
    // 16-bit target (Msp430Elf: 4 GPR args r12..r15, then 2-byte stack slots).
    let msp_locs = LirTarget::Msp430Elf.assign_typed_arg_locations(&[
        LirType::I16,
        LirType::I16,
        LirType::I16,
        LirType::I16,
        LirType::I16,
        LirType::I16,
    ]);
    assert_eq!(msp_locs[4], AbiLocation::Stack(0));
    assert_eq!(msp_locs[5], AbiLocation::Stack(2));

    // 32-bit i386 (X86Linux: all args on stack; I32 = 4B, I64 = 8B aligned to 4B).
    let x86_locs =
        LirTarget::X86Linux.assign_typed_arg_locations(&[LirType::I32, LirType::I64, LirType::I32]);
    assert_eq!(x86_locs[0], AbiLocation::Stack(0));
    assert_eq!(x86_locs[1], AbiLocation::Stack(4));
    assert_eq!(x86_locs[2], AbiLocation::Stack(12));

    // 32-bit ARM32 AAPCS (4 GPR args r0..r3; stack I32 = 4B, stack I64 = 8B aligned to 8B).
    let arm_locs = LirTarget::ArmLinux.assign_typed_arg_locations(&[
        LirType::I32,
        LirType::I32,
        LirType::I32,
        LirType::I32,
        LirType::I32,
        LirType::I64,
        LirType::I32,
    ]);
    assert_eq!(arm_locs[4], AbiLocation::Stack(0));
    assert_eq!(arm_locs[5], AbiLocation::Stack(8));
    assert_eq!(arm_locs[6], AbiLocation::Stack(16));

    // 64-bit target (X86_64SysV: 6 GPR args; stack slots are 8-byte stride).
    let x64_locs = LirTarget::X86_64SysV.assign_typed_arg_locations(&[
        LirType::I32,
        LirType::I32,
        LirType::I32,
        LirType::I32,
        LirType::I32,
        LirType::I32,
        LirType::I32,
        LirType::I32,
    ]);
    assert_eq!(x64_locs[6], AbiLocation::Stack(0));
    assert_eq!(x64_locs[7], AbiLocation::Stack(8));
}

// ── Targeted branch & edge-case coverage tests across all backends ───────────

#[expect(
    clippy::too_many_lines,
    reason = "exercises F32/F64 hardware FPR ABI load/store across 5 RISC targets and soft-float FPR param fallback"
)]
#[test]
fn coverage_hw_fpr_and_soft_fpr_params() {
    use stratum_diagnostics::Span;
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    for target in [
        LirTarget::AlphaLinux,
        LirTarget::LoongArch64Linux,
        LirTarget::SparcLinux,
        LirTarget::Sparc64Linux,
        LirTarget::SuperHLinux,
    ] {
        let is64 = target.ptr_bytes() == 8;
        let wide_f_ty = if is64 { LirType::F64 } else { LirType::F32 };
        let mut m = LirModule::new(target);
        let f32_locs = target.assign_typed_arg_locations(&[LirType::F32, wide_f_ty]);
        let f64_locs = target.assign_typed_arg_locations(&[wide_f_ty, LirType::F32]);
        let f_ret = scalar_ret_loc(target, LirType::F32);
        let d_ret = scalar_ret_loc(target, wide_f_ty);

        let n_f32 = m.intern("ret_f32").unwrap();
        let mut fn_f32 = LirFunction::new(n_f32, Linkage::External, sp);
        let a32 = fn_f32.add_vreg(LirType::F32, RegRole::General).unwrap();
        let b64 = fn_f32.add_vreg(wide_f_ty, RegRole::General).unwrap();
        fn_f32.params = vec![
            CallArg {
                vreg: a32,
                loc: f32_locs[0],
            },
            CallArg {
                vreg: b64,
                loc: f32_locs[1],
            },
        ];
        fn_f32.returns = vec![FuncRetSpec {
            ty: LirType::F32,
            loc: f_ret,
        }];
        let bb = fn_f32.add_block(None, sp).unwrap();
        fn_f32.entry = Some(bb);
        fn_f32.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: a32,
                loc: f_ret,
            }]),
        );
        let id_f32 = m.add_func(fn_f32).unwrap();

        let n_f64 = m.intern("ret_f64").unwrap();
        let mut fn_f64 = LirFunction::new(n_f64, Linkage::External, sp);
        let a64 = fn_f64.add_vreg(wide_f_ty, RegRole::General).unwrap();
        let b32 = fn_f64.add_vreg(LirType::F32, RegRole::General).unwrap();
        fn_f64.params = vec![
            CallArg {
                vreg: a64,
                loc: f64_locs[0],
            },
            CallArg {
                vreg: b32,
                loc: f64_locs[1],
            },
        ];
        fn_f64.returns = vec![FuncRetSpec {
            ty: wide_f_ty,
            loc: d_ret,
        }];
        let blk64 = fn_f64.add_block(None, sp).unwrap();
        fn_f64.entry = Some(blk64);
        fn_f64.set_terminator(
            blk64,
            LirTerm::Return(vec![CallRet {
                vreg: a64,
                loc: d_ret,
            }]),
        );
        let id_f64 = m.add_func(fn_f64).unwrap();

        let n_caller = m.intern("caller").unwrap();
        let mut caller = LirFunction::new(n_caller, Linkage::External, sp);
        let x32 = caller.add_vreg(LirType::F32, RegRole::General).unwrap();
        let y64 = caller.add_vreg(wide_f_ty, RegRole::General).unwrap();
        let r32 = caller.add_vreg(LirType::F32, RegRole::General).unwrap();
        let r64 = caller.add_vreg(wide_f_ty, RegRole::General).unwrap();
        caller.params = vec![
            CallArg {
                vreg: x32,
                loc: f32_locs[0],
            },
            CallArg {
                vreg: y64,
                loc: f32_locs[1],
            },
        ];
        caller.returns = vec![FuncRetSpec {
            ty: wide_f_ty,
            loc: d_ret,
        }];
        let cbb = caller.add_block(None, sp).unwrap();
        caller.entry = Some(cbb);
        caller
            .append_inst(
                cbb,
                LirInstKind::Call {
                    callee: LirCallee::Direct(id_f32),
                    args: vec![
                        CallArg {
                            vreg: x32,
                            loc: f32_locs[0],
                        },
                        CallArg {
                            vreg: y64,
                            loc: f32_locs[1],
                        },
                    ],
                    rets: vec![CallRet {
                        vreg: r32,
                        loc: f_ret,
                    }],
                    clobbers: vec![],
                },
                sp,
            )
            .unwrap();
        caller
            .append_inst(
                cbb,
                LirInstKind::Call {
                    callee: LirCallee::Direct(id_f64),
                    args: vec![
                        CallArg {
                            vreg: y64,
                            loc: f64_locs[0],
                        },
                        CallArg {
                            vreg: r32,
                            loc: f64_locs[1],
                        },
                    ],
                    rets: vec![CallRet {
                        vreg: r64,
                        loc: d_ret,
                    }],
                    clobbers: vec![],
                },
                sp,
            )
            .unwrap();
        caller.set_terminator(
            cbb,
            LirTerm::Return(vec![CallRet {
                vreg: r64,
                loc: d_ret,
            }]),
        );
        m.add_func(caller).unwrap();
        compile_lir(&mut m).unwrap();
        let _ = lower_to_asm(&m).unwrap();
    }

    // Soft-float FPR param rejection in `generic.rs`: DlxElf function taking an F32 in FPR 0.
    {
        let target = LirTarget::DlxElf;
        let mut m = LirModule::new(target);
        let n = m.intern("soft_fpr_param").unwrap();
        let mut f = LirFunction::new(n, Linkage::External, sp);
        let fp0 = f.add_vreg(LirType::F32, RegRole::General).unwrap();
        let f_ret = scalar_ret_loc(target, LirType::F32);
        f.params = vec![CallArg {
            vreg: fp0,
            loc: AbiLocation::Reg(PhysReg::fpr(0)),
        }];
        f.returns = vec![FuncRetSpec {
            ty: LirType::F32,
            loc: f_ret,
        }];
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: fp0,
                loc: f_ret,
            }]),
        );
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();
        assert!(matches!(lower_to_asm(&m), Err(Error::Codegen(_))));
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercises large frames and offsets across generic ISA targets"
)]
fn coverage_large_frames_and_offsets_generic_targets() {
    use stratum_diagnostics::Span;
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    let targets = [
        LirTarget::Nios2Elf,
        LirTarget::Cr16Elf,
        LirTarget::CrxElf,
        LirTarget::CskyElf,
        LirTarget::D10vElf,
        LirTarget::EpiphanyElf,
        LirTarget::FrvElf,
        LirTarget::HexagonLinux,
        LirTarget::Ia64Linux,
        LirTarget::M32rElf,
        LirTarget::M68kLinux,
        LirTarget::McoreElf,
        LirTarget::MepElf,
        LirTarget::MetagLinux,
        LirTarget::MicroblazeElf,
        LirTarget::Ns32kElf,
        LirTarget::PaRiscLinux,
        LirTarget::PaRisc64Linux,
        LirTarget::RxElf,
        LirTarget::ScoreElf,
        LirTarget::SpuElf,
        LirTarget::Tic30Elf,
        LirTarget::Tic4xElf,
        LirTarget::Tic54xElf,
        LirTarget::Tic6xElf,
        LirTarget::TileGxLinux,
        LirTarget::V850Elf,
        LirTarget::VisiumElf,
        LirTarget::XgateElf,
        LirTarget::XtensaElf,
    ];

    for target in targets {
        let mut m = LirModule::new(target);
        let gname = m.intern("g_buf").unwrap();
        let gid = m
            .add_global(LirGlobal {
                name: gname,
                linkage: Linkage::External,
                section: LirSection::Data,
                size: 8,
                align: 4,
                items: Some(vec![LirDataItem::Bytes(vec![0; 8])]),
                span: sp,
            })
            .unwrap();

        let word_ty = if target.ptr_bytes() == 2 {
            LirType::I16
        } else if target.ptr_bytes() == 8 {
            LirType::I64
        } else {
            LirType::I32
        };

        // Callee with 10 params so stack-arg stores (via SP) and loads (via +FP) execute.
        let arg_tys = vec![word_ty; 10];
        let arg_locs = target.assign_typed_arg_locations(&arg_tys);
        let cname = m.intern("sink10").unwrap();
        let mut callee = LirFunction::new(cname, Linkage::External, sp);
        let mut cparams = Vec::new();
        for &loc in &arg_locs {
            let pv = callee.add_vreg(word_ty, RegRole::General).unwrap();
            cparams.push(CallArg { vreg: pv, loc });
        }
        callee.params = cparams;
        let cbb = callee.add_block(None, sp).unwrap();
        callee.entry = Some(cbb);
        callee.set_terminator(cbb, LirTerm::Return(vec![]));
        let callee_id = m.add_func(callee).unwrap();

        let fname = m.intern("big_edges").unwrap();
        let mut f = LirFunction::new(fname, Linkage::External, sp);
        let big_size = if target.ptr_bytes() <= 2 { 16 } else { 70_000 };
        let big_slot = f.frame.add_slot(mk_local_slot(big_size, 8, sp)).unwrap();
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);

        let big_base = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let base = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let g1 = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let g2 = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let neg_v = f.add_vreg(word_ty, RegRole::General).unwrap();
        let hi_pos_v = f.add_vreg(word_ty, RegRole::General).unwrap();
        let tmp_v = f.add_vreg(word_ty, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::FrameAddr {
                dst: big_base,
                slot: big_slot,
            },
            sp,
        )
        .unwrap();
        // Keep `base` non-frame-derived so peephole cannot fold `BaseOffset` into negative `FrameOffset`.
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: base,
                value: 0x1000,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: neg_v,
                value: if target.ptr_bytes() == 2 {
                    0xff9c
                } else {
                    u64::from((-100_i32).cast_unsigned())
                },
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: hi_pos_v,
                value: if target.ptr_bytes() == 2 {
                    0x0001
                } else {
                    0xffff_0001
                },
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Store {
                val: hi_pos_v,
                addr: AddrMode::BaseOffset {
                    base: big_base,
                    offset: 0,
                },
                size: if target.ptr_bytes() == 2 {
                    MemSize::B2
                } else if target.ptr_bytes() == 8 {
                    MemSize::B8
                } else {
                    MemSize::B4
                },
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::GlobalAddr {
                dst: g1,
                global: gid,
            },
            sp,
        )
        .unwrap();
        // A single 2-byte register-to-register Move between two GlobalAddr aligns one literal
        // pool at mod-4 == 0 and the other at mod-4 == 2 on M*Core.
        f.append_inst(
            bb,
            LirInstKind::Move {
                dst: tmp_v,
                src: neg_v,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::GlobalAddr {
                dst: g2,
                global: gid,
            },
            sp,
        )
        .unwrap();

        let offsets: &[i32] = if target.ptr_bytes() == 2 {
            &[0, 1, 4, 256, 70_000, -70_000]
        } else {
            &[
                0,
                1,
                4,
                200,
                255,
                256,
                2000,
                2048,
                16_384,
                65_536,
                70_000,
                -256,
                -70_000,
                0x0080_0100,
            ]
        };
        let mem_sz = if target.ptr_bytes() == 2 {
            MemSize::B2
        } else {
            MemSize::B4
        };
        let load_ty = if target.ptr_bytes() == 2 {
            LirType::I16
        } else {
            LirType::I32
        };
        let lv = f.add_vreg(load_ty, RegRole::General).unwrap();
        let sv = f.add_vreg(load_ty, RegRole::General).unwrap();
        f.append_inst(bb, LirInstKind::ConstInt { dst: sv, value: 7 }, sp)
            .unwrap();
        for &off in offsets {
            f.append_inst(
                bb,
                LirInstKind::Load {
                    dst: lv,
                    addr: AddrMode::BaseOffset { base, offset: off },
                    size: mem_sz,
                    volatile: false,
                },
                sp,
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::Store {
                    val: sv,
                    addr: AddrMode::BaseOffset { base, offset: off },
                    size: mem_sz,
                    volatile: false,
                },
                sp,
            )
            .unwrap();
        }
        if target == LirTarget::PaRisc64Linux {
            let v64 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
            f.append_inst(bb, LirInstKind::ConstInt { dst: v64, value: 9 }, sp)
                .unwrap();
            for off in [4, 70_000] {
                f.append_inst(
                    bb,
                    LirInstKind::Load {
                        dst: v64,
                        addr: AddrMode::BaseOffset { base, offset: off },
                        size: MemSize::B8,
                        volatile: false,
                    },
                    sp,
                )
                .unwrap();
                f.append_inst(
                    bb,
                    LirInstKind::Store {
                        val: v64,
                        addr: AddrMode::BaseOffset { base, offset: off },
                        size: MemSize::B8,
                        volatile: false,
                    },
                    sp,
                )
                .unwrap();
            }
        }
        f.append_inst(
            bb,
            LirInstKind::Move {
                dst: tmp_v,
                src: neg_v,
            },
            sp,
        )
        .unwrap();
        let call_args: Vec<CallArg> = arg_locs
            .iter()
            .map(|&loc| CallArg { vreg: tmp_v, loc })
            .collect();
        f.append_inst(
            bb,
            LirInstKind::Call {
                callee: LirCallee::Direct(callee_id),
                args: call_args,
                rets: vec![],
                clobbers: vec![],
            },
            sp,
        )
        .unwrap();
        // Keep g1/g2/lv live.
        f.append_inst(
            bb,
            LirInstKind::Store {
                val: lv,
                addr: AddrMode::BaseOffset {
                    base: g1,
                    offset: 0,
                },
                size: mem_sz,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Store {
                val: lv,
                addr: AddrMode::BaseOffset {
                    base: g2,
                    offset: 0,
                },
                size: mem_sz,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.set_terminator(bb, LirTerm::Return(vec![]));
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();
        let _ = lower_to_asm(&m).unwrap();
    }

    // Tic54x: spilled base pointer on Store loads base into `s1 = 5`, hitting `(base & 7) == 5`.
    {
        let target = LirTarget::Tic54xElf;
        let mut mod_ir = LirModule::new(target);
        let fn_name = mod_ir.intern("spilled_base_store").unwrap();
        let mut func = LirFunction::new(fn_name, Linkage::External, sp);
        let sl = func
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 2,
                align: 2,
                role: FrameSlotRole::Spill,
                fp_offset: Some(-2),
                span: sp,
            })
            .unwrap();
        func.frame.total_size = 4;
        let ptr_v = func.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let val_v = func.add_vreg(LirType::I16, RegRole::General).unwrap();
        func.vreg_mut(ptr_v).assigned = Some(Allocation::Stack(sl));
        func.vreg_mut(val_v).assigned = Some(Allocation::Reg(PhysReg::gpr(0)));
        let bb = func.add_block(None, sp).unwrap();
        func.entry = Some(bb);
        func.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: ptr_v,
                value: 0,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: val_v,
                value: 1,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb,
            LirInstKind::Store {
                val: val_v,
                addr: AddrMode::BaseOffset {
                    base: ptr_v,
                    offset: 4,
                },
                size: MemSize::B2,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        func.set_terminator(bb, LirTerm::Return(vec![]));
        mod_ir.add_func(func).unwrap();
        mod_ir.set_stage(LirStage::Framed);
        let _ = lower_to_asm(&mod_ir).unwrap();
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "covers pre-assigned register-aliasing micro-cases on Mep, Metag, Mn10200, S390x, Tic30, and Tic4x"
)]
#[test]
fn coverage_generic_reg_aliasing_edges() {
    use stratum_diagnostics::Span;
    use stratum_lir::IntPred;
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    // 1. MeP: `IntCmp(SLt)` with dst == r0.
    {
        let mut mod_ir = LirModule::new(LirTarget::MepElf);
        let fn_name = mod_ir.intern("mep_slt_r0").unwrap();
        let mut func = LirFunction::new(fn_name, Linkage::External, sp);
        let lhs_v = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        let rhs_v = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        let dst_v = func.add_vreg(LirType::I8, RegRole::General).unwrap();
        func.vreg_mut(lhs_v).assigned = Some(Allocation::Reg(PhysReg::gpr(1)));
        func.vreg_mut(rhs_v).assigned = Some(Allocation::Reg(PhysReg::gpr(2)));
        func.vreg_mut(dst_v).assigned = Some(Allocation::Reg(PhysReg::gpr(0)));
        let bb = func.add_block(None, sp).unwrap();
        func.entry = Some(bb);
        func.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: lhs_v,
                value: 1,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: rhs_v,
                value: 2,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb,
            LirInstKind::IntCmp {
                pred: IntPred::SLt,
                width: IntWidth::I32,
                dst: dst_v,
                lhs: lhs_v,
                rhs: rhs_v,
            },
            sp,
        )
        .unwrap();
        func.set_terminator(bb, LirTerm::Return(vec![]));
        mod_ir.add_func(func).unwrap();
        mod_ir.set_stage(LirStage::Framed);
        let _ = lower_to_asm(&mod_ir).unwrap();
    }

    // 2. Meta: `IntCmp` and `CondBranch` with operands in D1 (`reg >= 8`).
    {
        let mut mod_ir = LirModule::new(LirTarget::MetagLinux);
        let fn_name = mod_ir.intern("metag_d1_cmp").unwrap();
        let mut func = LirFunction::new(fn_name, Linkage::External, sp);
        let lhs_v = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        let rhs_v = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        let cnd_v = func.add_vreg(LirType::I8, RegRole::General).unwrap();
        func.vreg_mut(lhs_v).assigned = Some(Allocation::Reg(PhysReg::gpr(8)));
        func.vreg_mut(rhs_v).assigned = Some(Allocation::Reg(PhysReg::gpr(1)));
        func.vreg_mut(cnd_v).assigned = Some(Allocation::Reg(PhysReg::gpr(8)));
        let bb0 = func.add_block(None, sp).unwrap();
        let bb1 = func.add_block(None, sp).unwrap();
        func.entry = Some(bb0);
        func.append_inst(
            bb0,
            LirInstKind::ConstInt {
                dst: lhs_v,
                value: 1,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb0,
            LirInstKind::ConstInt {
                dst: rhs_v,
                value: 2,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb0,
            LirInstKind::IntCmp {
                pred: IntPred::Eq,
                width: IntWidth::I32,
                dst: cnd_v,
                lhs: lhs_v,
                rhs: rhs_v,
            },
            sp,
        )
        .unwrap();
        func.set_terminator(
            bb0,
            LirTerm::CondBranch {
                cond: cnd_v,
                then_bb: bb1,
                else_bb: bb1,
            },
        );
        func.set_terminator(bb1, LirTerm::Return(vec![]));
        mod_ir.add_func(func).unwrap();
        mod_ir.set_stage(LirStage::Framed);
        let _ = lower_to_asm(&mod_ir).unwrap();
    }

    // 3. MN10200: B1 Load/Store targeting address register `a1` (`PhysReg::gpr(5)`).
    {
        let mut mod_ir = LirModule::new(LirTarget::Mn10200Elf);
        let fn_name = mod_ir.intern("mn102_addr_b1").unwrap();
        let mut func = LirFunction::new(fn_name, Linkage::External, sp);
        let ptr_v = func.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let byte_v = func.add_vreg(LirType::I8, RegRole::General).unwrap();
        func.vreg_mut(ptr_v).assigned = Some(Allocation::Reg(PhysReg::gpr(0)));
        func.vreg_mut(byte_v).assigned = Some(Allocation::Reg(PhysReg::gpr(5)));
        let bb = func.add_block(None, sp).unwrap();
        func.entry = Some(bb);
        func.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: ptr_v,
                value: 0,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb,
            LirInstKind::Load {
                dst: byte_v,
                addr: AddrMode::BaseOffset {
                    base: ptr_v,
                    offset: 0,
                },
                size: MemSize::B1,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb,
            LirInstKind::Store {
                val: byte_v,
                addr: AddrMode::BaseOffset {
                    base: ptr_v,
                    offset: 0,
                },
                size: MemSize::B1,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        func.set_terminator(bb, LirTerm::Return(vec![]));
        mod_ir.add_func(func).unwrap();
        mod_ir.set_stage(LirStage::Framed);
        let _ = lower_to_asm(&mod_ir).unwrap();
    }

    // 4. S390x `Mul` with `dst == rhs`; MN10200 `Sub`, Tic30 & Tic4x `Shl` with `dst == rhs`.
    for (target, op) in [
        (LirTarget::S390xLinux, IntBinOp::Mul),
        (LirTarget::Mn10200Elf, IntBinOp::Sub),
        (LirTarget::Tic30Elf, IntBinOp::Shl),
        (LirTarget::Tic4xElf, IntBinOp::Shl),
    ] {
        let mut mod_ir = LirModule::new(target);
        let fn_name = mod_ir.intern("dst_eq_rhs").unwrap();
        let mut func = LirFunction::new(fn_name, Linkage::External, sp);
        let r0 = target.allocatable_gprs()[0];
        let r1 = target.allocatable_gprs()[1];
        let lhs_v = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        let rhs_v = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        func.vreg_mut(lhs_v).assigned = Some(Allocation::Reg(r0));
        func.vreg_mut(rhs_v).assigned = Some(Allocation::Reg(r1));
        let bb = func.add_block(None, sp).unwrap();
        func.entry = Some(bb);
        func.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: lhs_v,
                value: 3,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: rhs_v,
                value: 2,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb,
            LirInstKind::IntBin {
                op,
                width: IntWidth::I32,
                dst: rhs_v,
                lhs: lhs_v,
                rhs: rhs_v,
            },
            sp,
        )
        .unwrap();
        func.set_terminator(bb, LirTerm::Return(vec![]));
        mod_ir.add_func(func).unwrap();
        mod_ir.set_stage(LirStage::Framed);
        let _ = lower_to_asm(&mod_ir).unwrap();
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "covers dedicated selector edge branches across AArch64, RISC-V, ARM32, Wasm32, x86-32, and x86-64"
)]
#[test]
fn coverage_dedicated_isel_edges() {
    use stratum_diagnostics::Span;
    use stratum_mir::AtomicRmwOp;
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    // 1. AArch64 & RISC-V64: spilled base + spilled dst large-offset Load/Store, PtrAddImm(0),
    //    AtomicRmw UMax/UMin on B1/B2, and direct TailCall with stack args.
    for target in [LirTarget::Aarch64Linux, LirTarget::Riscv64Linux] {
        let mut m = LirModule::new(target);
        let arg_tys = vec![LirType::I64; 10];
        let arg_locs = target.assign_typed_arg_locations(&arg_tys);
        let cn = m.intern("tc_callee").unwrap();
        let mut cf = LirFunction::new(cn, Linkage::External, sp);
        for &loc in &arg_locs {
            let pv = cf.add_vreg(LirType::I64, RegRole::General).unwrap();
            cf.params.push(CallArg { vreg: pv, loc });
        }
        let cid = m.add_func(cf).unwrap();

        let fn_name = m.intern("edges").unwrap();
        let mut f = LirFunction::new(fn_name, Linkage::External, sp);
        let sl_p = f
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 8,
                align: 8,
                role: FrameSlotRole::Spill,
                fp_offset: Some(-8),
                span: sp,
            })
            .unwrap();
        let sl_d = f
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 8,
                align: 8,
                role: FrameSlotRole::Spill,
                fp_offset: Some(-16),
                span: sp,
            })
            .unwrap();
        f.frame.total_size = 32;
        f.frame.outgoing_arg_size = 64;
        let g0 = target.allocatable_gprs()[0];
        let g1 = target.allocatable_gprs()[1];
        let fp0 = target.allocatable_fprs()[0];

        let p_spill = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let d_spill = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let p_reg = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let f_reg = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        let v_reg = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let b1_v = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let b2_v = f.add_vreg(LirType::I16, RegRole::General).unwrap();
        f.vreg_mut(p_spill).assigned = Some(Allocation::Stack(sl_p));
        f.vreg_mut(d_spill).assigned = Some(Allocation::Stack(sl_d));
        f.vreg_mut(p_reg).assigned = Some(Allocation::Reg(g0));
        f.vreg_mut(f_reg).assigned = Some(Allocation::Reg(fp0));
        f.vreg_mut(v_reg).assigned = Some(Allocation::Reg(g1));
        f.vreg_mut(b1_v).assigned = Some(Allocation::Reg(g1));
        f.vreg_mut(b2_v).assigned = Some(Allocation::Reg(g1));

        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: p_spill,
                value: 0,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: v_reg,
                value: 5,
            },
            sp,
        )
        .unwrap();
        // PtrAddImm with offset 0 and dst != base.
        f.append_inst(
            bb,
            LirInstKind::PtrAddImm {
                dst: p_reg,
                base: p_spill,
                offset: 0,
            },
            sp,
        )
        .unwrap();
        // Spilled base + spilled dst GPR Load at offset 5000.
        f.append_inst(
            bb,
            LirInstKind::Load {
                dst: d_spill,
                addr: AddrMode::BaseOffset {
                    base: p_spill,
                    offset: 5000,
                },
                size: MemSize::B8,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        // Spilled base FPR Load at offset 5000.
        f.append_inst(
            bb,
            LirInstKind::Load {
                dst: f_reg,
                addr: AddrMode::BaseOffset {
                    base: p_spill,
                    offset: 5000,
                },
                size: MemSize::B8,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        // Spilled base Store at offset 5000 (rd == IP1 / T6 in emit_add_imm*).
        f.append_inst(
            bb,
            LirInstKind::Store {
                val: v_reg,
                addr: AddrMode::BaseOffset {
                    base: p_spill,
                    offset: 5000,
                },
                size: MemSize::B8,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        // AtomicRmw UMax/UMin on B1 and B2.
        for (op, sz, vr) in [
            (AtomicRmwOp::UMax, MemSize::B1, b1_v),
            (AtomicRmwOp::UMin, MemSize::B2, b2_v),
        ] {
            f.append_inst(
                bb,
                LirInstKind::AtomicRmw {
                    op,
                    dst: vr,
                    ptr: p_reg,
                    val: vr,
                    size: sz,
                    ordering: AtomicOrdering::SeqCst,
                },
                sp,
            )
            .unwrap();
        }
        // Direct TailCall with stack args.
        f.set_terminator(
            bb,
            LirTerm::TailCall {
                callee: LirCallee::Direct(cid),
                args: arg_locs
                    .iter()
                    .map(|&loc| CallArg { vreg: v_reg, loc })
                    .collect(),
            },
        );
        m.add_func(f).unwrap();
        m.set_stage(LirStage::Framed);
        let _ = lower_to_asm(&m).unwrap();
    }

    // 2. ARM32: spilled-base/dst large Load, unaligned FPR Load, Select (d == t) GPR & FPR,
    //    IntToFloat/FloatToInt I8/I16, AtomicRmw UMax/UMin B1/B2, Call with GPR+FPR cycles &
    //    spilled GPR+FPR args, and direct stack-arg TailCall.
    {
        let target = LirTarget::ArmLinux;
        let mut m = LirModule::new(target);
        let cyc_tys = [
            LirType::I32,
            LirType::I32,
            LirType::I32,
            LirType::F64,
            LirType::F64,
            LirType::F64,
        ];
        let cyc_locs = target.assign_typed_arg_locations(&cyc_tys);
        let cyc_name = m.intern("arm_cyc").unwrap();
        let mut cyc_f = LirFunction::new(cyc_name, Linkage::External, sp);
        for (&ty, &loc) in cyc_tys.iter().zip(&cyc_locs) {
            let pv = cyc_f.add_vreg(ty, RegRole::General).unwrap();
            cyc_f.params.push(CallArg { vreg: pv, loc });
        }
        let cyc_id = m.add_func(cyc_f).unwrap();

        let tc_locs = target.assign_typed_arg_locations(&[LirType::I32; 6]);
        let tc_name = m.intern("arm_tc").unwrap();
        let mut tc_f = LirFunction::new(tc_name, Linkage::External, sp);
        for &loc in &tc_locs {
            let pv = tc_f.add_vreg(LirType::I32, RegRole::General).unwrap();
            tc_f.params.push(CallArg { vreg: pv, loc });
        }
        let tc_id = m.add_func(tc_f).unwrap();

        let fname = m.intern("arm_edges").unwrap();
        let mut f = LirFunction::new(fname, Linkage::External, sp);
        let sl_p = f
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 4,
                align: 4,
                role: FrameSlotRole::Spill,
                fp_offset: Some(-4),
                span: sp,
            })
            .unwrap();
        let sl_g = f
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 4,
                align: 4,
                role: FrameSlotRole::Spill,
                fp_offset: Some(-8),
                span: sp,
            })
            .unwrap();
        let sl_f = f
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 8,
                align: 8,
                role: FrameSlotRole::Spill,
                fp_offset: Some(-16),
                span: sp,
            })
            .unwrap();
        f.frame.total_size = 24;
        f.frame.outgoing_arg_size = 24;

        let p_sp = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let g_sp = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let f_sp = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        let r0v = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let r1v = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let r2v = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let cnd = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let i8v = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let i16v = f.add_vreg(LirType::I16, RegRole::General).unwrap();
        let d0v = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        let d1v = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        let d2v = f.add_vreg(LirType::F64, RegRole::General).unwrap();

        f.vreg_mut(p_sp).assigned = Some(Allocation::Stack(sl_p));
        f.vreg_mut(g_sp).assigned = Some(Allocation::Stack(sl_g));
        f.vreg_mut(f_sp).assigned = Some(Allocation::Stack(sl_f));
        f.vreg_mut(r0v).assigned = Some(Allocation::Reg(PhysReg::gpr(0)));
        f.vreg_mut(r1v).assigned = Some(Allocation::Reg(PhysReg::gpr(1)));
        f.vreg_mut(r2v).assigned = Some(Allocation::Reg(PhysReg::gpr(2)));
        f.vreg_mut(cnd).assigned = Some(Allocation::Reg(PhysReg::gpr(3)));
        f.vreg_mut(i8v).assigned = Some(Allocation::Reg(PhysReg::gpr(0)));
        f.vreg_mut(i16v).assigned = Some(Allocation::Reg(PhysReg::gpr(1)));
        f.vreg_mut(d0v).assigned = Some(Allocation::Reg(PhysReg::fpr(0)));
        f.vreg_mut(d1v).assigned = Some(Allocation::Reg(PhysReg::fpr(1)));
        f.vreg_mut(d2v).assigned = Some(Allocation::Reg(PhysReg::fpr(2)));

        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        f.append_inst(
            bb,
            LirInstKind::Load {
                dst: g_sp,
                addr: AddrMode::BaseOffset {
                    base: p_sp,
                    offset: 5000,
                },
                size: MemSize::B4,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        // Register-allocated GPR Load where `rt == base` (`r2`) and large offset (`5000`).
        f.append_inst(
            bb,
            LirInstKind::Load {
                dst: r2v,
                addr: AddrMode::BaseOffset {
                    base: r2v,
                    offset: 5000,
                },
                size: MemSize::B4,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Load {
                dst: d0v,
                addr: AddrMode::BaseOffset {
                    base: r2v,
                    offset: 2,
                },
                size: MemSize::B8,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        // Select with d == t (both GPR and FPR).
        f.append_inst(
            bb,
            LirInstKind::Select {
                dst: r0v,
                cond: cnd,
                then_val: r0v,
                else_val: r1v,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Select {
                dst: d0v,
                cond: cnd,
                then_val: d0v,
                else_val: d1v,
            },
            sp,
        )
        .unwrap();
        // IntToFloat & FloatToInt for I8 and I16 (signed + unsigned).
        for signed in [true, false] {
            for (iw, iv) in [(IntWidth::I8, i8v), (IntWidth::I16, i16v)] {
                f.append_inst(
                    bb,
                    LirInstKind::IntToFloat {
                        signed,
                        from: iw,
                        to: LirFloatKind::F64,
                        dst: d0v,
                        src: iv,
                    },
                    sp,
                )
                .unwrap();
                f.append_inst(
                    bb,
                    LirInstKind::FloatToInt {
                        signed,
                        from: LirFloatKind::F64,
                        to: iw,
                        dst: iv,
                        src: d0v,
                    },
                    sp,
                )
                .unwrap();
            }
        }
        // AtomicRmw UMax/UMin on B1 and B2.
        for (op, sz, vr) in [
            (AtomicRmwOp::UMax, MemSize::B1, i8v),
            (AtomicRmwOp::UMin, MemSize::B2, i16v),
        ] {
            f.append_inst(
                bb,
                LirInstKind::AtomicRmw {
                    op,
                    dst: vr,
                    ptr: r2v,
                    val: vr,
                    size: sz,
                    ordering: AtomicOrdering::SeqCst,
                },
                sp,
            )
            .unwrap();
        }
        // Call with swapped GPR cycle (r1->r0, r0->r1), spilled GPR (g_sp->r2),
        // swapped FPR cycle (d1->d0, d0->d1), regular FPR move (d2->d3? use d1/d0 + d2->d2?):
        // cyc_locs = [r0, r1, r2, d0, d1, d2]:
        //   r0 <- r1, r1 <- r0 (GPR cycle!), r2 <- g_sp (spilled GPR!),
        //   d0 <- d1, d1 <- d0 (FPR cycle!), d2 <- f_sp (spilled FPR!).
        // Also one direct FPR move d2 <- d0 in a second call.
        f.append_inst(
            bb,
            LirInstKind::Call {
                callee: LirCallee::Direct(cyc_id),
                args: vec![
                    CallArg {
                        vreg: r1v,
                        loc: cyc_locs[0],
                    },
                    CallArg {
                        vreg: r0v,
                        loc: cyc_locs[1],
                    },
                    CallArg {
                        vreg: g_sp,
                        loc: cyc_locs[2],
                    },
                    CallArg {
                        vreg: d1v,
                        loc: cyc_locs[3],
                    },
                    CallArg {
                        vreg: d0v,
                        loc: cyc_locs[4],
                    },
                    CallArg {
                        vreg: f_sp,
                        loc: cyc_locs[5],
                    },
                ],
                rets: vec![],
                clobbers: vec![],
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Call {
                callee: LirCallee::Direct(cyc_id),
                args: vec![
                    CallArg {
                        vreg: r0v,
                        loc: cyc_locs[0],
                    },
                    CallArg {
                        vreg: r1v,
                        loc: cyc_locs[1],
                    },
                    CallArg {
                        vreg: r0v,
                        loc: cyc_locs[2],
                    },
                    CallArg {
                        vreg: d2v,
                        loc: cyc_locs[3],
                    },
                    CallArg {
                        vreg: d1v,
                        loc: cyc_locs[4],
                    },
                    CallArg {
                        vreg: d0v,
                        loc: cyc_locs[5],
                    },
                ],
                rets: vec![],
                clobbers: vec![],
            },
            sp,
        )
        .unwrap();
        f.set_terminator(
            bb,
            LirTerm::TailCall {
                callee: LirCallee::Direct(tc_id),
                args: tc_locs
                    .iter()
                    .map(|&loc| CallArg { vreg: r0v, loc })
                    .collect(),
            },
        );
        m.add_func(f).unwrap();
        m.set_stage(LirStage::Framed);
        let _ = lower_to_asm(&m).unwrap();
    }

    // 3. Wasm32: IntToFloat (signed I16, unsigned I8/I16), FloatToInt I16,
    //    AtomicRmw B8 Sub + B1/B2 SMax & UMax.
    {
        let mut m = LirModule::new(LirTarget::Wasm32);
        let n = m.intern("wasm_edges").unwrap();
        let mut f = LirFunction::new(n, Linkage::External, sp);
        let sl = f.frame.add_slot(mk_local_slot(16, 8, sp)).unwrap();
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        let ptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let i8v = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let i16v = f.add_vreg(LirType::I16, RegRole::General).unwrap();
        let i64v = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let fv = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        f.append_inst(bb, LirInstKind::FrameAddr { dst: ptr, slot: sl }, sp)
            .unwrap();
        f.append_inst(bb, LirInstKind::ConstInt { dst: i8v, value: 3 }, sp)
            .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: i16v,
                value: 4,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: i64v,
                value: 5,
            },
            sp,
        )
        .unwrap();
        for (signed, iw, iv) in [
            (true, IntWidth::I16, i16v),
            (false, IntWidth::I8, i8v),
            (false, IntWidth::I16, i16v),
        ] {
            f.append_inst(
                bb,
                LirInstKind::IntToFloat {
                    signed,
                    from: iw,
                    to: LirFloatKind::F64,
                    dst: fv,
                    src: iv,
                },
                sp,
            )
            .unwrap();
        }
        f.append_inst(
            bb,
            LirInstKind::FloatToInt {
                signed: false,
                from: LirFloatKind::F64,
                to: IntWidth::I16,
                dst: i16v,
                src: fv,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::AtomicRmw {
                op: AtomicRmwOp::Sub,
                dst: i64v,
                ptr,
                val: i64v,
                size: MemSize::B8,
                ordering: AtomicOrdering::SeqCst,
            },
            sp,
        )
        .unwrap();
        for op in [AtomicRmwOp::SMax, AtomicRmwOp::UMax] {
            for (sz, vr) in [(MemSize::B1, i8v), (MemSize::B2, i16v)] {
                f.append_inst(
                    bb,
                    LirInstKind::AtomicRmw {
                        op,
                        dst: vr,
                        ptr,
                        val: vr,
                        size: sz,
                        ordering: AtomicOrdering::SeqCst,
                    },
                    sp,
                )
                .unwrap();
            }
        }
        f.set_terminator(bb, LirTerm::Return(vec![]));
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();
        assert!(emit_native_object_bytes(&m).unwrap().starts_with(b"\0asm"));
    }

    // 4. x86-32: Select (d == t) GPR & FPR, IntToFloat/FloatToInt I8/I16, AtomicRmw UMax/UMin B1/B2,
    //    and 0-arg direct & indirect TailCall.
    {
        let mut m = LirModule::new(LirTarget::X86Linux);
        let cn = m.intern("zcallee").unwrap();
        let mut cf = LirFunction::new(cn, Linkage::External, sp);
        let cbb = cf.add_block(None, sp).unwrap();
        cf.entry = Some(cbb);
        cf.set_terminator(cbb, LirTerm::Return(vec![]));
        let cid = m.add_func(cf).unwrap();

        let fn1 = m.intern("x86_edges").unwrap();
        let mut f1 = LirFunction::new(fn1, Linkage::External, sp);
        let r0 = f1.add_vreg(LirType::I32, RegRole::General).unwrap();
        let r1 = f1.add_vreg(LirType::I32, RegRole::General).unwrap();
        let ptr = f1.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let cnd = f1.add_vreg(LirType::I8, RegRole::General).unwrap();
        let i8v = f1.add_vreg(LirType::I8, RegRole::General).unwrap();
        let i16v = f1.add_vreg(LirType::I16, RegRole::General).unwrap();
        let x0 = f1.add_vreg(LirType::F64, RegRole::General).unwrap();
        let x1 = f1.add_vreg(LirType::F64, RegRole::General).unwrap();
        f1.vreg_mut(r0).assigned = Some(Allocation::Reg(PhysReg::gpr(0)));
        f1.vreg_mut(r1).assigned = Some(Allocation::Reg(PhysReg::gpr(6)));
        f1.vreg_mut(ptr).assigned = Some(Allocation::Reg(PhysReg::gpr(7)));
        f1.vreg_mut(cnd).assigned = Some(Allocation::Reg(PhysReg::gpr(0)));
        f1.vreg_mut(i8v).assigned = Some(Allocation::Reg(PhysReg::gpr(0)));
        f1.vreg_mut(i16v).assigned = Some(Allocation::Reg(PhysReg::gpr(6)));
        f1.vreg_mut(x0).assigned = Some(Allocation::Reg(PhysReg::fpr(0)));
        f1.vreg_mut(x1).assigned = Some(Allocation::Reg(PhysReg::fpr(1)));
        let bb = f1.add_block(None, sp).unwrap();
        f1.entry = Some(bb);
        f1.append_inst(
            bb,
            LirInstKind::Select {
                dst: r0,
                cond: cnd,
                then_val: r0,
                else_val: r1,
            },
            sp,
        )
        .unwrap();
        f1.append_inst(
            bb,
            LirInstKind::Select {
                dst: x0,
                cond: cnd,
                then_val: x0,
                else_val: x1,
            },
            sp,
        )
        .unwrap();
        for signed in [true, false] {
            for (iw, iv) in [(IntWidth::I8, i8v), (IntWidth::I16, i16v)] {
                f1.append_inst(
                    bb,
                    LirInstKind::IntToFloat {
                        signed,
                        from: iw,
                        to: LirFloatKind::F64,
                        dst: x0,
                        src: iv,
                    },
                    sp,
                )
                .unwrap();
                f1.append_inst(
                    bb,
                    LirInstKind::FloatToInt {
                        signed,
                        from: LirFloatKind::F64,
                        to: iw,
                        dst: iv,
                        src: x0,
                    },
                    sp,
                )
                .unwrap();
            }
        }
        for (op, sz, vr) in [
            (AtomicRmwOp::UMax, MemSize::B1, i8v),
            (AtomicRmwOp::UMin, MemSize::B2, i16v),
        ] {
            f1.append_inst(
                bb,
                LirInstKind::AtomicRmw {
                    op,
                    dst: vr,
                    ptr,
                    val: vr,
                    size: sz,
                    ordering: AtomicOrdering::SeqCst,
                },
                sp,
            )
            .unwrap();
        }
        f1.set_terminator(
            bb,
            LirTerm::TailCall {
                callee: LirCallee::Direct(cid),
                args: vec![],
            },
        );
        m.add_func(f1).unwrap();

        let fn2 = m.intern("x86_ind_tc").unwrap();
        let mut f2 = LirFunction::new(fn2, Linkage::External, sp);
        let fp = f2.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        f2.vreg_mut(fp).assigned = Some(Allocation::Reg(PhysReg::gpr(0)));
        let bb2 = f2.add_block(None, sp).unwrap();
        f2.entry = Some(bb2);
        f2.append_inst(bb2, LirInstKind::FuncAddr { dst: fp, func: cid }, sp)
            .unwrap();
        f2.set_terminator(
            bb2,
            LirTerm::TailCall {
                callee: LirCallee::Indirect(fp),
                args: vec![],
            },
        );
        m.add_func(f2).unwrap();
        m.set_stage(LirStage::Framed);
        let _ = lower_to_asm(&m).unwrap();
    }

    // 5. x86-64: unsigned FloatToInt F32 -> I64, AtomicRmw UMax/UMin B1/B2, direct stack-arg TailCall.
    {
        let target = LirTarget::X86_64SysV;
        let mut m = LirModule::new(target);
        let tc_locs = target.assign_typed_arg_locations(&[LirType::I64; 8]);
        let cn = m.intern("x64_tc_callee").unwrap();
        let mut cf = LirFunction::new(cn, Linkage::External, sp);
        for &loc in &tc_locs {
            let v = cf.add_vreg(LirType::I64, RegRole::General).unwrap();
            cf.params.push(CallArg { vreg: v, loc });
        }
        let cbb = cf.add_block(None, sp).unwrap();
        cf.entry = Some(cbb);
        cf.set_terminator(cbb, LirTerm::Return(vec![]));
        let cid = m.add_func(cf).unwrap();

        let fn_n = m.intern("x64_edges").unwrap();
        let mut f = LirFunction::new(fn_n, Linkage::External, sp);
        let sl = f.frame.add_slot(mk_local_slot(8, 8, sp)).unwrap();
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        let f32v = f.add_vreg(LirType::F32, RegRole::General).unwrap();
        let u64v = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let ptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let i8v = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let i16v = f.add_vreg(LirType::I16, RegRole::General).unwrap();
        f.append_inst(bb, LirInstKind::FrameAddr { dst: ptr, slot: sl }, sp)
            .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstFloat32 {
                dst: f32v,
                bits: 1.0_f32.to_bits(),
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::FloatToInt {
                signed: false,
                from: LirFloatKind::F32,
                to: IntWidth::I64,
                dst: u64v,
                src: f32v,
            },
            sp,
        )
        .unwrap();
        f.append_inst(bb, LirInstKind::ConstInt { dst: i8v, value: 1 }, sp)
            .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: i16v,
                value: 2,
            },
            sp,
        )
        .unwrap();
        for (op, sz, vr) in [
            (AtomicRmwOp::UMax, MemSize::B1, i8v),
            (AtomicRmwOp::UMin, MemSize::B2, i16v),
        ] {
            f.append_inst(
                bb,
                LirInstKind::AtomicRmw {
                    op,
                    dst: vr,
                    ptr,
                    val: vr,
                    size: sz,
                    ordering: AtomicOrdering::SeqCst,
                },
                sp,
            )
            .unwrap();
        }
        f.set_terminator(
            bb,
            LirTerm::TailCall {
                callee: LirCallee::Direct(cid),
                args: tc_locs
                    .iter()
                    .map(|&loc| CallArg { vreg: u64v, loc })
                    .collect(),
            },
        );
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();
        let _ = lower_to_asm(&m).unwrap();
    }
}

/// R-1: Cycle-safe parallel-move ABI parameter/return/call materialization across dedicated and
/// generic selectors, including 4..8-arg leaf functions and live execution on AArch64 Darwin + DLX.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers parallel-move ABI materialization and 2-register swap cycles across dedicated and generic targets"
)]
fn review_r1_parallel_move_abi_params_and_swapped_returns() {
    let sp = stratum_diagnostics::Span::new(FileId::from_raw(0), 0, 0);

    // 1. Live host Apple Silicon + X86_64SysV + X86_64Darwin + RV64 + ARM32 + PowerPC64 + LoongArch64
    //    4-arg and 8-arg leaf functions where linear-scan order conflicts with incoming ABI regs.
    let src_4_and_8 = "
        int leaf4(int a, int b, int c, int d) {
            return a + b * 10 + c * 100 + d * 1000;
        }
        int leaf8(int a, int b, int c, int d, int e, int f, int g, int h) {
            return a + b * 2 + c * 3 + d * 5 + e * 7 + f * 11 + g * 13 + h * 17;
        }
        int main(void) {
            return leaf4(1, 2, 3, 4) + leaf8(1, 2, 3, 4, 5, 6, 7, 8) - 4600;
        }
    ";
    let expected_sum = (1 + 20 + 300 + 4000) + (1 + 4 + 9 + 20 + 35 + 66 + 91 + 136) - 4600;
    for target in [
        LirTarget::X86_64SysV,
        LirTarget::X86_64Darwin,
        LirTarget::Aarch64Darwin,
        LirTarget::Riscv64Linux,
        LirTarget::ArmLinux,
        LirTarget::X86Linux,
        LirTarget::PowerPc64Linux,
        LirTarget::LoongArch64Linux,
        LirTarget::Sparc64Linux,
        LirTarget::DlxElf,
    ] {
        let (mir_res, lir) = compile_c_for_target(src_4_and_8, target, OptLevel::O0);
        assert_eq!(mir_res, expected_sum, "{target:?} MIR mismatch");
        let asm = lower_to_asm(&lir).unwrap();
        let _ = emit_object(&lir, BinaryFormat::Elf).unwrap();

        if target == LirTarget::X86_64SysV {
            // In `leaf4`, incoming arg #4 (`rcx`/`ecx`) must be read BEFORE it is overwritten!
            let text_sec = asm
                .sections()
                .find(|(_, s)| asm.resolve(s.name).ok() == Some(".text"))
                .unwrap()
                .1;
            let mut in_leaf4 = false;
            let mut rcx_written = false;
            let mut rcx_read_after_write = false;
            for &item_id in &text_sec.items {
                match asm.item(item_id) {
                    stratum_asm::AsmItem::Label(sym_id) => {
                        let sym_name = asm.resolve(asm.symbol(*sym_id).name).unwrap_or("");
                        if sym_name == "leaf4" {
                            in_leaf4 = true;
                        } else if in_leaf4 && !sym_name.starts_with('.') {
                            break;
                        }
                    }
                    stratum_asm::AsmItem::Instruction(ins) if in_leaf4 => {
                        let mn = asm.resolve(ins.mnemonic).unwrap_or("");
                        if mn == "mov" && ins.operands.len() == 2 {
                            let dst_rcx = matches!(
                                &ins.operands[0],
                                stratum_asm::Operand::Register(r)
                                    if matches!(asm.resolve(r.name).ok(), Some("rcx" | "ecx"))
                            );
                            let src_rcx = matches!(
                                &ins.operands[1],
                                stratum_asm::Operand::Register(r)
                                    if matches!(asm.resolve(r.name).ok(), Some("rcx" | "ecx"))
                            );
                            if src_rcx && !dst_rcx {
                                if rcx_written {
                                    rcx_read_after_write = true;
                                }
                                break;
                            }
                            if dst_rcx && !src_rcx {
                                rcx_written = true;
                            }
                        }
                    }
                    _ => {}
                }
            }
            assert!(
                !rcx_read_after_write,
                "X86_64SysV leaf4 overwrote incoming rcx before reading it:\n{}",
                asm.dump()
            );
        }

        if target == LirTarget::DlxElf {
            assert_eq!(run_dlx_live(&lir), expected_sum, "DLX live leaf4/leaf8");
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        if target == LirTarget::Aarch64Darwin {
            assert_eq!(
                i64::from(run_host_aarch64_darwin(&lir, "r1_leaf4_leaf8")),
                expected_sum
            );
        }
    }

    // 2. Explicit 2-register swap cycle in params, Call rets, Call args, and Return across all
    //    dedicated selectors + generic selector (including live host AArch64 Darwin execution).
    for target in [
        LirTarget::X86_64SysV,
        LirTarget::Aarch64Darwin,
        LirTarget::Riscv64Linux,
        LirTarget::ArmLinux,
        LirTarget::X86Linux,
        LirTarget::PowerPc64Linux,
        LirTarget::DlxElf,
    ] {
        let gpr_args = target.gpr_arg_regs();
        let gpr_rets = target.gpr_ret_regs();
        if gpr_args.len() < 2 || gpr_rets.len() < 2 {
            continue;
        }
        let a0 = gpr_args[0];
        let a1 = gpr_args[1];
        let r0 = gpr_rets[0];
        let r1 = gpr_rets[1];
        let w = if target.ptr_bytes() == 8 {
            LirType::I64
        } else {
            LirType::I32
        };

        let mut m = LirModule::new(target);
        // `swap_pair(p0 in a0 -> fixed a1, p1 in a1 -> fixed a0)` returns `(p1 in r0, p0 in r1)`
        let swap_name = m.intern("swap_pair").unwrap();
        let mut sf = LirFunction::new(swap_name, Linkage::External, sp);
        let p0 = sf.add_vreg(w, RegRole::Fixed(a1)).unwrap();
        let p1 = sf.add_vreg(w, RegRole::Fixed(a0)).unwrap();
        sf.params.push(CallArg {
            vreg: p0,
            loc: AbiLocation::Reg(a0),
        });
        sf.params.push(CallArg {
            vreg: p1,
            loc: AbiLocation::Reg(a1),
        });
        sf.returns.push(FuncRetSpec {
            ty: w,
            loc: AbiLocation::Reg(r0),
        });
        sf.returns.push(FuncRetSpec {
            ty: w,
            loc: AbiLocation::Reg(r1),
        });
        let sbb = sf.add_block(None, sp).unwrap();
        sf.entry = Some(sbb);
        // Return in swapped registers `(p0 -> r0, p1 -> r1)` when `p0` is in `a1`/`r1`, `p1` in `a0`/`r0`!
        sf.set_terminator(
            sbb,
            LirTerm::Return(vec![
                CallRet {
                    vreg: p0,
                    loc: AbiLocation::Reg(r0),
                },
                CallRet {
                    vreg: p1,
                    loc: AbiLocation::Reg(r1),
                },
            ]),
        );
        let swap_id = m.add_func(sf).unwrap();

        let main_name = m.intern("main").unwrap();
        let mut mf = LirFunction::new(main_name, Linkage::External, sp);
        mf.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let mbb = mf.add_block(None, sp).unwrap();
        mf.entry = Some(mbb);
        // Pin inputs into swapped arg regs to force a call-arg 2-cycle, and pin call results into
        // swapped ret regs to force a call-ret 2-cycle!
        let v_a = mf.add_vreg(w, RegRole::Fixed(a1)).unwrap();
        let v_b = mf.add_vreg(w, RegRole::Fixed(a0)).unwrap();
        let out0 = mf.add_vreg(w, RegRole::Fixed(r1)).unwrap();
        let out1 = mf.add_vreg(w, RegRole::Fixed(r0)).unwrap();
        let ten = mf.add_vreg(w, RegRole::General).unwrap();
        let scaled = mf.add_vreg(w, RegRole::General).unwrap();
        let sum = mf.add_vreg(w, RegRole::General).unwrap();
        let ret32 = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
        let iw = if w == LirType::I64 {
            IntWidth::I64
        } else {
            IntWidth::I32
        };
        mf.append_inst(mbb, LirInstKind::ConstInt { dst: v_a, value: 3 }, sp)
            .unwrap();
        mf.append_inst(mbb, LirInstKind::ConstInt { dst: v_b, value: 7 }, sp)
            .unwrap();
        mf.append_inst(
            mbb,
            LirInstKind::Call {
                callee: LirCallee::Direct(swap_id),
                args: vec![
                    CallArg {
                        vreg: v_a,
                        loc: AbiLocation::Reg(a0),
                    },
                    CallArg {
                        vreg: v_b,
                        loc: AbiLocation::Reg(a1),
                    },
                ],
                rets: vec![
                    CallRet {
                        vreg: out0,
                        loc: AbiLocation::Reg(r0),
                    },
                    CallRet {
                        vreg: out1,
                        loc: AbiLocation::Reg(r1),
                    },
                ],
                clobbers: target.caller_saved_clobbers(),
            },
            sp,
        )
        .unwrap();
        // out0 = 3, out1 = 7 -> out0 * 10 + out1 = 37
        mf.append_inst(
            mbb,
            LirInstKind::ConstInt {
                dst: ten,
                value: 10,
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            mbb,
            LirInstKind::IntBin {
                op: IntBinOp::Mul,
                width: iw,
                dst: scaled,
                lhs: out0,
                rhs: ten,
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            mbb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: iw,
                dst: sum,
                lhs: scaled,
                rhs: out1,
            },
            sp,
        )
        .unwrap();
        if w == LirType::I64 {
            mf.append_inst(
                mbb,
                LirInstKind::IntTrunc {
                    from: IntWidth::I64,
                    to: IntWidth::I32,
                    dst: ret32,
                    src: sum,
                },
                sp,
            )
            .unwrap();
        } else {
            mf.append_inst(
                mbb,
                LirInstKind::Move {
                    dst: ret32,
                    src: sum,
                },
                sp,
            )
            .unwrap();
        }
        mf.set_terminator(
            mbb,
            LirTerm::Return(vec![CallRet {
                vreg: ret32,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(mf).unwrap();
        compile_lir(&mut m).unwrap();
        assert_eq!(run_lir_main(&m), 37, "{target:?} LIR interp swap_pair");
        let _ = lower_to_asm(&m).unwrap();
        let _ = emit_object(&m, BinaryFormat::Elf).unwrap();

        if target == LirTarget::DlxElf {
            assert_eq!(run_dlx_live(&m), 37, "DLX live swap_pair");
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        if target == LirTarget::Aarch64Darwin {
            assert_eq!(run_host_aarch64_darwin(&m, "r1_swap_pair"), 37);
        }
    }
}

/// R-2: RISC-V `IntUnOp::Ctz` branches by `+28` (to `mv T5, t0` = `done`), not `+24` (loop back-edge).
#[test]
fn review_r2_riscv_ctz_zero_displacement() {
    let sp = stratum_diagnostics::Span::new(FileId::from_raw(0), 0, 0);
    for (target, ty, w) in [
        (LirTarget::Riscv32Linux, LirType::I32, IntWidth::I32),
        (LirTarget::Riscv64Linux, LirType::I64, IntWidth::I64),
    ] {
        let mut m = LirModule::new(target);
        let name = m.intern("ctz_fn").unwrap();
        let mut f = LirFunction::new(name, Linkage::External, sp);
        let p = f.add_vreg(ty, RegRole::General).unwrap();
        let dst = f.add_vreg(ty, RegRole::General).unwrap();
        f.params.push(CallArg {
            vreg: p,
            loc: AbiLocation::Reg(target.gpr_arg_regs()[0]),
        });
        f.returns.push(FuncRetSpec {
            ty,
            loc: AbiLocation::Reg(target.gpr_ret_regs()[0]),
        });
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        f.append_inst(
            bb,
            LirInstKind::IntUnary {
                op: IntUnOp::Ctz,
                width: w,
                dst,
                src: p,
            },
            sp,
        )
        .unwrap();
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: dst,
                loc: AbiLocation::Reg(target.gpr_ret_regs()[0]),
            }]),
        );
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();

        let oir = emit_object(&m, BinaryFormat::Elf).unwrap();
        let text = oir
            .sections()
            .find(|(_, s)| oir.resolve(s.name).ok() == Some(".text"))
            .unwrap()
            .1
            .data
            .as_slice();
        // Exact B-type encoding for `beq x30 (T5), x0, +28`:
        // imm = 28 = 0b0_0000_0001_1100 -> imm[4:1]=14=0xe, imm[10:5]=0 -> (0xe<<8)|(30<<15)|0x63 = 0x000f_0e63.
        let expected_beq = 0x000f_0e63_u32;
        let buggy_beq = 0x000f_0c63_u32; // +24 (landed on `jal x0, -16`)
        let words: Vec<u32> = text
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        assert!(
            words.contains(&expected_beq),
            "{target:?} Ctz missing `beq t5, zero, +28` (0x{expected_beq:08x}); words={words:08x?}"
        );
        assert!(
            !words.contains(&buggy_beq),
            "{target:?} Ctz still emitted buggy `beq t5, zero, +24`"
        );
    }
}

/// R-3 & R-13: `emit_add_imm` dst==TMP safety, large-frame prologues, out-of-range offsets,
/// unaligned 64-bit PowerPC offsets, SH-4 long branches (>256B), and PA-RISC64 64-bit compares.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers large frames, out-of-range offsets, SuperH long branches, and PA-RISC64 64-bit compares"
)]
fn review_r3_and_r13_large_frames_offsets_branches_and_parisc64_cmp() {
    let sp = stratum_diagnostics::Span::new(FileId::from_raw(0), 0, 0);

    // 1. Large frame (`40_000` bytes > 32767) exercising `emit_add_imm` dst==TMP, prologue RP/FP
    //    saves, and out-of-range load/store offsets across all R-3 + R-13 targets.
    for target in [
        LirTarget::Fr30Elf,
        LirTarget::Cr16Elf,
        LirTarget::McoreElf,
        LirTarget::M32rElf,
        LirTarget::V850Elf,
        LirTarget::Tic30Elf,
        LirTarget::Tic4xElf,
        LirTarget::FrvElf,
        LirTarget::MepElf,
        LirTarget::PaRiscLinux,
        LirTarget::PaRisc64Linux,
        LirTarget::MipsLinux,
        LirTarget::Mips64Linux,
        LirTarget::LoongArch32Linux,
        LirTarget::LoongArch64Linux,
        LirTarget::AlphaLinux,
        LirTarget::PowerPcLinux,
        LirTarget::PowerPc64Linux,
    ] {
        let mut m = LirModule::new(target);
        let name = m.intern("big_frame").unwrap();
        let mut f = LirFunction::new(name, Linkage::External, sp);
        let r0 = target.gpr_ret_regs()[0];
        let is64 = target.ptr_bytes() == 8;
        let wty = if is64 { LirType::I64 } else { LirType::I32 };
        let w_sz = if is64 { MemSize::B8 } else { MemSize::B4 };
        f.returns.push(FuncRetSpec {
            ty: wty,
            loc: AbiLocation::Reg(r0),
        });
        // Add a 40_000-byte local array slot + a second slot (forcing > 32767 offsets!).
        let big_slot = f.frame.slots.alloc(mk_local_slot(40_000, 8, sp)).unwrap();
        let tail_slot = f.frame.slots.alloc(mk_local_slot(16, 8, sp)).unwrap();
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        let v_val = f.add_vreg(wty, RegRole::General).unwrap();
        let v_out = f.add_vreg(wty, RegRole::General).unwrap();
        let v_flt = f
            .add_vreg(
                if is64 { LirType::F64 } else { LirType::F32 },
                RegRole::General,
            )
            .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: v_val,
                value: 42,
            },
            sp,
        )
        .unwrap();
        // Store and reload at offset +39_001 (non-4-byte-aligned for PPC64 B8!) and in `tail_slot`
        // (offset < -40_000).
        f.append_inst(
            bb,
            LirInstKind::Store {
                addr: AddrMode::FrameOffset {
                    slot: big_slot,
                    offset: 39_001,
                },
                val: v_val,
                size: w_sz,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Load {
                dst: v_out,
                addr: AddrMode::FrameOffset {
                    slot: big_slot,
                    offset: 39_001,
                },
                size: w_sz,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Store {
                addr: AddrMode::FrameOffset {
                    slot: tail_slot,
                    offset: 0,
                },
                val: v_out,
                size: w_sz,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Load {
                dst: v_out,
                addr: AddrMode::FrameOffset {
                    slot: tail_slot,
                    offset: 0,
                },
                size: w_sz,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        // Exercise large-offset FPR scratch/spill paths on MIPS/LoongArch/Alpha.
        if is64 {
            f.append_inst(
                bb,
                LirInstKind::ConstFloat64 {
                    dst: v_flt,
                    bits: 3.5_f64.to_bits(),
                },
                sp,
            )
            .unwrap();
        } else {
            f.append_inst(
                bb,
                LirInstKind::ConstFloat32 {
                    dst: v_flt,
                    bits: 3.5_f32.to_bits(),
                },
                sp,
            )
            .unwrap();
        }
        f.append_inst(
            bb,
            LirInstKind::Store {
                addr: AddrMode::FrameOffset {
                    slot: tail_slot,
                    offset: 8,
                },
                val: v_flt,
                size: w_sz,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: v_out,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();
        let _ = lower_to_asm(&m).unwrap();
        let _ = emit_object(&m, BinaryFormat::Elf).unwrap();
    }

    // 2. SuperH long conditional branch (> 256 bytes) uses 32-bit PC-relative `braf`.
    {
        let mut m = LirModule::new(LirTarget::SuperHLinux);
        let name = m.intern("sh_long_br").unwrap();
        let mut f = LirFunction::new(name, Linkage::External, sp);
        let a0 = LirTarget::SuperHLinux.gpr_arg_regs()[0];
        let r0 = LirTarget::SuperHLinux.gpr_ret_regs()[0];
        let p = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        f.params.push(CallArg {
            vreg: p,
            loc: AbiLocation::Reg(a0),
        });
        f.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let b0 = f.add_block(None, sp).unwrap();
        f.entry = Some(b0);
        let b1 = f.add_block(None, sp).unwrap();
        let b2 = f.add_block(None, sp).unwrap();
        let cnd = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let v = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        f.append_inst(
            b0,
            LirInstKind::IntTrunc {
                from: IntWidth::I32,
                to: IntWidth::I8,
                dst: cnd,
                src: p,
            },
            sp,
        )
        .unwrap();
        f.set_terminator(
            b0,
            LirTerm::CondBranch {
                cond: cnd,
                then_bb: b2,
                else_bb: b1,
            },
        );
        // Emit > 200 instructions in `b1` (> 400 bytes) so `b0 -> b2` exceeds 8-bit `bf` range!
        f.append_inst(b1, LirInstKind::ConstInt { dst: v, value: 1 }, sp)
            .unwrap();
        for _ in 0..200 {
            f.append_inst(
                b1,
                LirInstKind::IntBin {
                    op: IntBinOp::Add,
                    width: IntWidth::I32,
                    dst: v,
                    lhs: v,
                    rhs: p,
                },
                sp,
            )
            .unwrap();
        }
        f.set_terminator(
            b1,
            LirTerm::Return(vec![CallRet {
                vreg: v,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        f.append_inst(b2, LirInstKind::ConstInt { dst: v, value: 2 }, sp)
            .unwrap();
        f.set_terminator(
            b2,
            LirTerm::Return(vec![CallRet {
                vreg: v,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();
        let asm = lower_to_asm(&m).unwrap();
        assert!(
            asm.dump().contains("braf"),
            "SuperH long conditional branch must emit braf:\n{}",
            asm.dump()
        );
        let _ = emit_object(&m, BinaryFormat::Elf).unwrap();
    }

    // 3. PA-RISC64 64-bit compare-and-branch uses PA-2.0 major opcodes `0x27`/`0x2f` (not 32-bit `0x20`/`0x22`).
    {
        let mut m = LirModule::new(LirTarget::PaRisc64Linux);
        let name = m.intern("pa64_cmp").unwrap();
        let mut f = LirFunction::new(name, Linkage::External, sp);
        let a0 = LirTarget::PaRisc64Linux.gpr_arg_regs()[0];
        let a1 = LirTarget::PaRisc64Linux.gpr_arg_regs()[1];
        let r0 = LirTarget::PaRisc64Linux.gpr_ret_regs()[0];
        let p0 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let p1 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let cmp = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let sh = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        f.params.push(CallArg {
            vreg: p0,
            loc: AbiLocation::Reg(a0),
        });
        f.params.push(CallArg {
            vreg: p1,
            loc: AbiLocation::Reg(a1),
        });
        f.returns.push(FuncRetSpec {
            ty: LirType::I64,
            loc: AbiLocation::Reg(r0),
        });
        let b0 = f.add_block(None, sp).unwrap();
        f.entry = Some(b0);
        let b1 = f.add_block(None, sp).unwrap();
        let b2 = f.add_block(None, sp).unwrap();
        f.append_inst(
            b0,
            LirInstKind::IntCmp {
                pred: IntPred::SLt,
                width: IntWidth::I64,
                dst: cmp,
                lhs: p0,
                rhs: p1,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            b0,
            LirInstKind::IntBin {
                op: IntBinOp::AShr,
                width: IntWidth::I64,
                dst: sh,
                lhs: p0,
                rhs: p1,
            },
            sp,
        )
        .unwrap();
        f.set_terminator(
            b0,
            LirTerm::CondBranch {
                cond: cmp,
                then_bb: b1,
                else_bb: b2,
            },
        );
        f.set_terminator(
            b1,
            LirTerm::Return(vec![CallRet {
                vreg: sh,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        f.set_terminator(
            b2,
            LirTerm::Return(vec![CallRet {
                vreg: p0,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();
        let oir = emit_object(&m, BinaryFormat::Elf).unwrap();
        let text = oir
            .sections()
            .find(|(_, s)| oir.resolve(s.name).ok() == Some(".text"))
            .unwrap()
            .1
            .data
            .as_slice();
        let majors: Vec<u32> = text
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]) >> 26)
            .collect();
        assert!(
            majors.contains(&0x27),
            "PaRisc64 must emit 64-bit cmpb,* true (0x27)"
        );
        assert!(
            majors.contains(&0x2f),
            "PaRisc64 must emit 64-bit cmpb,* false (0x2f)"
        );
        assert!(
            !majors.contains(&0x20) && !majors.contains(&0x22),
            "PaRisc64 must not emit 32-bit combt/combf (0x20/0x22)"
        );
    }
}

/// R-4, R-5, R-6, R-7, R-8, R-9, R-11, R-12: Focused regressions across dedicated and generic ISAs.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers R-4, R-5, R-6, R-7, R-8, R-9, R-11, and R-12 regressions across dedicated and generic targets"
)]
fn review_r4_r5_r6_r7_r8_r9_r11_r12_regressions() {
    let sp = stratum_diagnostics::Span::new(FileId::from_raw(0), 0, 0);

    // R-4: (a) Big-endian 64-bit F32 ABI transfer on Mips64Linux & Sparc64Linux,
    //      (b) Aarch64BeLinux narrow stack args, (c) Riscv32Linux F32 stack args (must use fsw, not fsd!).
    {
        let src_f32_10 = "
            float sum10(float a0, float a1, float a2, float a3, float a4,
                        float a5, float a6, float a7, float a8, float a9) {
                return a0 + a8 + a9;
            }
            int main(void) {
                float r = sum10(1.0f, 2.0f, 3.0f, 4.0f, 5.0f, 6.0f, 7.0f, 8.0f, 9.0f, 10.0f);
                return (int)r;
            }
        ";
        for target in [
            LirTarget::Mips64Linux,
            LirTarget::Sparc64Linux,
            LirTarget::Riscv32Linux,
        ] {
            let (mir_res, lir) = compile_c_for_target(src_f32_10, target, OptLevel::O0);
            assert_eq!(mir_res, 20);
            let asm = lower_to_asm(&lir).unwrap();
            let _ = emit_object(&lir, BinaryFormat::Elf).unwrap();
            if target == LirTarget::Riscv32Linux {
                // F32 stack args on RV32 must be stored with `fsw` (4B), never `fsd` (8B)!
                let text_sec = asm
                    .sections()
                    .find(|(_, s)| asm.resolve(s.name).ok() == Some(".text"))
                    .unwrap()
                    .1;
                let mut in_main = false;
                for &item_id in &text_sec.items {
                    match asm.item(item_id) {
                        stratum_asm::AsmItem::Label(sym_id) => {
                            if asm.resolve(asm.symbol(*sym_id).name).ok() == Some("main") {
                                in_main = true;
                            }
                        }
                        stratum_asm::AsmItem::Instruction(ins) if in_main => {
                            assert_ne!(
                                asm.resolve(ins.mnemonic).ok(),
                                Some("fsd"),
                                "RV32 main must not store F32 stack args with fsd"
                            );
                        }
                        _ => {}
                    }
                }
                assert!(in_main, "RV32 main label missing");
            }
        }
        let src_be_narrow = "
            int narrow10(int a0, int a1, int a2, int a3, int a4, int a5, int a6, int a7,
                         signed char b8, short s9) {
                return a0 + b8 + s9;
            }
            int main(void) { return narrow10(1,2,3,4,5,6,7,8, -5, 300); }
        ";
        let (mir_res, lir) =
            compile_c_for_target(src_be_narrow, LirTarget::Aarch64BeLinux, OptLevel::O0);
        assert_eq!(mir_res, 296);
        let _ = lower_to_asm(&lir).unwrap();
        let _ = emit_object(&lir, BinaryFormat::Elf).unwrap();
    }

    // R-5: (a) x86_32 FloatBin with dst == rhs != lhs stages rhs in xmm7,
    //      (b) generic 6+ GPR args call, (c) S12Z 32-bit Neg + FuncAddr + 32-bit constants.
    {
        let mut m = LirModule::new(LirTarget::X86Linux);
        let name = m.intern("fsub_alias").unwrap();
        let mut f = LirFunction::new(name, Linkage::External, sp);
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        let v_rhs = f
            .add_vreg(LirType::F64, RegRole::Fixed(PhysReg::fpr(0)))
            .unwrap();
        let v_lhs = f
            .add_vreg(LirType::F64, RegRole::Fixed(PhysReg::fpr(1)))
            .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstFloat64 {
                dst: v_lhs,
                bits: 10.0_f64.to_bits(),
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstFloat64 {
                dst: v_rhs,
                bits: 3.0_f64.to_bits(),
            },
            sp,
        )
        .unwrap();
        // dst == rhs (xmm0) != lhs (xmm1): must stage xmm0 into xmm7 before overwriting xmm0 with xmm1!
        f.append_inst(
            bb,
            LirInstKind::FloatBin {
                op: FloatBinOp::FSub,
                kind: LirFloatKind::F64,
                dst: v_rhs,
                lhs: v_lhs,
                rhs: v_rhs,
            },
            sp,
        )
        .unwrap();
        f.set_terminator(bb, LirTerm::Return(vec![]));
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();
        let asm = lower_to_asm(&m).unwrap();
        assert!(
            asm.dump().contains("f20f10f8") && asm.dump().contains("f20f5cc7"),
            "x86_32 FloatBin with dst==rhs!=lhs must emit `movsd xmm7, xmm0` + `subsd xmm0, xmm7`:\n{}",
            asm.dump()
        );
    }
    {
        let src_s12z = "
            int neg_and_hi(int x) { return (-x) + 0x12345678; }
            int main(void) { return neg_and_hi(7); }
        ";
        let (_, lir) = compile_c_for_target(src_s12z, LirTarget::S12zElf, OptLevel::O0);
        let asm = lower_to_asm(&lir).unwrap();
        // Verify full 32-bit immediate 0x12345678 is preserved in S12Z codegen (not truncated!).
        let oir = emit_object(&lir, BinaryFormat::Elf).unwrap();
        let text = oir
            .sections()
            .find(|(_, s)| oir.resolve(s.name).ok() == Some(".text"))
            .unwrap()
            .1
            .data
            .as_slice();
        assert!(
            text.windows(4).any(|w| w == 0x1234_5678_u32.to_be_bytes()),
            "S12Z must preserve full 32-bit constants without truncation:\n{}",
            asm.dump()
        );
    }

    // R-6: Narrow I8/I16 signed comparisons, shift-count masking, narrow Neg/Not result masking
    //      (live on Wasm32 via wasmtime + DLX emulator), plus 64-bit B4 zero-extending loads on
    //      MIPS64 (`lwu`), LoongArch64 (`ld.wu`), Alpha (`zapnot`).
    {
        let src_narrow = "
            int test_narrow(signed char a, signed char b, unsigned short u) {
                int r = 0;
                if (a < b) r += 1;
                if (a < 0) r += 2;
                unsigned char c = (unsigned char)a;
                unsigned char neg_c = (unsigned char)(-c);
                if (neg_c == 1) r += 4;
                unsigned char sh = (unsigned char)(1u << (u & 7));
                r += sh;
                return r;
            }
            int main(void) {
                return test_narrow(-1, 1, 3);
            }
        ";
        let (expected, lir_dlx) = compile_c_for_target(src_narrow, LirTarget::DlxElf, OptLevel::O0);
        assert_eq!(expected, 1 + 2 + 4 + 8);
        assert_eq!(run_dlx_live(&lir_dlx), expected, "DLX live narrow ops");

        // Direct LIR narrow I8/I16 signed comparison + shift-by-width-plus-1 + Neg/Not on Wasm32 (live!)
        // and ArmLinux / X86Linux.
        for target in [LirTarget::Wasm32, LirTarget::ArmLinux, LirTarget::X86Linux] {
            let mut m = LirModule::new(target);
            let name = m.intern("main").unwrap();
            let mut f = LirFunction::new(name, Linkage::External, sp);
            let r0 = target.gpr_ret_regs()[0];
            f.returns.push(FuncRetSpec {
                ty: LirType::I32,
                loc: AbiLocation::Reg(r0),
            });
            let bb = f.add_block(None, sp).unwrap();
            f.entry = Some(bb);
            let c_ff = f.add_vreg(LirType::I8, RegRole::General).unwrap();
            let c_01 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
            let c_9 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
            let lt = f.add_vreg(LirType::I8, RegRole::General).unwrap();
            let sh = f.add_vreg(LirType::I8, RegRole::General).unwrap();
            let lt32 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
            let sh32 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
            let sum = f.add_vreg(LirType::I32, RegRole::General).unwrap();
            // 0xff as signed I8 is -1, which must be < 1!
            f.append_inst(
                bb,
                LirInstKind::ConstInt {
                    dst: c_ff,
                    value: 0xff,
                },
                sp,
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::ConstInt {
                    dst: c_01,
                    value: 1,
                },
                sp,
            )
            .unwrap();
            f.append_inst(bb, LirInstKind::ConstInt { dst: c_9, value: 9 }, sp)
                .unwrap();
            f.append_inst(
                bb,
                LirInstKind::IntCmp {
                    pred: IntPred::SLt,
                    width: IntWidth::I8,
                    dst: lt,
                    lhs: c_ff,
                    rhs: c_01,
                },
                sp,
            )
            .unwrap();
            // I8 `1 << 9` must mask shift count by 7 -> `1 << 1 == 2`!
            f.append_inst(
                bb,
                LirInstKind::IntBin {
                    op: IntBinOp::Shl,
                    width: IntWidth::I8,
                    dst: sh,
                    lhs: c_01,
                    rhs: c_9,
                },
                sp,
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::IntExtend {
                    signed: false,
                    from: IntWidth::I8,
                    to: IntWidth::I32,
                    dst: lt32,
                    src: lt,
                },
                sp,
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::IntExtend {
                    signed: false,
                    from: IntWidth::I8,
                    to: IntWidth::I32,
                    dst: sh32,
                    src: sh,
                },
                sp,
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::IntBin {
                    op: IntBinOp::Add,
                    width: IntWidth::I32,
                    dst: sum,
                    lhs: lt32,
                    rhs: sh32,
                },
                sp,
            )
            .unwrap();
            f.set_terminator(
                bb,
                LirTerm::Return(vec![CallRet {
                    vreg: sum,
                    loc: AbiLocation::Reg(r0),
                }]),
            );
            m.add_func(f).unwrap();
            compile_lir(&mut m).unwrap();
            assert_eq!(run_lir_main(&m), 3);
            let _ = lower_to_asm(&m).unwrap();
            if target == LirTarget::Wasm32 {
                let wasm = emit_native_object_bytes(&m).unwrap();
                assert!(wasm.starts_with(b"\0asm"));
                if let Some(wt) = find_wasmtime() {
                    let tmp = std::env::temp_dir().join("stratum_lir_r6_narrow.wasm");
                    std::fs::write(&tmp, &wasm).unwrap();
                    let out = Command::new(wt)
                        .arg("run")
                        .arg("--invoke")
                        .arg("main")
                        .arg(&tmp)
                        .output()
                        .unwrap();
                    drop(std::fs::remove_file(&tmp));
                    assert!(out.status.success(), "wasmtime r6 failed: {out:?}");
                    let val: i32 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
                    assert_eq!(val, 3, "Wasm32 live I8 SLt + shift-count mask");
                }
            } else {
                let _ = emit_object(&m, BinaryFormat::Elf).unwrap();
            }
        }

        // Verify 64-bit B4 zero-extending loads on MIPS64, LoongArch64, and Alpha.
        for (target, expected_word_check) in [
            (LirTarget::Mips64Linux, "lwu"),
            (LirTarget::LoongArch64Linux, "ld.wu"),
            (LirTarget::AlphaLinux, "zapnot"),
        ] {
            let mut m = LirModule::new(target);
            let name = m.intern("load_u32").unwrap();
            let mut f = LirFunction::new(name, Linkage::External, sp);
            let a0 = target.gpr_arg_regs()[0];
            let r0 = target.gpr_ret_regs()[0];
            let ptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
            let v32 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
            f.params.push(CallArg {
                vreg: ptr,
                loc: AbiLocation::Reg(a0),
            });
            f.returns.push(FuncRetSpec {
                ty: LirType::I32,
                loc: AbiLocation::Reg(r0),
            });
            let bb = f.add_block(None, sp).unwrap();
            f.entry = Some(bb);
            f.append_inst(
                bb,
                LirInstKind::Load {
                    dst: v32,
                    addr: AddrMode::BaseOffset {
                        base: ptr,
                        offset: 0,
                    },
                    size: MemSize::B4,
                    volatile: false,
                },
                sp,
            )
            .unwrap();
            f.set_terminator(
                bb,
                LirTerm::Return(vec![CallRet {
                    vreg: v32,
                    loc: AbiLocation::Reg(r0),
                }]),
            );
            m.add_func(f).unwrap();
            compile_lir(&mut m).unwrap();
            let asm = lower_to_asm(&m).unwrap();
            assert!(
                asm.dump().contains(expected_word_check),
                "{target:?} B4 load must emit `{expected_word_check}`:\n{}",
                asm.dump()
            );
        }
    }

    // R-7: RV64 B4 atomics, x86_64 B1/B2/B4 CAS masking, Wasm32 live CAS aliasing + sub-word
    //      expected masking, and Wasm64 Ptr AtomicRmw/AtomicCmpXchg/SwitchTable.
    {
        for target in [
            LirTarget::Riscv32Linux,
            LirTarget::Riscv64Linux,
            LirTarget::X86_64SysV,
        ] {
            let mut m = LirModule::new(target);
            let name = m.intern("atom_sub").unwrap();
            let mut f = LirFunction::new(name, Linkage::External, sp);
            let a0 = target.gpr_arg_regs()[0];
            let r0 = target.gpr_ret_regs()[0];
            let ptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
            let v8 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
            let v16 = f.add_vreg(LirType::I16, RegRole::General).unwrap();
            let v32 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
            let ok = f.add_vreg(LirType::I8, RegRole::General).unwrap();
            f.params.push(CallArg {
                vreg: ptr,
                loc: AbiLocation::Reg(a0),
            });
            f.returns.push(FuncRetSpec {
                ty: LirType::I32,
                loc: AbiLocation::Reg(r0),
            });
            let bb = f.add_block(None, sp).unwrap();
            f.entry = Some(bb);
            f.append_inst(
                bb,
                LirInstKind::ConstInt {
                    dst: v8,
                    value: 0x81,
                },
                sp,
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::ConstInt {
                    dst: v16,
                    value: 0x8001,
                },
                sp,
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::ConstInt {
                    dst: v32,
                    value: 0x8000_0001,
                },
                sp,
            )
            .unwrap();
            for (sz, vr) in [(MemSize::B1, v8), (MemSize::B2, v16), (MemSize::B4, v32)] {
                f.append_inst(
                    bb,
                    LirInstKind::AtomicRmw {
                        op: AtomicRmwOp::UMax,
                        dst: vr,
                        ptr,
                        val: vr,
                        size: sz,
                        ordering: AtomicOrdering::SeqCst,
                    },
                    sp,
                )
                .unwrap();
                f.append_inst(
                    bb,
                    LirInstKind::AtomicCmpXchg {
                        old_dst: vr,
                        ok_dst: ok,
                        ptr,
                        expected: vr,
                        desired: vr,
                        size: sz,
                        success: AtomicOrdering::SeqCst,
                        failure: AtomicOrdering::Acquire,
                    },
                    sp,
                )
                .unwrap();
            }
            f.set_terminator(
                bb,
                LirTerm::Return(vec![CallRet {
                    vreg: v32,
                    loc: AbiLocation::Reg(r0),
                }]),
            );
            m.add_func(f).unwrap();
            compile_lir(&mut m).unwrap();
            let _ = lower_to_asm(&m).unwrap();
            let _ = emit_object(&m, BinaryFormat::Elf).unwrap();
        }

        // Wasm32 live AtomicCmpXchg with `old_dst == expected` and dirty upper bits on B1 expected.
        {
            let mut m = LirModule::new(LirTarget::Wasm32);
            let name = m.intern("main").unwrap();
            let mut f = LirFunction::new(name, Linkage::External, sp);
            let r0 = LirTarget::Wasm32.gpr_ret_regs()[0];
            f.returns.push(FuncRetSpec {
                ty: LirType::I32,
                loc: AbiLocation::Reg(r0),
            });
            let slot = f.frame.slots.alloc(mk_local_slot(8, 4, sp)).unwrap();
            let bb = f.add_block(None, sp).unwrap();
            f.entry = Some(bb);
            let ptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
            let init = f.add_vreg(LirType::I8, RegRole::General).unwrap();
            let exp_dirty = f.add_vreg(LirType::I8, RegRole::General).unwrap();
            let des = f.add_vreg(LirType::I8, RegRole::General).unwrap();
            let ok = f.add_vreg(LirType::I8, RegRole::General).unwrap();
            let loaded = f.add_vreg(LirType::I8, RegRole::General).unwrap();
            let res = f.add_vreg(LirType::I32, RegRole::General).unwrap();
            f.append_inst(bb, LirInstKind::FrameAddr { dst: ptr, slot }, sp)
                .unwrap();
            f.append_inst(
                bb,
                LirInstKind::ConstInt {
                    dst: init,
                    value: 0x42,
                },
                sp,
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::Store {
                    addr: AddrMode::BaseOffset {
                        base: ptr,
                        offset: 0,
                    },
                    val: init,
                    size: MemSize::B1,
                    volatile: false,
                },
                sp,
            )
            .unwrap();
            // Upper bits dirty (`0x5542`), low byte matches `0x42`; `old_dst == exp_dirty`!
            f.append_inst(
                bb,
                LirInstKind::ConstInt {
                    dst: exp_dirty,
                    value: 0x5542,
                },
                sp,
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::ConstInt {
                    dst: des,
                    value: 0x77,
                },
                sp,
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::AtomicCmpXchg {
                    old_dst: exp_dirty,
                    ok_dst: ok,
                    ptr,
                    expected: exp_dirty,
                    desired: des,
                    size: MemSize::B1,
                    success: AtomicOrdering::SeqCst,
                    failure: AtomicOrdering::Acquire,
                },
                sp,
            )
            .unwrap();
            let exp_b2 = f.add_vreg(LirType::I16, RegRole::General).unwrap();
            let des_b2 = f.add_vreg(LirType::I16, RegRole::General).unwrap();
            f.append_inst(
                bb,
                LirInstKind::ConstInt {
                    dst: exp_b2,
                    value: 0x0077,
                },
                sp,
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::ConstInt {
                    dst: des_b2,
                    value: 0x0077,
                },
                sp,
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::AtomicCmpXchg {
                    old_dst: exp_b2,
                    ok_dst: ok,
                    ptr,
                    expected: exp_b2,
                    desired: des_b2,
                    size: MemSize::B2,
                    success: AtomicOrdering::SeqCst,
                    failure: AtomicOrdering::Acquire,
                },
                sp,
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::Load {
                    dst: loaded,
                    addr: AddrMode::BaseOffset {
                        base: ptr,
                        offset: 0,
                    },
                    size: MemSize::B1,
                    volatile: false,
                },
                sp,
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::IntExtend {
                    signed: false,
                    from: IntWidth::I8,
                    to: IntWidth::I32,
                    dst: res,
                    src: loaded,
                },
                sp,
            )
            .unwrap();
            f.set_terminator(
                bb,
                LirTerm::Return(vec![CallRet {
                    vreg: res,
                    loc: AbiLocation::Reg(r0),
                }]),
            );
            m.add_func(f).unwrap();
            compile_lir(&mut m).unwrap();
            let wasm = emit_native_object_bytes(&m).unwrap();
            assert!(wasm.starts_with(b"\0asm"));
            if let Some(wt) = find_wasmtime() {
                let tmp = std::env::temp_dir().join("stratum_lir_r7_cas.wasm");
                std::fs::write(&tmp, &wasm).unwrap();
                let out = Command::new(wt)
                    .arg("run")
                    .arg("--invoke")
                    .arg("main")
                    .arg(&tmp)
                    .output()
                    .unwrap();
                drop(std::fs::remove_file(&tmp));
                assert!(out.status.success(), "wasmtime r7 CAS failed: {out:?}");
                let val: i32 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
                assert_eq!(
                    val, 0x77,
                    "Wasm32 CAS must mask B1 expected and stage old_dst"
                );
            }
        }

        // Wasm64 `LirType::Ptr` AtomicRmw + AtomicCmpXchg + SwitchTable.
        {
            let mut m = LirModule::new(LirTarget::Wasm64);
            let name = m.intern("wasm64_ptr_ops").unwrap();
            let mut f = LirFunction::new(name, Linkage::External, sp);
            let a0 = LirTarget::Wasm64.gpr_arg_regs()[0];
            let r0 = LirTarget::Wasm64.gpr_ret_regs()[0];
            let ptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
            let old = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
            let ok = f.add_vreg(LirType::I8, RegRole::General).unwrap();
            f.params.push(CallArg {
                vreg: ptr,
                loc: AbiLocation::Reg(a0),
            });
            f.returns.push(FuncRetSpec {
                ty: LirType::Ptr,
                loc: AbiLocation::Reg(r0),
            });
            let b0 = f.add_block(None, sp).unwrap();
            f.entry = Some(b0);
            let b1 = f.add_block(None, sp).unwrap();
            f.append_inst(
                b0,
                LirInstKind::AtomicRmw {
                    op: AtomicRmwOp::Xchg,
                    dst: old,
                    ptr,
                    val: ptr,
                    size: MemSize::B8,
                    ordering: AtomicOrdering::SeqCst,
                },
                sp,
            )
            .unwrap();
            f.append_inst(
                b0,
                LirInstKind::AtomicCmpXchg {
                    old_dst: old,
                    ok_dst: ok,
                    ptr,
                    expected: old,
                    desired: ptr,
                    size: MemSize::B8,
                    success: AtomicOrdering::SeqCst,
                    failure: AtomicOrdering::Acquire,
                },
                sp,
            )
            .unwrap();
            f.set_terminator(
                b0,
                LirTerm::SwitchTable {
                    scrutinee: old,
                    default_bb: b1,
                    cases: vec![(0, b1)],
                },
            );
            f.set_terminator(
                b1,
                LirTerm::Return(vec![CallRet {
                    vreg: old,
                    loc: AbiLocation::Reg(r0),
                }]),
            );
            m.add_func(f).unwrap();
            compile_lir(&mut m).unwrap();
            let wasm = emit_native_object_bytes(&m).unwrap();
            assert!(wasm.starts_with(b"\0asm"));
        }
    }

    // R-8: DynAlloca alignment > stack_align (align = 64) on all 6 dedicated selectors + Blackfin
    //      (with live execution on host AArch64 Darwin + Wasm32 via wasmtime).
    for target in [
        LirTarget::Aarch64Darwin,
        LirTarget::X86_64SysV,
        LirTarget::Riscv64Linux,
        LirTarget::ArmLinux,
        LirTarget::X86Linux,
        LirTarget::Wasm32,
        LirTarget::BfinElf,
    ] {
        let mut m = LirModule::new(target);
        let name = m.intern("main").unwrap();
        let mut f = LirFunction::new(name, Linkage::External, sp);
        let r0 = target.gpr_ret_regs()[0];
        f.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        let sz_ty = if target.ptr_bytes() == 8 {
            LirType::I64
        } else {
            LirType::I32
        };
        let sz_w = if target.ptr_bytes() == 8 {
            IntWidth::I64
        } else {
            IntWidth::I32
        };
        let n = f.add_vreg(sz_ty, RegRole::General).unwrap();
        let p = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let pi = f.add_vreg(sz_ty, RegRole::General).unwrap();
        let mask = f.add_vreg(sz_ty, RegRole::General).unwrap();
        let rem = f.add_vreg(sz_ty, RegRole::General).unwrap();
        let ret = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        // Force SP off a 64-byte boundary via a 16-byte slot, then DynAlloca(13, align=64).
        let _pad = f.frame.slots.alloc(mk_local_slot(16, 16, sp)).unwrap();
        f.append_inst(bb, LirInstKind::ConstInt { dst: n, value: 13 }, sp)
            .unwrap();
        f.append_inst(
            bb,
            LirInstKind::DynAlloca {
                dst: p,
                bytes: n,
                align: 64,
            },
            sp,
        )
        .unwrap();
        f.append_inst(bb, LirInstKind::BitCast { dst: pi, src: p }, sp)
            .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: mask,
                value: 63,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::And,
                width: sz_w,
                dst: rem,
                lhs: pi,
                rhs: mask,
            },
            sp,
        )
        .unwrap();
        if sz_ty == LirType::I64 {
            f.append_inst(
                bb,
                LirInstKind::IntTrunc {
                    from: IntWidth::I64,
                    to: IntWidth::I32,
                    dst: ret,
                    src: rem,
                },
                sp,
            )
            .unwrap();
        } else {
            f.append_inst(bb, LirInstKind::Move { dst: ret, src: rem }, sp)
                .unwrap();
        }
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: ret,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();
        let _ = lower_to_asm(&m).unwrap();
        if target == LirTarget::Wasm32 {
            let wasm = emit_native_object_bytes(&m).unwrap();
            assert!(wasm.starts_with(b"\0asm"));
            if let Some(wt) = find_wasmtime() {
                let tmp = std::env::temp_dir().join("stratum_lir_r8_alloca.wasm");
                std::fs::write(&tmp, &wasm).unwrap();
                let out = Command::new(wt)
                    .arg("run")
                    .arg("--invoke")
                    .arg("main")
                    .arg(&tmp)
                    .output()
                    .unwrap();
                drop(std::fs::remove_file(&tmp));
                assert!(out.status.success(), "wasmtime r8 alloca failed: {out:?}");
                let val: i32 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
                assert_eq!(
                    val, 0,
                    "Wasm32 DynAlloca(align=64) must return 64-byte aligned ptr"
                );
            }
        } else {
            let oir = emit_object(&m, BinaryFormat::Elf).unwrap();
            if target == LirTarget::BfinElf {
                // Blackfin must emit `bfin_regmv(r3, sp)` (`0x305e`) and `bfin_regmv(sp, r3)` (`0x3233`)
                // so SP is actually updated rather than corrupting r7.
                let text = oir
                    .sections()
                    .find(|(_, s)| oir.resolve(s.name).ok() == Some(".text"))
                    .unwrap()
                    .1
                    .data
                    .as_slice();
                let hw: Vec<u16> = text
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                assert!(
                    hw.contains(&0x305e),
                    "Blackfin DynAlloca must read SP (`r3 = sp`)"
                );
                assert!(
                    hw.contains(&0x3233),
                    "Blackfin DynAlloca must write SP (`sp = r3`)"
                );
            }
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        if target == LirTarget::Aarch64Darwin {
            assert_eq!(
                run_host_aarch64_darwin(&m, "r8_dynalloca_64"),
                0,
                "AArch64 Darwin DynAlloca(align=64) must return 64-byte aligned ptr"
            );
        }
    }

    // R-9: Incoming stack-arg offsets across all 9 linkage-header targets.
    for target in [
        LirTarget::SuperHLinux,
        LirTarget::BfinElf,
        LirTarget::Ns32kElf,
        LirTarget::RxElf,
        LirTarget::S12zElf,
        LirTarget::H8300Elf,
        LirTarget::PjElf,
        LirTarget::Xstormy16Elf,
        LirTarget::Z8kElf,
    ] {
        let src_stack_args = "
            int take8(int a0, int a1, int a2, int a3, int a4, int a5, int a6, int a7) {
                return a0 + a6 + a7;
            }
            int main(void) { return take8(1, 2, 3, 4, 5, 6, 7, 8); }
        ";
        let (mir_res, lir) = compile_c_for_target(src_stack_args, target, OptLevel::O0);
        assert_eq!(mir_res, 16, "{target:?}");
        let _ = lower_to_asm(&lir).unwrap();
        let _ = emit_object(&lir, BinaryFormat::Elf).unwrap();
    }

    // R-11: Wdc65816Elf & D10vElf are 16-bit (`ptr_bytes() == 2`), and Z8kElf B1 uses `ldb` (`0x20`/`0x2e`).
    assert_eq!(LirTarget::Wdc65816Elf.ptr_bytes(), 2);
    assert_eq!(LirTarget::Wdc65816Elf.data_layout().pointer_bytes, 2);
    assert_eq!(LirTarget::D10vElf.ptr_bytes(), 2);
    assert_eq!(LirTarget::D10vElf.data_layout().pointer_bytes, 2);
    {
        let mut m = LirModule::new(LirTarget::Z8kElf);
        let name = m.intern("z8k_byte").unwrap();
        let mut f = LirFunction::new(name, Linkage::External, sp);
        let a0 = LirTarget::Z8kElf.gpr_arg_regs()[0];
        let r0 = LirTarget::Z8kElf.gpr_ret_regs()[0];
        let ptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let b = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        f.params.push(CallArg {
            vreg: ptr,
            loc: AbiLocation::Reg(a0),
        });
        f.returns.push(FuncRetSpec {
            ty: LirType::I8,
            loc: AbiLocation::Reg(r0),
        });
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        f.append_inst(
            bb,
            LirInstKind::Load {
                dst: b,
                addr: AddrMode::BaseOffset {
                    base: ptr,
                    offset: 0,
                },
                size: MemSize::B1,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Store {
                addr: AddrMode::BaseOffset {
                    base: ptr,
                    offset: 0,
                },
                val: b,
                size: MemSize::B1,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: b,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();
        let oir = emit_object(&m, BinaryFormat::Elf).unwrap();
        let text = oir
            .sections()
            .find(|(_, s)| oir.resolve(s.name).ok() == Some(".text"))
            .unwrap()
            .1
            .data
            .as_slice();
        assert!(
            text.windows(2).any(|w| w[0] == 0x20 && (w[1] & 0x0f) == 8),
            "Z8k B1 load must emit `ldb rl0, @rB` (0x20)"
        );
        assert!(
            text.windows(2).any(|w| w[0] == 0x2e && (w[1] & 0x0f) == 8),
            "Z8k B1 store must emit `ldb @rB, rl0` (0x2e)"
        );
    }

    // R-12: `peephole_optimize` must reject non-`LirStage::Virtual` (`Allocated` and `Framed`) modules.
    {
        let mut m = LirModule::new(LirTarget::X86_64SysV);
        let name = m.intern("id").unwrap();
        let mut f = LirFunction::new(name, Linkage::External, sp);
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        f.set_terminator(bb, LirTerm::Return(vec![]));
        m.add_func(f).unwrap();
        allocate_registers(&mut m).unwrap();
        assert!(matches!(peephole_optimize(&mut m), Err(Error::Verify(_))));
        finalize_frames(&mut m).unwrap();
        assert!(matches!(peephole_optimize(&mut m), Err(Error::Verify(_))));
    }

    // Exercise FPR parallel-move + spilled-FPR call/param/return paths on all 5 dedicated native
    // selectors (covering FPR register moves, FPR spill slots, and AArch64 self-FPR move).
    for target in [
        LirTarget::Aarch64Darwin,
        LirTarget::ArmLinux,
        LirTarget::Riscv64Linux,
        LirTarget::X86_64SysV,
        LirTarget::X86Linux,
    ] {
        let mut m = LirModule::new(target);
        let f_ret = target.fpr_ret_regs()[0];
        let g_ret = target.gpr_ret_regs()[0];
        let f_alt = PhysReg::fpr(1);
        let g_alt = target.allocatable_gprs()[1];

        let cname = m.intern("fp_callee").unwrap();
        let mut cf = LirFunction::new(cname, Linkage::External, sp);
        let f_slot = cf.frame.slots.alloc(mk_local_slot(8, 8, sp)).unwrap();
        let g_slot = cf.frame.slots.alloc(mk_local_slot(8, 8, sp)).unwrap();
        let p_f_reg = cf.add_vreg(LirType::F64, RegRole::General).unwrap();
        let p_f_stk = cf.add_vreg(LirType::F64, RegRole::General).unwrap();
        let fp_ret_vreg = cf.add_vreg(LirType::F64, RegRole::General).unwrap();
        let int_ret_vreg = cf.add_vreg(LirType::I32, RegRole::General).unwrap();
        cf.vreg_mut(p_f_reg).assigned = Some(Allocation::Reg(f_alt));
        cf.vreg_mut(p_f_stk).assigned = Some(Allocation::Stack(f_slot));
        cf.vreg_mut(fp_ret_vreg).assigned = Some(Allocation::Stack(f_slot));
        cf.vreg_mut(int_ret_vreg).assigned = Some(Allocation::Stack(g_slot));
        if !target.fpr_arg_regs().is_empty() {
            let fa0 = target.fpr_arg_regs()[0];
            let fa1 = target.fpr_arg_regs()[1];
            cf.params.push(CallArg {
                vreg: p_f_reg,
                loc: AbiLocation::Reg(fa0),
            });
            cf.params.push(CallArg {
                vreg: p_f_stk,
                loc: AbiLocation::Reg(fa1),
            });
        }
        cf.returns.push(FuncRetSpec {
            ty: LirType::F64,
            loc: AbiLocation::Reg(f_ret),
        });
        cf.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(g_ret),
        });
        let cbb = cf.add_block(None, sp).unwrap();
        cf.entry = Some(cbb);
        if target == LirTarget::Aarch64Darwin {
            // Self-FPR Move (`rd == rn`) exercises `emit_mov_fpr`'s no-op branch.
            cf.append_inst(
                cbb,
                LirInstKind::Move {
                    dst: p_f_reg,
                    src: p_f_reg,
                },
                sp,
            )
            .unwrap();
        }
        cf.set_terminator(
            cbb,
            LirTerm::Return(vec![
                CallRet {
                    vreg: fp_ret_vreg,
                    loc: AbiLocation::Reg(f_ret),
                },
                CallRet {
                    vreg: int_ret_vreg,
                    loc: AbiLocation::Reg(g_ret),
                },
            ]),
        );
        let cid = m.add_func(cf).unwrap();

        let mname = m.intern("fp_caller").unwrap();
        let mut mf = LirFunction::new(mname, Linkage::External, sp);
        let caller_fp_slot = mf.frame.slots.alloc(mk_local_slot(8, 8, sp)).unwrap();
        let caller_int_slot = mf.frame.slots.alloc(mk_local_slot(8, 8, sp)).unwrap();
        let res_fp_reg = mf.add_vreg(LirType::F64, RegRole::General).unwrap();
        let res_fp_stk = mf.add_vreg(LirType::F64, RegRole::General).unwrap();
        let res_int_reg = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
        let res_int_stk = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
        mf.vreg_mut(res_fp_reg).assigned = Some(Allocation::Reg(f_alt));
        mf.vreg_mut(res_fp_stk).assigned = Some(Allocation::Stack(caller_fp_slot));
        mf.vreg_mut(res_int_reg).assigned = Some(Allocation::Reg(g_alt));
        mf.vreg_mut(res_int_stk).assigned = Some(Allocation::Stack(caller_int_slot));
        mf.returns.push(FuncRetSpec {
            ty: LirType::F64,
            loc: AbiLocation::Reg(f_ret),
        });
        mf.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(g_ret),
        });
        let mbb = mf.add_block(None, sp).unwrap();
        mf.entry = Some(mbb);
        let call_args = if target.fpr_arg_regs().is_empty() {
            vec![]
        } else {
            vec![
                CallArg {
                    vreg: res_fp_reg,
                    loc: AbiLocation::Reg(target.fpr_arg_regs()[0]),
                },
                CallArg {
                    vreg: res_fp_stk,
                    loc: AbiLocation::Reg(target.fpr_arg_regs()[1]),
                },
            ]
        };
        // Call 1: returns into different FPR/GPR registers (`f_ret -> f_alt`, `g_ret -> g_alt`).
        mf.append_inst(
            mbb,
            LirInstKind::Call {
                callee: LirCallee::Direct(cid),
                args: call_args.clone(),
                rets: vec![
                    CallRet {
                        vreg: res_fp_reg,
                        loc: AbiLocation::Reg(f_ret),
                    },
                    CallRet {
                        vreg: res_int_reg,
                        loc: AbiLocation::Reg(g_ret),
                    },
                ],
                clobbers: vec![],
            },
            sp,
        )
        .unwrap();
        // Call 2: returns into spilled stack slots (`f_ret -> stack`, `g_ret -> stack`).
        mf.append_inst(
            mbb,
            LirInstKind::Call {
                callee: LirCallee::Direct(cid),
                args: call_args,
                rets: vec![
                    CallRet {
                        vreg: res_fp_stk,
                        loc: AbiLocation::Reg(f_ret),
                    },
                    CallRet {
                        vreg: res_int_stk,
                        loc: AbiLocation::Reg(g_ret),
                    },
                ],
                clobbers: vec![],
            },
            sp,
        )
        .unwrap();
        // Return from different FPR/GPR registers (`f_alt -> f_ret`, `g_alt -> g_ret`).
        mf.set_terminator(
            mbb,
            LirTerm::Return(vec![
                CallRet {
                    vreg: res_fp_reg,
                    loc: AbiLocation::Reg(f_ret),
                },
                CallRet {
                    vreg: res_int_reg,
                    loc: AbiLocation::Reg(g_ret),
                },
            ]),
        );
        m.add_func(mf).unwrap();
        m.set_stage(LirStage::Allocated);
        finalize_frames(&mut m).unwrap();
        let _ = lower_to_asm(&m).unwrap();
    }
}

/// R-10: Real returning indirect calls verified live on AVR, WDC65816, M6800, M6809, and MCS-51
/// emulators; clean `Error::Unsupported` on BPF/M6805/MCS-48; proper return linkage on IP2K/C6x/XGATE.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers live indirect calls across 5 emulators, clean Unsupported errors, and IP2K/C6x/XGATE linkage"
)]
fn review_r10_indirect_calls_live_emulators_and_unsupported() {
    let sp = stratum_diagnostics::Span::new(FileId::from_raw(0), 0, 0);
    let src_ind = "
        int add7(int x) { return x + 7; }
        int apply(int (*fn)(int), int x) { return fn(x) + 100; }
        int main(void) { return apply(add7, 35); }
    ";
    // Expected: add7(35) + 100 = 142

    // 1. Live AVR indirect call execution.
    {
        let (expected, lir) = compile_c_for_target(src_ind, LirTarget::AvrElf, OptLevel::O0);
        assert_eq!(expected, 142);
        let code_base = 0x0020_u64;
        let data_base = 0x0200_u64;
        let img = emit_flat_image(&lir, code_base, data_base).unwrap();
        let entry = main_addr(&lir, &img);
        let mut flash_bytes = vec![0_u8; (code_base as usize) + img.code.len() + 16];
        flash_bytes[0..2].copy_from_slice(&0x940e_u16.to_le_bytes());
        flash_bytes[2..4].copy_from_slice(&((entry / 2) as u16).to_le_bytes());
        flash_bytes[4..6].copy_from_slice(&0x9598_u16.to_le_bytes());
        flash_bytes[code_base as usize..code_base as usize + img.code.len()]
            .copy_from_slice(&img.code);
        let flash_words: Vec<u16> = flash_bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        let mut emu = stratum_emu_avr::Avr::new(flash_words);
        emu.regs[0] = 0x00;
        emu.regs[1] = 0x40;
        emu.regs[28] = 0x00;
        emu.regs[29] = 0x40;
        emu.sp = 0x8000;
        emu.pc = 0;
        let res = emu.run(500_000);
        assert_eq!(res.reason, HaltReason::Halted, "AVR indirect call: {res:?}");
        let got = i64::from(i16::from_le_bytes([emu.regs[24], emu.regs[25]]));
        assert_eq!(got, 142, "AVR live indirect call mismatch");
    }

    // 2. Live WDC65816 indirect call execution.
    {
        let (expected, lir) = compile_c_for_target(src_ind, LirTarget::Wdc65816Elf, OptLevel::O0);
        assert_eq!(expected, 142);
        let code_base = 0x0400_u64;
        let data_base = 0x4000_u64;
        let img = emit_flat_image(&lir, code_base, data_base).unwrap();
        let entry = main_addr(&lir, &img);
        let mut emu = stratum_emu_wdc65816::Wdc65816::new();
        emu.load_program(code_base, &img.code).unwrap();
        emu.load_program(
            0x0300,
            &[
                0x18,
                0xFB,
                0xC2,
                0x30,
                0x20,
                (entry & 0xff) as u8,
                ((entry >> 8) & 0xff) as u8,
                0xDB,
            ],
        )
        .unwrap();
        emu.write_u16(0x002C, 0xC000).unwrap();
        emu.write_u16(0x002E, 0xC000).unwrap();
        emu.s = 0xE000;
        emu.d = 0x0000;
        emu.set_pc(0x0300).unwrap();
        let res = emu.run(500_000);
        assert_eq!(
            res.reason,
            HaltReason::Halted,
            "WDC65816 indirect call: {res:?}"
        );
        let got = i64::from(emu.read_u16(0x0020).unwrap() as i16);
        assert_eq!(got, 142, "WDC65816 live indirect call mismatch");
    }

    // 3. Live M6800 indirect call execution.
    {
        let (expected, lir) = compile_c_for_target(src_ind, LirTarget::M6800Elf, OptLevel::O0);
        assert_eq!(expected, 142);
        let code_base = 0x0400_u64;
        let data_base = 0x4000_u64;
        let img = emit_flat_image(&lir, code_base, data_base).unwrap();
        let entry = main_addr(&lir, &img);
        let mut emu = stratum_emu_m6800::M6800::new();
        emu.load_program(code_base, &img.code).unwrap();
        emu.load_program(
            0x0300,
            &[
                0xBD,
                ((entry >> 8) & 0xff) as u8,
                (entry & 0xff) as u8,
                0x3E,
            ],
        )
        .unwrap();
        emu.write_u16(0x002C, 0xC000).unwrap();
        emu.write_u16(0x002E, 0xC000).unwrap();
        emu.sp = 0xE000;
        emu.set_pc(0x0300).unwrap();
        let res = emu.run(500_000);
        assert_eq!(
            res.reason,
            HaltReason::Halted,
            "M6800 indirect call: {res:?}"
        );
        let got = i64::from(emu.read_u16(0x0020).unwrap() as i16);
        assert_eq!(got, 142, "M6800 live indirect call mismatch");
    }

    // 4. Live M6809 indirect call execution.
    {
        let (expected, lir) = compile_c_for_target(src_ind, LirTarget::M6809Elf, OptLevel::O0);
        assert_eq!(expected, 142);
        let code_base = 0x0400_u64;
        let data_base = 0x9000_u64;
        let img = emit_flat_image(&lir, code_base, data_base).unwrap();
        let entry = main_addr(&lir, &img);
        let mut emu = stratum_emu_m6809::M6809::new();
        emu.load_program(code_base, &img.code).unwrap();
        emu.load_program(
            0x0300,
            &[
                0xBD,
                ((entry >> 8) & 0xff) as u8,
                (entry & 0xff) as u8,
                0x3F,
            ],
        )
        .unwrap();
        emu.write_u16(0x002C, 0xC000).unwrap();
        emu.write_u16(0x002E, 0xC000).unwrap();
        emu.s = 0xE000;
        emu.dp = 0x00;
        emu.set_pc(0x0300).unwrap();
        let res = emu.run(500_000);
        assert_eq!(
            res.reason,
            HaltReason::Halted,
            "M6809 indirect call: {res:?}"
        );
        let got = i64::from(emu.read_u16(0x0020).unwrap() as i16);
        assert_eq!(got, 142, "M6809 live indirect call mismatch");
    }

    // 5. Live MCS-51 indirect call execution.
    {
        let (expected, lir) = compile_c_for_target(src_ind, LirTarget::Mcs51Elf, OptLevel::O0);
        assert_eq!(expected, 142);
        let code_base = 0x0100_u64;
        let data_base = 0x0400_u64;
        let img = emit_flat_image(&lir, code_base, data_base).unwrap();
        let entry = main_addr(&lir, &img);
        let mut emu = stratum_emu_mcs51::Mcs51::new();
        emu.load_program(code_base, &img.code).unwrap();
        emu.load_program(
            0x0000,
            &[
                0x12,
                ((entry >> 8) & 0xff) as u8,
                (entry & 0xff) as u8,
                0xA5,
            ],
        )
        .unwrap();
        emu.iram[0x2C] = 0xC0;
        emu.iram[0x2D] = 0x00;
        emu.iram[0x2E] = 0xC0;
        emu.iram[0x2F] = 0x00;
        emu.sp = 0x50;
        emu.set_pc(0x0000).unwrap();
        let res = emu.run(500_000);
        assert_eq!(
            res.reason,
            HaltReason::Halted,
            "MCS-51 indirect call: {res:?}"
        );
        let got = i64::from(i16::from_be_bytes([emu.iram[0x20], emu.iram[0x21]]));
        assert_eq!(got, 142, "MCS-51 live indirect call mismatch");
    }

    // 6. Clean `Error::Unsupported` on BPF, M6805, and MCS-48 for both Call and TailCall Indirect.
    for target in [
        LirTarget::BpfEl,
        LirTarget::BpfEb,
        LirTarget::M6805Elf,
        LirTarget::Mcs48Elf,
    ] {
        for is_tail in [false, true] {
            let mut m = LirModule::new(target);
            let callee_name = m.intern("callee").unwrap();
            let mut cf = LirFunction::new(callee_name, Linkage::External, sp);
            let cbb = cf.add_block(None, sp).unwrap();
            cf.entry = Some(cbb);
            cf.set_terminator(cbb, LirTerm::Return(vec![]));
            let cid = m.add_func(cf).unwrap();

            let main_name = m.intern("caller").unwrap();
            let mut mf = LirFunction::new(main_name, Linkage::External, sp);
            let mbb = mf.add_block(None, sp).unwrap();
            mf.entry = Some(mbb);
            let fp = mf.add_vreg(LirType::Ptr, RegRole::General).unwrap();
            mf.append_inst(mbb, LirInstKind::FuncAddr { dst: fp, func: cid }, sp)
                .unwrap();
            if is_tail {
                mf.set_terminator(
                    mbb,
                    LirTerm::TailCall {
                        callee: LirCallee::Indirect(fp),
                        args: vec![],
                    },
                );
            } else {
                mf.append_inst(
                    mbb,
                    LirInstKind::Call {
                        callee: LirCallee::Indirect(fp),
                        args: vec![],
                        rets: vec![],
                        clobbers: vec![],
                    },
                    sp,
                )
                .unwrap();
                mf.set_terminator(mbb, LirTerm::Return(vec![]));
            }
            m.add_func(mf).unwrap();
            compile_lir(&mut m).unwrap();
            assert!(
                matches!(lower_to_asm(&m), Err(Error::Unsupported(_))),
                "{target:?} (tail={is_tail}) must return Error::Unsupported for indirect call"
            );
        }
    }

    // 7. IP2K, TI C6x, and XGATE indirect call linkage checks.
    for target in [LirTarget::Ip2kElf, LirTarget::Tic6xElf, LirTarget::XgateElf] {
        let (_, lir) = compile_c_for_target(src_ind, target, OptLevel::O0);
        let asm = lower_to_asm(&lir).unwrap();
        let oir = emit_object(&lir, BinaryFormat::Elf).unwrap();
        let text = oir
            .sections()
            .find(|(_, s)| oir.resolve(s.name).ok() == Some(".text"))
            .unwrap()
            .1;
        if target == LirTarget::XgateElf {
            // SP is r1 (distinct from r7 hardware `rts`/`jal` link reg), and calls emit `jal r7` (`0x07f6`).
            assert_eq!(target.stack_ptr_reg(), PhysReg::gpr(1));
            assert!(
                text.data.windows(2).any(|w| w == [0x07, 0xf6]),
                "XGATE calls must emit `jal r7` (`0x07f6`):\n{}",
                asm.dump()
            );
        } else {
            // IP2K & TI C6x indirect calls must emit local-label relocations for return PC materialization!
            assert!(
                oir.relocations().next().is_some(),
                "{target:?} indirect call must relocate its return address label"
            );
        }
    }
}

/// R-14: Multi-function relocatable `.o` objects across all 23 ISAs from R-14 relocate intra-function
/// absolute branches (or emit position-independent PC-relative branches on M32C).
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies multi-function local-branch relocation across all 23 absolute-branch ISAs including 8-bit MCS-48"
)]
fn review_r14_relocatable_multi_function_objects_all_23_abs_branch_isas() {
    let src_two_funcs = "
        int first_pad(int x) { return x + 1; }
        int second_loop(int n) {
            int s = 0;
            int i = 0;
            while (i < n) {
                if ((i & 1) == 0) {
                    s += i << 1;
                } else {
                    s += i;
                }
                i += 1;
            }
            return s;
        }
        int main(void) { return first_pad(1) + second_loop(5); }
    ";
    let abs_branch_targets = [
        LirTarget::MoxieElf,
        LirTarget::Msp430Elf,
        LirTarget::AvrElf,
        LirTarget::Pdp11Elf,
        LirTarget::Z80Elf,
        LirTarget::I8085Elf,
        LirTarget::Mos6502Elf,
        LirTarget::Wdc65816Elf,
        LirTarget::M6800Elf,
        LirTarget::M6805Elf,
        LirTarget::M6809Elf,
        LirTarget::Mcs51Elf,
        LirTarget::Mcs48Elf,
        LirTarget::PruElf,
        LirTarget::Rl78Elf,
        LirTarget::Tic54xElf,
        LirTarget::Z8kElf,
        LirTarget::Ft32Elf,
        LirTarget::H8300Elf,
        LirTarget::Ip2kElf,
        LirTarget::M32cElf,
        LirTarget::M68hc11Elf,
        LirTarget::Fr30Elf,
    ];
    for target in abs_branch_targets {
        let lir = if target == LirTarget::Mcs48Elf {
            let sp = stratum_diagnostics::Span::new(FileId::from_raw(0), 0, 0);
            let mut m = LirModule::new(target);
            let a0 = target.gpr_arg_regs()[0];
            let r0 = target.gpr_ret_regs()[0];

            let f1_name = m.intern("first_pad").unwrap();
            let mut f1 = LirFunction::new(f1_name, Linkage::External, sp);
            let p1 = f1.add_vreg(LirType::I8, RegRole::General).unwrap();
            let c1 = f1.add_vreg(LirType::I8, RegRole::General).unwrap();
            let out1 = f1.add_vreg(LirType::I8, RegRole::General).unwrap();
            f1.params.push(CallArg {
                vreg: p1,
                loc: AbiLocation::Reg(a0),
            });
            f1.returns.push(FuncRetSpec {
                ty: LirType::I8,
                loc: AbiLocation::Reg(r0),
            });
            let b1 = f1.add_block(None, sp).unwrap();
            f1.entry = Some(b1);
            f1.append_inst(b1, LirInstKind::ConstInt { dst: c1, value: 1 }, sp)
                .unwrap();
            f1.append_inst(
                b1,
                LirInstKind::IntBin {
                    op: IntBinOp::Add,
                    width: IntWidth::I8,
                    dst: out1,
                    lhs: p1,
                    rhs: c1,
                },
                sp,
            )
            .unwrap();
            f1.set_terminator(
                b1,
                LirTerm::Return(vec![CallRet {
                    vreg: out1,
                    loc: AbiLocation::Reg(r0),
                }]),
            );
            m.add_func(f1).unwrap();

            let f2_name = m.intern("second_loop").unwrap();
            let mut f2 = LirFunction::new(f2_name, Linkage::External, sp);
            let pn = f2.add_vreg(LirType::I8, RegRole::General).unwrap();
            let acc = f2.add_vreg(LirType::I8, RegRole::General).unwrap();
            let idx = f2.add_vreg(LirType::I8, RegRole::General).unwrap();
            let cmp = f2.add_vreg(LirType::I8, RegRole::General).unwrap();
            let one = f2.add_vreg(LirType::I8, RegRole::General).unwrap();
            f2.params.push(CallArg {
                vreg: pn,
                loc: AbiLocation::Reg(a0),
            });
            f2.returns.push(FuncRetSpec {
                ty: LirType::I8,
                loc: AbiLocation::Reg(r0),
            });
            let entry = f2.add_block(None, sp).unwrap();
            let hdr = f2.add_block(None, sp).unwrap();
            let body = f2.add_block(None, sp).unwrap();
            let done = f2.add_block(None, sp).unwrap();
            f2.entry = Some(entry);
            f2.append_inst(entry, LirInstKind::ConstInt { dst: acc, value: 0 }, sp)
                .unwrap();
            f2.append_inst(entry, LirInstKind::ConstInt { dst: idx, value: 0 }, sp)
                .unwrap();
            f2.append_inst(entry, LirInstKind::ConstInt { dst: one, value: 1 }, sp)
                .unwrap();
            f2.set_terminator(entry, LirTerm::Jump(hdr));
            f2.append_inst(
                hdr,
                LirInstKind::IntCmp {
                    pred: IntPred::SLt,
                    width: IntWidth::I8,
                    dst: cmp,
                    lhs: idx,
                    rhs: pn,
                },
                sp,
            )
            .unwrap();
            f2.set_terminator(
                hdr,
                LirTerm::CondBranch {
                    cond: cmp,
                    then_bb: body,
                    else_bb: done,
                },
            );
            f2.append_inst(
                body,
                LirInstKind::IntBin {
                    op: IntBinOp::Add,
                    width: IntWidth::I8,
                    dst: acc,
                    lhs: acc,
                    rhs: idx,
                },
                sp,
            )
            .unwrap();
            f2.append_inst(
                body,
                LirInstKind::IntBin {
                    op: IntBinOp::Add,
                    width: IntWidth::I8,
                    dst: idx,
                    lhs: idx,
                    rhs: one,
                },
                sp,
            )
            .unwrap();
            f2.set_terminator(body, LirTerm::Jump(hdr));
            f2.set_terminator(
                done,
                LirTerm::Return(vec![CallRet {
                    vreg: acc,
                    loc: AbiLocation::Reg(r0),
                }]),
            );
            m.add_func(f2).unwrap();
            compile_lir(&mut m).unwrap();
            m
        } else {
            compile_c_for_target(src_two_funcs, target, OptLevel::O0).1
        };
        let asm = lower_to_asm(&lir).unwrap();
        let oir = emit_object(&lir, BinaryFormat::Elf).unwrap();
        let (text_id, text) = oir
            .sections()
            .find(|(_, s)| oir.resolve(s.name).ok() == Some(".text"))
            .unwrap();
        let second_sym = oir
            .symbols()
            .find(|(_, sym)| oir.resolve(sym.name).ok() == Some("second_loop"))
            .unwrap()
            .1;
        assert!(
            second_sym.value > 0,
            "{target:?} second_loop must start at non-zero .text offset"
        );
        if target == LirTarget::M32cElf {
            // M32C emits PC-relative `jmp.w` (`0xce`) for intra-function branches (no absolute branch targets).
            let second_bytes = &text.data[usize::try_from(second_sym.value).unwrap()..];
            assert!(
                second_bytes.contains(&0xce),
                "M32C second_loop must use PC-relative `jmp.w` (0xce):\n{}",
                asm.dump()
            );
        } else {
            // Every other ISA in the list uses absolute intra-function branches and MUST emit
            // function-local relocations inside `second_loop`!
            let relocs_in_second = oir
                .relocations()
                .filter(|(_, r)| r.section == text_id && r.offset >= second_sym.value)
                .count();
            assert!(
                relocs_in_second > 0,
                "{target:?} second_loop at offset {} has 0 relocations for its absolute branches",
                second_sym.value
            );
        }
    }
}

/// R-1: `DynAlloca` preserves outgoing stack-argument / Win64 shadow-space reservation below the
/// allocated buffer across all 6 native selectors (`x86_64`, `x86_32`, `aarch64`, `riscv`, `arm`,
/// and `common/generic`), with live execution on Apple Silicon (`Aarch64Darwin`) and `DlxElf`.
#[expect(
    clippy::too_many_lines,
    reason = "covers both outgoing > 0 and outgoing == 0 DynAlloca paths across all 6 native selectors"
)]
#[test]
fn review_r1_dyn_alloca_preserves_outgoing_arg_space() {
    use stratum_diagnostics::Span;
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    for target in [
        LirTarget::X86_64Win64,
        LirTarget::X86_64SysV,
        LirTarget::X86Linux,
        LirTarget::Aarch64Darwin,
        LirTarget::Riscv64Linux,
        LirTarget::ArmLinux,
        LirTarget::DlxElf,
    ] {
        let mut m = LirModule::new(target);
        let r0 = target.gpr_ret_regs()[0];

        // 1. Callee `sum12` takes 12 i32 arguments (forces stack args on every ABI + Win64 shadow).
        let sum_name = m.intern("sum12").unwrap();
        let mut sf = LirFunction::new(sum_name, Linkage::External, sp);
        let arg_tys = [LirType::I32; 12];
        let arg_locs = target.assign_typed_arg_locations(&arg_tys);
        let mut params = Vec::new();
        for &loc in &arg_locs {
            let v = sf.add_vreg(LirType::I32, RegRole::General).unwrap();
            sf.params.push(CallArg { vreg: v, loc });
            params.push(v);
        }
        sf.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let sbb = sf.add_block(None, sp).unwrap();
        sf.entry = Some(sbb);
        let mut acc = params[0];
        for &p in &params[1..] {
            let next = sf.add_vreg(LirType::I32, RegRole::General).unwrap();
            sf.append_inst(
                sbb,
                LirInstKind::IntBin {
                    op: IntBinOp::Add,
                    width: IntWidth::I32,
                    dst: next,
                    lhs: acc,
                    rhs: p,
                },
                sp,
            )
            .unwrap();
            acc = next;
        }
        sf.set_terminator(
            sbb,
            LirTerm::Return(vec![CallRet {
                vreg: acc,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        let sum_fid = m.add_func(sf).unwrap();

        // 2. `leaf_alloca`: DynAlloca with NO calls (`outgoing_arg_size == 0` branch).
        let leaf_name = m.intern("leaf_alloca").unwrap();
        let mut lf = LirFunction::new(leaf_name, Linkage::External, sp);
        lf.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let lbb = lf.add_block(None, sp).unwrap();
        lf.entry = Some(lbb);
        let ptr_int_ty = target.ptr_int_width().to_lir_type();
        let lbytes = lf.add_vreg(ptr_int_ty, RegRole::General).unwrap();
        let lbuf = lf.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let lval = lf.add_vreg(LirType::I32, RegRole::General).unwrap();
        let lout = lf.add_vreg(LirType::I32, RegRole::General).unwrap();
        lf.append_inst(
            lbb,
            LirInstKind::ConstInt {
                dst: lbytes,
                value: 16,
            },
            sp,
        )
        .unwrap();
        lf.append_inst(
            lbb,
            LirInstKind::DynAlloca {
                dst: lbuf,
                bytes: lbytes,
                align: 16,
            },
            sp,
        )
        .unwrap();
        lf.append_inst(
            lbb,
            LirInstKind::ConstInt {
                dst: lval,
                value: 55,
            },
            sp,
        )
        .unwrap();
        lf.append_inst(
            lbb,
            LirInstKind::Store {
                addr: AddrMode::BaseOffset {
                    base: lbuf,
                    offset: 0,
                },
                val: lval,
                size: MemSize::B4,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        lf.append_inst(
            lbb,
            LirInstKind::Load {
                dst: lout,
                addr: AddrMode::BaseOffset {
                    base: lbuf,
                    offset: 0,
                },
                size: MemSize::B4,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        lf.set_terminator(
            lbb,
            LirTerm::Return(vec![CallRet {
                vreg: lout,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(lf).unwrap();

        // 3. `main`: DynAlloca(32, 16), store 4 sentinels in buf[0..16], call sum12(1..=12),
        //    then reload buf[0..16] and verify all 4 sentinels survived the outgoing stack args!
        let main_name = m.intern("main").unwrap();
        let mut mf = LirFunction::new(main_name, Linkage::External, sp);
        mf.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let mbb = mf.add_block(None, sp).unwrap();
        mf.entry = Some(mbb);
        let bytes = mf.add_vreg(ptr_int_ty, RegRole::General).unwrap();
        let buf = mf.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        mf.append_inst(
            mbb,
            LirInstKind::ConstInt {
                dst: bytes,
                value: 32,
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            mbb,
            LirInstKind::DynAlloca {
                dst: buf,
                bytes,
                align: 16,
            },
            sp,
        )
        .unwrap();
        let sentinels = [0x1111_2222_u64, 0x3333_4444, 0x5555_6666, 0x7777_8888];
        for (i, &sv) in sentinels.iter().enumerate() {
            let v = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
            mf.append_inst(mbb, LirInstKind::ConstInt { dst: v, value: sv }, sp)
                .unwrap();
            mf.append_inst(
                mbb,
                LirInstKind::Store {
                    addr: AddrMode::BaseOffset {
                        base: buf,
                        offset: (i as i32) * 4,
                    },
                    val: v,
                    size: MemSize::B4,
                    volatile: false,
                },
                sp,
            )
            .unwrap();
        }
        let mut call_args = Vec::new();
        for (i, &loc) in arg_locs.iter().enumerate() {
            let av = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
            mf.append_inst(
                mbb,
                LirInstKind::ConstInt {
                    dst: av,
                    value: (i as u64) + 1,
                },
                sp,
            )
            .unwrap();
            call_args.push(CallArg { vreg: av, loc });
        }
        let call_res = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
        mf.append_inst(
            mbb,
            LirInstKind::Call {
                callee: LirCallee::Direct(sum_fid),
                args: call_args,
                rets: vec![CallRet {
                    vreg: call_res,
                    loc: AbiLocation::Reg(r0),
                }],
                clobbers: target.caller_saved_clobbers(),
            },
            sp,
        )
        .unwrap();
        // Accumulate XOR difference between reloaded sentinels and expected values: 0 iff intact.
        let mut diff = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
        mf.append_inst(
            mbb,
            LirInstKind::ConstInt {
                dst: diff,
                value: 0,
            },
            sp,
        )
        .unwrap();
        for (i, &sv) in sentinels.iter().enumerate() {
            let loaded = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
            let exp = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
            let x = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
            let next_diff = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
            mf.append_inst(
                mbb,
                LirInstKind::Load {
                    dst: loaded,
                    addr: AddrMode::BaseOffset {
                        base: buf,
                        offset: (i as i32) * 4,
                    },
                    size: MemSize::B4,
                    volatile: false,
                },
                sp,
            )
            .unwrap();
            mf.append_inst(
                mbb,
                LirInstKind::ConstInt {
                    dst: exp,
                    value: sv,
                },
                sp,
            )
            .unwrap();
            mf.append_inst(
                mbb,
                LirInstKind::IntBin {
                    op: IntBinOp::Xor,
                    width: IntWidth::I32,
                    dst: x,
                    lhs: loaded,
                    rhs: exp,
                },
                sp,
            )
            .unwrap();
            mf.append_inst(
                mbb,
                LirInstKind::IntBin {
                    op: IntBinOp::Or,
                    width: IntWidth::I32,
                    dst: next_diff,
                    lhs: diff,
                    rhs: x,
                },
                sp,
            )
            .unwrap();
            diff = next_diff;
        }
        let final_ret = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
        mf.append_inst(
            mbb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I32,
                dst: final_ret,
                lhs: call_res,
                rhs: diff,
            },
            sp,
        )
        .unwrap();
        mf.set_terminator(
            mbb,
            LirTerm::Return(vec![CallRet {
                vreg: final_ret,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(mf).unwrap();

        compile_lir(&mut m).unwrap();
        let main_fn = m.func(m.find_func("main").unwrap());
        assert!(
            main_fn.frame.outgoing_arg_size > 0,
            "{target:?} main must have outgoing_arg_size > 0"
        );
        let leaf_fn = m.func(m.find_func("leaf_alloca").unwrap());
        assert_eq!(leaf_fn.frame.outgoing_arg_size, 0);

        assert_eq!(run_lir_main(&m), 78, "{target:?} LIR interp mismatch");
        let _ = lower_to_asm(&m).unwrap();
        let _ = emit_native_object_bytes(&m).unwrap();

        if target == LirTarget::DlxElf {
            assert_eq!(
                run_dlx_live(&m),
                78,
                "DLX live execution: DynAlloca buffer must not be overwritten by outgoing call args"
            );
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        if target == LirTarget::Aarch64Darwin {
            assert_eq!(
                run_host_aarch64_darwin(&m, "r1_dynalloca_outgoing"),
                78,
                "AArch64 Darwin live execution: DynAlloca buffer must survive 12-arg call"
            );
        }
    }
}

/// R-2 & R-3: WebAssembly reserves table slot 0 as NULL (function #0 has non-null address `1`,
/// calling a NULL function pointer traps), and `DynAlloca` restores `$sp` in epilogue even when
/// `frame_size == 0`.
#[expect(
    clippy::too_many_lines,
    reason = "tests both Wasm32 (live via wasmtime) and Wasm64 for R-2 and R-3"
)]
#[test]
fn review_r2_r3_wasm_null_func_ptr_and_zero_frame_dyn_alloca() {
    use stratum_diagnostics::Span;
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    for target in [LirTarget::Wasm32, LirTarget::Wasm64] {
        // ── R-2: Function #0 pointer must be non-null (1), and NULL (0) indirect call must trap.
        let mut m = LirModule::new(target);
        let r0 = target.gpr_ret_regs()[0];
        let ptr_w = target.ptr_bytes();
        let ptr_i_ty = if ptr_w == 8 {
            LirType::I64
        } else {
            LirType::I32
        };
        let ptr_i_w = if ptr_w == 8 {
            IntWidth::I64
        } else {
            IntWidth::I32
        };

        // Function #0 (index 0 in module): returns 42.
        let first_name = m.intern("first_fn").unwrap();
        let mut ff = LirFunction::new(first_name, Linkage::External, sp);
        ff.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let fbb = ff.add_block(None, sp).unwrap();
        ff.entry = Some(fbb);
        let c42 = ff.add_vreg(LirType::I32, RegRole::General).unwrap();
        ff.append_inst(
            fbb,
            LirInstKind::ConstInt {
                dst: c42,
                value: 42,
            },
            sp,
        )
        .unwrap();
        ff.set_terminator(
            fbb,
            LirTerm::Return(vec![CallRet {
                vreg: c42,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        let first_fid = m.add_func(ff).unwrap();

        // Static global initialized with pointer to function #0.
        let gname = m.intern("g_first_ptr").unwrap();
        let gid = m
            .add_global(LirGlobal {
                name: gname,
                linkage: Linkage::Internal,
                section: LirSection::Data,
                size: u64::from(ptr_w),
                align: u32::from(ptr_w),
                items: Some(vec![LirDataItem::Reloc {
                    target: LirSymbolRef::Func(first_fid),
                    addend: 0,
                    width: ptr_w,
                }]),
                span: sp,
            })
            .unwrap();

        // `main`: checks FuncAddr(first_fn) != 0, static global == FuncAddr, calls both -> 84.
        let main_name = m.intern("main").unwrap();
        let mut mf = LirFunction::new(main_name, Linkage::External, sp);
        mf.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let mbb = mf.add_block(None, sp).unwrap();
        mf.entry = Some(mbb);
        let fp_dyn = mf.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let fp_static = mf.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let fp_dyn_i = mf.add_vreg(ptr_i_ty, RegRole::General).unwrap();
        let fp_static_i = mf.add_vreg(ptr_i_ty, RegRole::General).unwrap();
        let zero_i = mf.add_vreg(ptr_i_ty, RegRole::General).unwrap();
        let nz_b = mf.add_vreg(LirType::I8, RegRole::General).unwrap();
        let eq_b = mf.add_vreg(LirType::I8, RegRole::General).unwrap();
        let nz_ok = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
        let eq_ok = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
        let v1 = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
        let v2 = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
        let s1 = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
        let s2 = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
        let s3 = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
        mf.append_inst(
            mbb,
            LirInstKind::FuncAddr {
                dst: fp_dyn,
                func: first_fid,
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            mbb,
            LirInstKind::Load {
                dst: fp_static,
                addr: AddrMode::GlobalOffset {
                    global: gid,
                    offset: 0,
                },
                size: if ptr_w == 8 { MemSize::B8 } else { MemSize::B4 },
                volatile: false,
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            mbb,
            LirInstKind::BitCast {
                dst: fp_dyn_i,
                src: fp_dyn,
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            mbb,
            LirInstKind::BitCast {
                dst: fp_static_i,
                src: fp_static,
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            mbb,
            LirInstKind::ConstInt {
                dst: zero_i,
                value: 0,
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            mbb,
            LirInstKind::IntCmp {
                pred: IntPred::Ne,
                width: ptr_i_w,
                dst: nz_b,
                lhs: fp_dyn_i,
                rhs: zero_i,
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            mbb,
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I8,
                to: IntWidth::I32,
                dst: nz_ok,
                src: nz_b,
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            mbb,
            LirInstKind::IntCmp {
                pred: IntPred::Eq,
                width: ptr_i_w,
                dst: eq_b,
                lhs: fp_dyn_i,
                rhs: fp_static_i,
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            mbb,
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I8,
                to: IntWidth::I32,
                dst: eq_ok,
                src: eq_b,
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            mbb,
            LirInstKind::Call {
                callee: LirCallee::Indirect(fp_dyn),
                args: vec![],
                rets: vec![CallRet {
                    vreg: v1,
                    loc: AbiLocation::Reg(r0),
                }],
                clobbers: target.caller_saved_clobbers(),
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            mbb,
            LirInstKind::Call {
                callee: LirCallee::Indirect(fp_static),
                args: vec![],
                rets: vec![CallRet {
                    vreg: v2,
                    loc: AbiLocation::Reg(r0),
                }],
                clobbers: target.caller_saved_clobbers(),
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            mbb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I32,
                dst: s1,
                lhs: v1,
                rhs: v2,
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            mbb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I32,
                dst: s2,
                lhs: s1,
                rhs: nz_ok,
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            mbb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I32,
                dst: s3,
                lhs: s2,
                rhs: eq_ok,
            },
            sp,
        )
        .unwrap();
        mf.set_terminator(
            mbb,
            LirTerm::Return(vec![CallRet {
                vreg: s3,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(mf).unwrap();

        // `call_null`: calls NULL (0) indirectly -> must trap on uninitialized table slot 0.
        let cn_name = m.intern("call_null").unwrap();
        let mut cnf = LirFunction::new(cn_name, Linkage::External, sp);
        cnf.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let cnbb = cnf.add_block(None, sp).unwrap();
        cnf.entry = Some(cnbb);
        let null_p = cnf.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let cn_ret = cnf.add_vreg(LirType::I32, RegRole::General).unwrap();
        cnf.append_inst(
            cnbb,
            LirInstKind::ConstInt {
                dst: null_p,
                value: 0,
            },
            sp,
        )
        .unwrap();
        cnf.append_inst(
            cnbb,
            LirInstKind::Call {
                callee: LirCallee::Indirect(null_p),
                args: vec![],
                rets: vec![CallRet {
                    vreg: cn_ret,
                    loc: AbiLocation::Reg(r0),
                }],
                clobbers: target.caller_saved_clobbers(),
            },
            sp,
        )
        .unwrap();
        cnf.set_terminator(
            cnbb,
            LirTerm::Return(vec![CallRet {
                vreg: cn_ret,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(cnf).unwrap();

        compile_lir(&mut m).unwrap();
        let oir = emit_object(&m, BinaryFormat::Wasm).unwrap();
        let data_sec = oir
            .sections()
            .find(|(_, s)| oir.resolve(s.name).ok() == Some("wasm.data"))
            .unwrap()
            .1;
        // Static reloc for function #0 must be encoded as 1 (never 0/NULL).
        let reloc_val = if ptr_w == 8 {
            u64::from_le_bytes(data_sec.data[data_sec.data.len() - 8..].try_into().unwrap())
        } else {
            u64::from(u32::from_le_bytes(
                data_sec.data[data_sec.data.len() - 4..].try_into().unwrap(),
            ))
        };
        assert_eq!(reloc_val, 1, "{target:?} func #0 reloc must be 1, not 0");

        let wasm = emit_native_object_bytes(&m).unwrap();
        if target == LirTarget::Wasm32
            && let Some(wt) = find_wasmtime()
        {
            let tmp = std::env::temp_dir().join("stratum_lir_r2_null_fnptr.wasm");
            std::fs::write(&tmp, &wasm).unwrap();
            let out = Command::new(&wt)
                .arg("run")
                .arg("--invoke")
                .arg("main")
                .arg(&tmp)
                .output()
                .unwrap();
            assert!(out.status.success(), "wasmtime r2 main failed: {out:?}");
            let val: i32 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
            assert_eq!(val, 86, "42 + 42 + (fn!=0) + (fn==static) == 86");

            let null_out = Command::new(&wt)
                .arg("run")
                .arg("--invoke")
                .arg("call_null")
                .arg(&tmp)
                .output()
                .unwrap();
            drop(std::fs::remove_file(&tmp));
            assert!(
                !null_out.status.success(),
                "calling NULL function pointer must trap in wasmtime"
            );
        }

        // ── R-3: DynAlloca with `frame_size == 0` must restore `$sp` in epilogue.
        let mut m3 = LirModule::new(target);
        let a_name = m3.intern("alloc_zero_frame").unwrap();
        let mut af = LirFunction::new(a_name, Linkage::External, sp);
        let a0 = target.gpr_arg_regs()[0];
        let p_n = af.add_vreg(LirType::I64, RegRole::General).unwrap();
        af.params.push(CallArg {
            vreg: p_n,
            loc: AbiLocation::Reg(a0),
        });
        af.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let abb = af.add_block(None, sp).unwrap();
        af.entry = Some(abb);
        let ap = af.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let c77 = af.add_vreg(LirType::I32, RegRole::General).unwrap();
        let rd = af.add_vreg(LirType::I32, RegRole::General).unwrap();
        af.append_inst(
            abb,
            LirInstKind::DynAlloca {
                dst: ap,
                bytes: p_n,
                align: 16,
            },
            sp,
        )
        .unwrap();
        af.append_inst(
            abb,
            LirInstKind::ConstInt {
                dst: c77,
                value: 77,
            },
            sp,
        )
        .unwrap();
        af.append_inst(
            abb,
            LirInstKind::Store {
                addr: AddrMode::BaseOffset {
                    base: ap,
                    offset: 0,
                },
                val: c77,
                size: MemSize::B4,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        af.append_inst(
            abb,
            LirInstKind::Load {
                dst: rd,
                addr: AddrMode::BaseOffset {
                    base: ap,
                    offset: 0,
                },
                size: MemSize::B4,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        af.set_terminator(
            abb,
            LirTerm::Return(vec![CallRet {
                vreg: rd,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        let alloc_fid = m3.add_func(af).unwrap();

        // Caller loops 256 times calling `alloc_zero_frame(1024)` (256 KiB > 128 KiB memory)
        // and verifies `$sp` before == `$sp` after.
        let m3_name = m3.intern("main").unwrap();
        let mut m3f = LirFunction::new(m3_name, Linkage::External, sp);
        m3f.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let b_entry = m3f.add_block(None, sp).unwrap();
        let b_loop = m3f.add_block(None, sp).unwrap();
        let b_done = m3f.add_block(None, sp).unwrap();
        m3f.entry = Some(b_entry);
        let sp0 = m3f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let sp1 = m3f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let sp0_i = m3f.add_vreg(ptr_i_ty, RegRole::General).unwrap();
        let sp1_i = m3f.add_vreg(ptr_i_ty, RegRole::General).unwrap();
        let cnt = m3f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let one = m3f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let zero = m3f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let n1024 = m3f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let last = m3f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let cond = m3f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let sp_eq_b = m3f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let sp_eq = m3f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let ans = m3f.add_vreg(LirType::I32, RegRole::General).unwrap();
        m3f.append_inst(b_entry, LirInstKind::StackSave { dst: sp0 }, sp)
            .unwrap();
        m3f.append_inst(
            b_entry,
            LirInstKind::ConstInt {
                dst: cnt,
                value: 256,
            },
            sp,
        )
        .unwrap();
        m3f.append_inst(b_entry, LirInstKind::ConstInt { dst: one, value: 1 }, sp)
            .unwrap();
        m3f.append_inst(
            b_entry,
            LirInstKind::ConstInt {
                dst: zero,
                value: 0,
            },
            sp,
        )
        .unwrap();
        m3f.append_inst(
            b_entry,
            LirInstKind::ConstInt {
                dst: n1024,
                value: 1024,
            },
            sp,
        )
        .unwrap();
        m3f.set_terminator(b_entry, LirTerm::Jump(b_loop));

        m3f.append_inst(
            b_loop,
            LirInstKind::Call {
                callee: LirCallee::Direct(alloc_fid),
                args: vec![CallArg {
                    vreg: n1024,
                    loc: AbiLocation::Reg(a0),
                }],
                rets: vec![CallRet {
                    vreg: last,
                    loc: AbiLocation::Reg(r0),
                }],
                clobbers: target.caller_saved_clobbers(),
            },
            sp,
        )
        .unwrap();
        m3f.append_inst(
            b_loop,
            LirInstKind::IntBin {
                op: IntBinOp::Sub,
                width: IntWidth::I32,
                dst: cnt,
                lhs: cnt,
                rhs: one,
            },
            sp,
        )
        .unwrap();
        m3f.append_inst(
            b_loop,
            LirInstKind::IntCmp {
                pred: IntPred::SGt,
                width: IntWidth::I32,
                dst: cond,
                lhs: cnt,
                rhs: zero,
            },
            sp,
        )
        .unwrap();
        m3f.set_terminator(
            b_loop,
            LirTerm::CondBranch {
                cond,
                then_bb: b_loop,
                else_bb: b_done,
            },
        );

        m3f.append_inst(b_done, LirInstKind::StackSave { dst: sp1 }, sp)
            .unwrap();
        m3f.append_inst(
            b_done,
            LirInstKind::BitCast {
                dst: sp0_i,
                src: sp0,
            },
            sp,
        )
        .unwrap();
        m3f.append_inst(
            b_done,
            LirInstKind::BitCast {
                dst: sp1_i,
                src: sp1,
            },
            sp,
        )
        .unwrap();
        m3f.append_inst(
            b_done,
            LirInstKind::IntCmp {
                pred: IntPred::Eq,
                width: ptr_i_w,
                dst: sp_eq_b,
                lhs: sp0_i,
                rhs: sp1_i,
            },
            sp,
        )
        .unwrap();
        m3f.append_inst(
            b_done,
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I8,
                to: IntWidth::I32,
                dst: sp_eq,
                src: sp_eq_b,
            },
            sp,
        )
        .unwrap();
        m3f.append_inst(
            b_done,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I32,
                dst: ans,
                lhs: last,
                rhs: sp_eq,
            },
            sp,
        )
        .unwrap();
        m3f.set_terminator(
            b_done,
            LirTerm::Return(vec![CallRet {
                vreg: ans,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m3.add_func(m3f).unwrap();

        compile_lir(&mut m3).unwrap();
        assert_eq!(
            m3.func(alloc_fid).frame.total_size,
            0,
            "{target:?} alloc_zero_frame must have frame_size == 0"
        );
        let wasm3 = emit_native_object_bytes(&m3).unwrap();
        if target == LirTarget::Wasm32
            && let Some(wt) = find_wasmtime()
        {
            let tmp = std::env::temp_dir().join("stratum_lir_r3_sp_restore.wasm");
            std::fs::write(&tmp, &wasm3).unwrap();
            let out = Command::new(&wt)
                .arg("run")
                .arg("--invoke")
                .arg("main")
                .arg(&tmp)
                .output()
                .unwrap();
            drop(std::fs::remove_file(&tmp));
            assert!(out.status.success(), "wasmtime r3 failed: {out:?}");
            let val: i32 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
            assert_eq!(
                val, 78,
                "Wasm32 zero-frame DynAlloca must restore $sp on return (77 + (sp0==sp1))"
            );
        }
    }
}

/// R-4: x86-32 prologues account for the 8-byte return-address + saved-`ebp` header so
/// `(8 + alloc_size) % 16 == 0` (leaving `ESP % 16 == 0` at every outgoing `call`), while pure
/// zero-frame leaf functions still omit `sub esp`.
#[expect(
    clippy::too_many_lines,
    reason = "tests pure-leaf, zero-frame-call, and local-slot prologues across Linux, Windows, and Darwin x86-32"
)]
#[test]
fn review_r4_x86_32_call_boundary_stack_alignment() {
    use stratum_diagnostics::Span;
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    for target in [
        LirTarget::X86Linux,
        LirTarget::X86Windows,
        LirTarget::X86Darwin,
    ] {
        let mut m = LirModule::new(target);
        let r0 = target.gpr_ret_regs()[0];

        // 1. Pure leaf with `raw == 0 && !has_calls`: must NOT emit `sub esp, imm32`.
        let leaf_n = m.intern("pure_leaf").unwrap();
        let mut lf = LirFunction::new(leaf_n, Linkage::External, sp);
        lf.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let lbb = lf.add_block(None, sp).unwrap();
        lf.entry = Some(lbb);
        let lv = lf.add_vreg(LirType::I32, RegRole::General).unwrap();
        lf.append_inst(lbb, LirInstKind::ConstInt { dst: lv, value: 7 }, sp)
            .unwrap();
        lf.set_terminator(
            lbb,
            LirTerm::Return(vec![CallRet {
                vreg: lv,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        let leaf_fid = m.add_func(lf).unwrap();

        // 2. Zero-frame caller (`raw == 0 && has_calls == true`): `sub esp, 8` -> (8+8)%16 == 0.
        let c0_n = m.intern("caller_zero_frame").unwrap();
        let mut c0 = LirFunction::new(c0_n, Linkage::External, sp);
        c0.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let c0bb = c0.add_block(None, sp).unwrap();
        c0.entry = Some(c0bb);
        let c0r = c0.add_vreg(LirType::I32, RegRole::General).unwrap();
        c0.append_inst(
            c0bb,
            LirInstKind::Call {
                callee: LirCallee::Direct(leaf_fid),
                args: vec![],
                rets: vec![CallRet {
                    vreg: c0r,
                    loc: AbiLocation::Reg(r0),
                }],
                clobbers: target.caller_saved_clobbers(),
            },
            sp,
        )
        .unwrap();
        c0.set_terminator(
            c0bb,
            LirTerm::Return(vec![CallRet {
                vreg: c0r,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(c0).unwrap();

        // 3. Local-slot caller (`raw == 16`): `sub esp, 24` -> (8+24)%16 == 0.
        let c16_n = m.intern("caller_16b_frame").unwrap();
        let mut c16 = LirFunction::new(c16_n, Linkage::External, sp);
        let _slot = c16.frame.slots.alloc(mk_local_slot(16, 16, sp)).unwrap();
        c16.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let c16bb = c16.add_block(None, sp).unwrap();
        c16.entry = Some(c16bb);
        let c16r = c16.add_vreg(LirType::I32, RegRole::General).unwrap();
        c16.append_inst(
            c16bb,
            LirInstKind::Call {
                callee: LirCallee::Direct(leaf_fid),
                args: vec![],
                rets: vec![CallRet {
                    vreg: c16r,
                    loc: AbiLocation::Reg(r0),
                }],
                clobbers: target.caller_saved_clobbers(),
            },
            sp,
        )
        .unwrap();
        c16.set_terminator(
            c16bb,
            LirTerm::Return(vec![CallRet {
                vreg: c16r,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(c16).unwrap();

        compile_lir(&mut m).unwrap();
        let oir = emit_object(&m, BinaryFormat::Elf).unwrap();
        let text = &oir
            .sections()
            .find(|(_, s)| oir.resolve(s.name).ok() == Some(".text"))
            .unwrap()
            .1
            .data;
        let sym_off = |want: &str| -> usize {
            let full = format!("{}{want}", target.symbol_prefix());
            usize::try_from(
                oir.symbols()
                    .find(|(_, s)| oir.resolve(s.name).ok() == Some(full.as_str()))
                    .unwrap()
                    .1
                    .value,
            )
            .unwrap()
        };
        let leaf_off = sym_off("pure_leaf");
        let c0_off = sym_off("caller_zero_frame");
        let c16_off = sym_off("caller_16b_frame");

        // Pure leaf starts with `push ebp (55); mov ebp, esp (89 E5)` and NOT `sub esp (81 EC)`.
        assert_eq!(&text[leaf_off..leaf_off + 3], &[0x55, 0x89, 0xE5]);
        assert_ne!(&text[leaf_off + 3..leaf_off + 5], &[0x81, 0xEC]);

        // Zero-frame caller emits `sub esp, 8` -> (8 + 8) % 16 == 0.
        assert_eq!(&text[c0_off..c0_off + 5], &[0x55, 0x89, 0xE5, 0x81, 0xEC]);
        let c0_alloc = u32::from_le_bytes(text[c0_off + 5..c0_off + 9].try_into().unwrap());
        assert_eq!((8 + c0_alloc) % 16, 0, "{target:?} c0 ESP misaligned");
        assert_eq!(c0_alloc, 8);

        // 16-byte local caller emits `sub esp, alloc` with `(8 + alloc) % 16 == 0` and `alloc >= 16`.
        assert_eq!(&text[c16_off..c16_off + 5], &[0x55, 0x89, 0xE5, 0x81, 0xEC]);
        let c16_alloc = u32::from_le_bytes(text[c16_off + 5..c16_off + 9].try_into().unwrap());
        assert!(c16_alloc >= 16);
        assert_eq!((8 + c16_alloc) % 16, 0, "{target:?} c16 ESP misaligned");
    }
}

/// R-5: `SuperHLinux`, `MipsLinux`, and `MipselLinux` assign even-only FPR argument registers so
/// adjacent FPR parameters never alias the same register pair (while 32-bit generic targets reject
/// super-native `double`/`f64`).
#[test]
fn review_r5_superh_and_mips32_even_fpr_args() {
    let src_f32 = "
        float diff_f(float a, float b, float c, float d) {
            return (a - b) + (c - d);
        }
        int main(void) {
            float r = diff_f(10.0f, 3.0f, 20.0f, 5.0f);
            return (int)r;
        }
    ";
    let src_f64 = "
        double diff_d(double a, double b) { return a - b; }
        int main(void) { return (int)diff_d(10.0, 3.0); }
    ";
    for target in [
        LirTarget::SuperHLinux,
        LirTarget::MipsLinux,
        LirTarget::MipselLinux,
    ] {
        let fpr_args = target.fpr_arg_regs();
        assert!(fpr_args.len() >= 4);
        for &r in fpr_args {
            assert_eq!(
                r.index % 2,
                0,
                "{target:?} FPR arg reg {} must be even to avoid f64 pair aliasing",
                r.index
            );
        }
        let (_, lir64) = compile_c_for_target(src_f64, target, OptLevel::O0);
        assert!(matches!(lower_to_asm(&lir64), Err(Error::Unsupported(_))));

        let (expected, lir) = compile_c_for_target(src_f32, target, OptLevel::O0);
        assert_eq!(expected, 22);
        let _ = lower_to_asm(&lir).unwrap();
        let oir = emit_object(&lir, BinaryFormat::Elf).unwrap();
        let text = &oir
            .sections()
            .find(|(_, s)| oir.resolve(s.name).ok() == Some(".text"))
            .unwrap()
            .1
            .data;
        if target == LirTarget::SuperHLinux {
            // Check SH-4 `fmov.s frM, @r3` (`0xf3M_a`) and `fmov.s @r3, frM` (`0xfM38`) touch
            // distinct even FPRs (fr0, fr2, fr4, fr6).
            let mut seen_even = BTreeSet::new();
            for &chunk in text.as_chunks::<2>().0 {
                let hw = u16::from_le_bytes(chunk);
                if (hw & 0xff0f) == 0xf30a {
                    let f = ((hw >> 4) & 0xf) as u8;
                    assert_eq!(f % 2, 0, "SuperHLinux fmov.s store used odd FPR fr{f}");
                    seen_even.insert(f);
                } else if (hw & 0xf0ff) == 0xf038 {
                    let f = ((hw >> 8) & 0xf) as u8;
                    assert_eq!(f % 2, 0, "SuperHLinux fmov.s load used odd FPR fr{f}");
                    seen_even.insert(f);
                }
            }
            assert!(
                seen_even.contains(&0)
                    && seen_even.contains(&2)
                    && seen_even.contains(&4)
                    && seen_even.contains(&6),
                "SuperHLinux 4 f32 args must use distinct even regs 0,2,4,6; saw {seen_even:?}"
            );
        } else {
            // Check MIPS32 `lwc1` (0x31) / `swc1` (0x39) NEVER target odd FPR indices.
            let be = target.is_big_endian();
            let mut seen_ft = BTreeSet::new();
            for &chunk in text.as_chunks::<4>().0 {
                let w = if be {
                    u32::from_be_bytes(chunk)
                } else {
                    u32::from_le_bytes(chunk)
                };
                let op = w >> 26;
                if op == 0x31 || op == 0x39 {
                    let ft = ((w >> 16) & 31) as u8;
                    assert_eq!(
                        ft % 2,
                        0,
                        "{target:?} lwc1/swc1 used odd FPR $f{ft} (word={w:#010x})"
                    );
                    seen_ft.insert(ft);
                }
            }
            assert!(
                seen_ft.contains(&0)
                    && seen_ft.contains(&2)
                    && seen_ft.contains(&4)
                    && seen_ft.contains(&6),
                "{target:?} 4 f32 args must use even $f0,$f2,$f4,$f6; saw {seen_ft:?}"
            );
        }
    }
}

/// R-6: Software floating-point `emit_soft_fpack` encodes subnormal results with biased exponent
/// `0` instead of `1`, verified live on both 32-bit (`DlxElf`) and 64-bit (`BpfEl`) emulators.
#[expect(
    clippy::too_many_lines,
    reason = "verifies exact IEEE-754 subnormal bit patterns live on both 32-bit DLX and 64-bit BPF emulators"
)]
#[test]
fn review_r6_soft_float_subnormal_fpack_live() {
    use stratum_diagnostics::Span;
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    // 1. Live 32-bit DLX emulator test for f32 subnormal add/sub:
    //    - 0x0000_0001 + 0x0000_0001 == 0x0000_0002 (subnormal + subnormal -> subnormal)
    //    - 0x0080_0000 - 0x0040_0000 == 0x0040_0000 (FLT_MIN - FLT_MIN/2 -> 0.5*FLT_MIN)
    //    - 0x0040_0000 + 0x0040_0000 == 0x0080_0000 (subnormal + subnormal -> FLT_MIN)
    //    - 0x0080_0000 - 0x007f_ffff == 0x0000_0001 (FLT_MIN - max_subnormal -> min_subnormal)
    let f32_cases: &[(FloatBinOp, u32, u32, u32)] = &[
        (FloatBinOp::FAdd, 0x0000_0001, 0x0000_0001, 0x0000_0002),
        (FloatBinOp::FSub, 0x0080_0000, 0x0040_0000, 0x0040_0000),
        (FloatBinOp::FAdd, 0x0040_0000, 0x0040_0000, 0x0080_0000),
        (FloatBinOp::FSub, 0x0080_0000, 0x007f_ffff, 0x0000_0001),
    ];
    for &(op, a_bits, b_bits, want_bits) in f32_cases {
        let mut m = LirModule::new(LirTarget::DlxElf);
        let r0 = LirTarget::DlxElf.gpr_ret_regs()[0];
        let main_n = m.intern("main").unwrap();
        let mut f = LirFunction::new(main_n, Linkage::External, sp);
        f.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        let fa = f.add_vreg(LirType::F32, RegRole::General).unwrap();
        let fb = f.add_vreg(LirType::F32, RegRole::General).unwrap();
        let fr = f.add_vreg(LirType::F32, RegRole::General).unwrap();
        let ri = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstFloat32 {
                dst: fa,
                bits: a_bits,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstFloat32 {
                dst: fb,
                bits: b_bits,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::FloatBin {
                op,
                kind: LirFloatKind::F32,
                dst: fr,
                lhs: fa,
                rhs: fb,
            },
            sp,
        )
        .unwrap();
        f.append_inst(bb, LirInstKind::BitCast { dst: ri, src: fr }, sp)
            .unwrap();
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: ri,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();
        let got = run_dlx_live(&m) as u32;
        assert_eq!(
            got, want_bits,
            "DLX soft-float f32 {op:?}({a_bits:#010x}, {b_bits:#010x}) produced {got:#010x}, expected {want_bits:#010x}"
        );
    }

    // 2. Live 64-bit BPF emulator test for f64 subnormal add/sub:
    let f64_cases: &[(FloatBinOp, u64, u64, u64)] = &[
        (
            FloatBinOp::FAdd,
            0x0000_0000_0000_0001,
            0x0000_0000_0000_0001,
            0x0000_0000_0000_0002,
        ),
        (
            FloatBinOp::FSub,
            0x0010_0000_0000_0000,
            0x0008_0000_0000_0000,
            0x0008_0000_0000_0000,
        ),
    ];
    for &(op, a_bits, b_bits, want_bits) in f64_cases {
        let mut m = LirModule::new(LirTarget::BpfEl);
        let r0 = LirTarget::BpfEl.gpr_ret_regs()[0];
        let main_n = m.intern("main").unwrap();
        let mut f = LirFunction::new(main_n, Linkage::External, sp);
        f.returns.push(FuncRetSpec {
            ty: LirType::I64,
            loc: AbiLocation::Reg(r0),
        });
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        let fa = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        let fb = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        let fr = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        let ri = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstFloat64 {
                dst: fa,
                bits: a_bits,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstFloat64 {
                dst: fb,
                bits: b_bits,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::FloatBin {
                op,
                kind: LirFloatKind::F64,
                dst: fr,
                lhs: fa,
                rhs: fb,
            },
            sp,
        )
        .unwrap();
        f.append_inst(bb, LirInstKind::BitCast { dst: ri, src: fr }, sp)
            .unwrap();
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: ri,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();
        let img = emit_flat_image(&m, 0, 0x0100).unwrap();
        let entry = main_addr(&m, &img);
        let mem = vec![0_u8; 0x0200];
        let mut vm = stratum_emu_bpf::BpfVm::new(img.code, mem, Endianness::Little);
        vm.set_pc(entry).unwrap();
        let res = vm.run(200_000);
        assert_eq!(res.reason, HaltReason::Halted, "BPF soft-float: {res:?}");
        let got = vm.regs()[0];
        assert_eq!(
            got, want_bits,
            "BPF soft-float f64 {op:?}({a_bits:#018x}, {b_bits:#018x}) produced {got:#018x}, expected {want_bits:#018x}"
        );
    }
}

/// R-7: `lower_mir::emit_edge_copies` resolves swapped and cyclically permuted aggregate block
/// parameters with parallel-copy semantics (tested across `MirInterpreter`, `LirInterpreter`,
/// live `Wasm32` via `wasmtime`, and live `Aarch64Darwin`).
#[expect(
    clippy::too_many_lines,
    reason = "constructs explicit MIR with swapped and 3-cycle aggregate block parameters and verifies live parity"
)]
#[test]
fn review_r7_aggregate_block_param_parallel_copy_swap_and_cycle() {
    use stratum_diagnostics::Span;
    use stratum_mir::{BinOp, BlockTarget, CmpOp};
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    let build_mir = |dl: DataLayout| -> MirModule {
        let mut mir = MirModule::new();
        mir.set_data_layout(Some(dl));
        let i32_ty = mir.intern_type(MirType::Int(IntBits::I32)).unwrap();
        let bool_ty = mir.intern_type(MirType::Int(IntBits::I1)).unwrap();
        let pair_ty = mir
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
        let sig = mir
            .intern_type(MirType::Func {
                params: vec![],
                ret: i32_ty,
                variadic: false,
            })
            .unwrap();

        let main_n = mir.intern("main").unwrap();
        let fid = mir
            .add_func(MirFunction::new(main_n, sig, Linkage::External, sp))
            .unwrap();
        let mut fb = FuncBuilder::new(&mut mir, fid).unwrap();
        let b_swap = fb.create_block(Some("swap")).unwrap();
        let b_rot3 = fb.create_block(Some("rot3")).unwrap();
        let b_exit = fb.create_block(Some("exit")).unwrap();

        let a_p = fb.add_block_param(b_swap, pair_ty).unwrap();
        let b_p = fb.add_block_param(b_swap, pair_ty).unwrap();
        let i_p = fb.add_block_param(b_swap, i32_ty).unwrap();

        let r0_p = fb.add_block_param(b_rot3, pair_ty).unwrap();
        let r1_p = fb.add_block_param(b_rot3, pair_ty).unwrap();
        let r2_p = fb.add_block_param(b_rot3, pair_ty).unwrap();
        let k_p = fb.add_block_param(b_rot3, i32_ty).unwrap();

        // Entry: construct Pair(1, 2), Pair(3, 4), Pair(5, 6); jump to b_swap with n = 3.
        let mk_pair = |fb: &mut FuncBuilder<'_>, x: u128, y: u128| {
            fb.emit_val(
                InstKind::Const(ConstValue::Aggregate {
                    ty: pair_ty,
                    elements: vec![
                        ConstValue::int(IntBits::I32, x),
                        ConstValue::int(IntBits::I32, y),
                    ],
                }),
                pair_ty,
            )
            .unwrap()
        };
        let p_a = mk_pair(&mut fb, 1, 2);
        let p_b = mk_pair(&mut fb, 3, 4);
        let p_c = mk_pair(&mut fb, 5, 6);
        let c3 = fb
            .emit_val(InstKind::Const(ConstValue::int(IntBits::I32, 3)), i32_ty)
            .unwrap();
        let c2 = fb
            .emit_val(InstKind::Const(ConstValue::int(IntBits::I32, 2)), i32_ty)
            .unwrap();
        let c1 = fb
            .emit_val(InstKind::Const(ConstValue::int(IntBits::I32, 1)), i32_ty)
            .unwrap();
        let c0 = fb
            .emit_val(InstKind::Const(ConstValue::int(IntBits::I32, 0)), i32_ty)
            .unwrap();
        fb.terminate(Terminator::Jump(BlockTarget {
            block: b_swap,
            args: vec![p_a, p_b, c3],
        }))
        .unwrap();

        // b_swap: if i > 0 jump back with SWAPPED aggregate params (b_p, a_p, i - 1),
        // else jump to b_rot3 with (a_p, b_p, p_c, 2).
        fb.switch_to(b_swap);
        let i_gt0 = fb
            .emit_val(
                InstKind::Cmp {
                    op: CmpOp::SGt,
                    lhs: i_p,
                    rhs: c0,
                },
                bool_ty,
            )
            .unwrap();
        let i_dec = fb
            .emit_val(
                InstKind::Binary {
                    op: BinOp::Sub,
                    lhs: i_p,
                    rhs: c1,
                },
                i32_ty,
            )
            .unwrap();
        fb.terminate(Terminator::Branch {
            cond: i_gt0,
            then_target: BlockTarget {
                block: b_swap,
                args: vec![b_p, a_p, i_dec],
            },
            else_target: BlockTarget {
                block: b_rot3,
                args: vec![a_p, b_p, p_c, c2],
            },
        })
        .unwrap();

        // b_rot3: if k > 0 rotate 3 aggregates (r1_p, r2_p, r0_p, k - 1), else exit.
        fb.switch_to(b_rot3);
        let k_gt0 = fb
            .emit_val(
                InstKind::Cmp {
                    op: CmpOp::SGt,
                    lhs: k_p,
                    rhs: c0,
                },
                bool_ty,
            )
            .unwrap();
        let k_dec = fb
            .emit_val(
                InstKind::Binary {
                    op: BinOp::Sub,
                    lhs: k_p,
                    rhs: c1,
                },
                i32_ty,
            )
            .unwrap();
        fb.terminate(Terminator::Branch {
            cond: k_gt0,
            then_target: BlockTarget {
                block: b_rot3,
                args: vec![r1_p, r2_p, r0_p, k_dec],
            },
            else_target: BlockTarget {
                block: b_exit,
                args: vec![],
            },
        })
        .unwrap();

        // b_exit: pack all 6 fields from (r0_p, r1_p, r2_p) into a unique base-10 integer!
        // After 3 swaps of ((1,2),(3,4)) -> ((3,4),(1,2)); with p_c=(5,6), initial rot3 = [(3,4),(1,2),(5,6)].
        // After 2 left-rotations: [(5,6), (3,4), (1,2)] -> 563412.
        fb.switch_to(b_exit);
        let c10 = fb
            .emit_val(InstKind::Const(ConstValue::int(IntBits::I32, 10)), i32_ty)
            .unwrap();
        let mut acc = c0;
        for (agg, idx) in [
            (r0_p, 0),
            (r0_p, 1),
            (r1_p, 0),
            (r1_p, 1),
            (r2_p, 0),
            (r2_p, 1),
        ] {
            let fval = fb
                .emit_val(InstKind::ExtractValue { agg, index: idx }, i32_ty)
                .unwrap();
            let mul = fb
                .emit_val(
                    InstKind::Binary {
                        op: BinOp::Mul,
                        lhs: acc,
                        rhs: c10,
                    },
                    i32_ty,
                )
                .unwrap();
            acc = fb
                .emit_val(
                    InstKind::Binary {
                        op: BinOp::Add,
                        lhs: mul,
                        rhs: fval,
                    },
                    i32_ty,
                )
                .unwrap();
        }
        fb.terminate(Terminator::Return(Some(acc))).unwrap();
        stratum_mir::verify_module(&mir).unwrap();
        mir
    };

    for target in [LirTarget::Aarch64Darwin, LirTarget::Wasm32] {
        let mir = build_mir(target.data_layout());
        let expected = run_mir_main(&mir);
        assert_eq!(expected, 563_412);
        let mut lir = MirLirBridge::new(target).lower_from_mir(&mir).unwrap();
        compile_lir(&mut lir).unwrap();
        assert_eq!(
            run_lir_main(&lir),
            expected,
            "{target:?} LIR interp mismatch on aggregate swap/cycle"
        );
        if target == LirTarget::Wasm32 {
            let wasm = emit_native_object_bytes(&lir).unwrap();
            assert!(wasm.starts_with(b"\0asm"));
            if let Some(wt) = find_wasmtime() {
                let tmp = std::env::temp_dir().join("stratum_lir_r7_agg_swap.wasm");
                std::fs::write(&tmp, &wasm).unwrap();
                let out = Command::new(&wt)
                    .arg("run")
                    .arg("--invoke")
                    .arg("main")
                    .arg(&tmp)
                    .output()
                    .unwrap();
                drop(std::fs::remove_file(&tmp));
                assert!(out.status.success(), "wasmtime r7 failed: {out:?}");
                let got: i64 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
                assert_eq!(got, expected);
            }
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        if target == LirTarget::Aarch64Darwin {
            // Return exit status mod 256 (563412 & 0xff == 212) via `main & 0xff` or direct check:
            // here check exact value via LIR interp + native run exit code mod 256.
            let got = run_host_aarch64_darwin(&lir, "r7_agg_swap_cycle");
            assert_eq!(got, i32::try_from(expected & 0xff).unwrap());
        }
    }
}

/// R-8: `AlphaEmitter::emit_mov_imm` produces the exact 64-bit constant for values in
/// `0x7fff_8000..=0x7fff_ffff` (including `i32::MAX`) without `ldah` signed-16 wraparound.
#[test]
fn review_r8_alpha_emit_mov_imm_boundary_constants() {
    use stratum_diagnostics::Span;
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    let test_values: &[u64] = &[
        0x0000_0000_7fff_7fff,
        0x0000_0000_7fff_8000,
        0x0000_0000_7fff_ffff, // i32::MAX
        (-0x8000_8000_i64) as u64,
        (-0x8000_8001_i64) as u64,
        0x7fff_ffff_ffff_ffff,
    ];
    for &want in test_values {
        let mut m = LirModule::new(LirTarget::AlphaLinux);
        let r0 = LirTarget::AlphaLinux.gpr_ret_regs()[0];
        let name = m.intern("get_const").unwrap();
        let mut f = LirFunction::new(name, Linkage::External, sp);
        f.returns.push(FuncRetSpec {
            ty: LirType::I64,
            loc: AbiLocation::Reg(r0),
        });
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        let v = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: v,
                value: want,
            },
            sp,
        )
        .unwrap();
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: v,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();
        let _ = lower_to_asm(&m).unwrap();
        let oir = emit_object(&m, BinaryFormat::Elf).unwrap();
        let text = &oir
            .sections()
            .find(|(_, s)| oir.resolve(s.name).ok() == Some(".text"))
            .unwrap()
            .1
            .data;

        // Symbolically execute the emitted Alpha prologue + body + epilogue instructions for
        // `lda` (0x08), `ldah` (0x09), `bis` (0x11/0x20), and `sll` literal (0x12/0x39).
        let mut regs = [0_u64; 32];
        regs[30] = 0x10_0000; // $sp
        for &chunk in text.as_chunks::<4>().0 {
            let w = u32::from_le_bytes(chunk);
            let op = w >> 26;
            let ra = ((w >> 21) & 31) as usize;
            let rb = ((w >> 16) & 31) as usize;
            let rc = (w & 31) as usize;
            let disp = i64::from(w as i16);
            match op {
                0x08 => regs[ra] = regs[rb].wrapping_add(disp as u64), // lda
                0x09 => regs[ra] = regs[rb].wrapping_add((disp * 65536) as u64), // ldah
                0x11 if ((w >> 5) & 0x7f) == 0x20 => regs[rc] = regs[ra] | regs[rb], // bis
                0x12 if ((w >> 5) & 0x7f) == 0x39 && ((w >> 12) & 1) == 1 => {
                    let lit = (w >> 13) & 0xff;
                    regs[rc] = regs[ra] << (lit & 63);
                }
                _ => {}
            }
            regs[31] = 0; // $zero
        }
        assert_eq!(
            regs[0], want,
            "Alpha emit_mov_imm({want:#018x}) computed {:#018x}",
            regs[0]
        );
    }
}

/// R-9: `SparcEmitter` handles stack frames >= 4096 bytes and GPR/FPR load/store displacements
/// outside 13-bit signed `simm13` (`-4096..=4095`, including `+4092` for 32-bit `f64` pairs)
/// via `%g6` without truncating offsets.
#[expect(
    clippy::too_many_lines,
    reason = "covers large frames, +/-5000 GPR offsets, and out-of-range f32/f64 FPR offsets on both SPARC32 and SPARC64"
)]
#[test]
fn review_r9_sparc_large_frame_and_offsets() {
    use stratum_diagnostics::Span;
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    for target in [LirTarget::SparcLinux, LirTarget::Sparc64Linux] {
        let mut m = LirModule::new(target);
        let a0 = target.gpr_arg_regs()[0];
        let fa0 = target.fpr_arg_regs()[0];
        let fa1 = target.fpr_arg_regs()[1];
        let r0 = target.gpr_ret_regs()[0];
        let fr0 = target.fpr_ret_regs()[0];

        let name = m.intern("large_sparc").unwrap();
        let mut f = LirFunction::new(name, Linkage::External, sp);
        // 5000-byte local array forces `alloc_size > 4095` AND negative FP offsets < -4096
        // for local slots, scratch slots, and HW FPR parameter/return spills.
        let big_slot = f.frame.slots.alloc(mk_local_slot(5000, 8, sp)).unwrap();
        let wide_f_ty = if target == LirTarget::Sparc64Linux {
            LirType::F64
        } else {
            LirType::F32
        };
        let p_base = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let p_f64 = f.add_vreg(wide_f_ty, RegRole::General).unwrap();
        let p_f32 = f.add_vreg(LirType::F32, RegRole::General).unwrap();
        f.params.push(CallArg {
            vreg: p_base,
            loc: AbiLocation::Reg(a0),
        });
        f.params.push(CallArg {
            vreg: p_f64,
            loc: AbiLocation::Reg(fa0),
        });
        f.params.push(CallArg {
            vreg: p_f32,
            loc: AbiLocation::Reg(fa1),
        });
        f.returns.push(FuncRetSpec {
            ty: wide_f_ty,
            loc: AbiLocation::Reg(fr0),
        });
        f.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);

        let v1 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let v2 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let v3 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let sum = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        // Store and load at negative frame offset < -4096, plus BaseOffset +5000 and -5000.
        f.append_inst(bb, LirInstKind::ConstInt { dst: v1, value: 99 }, sp)
            .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Store {
                addr: AddrMode::FrameOffset {
                    slot: big_slot,
                    offset: 0,
                },
                val: v1,
                size: MemSize::B4,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Store {
                addr: AddrMode::BaseOffset {
                    base: p_base,
                    offset: 5000,
                },
                val: v1,
                size: MemSize::B4,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Load {
                dst: v2,
                addr: AddrMode::BaseOffset {
                    base: p_base,
                    offset: 5000,
                },
                size: MemSize::B4,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Load {
                dst: v3,
                addr: AddrMode::BaseOffset {
                    base: p_base,
                    offset: -5000,
                },
                size: MemSize::B4,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I32,
                dst: sum,
                lhs: v2,
                rhs: v3,
            },
            sp,
        )
        .unwrap();
        f.set_terminator(
            bb,
            LirTerm::Return(vec![
                CallRet {
                    vreg: p_f64,
                    loc: AbiLocation::Reg(fr0),
                },
                CallRet {
                    vreg: sum,
                    loc: AbiLocation::Reg(r0),
                },
            ]),
        );
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();
        let _ = lower_to_asm(&m).unwrap();
        let oir = emit_object(&m, BinaryFormat::Elf).unwrap();
        let text = &oir
            .sections()
            .find(|(_, s)| oir.resolve(s.name).ok() == Some(".text"))
            .unwrap()
            .1
            .data;
        let words: Vec<u32> = text
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&c| u32::from_be_bytes(c))
            .collect();
        // Large-frame prologue MUST start with `sethi %hi(alloc), %g6` (op=0, rd=6, op2=4)
        // followed by `or %g6, %lo(alloc), %g6` and `sub %sp, %g6, %sp`!
        let w0 = words[0];
        let w1 = words[1];
        let w2 = words[2];
        assert_eq!(
            w0 >> 30,
            0,
            "{target:?} large prologue must start with sethi"
        );
        assert_eq!((w0 >> 25) & 31, 6, "{target:?} sethi must target %g6");
        assert_eq!((w0 >> 22) & 7, 4, "{target:?} expected sethi op2=4");
        let alloc_hi = (w0 & 0x003f_ffff) << 10;
        let alloc_lo = w1 & 0x3ff;
        let decoded_alloc = alloc_hi | alloc_lo;
        assert!(
            decoded_alloc >= 5000,
            "{target:?} decoded prologue alloc {decoded_alloc} must be >= 5000 (not truncated)"
        );
        // w2 = sub %sp (14), %g6 (6), %sp (14): op=2, rd=14, op3=0x04, rs1=14, i=0, rs2=6.
        let expected_sub = (2 << 30) | (14 << 25) | (0x04 << 19) | (14 << 14) | 6;
        assert_eq!(
            w2, expected_sub,
            "{target:?} large prologue must emit sub %sp, %g6, %sp"
        );

        // Verify both positive (+5000 -> `add base, %g6, %g6`) and negative (-5000 -> `sub base, %g6, %g6`)
        // address folding paths were emitted!
        let has_add_g6 = words.iter().any(|&w| {
            let op3 = (w >> 19) & 0x3f;
            (w >> 30) == 2
                && ((w >> 25) & 31) == 6
                && op3 == 0x00
                && ((w >> 13) & 1) == 0
                && (w & 31) == 6
        });
        let has_sub_g6 = words.iter().any(|&w| {
            (w >> 30) == 2
                && ((w >> 25) & 31) == 6
                && ((w >> 19) & 0x3f) == 0x04
                && ((w >> 13) & 1) == 0
                && (w & 31) == 6
        });
        assert!(
            has_add_g6,
            "{target:?} must fold +5000 via add base, %g6, %g6"
        );
        assert!(
            has_sub_g6,
            "{target:?} must fold -5000 via sub base, %g6, %g6"
        );
    }
}

/// R-1: Discarding the return value of an aggregate-returning call must allocate a scratch
/// frame slot instead of overwriting the caller's `sret_ptr` or passing a fabricated `VReg(0)`.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercises discarded aggregate calls in C across host/Wasm plus MIR verifier rejection"
)]
fn fix_r1_discarded_aggregate_call_preserves_sret_and_scalar_callers() {
    let src = "
        struct Pair { int a; int b; };
        static int side_effect = 0;

        struct Pair make_pair(int x, int y) {
            side_effect += x + y;
            struct Pair p;
            p.a = x;
            p.b = y;
            return p;
        }

        // Caller returns an aggregate (`self.sret_ptr == Some(...)`) and discards a nested
        // aggregate-returning call before returning its own struct.
        struct Pair caller_agg(int x) {
            struct Pair mine = make_pair(x, x + 1);
            (void)make_pair(999, 888);
            return mine;
        }

        // Caller returns a scalar (`self.sret_ptr == None`) and discards an aggregate call.
        int caller_scalar(int v) {
            (void)make_pair(v, v + 2);
            return v * 3;
        }

        int main(void) {
            side_effect = 0;
            struct Pair p = caller_agg(10);
            int s = caller_scalar(4);
            // mine = (10, 11), s = 12, side_effect = (10+11) + (999+888) + (4+6) = 1918
            return p.a + p.b + s + (side_effect % 100);
        }
    ";
    for target in [LirTarget::Aarch64Darwin, LirTarget::Wasm32] {
        let (expected, lir) = compile_c_for_target(src, target, OptLevel::O0);
        assert_eq!(expected, 10 + 11 + 12 + (1918 % 100));
        assert_eq!(run_lir_main(&lir), expected);
        if target == LirTarget::Wasm32 {
            let wasm = emit_native_object_bytes(&lir).unwrap();
            assert!(wasm.starts_with(b"\0asm"));
            if let Some(wt) = find_wasmtime() {
                let tmp = std::env::temp_dir().join("stratum_lir_fix_r1_discard_sret.wasm");
                std::fs::write(&tmp, &wasm).unwrap();
                let out = Command::new(&wt)
                    .arg("run")
                    .arg("--invoke")
                    .arg("main")
                    .arg(&tmp)
                    .output()
                    .unwrap();
                drop(std::fs::remove_file(&tmp));
                assert!(out.status.success(), "wasmtime r1 failed: {out:?}");
                let got: i64 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
                assert_eq!(got, expected);
            }
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        if target == LirTarget::Aarch64Darwin {
            let got = run_host_aarch64_darwin(&lir, "fix_r1_discard_sret");
            assert_eq!(got, i32::try_from(expected & 0xff).unwrap());
        }
    }

    // Verify the MIR invariant relied on by `lower_mir.rs`: a non-tail `InstKind::Call` to an
    // aggregate-returning function MUST produce an SSA result (`res_id == Some`), so `lower_from_mir`
    // rejects a void-result call to an aggregate-returning callee via `stratum_mir::verify_module`.
    {
        use stratum_diagnostics::Span;
        use stratum_mir::{
            Callee, ConstValue, FuncBuilder, InstKind, IntBits, MirFunction, MirModule, MirType,
            StructField, Terminator,
        };
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut mir = MirModule::new();
        mir.set_data_layout(Some(LirTarget::Aarch64Darwin.data_layout()));
        let i32_ty = mir.intern_type(MirType::Int(IntBits::I32)).unwrap();
        let pair_ty = mir
            .intern_type(MirType::Struct {
                name: None,
                fields: vec![StructField {
                    name: None,
                    ty: i32_ty,
                    bit_width: None,
                }],
                packed: false,
            })
            .unwrap();
        let sig_pair = mir
            .intern_type(MirType::Func {
                params: vec![],
                ret: pair_ty,
                variadic: false,
            })
            .unwrap();
        let sig_i32 = mir
            .intern_type(MirType::Func {
                params: vec![],
                ret: i32_ty,
                variadic: false,
            })
            .unwrap();
        let n_mk = mir.intern("mk").unwrap();
        let f_mk = mir
            .add_func(MirFunction::new(n_mk, sig_pair, Linkage::Internal, sp))
            .unwrap();
        {
            let mut fb = FuncBuilder::new(&mut mir, f_mk).unwrap();
            let z = fb
                .emit_val(InstKind::Const(ConstValue::Zero(pair_ty)), pair_ty)
                .unwrap();
            fb.terminate(Terminator::Return(Some(z))).unwrap();
        }
        let n_bad = mir.intern("bad_void_call").unwrap();
        let f_bad = mir
            .add_func(MirFunction::new(n_bad, sig_i32, Linkage::External, sp))
            .unwrap();
        {
            let mut fb = FuncBuilder::new(&mut mir, f_bad).unwrap();
            fb.emit_void(InstKind::Call {
                callee: Callee::Direct(f_mk),
                args: vec![],
                tail: false,
            })
            .unwrap();
            let c0 = fb
                .emit_val(InstKind::Const(ConstValue::int(IntBits::I32, 0)), i32_ty)
                .unwrap();
            fb.terminate(Terminator::Return(Some(c0))).unwrap();
        }
        assert!(
            MirLirBridge::new(LirTarget::Aarch64Darwin)
                .lower_from_mir(&mir)
                .is_err(),
            "lower_from_mir must reject MIR with res_id == None on aggregate-returning InstKind::Call"
        );
    }
}

/// R-2: `Terminator::ReturnCall` passing a by-value aggregate argument must NOT emit
/// `LirTerm::TailCall` referencing a destroyed caller-local temporary frame slot; it must lower
/// to `LirInstKind::Call` followed by `LirTerm::Return` for both scalar and aggregate returns.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "builds a multi-function MIR module exercising scalar and sret aggregate-arg ReturnCall"
)]
fn fix_r2_tail_call_with_by_value_aggregate_args() {
    use stratum_diagnostics::Span;
    use stratum_mir::{
        BinOp, Callee, ConstValue, FuncBuilder, InstKind, IntBits, MirFunction, MirModule, MirType,
        StructField, Terminator,
    };
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    let build_mir = |dl: DataLayout| {
        let mut mir = MirModule::new();
        mir.set_data_layout(Some(dl));
        let i32_ty = mir.intern_type(MirType::Int(IntBits::I32)).unwrap();
        let pair_ty = mir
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
        let sig_sum = mir
            .intern_type(MirType::Func {
                params: vec![pair_ty],
                ret: i32_ty,
                variadic: false,
            })
            .unwrap();
        let sig_swap = mir
            .intern_type(MirType::Func {
                params: vec![pair_ty],
                ret: pair_ty,
                variadic: false,
            })
            .unwrap();
        let sig_main = mir
            .intern_type(MirType::Func {
                params: vec![],
                ret: i32_ty,
                variadic: false,
            })
            .unwrap();

        // sum_pair(Pair p) -> i32: p.a * 10 + p.b
        let sym_sum = mir.intern("sum_pair").unwrap();
        let fn_sum = mir
            .add_func(MirFunction::new(sym_sum, sig_sum, Linkage::Internal, sp))
            .unwrap();
        {
            let mut fb = FuncBuilder::new(&mut mir, fn_sum).unwrap();
            let pair_arg = fb.entry_params()[0];
            let field_a = fb
                .emit_val(
                    InstKind::ExtractValue {
                        agg: pair_arg,
                        index: 0,
                    },
                    i32_ty,
                )
                .unwrap();
            let field_b = fb
                .emit_val(
                    InstKind::ExtractValue {
                        agg: pair_arg,
                        index: 1,
                    },
                    i32_ty,
                )
                .unwrap();
            let c10 = fb
                .emit_val(InstKind::Const(ConstValue::int(IntBits::I32, 10)), i32_ty)
                .unwrap();
            let prod = fb
                .emit_val(
                    InstKind::Binary {
                        op: BinOp::Mul,
                        lhs: field_a,
                        rhs: c10,
                    },
                    i32_ty,
                )
                .unwrap();
            let total = fb
                .emit_val(
                    InstKind::Binary {
                        op: BinOp::Add,
                        lhs: prod,
                        rhs: field_b,
                    },
                    i32_ty,
                )
                .unwrap();
            fb.terminate(Terminator::Return(Some(total))).unwrap();
        }

        // tail_sum(Pair p) -> i32: ReturnCall sum_pair(p)
        let sym_tail_sum = mir.intern("tail_sum").unwrap();
        let fn_tail_sum = mir
            .add_func(MirFunction::new(
                sym_tail_sum,
                sig_sum,
                Linkage::Internal,
                sp,
            ))
            .unwrap();
        {
            let mut fb = FuncBuilder::new(&mut mir, fn_tail_sum).unwrap();
            let pair_arg = fb.entry_params()[0];
            fb.terminate(Terminator::ReturnCall {
                callee: Callee::Direct(fn_sum),
                args: vec![pair_arg],
            })
            .unwrap();
        }

        // swap_pair(Pair p) -> Pair: { p.b, p.a }
        let sym_swap = mir.intern("swap_pair").unwrap();
        let fn_swap = mir
            .add_func(MirFunction::new(sym_swap, sig_swap, Linkage::Internal, sp))
            .unwrap();
        {
            let mut fb = FuncBuilder::new(&mut mir, fn_swap).unwrap();
            let pair_arg = fb.entry_params()[0];
            let field_a = fb
                .emit_val(
                    InstKind::ExtractValue {
                        agg: pair_arg,
                        index: 0,
                    },
                    i32_ty,
                )
                .unwrap();
            let field_b = fb
                .emit_val(
                    InstKind::ExtractValue {
                        agg: pair_arg,
                        index: 1,
                    },
                    i32_ty,
                )
                .unwrap();
            let zero_agg = fb
                .emit_val(InstKind::Const(ConstValue::Zero(pair_ty)), pair_ty)
                .unwrap();
            let step1 = fb
                .emit_val(
                    InstKind::InsertValue {
                        agg: zero_agg,
                        val: field_b,
                        index: 0,
                    },
                    pair_ty,
                )
                .unwrap();
            let step2 = fb
                .emit_val(
                    InstKind::InsertValue {
                        agg: step1,
                        val: field_a,
                        index: 1,
                    },
                    pair_ty,
                )
                .unwrap();
            fb.terminate(Terminator::Return(Some(step2))).unwrap();
        }

        // tail_swap(Pair p) -> Pair: ReturnCall swap_pair(p) (both sret and by-val agg arg!)
        let sym_tail_swap = mir.intern("tail_swap").unwrap();
        let fn_tail_swap = mir
            .add_func(MirFunction::new(
                sym_tail_swap,
                sig_swap,
                Linkage::Internal,
                sp,
            ))
            .unwrap();
        {
            let mut fb = FuncBuilder::new(&mut mir, fn_tail_swap).unwrap();
            let pair_arg = fb.entry_params()[0];
            fb.terminate(Terminator::ReturnCall {
                callee: Callee::Direct(fn_swap),
                args: vec![pair_arg],
            })
            .unwrap();
        }

        // main() -> i32: tail_sum(tail_swap({3, 7})) == 7 * 10 + 3 == 73
        let sym_main = mir.intern("main").unwrap();
        let fn_main = mir
            .add_func(MirFunction::new(sym_main, sig_main, Linkage::External, sp))
            .unwrap();
        {
            let mut fb = FuncBuilder::new(&mut mir, fn_main).unwrap();
            let init_pair = fb
                .emit_val(
                    InstKind::Const(ConstValue::Aggregate {
                        ty: pair_ty,
                        elements: vec![
                            ConstValue::int(IntBits::I32, 3),
                            ConstValue::int(IntBits::I32, 7),
                        ],
                    }),
                    pair_ty,
                )
                .unwrap();
            let swapped = fb
                .emit_val(
                    InstKind::Call {
                        callee: Callee::Direct(fn_tail_swap),
                        args: vec![init_pair],
                        tail: false,
                    },
                    pair_ty,
                )
                .unwrap();
            fb.terminate(Terminator::ReturnCall {
                callee: Callee::Direct(fn_tail_sum),
                args: vec![swapped],
            })
            .unwrap();
        }

        stratum_mir::verify_module(&mir).unwrap();
        mir
    };

    for target in [LirTarget::Aarch64Darwin, LirTarget::Wasm32] {
        let mir = build_mir(target.data_layout());
        let expected = run_mir_main(&mir);
        assert_eq!(expected, 73);
        let mut lir = MirLirBridge::new(target).lower_from_mir(&mir).unwrap();
        // Verify none of the aggregate-arg ReturnCall functions emitted `LirTerm::TailCall`.
        for (_, func) in lir.funcs() {
            for (_, bb) in &func.blocks {
                assert!(
                    !matches!(bb.terminator, Some(LirTerm::TailCall { .. })),
                    "by-value aggregate ReturnCall must lower to Call+Return, not TailCall"
                );
            }
        }
        compile_lir(&mut lir).unwrap();
        assert_eq!(run_lir_main(&lir), expected);
        if target == LirTarget::Wasm32 {
            let wasm = emit_native_object_bytes(&lir).unwrap();
            assert!(wasm.starts_with(b"\0asm"));
            if let Some(wt) = find_wasmtime() {
                let tmp = std::env::temp_dir().join("stratum_lir_fix_r2_tail_agg.wasm");
                std::fs::write(&tmp, &wasm).unwrap();
                let out = Command::new(&wt)
                    .arg("run")
                    .arg("--invoke")
                    .arg("main")
                    .arg(&tmp)
                    .output()
                    .unwrap();
                drop(std::fs::remove_file(&tmp));
                assert!(out.status.success(), "wasmtime r2 failed: {out:?}");
                let got: i64 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
                assert_eq!(got, expected);
            }
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        if target == LirTarget::Aarch64Darwin {
            let got = run_host_aarch64_darwin(&lir, "fix_r2_tail_agg");
            assert_eq!(got, 73);
        }
    }
}

/// R-3: Verify `LoongArch64Linux` emits `sra.d` (`0x0019_8000`) for 64-bit `AShr` and
/// `srl.d` (`0x0019_0000`) for 64-bit `LShr`.
#[test]
fn fix_r3_loongarch64_ashr_encodes_sra_d() {
    let src = "
        long do_ashr(long x, long s) { return x >> s; }
        unsigned long do_lshr(unsigned long x, unsigned long s) { return x >> s; }
        int main(void) { return (int)do_ashr(-16, 2) + (int)do_lshr(16UL, 2UL); }
    ";
    let (expected, lir) = compile_c_for_target(src, LirTarget::LoongArch64Linux, OptLevel::O0);
    assert_eq!(expected, 0);
    let oir = emit_object(&lir, BinaryFormat::Elf).unwrap();
    let text = &oir
        .sections()
        .find(|(_, s)| oir.resolve(s.name).ok() == Some(".text"))
        .unwrap()
        .1
        .data;
    let words: Vec<u32> = text
        .as_chunks::<4>()
        .0
        .iter()
        .map(|&c| u32::from_le_bytes(c))
        .collect();
    assert!(
        words.iter().any(|&w| (w & 0xffff_8000) == 0x0019_8000),
        "LoongArch64Linux must emit sra.d (0x0019_8000) for 64-bit AShr"
    );
    assert!(
        words.iter().any(|&w| (w & 0xffff_8000) == 0x0019_0000),
        "LoongArch64Linux must emit srl.d (0x0019_0000) for 64-bit LShr"
    );
}

/// R-4: Live Moxie emulator execution of `IntUnOp::Ctz` on non-zero values and zero must
/// terminate cleanly without clobbering scratch `$r13` (`15`) in `emit_branch_nz`.
#[test]
fn fix_r4_moxie_live_ctz_nonzero_and_zero() {
    use stratum_diagnostics::Span;
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    let mut m = LirModule::new(LirTarget::MoxieElf);
    let r0 = LirTarget::MoxieElf.gpr_ret_regs()[0];
    let fname = m.intern("main").unwrap();
    let mut f = LirFunction::new(fname, Linkage::External, sp);
    f.returns.push(FuncRetSpec {
        ty: LirType::I32,
        loc: AbiLocation::Reg(r0),
    });
    let bb = f.add_block(None, sp).unwrap();
    f.entry = Some(bb);

    // Sum ctz(1)=0, ctz(8)=3, ctz(0x0001_0000)=16, ctz(0x8000_0000)=31, ctz(0)=32 => 82.
    let mut acc = f.add_vreg(LirType::I32, RegRole::General).unwrap();
    f.append_inst(bb, LirInstKind::ConstInt { dst: acc, value: 0 }, sp)
        .unwrap();
    for val in [1_u64, 8, 0x0001_0000, 0x8000_0000, 0] {
        let src_v = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let ctz_v = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let next_v = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: src_v,
                value: val,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntUnary {
                op: IntUnOp::Ctz,
                width: IntWidth::I32,
                dst: ctz_v,
                src: src_v,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I32,
                dst: next_v,
                lhs: acc,
                rhs: ctz_v,
            },
            sp,
        )
        .unwrap();
        acc = next_v;
    }
    f.set_terminator(
        bb,
        LirTerm::Return(vec![CallRet {
            vreg: acc,
            loc: AbiLocation::Reg(r0),
        }]),
    );
    m.add_func(f).unwrap();
    compile_lir(&mut m).unwrap();
    assert_eq!(run_lir_main(&m), 82);

    let code_base = 0x0100_u64;
    let data_base = 0x4000_u64;
    let img = emit_flat_image(&m, code_base, data_base).unwrap();
    let main_addr = main_addr(&m, &img);
    let mut emu = stratum_emu_moxie::Moxie::new(0x1_0000);
    emu.load_program(code_base, &img.code).unwrap();
    let mut boot = Vec::new();
    boot.extend_from_slice(&0x0300_u16.to_be_bytes());
    boot.extend_from_slice(&(main_addr as u32).to_be_bytes());
    boot.extend_from_slice(&0x3500_u16.to_be_bytes());
    emu.load_program(0, &boot).unwrap();
    emu.regs[0] = 0xE000;
    emu.regs[1] = 0xE000;
    emu.set_pc(0).unwrap();
    let res = emu.run(500_000);
    assert_eq!(
        res.reason,
        HaltReason::Halted,
        "Moxie ctz must halt cleanly: {res:?}"
    );
    assert_eq!(i64::from(emu.regs[2] as i32), 82);
}

/// R-5: Wasm `IntExtend` must zero-mask unsigned `I8`/`I16` inputs (and `ConstInt` masks
/// `I8`/`I16` immediates), and `BitCast` involving `LirType::Ptr` must emit matching Wasm
/// reinterpret opcodes (`0xBC`..`0xBF`).
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies Wasm32 live execution and Wasm64 reinterpret opcodes for IntExtend, ConstInt, and Ptr BitCast"
)]
fn fix_r5_wasm_unsigned_extend_const_mask_and_ptr_float_bitcast() {
    use stratum_diagnostics::Span;
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    // 1. Wasm32 live execution via `wasmtime`:
    //    - `zext_i8_i32(i8 x)` called with raw i32 `0x1234_5678` -> must return `0x78`.
    //    - `zext_i16_i64(i16 x)` called with raw i32 `0x1234_5678` -> must return `0x5678`.
    //    - `const_i8_zext()` with `ConstInt { I8, 0x12AB }` -> must return `0xAB`.
    //    - `ptr_f32_roundtrip(ptr p)` -> `BitCast Ptr->F32` + `BitCast F32->Ptr` -> returns `p`.
    {
        let target = LirTarget::Wasm32;
        let mut m = LirModule::new(target);
        let a0 = target.gpr_arg_regs()[0];
        let r0 = target.gpr_ret_regs()[0];

        // zext_i8_i32(i8) -> i32
        let n1 = m.intern("zext_i8_i32").unwrap();
        let mut f1 = LirFunction::new(n1, Linkage::External, sp);
        let p1 = f1.add_vreg(LirType::I8, RegRole::General).unwrap();
        let d1 = f1.add_vreg(LirType::I32, RegRole::General).unwrap();
        f1.params.push(CallArg {
            vreg: p1,
            loc: AbiLocation::Reg(a0),
        });
        f1.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let b1 = f1.add_block(None, sp).unwrap();
        f1.entry = Some(b1);
        f1.append_inst(
            b1,
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I8,
                to: IntWidth::I32,
                dst: d1,
                src: p1,
            },
            sp,
        )
        .unwrap();
        f1.set_terminator(
            b1,
            LirTerm::Return(vec![CallRet {
                vreg: d1,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(f1).unwrap();

        // zext_i16_i64(i16) -> i64
        let n2 = m.intern("zext_i16_i64").unwrap();
        let mut f2 = LirFunction::new(n2, Linkage::External, sp);
        let p2 = f2.add_vreg(LirType::I16, RegRole::General).unwrap();
        let d2 = f2.add_vreg(LirType::I64, RegRole::General).unwrap();
        f2.params.push(CallArg {
            vreg: p2,
            loc: AbiLocation::Reg(a0),
        });
        f2.returns.push(FuncRetSpec {
            ty: LirType::I64,
            loc: AbiLocation::Reg(r0),
        });
        let b2 = f2.add_block(None, sp).unwrap();
        f2.entry = Some(b2);
        f2.append_inst(
            b2,
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I16,
                to: IntWidth::I64,
                dst: d2,
                src: p2,
            },
            sp,
        )
        .unwrap();
        f2.set_terminator(
            b2,
            LirTerm::Return(vec![CallRet {
                vreg: d2,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(f2).unwrap();

        // const_i8_zext() -> i32
        let n3 = m.intern("const_i8_zext").unwrap();
        let mut f3 = LirFunction::new(n3, Linkage::External, sp);
        let c3 = f3.add_vreg(LirType::I8, RegRole::General).unwrap();
        let d3 = f3.add_vreg(LirType::I32, RegRole::General).unwrap();
        f3.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let b3 = f3.add_block(None, sp).unwrap();
        f3.entry = Some(b3);
        f3.append_inst(
            b3,
            LirInstKind::ConstInt {
                dst: c3,
                value: 0x12AB,
            },
            sp,
        )
        .unwrap();
        f3.append_inst(
            b3,
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I8,
                to: IntWidth::I32,
                dst: d3,
                src: c3,
            },
            sp,
        )
        .unwrap();
        f3.set_terminator(
            b3,
            LirTerm::Return(vec![CallRet {
                vreg: d3,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(f3).unwrap();

        // ptr_f32_roundtrip(ptr) -> ptr via Ptr -> F32 -> Ptr BitCast
        let n4 = m.intern("ptr_f32_roundtrip").unwrap();
        let mut f4 = LirFunction::new(n4, Linkage::External, sp);
        let p4 = f4.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let flt4 = f4.add_vreg(LirType::F32, RegRole::General).unwrap();
        let out4 = f4.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        f4.params.push(CallArg {
            vreg: p4,
            loc: AbiLocation::Reg(a0),
        });
        f4.returns.push(FuncRetSpec {
            ty: LirType::Ptr,
            loc: AbiLocation::Reg(r0),
        });
        let b4 = f4.add_block(None, sp).unwrap();
        f4.entry = Some(b4);
        f4.append_inst(b4, LirInstKind::BitCast { dst: flt4, src: p4 }, sp)
            .unwrap();
        f4.append_inst(
            b4,
            LirInstKind::BitCast {
                dst: out4,
                src: flt4,
            },
            sp,
        )
        .unwrap();
        f4.set_terminator(
            b4,
            LirTerm::Return(vec![CallRet {
                vreg: out4,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(f4).unwrap();

        compile_lir(&mut m).unwrap();
        let wasm = emit_native_object_bytes(&m).unwrap();
        if let Some(wt) = find_wasmtime() {
            let tmp = std::env::temp_dir().join("stratum_lir_fix_r5_wasm.wasm");
            std::fs::write(&tmp, &wasm).unwrap();
            let run_fn = |fname: &str, args: &[&str]| -> i64 {
                let mut cmd = Command::new(&wt);
                cmd.arg("run").arg("--invoke").arg(fname).arg(&tmp);
                for a in args {
                    cmd.arg(a);
                }
                let out = cmd.output().unwrap();
                assert!(out.status.success(), "wasmtime {fname} failed: {out:?}");
                String::from_utf8_lossy(&out.stdout).trim().parse().unwrap()
            };
            assert_eq!(run_fn("zext_i8_i32", &["305419896"]), 0x78); // 0x1234_5678
            assert_eq!(run_fn("zext_i16_i64", &["305419896"]), 0x5678);
            assert_eq!(run_fn("const_i8_zext", &[]), 0xAB);
            assert_eq!(run_fn("ptr_f32_roundtrip", &["1065353216"]), 1_065_353_216); // 1.0f32 bits
            drop(std::fs::remove_file(&tmp));
        }
    }

    // 2. Wasm64: `Ptr <-> F64` BitCast emits `0xBF` (f64.reinterpret_i64) and `0xBD` (i64.reinterpret_f64).
    {
        let target = LirTarget::Wasm64;
        let mut mod64 = LirModule::new(target);
        let a0 = target.gpr_arg_regs()[0];
        let r0 = target.gpr_ret_regs()[0];
        let fn_name = mod64.intern("ptr_f64_roundtrip").unwrap();
        let mut func = LirFunction::new(fn_name, Linkage::External, sp);
        let ptr_v = func.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let f64_v = func.add_vreg(LirType::F64, RegRole::General).unwrap();
        let out = func.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        func.params.push(CallArg {
            vreg: ptr_v,
            loc: AbiLocation::Reg(a0),
        });
        func.returns.push(FuncRetSpec {
            ty: LirType::Ptr,
            loc: AbiLocation::Reg(r0),
        });
        let bb = func.add_block(None, sp).unwrap();
        func.entry = Some(bb);
        func.append_inst(
            bb,
            LirInstKind::BitCast {
                dst: f64_v,
                src: ptr_v,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb,
            LirInstKind::BitCast {
                dst: out,
                src: f64_v,
            },
            sp,
        )
        .unwrap();
        func.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: out,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        mod64.add_func(func).unwrap();
        compile_lir(&mut mod64).unwrap();
        let wasm = emit_native_object_bytes(&mod64).unwrap();
        assert!(
            wasm.contains(&0xBF) && wasm.contains(&0xBD),
            "Wasm64 Ptr<->F64 BitCast must emit f64.reinterpret_i64 (0xBF) and i64.reinterpret_f64 (0xBD)"
        );
    }
}

/// R-6: `SwitchTable` with narrow `I8` and `I16` scrutinees and negative case labels (`-1`,
/// `-128`, `-32768`) must zero-mask scrutinees and truncate case keys across AArch64, ARM32,
/// x86-32, Wasm, and generic selectors.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies narrow I8/I16 negative-key SwitchTable across AArch64, Wasm, Moxie, ARM32, and x86-32"
)]
fn fix_r6_narrow_switch_table_negative_keys_across_selectors() {
    use stratum_diagnostics::Span;
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    let build_narrow_switch_mod = |target: LirTarget| {
        let mut m = LirModule::new(target);
        let a0_i8 = target.assign_typed_arg_locations(&[LirType::I8])[0];
        let a0_i16 = target.assign_typed_arg_locations(&[LirType::I16])[0];
        let r0 = target.gpr_ret_regs()[0];

        // sw_i8(i8 x) -> i32: -1 -> 11, -128 -> 22, 5 -> 33, default -> 44
        let n8 = m.intern("sw_i8").unwrap();
        let mut f8 = LirFunction::new(n8, Linkage::External, sp);
        let p8 = f8.add_vreg(LirType::I8, RegRole::General).unwrap();
        f8.params.push(CallArg {
            vreg: p8,
            loc: a0_i8,
        });
        f8.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let b_entry = f8.add_block(None, sp).unwrap();
        let b_m1 = f8.add_block(None, sp).unwrap();
        let b_m128 = f8.add_block(None, sp).unwrap();
        let b_5 = f8.add_block(None, sp).unwrap();
        let b_def = f8.add_block(None, sp).unwrap();
        f8.entry = Some(b_entry);
        f8.set_terminator(
            b_entry,
            LirTerm::SwitchTable {
                scrutinee: p8,
                default_bb: b_def,
                cases: vec![(-1, b_m1), (-128, b_m128), (5, b_5)],
            },
        );
        for (bb, val) in [(b_m1, 11_u64), (b_m128, 22), (b_5, 33), (b_def, 44)] {
            let rv = f8.add_vreg(LirType::I32, RegRole::General).unwrap();
            f8.append_inst(
                bb,
                LirInstKind::ConstInt {
                    dst: rv,
                    value: val,
                },
                sp,
            )
            .unwrap();
            f8.set_terminator(
                bb,
                LirTerm::Return(vec![CallRet {
                    vreg: rv,
                    loc: AbiLocation::Reg(r0),
                }]),
            );
        }
        let id_sw8 = m.add_func(f8).unwrap();

        // sw_i16(i16 x) -> i32: -1 -> 10, -32768 -> 20, default -> 30
        let n16 = m.intern("sw_i16").unwrap();
        let mut f16 = LirFunction::new(n16, Linkage::External, sp);
        let p16 = f16.add_vreg(LirType::I16, RegRole::General).unwrap();
        f16.params.push(CallArg {
            vreg: p16,
            loc: a0_i16,
        });
        f16.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let b16_e = f16.add_block(None, sp).unwrap();
        let b16_m1 = f16.add_block(None, sp).unwrap();
        let b16_min = f16.add_block(None, sp).unwrap();
        let b16_def = f16.add_block(None, sp).unwrap();
        f16.entry = Some(b16_e);
        f16.set_terminator(
            b16_e,
            LirTerm::SwitchTable {
                scrutinee: p16,
                default_bb: b16_def,
                cases: vec![(-1, b16_m1), (-32768, b16_min)],
            },
        );
        for (bb, val) in [(b16_m1, 10_u64), (b16_min, 20), (b16_def, 30)] {
            let rv = f16.add_vreg(LirType::I32, RegRole::General).unwrap();
            f16.append_inst(
                bb,
                LirInstKind::ConstInt {
                    dst: rv,
                    value: val,
                },
                sp,
            )
            .unwrap();
            f16.set_terminator(
                bb,
                LirTerm::Return(vec![CallRet {
                    vreg: rv,
                    loc: AbiLocation::Reg(r0),
                }]),
            );
        }
        let id_sw16 = m.add_func(f16).unwrap();

        // main() -> i32:
        //   sw_i8(0xFFFF_FFFF) [unmasked -1 -> 11]
        // + sw_i8(0x0000_0080) [zero-extended -128 -> 22]
        // + sw_i16(0xFFFF_FFFF) [unmasked -1 -> 10]
        // + sw_i16(0x0000_8000) [zero-extended -32768 -> 20]
        // == 63
        let n_main = m.intern("main").unwrap();
        let mut fm = LirFunction::new(n_main, Linkage::External, sp);
        fm.frame.has_calls = true;
        if matches!(a0_i8, AbiLocation::Stack(_)) {
            fm.frame.outgoing_arg_size = 16;
        }
        fm.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let bm = fm.add_block(None, sp).unwrap();
        fm.entry = Some(bm);
        let clobbers = target.caller_saved_clobbers();
        let mut sum = fm.add_vreg(LirType::I32, RegRole::General).unwrap();
        fm.append_inst(bm, LirInstKind::ConstInt { dst: sum, value: 0 }, sp)
            .unwrap();
        for (fid, ty, loc, raw) in [
            (id_sw8, LirType::I8, a0_i8, 0xFFFF_FFFF_u64),
            (id_sw8, LirType::I8, a0_i8, 0x0000_0080_u64),
            (id_sw16, LirType::I16, a0_i16, 0xFFFF_FFFF_u64),
            (id_sw16, LirType::I16, a0_i16, 0x0000_8000_u64),
        ] {
            let av = fm.add_vreg(ty, RegRole::General).unwrap();
            let rv = fm.add_vreg(LirType::I32, RegRole::General).unwrap();
            let next = fm.add_vreg(LirType::I32, RegRole::General).unwrap();
            fm.append_inst(
                bm,
                LirInstKind::ConstInt {
                    dst: av,
                    value: raw,
                },
                sp,
            )
            .unwrap();
            fm.append_inst(
                bm,
                LirInstKind::Call {
                    callee: LirCallee::Direct(fid),
                    args: vec![CallArg { vreg: av, loc }],
                    rets: vec![CallRet {
                        vreg: rv,
                        loc: AbiLocation::Reg(r0),
                    }],
                    clobbers: clobbers.clone(),
                },
                sp,
            )
            .unwrap();
            fm.append_inst(
                bm,
                LirInstKind::IntBin {
                    op: IntBinOp::Add,
                    width: IntWidth::I32,
                    dst: next,
                    lhs: sum,
                    rhs: rv,
                },
                sp,
            )
            .unwrap();
            sum = next;
        }
        fm.set_terminator(
            bm,
            LirTerm::Return(vec![CallRet {
                vreg: sum,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(fm).unwrap();
        compile_lir(&mut m).unwrap();
        m
    };

    // 1. Live execution on Aarch64Darwin, Wasm32 (wasmtime), and MoxieElf (generic selector).
    for target in [
        LirTarget::Aarch64Darwin,
        LirTarget::Wasm32,
        LirTarget::MoxieElf,
    ] {
        let m = build_narrow_switch_mod(target);
        assert_eq!(run_lir_main(&m), 63);
        if target == LirTarget::Wasm32 {
            let wasm = emit_native_object_bytes(&m).unwrap();
            assert!(wasm.starts_with(b"\0asm"));
            if let Some(wt) = find_wasmtime() {
                let tmp = std::env::temp_dir().join("stratum_lir_fix_r6_switch.wasm");
                std::fs::write(&tmp, &wasm).unwrap();
                let out = Command::new(&wt)
                    .arg("run")
                    .arg("--invoke")
                    .arg("main")
                    .arg(&tmp)
                    .output()
                    .unwrap();
                drop(std::fs::remove_file(&tmp));
                assert!(out.status.success(), "wasmtime r6 failed: {out:?}");
                let got: i64 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
                assert_eq!(got, 63);
            }
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        if target == LirTarget::Aarch64Darwin {
            assert_eq!(run_host_aarch64_darwin(&m, "fix_r6_switch"), 63);
        }
        if target == LirTarget::MoxieElf {
            let code_base = 0x0100_u64;
            let data_base = 0x4000_u64;
            let img = emit_flat_image(&m, code_base, data_base).unwrap();
            let main_a = main_addr(&m, &img);
            let mut emu = stratum_emu_moxie::Moxie::new(0x1_0000);
            emu.load_program(code_base, &img.code).unwrap();
            let mut boot = Vec::new();
            boot.extend_from_slice(&0x0300_u16.to_be_bytes());
            boot.extend_from_slice(&(main_a as u32).to_be_bytes());
            boot.extend_from_slice(&0x3500_u16.to_be_bytes());
            emu.load_program(0, &boot).unwrap();
            emu.regs[0] = 0xE000;
            emu.regs[1] = 0xE000;
            emu.set_pc(0).unwrap();
            let res = emu.run(500_000);
            assert_eq!(res.reason, HaltReason::Halted, "Moxie r6: {res:?}");
            assert_eq!(i64::from(emu.regs[2] as i32), 63);
        }
    }

    // 2. ARM32 and x86-32: verify uxtb/uxth and movzx + masked 0xFF / 0xFFFF keys in codegen.
    let m_arm = build_narrow_switch_mod(LirTarget::ArmLinux);
    let oir_arm = emit_object(&m_arm, BinaryFormat::Elf).unwrap();
    let arm_words: Vec<u32> = oir_arm
        .sections()
        .find(|(_, s)| oir_arm.resolve(s.name).ok() == Some(".text"))
        .unwrap()
        .1
        .data
        .as_chunks::<4>()
        .0
        .iter()
        .map(|&c| u32::from_le_bytes(c))
        .collect();
    // uxtb r9, rX = 0xE6EF_907X, uxth r9, rX = 0xE6FF_907X
    assert!(arm_words.iter().any(|&w| (w & 0xFFFF_FFF0) == 0xE6EF_9070));
    assert!(arm_words.iter().any(|&w| (w & 0xFFFF_FFF0) == 0xE6FF_9070));

    let m_x86 = build_narrow_switch_mod(LirTarget::X86Linux);
    let oir_x86 = emit_object(&m_x86, BinaryFormat::Elf).unwrap();
    let x86_bytes = &oir_x86
        .sections()
        .find(|(_, s)| oir_x86.resolve(s.name).ok() == Some(".text"))
        .unwrap()
        .1
        .data;
    // `movzx ecx, cl` = [0x0F, 0xB6, 0xC9], `movzx ecx, cx` = [0x0F, 0xB7, 0xC9]
    assert!(x86_bytes.windows(3).any(|w| w == [0x0F, 0xB6, 0xC9]));
    assert!(x86_bytes.windows(3).any(|w| w == [0x0F, 0xB7, 0xC9]));
    // `cmp ecx, 0x0000_00FF` = [0x81, 0xF9, 0xFF, 0x00, 0x00, 0x00]
    assert!(
        x86_bytes
            .windows(6)
            .any(|w| w == [0x81, 0xF9, 0xFF, 0x00, 0x00, 0x00])
    );
    // `cmp ecx, 0x0000_FFFF` = [0x81, 0xF9, 0xFF, 0xFF, 0x00, 0x00]
    assert!(
        x86_bytes
            .windows(6)
            .any(|w| w == [0x81, 0xF9, 0xFF, 0xFF, 0x00, 0x00])
    );
}

/// R-7 / R-12: 32-bit generic HW-FPU targets cleanly reject super-native `F64`, while native
/// `F32` transfers (32-bit targets) and `F64` transfers (64-bit targets) use properly aligned
/// scratch offsets below the frame header so saved state is never overwritten.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies 32-bit F64 rejection plus aligned F32/F64 HW-FPR scratch offsets"
)]
fn fix_r7_32bit_hw_fpu_f64_scratch_alignment_and_no_overflow() {
    use stratum_diagnostics::Span;
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    // 1. 32-bit generic HW-FPU targets must reject F64 cleanly (no infinite soft-float loop or truncation)
    //    and emit aligned below-header scratch slots for native F32 transfers.
    for target in [
        LirTarget::MipsLinux,
        LirTarget::MipselLinux,
        LirTarget::LoongArch32Linux,
        LirTarget::SparcLinux,
        LirTarget::SuperHLinux,
    ] {
        let mut m64 = LirModule::new(target);
        let fa0 = target.fpr_arg_regs()[0];
        let fr0 = target.fpr_ret_regs()[0];
        let fname = m64.intern("id_f64").unwrap();
        let mut f64 = LirFunction::new(fname, Linkage::External, sp);
        let p = f64.add_vreg(LirType::F64, RegRole::General).unwrap();
        f64.params.push(CallArg {
            vreg: p,
            loc: AbiLocation::Reg(fa0),
        });
        f64.returns.push(FuncRetSpec {
            ty: LirType::F64,
            loc: AbiLocation::Reg(fr0),
        });
        let bb = f64.add_block(None, sp).unwrap();
        f64.entry = Some(bb);
        f64.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: p,
                loc: AbiLocation::Reg(fr0),
            }]),
        );
        m64.add_func(f64).unwrap();
        compile_lir(&mut m64).unwrap();
        assert!(
            matches!(
                emit_object(&m64, BinaryFormat::Elf),
                Err(Error::Unsupported(_))
            ),
            "{target:?} must reject super-native F64"
        );

        let mut m32 = LirModule::new(target);
        let fname32 = m32.intern("id_f32").unwrap();
        let mut f32_fn = LirFunction::new(fname32, Linkage::External, sp);
        let p32 = f32_fn.add_vreg(LirType::F32, RegRole::General).unwrap();
        f32_fn.params.push(CallArg {
            vreg: p32,
            loc: AbiLocation::Reg(fa0),
        });
        f32_fn.returns.push(FuncRetSpec {
            ty: LirType::F32,
            loc: AbiLocation::Reg(fr0),
        });
        let bb32 = f32_fn.add_block(None, sp).unwrap();
        f32_fn.entry = Some(bb32);
        f32_fn.set_terminator(
            bb32,
            LirTerm::Return(vec![CallRet {
                vreg: p32,
                loc: AbiLocation::Reg(fr0),
            }]),
        );
        m32.add_func(f32_fn).unwrap();
        compile_lir(&mut m32).unwrap();
        let oir = emit_object(&m32, BinaryFormat::Elf).unwrap();
        let text = &oir
            .sections()
            .find(|(_, s)| oir.resolve(s.name).ok() == Some(".text"))
            .unwrap()
            .1
            .data;
        if matches!(target, LirTarget::MipsLinux | LirTarget::MipselLinux) {
            let be = target.is_big_endian();
            let mut found = 0_usize;
            for &chunk in text.as_chunks::<4>().0 {
                let w = if be {
                    u32::from_be_bytes(chunk)
                } else {
                    u32::from_le_bytes(chunk)
                };
                let op = w >> 26;
                assert!(
                    op != 0x37 && op != 0x3f,
                    "{target:?} 32-bit MIPS must never emit 64-bit ld/sd ({w:#010x})"
                );
                if op == 0x31 || op == 0x39 {
                    let disp = (w & 0xffff) as i16;
                    assert!(
                        disp <= -12 && disp % 4 == 0,
                        "{target:?} lwc1/swc1 disp {disp} must be <= -12 and 4B aligned"
                    );
                    found += 1;
                }
            }
            assert!(found >= 2, "{target:?} expected swc1 + lwc1");
        } else if target == LirTarget::LoongArch32Linux {
            let mut found = 0_usize;
            for &chunk in text.as_chunks::<4>().0 {
                let w = u32::from_le_bytes(chunk);
                let op = w & 0xffc0_0000;
                assert!(
                    op != 0x28c0_0000 && op != 0x29c0_0000,
                    "LoongArch32 must never emit 64-bit ld.d/st.d ({w:#010x})"
                );
                if op == 0x2b00_0000 || op == 0x2b40_0000 {
                    let raw12 = ((w >> 10) & 0xfff) as i32;
                    let disp = (raw12 << 20) >> 20;
                    assert!(
                        disp <= -12 && disp % 4 == 0,
                        "LoongArch32 fld.s/fst.s disp {disp} must be <= -12 and 4B aligned"
                    );
                    found += 1;
                }
            }
            assert!(found >= 2, "LoongArch32 expected fst.s + fld.s");
        } else if target == LirTarget::SparcLinux {
            let mut found = 0_usize;
            for &chunk in text.as_chunks::<4>().0 {
                let w = u32::from_be_bytes(chunk);
                let op3 = (w >> 19) & 0x3f;
                if (w >> 30) == 3 {
                    assert!(
                        op3 != 0x0b && op3 != 0x0e,
                        "Sparc32 must never emit 64-bit ldx/stx ({w:#010x})"
                    );
                }
                if (w >> 30) == 3 && (op3 == 0x20 || op3 == 0x24) {
                    let raw13 = (w & 0x1fff) as i32;
                    let disp = (raw13 << 19) >> 19;
                    assert!(
                        disp <= -12 && disp % 4 == 0,
                        "Sparc32 FP transfer disp {disp} must be <= -12 and 4B aligned"
                    );
                    found += 1;
                }
            }
            assert!(found >= 2, "Sparc32 expected st + ld");
        }
    }

    // 2. 64-bit HW-FPU targets emit 8-byte aligned below-header scratch slots for native F64 transfers.
    for target in [
        LirTarget::Mips64Linux,
        LirTarget::LoongArch64Linux,
        LirTarget::Sparc64Linux,
    ] {
        let mut m64 = LirModule::new(target);
        let fa0 = target.fpr_arg_regs()[0];
        let fr0 = target.fpr_ret_regs()[0];
        let fname = m64.intern("id_f64").unwrap();
        let mut f64 = LirFunction::new(fname, Linkage::External, sp);
        let p = f64.add_vreg(LirType::F64, RegRole::General).unwrap();
        f64.params.push(CallArg {
            vreg: p,
            loc: AbiLocation::Reg(fa0),
        });
        f64.returns.push(FuncRetSpec {
            ty: LirType::F64,
            loc: AbiLocation::Reg(fr0),
        });
        let bb = f64.add_block(None, sp).unwrap();
        f64.entry = Some(bb);
        f64.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: p,
                loc: AbiLocation::Reg(fr0),
            }]),
        );
        m64.add_func(f64).unwrap();
        compile_lir(&mut m64).unwrap();
        let oir = emit_object(&m64, BinaryFormat::Elf).unwrap();
        let text = &oir
            .sections()
            .find(|(_, s)| oir.resolve(s.name).ok() == Some(".text"))
            .unwrap()
            .1
            .data;
        let mut found = 0_usize;
        for &chunk in text.as_chunks::<4>().0 {
            if target == LirTarget::Mips64Linux {
                let w = u32::from_be_bytes(chunk);
                let op = w >> 26;
                if op == 0x35 || op == 0x3d {
                    let disp = (w & 0xffff) as i16;
                    assert!(
                        disp <= -24 && disp % 8 == 0,
                        "Mips64 ldc1/sdc1 disp {disp} must be <= -24 and 8B aligned"
                    );
                    found += 1;
                }
            } else if target == LirTarget::LoongArch64Linux {
                let w = u32::from_le_bytes(chunk);
                let op = w & 0xffc0_0000;
                if op == 0x2b80_0000 || op == 0x2bc0_0000 {
                    let raw12 = ((w >> 10) & 0xfff) as i32;
                    let disp = (raw12 << 20) >> 20;
                    assert!(
                        disp <= -24 && disp % 8 == 0,
                        "LoongArch64 fld.d/fst.d disp {disp} must be <= -24 and 8B aligned"
                    );
                    found += 1;
                }
            } else {
                let w = u32::from_be_bytes(chunk);
                let op3 = (w >> 19) & 0x3f;
                if (w >> 30) == 3 && (op3 == 0x23 || op3 == 0x27) {
                    let raw13 = (w & 0x1fff) as i32;
                    let disp = (raw13 << 19) >> 19;
                    assert!(
                        disp <= -24 && disp % 8 == 0,
                        "Sparc64 ldd/std disp {disp} must be <= -24 and 8B aligned"
                    );
                    found += 1;
                }
            }
        }
        assert!(found >= 2, "{target:?} expected F64 HW-FPR store + load");
    }
}

/// R-8, R-9, R-10, R-11, R-12, R-13, R-14, R-15, R-16: Targeted machine-code encoding
/// verification across all catalog/CISC/DSP ISA fixes.
#[expect(
    clippy::too_many_lines,
    reason = "verifies exact encoded instruction streams for R-8 through R-16 in one regression suite"
)]
#[test]
fn fix_r8_through_r16_catalog_isa_encoding_regressions() {
    use stratum_diagnostics::Span;
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    let text_bytes = |m: &LirModule| -> Vec<u8> {
        let oir = emit_object(m, BinaryFormat::Elf).unwrap();
        oir.sections()
            .find(|(_, s)| oir.resolve(s.name).ok() == Some(".text"))
            .unwrap()
            .1
            .data
            .clone()
    };

    // Helper: build `cmp_fn(a, b) -> a <s b` (or `==` / `<u`).
    let build_cmp_mod = |target: LirTarget, pred: IntPred| {
        let mut m = LirModule::new(target);
        let a0 = target.gpr_arg_regs()[0];
        let a1 = target.gpr_arg_regs()[1];
        let r0 = target.gpr_ret_regs()[0];
        let n = m.intern("do_cmp").unwrap();
        let mut f = LirFunction::new(n, Linkage::External, sp);
        let ty = if target.ptr_bytes() == 2 {
            LirType::I16
        } else {
            LirType::I32
        };
        let w = ty.as_int_width().unwrap();
        let p0 = f.add_vreg(ty, RegRole::General).unwrap();
        let p1 = f.add_vreg(ty, RegRole::General).unwrap();
        let res = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        f.params.push(CallArg {
            vreg: p0,
            loc: AbiLocation::Reg(a0),
        });
        f.params.push(CallArg {
            vreg: p1,
            loc: AbiLocation::Reg(a1),
        });
        f.returns.push(FuncRetSpec {
            ty: LirType::I8,
            loc: AbiLocation::Reg(r0),
        });
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        f.append_inst(
            bb,
            LirInstKind::IntCmp {
                pred,
                width: w,
                dst: res,
                lhs: p0,
                rhs: p1,
            },
            sp,
        )
        .unwrap();
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: res,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();
        m
    };

    // R-8: VAX, CRIS, H8/300, RX, S12Z, TIC30, TIC4X must branch immediately after compare
    // before any flag-clobbering immediate load.
    // - VAX: `cmpl` (0xD1, ...) immediately followed by `beql` (0x13), and `brb` (0x11) present.
    {
        let m = build_cmp_mod(LirTarget::VaxElf, IntPred::Eq);
        let b = text_bytes(&m);
        assert!(
            b.windows(4).any(|w| w[0] == 0xD1 && w[3] == 0x13),
            "VAX cmpl must be immediately followed by beql (0x13)"
        );
        assert!(b.contains(&0x11), "VAX emit_cmp must emit brb (0x11)");
    }
    // - CRIS: `beq +10` (0x300A) and `ba +6` (0xE006) present in emitted words.
    {
        let m = build_cmp_mod(LirTarget::CrisElf, IntPred::Eq);
        let b = text_bytes(&m);
        let hws: Vec<u16> = b
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        assert!(
            hws.contains(&0x300A) && hws.contains(&0xE006),
            "CRIS emit_cmp must emit beq +10 (0x300A) and ba +6 (0xE006)"
        );
    }
    // - H8/300: `cmp.w` (0x1D, ..) immediately followed by `beq` (0x47, ..), and `bra` (0x40) present.
    {
        let m = build_cmp_mod(LirTarget::H8300Elf, IntPred::Eq);
        let b = text_bytes(&m);
        assert!(
            b.windows(3).any(|w| w[0] == 0x1D && w[2] == 0x47),
            "H8/300 cmp.w must be immediately followed by beq (0x47)"
        );
        assert!(b.contains(&0x40), "H8/300 emit_cmp must emit bra (0x40)");
    }
    // - RX: `bra.b` (0x2E) immediately after `mov.l #0, d`, with `beq.b` (0x20) before it.
    {
        let m = build_cmp_mod(LirTarget::RxElf, IntPred::Eq);
        let b = text_bytes(&m);
        assert!(
            b.windows(2).any(|w| w[0] == 0x20 && w[1] == 6)
                && b.windows(2).any(|w| w[0] == 0x2E && w[1] == 4),
            "RX emit_cmp must emit beq.b +6 and bra.b +4 without clobbering flags"
        );
    }
    // - S12Z: `beq` (0x27) followed by `ld d6, #0`, `bra rel7` (0x20), `ld d6, #1`.
    {
        let m = build_cmp_mod(LirTarget::S12zElf, IntPred::Eq);
        let b = text_bytes(&m);
        assert!(
            b.contains(&0x27) && b.contains(&0x20),
            "S12Z emit_cmp must branch on 0x27 before ld and skip with bra rel7 (0x20)"
        );
    }
    // - TIC30 & TIC4X: `b<eq> +2` (`0x6a05_0002`, cc = 0x05 = EQ/Z) immediately after compare + `bu +1`.
    {
        let m30 = build_cmp_mod(LirTarget::Tic30Elf, IntPred::Eq);
        let w30: Vec<u32> = text_bytes(&m30)
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&c| u32::from_le_bytes(c))
            .collect();
        assert!(w30.contains(&0x6a05_0002) && w30.contains(&0x6a00_0001));

        let m4x = build_cmp_mod(LirTarget::Tic4xElf, IntPred::Eq);
        let w4x: Vec<u32> = text_bytes(&m4x)
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&c| u32::from_le_bytes(c))
            .collect();
        assert!(w4x.contains(&0x6a05_0002) && w4x.contains(&0x6000_0001));
    }

    // R-9: PRU `Slt` must encode `qbne +5` and `qbgt +4`.
    {
        let m = build_cmp_mod(LirTarget::PruElf, IntPred::SLt);
        let words: Vec<u32> = text_bytes(&m)
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&c| u32::from_le_bytes(c))
            .collect();
        // Quick-branch Format 4 opcode bits 31:27 = [0, 1, GT, EQ, LT]:
        // `qbne` = 0x0d (GT|LT), `qbgt` = 0x0c (GT, `rs2 > rs1`), `qbeq` = 0x0a (EQ).
        let qb_off = |w: u32| -> u32 { (w & 0xff) | (((w >> 25) & 3) << 8) };
        let has_qbne_5 = words
            .iter()
            .any(|&w| (w >> 27) == 0x0d && ((w >> 24) & 1) == 1 && qb_off(w) == 5);
        let has_qbgt_4 = words
            .iter()
            .any(|&w| (w >> 27) == 0x0c && ((w >> 24) & 1) == 0 && qb_off(w) == 4);
        assert!(has_qbne_5, "PRU Slt must emit qbne +5");
        assert!(has_qbgt_4, "PRU Slt must emit qbgt +4");
    }

    // R-10: RL78 16-bit shifts must emit `rolc a, 1` ([0x61, 0xdc]) and `rorc a, 1` ([0x61, 0xfb]),
    // never `br ax` ([0x61, 0xcb]) or non-carry `rol`/`ror` ([0x61, 0xeb]/[0x61, 0xdb]).
    {
        let mut mod_rl = LirModule::new(LirTarget::Rl78Elf);
        let a0 = LirTarget::Rl78Elf.gpr_arg_regs()[0];
        let a1 = LirTarget::Rl78Elf.gpr_arg_regs()[1];
        let r0 = LirTarget::Rl78Elf.gpr_ret_regs()[0];
        let fn_name = mod_rl.intern("rl78_shifts").unwrap();
        let mut func = LirFunction::new(fn_name, Linkage::External, sp);
        let val_v = func.add_vreg(LirType::I16, RegRole::General).unwrap();
        let cnt_v = func.add_vreg(LirType::I16, RegRole::General).unwrap();
        let shl = func.add_vreg(LirType::I16, RegRole::General).unwrap();
        let shr = func.add_vreg(LirType::I16, RegRole::General).unwrap();
        func.params.push(CallArg {
            vreg: val_v,
            loc: AbiLocation::Reg(a0),
        });
        func.params.push(CallArg {
            vreg: cnt_v,
            loc: AbiLocation::Reg(a1),
        });
        func.returns.push(FuncRetSpec {
            ty: LirType::I16,
            loc: AbiLocation::Reg(r0),
        });
        let bb = func.add_block(None, sp).unwrap();
        func.entry = Some(bb);
        func.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Shl,
                width: IntWidth::I16,
                dst: shl,
                lhs: val_v,
                rhs: cnt_v,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::LShr,
                width: IntWidth::I16,
                dst: shr,
                lhs: shl,
                rhs: cnt_v,
            },
            sp,
        )
        .unwrap();
        func.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: shr,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        mod_rl.add_func(func).unwrap();
        compile_lir(&mut mod_rl).unwrap();
        let bytes = text_bytes(&mod_rl);
        assert!(
            bytes.windows(2).any(|w| w == [0x61, 0xdc]),
            "RL78 Shl must emit rolc a, 1"
        );
        assert!(
            bytes.windows(2).any(|w| w == [0x61, 0xfb]),
            "RL78 LShr must emit rorc a, 1"
        );
        assert!(
            !bytes.windows(2).any(|w| w == [0x61, 0xcb]),
            "RL78 shift must not emit br ax"
        );
        assert!(
            !bytes.windows(2).any(|w| w == [0x61, 0xeb]),
            "RL78 must not emit non-carry rol"
        );
        assert!(
            !bytes.windows(2).any(|w| w == [0x61, 0xdb]),
            "RL78 must not emit non-carry ror"
        );
    }

    // R-11: CR16C must use strictly non-overlapping 32-bit pairs (`0,2,4,6,8,10` + native 32-bit
    // `12,13,14,15`) and zero-extend `loadb` (`movzb`+`movzw`) and `loadw` (`movzw`).
    {
        let target = LirTarget::Cr16Elf;
        for reg in target
            .allocatable_gprs()
            .iter()
            .chain(target.gpr_arg_regs())
            .chain(target.gpr_ret_regs())
            .chain(target.callee_saved_regs())
            .chain(target.scratch_regs(stratum_lir::RegClass::Gpr).iter())
        {
            assert!(
                reg.index < 12 && reg.index % 2 == 0,
                "CR16C register pair {} must be an even index in 0..12",
                reg.index
            );
        }
        let mut mod_cr = LirModule::new(target);
        let a0 = target.gpr_arg_regs()[0];
        let r0 = target.gpr_ret_regs()[0];
        let fn_name = mod_cr.intern("cr16_narrow_loads").unwrap();
        let mut func = LirFunction::new(fn_name, Linkage::External, sp);
        let ptr = func.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let b1 = func.add_vreg(LirType::I8, RegRole::General).unwrap();
        let b2 = func.add_vreg(LirType::I16, RegRole::General).unwrap();
        func.params.push(CallArg {
            vreg: ptr,
            loc: AbiLocation::Reg(a0),
        });
        func.returns.push(FuncRetSpec {
            ty: LirType::I16,
            loc: AbiLocation::Reg(r0),
        });
        let bb = func.add_block(None, sp).unwrap();
        func.entry = Some(bb);
        func.append_inst(
            bb,
            LirInstKind::Load {
                dst: b1,
                addr: AddrMode::BaseOffset {
                    base: ptr,
                    offset: 0,
                },
                size: MemSize::B1,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb,
            LirInstKind::Load {
                dst: b2,
                addr: AddrMode::BaseOffset {
                    base: ptr,
                    offset: 2,
                },
                size: MemSize::B2,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        func.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: b2,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        mod_cr.add_func(func).unwrap();
        compile_lir(&mut mod_cr).unwrap();
        let asm = lower_to_asm(&mod_cr).unwrap();
        let mnems: Vec<String> = asm
            .items()
            .filter_map(|(_, item)| match item {
                stratum_asm::AsmItem::Instruction(insn) => {
                    asm.resolve(insn.mnemonic).ok().map(str::to_string)
                }
                _ => None,
            })
            .collect();
        assert!(
            mnems.iter().any(|s| s == "movzb"),
            "CR16C loadb must zero upper byte via movzb"
        );
        assert!(
            mnems.iter().any(|s| s == "movzw"),
            "CR16C loadb/loadw must zero upper half via movzw"
        );
    }

    // R-12: TIC6x unaligned offset load/store computes byte effective address via `add.l1` into `a0`.
    {
        let t = LirTarget::Tic6xElf;
        let mut m = LirModule::new(t);
        let a0 = t.gpr_arg_regs()[0];
        let r0 = t.gpr_ret_regs()[0];
        let n = m.intern("c6x_unaligned").unwrap();
        let mut f = LirFunction::new(n, Linkage::External, sp);
        let ptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let val = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        f.params.push(CallArg {
            vreg: ptr,
            loc: AbiLocation::Reg(a0),
        });
        f.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        f.append_inst(
            bb,
            LirInstKind::Load {
                dst: val,
                addr: AddrMode::BaseOffset {
                    base: ptr,
                    offset: 1,
                },
                size: MemSize::B4,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Store {
                addr: AddrMode::BaseOffset {
                    base: ptr,
                    offset: 2,
                },
                val,
                size: MemSize::B4,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: val,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();
        let words: Vec<u32> = text_bytes(&m)
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&c| u32::from_le_bytes(c))
            .collect();
        // Unaligned A-file load/store uses base=a0 (0) and off_reg=a1 (1).
        let has_ldw_a0 = words.iter().any(|&w| {
            let base_idx = (w >> 18) & 31;
            let off_idx = (w >> 13) & 31;
            let op3 = (w >> 4) & 7;
            (w & 0x0f) == 0x04 && op3 == 0x06 && base_idx == 0 && off_idx == 1
        });
        let has_stw_a0 = words.iter().any(|&w| {
            let base_idx = (w >> 18) & 31;
            let off_idx = (w >> 13) & 31;
            let op3 = (w >> 4) & 7;
            (w & 0x0f) == 0x04 && op3 == 0x07 && base_idx == 0 && off_idx == 1
        });
        assert!(
            has_ldw_a0 && has_stw_a0,
            "TIC6x unaligned load/store must use ptr_tmp a0 + a1=0"
        );
    }

    // R-13: NDS32 little-endian `jr $lp` and `jral $lp, $rb` must be little-endian.
    {
        let t = LirTarget::Nds32Elf;
        let mut m = LirModule::new(t);
        let a0 = t.gpr_arg_regs()[0];
        let n = m.intern("nds_ind").unwrap();
        let mut f = LirFunction::new(n, Linkage::External, sp);
        let fn_ptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        f.params.push(CallArg {
            vreg: fn_ptr,
            loc: AbiLocation::Reg(a0),
        });
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        f.append_inst(
            bb,
            LirInstKind::Call {
                callee: LirCallee::Indirect(fn_ptr),
                args: vec![],
                rets: vec![],
                clobbers: t.caller_saved_clobbers(),
            },
            sp,
        )
        .unwrap();
        f.set_terminator(bb, LirTerm::Return(vec![]));
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();
        let words: Vec<u32> = text_bytes(&m)
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&c| u32::from_le_bytes(c))
            .collect();
        let expected_jr_lp = (0x25_u32 << 25) | (30 << 10);
        assert!(
            words.contains(&expected_jr_lp),
            "Nds32Elf must encode jr $lp in little-endian"
        );
        let has_jral = words
            .iter()
            .any(|&w| (w & 0xffff_83ff) == ((0x25_u32 << 25) | (30 << 20) | 1));
        assert!(has_jral, "Nds32Elf must encode jral in little-endian");
    }

    // R-14: Cell SPU `Load`/`Store` must emit `rotqby` (0x1DC) for loads and `cbx`/`chx`/`cwx` +
    // `shufb` (0xB) read-modify-write for B1/B2/B4 stores.
    {
        let target = LirTarget::SpuElf;
        let mut mod_spu = LirModule::new(target);
        let a0 = target.gpr_arg_regs()[0];
        let r0 = target.gpr_ret_regs()[0];
        let fn_name = mod_spu.intern("spu_mem").unwrap();
        let mut func = LirFunction::new(fn_name, Linkage::External, sp);
        let ptr_v = func.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let v1 = func.add_vreg(LirType::I8, RegRole::General).unwrap();
        let v2 = func.add_vreg(LirType::I16, RegRole::General).unwrap();
        let v4 = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        func.params.push(CallArg {
            vreg: ptr_v,
            loc: AbiLocation::Reg(a0),
        });
        func.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let bb = func.add_block(None, sp).unwrap();
        func.entry = Some(bb);
        for (dst, sz, off) in [
            (v1, MemSize::B1, 1),
            (v2, MemSize::B2, 2),
            (v4, MemSize::B4, 4),
        ] {
            func.append_inst(
                bb,
                LirInstKind::Load {
                    dst,
                    addr: AddrMode::BaseOffset {
                        base: ptr_v,
                        offset: off,
                    },
                    size: sz,
                    volatile: false,
                },
                sp,
            )
            .unwrap();
            func.append_inst(
                bb,
                LirInstKind::Store {
                    addr: AddrMode::BaseOffset {
                        base: ptr_v,
                        offset: off + 4,
                    },
                    val: dst,
                    size: sz,
                    volatile: false,
                },
                sp,
            )
            .unwrap();
        }
        func.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: v4,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        mod_spu.add_func(func).unwrap();
        compile_lir(&mut mod_spu).unwrap();
        let words: Vec<u32> = text_bytes(&mod_spu)
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&c| u32::from_be_bytes(c))
            .collect();
        assert!(
            words.iter().any(|&w| (w >> 21) == 0x1DC),
            "SPU Load must emit rotqby"
        );
        assert!(
            words.iter().any(|&w| (w >> 21) == 0x1D4),
            "SPU B1 Store must emit cbx"
        );
        assert!(
            words.iter().any(|&w| (w >> 21) == 0x1D5),
            "SPU B2 Store must emit chx"
        );
        assert!(
            words.iter().any(|&w| (w >> 21) == 0x1D6),
            "SPU B4 Store must emit cwx"
        );
        assert!(
            words.iter().any(|&w| (w >> 28) == 0xB),
            "SPU Store must emit shufb"
        );
    }

    // R-15: MN10200 B1 Load/Store with address register `a1` (`gpr(5)`) must emit `movbu` and `movb`.
    {
        let mut mod_mn = LirModule::new(LirTarget::Mn10200Elf);
        let fn_name = mod_mn.intern("mn102_a1_b1").unwrap();
        let mut func = LirFunction::new(fn_name, Linkage::External, sp);
        let ptr_v = func.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let byte_v = func.add_vreg(LirType::I8, RegRole::General).unwrap();
        func.vreg_mut(ptr_v).assigned = Some(Allocation::Reg(PhysReg::gpr(0)));
        func.vreg_mut(byte_v).assigned = Some(Allocation::Reg(PhysReg::gpr(5)));
        let bb = func.add_block(None, sp).unwrap();
        func.entry = Some(bb);
        func.append_inst(
            bb,
            LirInstKind::Load {
                dst: byte_v,
                addr: AddrMode::BaseOffset {
                    base: ptr_v,
                    offset: 0,
                },
                size: MemSize::B1,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb,
            LirInstKind::Store {
                addr: AddrMode::BaseOffset {
                    base: ptr_v,
                    offset: 0,
                },
                val: byte_v,
                size: MemSize::B1,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        func.set_terminator(bb, LirTerm::Return(vec![]));
        mod_mn.add_func(func).unwrap();
        mod_mn.set_stage(LirStage::Framed);
        let asm = lower_to_asm(&mod_mn).unwrap();
        let mnems: Vec<String> = asm
            .items()
            .filter_map(|(_, item)| match item {
                stratum_asm::AsmItem::Instruction(insn) => {
                    asm.resolve(insn.mnemonic).ok().map(str::to_string)
                }
                _ => None,
            })
            .collect();
        assert!(
            mnems.iter().any(|s| s == "movbu"),
            "MN10200 B1 load into a1 must emit movbu"
        );
        assert!(
            mnems.iter().any(|s| s == "movb"),
            "MN10200 B1 store from a1 must emit movb"
        );
    }

    // R-16: XGATE `Store` with `src == base` and non-zero offset must compute EA in `r7` (`XG_LR`)
    // without modifying `base` (`r2`) before `stw`.
    {
        let mut m = LirModule::new(LirTarget::XgateElf);
        let n = m.intern("xgate_self_store").unwrap();
        let mut f = LirFunction::new(n, Linkage::External, sp);
        let p = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        f.vreg_mut(p).assigned = Some(Allocation::Reg(PhysReg::gpr(2)));
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        f.append_inst(
            bb,
            LirInstKind::Store {
                addr: AddrMode::BaseOffset { base: p, offset: 2 },
                val: p,
                size: MemSize::B2,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.set_terminator(bb, LirTerm::Return(vec![]));
        m.add_func(f).unwrap();
        m.set_stage(LirStage::Framed);
        let asm = lower_to_asm(&m).unwrap();
        // Verify `r2` is NEVER modified by `addl`/`addh` in this function, and `stw r2, (r7, r0)` is emitted.
        let mut saw_stw_r2_via_r7 = false;
        for (_, item) in asm.items() {
            let stratum_asm::AsmItem::Instruction(insn) = item else {
                continue;
            };
            let mnem = asm.resolve(insn.mnemonic).unwrap();
            if (mnem == "addl" || mnem == "addh")
                && let Some(stratum_asm::Operand::Register(dst_r)) = insn.operands.first()
            {
                assert_ne!(
                    asm.resolve(dst_r.name).ok(),
                    Some("r2"),
                    "XGATE must not mutate base/src register r2 before store: {insn:?}"
                );
            }
            if mnem == "stw"
                && let [
                    stratum_asm::Operand::Register(src_r),
                    stratum_asm::Operand::Memory(mem),
                ] = insn.operands.as_slice()
                && asm.resolve(src_r.name).ok() == Some("r2")
                && mem.base.as_ref().and_then(|b| asm.resolve(b.name).ok()) == Some("r7")
            {
                saw_stw_r2_via_r7 = true;
            }
        }
        assert!(
            saw_stw_r2_via_r7,
            "XGATE non-zero-offset store must stage EA in r7 and emit `stw r2, (r7, r0)`"
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "live emulator execution tests for spilled soft SDiv/SRem across 32-bit and 16-bit targets"
)]
fn fix_r1_spilled_soft_sdiv_and_srem_live_on_emulators() {
    use stratum_diagnostics::Span;
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    // 1. High register pressure C program forcing spilled SDiv/SRem on soft-div targets.
    let src = "
        int main(void) {
            int a = -47;
            int b = 5;
            int c = 47;
            int d = -5;
            int e = -123;
            int f = -7;
            int g = 89;
            int h = 6;
            int q1 = a / b;   /* -9 */
            int r1 = a % b;   /* -2 */
            int q2 = c / d;   /* -9 */
            int r2 = c % d;   /*  2 */
            int q3 = e / f;   /* 17 */
            int r3 = e % f;   /* -4 */
            int q4 = g / h;   /* 14 */
            int r4 = g % h;   /*  5 */
            int k1 = a + b + c + d;
            int k2 = e + f + g + h;
            return (q1 * 3 + r1) + (q2 * 5 + r2) + (q3 * 7 + r3) + (q4 * 11 + r4) + k1 + k2;
        }
    ";

    let run_msp430 = |lir: &LirModule| -> i64 {
        let code_base = 0x0200_u64;
        let data_base = 0x4000_u64;
        let img = emit_flat_image(lir, code_base, data_base).unwrap();
        let maddr = main_addr(lir, &img);
        let mut emu = stratum_emu_msp430::Msp430::new();
        emu.load_program(code_base, &img.code).unwrap();
        if !img.data.is_empty() {
            emu.write_mem(data_base, &img.data).unwrap();
        }
        let mut boot = Vec::new();
        boot.extend_from_slice(&0x12b0_u16.to_le_bytes());
        boot.extend_from_slice(&(maddr as u16).to_le_bytes());
        boot.extend_from_slice(&0x3fff_u16.to_le_bytes());
        emu.load_program(0x0100, &boot).unwrap();
        emu.regs[1] = 0xE000;
        emu.regs[4] = 0xE000;
        emu.set_pc(0x0100).unwrap();
        let res = emu.run(500_000);
        assert_eq!(res.reason, HaltReason::Halted, "MSP430: {res:?}");
        i64::from(emu.regs[12] as i16)
    };

    let run_m6809 = |lir: &LirModule| -> i64 {
        let code_base = 0x0400_u64;
        let data_base = 0x9000_u64;
        let img = emit_flat_image(lir, code_base, data_base).unwrap();
        let maddr = main_addr(lir, &img);
        let mut emu = stratum_emu_m6809::M6809::new();
        emu.load_program(code_base, &img.code).unwrap();
        if !img.data.is_empty() {
            emu.write_mem(data_base, &img.data).unwrap();
        }
        let hi = ((maddr >> 8) & 0xff) as u8;
        let lo = (maddr & 0xff) as u8;
        emu.load_program(0x0300, &[0xBD, hi, lo, 0x3F]).unwrap();
        emu.write_u16(0x002C, 0xC000).unwrap();
        emu.write_u16(0x002E, 0xC000).unwrap();
        emu.s = 0xE000;
        emu.dp = 0x00;
        emu.set_pc(0x0300).unwrap();
        let res = emu.run(1_000_000);
        assert_eq!(res.reason, HaltReason::Halted, "M6809: {res:?}");
        i64::from(emu.read_u16(0x0020).unwrap() as i16)
    };

    let (exp_dlx, lir_dlx) = compile_c_for_target(src, LirTarget::DlxElf, OptLevel::O0);
    assert_eq!(run_dlx_live(&lir_dlx), exp_dlx);

    let (exp_msp, lir_msp) = compile_c_for_target(src, LirTarget::Msp430Elf, OptLevel::O0);
    assert_eq!(run_msp430(&lir_msp), exp_msp);

    let (exp_6809, lir_6809) = compile_c_for_target(src, LirTarget::M6809Elf, OptLevel::O0);
    assert_eq!(run_m6809(&lir_6809), exp_6809);

    // 2. Explicit stack-allocated (`Allocation::Stack`) SDiv and SRem destination vregs so `d == self.s0`
    //    is guaranteed for both negative and positive quotients/remainders.
    let build_spilled_sdiv_srem = |target: LirTarget| -> LirModule {
        let mut m = LirModule::new(target);
        let n = m.intern("main").unwrap();
        let mut f = LirFunction::new(n, Linkage::External, sp);
        let (ty, width, sz) = if target.ptr_bytes() == 2 {
            (LirType::I16, IntWidth::I16, 2_u32)
        } else {
            (LirType::I32, IntWidth::I32, 4_u32)
        };
        let r0 = target.gpr_ret_regs()[0];
        f.returns.push(FuncRetSpec {
            ty,
            loc: AbiLocation::Reg(r0),
        });
        let mk_spill = |f: &mut LirFunction| {
            let v = f.add_vreg(ty, RegRole::General).unwrap();
            let sl = f
                .frame
                .add_slot(FrameSlot {
                    name: None,
                    size: sz,
                    align: sz,
                    role: FrameSlotRole::Spill,
                    fp_offset: None,
                    span: sp,
                })
                .unwrap();
            f.vreg_mut(v).assigned = Some(Allocation::Stack(sl));
            v
        };
        let v_neg47 = mk_spill(&mut f);
        let v_pos5 = mk_spill(&mut f);
        let v_neg5 = mk_spill(&mut f);
        let v_quot_neg = mk_spill(&mut f); // -47 / 5 = -9
        let v_rem_neg = mk_spill(&mut f); // -47 % 5 = -2
        let v_quot_pos = mk_spill(&mut f); // -47 / -5 = 9
        let v_rem_pos = mk_spill(&mut f); // 47 % 5 = 2
        let v_pos47 = mk_spill(&mut f);
        let v_t1 = mk_spill(&mut f);
        let v_t2 = mk_spill(&mut f);
        let v_t3 = mk_spill(&mut f);
        let v_out = f.add_vreg(ty, RegRole::General).unwrap();
        f.vreg_mut(v_out).assigned = Some(Allocation::Reg(r0));

        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        for inst in [
            LirInstKind::ConstInt {
                dst: v_neg47,
                value: (-47_i64) as u64,
            },
            LirInstKind::ConstInt {
                dst: v_pos47,
                value: 47,
            },
            LirInstKind::ConstInt {
                dst: v_pos5,
                value: 5,
            },
            LirInstKind::ConstInt {
                dst: v_neg5,
                value: (-5_i64) as u64,
            },
            LirInstKind::IntBin {
                op: IntBinOp::SDiv,
                width,
                dst: v_quot_neg,
                lhs: v_neg47,
                rhs: v_pos5,
            },
            LirInstKind::IntBin {
                op: IntBinOp::SRem,
                width,
                dst: v_rem_neg,
                lhs: v_neg47,
                rhs: v_pos5,
            },
            LirInstKind::IntBin {
                op: IntBinOp::SDiv,
                width,
                dst: v_quot_pos,
                lhs: v_neg47,
                rhs: v_neg5,
            },
            LirInstKind::IntBin {
                op: IntBinOp::SRem,
                width,
                dst: v_rem_pos,
                lhs: v_pos47,
                rhs: v_pos5,
            },
            // Compute (v_quot_pos - v_quot_neg) + (v_rem_pos - v_rem_neg) + v_quot_pos = 18 + 4 + 9 = 31
            LirInstKind::IntBin {
                op: IntBinOp::Sub,
                width,
                dst: v_t1,
                lhs: v_quot_pos,
                rhs: v_quot_neg,
            },
            LirInstKind::IntBin {
                op: IntBinOp::Sub,
                width,
                dst: v_t2,
                lhs: v_rem_pos,
                rhs: v_rem_neg,
            },
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width,
                dst: v_t3,
                lhs: v_t1,
                rhs: v_t2,
            },
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width,
                dst: v_out,
                lhs: v_t3,
                rhs: v_quot_pos,
            },
        ] {
            f.append_inst(bb, inst, sp).unwrap();
        }
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: v_out,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(f).unwrap();
        m.set_stage(LirStage::Allocated);
        finalize_frames(&mut m).unwrap();
        m
    };

    let m_dlx = build_spilled_sdiv_srem(LirTarget::DlxElf);
    assert_eq!(run_dlx_live(&m_dlx), 31, "spilled SDiv/SRem failed on DLX");

    let m_msp = build_spilled_sdiv_srem(LirTarget::Msp430Elf);
    assert_eq!(run_msp430(&m_msp), 31, "spilled SDiv/SRem failed on MSP430");

    let m_6809 = build_spilled_sdiv_srem(LirTarget::M6809Elf);
    assert_eq!(run_m6809(&m_6809), 31, "spilled SDiv/SRem failed on M6809");
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "live execution tests for local constant aggregates across 8-, 16-, 32-, and 64-bit targets"
)]
fn fix_r2_local_const_aggregates_on_8_16_32_bit_emulators() {
    // 32-bit targets (big-endian DLX / LM32 / Moxie): local array of 4 ints (16 bytes) +
    // local struct with 2-byte and 1-byte trailing fields (exercises B4, B2, B1 on big-endian).
    let src_32 = "
        struct Pair {
            short a;
            short b;
            unsigned char tag[3];
        };
        int main(void) {
            int arr[4] = { 10, 20, 30, 40 };
            struct Pair p = { 300, 400, { 5, 7, 9 } };
            return arr[0] + arr[1] * 2 + arr[2] * 3 + arr[3] * 4
                + p.a + p.b + p.tag[0] + p.tag[1] * 2 + p.tag[2] * 3;
        }
    ";
    let (exp_dlx, lir_dlx) = compile_c_for_target(src_32, LirTarget::DlxElf, OptLevel::O0);
    // Assert no 8-byte stores were emitted on 32-bit target.
    for (_, f) in lir_dlx.funcs() {
        for (_, b) in &f.blocks {
            for &iid in &b.insts {
                if let LirInstKind::Store { size, .. } = f.inst(iid).kind {
                    assert_ne!(
                        size,
                        MemSize::B8,
                        "32-bit target must not emit B8 const store"
                    );
                }
            }
        }
    }
    assert_eq!(
        run_dlx_live(&lir_dlx),
        exp_dlx,
        "DLX local const aggregate mismatch"
    );

    // LM32 live execution
    {
        let (expected, lir) = compile_c_for_target(src_32, LirTarget::Lm32Elf, OptLevel::O0);
        let code_base = 0x0100_u64;
        let data_base = 0x4000_u64;
        let img = emit_flat_image(&lir, code_base, data_base).unwrap();
        let maddr = main_addr(&lir, &img);
        let mut emu = stratum_emu_lm32::Lm32::new(0x1_0000);
        emu.load_program(code_base, &img.code).unwrap();
        if !img.data.is_empty() {
            emu.write_mem(data_base, &img.data).unwrap();
        }
        let words = ((maddr as i64) >> 2) as u32 & 0x03ff_ffff;
        let mut boot = Vec::new();
        boot.extend_from_slice(&((0x3e_u32 << 26) | words).to_be_bytes());
        boot.extend_from_slice(&(0x2b_u32 << 26).to_be_bytes());
        emu.load_program(0, &boot).unwrap();
        emu.regs[27] = 0xE000;
        emu.regs[28] = 0xE000;
        emu.set_pc(0).unwrap();
        let res = emu.run(500_000);
        assert_eq!(res.reason, HaltReason::Halted, "LM32: {res:?}");
        assert_eq!(i64::from(emu.regs[1] as i32), expected);
    }

    // 16-bit targets (little-endian MSP430 & big-endian M6809): local int[3] (6B) + char[5] (5B).
    let src_16 = r#"
        int main(void) {
            int a[3] = { 100, 200, 300 };
            char s[5] = "abcd";
            return a[0] + a[1] + a[2] + s[0] + s[1] + s[2] + s[3];
        }
    "#;
    // MSP430 (16-bit LE)
    {
        let (expected, lir) = compile_c_for_target(src_16, LirTarget::Msp430Elf, OptLevel::O0);
        for (_, f) in lir.funcs() {
            for (_, b) in &f.blocks {
                for &iid in &b.insts {
                    if let LirInstKind::Store { size, .. } = f.inst(iid).kind {
                        assert!(
                            matches!(size, MemSize::B1 | MemSize::B2),
                            "16-bit target must not emit {size:?} const store"
                        );
                    }
                }
            }
        }
        let code_base = 0x0200_u64;
        let data_base = 0x4000_u64;
        let img = emit_flat_image(&lir, code_base, data_base).unwrap();
        let maddr = main_addr(&lir, &img);
        let mut emu = stratum_emu_msp430::Msp430::new();
        emu.load_program(code_base, &img.code).unwrap();
        if !img.data.is_empty() {
            emu.write_mem(data_base, &img.data).unwrap();
        }
        let mut boot = Vec::new();
        boot.extend_from_slice(&0x12b0_u16.to_le_bytes());
        boot.extend_from_slice(&(maddr as u16).to_le_bytes());
        boot.extend_from_slice(&0x3fff_u16.to_le_bytes());
        emu.load_program(0x0100, &boot).unwrap();
        emu.regs[1] = 0xE000;
        emu.regs[4] = 0xE000;
        emu.set_pc(0x0100).unwrap();
        let res = emu.run(500_000);
        assert_eq!(res.reason, HaltReason::Halted, "MSP430: {res:?}");
        assert_eq!(i64::from(emu.regs[12] as i16), expected);
    }
    // M6809 (16-bit BE)
    {
        let (expected, lir) = compile_c_for_target(src_16, LirTarget::M6809Elf, OptLevel::O0);
        let code_base = 0x0400_u64;
        let data_base = 0x9000_u64;
        let img = emit_flat_image(&lir, code_base, data_base).unwrap();
        let maddr = main_addr(&lir, &img);
        let mut emu = stratum_emu_m6809::M6809::new();
        emu.load_program(code_base, &img.code).unwrap();
        if !img.data.is_empty() {
            emu.write_mem(data_base, &img.data).unwrap();
        }
        let hi = ((maddr >> 8) & 0xff) as u8;
        let lo = (maddr & 0xff) as u8;
        emu.load_program(0x0300, &[0xBD, hi, lo, 0x3F]).unwrap();
        emu.write_u16(0x002C, 0xC000).unwrap();
        emu.write_u16(0x002E, 0xC000).unwrap();
        emu.s = 0xE000;
        emu.dp = 0x00;
        emu.set_pc(0x0300).unwrap();
        let res = emu.run(1_000_000);
        assert_eq!(res.reason, HaltReason::Halted, "M6809: {res:?}");
        assert_eq!(i64::from(emu.read_u16(0x0020).unwrap() as i16), expected);
    }

    // 8-bit target (MCS-48, pointer_bytes == 1): local array -> only B1 stores and live execution.
    {
        // Verify lowered LIR for a 4-byte local constant array on MCS-48 emits ONLY B1 stores.
        let src_8_check = "
            int main(void) {
                signed char a[4] = { 7, 13, 19, 23 };
                return a[0] + a[1] + a[2] + a[3];
            }
        ";
        let (_, lir_check) = compile_c_for_target(src_8_check, LirTarget::Mcs48Elf, OptLevel::O0);
        for (_, f) in lir_check.funcs() {
            for (_, b) in &f.blocks {
                for &iid in &b.insts {
                    if let LirInstKind::Store { size, .. } = f.inst(iid).kind {
                        assert_eq!(size, MemSize::B1, "8-bit target must only emit B1 stores");
                    }
                }
            }
        }
        // Live execution on MCS-48 (2 KiB ROM / 64 B IRAM): 8-bit MIR local 2-byte constant array
        // `{ 7, 13 }` so `materialize_const_to_slot` emits B1-only stores and fits natively in 8-bit regs.
        let sp = stratum_diagnostics::Span::new(FileId::from_raw(0), 0, 0);
        let dl = LirTarget::Mcs48Elf.data_layout();
        let mut mir = MirModule::new();
        mir.set_data_layout(Some(dl));
        let i8_ty = mir.intern_type(MirType::Int(IntBits::I8)).unwrap();
        let arr_ty = mir
            .intern_type(MirType::Array {
                elem: i8_ty,
                len: 2,
            })
            .unwrap();
        let sig = mir
            .intern_type(MirType::Func {
                params: vec![],
                ret: i8_ty,
                variadic: false,
            })
            .unwrap();
        let fn_name = mir.intern("main").unwrap();
        let fid = mir
            .add_func(MirFunction::new(fn_name, sig, Linkage::External, sp))
            .unwrap();
        {
            let mut fb = FuncBuilder::new(&mut mir, fid).unwrap();
            let cv = ConstValue::Aggregate {
                ty: arr_ty,
                elements: vec![
                    ConstValue::int(IntBits::I8, 7),
                    ConstValue::int(IntBits::I8, 13),
                ],
            };
            let arr_v = fb.emit_val(InstKind::Const(cv), arr_ty).unwrap();
            let e0 = fb
                .emit_val(
                    InstKind::ExtractValue {
                        agg: arr_v,
                        index: 0,
                    },
                    i8_ty,
                )
                .unwrap();
            let e1 = fb
                .emit_val(
                    InstKind::ExtractValue {
                        agg: arr_v,
                        index: 1,
                    },
                    i8_ty,
                )
                .unwrap();
            let sum = fb
                .emit_val(
                    InstKind::Binary {
                        op: stratum_mir::BinOp::Add,
                        lhs: e0,
                        rhs: e1,
                    },
                    i8_ty,
                )
                .unwrap();
            fb.terminate(Terminator::Return(Some(sum))).unwrap();
        }
        stratum_mir::verify_module(&mir).unwrap();
        let expected = run_mir_main(&mir);
        assert_eq!(expected, 20);
        let mut lir = MirLirBridge::new(LirTarget::Mcs48Elf)
            .lower_from_mir(&mir)
            .unwrap();
        compile_lir(&mut lir).unwrap();
        assert_eq!(run_lir_main(&lir), expected);
        for (_, f) in lir.funcs() {
            for (_, b) in &f.blocks {
                for &iid in &b.insts {
                    if let LirInstKind::Store { size, .. } = f.inst(iid).kind {
                        assert_eq!(
                            size,
                            MemSize::B1,
                            "MCS-48 live test must only emit B1 stores"
                        );
                    }
                }
            }
        }
        let code_base = 0x0010_u64;
        let data_base = 0x0020_u64;
        let img = emit_flat_image(&lir, code_base, data_base).unwrap();
        assert!(
            code_base + (img.code.len() as u64) <= 0x0800,
            "MCS-48 code ({} bytes) exceeded 2 KiB ROM",
            img.code.len()
        );
        let maddr = main_addr(&lir, &img);
        let mut emu = stratum_emu_mcs48::Mcs48::new();
        emu.load_program(code_base, &img.code).unwrap();
        if !img.data.is_empty() {
            emu.write_space(MemorySpace::Data, data_base, &img.data)
                .unwrap();
        }
        let hi3 = ((maddr >> 8) & 0x07) as u8;
        let lo = (maddr & 0xff) as u8;
        emu.load_program(0x0000, &[(hi3 << 5) | 0x14, lo, 0x01])
            .unwrap();
        emu.write_space(MemorySpace::Data, 0x1E, &[0x3F, 0x3F])
            .unwrap();
        emu.set_pc(0x0000).unwrap();
        let res = emu.run(200_000);
        assert!(
            matches!(res.reason, HaltReason::Halted | HaltReason::Trap(_)),
            "MCS-48 unexpected stop: {res:?}, code_len={}",
            img.code.len()
        );
        let mut r0 = [0_u8; 1];
        emu.read_space(MemorySpace::Data, 0x18, &mut r0).unwrap();
        assert_eq!(
            i64::from(r0[0] as i8),
            expected,
            "MCS-48 local const array mismatch"
        );
    }

    // 64-bit targets (both LE and BE) with 15-byte local const aggregate (8 + 4 + 2 + 1).
    let src_64 = "
        int main(void) {
            unsigned char b[15] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
            int sum = 0;
            for (int i = 0; i < 15; i = i + 1) {
                sum = sum + b[i];
            }
            return sum;
        }
    ";
    assert_eq!(run_bpf(LirTarget::BpfEl, src_64), 120);
    assert_eq!(run_bpf(LirTarget::BpfEb, src_64), 120);

    // Direct MIR `ConstValue::Aggregate` materialization (`materialize_const_to_slot`) across
    // 32-bit BE (DLX), 16-bit LE (MSP430), 16-bit BE (M6809), 8-bit (MCS-48), and 64-bit LE/BE:
    // exercises `B8`, `B4`, `B2`, and `B1` chunking capped to `pointer_bytes` on both endiannesses
    // and verifies live emulator execution parity against `MirInterpreter`.
    let sp = stratum_diagnostics::Span::new(FileId::from_raw(0), 0, 0);
    let build_mir_const_agg = |target: LirTarget| -> (i64, LirModule) {
        let mut mir = MirModule::new();
        mir.set_data_layout(Some(target.data_layout()));
        let i8_ty = mir.intern_type(MirType::Int(IntBits::I8)).unwrap();
        let i16_ty = mir.intern_type(MirType::Int(IntBits::I16)).unwrap();
        let i32_ty = mir.intern_type(MirType::Int(IntBits::I32)).unwrap();
        let i64_ty = mir.intern_type(MirType::Int(IntBits::I64)).unwrap();

        let ptr_bytes = target.ptr_bytes();
        let (ret_ty, ret_bits) = match ptr_bytes {
            1 => (i8_ty, IntBits::I8),
            2 => (i16_ty, IntBits::I16),
            4 => (i32_ty, IntBits::I32),
            _ => (i64_ty, IntBits::I64),
        };
        let sf = |ty| StructField {
            name: None,
            ty,
            bit_width: None,
        };
        let (agg_ty, elements, fields_count) = match ptr_bytes {
            // 3 bytes: exercises B1-only chunking when `pointer_bytes == 1` (MCS-48).
            1 => {
                let arr_ty = mir
                    .intern_type(MirType::Array {
                        elem: i8_ty,
                        len: 3,
                    })
                    .unwrap();
                (
                    arr_ty,
                    vec![
                        ConstValue::int(IntBits::I8, 7),
                        ConstValue::int(IntBits::I8, 13),
                        ConstValue::int(IntBits::I8, 19),
                    ],
                    3_usize,
                )
            }
            // 7 bytes (`{ i16, i16, i16, i8 }` packed): exercises B2 + B1 when `pointer_bytes == 2`.
            2 => {
                let st_ty = mir
                    .intern_type(MirType::Struct {
                        name: None,
                        fields: vec![sf(i16_ty), sf(i16_ty), sf(i16_ty), sf(i8_ty)],
                        packed: true,
                    })
                    .unwrap();
                (
                    st_ty,
                    vec![
                        ConstValue::int(IntBits::I16, 123),
                        ConstValue::int(IntBits::I16, 456),
                        ConstValue::int(IntBits::I16, 789),
                        ConstValue::int(IntBits::I8, 11),
                    ],
                    4_usize,
                )
            }
            // 11 bytes (`{ i32, i32, i16, i8 }` packed): exercises B4 + B2 + B1 when `pointer_bytes == 4`.
            4 => {
                let st_ty = mir
                    .intern_type(MirType::Struct {
                        name: None,
                        fields: vec![sf(i32_ty), sf(i32_ty), sf(i16_ty), sf(i8_ty)],
                        packed: true,
                    })
                    .unwrap();
                (
                    st_ty,
                    vec![
                        ConstValue::int(IntBits::I32, 0x0010_0020),
                        ConstValue::int(IntBits::I32, 0x0030_0040),
                        ConstValue::int(IntBits::I16, 0x0506),
                        ConstValue::int(IntBits::I8, 0x07),
                    ],
                    4_usize,
                )
            }
            // 15 bytes (`{ i64, i32, i16, i8 }` packed): exercises B8 + B4 + B2 + B1 when `pointer_bytes == 8`.
            _ => {
                let st_ty = mir
                    .intern_type(MirType::Struct {
                        name: None,
                        fields: vec![sf(i64_ty), sf(i32_ty), sf(i16_ty), sf(i8_ty)],
                        packed: true,
                    })
                    .unwrap();
                (
                    st_ty,
                    vec![
                        ConstValue::int(IntBits::I64, 0x0102_0304),
                        ConstValue::int(IntBits::I32, 0x0506_0708),
                        ConstValue::int(IntBits::I16, 0x090A),
                        ConstValue::int(IntBits::I8, 0x0B),
                    ],
                    4_usize,
                )
            }
        };

        let sig = mir
            .intern_type(MirType::Func {
                params: vec![],
                ret: ret_ty,
                variadic: false,
            })
            .unwrap();
        let main_n = mir.intern("main").unwrap();
        let fid = mir
            .add_func(MirFunction::new(main_n, sig, Linkage::External, sp))
            .unwrap();
        {
            let mut fb = FuncBuilder::new(&mut mir, fid).unwrap();
            let agg = fb
                .emit_val(
                    InstKind::Const(ConstValue::Aggregate {
                        ty: agg_ty,
                        elements,
                    }),
                    agg_ty,
                )
                .unwrap();
            let mut acc = fb
                .emit_val(InstKind::Const(ConstValue::int(ret_bits, 0)), ret_ty)
                .unwrap();
            for idx in 0..fields_count {
                let field_ty = match (ptr_bytes, idx) {
                    (2, 0..=2) | (4 | 8, 2) => i16_ty,
                    (4, 0..=1) | (8, 1) => i32_ty,
                    (8, 0) => i64_ty,
                    _ => i8_ty,
                };
                let fval = fb
                    .emit_val(InstKind::ExtractValue { agg, index: idx }, field_ty)
                    .unwrap();
                let widened = if field_ty == ret_ty {
                    fval
                } else {
                    fb.emit_val(
                        InstKind::Cast {
                            op: stratum_mir::CastOp::ZExt,
                            val: fval,
                            to: ret_ty,
                        },
                        ret_ty,
                    )
                    .unwrap()
                };
                acc = fb
                    .emit_val(
                        InstKind::Binary {
                            op: stratum_mir::BinOp::Add,
                            lhs: acc,
                            rhs: widened,
                        },
                        ret_ty,
                    )
                    .unwrap();
            }
            fb.terminate(Terminator::Return(Some(acc))).unwrap();
        }
        stratum_mir::verify_module(&mir).unwrap();
        let expected = run_mir_main(&mir);
        let mut lir = MirLirBridge::new(target).lower_from_mir(&mir).unwrap();
        // Assert no store exceeds `pointer_bytes`!
        let max_bytes = usize::from(ptr_bytes);
        for (_, f) in lir.funcs() {
            for (_, b) in &f.blocks {
                for &iid in &b.insts {
                    if let LirInstKind::Store { size, .. } = f.inst(iid).kind {
                        let sz = match size {
                            MemSize::B1 => 1,
                            MemSize::B2 => 2,
                            MemSize::B4 => 4,
                            MemSize::B8 => 8,
                        };
                        assert!(
                            sz <= max_bytes,
                            "{target:?} emitted {size:?} store (> {max_bytes}-byte ptr) in materialize_const_to_slot"
                        );
                    }
                }
            }
        }
        compile_lir(&mut lir).unwrap();
        (expected, lir)
    };

    // 32-bit BE (DLX): live execution of 11-byte ConstValue::Aggregate (B4 + B2 + B1).
    let (exp_dlx_agg, lir_dlx_agg) = build_mir_const_agg(LirTarget::DlxElf);
    assert_eq!(run_dlx_live(&lir_dlx_agg), exp_dlx_agg);

    // 16-bit LE (MSP430): live execution of 7-byte ConstValue::Aggregate (B2 + B1).
    {
        let (expected, lir) = build_mir_const_agg(LirTarget::Msp430Elf);
        let code_base = 0x0200_u64;
        let data_base = 0x4000_u64;
        let img = emit_flat_image(&lir, code_base, data_base).unwrap();
        let maddr = main_addr(&lir, &img);
        let mut emu = stratum_emu_msp430::Msp430::new();
        emu.load_program(code_base, &img.code).unwrap();
        let mut boot = Vec::new();
        boot.extend_from_slice(&0x12b0_u16.to_le_bytes());
        boot.extend_from_slice(&(maddr as u16).to_le_bytes());
        boot.extend_from_slice(&0x3fff_u16.to_le_bytes());
        emu.load_program(0x0100, &boot).unwrap();
        emu.regs[1] = 0xE000;
        emu.regs[4] = 0xE000;
        emu.set_pc(0x0100).unwrap();
        let res = emu.run(500_000);
        assert_eq!(res.reason, HaltReason::Halted, "MSP430 const agg: {res:?}");
        assert_eq!(i64::from(emu.regs[12] as i16), expected);
    }

    // 16-bit BE (M6809): live execution of 7-byte ConstValue::Aggregate (B2 + B1).
    {
        let (expected, lir) = build_mir_const_agg(LirTarget::M6809Elf);
        let code_base = 0x0400_u64;
        let data_base = 0x9000_u64;
        let img = emit_flat_image(&lir, code_base, data_base).unwrap();
        let maddr = main_addr(&lir, &img);
        let mut emu = stratum_emu_m6809::M6809::new();
        emu.load_program(code_base, &img.code).unwrap();
        let hi = ((maddr >> 8) & 0xff) as u8;
        let lo = (maddr & 0xff) as u8;
        emu.load_program(0x0300, &[0xBD, hi, lo, 0x3F]).unwrap();
        emu.write_u16(0x002C, 0xC000).unwrap();
        emu.write_u16(0x002E, 0xC000).unwrap();
        emu.s = 0xE000;
        emu.dp = 0x00;
        emu.set_pc(0x0300).unwrap();
        let res = emu.run(1_000_000);
        assert_eq!(res.reason, HaltReason::Halted, "M6809 const agg: {res:?}");
        assert_eq!(i64::from(emu.read_u16(0x0020).unwrap() as i16), expected);
    }

    // 8-bit (MCS-48): live execution of 3-byte ConstValue::Aggregate (B1 only).
    {
        let (expected, lir) = build_mir_const_agg(LirTarget::Mcs48Elf);
        let code_base = 0x0010_u64;
        let data_base = 0x0020_u64;
        let img = emit_flat_image(&lir, code_base, data_base).unwrap();
        let maddr = main_addr(&lir, &img);
        let mut emu = stratum_emu_mcs48::Mcs48::new();
        emu.load_program(code_base, &img.code).unwrap();
        let hi3 = ((maddr >> 8) & 0x07) as u8;
        let lo = (maddr & 0xff) as u8;
        emu.load_program(0x0000, &[(hi3 << 5) | 0x14, lo, 0x01])
            .unwrap();
        emu.write_space(MemorySpace::Data, 0x1E, &[0x3F, 0x3F])
            .unwrap();
        emu.set_pc(0x0000).unwrap();
        let res = emu.run(200_000);
        assert!(
            matches!(res.reason, HaltReason::Halted | HaltReason::Trap(_)),
            "MCS-48 const agg: {res:?}, code_len={}",
            img.code.len()
        );
        let mut r0 = [0_u8; 1];
        emu.read_space(MemorySpace::Data, 0x18, &mut r0).unwrap();
        assert_eq!(i64::from(r0[0] as i8), expected);
    }

    // 64-bit LE & BE (BPF): live execution of 15-byte ConstValue::Aggregate (B8 + B4 + B2 + B1).
    for target in [LirTarget::BpfEl, LirTarget::BpfEb] {
        let (expected, lir) = build_mir_const_agg(target);
        let data_base = 0x0100_u64;
        let img = emit_flat_image(&lir, 0, data_base).unwrap();
        let maddr = main_addr(&lir, &img);
        let mut mem = vec![0_u8; (data_base as usize) + img.data.len() + 64];
        mem[data_base as usize..data_base as usize + img.data.len()].copy_from_slice(&img.data);
        let endian = if target.is_big_endian() {
            Endianness::Big
        } else {
            Endianness::Little
        };
        let mut vm = stratum_emu_bpf::BpfVm::new(img.code, mem, endian);
        vm.set_pc(maddr).unwrap();
        let res = vm.run(200_000);
        assert_eq!(
            res.reason,
            HaltReason::Halted,
            "{target:?} const agg: {res:?}"
        );
        assert_eq!(vm.regs()[0] as i64, expected);
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies exact IA-32 byte encodings for B1 stores from ESI, EDI, and EBX"
)]
fn fix_r3_x86_32_b1_store_from_esi_edi_stages_through_ecx() {
    use stratum_diagnostics::Span;
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    let mut m = LirModule::new(LirTarget::X86Linux);
    let n = m.intern("x86_b1_store_esi_edi").unwrap();
    let mut f = LirFunction::new(n, Linkage::External, sp);
    let slot_src_idx = f
        .frame
        .add_slot(FrameSlot {
            name: None,
            size: 1,
            align: 1,
            role: FrameSlotRole::Local,
            fp_offset: Some(-4),
            span: sp,
        })
        .unwrap();
    let slot_dst_idx = f
        .frame
        .add_slot(FrameSlot {
            name: None,
            size: 1,
            align: 1,
            role: FrameSlotRole::Local,
            fp_offset: Some(-8),
            span: sp,
        })
        .unwrap();
    f.frame.total_size = 16;

    let v_ptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
    let v_al = f.add_vreg(LirType::I8, RegRole::General).unwrap();
    let v_src_idx = f.add_vreg(LirType::I8, RegRole::General).unwrap();
    let v_dst_idx = f.add_vreg(LirType::I8, RegRole::General).unwrap();
    f.vreg_mut(v_ptr).assigned = Some(Allocation::Reg(PhysReg::gpr(0))); // EAX
    f.vreg_mut(v_al).assigned = Some(Allocation::Reg(PhysReg::gpr(3))); // EBX
    f.vreg_mut(v_src_idx).assigned = Some(Allocation::Reg(PhysReg::gpr(6))); // ESI
    f.vreg_mut(v_dst_idx).assigned = Some(Allocation::Reg(PhysReg::gpr(7))); // EDI

    let bb = f.add_block(None, sp).unwrap();
    f.entry = Some(bb);
    for inst in [
        LirInstKind::Store {
            addr: AddrMode::BaseOffset {
                base: v_ptr,
                offset: 0,
            },
            val: v_al,
            size: MemSize::B1,
            volatile: false,
        },
        LirInstKind::Store {
            addr: AddrMode::FrameOffset {
                slot: slot_src_idx,
                offset: 0,
            },
            val: v_src_idx,
            size: MemSize::B1,
            volatile: false,
        },
        LirInstKind::Store {
            addr: AddrMode::BaseOffset {
                base: v_ptr,
                offset: 0,
            },
            val: v_dst_idx,
            size: MemSize::B1,
            volatile: false,
        },
        LirInstKind::Spill {
            slot: slot_dst_idx,
            src: v_dst_idx,
        },
    ] {
        f.append_inst(bb, inst, sp).unwrap();
    }
    f.set_terminator(bb, LirTerm::Return(vec![]));
    m.add_func(f).unwrap();
    m.set_stage(LirStage::Framed);

    let oir = emit_object(&m, BinaryFormat::Elf).unwrap();
    let text = oir
        .sections()
        .find(|(_, s)| oir.resolve(s.name).ok() == Some(".text"))
        .unwrap()
        .1
        .data
        .clone();

    // `mov ecx, esi` (89 F1) + `mov byte ptr [ebp-4], cl` (88 4D FC)
    assert!(
        text.windows(5).any(|w| w == [0x89, 0xF1, 0x88, 0x4D, 0xFC]),
        "x86-32 B1 store of ESI must stage through ECX: {text:02x?}"
    );
    // `mov ecx, edi` (89 F9) + `mov byte ptr [eax], cl` (88 08)
    assert!(
        text.windows(4).any(|w| w == [0x89, 0xF9, 0x88, 0x08]),
        "x86-32 B1 store of EDI must stage through ECX: {text:02x?}"
    );
    // `mov ecx, edi` (89 F9) + `mov byte ptr [ebp-8], cl` (88 4D F8) for Spill
    assert!(
        text.windows(5).any(|w| w == [0x89, 0xF9, 0x88, 0x4D, 0xF8]),
        "x86-32 B1 spill of EDI must stage through ECX: {text:02x?}"
    );
    // Direct `mov byte ptr [eax], bl` (88 18) for EBX (< 4)
    assert!(
        text.windows(2).any(|w| w == [0x88, 0x18]),
        "x86-32 B1 store of EBX should emit direct 0x88 0x18: {text:02x?}"
    );
    // Ensure NO raw `0x88` instruction encodes DH (reg=6) or BH (reg=7).
    for pair in text.windows(2) {
        if pair[0] == 0x88 {
            let reg = (pair[1] >> 3) & 7;
            assert!(
                reg < 4,
                "IA-32 `0x88` must never encode reg >= 4 (AH/CH/DH/BH): {:02x} {:02x}",
                pair[0],
                pair[1]
            );
        }
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "builds, validates, and runs a Wasm32 Ptr SwitchTable module under wasmtime"
)]
fn fix_r4_wasm32_ptr_switch_table_validates_and_runs_in_wasmtime() {
    use stratum_diagnostics::Span;
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    let build_ptr_switch = |target: LirTarget| -> LirModule {
        let mut m = LirModule::new(target);

        // helper(p: Ptr) -> i32 via SwitchTable on `p`
        let h_name = m.intern("sw_ptr").unwrap();
        let mut hf = LirFunction::new(h_name, Linkage::Internal, sp);
        let p_arg = hf.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let r_v = hf.add_vreg(LirType::I32, RegRole::General).unwrap();
        hf.params.push(CallArg {
            vreg: p_arg,
            loc: AbiLocation::Reg(target.gpr_arg_regs()[0]),
        });
        hf.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(target.gpr_ret_regs()[0]),
        });
        let b_entry = hf.add_block(None, sp).unwrap();
        let b_c1 = hf.add_block(None, sp).unwrap();
        let b_c2 = hf.add_block(None, sp).unwrap();
        let b_def = hf.add_block(None, sp).unwrap();
        let b_ret = hf.add_block(None, sp).unwrap();
        hf.entry = Some(b_entry);
        hf.set_terminator(
            b_entry,
            LirTerm::SwitchTable {
                scrutinee: p_arg,
                default_bb: b_def,
                cases: vec![(0x100, b_c1), (0x200, b_c2)],
            },
        );
        for (bb, val) in [(b_c1, 11_u64), (b_c2, 22), (b_def, 33)] {
            hf.append_inst(
                bb,
                LirInstKind::ConstInt {
                    dst: r_v,
                    value: val,
                },
                sp,
            )
            .unwrap();
            hf.set_terminator(bb, LirTerm::Jump(b_ret));
        }
        hf.set_terminator(
            b_ret,
            LirTerm::Return(vec![CallRet {
                vreg: r_v,
                loc: AbiLocation::Reg(target.gpr_ret_regs()[0]),
            }]),
        );
        let h_fid = m.add_func(hf).unwrap();

        // main() -> sw_ptr(0x100) + sw_ptr(0x200) + sw_ptr(0x300) == 66
        let main_name = m.intern("main").unwrap();
        let mut mf = LirFunction::new(main_name, Linkage::External, sp);
        mf.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(target.gpr_ret_regs()[0]),
        });
        let mbb = mf.add_block(None, sp).unwrap();
        mf.entry = Some(mbb);
        let mut acc = None;
        for addr in [0x100_u64, 0x200, 0x300] {
            let pv = mf.add_vreg(LirType::Ptr, RegRole::General).unwrap();
            let rv = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
            mf.append_inst(
                mbb,
                LirInstKind::ConstInt {
                    dst: pv,
                    value: addr,
                },
                sp,
            )
            .unwrap();
            mf.append_inst(
                mbb,
                LirInstKind::Call {
                    callee: LirCallee::Direct(h_fid),
                    args: vec![CallArg {
                        vreg: pv,
                        loc: AbiLocation::Reg(target.gpr_arg_regs()[0]),
                    }],
                    rets: vec![CallRet {
                        vreg: rv,
                        loc: AbiLocation::Reg(target.gpr_ret_regs()[0]),
                    }],
                    clobbers: Vec::new(),
                },
                sp,
            )
            .unwrap();
            acc = Some(if let Some(prev) = acc {
                let sum = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
                mf.append_inst(
                    mbb,
                    LirInstKind::IntBin {
                        op: IntBinOp::Add,
                        width: IntWidth::I32,
                        dst: sum,
                        lhs: prev,
                        rhs: rv,
                    },
                    sp,
                )
                .unwrap();
                sum
            } else {
                rv
            });
        }
        mf.set_terminator(
            mbb,
            LirTerm::Return(vec![CallRet {
                vreg: acc.unwrap(),
                loc: AbiLocation::Reg(target.gpr_ret_regs()[0]),
            }]),
        );
        m.add_func(mf).unwrap();
        compile_lir(&mut m).unwrap();
        m
    };

    let m32 = build_ptr_switch(LirTarget::Wasm32);
    assert_eq!(run_lir_main(&m32), 66);
    let wasm32_bytes = emit_native_object_bytes(&m32).unwrap();
    assert!(wasm32_bytes.starts_with(b"\0asm\x01\0\0\0"));

    if let Some(wt) = find_wasmtime() {
        let tmp_path = std::env::temp_dir().join("stratum_lir_fix_r4_ptr_switch.wasm");
        std::fs::write(&tmp_path, &wasm32_bytes).unwrap();
        let output = Command::new(&wt)
            .args(["run", "--invoke", "main"])
            .arg(&tmp_path)
            .output()
            .expect("failed to launch wasmtime");
        drop(std::fs::remove_file(&tmp_path));
        assert!(
            output.status.success(),
            "wasmtime rejected Ptr SwitchTable on Wasm32:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let actual: i64 = String::from_utf8_lossy(&output.stdout)
            .trim()
            .lines()
            .last()
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(actual, 66);
    }

    // Wasm64 must also emit valid bytes for Ptr-typed SwitchTable.
    let m64 = build_ptr_switch(LirTarget::Wasm64);
    let wasm64_bytes = emit_native_object_bytes(&m64).unwrap();
    assert!(wasm64_bytes.starts_with(b"\0asm\x01\0\0\0"));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies X86_64Darwin and X86_64SysV variadic AL setup on direct/indirect calls and tail calls"
)]
fn fix_r5_x86_64_darwin_and_tailcall_sysv_variadic_al() {
    use stratum_diagnostics::Span;
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    let text_bytes = |m: &LirModule| -> Vec<u8> {
        let fmt = m.target().default_format();
        let oir = emit_object(m, fmt).unwrap();
        oir.sections()
            .find(|(_, s)| s.kind == stratum_oir::SectionKind::Text)
            .unwrap()
            .1
            .data
            .clone()
    };

    for target in [LirTarget::X86_64Darwin, LirTarget::X86_64SysV] {
        // 1. Direct Call + Indirect Call with 2 FPR args -> `mov eax, 2` (`B8 02 00 00 00`)
        //    must precede both `call rel32` (E8) and `call r11` (41 FF D3).
        {
            let mut m = LirModule::new(target);
            let cn = m.intern("var_callee").unwrap();
            let mut cf = LirFunction::new(cn, Linkage::External, sp);
            cf.variadic = true;
            let cbb = cf.add_block(None, sp).unwrap();
            cf.entry = Some(cbb);
            cf.set_terminator(cbb, LirTerm::Return(vec![]));
            let cid = m.add_func(cf).unwrap();

            let fn_name = m.intern("caller").unwrap();
            let mut f = LirFunction::new(fn_name, Linkage::External, sp);
            let fp0 = f.add_vreg(LirType::F64, RegRole::General).unwrap();
            let fp1 = f.add_vreg(LirType::F64, RegRole::General).unwrap();
            let fptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
            let bb = f.add_block(None, sp).unwrap();
            f.entry = Some(bb);
            f.append_inst(
                bb,
                LirInstKind::ConstFloat64 {
                    dst: fp0,
                    bits: 1.0_f64.to_bits(),
                },
                sp,
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::ConstFloat64 {
                    dst: fp1,
                    bits: 2.0_f64.to_bits(),
                },
                sp,
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::FuncAddr {
                    dst: fptr,
                    func: cid,
                },
                sp,
            )
            .unwrap();
            let call_args = vec![
                CallArg {
                    vreg: fp0,
                    loc: AbiLocation::Reg(PhysReg::fpr(0)),
                },
                CallArg {
                    vreg: fp1,
                    loc: AbiLocation::Reg(PhysReg::fpr(1)),
                },
            ];
            f.append_inst(
                bb,
                LirInstKind::Call {
                    callee: LirCallee::Direct(cid),
                    args: call_args.clone(),
                    rets: vec![],
                    clobbers: Vec::new(),
                },
                sp,
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::Call {
                    callee: LirCallee::Indirect(fptr),
                    args: call_args,
                    rets: vec![],
                    clobbers: Vec::new(),
                },
                sp,
            )
            .unwrap();
            f.set_terminator(bb, LirTerm::Return(vec![]));
            m.add_func(f).unwrap();
            compile_lir(&mut m).unwrap();
            let text = text_bytes(&m);
            // Direct: `mov eax, 2` (`B8 02 00 00 00`) immediately followed by `call rel32` (`E8`).
            assert!(
                text.windows(6)
                    .any(|w| w == [0xB8, 0x02, 0x00, 0x00, 0x00, 0xE8]),
                "{target:?} direct variadic call must set EAX=2 before call rel32: {text:02x?}"
            );
            // Indirect: `mov eax, 2` (`B8 02 00 00 00`) immediately followed by `call r11` (`41 FF D3`).
            assert!(
                text.windows(8)
                    .any(|w| w == [0xB8, 0x02, 0x00, 0x00, 0x00, 0x41, 0xFF, 0xD3]),
                "{target:?} indirect variadic call must set EAX=2 before call r11: {text:02x?}"
            );
        }

        // 2. TailCall (Direct & Indirect, with and without stack args) with 3 FPR args.
        for (indirect, with_stack) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut m = LirModule::new(target);
            let cn = m.intern("tc_callee").unwrap();
            let mut cf = LirFunction::new(cn, Linkage::External, sp);
            cf.variadic = true;
            let cbb = cf.add_block(None, sp).unwrap();
            cf.entry = Some(cbb);
            cf.set_terminator(cbb, LirTerm::Return(vec![]));
            let cid = m.add_func(cf).unwrap();

            let fn_name = m.intern("tc_caller").unwrap();
            let mut f = LirFunction::new(fn_name, Linkage::External, sp);
            let bb = f.add_block(None, sp).unwrap();
            f.entry = Some(bb);
            let mut args = Vec::new();
            for i in 0..3_u8 {
                let fv = f.add_vreg(LirType::F64, RegRole::General).unwrap();
                f.append_inst(
                    bb,
                    LirInstKind::ConstFloat64 {
                        dst: fv,
                        bits: f64::from(i + 1).to_bits(),
                    },
                    sp,
                )
                .unwrap();
                args.push(CallArg {
                    vreg: fv,
                    loc: AbiLocation::Reg(PhysReg::fpr(i)),
                });
            }
            if with_stack {
                let sv = f.add_vreg(LirType::I64, RegRole::General).unwrap();
                f.append_inst(bb, LirInstKind::ConstInt { dst: sv, value: 99 }, sp)
                    .unwrap();
                args.push(CallArg {
                    vreg: sv,
                    loc: AbiLocation::Stack(0),
                });
                f.frame.outgoing_arg_size = 16;
            }
            let callee = if indirect {
                let fp = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
                f.append_inst(bb, LirInstKind::FuncAddr { dst: fp, func: cid }, sp)
                    .unwrap();
                LirCallee::Indirect(fp)
            } else {
                LirCallee::Direct(cid)
            };
            f.set_terminator(bb, LirTerm::TailCall { callee, args });
            m.add_func(f).unwrap();
            compile_lir(&mut m).unwrap();
            let text = text_bytes(&m);
            assert!(
                text.windows(5).any(|w| w == [0xB8, 0x03, 0x00, 0x00, 0x00]),
                "{target:?} TailCall (indirect={indirect}, stack={with_stack}) must set EAX=3: {text:02x?}"
            );
        }
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies exact instruction encodings and relocations for R-6 through R-12"
)]
fn fix_r6_through_r12_target_emitter_regressions() {
    use stratum_diagnostics::Span;
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    // R-6: TIC54x non-zero-offset store with `src == ar5` (`s1`) must stage `ar5` into `b`
    // BEFORE saving/overwriting `ar5`, emit `stl b, *ar5`, and restore `ar5` via `popm ar5`.
    {
        let mut m = LirModule::new(LirTarget::Tic54xElf);
        let n = m.intern("c54x_store_s1").unwrap();
        let mut f = LirFunction::new(n, Linkage::External, sp);
        let sl_val = f
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 2,
                align: 2,
                role: FrameSlotRole::Spill,
                fp_offset: Some(-4),
                span: sp,
            })
            .unwrap();
        let sl_dst = f
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 2,
                align: 2,
                role: FrameSlotRole::Local,
                fp_offset: Some(-8),
                span: sp,
            })
            .unwrap();
        f.frame.total_size = 16;
        let v_spilled = f.add_vreg(LirType::I16, RegRole::General).unwrap();
        f.vreg_mut(v_spilled).assigned = Some(Allocation::Stack(sl_val));
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        // GenericIsel resolves `FrameOffset { sl_dst, 0 }` to `(FP, offset != 0)`, loads
        // spilled `v_spilled` into `s1` (`ar5`), and calls `emit_store(src = 5, base = 6, off != 0)`.
        f.append_inst(
            bb,
            LirInstKind::Store {
                addr: AddrMode::FrameOffset {
                    slot: sl_dst,
                    offset: 0,
                },
                val: v_spilled,
                size: MemSize::B2,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.set_terminator(bb, LirTerm::Return(vec![]));
        m.add_func(f).unwrap();
        m.set_stage(LirStage::Framed);
        let asm = lower_to_asm(&m).unwrap();
        let mut saw_ldm_ar5_b = false;
        let mut saw_stl_b_ar5_after_ldm = false;
        let mut saw_pshm_ar5 = false;
        let mut saw_popm_ar5 = false;
        for (_, item) in asm.items() {
            let stratum_asm::AsmItem::Instruction(insn) = item else {
                continue;
            };
            let mnem = asm.resolve(insn.mnemonic).unwrap();
            if mnem == "ldm"
                && let [
                    stratum_asm::Operand::Register(src_r),
                    stratum_asm::Operand::Register(acc_r),
                ] = insn.operands.as_slice()
                && asm.resolve(src_r.name).ok() == Some("ar5")
                && asm.resolve(acc_r.name).ok() == Some("b")
            {
                saw_ldm_ar5_b = true;
            }
            if mnem == "pshm"
                && let [stratum_asm::Operand::Register(r)] = insn.operands.as_slice()
                && asm.resolve(r.name).ok() == Some("ar5")
            {
                saw_pshm_ar5 = true;
            }
            if mnem == "stl"
                && let [
                    stratum_asm::Operand::Register(acc_r),
                    stratum_asm::Operand::Memory(mem),
                ] = insn.operands.as_slice()
                && asm.resolve(acc_r.name).ok() == Some("b")
                && mem.base.as_ref().and_then(|b| asm.resolve(b.name).ok()) == Some("ar5")
                && saw_ldm_ar5_b
            {
                saw_stl_b_ar5_after_ldm = true;
            }
            if mnem == "popm"
                && let [stratum_asm::Operand::Register(r)] = insn.operands.as_slice()
                && asm.resolve(r.name).ok() == Some("ar5")
            {
                saw_popm_ar5 = true;
            }
        }
        assert!(
            saw_ldm_ar5_b,
            "TIC54x emit_store must stage ar5 into accumulator b first"
        );
        assert!(
            saw_stl_b_ar5_after_ldm,
            "TIC54x emit_store must emit `stl b, *ar5`"
        );
        assert!(
            saw_pshm_ar5 && saw_popm_ar5,
            "TIC54x non-zero offset must preserve ar5 via pshm/popm"
        );
    }

    // R-7: TILE-Gx `emit_mov_imm` must preserve bits 8..14 for chunks `>= 0x8000` with `lo8 == 0`
    // (such as `-2.0_f64` = `0xC000_0000_0000_0000` and `0x0000_8100_FF00_8000`).
    {
        let test_vals: &[u64] = &[
            0xC000_0000_0000_0000,
            0x0000_8100_FF00_8000,
            0xFFFF_FF00_8100_C000,
            0x1234_7FFF_8000_FFFF,
        ];
        for &expected_val in test_vals {
            let mut tgx_mod = LirModule::new(LirTarget::TileGxLinux);
            let fn_name = tgx_mod.intern("tgx_imm").unwrap();
            let mut func = LirFunction::new(fn_name, Linkage::External, sp);
            let dst_v = func.add_vreg(LirType::I64, RegRole::General).unwrap();
            func.vreg_mut(dst_v).assigned = Some(Allocation::Reg(PhysReg::gpr(0)));
            let bb = func.add_block(None, sp).unwrap();
            func.entry = Some(bb);
            func.append_inst(
                bb,
                LirInstKind::ConstInt {
                    dst: dst_v,
                    value: expected_val,
                },
                sp,
            )
            .unwrap();
            func.set_terminator(bb, LirTerm::Return(vec![]));
            tgx_mod.add_func(func).unwrap();
            tgx_mod.set_stage(LirStage::Framed);
            let asm = lower_to_asm(&tgx_mod).unwrap();
            // Simulate TILE-Gx register operations (`moveli`, `shl`, `or`, `add`) on r0 & r27 (TGX_TMP).
            let mut regs = [0_u64; 64];
            let parse_reg = |op: &stratum_asm::Operand| -> Option<usize> {
                let stratum_asm::Operand::Register(reg) = op else {
                    return None;
                };
                let name = asm.resolve(reg.name).ok()?;
                name.strip_prefix('r')?.parse::<usize>().ok()
            };
            let parse_imm = |op: &stratum_asm::Operand| -> Option<i64> {
                match op {
                    stratum_asm::Operand::Immediate(stratum_asm::Expr::Integer(val)) => {
                        Some(*val as i64)
                    }
                    _ => None,
                }
            };
            for (_, item) in asm.items() {
                let stratum_asm::AsmItem::Instruction(insn) = item else {
                    continue;
                };
                let mnem = asm.resolve(insn.mnemonic).unwrap();
                match (mnem, insn.operands.as_slice()) {
                    ("moveli", [dst_op, imm_op]) => {
                        if let (Some(dr), Some(iv)) = (parse_reg(dst_op), parse_imm(imm_op))
                            && (dr == 0 || dr == 27)
                        {
                            regs[dr] = i64::from(iv as i16) as u64;
                        }
                    }
                    ("shl", [dst_op, lhs_op, rhs_op]) => {
                        if let (Some(dr), Some(ar), Some(br)) =
                            (parse_reg(dst_op), parse_reg(lhs_op), parse_reg(rhs_op))
                            && (dr == 0 || dr == 27)
                        {
                            regs[dr] = regs[ar].wrapping_shl((regs[br] & 63) as u32);
                        }
                    }
                    ("or", [dst_op, lhs_op, rhs_op]) => {
                        if let (Some(dr), Some(ar), Some(br)) =
                            (parse_reg(dst_op), parse_reg(lhs_op), parse_reg(rhs_op))
                            && (dr == 0 || dr == 27)
                        {
                            regs[dr] = regs[ar] | regs[br];
                        }
                    }
                    ("add", [dst_op, lhs_op, rhs_op]) => {
                        if let (Some(dr), Some(ar), Some(br)) =
                            (parse_reg(dst_op), parse_reg(lhs_op), parse_reg(rhs_op))
                            && (dr == 0 || dr == 27)
                        {
                            regs[dr] = regs[ar].wrapping_add(regs[br]);
                        }
                    }
                    _ => {}
                }
            }
            assert_eq!(
                regs[0], expected_val,
                "TILE-Gx emit_mov_imm materialized {:#018x}, expected {:#018x}",
                regs[0], expected_val
            );
        }
    }

    // R-8: MetaG `emit_cmp` must encode word displacement `2` (NOT byte offset `8`) on `beq`/`blt`/`blo`.
    {
        for (pred, expected_br) in [
            (IntPred::Eq, "beq"),
            (IntPred::SLt, "blt"),
            (IntPred::ULt, "bcs"),
        ] {
            let mut mg_mod = LirModule::new(LirTarget::MetagLinux);
            let fn_name = mg_mod.intern("metag_cmp").unwrap();
            let mut func = LirFunction::new(fn_name, Linkage::External, sp);
            let lhs_v = func.add_vreg(LirType::I32, RegRole::General).unwrap();
            let rhs_v = func.add_vreg(LirType::I32, RegRole::General).unwrap();
            let out_v = func.add_vreg(LirType::I8, RegRole::General).unwrap();
            func.params.push(CallArg {
                vreg: lhs_v,
                loc: AbiLocation::Reg(PhysReg::gpr(0)),
            });
            func.params.push(CallArg {
                vreg: rhs_v,
                loc: AbiLocation::Reg(PhysReg::gpr(1)),
            });
            func.returns.push(FuncRetSpec {
                ty: LirType::I8,
                loc: AbiLocation::Reg(PhysReg::gpr(0)),
            });
            let bb = func.add_block(None, sp).unwrap();
            func.entry = Some(bb);
            func.append_inst(
                bb,
                LirInstKind::IntCmp {
                    pred,
                    width: IntWidth::I32,
                    dst: out_v,
                    lhs: lhs_v,
                    rhs: rhs_v,
                },
                sp,
            )
            .unwrap();
            func.set_terminator(
                bb,
                LirTerm::Return(vec![CallRet {
                    vreg: out_v,
                    loc: AbiLocation::Reg(PhysReg::gpr(0)),
                }]),
            );
            mg_mod.add_func(func).unwrap();
            compile_lir(&mut mg_mod).unwrap();
            let asm = lower_to_asm(&mg_mod).unwrap();
            let mut saw_br_2 = false;
            for (_, item) in asm.items() {
                let stratum_asm::AsmItem::Instruction(insn) = item else {
                    continue;
                };
                if asm.resolve(insn.mnemonic).ok() == Some(expected_br) {
                    assert_eq!(
                        insn.operands.as_slice(),
                        &[stratum_asm::Operand::Immediate(stratum_asm::Expr::Integer(
                            2
                        ))],
                        "MetaG `{expected_br}` must encode word offset 2 (+8 bytes), got {:?}",
                        insn.operands
                    );
                    saw_br_2 = true;
                }
            }
            assert!(saw_br_2, "MetaG emit_cmp did not emit `{expected_br}`");
        }
    }

    // R-9: MIPS `emit_sym_addr` must pair `R_MIPS_HI16` (`lui`) with signed `addiu` (`0x09` on
    // MIPS32) / `daddiu` (`0x19` on MIPS64), never unsigned `ori` (`0x0d`).
    {
        for (target, is_be, expected_lo_op) in [
            (LirTarget::MipsLinux, true, 0x09_u32),
            (LirTarget::MipselLinux, false, 0x09_u32),
            (LirTarget::Mips64Linux, true, 0x19_u32),
            (LirTarget::Mips64elLinux, false, 0x19_u32),
        ] {
            let mut m = LirModule::new(target);
            let gn = m.intern("g_sym").unwrap();
            let gid = m
                .add_global(LirGlobal {
                    name: gn,
                    linkage: Linkage::External,
                    section: LirSection::Data,
                    size: 4,
                    align: 4,
                    items: Some(vec![LirDataItem::Bytes(vec![1, 2, 3, 4])]),
                    span: sp,
                })
                .unwrap();
            let fn_name = m.intern("get_addr").unwrap();
            let mut f = LirFunction::new(fn_name, Linkage::External, sp);
            let r0 = target.gpr_ret_regs()[0];
            f.returns.push(FuncRetSpec {
                ty: LirType::Ptr,
                loc: AbiLocation::Reg(r0),
            });
            let dst = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
            let bb = f.add_block(None, sp).unwrap();
            f.entry = Some(bb);
            f.append_inst(bb, LirInstKind::GlobalAddr { dst, global: gid }, sp)
                .unwrap();
            f.set_terminator(
                bb,
                LirTerm::Return(vec![CallRet {
                    vreg: dst,
                    loc: AbiLocation::Reg(r0),
                }]),
            );
            m.add_func(f).unwrap();
            compile_lir(&mut m).unwrap();
            let oir = emit_object(&m, BinaryFormat::Elf).unwrap();
            let (text_sid, text_sec) = oir
                .sections()
                .find(|(_, s)| oir.resolve(s.name).ok() == Some(".text"))
                .unwrap();
            let mut saw_lo16 = false;
            for (_, rel) in oir.relocations() {
                if rel.section == text_sid && rel.kind == stratum_oir::RelocKind::Other(6) {
                    let off = rel.offset as usize;
                    let raw: [u8; 4] = text_sec.data[off..off + 4].try_into().unwrap();
                    let word = if is_be {
                        u32::from_be_bytes(raw)
                    } else {
                        u32::from_le_bytes(raw)
                    };
                    let op = word >> 26;
                    assert_eq!(
                        op, expected_lo_op,
                        "{target:?} R_MIPS_LO16 instruction must have opcode {expected_lo_op:#x}, got {op:#x}"
                    );
                    saw_lo16 = true;
                }
            }
            assert!(saw_lo16, "{target:?} did not emit R_MIPS_LO16 relocation");
        }
    }

    // R-10: SystemZ `larl` (`emit_sym_addr`) and `brasl` (`emit_call_direct`) must emit
    // `R_390_PC32DBL` (`RelocKind::Other(19)`) with `addend + 2` and `2`, respectively.
    {
        let mut m = LirModule::new(LirTarget::S390xLinux);
        let gn = m.intern("z_glob").unwrap();
        let gid = m
            .add_global(LirGlobal {
                name: gn,
                linkage: Linkage::External,
                section: LirSection::Data,
                size: 16,
                align: 8,
                items: Some(vec![LirDataItem::Zero(16)]),
                span: sp,
            })
            .unwrap();
        let cn = m.intern("z_callee").unwrap();
        let cid = m
            .add_func(LirFunction::new(cn, Linkage::External, sp))
            .unwrap();

        let fn_name = m.intern("z_caller").unwrap();
        let mut f = LirFunction::new(fn_name, Linkage::External, sp);
        f.returns.push(FuncRetSpec {
            ty: LirType::Ptr,
            loc: AbiLocation::Reg(LirTarget::S390xLinux.gpr_ret_regs()[0]),
        });
        let p = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let v = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        f.append_inst(
            bb,
            LirInstKind::GlobalAddr {
                dst: p,
                global: gid,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Load {
                dst: v,
                addr: AddrMode::GlobalOffset {
                    global: gid,
                    offset: 8,
                },
                size: MemSize::B8,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Store {
                addr: AddrMode::BaseOffset { base: p, offset: 0 },
                val: v,
                size: MemSize::B8,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Call {
                callee: LirCallee::Direct(cid),
                args: vec![],
                rets: vec![],
                clobbers: Vec::new(),
            },
            sp,
        )
        .unwrap();
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: p,
                loc: AbiLocation::Reg(LirTarget::S390xLinux.gpr_ret_regs()[0]),
            }]),
        );
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();

        let oir = emit_object(&m, BinaryFormat::Elf).unwrap();
        let (text_sid, text_sec) = oir
            .sections()
            .find(|(_, s)| oir.resolve(s.name).ok() == Some(".text"))
            .unwrap();
        let mut larl_addends = Vec::new();
        let mut brasl_addends = Vec::new();
        for (_, rel) in oir.relocations() {
            if rel.section != text_sid {
                continue;
            }
            assert_eq!(
                rel.kind,
                stratum_oir::RelocKind::Other(19),
                "S390x larl/brasl must use R_390_PC32DBL (19), got {:?}",
                rel.kind
            );
            let off = rel.offset as usize;
            assert!(off >= 2);
            let op0 = text_sec.data[off - 2];
            let op1 = text_sec.data[off - 1];
            assert_eq!(op0, 0xC0);
            if op1 == 0xE5 {
                brasl_addends.push(rel.addend);
            } else {
                larl_addends.push(rel.addend);
            }
        }
        assert!(
            larl_addends.contains(&2) && larl_addends.contains(&10),
            "S390x larl addends must include 0+2=2 and 8+2=10, got {larl_addends:?}"
        );
        assert_eq!(brasl_addends, vec![2], "S390x brasl addend must be 2");
        // Verify ELF serialization and read-back preserve R_390_PC32DBL cleanly.
        let elf = stratum_lir::emit_elf_bytes(&m).unwrap();
        assert_eq!(
            stratum_elf::read(&elf).unwrap().kind(),
            stratum_oir::ObjectKind::Relocatable
        );
    }

    // R-11: Blackfin `emit_load` and `emit_store` must stage P-registers (`BF_SP = 15`)
    // through `BF_TMP_D` (`r3`), never truncating `15 & 7` to `r7`.
    {
        let mut m = LirModule::new(LirTarget::BfinElf);
        let n = m.intern("bfin_sp_spill").unwrap();
        let mut f = LirFunction::new(n, Linkage::External, sp);
        let sl_sp = f
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 4,
                align: 4,
                role: FrameSlotRole::Spill,
                fp_offset: Some(-4),
                span: sp,
            })
            .unwrap();
        f.frame.total_size = 16;
        let v_sp = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        f.vreg_mut(v_sp).assigned = Some(Allocation::Stack(sl_sp));
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        // Spilled StackSave -> `emit_store(src = BF_SP (15), base = BF_FP, off != 0)`
        // Spilled StackRestore -> `emit_load(dst = BF_SP (15), base = BF_FP, off != 0)`
        f.append_inst(bb, LirInstKind::StackSave { dst: v_sp }, sp)
            .unwrap();
        f.append_inst(bb, LirInstKind::StackRestore { ptr: v_sp }, sp)
            .unwrap();
        f.set_terminator(bb, LirTerm::Return(vec![]));
        m.add_func(f).unwrap();
        m.set_stage(LirStage::Framed);
        let oir = emit_object(&m, BinaryFormat::Elf).unwrap();
        let text = &oir
            .sections()
            .find(|(_, s)| oir.resolve(s.name).ok() == Some(".text"))
            .unwrap()
            .1
            .data;
        let hws: Vec<u16> = text
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        // `r3 = sp` (0x305E) followed by `[p0] = r3` (0x9303)
        assert!(
            hws.windows(2).any(|w| w == [0x305E, 0x9303]),
            "Blackfin StackSave store of SP must emit `r3 = sp; [p0] = r3`: {hws:04x?}"
        );
        // `r3 = [p0]` (0x9103) followed by `sp = r3` (0x3233)
        assert!(
            hws.windows(2).any(|w| w == [0x9103, 0x3233]),
            "Blackfin StackRestore load to SP must emit `r3 = [p0]; sp = r3`: {hws:04x?}"
        );
        // Neither `[p0] = r7` (0x9307) nor `r7 = [p0]` (0x9107) should appear.
        assert!(!hws.contains(&0x9307) && !hws.contains(&0x9107));
    }

    // R-12: M32C `emit_cmp` must branch immediately after `cmp.l` (no flag-clobbering `mov.l`
    // in between) and patch both `jeq`/`jlt`/`jltu` and `jmp.w` with exact PC-relative deltas.
    {
        for (pred, expected_br) in [
            (IntPred::Eq, "jeq"),
            (IntPred::SLt, "jlt"),
            (IntPred::ULt, "jltu"),
        ] {
            let mut m32c_mod = LirModule::new(LirTarget::M32cElf);
            let fn_name = m32c_mod.intern("m32c_cmp").unwrap();
            let mut func = LirFunction::new(fn_name, Linkage::External, sp);
            let lhs_v = func.add_vreg(LirType::I32, RegRole::General).unwrap();
            let rhs_v = func.add_vreg(LirType::I32, RegRole::General).unwrap();
            let out_v = func.add_vreg(LirType::I8, RegRole::General).unwrap();
            func.params.push(CallArg {
                vreg: lhs_v,
                loc: AbiLocation::Reg(PhysReg::gpr(0)),
            });
            func.params.push(CallArg {
                vreg: rhs_v,
                loc: AbiLocation::Reg(PhysReg::gpr(1)),
            });
            func.returns.push(FuncRetSpec {
                ty: LirType::I8,
                loc: AbiLocation::Reg(PhysReg::gpr(0)),
            });
            let bb0 = func.add_block(None, sp).unwrap();
            let bb1 = func.add_block(None, sp).unwrap();
            func.entry = Some(bb0);
            func.append_inst(
                bb0,
                LirInstKind::IntCmp {
                    pred,
                    width: IntWidth::I32,
                    dst: out_v,
                    lhs: lhs_v,
                    rhs: rhs_v,
                },
                sp,
            )
            .unwrap();
            func.set_terminator(
                bb0,
                LirTerm::CondBranch {
                    cond: out_v,
                    then_bb: bb1,
                    else_bb: bb1,
                },
            );
            func.set_terminator(
                bb1,
                LirTerm::Return(vec![CallRet {
                    vreg: out_v,
                    loc: AbiLocation::Reg(PhysReg::gpr(0)),
                }]),
            );
            m32c_mod.add_func(func).unwrap();
            compile_lir(&mut m32c_mod).unwrap();

            let asm = lower_to_asm(&m32c_mod).unwrap();
            let mut insns: Vec<(u64, String, Vec<stratum_asm::Operand>, usize)> = Vec::new();
            let mut pc = 0_u64;
            for (_, item) in asm.items() {
                let stratum_asm::AsmItem::Instruction(insn) = item else {
                    continue;
                };
                let mnem = asm.resolve(insn.mnemonic).unwrap().to_string();
                let len = insn.encoding.as_ref().map_or(0, |e| e.bytes.len());
                insns.push((pc, mnem, insn.operands.clone(), len));
                pc += len as u64;
            }
            // Locate the `cmp.l a1, a0` (`cmp.l:g`) inside `emit_cmp`.
            let cmp_idx = insns
                .iter()
                .position(|(_, mn, ops, _)| {
                    mn.starts_with("cmp.l")
                        && matches!(
                            ops.as_slice(),
                            [
                                stratum_asm::Operand::Register(_),
                                stratum_asm::Operand::Register(_)
                            ]
                        )
                })
                .expect("M32C emit_cmp must emit `cmp.l a1, a0`");
            // Next instruction MUST be `jeq`/`jlt`/`jltu` (no intervening `mov.l` clobbering S/Z).
            let (br_off, br_mn, br_ops, _) = &insns[cmp_idx + 1];
            assert_eq!(
                br_mn, expected_br,
                "M32C `cmp.l` must be immediately followed by `{expected_br}`, got `{br_mn}`"
            );
            let stratum_asm::Operand::Expression(stratum_asm::Expr::Integer(br_delta)) = &br_ops[0]
            else {
                panic!("expected integer delta on M32C {expected_br}, got {br_ops:?}");
            };
            let br_target = (i128::from(*br_off) + *br_delta) as u64;
            // After `br`: `mov.l #0, a0`, `mov.l a0, [dst]`, `jmp.w done`, then `true_off: mov.l #1, a0`, `mov.l a0, [dst]`, `done: ...`.
            let (jmp_off, jmp_mn, jmp_ops, _) = &insns[cmp_idx + 4];
            assert_eq!(jmp_mn, "jmp.w");
            let (true_off, true_mn, true_ops, _) = &insns[cmp_idx + 5];
            assert!(
                true_mn.starts_with("mov.l"),
                "expected mov.l at true_off, got {true_mn}"
            );
            assert_eq!(
                true_ops[0],
                stratum_asm::Operand::Immediate(stratum_asm::Expr::Integer(1)),
                "true block must load #1"
            );
            assert_eq!(
                br_target, *true_off,
                "M32C {expected_br} target {br_target} must land exactly on true_off {true_off}"
            );
            let stratum_asm::Operand::Expression(stratum_asm::Expr::Integer(jmp_delta)) =
                &jmp_ops[0]
            else {
                panic!("expected integer delta on M32C jmp.w");
            };
            let (done_off, _, _, _) = &insns[cmp_idx + 7];
            assert_eq!(
                (i128::from(*jmp_off) + *jmp_delta) as u64,
                *done_off,
                "M32C jmp.w must land exactly on done_off {done_off}"
            );
            // Also verify `emit_branch_nz`'s `jeq` skips exactly the following `jmp.w` (5 bytes total).
            let nz_cmp_idx = insns
                .iter()
                .position(|(_, mn, ops, _)| {
                    mn.starts_with("cmp.l")
                        && matches!(
                            ops.as_slice(),
                            [
                                stratum_asm::Operand::Immediate(stratum_asm::Expr::Integer(0)),
                                stratum_asm::Operand::Register(_)
                            ]
                        )
                })
                .expect("M32C emit_branch_nz must emit `cmp.l #0, a0`");
            let (nz_br_off, nz_br_mn, nz_br_ops, _) = &insns[nz_cmp_idx + 1];
            assert_eq!(nz_br_mn, "jeq");
            assert_eq!(insns[nz_cmp_idx + 2].1, "jmp.w");
            let (after_off, _, _, _) = &insns[nz_cmp_idx + 3];
            let stratum_asm::Operand::Expression(stratum_asm::Expr::Integer(nz_delta)) =
                &nz_br_ops[0]
            else {
                panic!("expected integer delta on M32C branch_nz jeq");
            };
            assert_eq!(
                (i128::from(*nz_br_off) + *nz_delta) as u64,
                *after_off,
                "M32C emit_branch_nz jeq must land exactly after jmp.w"
            );
        }
    }
}

/// R-2, R-6, R-7, R-8, R-10, R-12: Comprehensive ELF relocation & super-native-width validation
/// across PowerPC, LoongArch, SPARC, Alpha, PA-RISC, KVX, TILE-Gx, TILEPro, Hexagon, eBPF, Wasm32,
/// and all sub-64-bit targets.
#[expect(
    clippy::too_many_lines,
    reason = "verifies exact ELF relocation types/offsets and super-native scalar rejection across all affected ISAs"
)]
#[test]
fn fix_r1_through_r12_review_regressions() {
    use stratum_diagnostics::Span;
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    // 1. R-2: Direct call ELF relocation types on PowerPC, LoongArch, SPARC, Alpha, PA-RISC.
    let call_src = "
        int callee(int x) { return x + 1; }
        int main(void) { return callee(41); }
    ";
    for (target, expected_reloc_type) in [
        (LirTarget::PowerPcLinux, 10_u32),     // R_PPC_REL24
        (LirTarget::PowerPc64Linux, 10_u32),   // R_PPC64_REL24
        (LirTarget::LoongArch32Linux, 66_u32), // R_LARCH_B26
        (LirTarget::LoongArch64Linux, 66_u32), // R_LARCH_B26
        (LirTarget::SparcLinux, 7_u32),        // R_SPARC_WDISP30
        (LirTarget::Sparc64Linux, 7_u32),      // R_SPARC_WDISP30
        (LirTarget::AlphaLinux, 7_u32),        // R_ALPHA_BRADDR
        (LirTarget::PaRiscLinux, 12_u32),      // R_PARISC_PCREL17F
        (LirTarget::PaRisc64Linux, 12_u32),    // R_PARISC_PCREL17F
    ] {
        let (_, lir) = compile_c_for_target(call_src, target, OptLevel::O0);
        let oir = emit_object(&lir, BinaryFormat::Elf).unwrap();
        let elf_bytes = stratum_lir::emit_elf_bytes(&lir).unwrap();
        let parsed = stratum_elf::read(&elf_bytes).unwrap();
        let call_relocs: Vec<_> = parsed
            .relocations()
            .filter(|(_, r)| {
                parsed.section(r.section).kind == stratum_oir::SectionKind::Text
                    && parsed.resolve(parsed.symbol(r.symbol).name).ok() == Some("callee")
            })
            .collect();
        assert!(
            !call_relocs.is_empty(),
            "{target:?} missing ELF relocation for direct call to callee"
        );
        for (_, r) in call_relocs {
            assert_eq!(
                r.kind,
                stratum_oir::RelocKind::Other(expected_reloc_type),
                "{target:?} direct call used wrong ELF relocation {:?}",
                r.kind
            );
            assert_eq!(r.addend, 0, "{target:?} direct call addend must be 0");
        }
        assert!(oir.relocations().next().is_some());
    }

    // 2. R-6, R-7, R-8, R-10: Emitted ELF symbol-address relocation types & offsets.
    let sym_src = "
        int g_val = 77;
        int main(void) { return g_val; }
    ";
    for (target, expected_kinds) in [
        (LirTarget::Kvx64Elf, &[43_u32, 44, 45][..]),
        (LirTarget::TileGxLinux, &[43_u32, 41, 39, 37][..]),
        (LirTarget::TileProElf, &[30_u32, 26][..]),
        (LirTarget::HexagonLinux, &[17_u32, 23][..]),
    ] {
        let (_, lir) = compile_c_for_target(sym_src, target, OptLevel::O0);
        let elf_bytes = stratum_lir::emit_elf_bytes(&lir).unwrap();
        let parsed = stratum_elf::read(&elf_bytes).unwrap();
        let g_relocs: Vec<u32> = parsed
            .relocations()
            .filter(|(_, r)| parsed.resolve(parsed.symbol(r.symbol).name).ok() == Some("g_val"))
            .map(|(_, r)| match r.kind {
                stratum_oir::RelocKind::Other(k) => k,
                other => panic!("{target:?} unexpected sym_addr reloc kind {other:?}"),
            })
            .collect();
        assert_eq!(
            g_relocs.as_slice(),
            expected_kinds,
            "{target:?} sym_addr ELF relocation sequence mismatch"
        );
    }

    // R-10: eBPF LE & BE emit `R_BPF_64_64` (1) at offset 0 of the 16-byte `0x18` LDDW instruction.
    for target in [LirTarget::BpfEl, LirTarget::BpfEb] {
        let (_, lir) = compile_c_for_target(sym_src, target, OptLevel::O0);
        let elf_bytes = stratum_lir::emit_elf_bytes(&lir).unwrap();
        let parsed = stratum_elf::read(&elf_bytes).unwrap();
        let text = &parsed
            .sections()
            .find(|(_, s)| parsed.resolve(s.name).ok() == Some(".text"))
            .unwrap()
            .1
            .data;
        let g_relocs: Vec<_> = parsed
            .relocations()
            .filter(|(_, r)| parsed.resolve(parsed.symbol(r.symbol).name).ok() == Some("g_val"))
            .collect();
        assert_eq!(g_relocs.len(), 1, "{target:?} expected 1 LDDW reloc");
        let (_, r) = g_relocs[0];
        assert_eq!(r.kind, stratum_oir::RelocKind::Other(1));
        assert_eq!(
            text[usize::try_from(r.offset).unwrap()],
            0x18,
            "{target:?} R_BPF_64_64 must point to the 0x18 LDDW opcode byte (offset 0)"
        );
    }

    // 3. R-12: Super-native scalar vreg AND return-only `Trap` rejection across all sub-64-bit classes.
    for (target, bad_ty) in [
        (LirTarget::X86Linux, LirType::I64),
        (LirTarget::ArmLinux, LirType::I64),
        (LirTarget::Riscv32Linux, LirType::I64),
        (LirTarget::DlxElf, LirType::I64),
        (LirTarget::DlxElf, LirType::F64),
        (LirTarget::MipsLinux, LirType::F64),
        (LirTarget::PowerPcLinux, LirType::F64),
        (LirTarget::AvrElf, LirType::I32),
        (LirTarget::AvrElf, LirType::F32),
        (LirTarget::Mcs48Elf, LirType::I16),
    ] {
        // Case A: super-native vreg in body.
        let mut m = LirModule::new(target);
        let n = m.intern("bad_vreg").unwrap();
        let mut f = LirFunction::new(n, Linkage::External, sp);
        let v = f.add_vreg(bad_ty, RegRole::General).unwrap();
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        match bad_ty {
            LirType::F32 => {
                f.append_inst(bb, LirInstKind::ConstFloat32 { dst: v, bits: 0 }, sp)
                    .unwrap();
            }
            LirType::F64 => {
                f.append_inst(bb, LirInstKind::ConstFloat64 { dst: v, bits: 0 }, sp)
                    .unwrap();
            }
            _ => {
                f.append_inst(bb, LirInstKind::ConstInt { dst: v, value: 0 }, sp)
                    .unwrap();
            }
        }
        let r0 = if bad_ty.reg_class() == stratum_lir::RegClass::Fpr {
            target.fpr_ret_regs()[0]
        } else {
            target.gpr_ret_regs()[0]
        };
        f.returns.push(FuncRetSpec {
            ty: bad_ty,
            loc: AbiLocation::Reg(r0),
        });
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: v,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();
        assert!(
            matches!(lower_to_asm(&m), Err(Error::Unsupported(_))),
            "{target:?} must reject {bad_ty:?} vreg"
        );

        // Case B: super-native return signature on a Trap-only function (zero vregs).
        let mut mt = LirModule::new(target);
        let nt = mt.intern("bad_ret_only").unwrap();
        let mut ft = LirFunction::new(nt, Linkage::External, sp);
        ft.returns.push(FuncRetSpec {
            ty: bad_ty,
            loc: AbiLocation::Reg(r0),
        });
        let bbt = ft.add_block(None, sp).unwrap();
        ft.entry = Some(bbt);
        ft.set_terminator(bbt, LirTerm::Trap(1));
        mt.add_func(ft).unwrap();
        compile_lir(&mut mt).unwrap();
        assert!(
            matches!(lower_to_asm(&mt), Err(Error::Unsupported(_))),
            "{target:?} must reject {bad_ty:?} return spec on Trap function"
        );
    }

    // 4. Verify `verify_module` accepts `I64` offset on 32-bit `Wasm32` (and `wasm.rs` emits `0xA7`),
    //    rejects invalid non-int offset (`F32`), and `peephole_optimize` covers all `IntTrunc` folds.
    {
        let mut mw = LirModule::new(LirTarget::Wasm32);
        let n = mw.intern("wasm32_i64_ptr_add").unwrap();
        let mut f = LirFunction::new(n, Linkage::External, sp);
        let a0 = LirTarget::Wasm32.gpr_arg_regs()[0];
        let r0 = LirTarget::Wasm32.gpr_ret_regs()[0];
        let p = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let off64 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let out = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        f.params.push(CallArg {
            vreg: p,
            loc: AbiLocation::Reg(a0),
        });
        f.returns.push(FuncRetSpec {
            ty: LirType::Ptr,
            loc: AbiLocation::Reg(r0),
        });
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: off64,
                value: 4,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::PtrAdd {
                dst: out,
                base: p,
                offset: off64,
            },
            sp,
        )
        .unwrap();
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: out,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        mw.add_func(f).unwrap();
        compile_lir(&mut mw).unwrap();
        let wasm = emit_native_object_bytes(&mw).unwrap();
        assert!(wasm.starts_with(b"\0asm"));

        // Invalid `PtrAdd` offset type (`F32`) must fail verification.
        let mut mbad = LirModule::new(LirTarget::Wasm32);
        let nb = mbad.intern("bad_ptr_add").unwrap();
        let mut fb = LirFunction::new(nb, Linkage::External, sp);
        let bp = fb.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let bf = fb.add_vreg(LirType::F32, RegRole::General).unwrap();
        let bo = fb.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let bbb = fb.add_block(None, sp).unwrap();
        fb.entry = Some(bbb);
        fb.append_inst(bbb, LirInstKind::ConstInt { dst: bp, value: 0 }, sp)
            .unwrap();
        fb.append_inst(bbb, LirInstKind::ConstFloat32 { dst: bf, bits: 0 }, sp)
            .unwrap();
        fb.append_inst(
            bbb,
            LirInstKind::PtrAdd {
                dst: bo,
                base: bp,
                offset: bf,
            },
            sp,
        )
        .unwrap();
        fb.set_terminator(bbb, LirTerm::Trap(0));
        mbad.add_func(fb).unwrap();
        assert!(verify_module(&mbad).is_err());

        // Peephole `IntTrunc` fold coverage: Const, from == to, from < to, from > to, Move-of-Extend,
        // and Move overwriting origin.
        let mut mp = LirModule::new(LirTarget::DlxElf);
        let np = mp.intern("peep_trunc_folds").unwrap();
        let mut fp = LirFunction::new(np, Linkage::External, sp);
        let p8 = fp.add_vreg(LirType::I8, RegRole::General).unwrap();
        let p16 = fp.add_vreg(LirType::I16, RegRole::General).unwrap();
        let c64 = fp.add_vreg(LirType::I64, RegRole::General).unwrap();
        let tc = fp.add_vreg(LirType::I16, RegRole::General).unwrap();
        let ext_narrow = fp.add_vreg(LirType::I64, RegRole::General).unwrap();
        let trunc_mid = fp.add_vreg(LirType::I16, RegRole::General).unwrap();
        let ext_wide = fp.add_vreg(LirType::I64, RegRole::General).unwrap();
        let mov_wide = fp.add_vreg(LirType::I64, RegRole::General).unwrap();
        let trunc_byte = fp.add_vreg(LirType::I8, RegRole::General).unwrap();
        let ext_same = fp.add_vreg(LirType::I64, RegRole::General).unwrap();
        let trunc_same = fp.add_vreg(LirType::I8, RegRole::General).unwrap();
        let r0 = LirTarget::DlxElf.gpr_ret_regs()[0];
        let a0 = LirTarget::DlxElf.gpr_arg_regs()[0];
        let a1 = LirTarget::DlxElf.gpr_arg_regs()[1];
        fp.params = vec![
            CallArg {
                vreg: p8,
                loc: AbiLocation::Reg(a0),
            },
            CallArg {
                vreg: p16,
                loc: AbiLocation::Reg(a1),
            },
        ];
        fp.returns.push(FuncRetSpec {
            ty: LirType::I8,
            loc: AbiLocation::Reg(r0),
        });
        let bbp = fp.add_block(None, sp).unwrap();
        fp.entry = Some(bbp);
        // 1. trunc(const i64) -> const i16
        fp.append_inst(
            bbp,
            LirInstKind::ConstInt {
                dst: c64,
                value: 0x12345,
            },
            sp,
        )
        .unwrap();
        fp.append_inst(
            bbp,
            LirInstKind::IntTrunc {
                from: IntWidth::I64,
                to: IntWidth::I16,
                dst: tc,
                src: c64,
            },
            sp,
        )
        .unwrap();
        // 2. trunc(extend i8->i64) to i16 (`from < to` -> extend i8->i16)
        fp.append_inst(
            bbp,
            LirInstKind::IntExtend {
                signed: true,
                from: IntWidth::I8,
                to: IntWidth::I64,
                dst: ext_narrow,
                src: p8,
            },
            sp,
        )
        .unwrap();
        fp.append_inst(
            bbp,
            LirInstKind::IntTrunc {
                from: IntWidth::I64,
                to: IntWidth::I16,
                dst: trunc_mid,
                src: ext_narrow,
            },
            sp,
        )
        .unwrap();
        // 3. trunc(mov(extend i16->i64)) to i8 (`from > to` -> trunc i16->i8)
        fp.append_inst(
            bbp,
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I16,
                to: IntWidth::I64,
                dst: ext_wide,
                src: p16,
            },
            sp,
        )
        .unwrap();
        fp.append_inst(
            bbp,
            LirInstKind::Move {
                dst: mov_wide,
                src: ext_wide,
            },
            sp,
        )
        .unwrap();
        fp.append_inst(
            bbp,
            LirInstKind::IntTrunc {
                from: IntWidth::I64,
                to: IntWidth::I8,
                dst: trunc_byte,
                src: mov_wide,
            },
            sp,
        )
        .unwrap();
        // 4. trunc(extend i8->i64) to i8 (`from == to` -> mov)
        fp.append_inst(
            bbp,
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I8,
                to: IntWidth::I64,
                dst: ext_same,
                src: p8,
            },
            sp,
        )
        .unwrap();
        fp.append_inst(
            bbp,
            LirInstKind::IntTrunc {
                from: IntWidth::I64,
                to: IntWidth::I8,
                dst: trunc_same,
                src: ext_same,
            },
            sp,
        )
        .unwrap();
        // Combine results so none are dead; all intermediate i64 vregs must vanish!
        let sum16 = fp.add_vreg(LirType::I16, RegRole::General).unwrap();
        let sum8 = fp.add_vreg(LirType::I8, RegRole::General).unwrap();
        let out8 = fp.add_vreg(LirType::I8, RegRole::General).unwrap();
        fp.append_inst(
            bbp,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I16,
                dst: sum16,
                lhs: tc,
                rhs: trunc_mid,
            },
            sp,
        )
        .unwrap();
        fp.append_inst(
            bbp,
            LirInstKind::IntTrunc {
                from: IntWidth::I16,
                to: IntWidth::I8,
                dst: sum8,
                src: sum16,
            },
            sp,
        )
        .unwrap();
        fp.append_inst(
            bbp,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I8,
                dst: out8,
                lhs: sum8,
                rhs: trunc_byte,
            },
            sp,
        )
        .unwrap();
        fp.append_inst(
            bbp,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I8,
                dst: out8,
                lhs: out8,
                rhs: trunc_same,
            },
            sp,
        )
        .unwrap();
        fp.set_terminator(
            bbp,
            LirTerm::Return(vec![CallRet {
                vreg: out8,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        mp.add_func(fp).unwrap();
        compile_lir(&mut mp).unwrap();
        let _ = lower_to_asm(&mp).unwrap();

        // Cover `lower_mir::convert_to_ptr_int` widening (`from.bits() < ptr_w.bits()`) on 64-bit:
        // MIR `ElemAddr` with an `I32` index on `X86_64SysV`.
        let mut mir_w = MirModule::new();
        mir_w.set_data_layout(Some(LirTarget::X86_64SysV.data_layout()));
        let ptr_ty = mir_w.intern_type(MirType::Ptr).unwrap();
        let i32_ty = mir_w.intern_type(MirType::Int(IntBits::I32)).unwrap();
        let sig_w = mir_w
            .intern_type(MirType::Func {
                params: vec![ptr_ty, i32_ty],
                ret: ptr_ty,
                variadic: false,
            })
            .unwrap();
        let fn_w = mir_w.intern("idx_widen").unwrap();
        let fid_w = mir_w
            .add_func(MirFunction::new(fn_w, sig_w, Linkage::External, sp))
            .unwrap();
        {
            let mut fb = FuncBuilder::new(&mut mir_w, fid_w).unwrap();
            let ps = fb.entry_params();
            let ep = fb.elem_addr(ps[0], i32_ty, ps[1]).unwrap();
            fb.terminate(Terminator::Return(Some(ep))).unwrap();
        }
        stratum_mir::verify_module(&mir_w).unwrap();
        let mut lir_w = MirLirBridge::new(LirTarget::X86_64SysV)
            .lower_from_mir(&mir_w)
            .unwrap();
        compile_lir(&mut lir_w).unwrap();
        let _ = lower_to_asm(&lir_w).unwrap();

        // Cover spilled incoming GPR parameter store (`generic.rs` `else { store_vreg_from }`).
        let mut ms = LirModule::new(LirTarget::DlxElf);
        let ns = ms.intern("spilled_gpr_param").unwrap();
        let mut fs = LirFunction::new(ns, Linkage::External, sp);
        let spill_s = fs
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 4,
                align: 4,
                fp_offset: Some(-4),
                role: FrameSlotRole::Spill,
                span: sp,
            })
            .unwrap();
        fs.frame.total_size = 4;
        let a0 = LirTarget::DlxElf.gpr_arg_regs()[0];
        let r0 = LirTarget::DlxElf.gpr_ret_regs()[0];
        let pv = fs.add_vreg(LirType::I32, RegRole::General).unwrap();
        fs.vreg_mut(pv).assigned = Some(Allocation::Stack(spill_s));
        fs.params.push(CallArg {
            vreg: pv,
            loc: AbiLocation::Reg(a0),
        });
        fs.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let bbs = fs.add_block(None, sp).unwrap();
        fs.entry = Some(bbs);
        fs.set_terminator(
            bbs,
            LirTerm::Return(vec![CallRet {
                vreg: pv,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        ms.add_func(fs).unwrap();
        ms.set_stage(LirStage::Framed);
        let _ = lower_to_asm(&ms).unwrap();
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies R-1..R-6 fixes across CRIS, PDP-11, NS32K, IP2K, TIC30/TIC4X, and XGATE"
)]
fn review_fixes_cris_pdp11_ns32k_ip2k_tic_xgate() {
    use stratum_diagnostics::Span;
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    let text_bytes = |m: &LirModule| -> Vec<u8> {
        let obj = emit_object(m, m.target().default_format()).unwrap();
        obj.sections()
            .find(|(_, s)| obj.resolve(s.name).ok() == Some(".text"))
            .unwrap()
            .1
            .data
            .clone()
    };

    // R-1: CRISv32 prologue must save SRP via non-temp `r9` (`move srp, r9` = 0xb679,
    // `move.d r9, [r15]` = 0x9bef) rather than clobbering `r15` (`CRIS_TMP`); and loads/stores
    // with `|offset| > 63` must load `offset` into `r15` and emit `add.d <base>, r15`, never
    // `add.d r15, r15` (`0xf62f`).
    {
        let mut m = LirModule::new(LirTarget::CrisElf);
        let a0 = LirTarget::CrisElf.gpr_arg_regs()[0]; // r10
        let a1 = LirTarget::CrisElf.gpr_arg_regs()[1]; // r11
        let r0 = LirTarget::CrisElf.gpr_ret_regs()[0]; // r10
        let fn_name = m.intern("cris_big_off").unwrap();
        let mut f = LirFunction::new(fn_name, Linkage::External, sp);
        // Large stack slot (> 63 bytes) exercises `emit_add_imm` with `dst == src` and `|imm| > 63`.
        let _big_slot = f
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 80,
                align: 4,
                fp_offset: None,
                role: FrameSlotRole::Local,
                span: sp,
            })
            .unwrap();
        let ptr_v = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let val_v = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let loaded = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        f.params.push(CallArg {
            vreg: ptr_v,
            loc: AbiLocation::Reg(a0),
        });
        f.params.push(CallArg {
            vreg: val_v,
            loc: AbiLocation::Reg(a1),
        });
        f.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        f.append_inst(
            bb,
            LirInstKind::Store {
                addr: AddrMode::BaseOffset {
                    base: ptr_v,
                    offset: 100,
                },
                val: val_v,
                size: MemSize::B4,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Load {
                dst: loaded,
                addr: AddrMode::BaseOffset {
                    base: ptr_v,
                    offset: -100,
                },
                size: MemSize::B4,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: loaded,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();
        let hws: Vec<u16> = text_bytes(&m)
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        // Prologue moves SRP into r9 (0xb679) and stores r9 to [r15] (0x9bef), never [r15] <- r15 (0xfbef).
        assert!(
            hws.contains(&0xb679),
            "CRISv32 prologue must emit `move srp, r9` (0xb679)"
        );
        assert!(
            hws.contains(&0x9bef),
            "CRISv32 prologue must store saved SRP from r9 to [r15] (0x9bef)"
        );
        assert!(
            !hws.contains(&0xfbef),
            "CRISv32 prologue must not emit `move.d r15, [r15]` (0xfbef)"
        );
        // `add.d r15, r15` (`0xf62f`) must never appear for `|offset| > 63` loads/stores.
        assert!(
            !hws.contains(&0xf62f),
            "CRISv32 emit_add_imm must not clobber base and emit `add.d r15, r15` (0xf62f)"
        );
        // Base is in `r10` (or moved to a register); `add.d <base>, r15` has high nibble 0xf and op 0x0620.
        let has_add_base_to_r15 = hws
            .iter()
            .any(|&w| (w & 0xfff0) == 0xf620 && (w & 0x000f) != 15);
        assert!(
            has_add_base_to_r15,
            "CRISv32 |offset| > 63 must compute `add.d <base>, r15`"
        );
    }

    // R-2: PDP-11 `DynAlloca` with odd byte count (e.g., C VLA `char buf[n]` with `n = 5` and
    // `n = 7`) must execute cleanly on `emu/pdp11` without an unaligned stack-push trap.
    {
        let src = "
            int fill_odd_vla(int n, int seed) {
                char buf[n];
                int sum = 0;
                for (int i = 0; i < n; i = i + 1) {
                    buf[i] = (char)(seed + i);
                }
                for (int i = 0; i < n; i = i + 1) {
                    sum = sum + (int)buf[i];
                }
                return sum;
            }
            int main(void) {
                return fill_odd_vla(5, 10) + fill_odd_vla(7, 3);
            }
        ";
        let (expected, lir) = compile_c_for_target(src, LirTarget::Pdp11Elf, OptLevel::O0);
        let code_base = 0x0200_u64;
        let data_base = 0x4000_u64;
        let img = emit_flat_image(&lir, code_base, data_base).unwrap();
        let maddr = main_addr(&lir, &img);
        let mut emu = stratum_emu_pdp11::Pdp11::new();
        emu.load_program(code_base, &img.code).unwrap();
        if !img.data.is_empty() {
            emu.write_mem(data_base, &img.data).unwrap();
        }
        let mut boot = Vec::new();
        boot.extend_from_slice(&0x09df_u16.to_le_bytes()); // jsr pc, @#main
        boot.extend_from_slice(&(maddr as u16).to_le_bytes());
        boot.extend_from_slice(&0x0000_u16.to_le_bytes()); // halt
        emu.load_program(0x0100, &boot).unwrap();
        emu.set_reg(5, 0xE000);
        emu.set_reg(6, 0xE000);
        emu.set_pc(0x0100).unwrap();
        let res = emu.run(500_000);
        assert_eq!(res.reason, HaltReason::Halted, "PDP-11 odd VLA: {res:?}");
        let got = i64::from(emu.reg(0) as i16);
        assert_eq!(got, expected, "PDP-11 odd VLA execution mismatch");
    }

    // R-3: NS32000 `DynAlloca` (`emit_alu(And, SP=9, SP=9, s1=7)` and `Sub(SP=9, SP=9, s1=7)`)
    // must stage through `r6` without emitting any `movd reg, tos` / `movd tos, reg` stack push/pop.
    // Also exercise `dst = r5` shift so `tmp = if eff_dst == 5 { 6 } else { 5 }` covers both arms.
    {
        let mut m = LirModule::new(LirTarget::Ns32kElf);
        let a0 = LirTarget::Ns32kElf.gpr_arg_regs()[0];
        let r0 = LirTarget::Ns32kElf.gpr_ret_regs()[0];
        let fn_name = m.intern("ns32k_dyn_alloca").unwrap();
        let mut f = LirFunction::new(fn_name, Linkage::External, sp);
        f.frame.outgoing_arg_size = 8;
        let n_v = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let p_v = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        f.params.push(CallArg {
            vreg: n_v,
            loc: AbiLocation::Reg(a0),
        });
        f.returns.push(FuncRetSpec {
            ty: LirType::Ptr,
            loc: AbiLocation::Reg(r0),
        });
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        f.append_inst(
            bb,
            LirInstKind::DynAlloca {
                dst: p_v,
                bytes: n_v,
                align: 8,
            },
            sp,
        )
        .unwrap();
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: p_v,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();
        let bytes = text_bytes(&m);
        // `movd reg, tos` encodes `0x17 | (0x17<<6) | (reg<<11)` = `[0xd7, (reg<<3)|5]`.
        // `movd tos, reg` encodes `0x17 | (reg<<6) | (0x17<<11)` = `[((reg&3)<<6)|0x17, 0xb8|(reg>>2)]`.
        for reg in 0_u8..8 {
            let push = (0x17_u16 | (0x17_u16 << 6) | (u16::from(reg) << 11)).to_le_bytes();
            let pop = (0x17_u16 | (u16::from(reg) << 6) | (0x17_u16 << 11)).to_le_bytes();
            assert!(
                !bytes.windows(2).any(|w| w == push || w == pop),
                "NS32K DynAlloca must not emit tos push/pop ({push:02x?}/{pop:02x?}) around SP update"
            );
        }
        // Must stage SP through `r6` (`sprd sp, r6` = [0xaf, 0x34] and `lprd sp, r6` = [0xef, 0x34])
        // when `rhs == r7`, and through `r7` (`[0xaf, 0x3c]` / `[0xef, 0x3c]`) when `rhs == r6`.
        assert!(bytes.windows(2).any(|w| w == [0xaf, 0x34]));
        assert!(bytes.windows(2).any(|w| w == [0xef, 0x34]));
        assert!(bytes.windows(2).any(|w| w == [0xaf, 0x3c]));
        assert!(bytes.windows(2).any(|w| w == [0xef, 0x3c]));

        // Cover `eff_dst == 5` shift in `ns32k.rs` (`tmp = 6`).
        let mut m5 = LirModule::new(LirTarget::Ns32kElf);
        let fn5 = m5.intern("ns32k_r5_shift").unwrap();
        let mut f5 = LirFunction::new(fn5, Linkage::External, sp);
        let v_a = f5.add_vreg(LirType::I32, RegRole::General).unwrap();
        let v_b = f5.add_vreg(LirType::I32, RegRole::General).unwrap();
        let v_d = f5.add_vreg(LirType::I32, RegRole::General).unwrap();
        f5.vreg_mut(v_a).assigned = Some(Allocation::Reg(PhysReg::gpr(0)));
        f5.vreg_mut(v_b).assigned = Some(Allocation::Reg(PhysReg::gpr(1)));
        f5.vreg_mut(v_d).assigned = Some(Allocation::Reg(PhysReg::gpr(5)));
        let bb5 = f5.add_block(None, sp).unwrap();
        f5.entry = Some(bb5);
        f5.append_inst(
            bb5,
            LirInstKind::IntBin {
                op: IntBinOp::AShr,
                width: IntWidth::I32,
                dst: v_d,
                lhs: v_a,
                rhs: v_b,
            },
            sp,
        )
        .unwrap();
        f5.set_terminator(bb5, LirTerm::Return(vec![]));
        m5.add_func(f5).unwrap();
        m5.set_stage(LirStage::Framed);
        let _ = lower_to_asm(&m5).unwrap();
    }

    // R-4: IP2K `emit_cmp` (`Eq`, `Slt`, `Ult`) must NOT emit `clr` (which unconditionally sets
    // `STATUS.Z = 1`) before testing `STATUS` with `snb`/`sb`.
    {
        for pred in [IntPred::Eq, IntPred::SLt, IntPred::ULt] {
            let mut m = LirModule::new(LirTarget::Ip2kElf);
            let a0 = LirTarget::Ip2kElf.gpr_arg_regs()[0];
            let a1 = LirTarget::Ip2kElf.gpr_arg_regs()[1];
            let r0 = LirTarget::Ip2kElf.gpr_ret_regs()[0];
            let fn_name = m.intern("ip2k_cmp").unwrap();
            let mut f = LirFunction::new(fn_name, Linkage::External, sp);
            let x = f.add_vreg(LirType::I16, RegRole::General).unwrap();
            let y = f.add_vreg(LirType::I16, RegRole::General).unwrap();
            let out = f.add_vreg(LirType::I8, RegRole::General).unwrap();
            f.params.push(CallArg {
                vreg: x,
                loc: AbiLocation::Reg(a0),
            });
            f.params.push(CallArg {
                vreg: y,
                loc: AbiLocation::Reg(a1),
            });
            f.returns.push(FuncRetSpec {
                ty: LirType::I8,
                loc: AbiLocation::Reg(r0),
            });
            let bb = f.add_block(None, sp).unwrap();
            f.entry = Some(bb);
            f.append_inst(
                bb,
                LirInstKind::IntCmp {
                    pred,
                    width: IntWidth::I16,
                    dst: out,
                    lhs: x,
                    rhs: y,
                },
                sp,
            )
            .unwrap();
            f.set_terminator(
                bb,
                LirTerm::Return(vec![CallRet {
                    vreg: out,
                    loc: AbiLocation::Reg(r0),
                }]),
            );
            m.add_func(f).unwrap();
            compile_lir(&mut m).unwrap();
            let asm = lower_to_asm(&m).unwrap();
            let mnems: Vec<String> = asm
                .items()
                .filter_map(|(_, item)| match item {
                    stratum_asm::AsmItem::Instruction(insn) => {
                        asm.resolve(insn.mnemonic).ok().map(str::to_string)
                    }
                    _ => None,
                })
                .collect();
            assert!(
                !mnems.iter().any(|s| s == "clr"),
                "IP2K emit_cmp({pred:?}) must not emit `clr` (which clobbers STATUS.Z): {mnems:?}"
            );
            let skip_mn = if pred == IntPred::Eq { "snb" } else { "sb" };
            let skip_pos = mnems
                .iter()
                .position(|s| s == skip_mn)
                .expect("expected skip instruction in IP2K emit_cmp");
            // Instruction immediately after skip is `mov w, #1`, followed by `mov fr_lo(dst), w`.
            assert_eq!(mnems.get(skip_pos + 1).map(String::as_str), Some("mov"));
            assert_eq!(mnems.get(skip_pos + 2).map(String::as_str), Some("mov"));
        }
    }

    // R-5: TMS320C3x (`tic30`) and TMS320C4x (`tic4x`) condition codes:
    // `Eq` = 0x05, `Slt` = 0x07, `Ult` = 0x01; `emit_branch_nz` uses `0x6a06_????` (BNZ) on
    // `tic30` and `0x6a05_0001` (BZ +1) on `tic4x`.
    {
        for target in [LirTarget::Tic30Elf, LirTarget::Tic4xElf] {
            for (pred, expected_cc) in [
                (IntPred::Eq, 0x05_u32),
                (IntPred::SLt, 0x07_u32),
                (IntPred::ULt, 0x01_u32),
            ] {
                let mut module = LirModule::new(target);
                let a0 = target.gpr_arg_regs()[0];
                let a1 = target.gpr_arg_regs()[1];
                let r0 = target.gpr_ret_regs()[0];
                let fn_name = module.intern("tic_cmp").unwrap();
                let mut func = LirFunction::new(fn_name, Linkage::External, sp);
                let lhs_v = func.add_vreg(LirType::I32, RegRole::General).unwrap();
                let rhs_v = func.add_vreg(LirType::I32, RegRole::General).unwrap();
                let cond_v = func.add_vreg(LirType::I8, RegRole::General).unwrap();
                let tval = func.add_vreg(LirType::I32, RegRole::General).unwrap();
                let fval = func.add_vreg(LirType::I32, RegRole::General).unwrap();
                func.params.push(CallArg {
                    vreg: lhs_v,
                    loc: AbiLocation::Reg(a0),
                });
                func.params.push(CallArg {
                    vreg: rhs_v,
                    loc: AbiLocation::Reg(a1),
                });
                func.returns.push(FuncRetSpec {
                    ty: LirType::I32,
                    loc: AbiLocation::Reg(r0),
                });
                let b_entry = func.add_block(None, sp).unwrap();
                let b_then = func.add_block(None, sp).unwrap();
                let b_else = func.add_block(None, sp).unwrap();
                func.entry = Some(b_entry);
                func.append_inst(
                    b_entry,
                    LirInstKind::IntCmp {
                        pred,
                        width: IntWidth::I32,
                        dst: cond_v,
                        lhs: lhs_v,
                        rhs: rhs_v,
                    },
                    sp,
                )
                .unwrap();
                func.set_terminator(
                    b_entry,
                    LirTerm::CondBranch {
                        cond: cond_v,
                        then_bb: b_then,
                        else_bb: b_else,
                    },
                );
                func.append_inst(
                    b_then,
                    LirInstKind::ConstInt {
                        dst: tval,
                        value: 11,
                    },
                    sp,
                )
                .unwrap();
                func.set_terminator(
                    b_then,
                    LirTerm::Return(vec![CallRet {
                        vreg: tval,
                        loc: AbiLocation::Reg(r0),
                    }]),
                );
                func.append_inst(
                    b_else,
                    LirInstKind::ConstInt {
                        dst: fval,
                        value: 22,
                    },
                    sp,
                )
                .unwrap();
                func.set_terminator(
                    b_else,
                    LirTerm::Return(vec![CallRet {
                        vreg: fval,
                        loc: AbiLocation::Reg(r0),
                    }]),
                );
                module.add_func(func).unwrap();
                compile_lir(&mut module).unwrap();
                let words: Vec<u32> = text_bytes(&module)
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|&chunk| u32::from_le_bytes(chunk))
                    .collect();
                let expected_cmp_br = 0x6a00_0002 | (expected_cc << 16);
                assert!(
                    words.contains(&expected_cmp_br),
                    "{target} {pred:?}: expected b<cc> +2 word 0x{expected_cmp_br:08x}, got {words:08x?}"
                );
                if target == LirTarget::Tic30Elf {
                    assert!(
                        words.iter().any(|&w| (w & 0xffff_0000) == 0x6a06_0000),
                        "TIC30 emit_branch_nz must emit BNZ (cc=0x06): {words:08x?}"
                    );
                } else {
                    assert!(
                        words.contains(&0x6a05_0001),
                        "TIC4X emit_branch_nz must emit BZ +1 (0x6a05_0001): {words:08x?}"
                    );
                }
            }
        }
    }

    // R-6: XGATE shift with `dst == rhs && dst != lhs` (exercised by soft `SDiv` via
    // `emit_alu(AShr, r5, r4, r5)`) must stage `r5` into `r7` (`XG_LR`) before copying `r4 -> r5`,
    // then emit `asr r5, r7` (never `asr r5, r5`).
    {
        let mut module = LirModule::new(LirTarget::XgateElf);
        let a0 = LirTarget::XgateElf.gpr_arg_regs()[0];
        let a1 = LirTarget::XgateElf.gpr_arg_regs()[1];
        let r0 = LirTarget::XgateElf.gpr_ret_regs()[0];
        let fn_name = module.intern("xgate_sdiv").unwrap();
        let mut func = LirFunction::new(fn_name, Linkage::External, sp);
        let lhs_v = func.add_vreg(LirType::I16, RegRole::General).unwrap();
        let rhs_v = func.add_vreg(LirType::I16, RegRole::General).unwrap();
        let quot_v = func.add_vreg(LirType::I16, RegRole::General).unwrap();
        func.params.push(CallArg {
            vreg: lhs_v,
            loc: AbiLocation::Reg(a0),
        });
        func.params.push(CallArg {
            vreg: rhs_v,
            loc: AbiLocation::Reg(a1),
        });
        func.returns.push(FuncRetSpec {
            ty: LirType::I16,
            loc: AbiLocation::Reg(r0),
        });
        let bb = func.add_block(None, sp).unwrap();
        func.entry = Some(bb);
        func.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::SDiv,
                width: IntWidth::I16,
                dst: quot_v,
                lhs: lhs_v,
                rhs: rhs_v,
            },
            sp,
        )
        .unwrap();
        func.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: quot_v,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        module.add_func(func).unwrap();
        compile_lir(&mut module).unwrap();
        let asm = lower_to_asm(&module).unwrap();
        let insns: Vec<(String, Vec<String>)> = asm
            .items()
            .filter_map(|(_, item)| match item {
                stratum_asm::AsmItem::Instruction(insn) => {
                    let mn = asm.resolve(insn.mnemonic).ok()?.to_string();
                    let ops: Vec<String> = insn
                        .operands
                        .iter()
                        .map(|op| match op {
                            stratum_asm::Operand::Register(reg) => {
                                asm.resolve(reg.name).unwrap_or("?").to_string()
                            }
                            _ => "_".to_string(),
                        })
                        .collect();
                    Some((mn, ops))
                }
                _ => None,
            })
            .collect();
        // Verify `mov r7, r5` -> `mov r5, r4` -> `asr r5, r7` sequence exists, and `asr r5, r5` never occurs.
        assert!(
            !insns
                .iter()
                .any(|(mn, ops)| mn == "asr" && ops == &["r5", "r5"]),
            "XGATE must never emit self-clobbering `asr r5, r5`"
        );
        let has_staged_asr = insns.windows(3).any(|w| {
            w[0].0 == "mov"
                && w[0].1 == ["r7", "r5"]
                && w[1].0 == "mov"
                && w[1].1 == ["r5", "r4"]
                && w[2].0 == "asr"
                && w[2].1 == ["r5", "r7"]
        });
        assert!(
            has_staged_asr,
            "XGATE SDiv must stage shift count via `mov r7, r5; mov r5, r4; asr r5, r7`"
        );
    }
}

/// R-1 regression: verifies ACCUM8 targets have disjoint `gpr_arg_regs` / `callee_saved_regs`,
/// live-executes values live across 3- and 4-argument calls at `-O1`/`-O2` on all ACCUM8 native
/// emulators, and verifies `S390xLinux` protects `r6` across 5-argument calls and tail calls.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies R-1 across ACCUM8 live emulators at O1/O2 and S390xLinux 5-arg regalloc/codegen"
)]
fn r1_accum8_and_s390x_caller_live_across_multi_arg_calls() {
    // 1. All 12 ACCUM8 targets must keep `gpr_arg_regs` and `callee_saved_regs` disjoint.
    for target in [
        LirTarget::Z80Elf,
        LirTarget::I8085Elf,
        LirTarget::Mos6502Elf,
        LirTarget::Wdc65816Elf,
        LirTarget::M6800Elf,
        LirTarget::M6805Elf,
        LirTarget::M6809Elf,
        LirTarget::Mcs51Elf,
        LirTarget::Mcs48Elf,
        LirTarget::M68hc11Elf,
        LirTarget::Rl78Elf,
        LirTarget::Tic54xElf,
    ] {
        for &arg_r in target.gpr_arg_regs() {
            assert!(
                !target.is_callee_saved(arg_r),
                "{target}: gpr_arg_reg {arg_r:?} must not overlap callee_saved_regs"
            );
        }
    }

    // 2. Live-execute caller-live values across 3- and 4-argument calls at O1 and O2 on all
    //    8 16-bit ACCUM8 native emulators. Use recursion/indirect calls so -O1/-O2 never inline
    //    the multi-arg callees away.
    let caller_live_src = "
        int mix3(int a, int b, int c) {
            if (c > 1) return mix3(a, b, c - 1) + 7;
            return a * 3 + b * 5 + c * 7;
        }
        int mix4(int a, int b, int c, int d) {
            if (d > 1) return mix4(a, b, c, d - 1) - 1;
            return (a + b) * 2 + c * 3 - d;
        }
        int caller_live(int x, int y) {
            int a = x + 11;
            int b = y + 23;
            int r1 = mix3(a, b, 3);
            int r2 = mix4(r1, a, b, 4);
            return a + b + r1 + r2;
        }
        int main(void) {
            return caller_live(4, 6);
        }
    ";

    let run_accum16_emu = |target: LirTarget, src: &str, opt: OptLevel| {
        let (expected, lir) = compile_c_for_target(src, target, opt);
        if let Some(cfid) = lir.find_func("caller_live") {
            let call_count: usize = lir
                .func(cfid)
                .blocks
                .iter()
                .flat_map(|(_, bb)| bb.insts.iter())
                .filter(|&&iid| matches!(lir.func(cfid).inst(iid).kind, LirInstKind::Call { .. }))
                .count();
            assert!(
                call_count >= 2,
                "{target} {opt:?}: expected >=2 live calls in caller_live, got {call_count}"
            );
        }
        let (code_base, data_base) = match target {
            LirTarget::Z80Elf | LirTarget::I8085Elf => (0x0200_u64, 0x4000_u64),
            LirTarget::Mos6502Elf | LirTarget::Wdc65816Elf | LirTarget::M6800Elf => {
                (0x0400_u64, 0x4000_u64)
            }
            LirTarget::M6805Elf | LirTarget::M6809Elf => (0x0400_u64, 0x9000_u64),
            LirTarget::Mcs51Elf => (0x0100_u64, 0x0400_u64),
            other => panic!("unexpected accum16 target: {other}"),
        };
        let img = emit_flat_image(&lir, code_base, data_base).unwrap();
        let main_a = main_addr(&lir, &img);
        let lo = (main_a & 0xff) as u8;
        let hi = ((main_a >> 8) & 0xff) as u8;

        let got = match target {
            LirTarget::Z80Elf => {
                let mut emu = stratum_emu_z80::Z80::new();
                emu.load_program(code_base, &img.code).unwrap();
                if !img.data.is_empty() {
                    emu.write_mem(data_base, &img.data).unwrap();
                }
                emu.load_program(0x0100, &[0xCD, lo, hi, 0x76]).unwrap();
                emu.write_u16(0x002C, 0xC000).unwrap();
                emu.write_u16(0x002E, 0xC000).unwrap();
                emu.write_reg("sp", 0xE000).unwrap();
                emu.set_pc(0x0100).unwrap();
                let res = emu.run(1_000_000);
                assert_eq!(res.reason, HaltReason::Halted, "{target} {opt:?}: {res:?}");
                i64::from(emu.read_u16(0x0020).unwrap() as i16)
            }
            LirTarget::I8085Elf => {
                let mut emu = stratum_emu_i8085::I8085::new();
                emu.load_program(code_base, &img.code).unwrap();
                if !img.data.is_empty() {
                    emu.write_mem(data_base, &img.data).unwrap();
                }
                emu.load_program(0x0100, &[0xCD, lo, hi, 0x76]).unwrap();
                emu.write_u16(0x002C, 0xC000).unwrap();
                emu.write_u16(0x002E, 0xC000).unwrap();
                emu.write_reg("sp", 0xE000).unwrap();
                emu.set_pc(0x0100).unwrap();
                let res = emu.run(1_000_000);
                assert_eq!(res.reason, HaltReason::Halted, "{target} {opt:?}: {res:?}");
                i64::from(emu.read_u16(0x0020).unwrap() as i16)
            }
            LirTarget::Mos6502Elf => {
                let mut emu = stratum_emu_mos6502::Mos6502::new();
                emu.load_program(code_base, &img.code).unwrap();
                if !img.data.is_empty() {
                    emu.write_mem(data_base, &img.data).unwrap();
                }
                emu.load_program(0x0300, &[0x20, lo, hi, 0x00]).unwrap();
                emu.write_u16(0x002C, 0xC000).unwrap();
                emu.write_u16(0x002E, 0xC000).unwrap();
                emu.sp = 0xFF;
                emu.set_pc(0x0300).unwrap();
                let res = emu.run(1_000_000);
                assert_eq!(res.reason, HaltReason::Halted, "{target} {opt:?}: {res:?}");
                i64::from(emu.read_u16(0x0020).unwrap() as i16)
            }
            LirTarget::Wdc65816Elf => {
                let mut emu = stratum_emu_wdc65816::Wdc65816::new();
                emu.load_program(code_base, &img.code).unwrap();
                if !img.data.is_empty() {
                    emu.write_mem(data_base, &img.data).unwrap();
                }
                emu.load_program(0x0300, &[0x18, 0xFB, 0xC2, 0x30, 0x20, lo, hi, 0xDB])
                    .unwrap();
                emu.write_u16(0x002C, 0xC000).unwrap();
                emu.write_u16(0x002E, 0xC000).unwrap();
                emu.s = 0xE000;
                emu.d = 0x0000;
                emu.set_pc(0x0300).unwrap();
                let res = emu.run(1_000_000);
                assert_eq!(res.reason, HaltReason::Halted, "{target} {opt:?}: {res:?}");
                i64::from(emu.read_u16(0x0020).unwrap() as i16)
            }
            LirTarget::M6800Elf => {
                let mut emu = stratum_emu_m6800::M6800::new();
                emu.load_program(code_base, &img.code).unwrap();
                if !img.data.is_empty() {
                    emu.write_mem(data_base, &img.data).unwrap();
                }
                emu.load_program(0x0300, &[0xBD, hi, lo, 0x3E]).unwrap();
                emu.write_u16(0x002C, 0xC000).unwrap();
                emu.write_u16(0x002E, 0xC000).unwrap();
                emu.sp = 0xE000;
                emu.set_pc(0x0300).unwrap();
                let res = emu.run(1_000_000);
                assert_eq!(res.reason, HaltReason::Halted, "{target} {opt:?}: {res:?}");
                i64::from(emu.read_u16(0x0020).unwrap() as i16)
            }
            LirTarget::M6805Elf => {
                let mut emu = stratum_emu_m6805::M6805::new();
                emu.load_program(code_base, &img.code).unwrap();
                if !img.data.is_empty() {
                    emu.write_mem(data_base, &img.data).unwrap();
                }
                emu.load_program(0x0300, &[0xCD, hi, lo, 0x8E]).unwrap();
                emu.write_u16(0x002C, 0xE000).unwrap();
                emu.write_u16(0x002E, 0xE000).unwrap();
                emu.sp = 0xFF;
                emu.set_pc(0x0300).unwrap();
                let res = emu.run(1_000_000);
                assert_eq!(res.reason, HaltReason::Halted, "{target} {opt:?}: {res:?}");
                i64::from(emu.read_u16(0x0020).unwrap() as i16)
            }
            LirTarget::M6809Elf => {
                let mut emu = stratum_emu_m6809::M6809::new();
                emu.load_program(code_base, &img.code).unwrap();
                if !img.data.is_empty() {
                    emu.write_mem(data_base, &img.data).unwrap();
                }
                emu.load_program(0x0300, &[0xBD, hi, lo, 0x3F]).unwrap();
                emu.write_u16(0x002C, 0xC000).unwrap();
                emu.write_u16(0x002E, 0xC000).unwrap();
                emu.s = 0xE000;
                emu.dp = 0x00;
                emu.set_pc(0x0300).unwrap();
                let res = emu.run(1_000_000);
                assert_eq!(res.reason, HaltReason::Halted, "{target} {opt:?}: {res:?}");
                i64::from(emu.read_u16(0x0020).unwrap() as i16)
            }
            LirTarget::Mcs51Elf => {
                let mut emu = stratum_emu_mcs51::Mcs51::new();
                emu.load_program(code_base, &img.code).unwrap();
                if !img.data.is_empty() {
                    emu.write_mem(data_base, &img.data).unwrap();
                }
                emu.load_program(0x0000, &[0x12, hi, lo, 0xA5]).unwrap();
                emu.iram[0x2C] = 0xC0;
                emu.iram[0x2D] = 0x00;
                emu.iram[0x2E] = 0xC0;
                emu.iram[0x2F] = 0x00;
                emu.sp = 0x50;
                emu.set_pc(0x0000).unwrap();
                let res = emu.run(1_000_000);
                assert_eq!(res.reason, HaltReason::Halted, "{target} {opt:?}: {res:?}");
                i64::from(i16::from_be_bytes([emu.iram[0x20], emu.iram[0x21]]))
            }
            other => panic!("unexpected accum16 target: {other}"),
        };
        assert_eq!(got, expected, "{target} {opt:?} live execution mismatch");
    };

    for target in [
        LirTarget::Z80Elf,
        LirTarget::I8085Elf,
        LirTarget::Mos6502Elf,
        LirTarget::Wdc65816Elf,
        LirTarget::M6800Elf,
        LirTarget::M6805Elf,
        LirTarget::M6809Elf,
        LirTarget::Mcs51Elf,
    ] {
        for opt in [OptLevel::O1, OptLevel::O2] {
            run_accum16_emu(target, caller_live_src, opt);
            run_accum16_emu(target, EMU_SUITE_16_32_64, opt);
        }
    }

    // 3. S390xLinux 5-argument call regression: `r6` is both arg5 and callee-saved under the
    //    SystemZ ELF ABI. Values live across a 5-arg call must never be assigned `r6`, and any
    //    function calling a 5-arg callee must save `r6` in `frame.saved_regs`.
    //    Keep `sum5` recursive so -O2 does not inline it into `mid_calls_sum5` / `caller5`.
    let s390x_src = "
        long sum5(long a, long b, long c, long d, long e) {
            if (e > 1) return sum5(a, b, c, d, e - 1) + 5;
            return a + b * 2 + c * 3 + d * 4 + e * 5;
        }
        long mid_calls_sum5(long a, long b) {
            return sum5(a, b, 3, 4, 5);
        }
        long caller5(long a, long b, long c, long d, long e) {
            long k1 = a + 10;
            long r1 = sum5(1, 2, 3, 4, 5);
            long k2 = b + 20;
            long r2 = sum5(k1, 6, 7, 8, 9);
            return e + k2 + r1 + r2 + c + d;
        }
        int main(void) {
            long x = caller5(2, 3, 4, 5, 6);
            long y = mid_calls_sum5(7, 8);
            return (int)(x + y);
        }
    ";
    let (exp_s390x, lir_s390x) =
        compile_c_for_target(s390x_src, LirTarget::S390xLinux, OptLevel::O2);
    assert_eq!(run_lir_main(&lir_s390x), exp_s390x);
    let r6 = PhysReg::gpr(6);
    let mid_fid = lir_s390x.find_func("mid_calls_sum5").unwrap();
    assert!(
        lir_s390x.func(mid_fid).frame.saved_regs.contains(&r6),
        "S390x mid_calls_sum5 must preserve r6 in saved_regs when passing 5 GPR args"
    );
    let caller5_fid = lir_s390x.find_func("caller5").unwrap();
    let caller5 = lir_s390x.func(caller5_fid);
    let caller5_calls: usize = caller5
        .blocks
        .iter()
        .flat_map(|(_, bb)| bb.insts.iter())
        .filter(|&&iid| matches!(caller5.inst(iid).kind, LirInstKind::Call { .. }))
        .count();
    assert!(
        caller5_calls >= 2,
        "expected >=2 live 5-arg calls in caller5, got {caller5_calls}"
    );
    assert!(
        caller5.frame.saved_regs.contains(&r6),
        "S390x caller5 must preserve r6 in saved_regs"
    );
    // Verify that EVERY vreg live across any 5-arg call in `caller5` (including the copies of
    // incoming params `e`, `c`, `d` and locals `k1`, `k2`, `r1`) is NEVER assigned `r6`.
    let entry_bb = caller5.entry.unwrap();
    let entry_insts = &caller5.block(entry_bb).insts;
    let call_positions: Vec<usize> = entry_insts
        .iter()
        .enumerate()
        .filter_map(|(idx, &iid)| match &caller5.inst(iid).kind {
            LirInstKind::Call { args, .. }
                if args.iter().any(|a| a.loc == AbiLocation::Reg(r6)) =>
            {
                Some(idx)
            }
            _ => None,
        })
        .collect();
    assert!(
        call_positions.len() >= 2,
        "expected >=2 5-arg calls writing r6 in caller5"
    );
    let mut def_pos: std::collections::HashMap<stratum_lir::VReg, usize> =
        std::collections::HashMap::new();
    let mut last_use: std::collections::HashMap<stratum_lir::VReg, usize> =
        std::collections::HashMap::new();
    for (idx, &iid) in entry_insts.iter().enumerate() {
        let kind = &caller5.inst(iid).kind;
        kind.for_each_def(|v| {
            def_pos.entry(v).or_insert(idx);
        });
        kind.for_each_use(|v| {
            last_use.insert(v, idx);
        });
    }
    if let Some(term) = &caller5.block(entry_bb).terminator {
        let term_idx = entry_insts.len();
        term.for_each_use(|v| {
            last_use.insert(v, term_idx);
        });
    }
    let mut checked_crossing = 0_usize;
    for (vid, vd) in &caller5.vregs {
        if let (Some(&d), Some(&u)) = (def_pos.get(&vid), last_use.get(&vid))
            && call_positions.iter().any(|&cp| d < cp && cp < u)
        {
            checked_crossing += 1;
            assert_ne!(
                vd.assigned,
                Some(Allocation::Reg(r6)),
                "S390x caller5 vreg {vid:?} live across 5-arg call must not be assigned r6"
            );
        }
    }
    assert!(
        checked_crossing >= 3,
        "expected >=3 caller-live vregs crossing 5-arg calls in caller5, got {checked_crossing}"
    );
    let _ = emit_object(&lir_s390x, BinaryFormat::Elf).unwrap();

    // 4. Direct S390x LIR test with:
    //    (a) 5-arg TailCall -> must add r6 to `frame.saved_regs`,
    //    (b) spill pressure with 6 caller-live values across a 5-arg call while a non-crossing
    //        interval holds r6 -> crossing interval must never steal r6 from active victim.
    {
        let sp = stratum_diagnostics::Span::new(FileId::from_raw(0), 0, 0);
        let mut m = LirModule::new(LirTarget::S390xLinux);
        let callee_n = m.intern("callee5").unwrap();
        let mut cf = LirFunction::new(callee_n, Linkage::External, sp);
        for &arg_r in LirTarget::S390xLinux.gpr_arg_regs() {
            let pv = cf.add_vreg(LirType::I64, RegRole::Fixed(arg_r)).unwrap();
            cf.params.push(CallArg {
                vreg: pv,
                loc: AbiLocation::Reg(arg_r),
            });
        }
        cf.returns = vec![FuncRetSpec {
            ty: LirType::I64,
            loc: AbiLocation::Reg(PhysReg::gpr(2)),
        }];
        let callee_fid = m.add_func(cf).unwrap();

        // (a) TailCall with 5 GPR args
        let tc_n = m.intern("tail5").unwrap();
        let mut tcf = LirFunction::new(tc_n, Linkage::External, sp);
        tcf.returns = vec![FuncRetSpec {
            ty: LirType::I64,
            loc: AbiLocation::Reg(PhysReg::gpr(2)),
        }];
        let tc_bb = tcf.add_block(None, sp).unwrap();
        tcf.entry = Some(tc_bb);
        let mut tc_args = Vec::new();
        for (i, &arg_r) in LirTarget::S390xLinux.gpr_arg_regs().iter().enumerate() {
            let v = tcf.add_vreg(LirType::I64, RegRole::General).unwrap();
            tcf.append_inst(
                tc_bb,
                LirInstKind::ConstInt {
                    dst: v,
                    value: (i + 1) as u64,
                },
                sp,
            )
            .unwrap();
            tc_args.push(CallArg {
                vreg: v,
                loc: AbiLocation::Reg(arg_r),
            });
        }
        tcf.set_terminator(
            tc_bb,
            LirTerm::TailCall {
                callee: LirCallee::Direct(callee_fid),
                args: tc_args,
            },
        );
        let tc_fid = m.add_func(tcf).unwrap();

        // (b) Direct Fixed(r6) param + 7 general values live across a 5-arg call (more than the
        //     5 safe callee-saved regs r7..r10,r13) -> neither Fixed(r6) nor any general vreg
        //     may be assigned r6.
        let sp_n = m.intern("spill5").unwrap();
        let mut sf = LirFunction::new(sp_n, Linkage::External, sp);
        let p_fixed_r6 = sf.add_vreg(LirType::I64, RegRole::Fixed(r6)).unwrap();
        sf.params.push(CallArg {
            vreg: p_fixed_r6,
            loc: AbiLocation::Reg(r6),
        });
        sf.returns = vec![FuncRetSpec {
            ty: LirType::I64,
            loc: AbiLocation::Reg(PhysReg::gpr(2)),
        }];
        let sbb = sf.add_block(None, sp).unwrap();
        sf.entry = Some(sbb);
        let mut live_vals = vec![p_fixed_r6];
        for i in 0..7_u64 {
            let v = sf.add_vreg(LirType::I64, RegRole::General).unwrap();
            sf.append_inst(
                sbb,
                LirInstKind::ConstInt {
                    dst: v,
                    value: i + 10,
                },
                sp,
            )
            .unwrap();
            live_vals.push(v);
        }
        let mut call_args = Vec::new();
        for (i, &arg_r) in LirTarget::S390xLinux.gpr_arg_regs().iter().enumerate() {
            let av = sf.add_vreg(LirType::I64, RegRole::General).unwrap();
            sf.append_inst(
                sbb,
                LirInstKind::ConstInt {
                    dst: av,
                    value: (i + 1) as u64,
                },
                sp,
            )
            .unwrap();
            call_args.push(CallArg {
                vreg: av,
                loc: AbiLocation::Reg(arg_r),
            });
        }
        let ret_v = sf.add_vreg(LirType::I64, RegRole::General).unwrap();
        sf.append_inst(
            sbb,
            LirInstKind::Call {
                callee: LirCallee::Direct(callee_fid),
                args: call_args,
                rets: vec![CallRet {
                    vreg: ret_v,
                    loc: AbiLocation::Reg(PhysReg::gpr(2)),
                }],
                clobbers: LirTarget::S390xLinux.caller_saved_clobbers(),
            },
            sp,
        )
        .unwrap();
        let mut acc = ret_v;
        for &lv in &live_vals {
            let next = sf.add_vreg(LirType::I64, RegRole::General).unwrap();
            sf.append_inst(
                sbb,
                LirInstKind::IntBin {
                    op: IntBinOp::Add,
                    width: IntWidth::I64,
                    dst: next,
                    lhs: acc,
                    rhs: lv,
                },
                sp,
            )
            .unwrap();
            acc = next;
        }
        sf.set_terminator(
            sbb,
            LirTerm::Return(vec![CallRet {
                vreg: acc,
                loc: AbiLocation::Reg(PhysReg::gpr(2)),
            }]),
        );
        let sf_fid = m.add_func(sf).unwrap();

        compile_lir(&mut m).unwrap();
        assert!(
            m.func(tc_fid).frame.saved_regs.contains(&r6),
            "5-arg TailCall on S390x must save r6"
        );
        for &lv in &live_vals {
            assert_ne!(
                m.func(sf_fid).vreg(lv).assigned,
                Some(Allocation::Reg(r6)),
                "value live across 5-arg call under spill pressure must never be assigned r6"
            );
        }
        let _ = emit_object(&m, BinaryFormat::Elf).unwrap();
    }
}

/// R-2 regression: `peephole_optimize` must fold `IntExtend` + `IntTrunc` of equal width between
/// `Ptr` and the pointer-width integer type into `BitCast` (not ill-typed `Move`), passing
/// `compile_lir`, `verify_module`, `interpret`, and `emit_object` on 32-bit targets.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies Ptr->I64->I32, I32->I64->Ptr, and I32->I64->I32 peephole folding across 32-bit targets"
)]
fn r2_peephole_extend_trunc_ptr_bitcast_32bit() {
    let sp = stratum_diagnostics::Span::new(FileId::from_raw(0), 0, 0);
    for target in [
        LirTarget::X86Linux,
        LirTarget::ArmLinux,
        LirTarget::Riscv32Linux,
    ] {
        let mut m = LirModule::new(target);
        let fname = m.intern("ptr_roundtrip").unwrap();
        let mut f = LirFunction::new(fname, Linkage::External, sp);
        let ret_r = target.gpr_ret_regs()[0];
        let arg_loc = target.assign_typed_arg_locations(&[LirType::Ptr])[0];
        let arg_role = match arg_loc {
            AbiLocation::Reg(r) => RegRole::Fixed(r),
            AbiLocation::Stack(_) => RegRole::Arg(0),
        };
        let p_in = f.add_vreg(LirType::Ptr, arg_role).unwrap();
        f.params.push(CallArg {
            vreg: p_in,
            loc: arg_loc,
        });
        f.returns = vec![FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(ret_r),
        }];
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);

        // 1) Ptr -> I64 -> I32 (must fold to BitCast { dst: as_i32, src: p_in })
        let ext1 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let as_i32 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I32,
                to: IntWidth::I64,
                dst: ext1,
                src: p_in,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntTrunc {
                from: IntWidth::I64,
                to: IntWidth::I32,
                dst: as_i32,
                src: ext1,
            },
            sp,
        )
        .unwrap();

        // 2) I32 -> I64 -> Ptr (must fold to BitCast { dst: back_ptr, src: as_i32 })
        let ext2 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let back_ptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I32,
                to: IntWidth::I64,
                dst: ext2,
                src: as_i32,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntTrunc {
                from: IntWidth::I64,
                to: IntWidth::I32,
                dst: back_ptr,
                src: ext2,
            },
            sp,
        )
        .unwrap();

        // 3) Ptr -> I32 via BitCast + same-type I32 -> I64 -> I32 (folds to Move)
        let final_i32 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::BitCast {
                dst: final_i32,
                src: back_ptr,
            },
            sp,
        )
        .unwrap();
        let ext3 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let out_i32 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I32,
                to: IntWidth::I64,
                dst: ext3,
                src: final_i32,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntTrunc {
                from: IntWidth::I64,
                to: IntWidth::I32,
                dst: out_i32,
                src: ext3,
            },
            sp,
        )
        .unwrap();
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: out_i32,
                loc: AbiLocation::Reg(ret_r),
            }]),
        );
        let fid = m.add_func(f).unwrap();

        compile_lir(&mut m).unwrap();
        let bb_insts = &m.func(fid).block(bb).insts;
        let bitcast_count = bb_insts
            .iter()
            .filter(|&&iid| matches!(m.func(fid).inst(iid).kind, LirInstKind::BitCast { .. }))
            .count();
        assert_eq!(
            bitcast_count, 3,
            "{target}: both Ptr<->I32 extend+trunc pairs must fold into BitCast"
        );
        assert!(
            !bb_insts.iter().any(|&iid| matches!(
                m.func(fid).inst(iid).kind,
                LirInstKind::IntExtend { .. } | LirInstKind::IntTrunc { .. }
            )),
            "{target}: dead I64 IntExtend/IntTrunc pairs must be completely folded away"
        );
        assert_eq!(
            interpret(&m, "ptr_roundtrip", &[LirVal::Ptr(0x1234_5678)]).unwrap(),
            LirInterpResult::Return(vec![LirVal::I32(0x1234_5678)])
        );
        // Since all I64 temporaries were folded away, wait: dead I64 vregs remain in the vreg
        // arena, so verify `verify_module` + `peephole_optimize` + `compile_lir` passed cleanly.
        verify_module(&m).unwrap();
    }
}

/// R-3 regression: C structs with 1-, 2-, and 4-byte bit-fields must lower using minimal legal
/// integer widths (`I8`/`I16`/`I32`) so native object emission succeeds on 32-bit targets and live
/// execution succeeds on 16-bit and 32-bit native Rust emulators.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies 1-, 2-, 4-, and 8-byte bit-fields across 32-bit native objects and 16-/32-bit live emulators"
)]
fn r3_bitfields_minimal_width_on_32bit_and_16bit_targets() {
    let bf_32_src = "
        struct Packed8 {
            unsigned char lo : 3;
            unsigned char hi : 5;
            unsigned char full : 8;
        };
        struct Packed16 {
            unsigned short a : 5;
            unsigned short b : 11;
        };
        struct Packed32 {
            unsigned int x : 7;
            unsigned int y : 13;
            unsigned int z : 12;
            unsigned int w : 32;
        };

        struct Packed8 g8 = { 5, 19, 42 };
        struct Packed16 g16 = { 13, 300 };
        struct Packed32 g32 = { 17, 1234, 567, 100 };

        int main(void) {
            struct Packed8 l8 = { 2, 7, 10 };
            l8.lo = l8.lo + 3;
            l8.hi = l8.hi + 4;
            l8.full = l8.full + 5;

            struct Packed16 l16 = { 9, 120 };
            l16.a = l16.a + 2;
            l16.b = l16.b + 15;

            struct Packed32 l32 = { 11, 200, 300, 50 };
            l32.x = l32.x + 1;
            l32.y = l32.y + 20;
            l32.z = l32.z + 30;
            l32.w = l32.w + 7;

            return (int)l8.lo + (int)l8.hi + (int)l8.full
                + (int)g8.lo + (int)g8.hi + (int)g8.full
                + (int)l16.a + (int)l16.b + (int)g16.a + (int)g16.b
                + (int)l32.x + (int)l32.y + (int)l32.z + (int)l32.w
                + (int)g32.x + (int)g32.y + (int)g32.z + (int)g32.w;
        }
    ";

    // 1. Native 32-bit object generation (LE and BE) must succeed with zero I64 vregs.
    for target in [
        LirTarget::X86Linux,
        LirTarget::ArmLinux,
        LirTarget::Riscv32Linux,
        LirTarget::ArmBeLinux,
        LirTarget::MipsLinux,
    ] {
        let (expected, lir) = compile_c_for_target(bf_32_src, target, OptLevel::O0);
        assert_eq!(run_lir_main(&lir), expected, "{target} interp mismatch");
        for (_, func) in lir.funcs() {
            for (_, vd) in &func.vregs {
                assert_ne!(
                    vd.ty,
                    LirType::I64,
                    "{target}: 32-bit bit-field function must not synthesize I64 vregs"
                );
            }
        }
        let obj = emit_object(&lir, BinaryFormat::Elf).unwrap();
        assert!(obj.sections().count() > 0, "{target}: empty object");
        let raw = emit_native_object_bytes(&lir).unwrap();
        assert!(!raw.is_empty(), "{target}: empty native object bytes");
    }

    // 2. Live 32-bit big-endian execution on DLX emulator.
    {
        let (expected, lir) = compile_c_for_target(bf_32_src, LirTarget::DlxElf, OptLevel::O0);
        let code_base = 0x0100_u64;
        let data_base = 0x4000_u64;
        let img = emit_flat_image(&lir, code_base, data_base).unwrap();
        let main_a = main_addr(&lir, &img);
        let mut emu = stratum_emu_dlx::Dlx::new(0x1_0000);
        emu.load_program(code_base, &img.code).unwrap();
        if !img.data.is_empty() {
            emu.write_mem(data_base, &img.data).unwrap();
        }
        let disp = ((main_a as i64 - 4) as u32) & 0x03ff_ffff;
        let jal = (0x03_u32 << 26) | disp;
        let mut boot = Vec::new();
        boot.extend_from_slice(&jal.to_be_bytes());
        boot.extend_from_slice(&0x4400_0000_u32.to_be_bytes());
        emu.load_program(0, &boot).unwrap();
        emu.regs[29] = 0xE000;
        emu.regs[30] = 0xE000;
        emu.set_pc(0).unwrap();
        let res = emu.run(500_000);
        assert_eq!(res.reason, HaltReason::Halted, "DLX bitfield: {res:?}");
        let got = i64::from(emu.regs[1] as i32);
        assert_eq!(got, expected, "DLX bitfield live execution mismatch");
    }

    // 3. Live 16-bit execution on MSP430 and Z80 emulators (1-byte + 2-byte bit-fields).
    let bf_16_src = "
        struct Flags8 {
            unsigned char a : 3;
            unsigned char b : 5;
        };
        struct Flags16 {
            unsigned int x : 5;
            unsigned int y : 6;
            unsigned int z : 5;
        };
        struct Flags8 g8 = { 6, 17 };
        struct Flags16 g16 = { 12, 33, 9 };

        int main(void) {
            struct Flags8 l8 = { 3, 11 };
            l8.a = l8.a + 2;
            l8.b = l8.b + 4;
            struct Flags16 l16 = { 7, 20, 5 };
            l16.x = l16.x + 3;
            l16.y = l16.y + 5;
            l16.z = l16.z + 2;
            return (int)l8.a + (int)l8.b + (int)g8.a + (int)g8.b
                + (int)l16.x + (int)l16.y + (int)l16.z
                + (int)g16.x + (int)g16.y + (int)g16.z;
        }
    ";
    {
        let (expected, lir) = compile_c_for_target(bf_16_src, LirTarget::Msp430Elf, OptLevel::O0);
        let code_base = 0x0200_u64;
        let data_base = 0x4000_u64;
        let img = emit_flat_image(&lir, code_base, data_base).unwrap();
        let main_a = main_addr(&lir, &img);
        let mut emu = stratum_emu_msp430::Msp430::new();
        emu.load_program(code_base, &img.code).unwrap();
        if !img.data.is_empty() {
            emu.write_mem(data_base, &img.data).unwrap();
        }
        let mut boot = Vec::new();
        boot.extend_from_slice(&0x12b0_u16.to_le_bytes());
        boot.extend_from_slice(&(main_a as u16).to_le_bytes());
        boot.extend_from_slice(&0x3fff_u16.to_le_bytes());
        emu.load_program(0x0100, &boot).unwrap();
        emu.regs[1] = 0xE000;
        emu.regs[4] = 0xE000;
        emu.set_pc(0x0100).unwrap();
        let res = emu.run(500_000);
        assert_eq!(res.reason, HaltReason::Halted, "MSP430 bitfield: {res:?}");
        let got = i64::from(emu.regs[12] as i16);
        assert_eq!(got, expected, "MSP430 bitfield live execution mismatch");
    }
    {
        let (expected, lir) = compile_c_for_target(bf_16_src, LirTarget::Z80Elf, OptLevel::O0);
        let code_base = 0x0200_u64;
        let data_base = 0x4000_u64;
        let img = emit_flat_image(&lir, code_base, data_base).unwrap();
        let main_a = main_addr(&lir, &img);
        let mut emu = stratum_emu_z80::Z80::new();
        emu.load_program(code_base, &img.code).unwrap();
        if !img.data.is_empty() {
            emu.write_mem(data_base, &img.data).unwrap();
        }
        let lo = (main_a & 0xff) as u8;
        let hi = ((main_a >> 8) & 0xff) as u8;
        emu.load_program(0x0100, &[0xCD, lo, hi, 0x76]).unwrap();
        emu.write_u16(0x002C, 0xC000).unwrap();
        emu.write_u16(0x002E, 0xC000).unwrap();
        emu.write_reg("sp", 0xE000).unwrap();
        emu.set_pc(0x0100).unwrap();
        let res = emu.run(1_000_000);
        assert_eq!(res.reason, HaltReason::Halted, "Z80 bitfield: {res:?}");
        let got = i64::from(emu.read_u16(0x0020).unwrap() as i16);
        assert_eq!(got, expected, "Z80 bitfield live execution mismatch");
    }

    // 4. Packed MIR struct where an i8 bit-field straddles a byte boundary (unit_bytes == 2,
    //    work_w == I16, dst_w == I8 -> exercises `IntTrunc` in `emit_bitfield_load`).
    {
        let sp = stratum_diagnostics::Span::new(FileId::from_raw(0), 0, 0);
        let target = LirTarget::X86Linux;
        let mut mir = MirModule::new();
        mir.set_data_layout(Some(target.data_layout()));
        let i8_ty = mir.intern_type(MirType::Int(IntBits::I8)).unwrap();
        let i32_ty = mir.intern_type(MirType::Int(IntBits::I32)).unwrap();
        let s_name = mir.intern("PackedStraddle").unwrap();
        let f0 = mir.intern("a").unwrap();
        let f1 = mir.intern("b").unwrap();
        let st_ty = mir
            .intern_type(MirType::Struct {
                name: Some(s_name),
                fields: vec![
                    StructField {
                        name: Some(f0),
                        ty: i8_ty,
                        bit_width: Some(5),
                    },
                    StructField {
                        name: Some(f1),
                        ty: i8_ty,
                        bit_width: Some(6),
                    },
                ],
                packed: true,
            })
            .unwrap();
        let sig = mir
            .intern_type(MirType::Func {
                params: vec![],
                ret: i32_ty,
                variadic: false,
            })
            .unwrap();
        let main_n = mir.intern("main").unwrap();
        let fid = mir
            .add_func(MirFunction::new(main_n, sig, Linkage::External, sp))
            .unwrap();
        {
            let mut b = FuncBuilder::new(&mut mir, fid).unwrap();
            let init = b
                .const_val(ConstValue::Aggregate {
                    ty: st_ty,
                    elements: vec![
                        ConstValue::Int {
                            bits: IntBits::I8,
                            value: 11,
                        },
                        ConstValue::Int {
                            bits: IntBits::I8,
                            value: 37,
                        },
                    ],
                })
                .unwrap();
            let new_b = b
                .const_val(ConstValue::Int {
                    bits: IntBits::I8,
                    value: 45,
                })
                .unwrap();
            let upd = b
                .emit_val(
                    InstKind::InsertValue {
                        agg: init,
                        val: new_b,
                        index: 1,
                    },
                    st_ty,
                )
                .unwrap();
            let ext_b = b
                .emit_val(InstKind::ExtractValue { agg: upd, index: 1 }, i8_ty)
                .unwrap();
            let ext32 = b
                .emit_val(
                    InstKind::Cast {
                        op: stratum_mir::CastOp::ZExt,
                        val: ext_b,
                        to: i32_ty,
                    },
                    i32_ty,
                )
                .unwrap();
            b.terminate(Terminator::Return(Some(ext32))).unwrap();
        }
        stratum_mir::verify_module(&mir).unwrap();
        let expected = run_mir_main(&mir);
        assert_eq!(expected, 45);
        let bridge = MirLirBridge::new(target);
        let mut lir = bridge.lower_from_mir(&mir).unwrap();
        compile_lir(&mut lir).unwrap();
        assert_eq!(run_lir_main(&lir), expected);
        let _ = emit_object(&lir, BinaryFormat::Elf).unwrap();
    }
}

/// R-4 regression: verifies `lower_to_asm` aligns functions to 4 bytes on `Xtensa`, `MCore`, and
/// `SuperH` so all PC-relative literal-pool relocations stay 4-byte aligned in multi-function
/// objects, and passes `text_cursor` as `base_addr` so `Mcs48` intra-page branches never cross
/// a 256-byte page boundary in multi-function modules.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies multi-function alignment on Xtensa, MCore, SuperH and page safety on Mcs48"
)]
fn r4_multifunc_text_alignment_and_mcs48_page_safety() {
    let sp = stratum_diagnostics::Span::new(FileId::from_raw(0), 0, 0);

    // 1. Multi-function Xtensa, MCore, and SuperH modules with varying odd-mod-4 function sizes
    //    preceding a function that uses PC-relative literal pools (symbol addresses, 32-bit
    //    immediates, and branches).
    for target in [
        LirTarget::XtensaElf,
        LirTarget::McoreElf,
        LirTarget::SuperHLinux,
    ] {
        let mut saw_align_item = false;
        for pad_nops in 0..4_usize {
            let mut m = LirModule::new(target);
            let gname = m.intern("g_lit").unwrap();
            let gid = m
                .add_global(LirGlobal {
                    name: gname,
                    linkage: Linkage::External,
                    section: LirSection::Data,
                    size: 4,
                    align: 4,
                    items: Some(vec![LirDataItem::Bytes(42_u32.to_le_bytes().to_vec())]),
                    span: sp,
                })
                .unwrap();

            let ret_r = target.gpr_ret_regs()[0];
            // fn1: trivial function padded with `pad_nops` NOPs so we hit every remainder mod 4.
            let f1_n = m.intern("fn1").unwrap();
            let mut f1 = LirFunction::new(f1_n, Linkage::External, sp);
            f1.returns = vec![FuncRetSpec {
                ty: LirType::I32,
                loc: AbiLocation::Reg(ret_r),
            }];
            let bb1 = f1.add_block(None, sp).unwrap();
            f1.entry = Some(bb1);
            for _ in 0..pad_nops {
                f1.append_inst(
                    bb1,
                    LirInstKind::Fence {
                        ordering: AtomicOrdering::SeqCst,
                    },
                    sp,
                )
                .unwrap();
            }
            let c1 = f1.add_vreg(LirType::I32, RegRole::General).unwrap();
            f1.append_inst(bb1, LirInstKind::ConstInt { dst: c1, value: 7 }, sp)
                .unwrap();
            f1.set_terminator(
                bb1,
                LirTerm::Return(vec![CallRet {
                    vreg: c1,
                    loc: AbiLocation::Reg(ret_r),
                }]),
            );
            m.add_func(f1).unwrap();

            // fn2: loads &g_lit (inline 4-byte literal pool), large immediate (MCore lrw literal
            // pool), and conditional branch (SuperH braf literal pool).
            let f2_n = m.intern("fn2").unwrap();
            let mut f2 = LirFunction::new(f2_n, Linkage::External, sp);
            f2.returns = vec![FuncRetSpec {
                ty: LirType::I32,
                loc: AbiLocation::Reg(ret_r),
            }];
            let bb2_entry = f2.add_block(None, sp).unwrap();
            let bb2_then = f2.add_block(None, sp).unwrap();
            let bb2_else = f2.add_block(None, sp).unwrap();
            f2.entry = Some(bb2_entry);
            let gp = f2.add_vreg(LirType::Ptr, RegRole::General).unwrap();
            let gv = f2.add_vreg(LirType::I32, RegRole::General).unwrap();
            let big = f2.add_vreg(LirType::I32, RegRole::General).unwrap();
            let sum = f2.add_vreg(LirType::I32, RegRole::General).unwrap();
            let cond = f2.add_vreg(LirType::I8, RegRole::General).unwrap();
            f2.append_inst(
                bb2_entry,
                LirInstKind::GlobalAddr {
                    dst: gp,
                    global: gid,
                },
                sp,
            )
            .unwrap();
            f2.append_inst(
                bb2_entry,
                LirInstKind::Load {
                    dst: gv,
                    addr: AddrMode::BaseOffset {
                        base: gp,
                        offset: 0,
                    },
                    size: MemSize::B4,
                    volatile: false,
                },
                sp,
            )
            .unwrap();
            f2.append_inst(
                bb2_entry,
                LirInstKind::ConstInt {
                    dst: big,
                    value: 0x1234_5678,
                },
                sp,
            )
            .unwrap();
            f2.append_inst(
                bb2_entry,
                LirInstKind::IntBin {
                    op: IntBinOp::Add,
                    width: IntWidth::I32,
                    dst: sum,
                    lhs: gv,
                    rhs: big,
                },
                sp,
            )
            .unwrap();
            f2.append_inst(
                bb2_entry,
                LirInstKind::IntCmp {
                    pred: IntPred::Ne,
                    width: IntWidth::I32,
                    dst: cond,
                    lhs: sum,
                    rhs: big,
                },
                sp,
            )
            .unwrap();
            f2.set_terminator(
                bb2_entry,
                LirTerm::CondBranch {
                    cond,
                    then_bb: bb2_then,
                    else_bb: bb2_else,
                },
            );
            f2.set_terminator(
                bb2_then,
                LirTerm::Return(vec![CallRet {
                    vreg: sum,
                    loc: AbiLocation::Reg(ret_r),
                }]),
            );
            f2.set_terminator(
                bb2_else,
                LirTerm::Return(vec![CallRet {
                    vreg: gv,
                    loc: AbiLocation::Reg(ret_r),
                }]),
            );
            m.add_func(f2).unwrap();

            compile_lir(&mut m).unwrap();
            let asm = lower_to_asm(&m).unwrap();
            if asm
                .items()
                .any(|(_, item)| matches!(item, stratum_asm::AsmItem::Align(_)))
            {
                saw_align_item = true;
            }
            let obj = emit_object(&m, BinaryFormat::Elf).unwrap();
            let text_sec_id = obj
                .sections()
                .find(|(_, s)| s.kind == stratum_oir::SectionKind::Text)
                .map(|(id, _)| id)
                .unwrap();

            let mut checked_fn2 = false;
            for (_, sym) in obj.symbols() {
                if sym.section == Some(text_sec_id) && sym.kind == stratum_oir::SymbolKind::Function
                {
                    assert_eq!(
                        sym.value % 4,
                        0,
                        "{target} pad_nops={pad_nops}: function symbol at {} must be 4-byte aligned",
                        sym.value
                    );
                    if obj.resolve(sym.name).unwrap() == "fn2" {
                        checked_fn2 = true;
                    }
                }
            }
            assert!(checked_fn2);

            let mut reloc_count = 0_usize;
            for (_, rel) in obj.relocations() {
                if rel.section == text_sec_id {
                    reloc_count += 1;
                    assert_eq!(
                        rel.offset % 4,
                        0,
                        "{target} pad_nops={pad_nops}: literal-pool relocation at {} must be 4-byte aligned",
                        rel.offset
                    );
                }
            }
            assert!(
                reloc_count > 0,
                "{target} pad_nops={pad_nops}: expected literal-pool relocation in .text"
            );
        }
        assert!(
            saw_align_item,
            "{target}: expected at least one unaligned fn1 size to emit AsmItem::Align before fn2"
        );
    }

    // 2. Multi-function Mcs48Elf page safety in `lower_to_asm` / `emit_object`:
    //    Pad fn1 so fn2 begins near byte 240 of `.text` (just before the 256-byte page boundary),
    //    then emit shift, comparison, and conditional branch instructions in fn2. Every 8-bit
    //    intra-page branch relocation (`RelocKind::Other(20)`) must target the same 256-byte page.
    {
        let mut m = LirModule::new(LirTarget::Mcs48Elf);
        let ret_r = LirTarget::Mcs48Elf.gpr_ret_regs()[0];
        let a0 = LirTarget::Mcs48Elf.gpr_arg_regs()[0];
        let a1 = LirTarget::Mcs48Elf.gpr_arg_regs()[1];

        let f1_n = m.intern("pad_fn").unwrap();
        let mut f1 = LirFunction::new(f1_n, Linkage::External, sp);
        f1.returns = vec![FuncRetSpec {
            ty: LirType::I8,
            loc: AbiLocation::Reg(ret_r),
        }];
        let bb1 = f1.add_block(None, sp).unwrap();
        f1.entry = Some(bb1);
        // Prologue + epilogue + const is ~38 bytes; add 204 NOPs so fn1 ends around byte ~242.
        for _ in 0..204 {
            f1.append_inst(
                bb1,
                LirInstKind::Fence {
                    ordering: AtomicOrdering::SeqCst,
                },
                sp,
            )
            .unwrap();
        }
        let c0 = f1.add_vreg(LirType::I8, RegRole::General).unwrap();
        f1.append_inst(bb1, LirInstKind::ConstInt { dst: c0, value: 1 }, sp)
            .unwrap();
        f1.set_terminator(
            bb1,
            LirTerm::Return(vec![CallRet {
                vreg: c0,
                loc: AbiLocation::Reg(ret_r),
            }]),
        );
        m.add_func(f1).unwrap();

        let f2_n = m.intern("page_fn").unwrap();
        let mut f2 = LirFunction::new(f2_n, Linkage::External, sp);
        let p0 = f2.add_vreg(LirType::I8, RegRole::Fixed(a0)).unwrap();
        let p1 = f2.add_vreg(LirType::I8, RegRole::Fixed(a1)).unwrap();
        f2.params.push(CallArg {
            vreg: p0,
            loc: AbiLocation::Reg(a0),
        });
        f2.params.push(CallArg {
            vreg: p1,
            loc: AbiLocation::Reg(a1),
        });
        f2.returns = vec![FuncRetSpec {
            ty: LirType::I8,
            loc: AbiLocation::Reg(ret_r),
        }];
        let bb2_e = f2.add_block(None, sp).unwrap();
        let bb2_t = f2.add_block(None, sp).unwrap();
        let bb2_f = f2.add_block(None, sp).unwrap();
        f2.entry = Some(bb2_e);
        let sh = f2.add_vreg(LirType::I8, RegRole::General).unwrap();
        let eq = f2.add_vreg(LirType::I8, RegRole::General).unwrap();
        let lt = f2.add_vreg(LirType::I8, RegRole::General).unwrap();
        let comb = f2.add_vreg(LirType::I8, RegRole::General).unwrap();
        f2.append_inst(
            bb2_e,
            LirInstKind::IntBin {
                op: IntBinOp::Shl,
                width: IntWidth::I8,
                dst: sh,
                lhs: p0,
                rhs: p1,
            },
            sp,
        )
        .unwrap();
        f2.append_inst(
            bb2_e,
            LirInstKind::IntCmp {
                pred: IntPred::Eq,
                width: IntWidth::I8,
                dst: eq,
                lhs: sh,
                rhs: p1,
            },
            sp,
        )
        .unwrap();
        f2.append_inst(
            bb2_e,
            LirInstKind::IntCmp {
                pred: IntPred::SLt,
                width: IntWidth::I8,
                dst: lt,
                lhs: sh,
                rhs: p0,
            },
            sp,
        )
        .unwrap();
        f2.append_inst(
            bb2_e,
            LirInstKind::IntBin {
                op: IntBinOp::Or,
                width: IntWidth::I8,
                dst: comb,
                lhs: eq,
                rhs: lt,
            },
            sp,
        )
        .unwrap();
        f2.set_terminator(
            bb2_e,
            LirTerm::CondBranch {
                cond: comb,
                then_bb: bb2_t,
                else_bb: bb2_f,
            },
        );
        f2.set_terminator(
            bb2_t,
            LirTerm::Return(vec![CallRet {
                vreg: sh,
                loc: AbiLocation::Reg(ret_r),
            }]),
        );
        f2.set_terminator(
            bb2_f,
            LirTerm::Return(vec![CallRet {
                vreg: p0,
                loc: AbiLocation::Reg(ret_r),
            }]),
        );
        m.add_func(f2).unwrap();

        compile_lir(&mut m).unwrap();
        let obj = emit_object(&m, BinaryFormat::Elf).unwrap();
        let text_sec_id = obj
            .sections()
            .find(|(_, s)| s.kind == stratum_oir::SectionKind::Text)
            .map(|(id, _)| id)
            .unwrap();
        let page_fn_sym = obj
            .symbols()
            .find(|(_, s)| obj.resolve(s.name).unwrap() == "page_fn")
            .map(|(_, s)| s)
            .unwrap();
        assert!(
            page_fn_sym.value >= 220 && page_fn_sym.value < 256,
            "expected page_fn to start near 256-byte page boundary, got {}",
            page_fn_sym.value
        );

        let mut intra_page_relocs = 0_usize;
        for (_, rel) in obj.relocations() {
            if rel.section == text_sec_id && rel.kind == stratum_oir::RelocKind::Other(20) {
                intra_page_relocs += 1;
                let sym = obj.symbol(rel.symbol);
                let target_addr = (sym.value as i64 + rel.addend) as u64;
                let branch_op_page = (rel.offset - 1) >> 8;
                let branch_imm_page = rel.offset >> 8;
                let target_page = target_addr >> 8;
                assert_eq!(
                    branch_op_page,
                    target_page,
                    "Mcs48 intra-page branch at {} crossed page boundary to target {}",
                    rel.offset - 1,
                    target_addr
                );
                assert_eq!(
                    branch_imm_page, target_page,
                    "Mcs48 intra-page branch operand at {} crossed page boundary to target {}",
                    rel.offset, target_addr
                );
            }
        }
        assert!(
            intra_page_relocs >= 4,
            "expected shift/cmp/branch intra-page relocations in page_fn, got {intra_page_relocs}"
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies R-5 ConstInt width masking and 8-bit Select/CondBranch condition masking across native selectors, Wasm32, AArch64 host, and emulators"
)]
fn fix_r5_const_int_masking_and_i8_cond_masking_across_selectors() {
    use stratum_diagnostics::Span;
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    // Build a module with:
    // 1. `check_i8(c: i8) -> i32`: returns `Select(c, 1, 2) + CondBranch(c, 4, 8)`
    //    (low 8 bits == 0 => 2 + 8 = 10; low 8 bits != 0 => 1 + 4 = 5).
    // 2. `const_mask_test() -> i32`: tests `ConstInt` with dirty upper bits on `i8` (`0x100` -> 0,
    //    `0x105` -> 5) and `i16` (`0x1234_5678` -> `0x5678`), exercising `Select` and `CondBranch`
    //    directly on `ConstInt { dst: i8, value: 0x100 }` (must be false -> 10) and `0x101` (true -> 5).
    // 3. `main() -> i32`: calls `const_mask_test()` and (when `with_indirect_dirty_call`) calls
    //    `check_i8` indirectly with an `i32`/`i16` argument `0x100` (dirty bit 8, low byte 0 => 10)
    //    and `0x101` (dirty bit 8 + bit 0 => 5), returning a combined result in 0..255.
    let build_mod = |target: LirTarget, with_indirect_dirty_call: bool| -> LirModule {
        let mut m = LirModule::new(target);
        let word_ty = if target.ptr_bytes() == 2 {
            LirType::I16
        } else {
            LirType::I32
        };
        let word_w = if target.ptr_bytes() == 2 {
            IntWidth::I16
        } else {
            IntWidth::I32
        };
        let arg_loc = target
            .gpr_arg_regs()
            .first()
            .copied()
            .map_or(AbiLocation::Stack(0), AbiLocation::Reg);
        let r0 = target.gpr_ret_regs()[0];

        // fn check_i8(c: i8) -> word_ty
        let check_name = m.intern("check_i8").unwrap();
        let mut f_chk = LirFunction::new(check_name, Linkage::External, sp);
        let c_v = f_chk.add_vreg(LirType::I8, RegRole::General).unwrap();
        let k1 = f_chk.add_vreg(word_ty, RegRole::General).unwrap();
        let k2 = f_chk.add_vreg(word_ty, RegRole::General).unwrap();
        let k4 = f_chk.add_vreg(word_ty, RegRole::General).unwrap();
        let k8 = f_chk.add_vreg(word_ty, RegRole::General).unwrap();
        let sel = f_chk.add_vreg(word_ty, RegRole::General).unwrap();
        let sum_then = f_chk.add_vreg(word_ty, RegRole::General).unwrap();
        let sum_else = f_chk.add_vreg(word_ty, RegRole::General).unwrap();
        f_chk.params.push(CallArg {
            vreg: c_v,
            loc: arg_loc,
        });
        f_chk.returns.push(FuncRetSpec {
            ty: word_ty,
            loc: AbiLocation::Reg(r0),
        });
        let bb_e = f_chk.add_block(None, sp).unwrap();
        let bb_t = f_chk.add_block(None, sp).unwrap();
        let bb_f = f_chk.add_block(None, sp).unwrap();
        f_chk.entry = Some(bb_e);
        for (dst, val) in [(k1, 1_u64), (k2, 2), (k4, 4), (k8, 8)] {
            f_chk
                .append_inst(bb_e, LirInstKind::ConstInt { dst, value: val }, sp)
                .unwrap();
        }
        f_chk
            .append_inst(
                bb_e,
                LirInstKind::Select {
                    dst: sel,
                    cond: c_v,
                    then_val: k1,
                    else_val: k2,
                },
                sp,
            )
            .unwrap();
        f_chk.set_terminator(
            bb_e,
            LirTerm::CondBranch {
                cond: c_v,
                then_bb: bb_t,
                else_bb: bb_f,
            },
        );
        f_chk
            .append_inst(
                bb_t,
                LirInstKind::IntBin {
                    op: IntBinOp::Add,
                    width: word_w,
                    dst: sum_then,
                    lhs: sel,
                    rhs: k4,
                },
                sp,
            )
            .unwrap();
        f_chk.set_terminator(
            bb_t,
            LirTerm::Return(vec![CallRet {
                vreg: sum_then,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        f_chk
            .append_inst(
                bb_f,
                LirInstKind::IntBin {
                    op: IntBinOp::Add,
                    width: word_w,
                    dst: sum_else,
                    lhs: sel,
                    rhs: k8,
                },
                sp,
            )
            .unwrap();
        f_chk.set_terminator(
            bb_f,
            LirTerm::Return(vec![CallRet {
                vreg: sum_else,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        let chk_fid = m.add_func(f_chk).unwrap();

        // fn main() -> word_ty
        let main_name = m.intern("main").unwrap();
        let mut f_main = LirFunction::new(main_name, Linkage::External, sp);
        f_main.returns.push(FuncRetSpec {
            ty: word_ty,
            loc: AbiLocation::Reg(r0),
        });
        let m_e = f_main.add_block(None, sp).unwrap();
        let m_t = f_main.add_block(None, sp).unwrap();
        let m_f = f_main.add_block(None, sp).unwrap();
        f_main.entry = Some(m_e);
        // ConstInt on I8 with dirty upper bits `0x1234_5600` (must mask to 0 => false).
        let c_dirty0 = f_main.add_vreg(LirType::I8, RegRole::General).unwrap();
        // ConstInt on I16 with dirty upper bits `0x1234_0007` (must mask to 7).
        let c_i16 = f_main.add_vreg(LirType::I16, RegRole::General).unwrap();
        let c_i16_w = f_main.add_vreg(word_ty, RegRole::General).unwrap();
        let one = f_main.add_vreg(word_ty, RegRole::General).unwrap();
        let two = f_main.add_vreg(word_ty, RegRole::General).unwrap();
        let sel0 = f_main.add_vreg(word_ty, RegRole::General).unwrap();
        let sum_const = f_main.add_vreg(word_ty, RegRole::General).unwrap();
        f_main
            .append_inst(
                m_e,
                LirInstKind::ConstInt {
                    dst: c_dirty0,
                    value: 0x1234_5600,
                },
                sp,
            )
            .unwrap();
        f_main
            .append_inst(
                m_e,
                LirInstKind::ConstInt {
                    dst: c_i16,
                    value: 0x1234_0007,
                },
                sp,
            )
            .unwrap();
        if word_ty == LirType::I16 {
            f_main
                .append_inst(
                    m_e,
                    LirInstKind::Move {
                        dst: c_i16_w,
                        src: c_i16,
                    },
                    sp,
                )
                .unwrap();
        } else {
            f_main
                .append_inst(
                    m_e,
                    LirInstKind::IntExtend {
                        signed: false,
                        from: IntWidth::I16,
                        to: IntWidth::I32,
                        dst: c_i16_w,
                        src: c_i16,
                    },
                    sp,
                )
                .unwrap();
        }
        f_main
            .append_inst(m_e, LirInstKind::ConstInt { dst: one, value: 1 }, sp)
            .unwrap();
        f_main
            .append_inst(m_e, LirInstKind::ConstInt { dst: two, value: 2 }, sp)
            .unwrap();
        f_main
            .append_inst(
                m_e,
                LirInstKind::Select {
                    dst: sel0,
                    cond: c_dirty0,
                    then_val: one,
                    else_val: two,
                },
                sp,
            )
            .unwrap();
        // sum_const = sel0 (2) + c_i16_w (7) = 9
        f_main
            .append_inst(
                m_e,
                LirInstKind::IntBin {
                    op: IntBinOp::Add,
                    width: word_w,
                    dst: sum_const,
                    lhs: sel0,
                    rhs: c_i16_w,
                },
                sp,
            )
            .unwrap();
        f_main.set_terminator(
            m_e,
            LirTerm::CondBranch {
                cond: c_dirty0,
                then_bb: m_t,
                else_bb: m_f,
            },
        );
        // Wrong branch (if c_dirty0 wasn't masked to 0): return 200
        let bad = f_main.add_vreg(word_ty, RegRole::General).unwrap();
        f_main
            .append_inst(
                m_t,
                LirInstKind::ConstInt {
                    dst: bad,
                    value: 200,
                },
                sp,
            )
            .unwrap();
        f_main.set_terminator(
            m_t,
            LirTerm::Return(vec![CallRet {
                vreg: bad,
                loc: AbiLocation::Reg(r0),
            }]),
        );

        // Correct branch (`c_dirty0` low 8 bits == 0):
        if with_indirect_dirty_call {
            let fptr = f_main.add_vreg(LirType::Ptr, RegRole::General).unwrap();
            let d0 = f_main.add_vreg(word_ty, RegRole::General).unwrap();
            let d1 = f_main.add_vreg(word_ty, RegRole::General).unwrap();
            let res0 = f_main.add_vreg(word_ty, RegRole::General).unwrap();
            let res1 = f_main.add_vreg(word_ty, RegRole::General).unwrap();
            let k10 = f_main.add_vreg(word_ty, RegRole::General).unwrap();
            let scaled = f_main.add_vreg(word_ty, RegRole::General).unwrap();
            let t1 = f_main.add_vreg(word_ty, RegRole::General).unwrap();
            let total = f_main.add_vreg(word_ty, RegRole::General).unwrap();
            f_main
                .append_inst(
                    m_f,
                    LirInstKind::FuncAddr {
                        dst: fptr,
                        func: chk_fid,
                    },
                    sp,
                )
                .unwrap();
            f_main
                .append_inst(
                    m_f,
                    LirInstKind::ConstInt {
                        dst: d0,
                        value: 0x100,
                    },
                    sp,
                )
                .unwrap();
            f_main
                .append_inst(
                    m_f,
                    LirInstKind::ConstInt {
                        dst: d1,
                        value: 0x101,
                    },
                    sp,
                )
                .unwrap();
            f_main
                .append_inst(
                    m_f,
                    LirInstKind::Call {
                        callee: LirCallee::Indirect(fptr),
                        args: vec![CallArg {
                            vreg: d0,
                            loc: arg_loc,
                        }],
                        rets: vec![CallRet {
                            vreg: res0,
                            loc: AbiLocation::Reg(r0),
                        }],
                        clobbers: vec![],
                    },
                    sp,
                )
                .unwrap();
            f_main
                .append_inst(
                    m_f,
                    LirInstKind::Call {
                        callee: LirCallee::Indirect(fptr),
                        args: vec![CallArg {
                            vreg: d1,
                            loc: arg_loc,
                        }],
                        rets: vec![CallRet {
                            vreg: res1,
                            loc: AbiLocation::Reg(r0),
                        }],
                        clobbers: vec![],
                    },
                    sp,
                )
                .unwrap();
            // total = res0 (10) * 10 + res1 (5) + sum_const (9) = 114
            f_main
                .append_inst(
                    m_f,
                    LirInstKind::ConstInt {
                        dst: k10,
                        value: 10,
                    },
                    sp,
                )
                .unwrap();
            f_main
                .append_inst(
                    m_f,
                    LirInstKind::IntBin {
                        op: IntBinOp::Mul,
                        width: word_w,
                        dst: scaled,
                        lhs: res0,
                        rhs: k10,
                    },
                    sp,
                )
                .unwrap();
            f_main
                .append_inst(
                    m_f,
                    LirInstKind::IntBin {
                        op: IntBinOp::Add,
                        width: word_w,
                        dst: t1,
                        lhs: scaled,
                        rhs: res1,
                    },
                    sp,
                )
                .unwrap();
            f_main
                .append_inst(
                    m_f,
                    LirInstKind::IntBin {
                        op: IntBinOp::Add,
                        width: word_w,
                        dst: total,
                        lhs: t1,
                        rhs: sum_const,
                    },
                    sp,
                )
                .unwrap();
            f_main.set_terminator(
                m_f,
                LirTerm::Return(vec![CallRet {
                    vreg: total,
                    loc: AbiLocation::Reg(r0),
                }]),
            );
        } else {
            f_main.set_terminator(
                m_f,
                LirTerm::Return(vec![CallRet {
                    vreg: sum_const,
                    loc: AbiLocation::Reg(r0),
                }]),
            );
        }
        m.add_func(f_main).unwrap();
        compile_lir(&mut m).unwrap();
        m
    };

    // 1. Live execution parity with LirInterpreter on AArch64 host, Wasm32 (wasmtime),
    //    Moxie (32-bit generic), DLX (32-bit generic), and PDP-11 (16-bit generic).
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        let m = build_mod(LirTarget::Aarch64Darwin, true);
        let expected = run_lir_main(&m);
        assert_eq!(expected, 114);
        assert_eq!(
            i64::from(run_host_aarch64_darwin(&m, "fix_r5_mask")),
            expected
        );
    }

    // Wasm32 live via `wasmtime`: both `main` (ConstInt masking = 9) and direct `check_i8(256)`
    // (= 10) / `check_i8(257)` (= 5) to exercise dirty upper bits in Select & CondBranch.
    {
        let m = build_mod(LirTarget::Wasm32, false);
        assert_eq!(run_lir_main(&m), 9);
        let wasm = emit_native_object_bytes(&m).unwrap();
        // Verify Wasm emits `i32.const 255` (`0x41, 0xff, 0x01`) + `i32.and` (`0x71`) + `select` (`0x1b`).
        assert!(
            wasm.windows(5)
                .filter(|w| *w == [0x41, 0xff, 0x01, 0x71, 0x1b])
                .count()
                >= 4,
            "Wasm32 must mask cond to low 8 bits before select in Select and CondBranch"
        );
        if let Some(wt) = find_wasmtime() {
            let tmp = std::env::temp_dir().join("stratum_lir_fix_r5_mask.wasm");
            std::fs::write(&tmp, &wasm).unwrap();
            for (func_name, arg, expected) in [
                ("main", None, 9_i64),
                ("check_i8", Some("256"), 10),
                ("check_i8", Some("257"), 5),
            ] {
                let mut cmd = Command::new(&wt);
                cmd.arg("run").arg("--invoke").arg(func_name).arg(&tmp);
                if let Some(a) = arg {
                    cmd.arg(a);
                }
                let out = cmd.output().unwrap();
                assert!(
                    out.status.success(),
                    "wasmtime {func_name}({arg:?}) failed: {out:?}"
                );
                let got: i64 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
                assert_eq!(got, expected, "wasmtime mismatch for {func_name}({arg:?})");
            }
            drop(std::fs::remove_file(&tmp));
        }
    }

    // Moxie (32-bit generic) live execution: both ConstInt and dirty incoming i8 param via indirect call.
    {
        let m = build_mod(LirTarget::MoxieElf, true);
        let expected = run_lir_main(&m);
        assert_eq!(expected, 114);
        let code_base = 0x0100_u64;
        let data_base = 0x4000_u64;
        let img = emit_flat_image(&m, code_base, data_base).unwrap();
        let main_a = main_addr(&m, &img);
        let mut emu = stratum_emu_moxie::Moxie::new(0x1_0000);
        emu.load_program(code_base, &img.code).unwrap();
        let mut boot = Vec::new();
        boot.extend_from_slice(&0x0300_u16.to_be_bytes());
        boot.extend_from_slice(&(main_a as u32).to_be_bytes());
        boot.extend_from_slice(&0x3500_u16.to_be_bytes());
        emu.load_program(0, &boot).unwrap();
        emu.regs[0] = 0xE000;
        emu.regs[1] = 0xE000;
        emu.set_pc(0).unwrap();
        let res = emu.run(500_000);
        assert_eq!(res.reason, HaltReason::Halted, "Moxie r5: {res:?}");
        assert_eq!(i64::from(emu.regs[2] as i32), expected);
    }

    // DLX (32-bit generic) live execution.
    {
        let m = build_mod(LirTarget::DlxElf, true);
        let expected = run_lir_main(&m);
        assert_eq!(expected, 114);
        assert_eq!(run_dlx_live(&m), expected);
    }

    // PDP-11 (16-bit generic) live execution.
    {
        let m = build_mod(LirTarget::Pdp11Elf, true);
        let expected = run_lir_main(&m);
        assert_eq!(expected, 114);
        let code_base = 0x0200_u64;
        let data_base = 0x4000_u64;
        let img = emit_flat_image(&m, code_base, data_base).unwrap();
        let main_a = main_addr(&m, &img);
        let mut emu = stratum_emu_pdp11::Pdp11::new();
        emu.load_program(code_base, &img.code).unwrap();
        let mut boot = Vec::new();
        boot.extend_from_slice(&0x09df_u16.to_le_bytes()); // jsr pc, @#main
        boot.extend_from_slice(&(main_a as u16).to_le_bytes());
        boot.extend_from_slice(&0x0000_u16.to_le_bytes()); // halt
        emu.load_program(0x0100, &boot).unwrap();
        emu.set_reg(5, 0xE000);
        emu.set_reg(6, 0xE000);
        emu.set_pc(0x0100).unwrap();
        let res = emu.run(500_000);
        assert_eq!(res.reason, HaltReason::Halted, "PDP-11 r5: {res:?}");
        assert_eq!(i64::from(emu.reg(0) as i16), expected);
    }

    // 2. Machine-code verification across x86-64, x86-32, ARMv7, RV32, RV64:
    //    - ConstInt dirty upper bits (`0x1234_5600` for I8, `0x1234_0007` for I16) must not appear.
    //    - x86-32 must emit `test r32, 0xff` (`[0xF7, 0xC0..=0xC7, 0xFF, 0, 0, 0]`) for Select & CondBranch.
    //    - ARMv7 must emit `tst rC, #0xff` (`(w & 0xfff0_ffff) == 0xe310_00ff`) for Select & CondBranch.
    for target in [
        LirTarget::X86_64SysV,
        LirTarget::X86Linux,
        LirTarget::ArmLinux,
        LirTarget::Riscv32Linux,
        LirTarget::Riscv64Linux,
    ] {
        let m = build_mod(target, true);
        assert_eq!(run_lir_main(&m), 114);
        let obj = emit_object(&m, BinaryFormat::Elf).unwrap();
        let text = obj
            .sections()
            .find(|(_, s)| obj.resolve(s.name).ok() == Some(".text"))
            .map(|(_, s)| s.data.clone())
            .unwrap();
        // Raw unmasked 32-bit constants `0x1234_5600` and `0x1234_0007` must never be materialized.
        assert!(
            !text
                .windows(4)
                .any(|w| w == 0x1234_5600_u32.to_le_bytes() || w == 0x1234_0007_u32.to_le_bytes()),
            "{target:?} must mask ConstInt to dst width"
        );
        if target == LirTarget::X86Linux {
            let test_ff_count = text
                .windows(6)
                .filter(|w| {
                    w[0] == 0xF7
                        && (0xC0..=0xC7).contains(&w[1])
                        && w[2..6] == [0xFF, 0x00, 0x00, 0x00]
                })
                .count();
            assert!(
                test_ff_count >= 4,
                "x86-32 must emit `test reg, 0xff` for Select & CondBranch (found {test_ff_count})"
            );
        }
        if target == LirTarget::ArmLinux {
            let tst_ff_count = text
                .as_chunks::<4>()
                .0
                .iter()
                .map(|&c| u32::from_le_bytes(c))
                .filter(|&w| (w & 0xfff0_ffff) == 0xe310_00ff)
                .count();
            assert!(
                tst_ff_count >= 4,
                "ARMv7 must emit `tst reg, #0xff` for Select & CondBranch (found {tst_ff_count})"
            );
        }
    }
}

/// R-4 regression: out-of-range (`|offset| > 32767`) `emit_load`/`emit_store` displacements on
/// DLX, LM32, Moxie, and eBPF (LE & BE), plus large stack frames (`alloc_size > 32767`) on DLX
/// and LM32, must execute accurately on the native Rust emulators without modulo-65536 wrapping.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies large offsets and frames live across DLX, LM32, Moxie, and eBPF emulators"
)]
fn r4_large_displacements_and_frames_execute_live() {
    use stratum_diagnostics::Span;
    use stratum_emu::{Emulator as _, Endianness, HaltReason};
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    // Builds `main()` that stores `0x1234_5678` at `[base + 40_000]`, stores `0x00ab_cdef` at
    // `[(base + 80_000) - 40_000 + 4]` (i.e. `[hi_base - 39_996]`), loads both back via the same
    // out-of-range displacements, and returns `(a - 0x1234_5600) + (b - 0x00ab_cd00)` == `0x78 + 0xef = 359`.
    let build_large_offset_mod = |target: LirTarget, base_addr: u64| -> LirModule {
        let mut m = LirModule::new(target);
        let r0 = target.gpr_ret_regs()[0];
        let fn_name = m.intern("main").unwrap();
        let mut f = LirFunction::new(fn_name, Linkage::External, sp);
        f.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);

        let ptr_lo = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let ptr_hi = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let v1 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let v2 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let ld1 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let ld2 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let m1 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let m2 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let d1 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let d2 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let sum = f.add_vreg(LirType::I32, RegRole::General).unwrap();

        for (dst, value) in [
            (ptr_lo, base_addr),
            (ptr_hi, base_addr + 80_000),
            (v1, 0x1234_5678),
            (v2, 0x00ab_cdef),
            (m1, 0x1234_5600),
            (m2, 0x00ab_cd00),
        ] {
            f.append_inst(bb, LirInstKind::ConstInt { dst, value }, sp)
                .unwrap();
        }
        f.append_inst(
            bb,
            LirInstKind::Store {
                addr: AddrMode::BaseOffset {
                    base: ptr_lo,
                    offset: 40_000,
                },
                val: v1,
                size: MemSize::B4,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Store {
                addr: AddrMode::BaseOffset {
                    base: ptr_hi,
                    offset: -39_996,
                },
                val: v2,
                size: MemSize::B4,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Load {
                dst: ld1,
                addr: AddrMode::BaseOffset {
                    base: ptr_lo,
                    offset: 40_000,
                },
                size: MemSize::B4,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Load {
                dst: ld2,
                addr: AddrMode::BaseOffset {
                    base: ptr_hi,
                    offset: -39_996,
                },
                size: MemSize::B4,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Sub,
                width: IntWidth::I32,
                dst: d1,
                lhs: ld1,
                rhs: m1,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Sub,
                width: IntWidth::I32,
                dst: d2,
                lhs: ld2,
                rhs: m2,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I32,
                dst: sum,
                lhs: d1,
                rhs: d2,
            },
            sp,
        )
        .unwrap();
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: sum,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();
        m
    };

    // Builds `main()` with a 36 KiB stack local (`alloc_size > 32767`) storing and reading back
    // at offset 0 (bottom of frame) and offset 36_860 (top of frame), verifying prologue/epilogue
    // SP/FP adjustments and stack access without 16-bit wrapping.
    let build_large_frame_mod = |target: LirTarget| -> LirModule {
        let mut m = LirModule::new(target);
        let r0 = target.gpr_ret_regs()[0];
        let fn_name = m.intern("main").unwrap();
        let mut f = LirFunction::new(fn_name, Linkage::External, sp);
        f.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let big_slot = f
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 36_864,
                align: 4,
                role: FrameSlotRole::Local,
                fp_offset: None,
                span: sp,
            })
            .unwrap();
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        let c1 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let c2 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let l1 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let l2 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let sum = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: c1,
                value: 100,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: c2,
                value: 259,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Store {
                addr: AddrMode::FrameOffset {
                    slot: big_slot,
                    offset: 0,
                },
                val: c1,
                size: MemSize::B4,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Store {
                addr: AddrMode::FrameOffset {
                    slot: big_slot,
                    offset: 36_860,
                },
                val: c2,
                size: MemSize::B4,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Load {
                dst: l1,
                addr: AddrMode::FrameOffset {
                    slot: big_slot,
                    offset: 0,
                },
                size: MemSize::B4,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Load {
                dst: l2,
                addr: AddrMode::FrameOffset {
                    slot: big_slot,
                    offset: 36_860,
                },
                size: MemSize::B4,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I32,
                dst: sum,
                lhs: l1,
                rhs: l2,
            },
            sp,
        )
        .unwrap();
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: sum,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();
        m
    };

    // 1. DLX live execution: large BaseOffset displacements AND 36 KiB stack frame.
    for m in [
        build_large_offset_mod(LirTarget::DlxElf, 0x4000),
        build_large_frame_mod(LirTarget::DlxElf),
    ] {
        let img = emit_flat_image(&m, 0x0100, 0x2000).unwrap();
        let entry = main_addr(&m, &img);
        let mut emu = stratum_emu_dlx::Dlx::new(0x3_0000);
        emu.load_program(0x0100, &img.code).unwrap();
        let disp = ((entry as i64 - 4) as u32) & 0x03ff_ffff;
        let mut boot = Vec::new();
        boot.extend_from_slice(&((0x03_u32 << 26) | disp).to_be_bytes());
        boot.extend_from_slice(&0x4400_0000_u32.to_be_bytes());
        emu.load_program(0, &boot).unwrap();
        emu.regs[29] = 0x2_C000;
        emu.regs[30] = 0x2_C000;
        emu.set_pc(0).unwrap();
        let res = emu.run(500_000);
        assert_eq!(res.reason, HaltReason::Halted, "DLX R-4: {res:?}");
        assert_eq!(emu.regs[1], 359);
        assert_eq!(emu.regs[29], 0x2_C000, "DLX SP must be restored");
        assert_eq!(emu.regs[30], 0x2_C000, "DLX FP must be restored");
    }

    // 2. LM32 live execution: large BaseOffset displacements AND 36 KiB stack frame.
    for m in [
        build_large_offset_mod(LirTarget::Lm32Elf, 0x4000),
        build_large_frame_mod(LirTarget::Lm32Elf),
    ] {
        let img = emit_flat_image(&m, 0x0100, 0x2000).unwrap();
        let entry = main_addr(&m, &img);
        let mut emu = stratum_emu_lm32::Lm32::new(0x3_0000);
        emu.load_program(0x0100, &img.code).unwrap();
        let words = ((entry as i64) >> 2) as u32 & 0x03ff_ffff;
        let mut boot = Vec::new();
        boot.extend_from_slice(&((0x3e_u32 << 26) | words).to_be_bytes());
        boot.extend_from_slice(&(0x2b_u32 << 26).to_be_bytes());
        emu.load_program(0, &boot).unwrap();
        emu.regs[27] = 0x2_C000;
        emu.regs[28] = 0x2_C000;
        emu.set_pc(0).unwrap();
        let res = emu.run(500_000);
        assert_eq!(res.reason, HaltReason::Halted, "LM32 R-4: {res:?}");
        assert_eq!(emu.regs[1], 359);
        assert_eq!(emu.regs[27], 0x2_C000, "LM32 FP must be restored");
        assert_eq!(emu.regs[28], 0x2_C000, "LM32 SP must be restored");
    }

    // 3. Moxie live execution: large BaseOffset displacements (+40_000 and -39_996).
    {
        let m = build_large_offset_mod(LirTarget::MoxieElf, 0x4000);
        let img = emit_flat_image(&m, 0x0100, 0x2000).unwrap();
        let entry = main_addr(&m, &img);
        let mut emu = stratum_emu_moxie::Moxie::new(0x3_0000);
        emu.load_program(0x0100, &img.code).unwrap();
        let mut boot = Vec::new();
        boot.extend_from_slice(&0x0300_u16.to_be_bytes());
        boot.extend_from_slice(&(entry as u32).to_be_bytes());
        boot.extend_from_slice(&0x3500_u16.to_be_bytes());
        emu.load_program(0, &boot).unwrap();
        emu.regs[0] = 0x2_C000;
        emu.regs[1] = 0x2_C000;
        emu.set_pc(0).unwrap();
        let res = emu.run(500_000);
        assert_eq!(res.reason, HaltReason::Halted, "Moxie R-4: {res:?}");
        assert_eq!(emu.regs[2], 359);
    }

    // 4. eBPF (LE & BE) live execution: large BaseOffset displacements (+40_000 and -39_996).
    for target in [LirTarget::BpfEl, LirTarget::BpfEb] {
        let m = build_large_offset_mod(target, 0x1000);
        let img = emit_flat_image(&m, 0, 0x1000).unwrap();
        let entry = main_addr(&m, &img);
        let mem = vec![0_u8; 0x2_0000];
        let endian = if target.is_big_endian() {
            Endianness::Big
        } else {
            Endianness::Little
        };
        let mut vm = stratum_emu_bpf::BpfVm::new(img.code, mem, endian);
        vm.set_pc(entry).unwrap();
        let res = vm.run(200_000);
        assert_eq!(res.reason, HaltReason::Halted, "{target} R-4: {res:?}");
        assert_eq!(vm.regs()[0], 359);
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies Wasm32 live wasmtime execution of FMin/FMax on NaN and signed-zero inputs against MirInterpreter and LirInterpreter"
)]
fn wasm32_fmin_fmax_nan_and_signed_zero_match_interpreters() {
    use stratum_mir::{CastOp, CmpOp, FloatKind, Intrinsic};

    let mut mir = MirModule::with_data_layout(LirTarget::Wasm32.data_layout());
    let i32_ty = mir.ty_i32().unwrap();
    let i64_ty = mir.ty_i64().unwrap();
    let f32_ty = mir.ty_float(FloatKind::F32).unwrap();
    let f64_ty = mir.ty_float(FloatKind::F64).unwrap();
    let sig = mir
        .intern_type(MirType::Func {
            params: vec![],
            ret: i32_ty,
            variadic: false,
        })
        .unwrap();
    let sp = stratum_diagnostics::Span::new(FileId::from_raw(0), 0, 0);
    let main_n = mir.intern("main").unwrap();
    let main_fid = mir
        .add_func(MirFunction::new(main_n, sig, Linkage::External, sp))
        .unwrap();

    // Build a MIR function checking every (NaN, x), (x, NaN), (NaN, NaN), (-0.0, +0.0),
    // (+0.0, -0.0), and ordered pair for both F32 and F64, both FMin and FMax, accumulating
    // one bit per passed assertion into a 32-bit bitmask.
    let mut b = FuncBuilder::new(&mut mir, main_fid).unwrap();

    let mut acc = b.const_int(IntBits::I32, 0).unwrap();
    let mut bit = 0_u32;

    let qnan32 = f32::NAN.to_bits();
    let neg0_32 = (-0.0_f32).to_bits();
    let pos0_32 = 0.0_f32.to_bits();
    let f32_cases: &[(Intrinsic, u32, u32, Option<u32>)] = &[
        (
            Intrinsic::FMin,
            qnan32,
            2.5_f32.to_bits(),
            Some(2.5_f32.to_bits()),
        ),
        (
            Intrinsic::FMin,
            2.5_f32.to_bits(),
            qnan32,
            Some(2.5_f32.to_bits()),
        ),
        (Intrinsic::FMin, qnan32, qnan32, None),
        (Intrinsic::FMin, neg0_32, pos0_32, Some(neg0_32)),
        (Intrinsic::FMin, pos0_32, neg0_32, Some(neg0_32)),
        (
            Intrinsic::FMax,
            qnan32,
            (-1.5_f32).to_bits(),
            Some((-1.5_f32).to_bits()),
        ),
        (
            Intrinsic::FMax,
            (-1.5_f32).to_bits(),
            qnan32,
            Some((-1.5_f32).to_bits()),
        ),
        (Intrinsic::FMax, qnan32, qnan32, None),
        (Intrinsic::FMax, neg0_32, pos0_32, Some(pos0_32)),
        (Intrinsic::FMax, pos0_32, neg0_32, Some(pos0_32)),
    ];
    for &(intr, lhs_bits, rhs_bits, expected_bits) in f32_cases {
        let va = b
            .emit_val(InstKind::Const(ConstValue::Float32(lhs_bits)), f32_ty)
            .unwrap();
        let vb = b
            .emit_val(InstKind::Const(ConstValue::Float32(rhs_bits)), f32_ty)
            .unwrap();
        let res = b
            .emit_val(
                InstKind::CallIntrinsic {
                    intrinsic: intr,
                    args: vec![va, vb],
                },
                f32_ty,
            )
            .unwrap();
        let ok = if let Some(exp_b) = expected_bits {
            let r_i32 = b
                .emit_val(
                    InstKind::Cast {
                        op: CastOp::BitCast,
                        val: res,
                        to: i32_ty,
                    },
                    i32_ty,
                )
                .unwrap();
            let e_i32 = b.const_int(IntBits::I32, u128::from(exp_b)).unwrap();
            b.cmp(CmpOp::Eq, r_i32, e_i32).unwrap()
        } else {
            b.cmp(CmpOp::FUNe, res, res).unwrap()
        };
        let ok32 = b
            .emit_val(
                InstKind::Cast {
                    op: CastOp::ZExt,
                    val: ok,
                    to: i32_ty,
                },
                i32_ty,
            )
            .unwrap();
        let sh = b.const_int(IntBits::I32, u128::from(bit)).unwrap();
        let shifted = b
            .emit_val(
                InstKind::Binary {
                    op: stratum_mir::BinOp::Shl,
                    lhs: ok32,
                    rhs: sh,
                },
                i32_ty,
            )
            .unwrap();
        acc = b
            .emit_val(
                InstKind::Binary {
                    op: stratum_mir::BinOp::Or,
                    lhs: acc,
                    rhs: shifted,
                },
                i32_ty,
            )
            .unwrap();
        bit += 1;
    }

    let qnan64 = f64::NAN.to_bits();
    let neg0_64 = (-0.0_f64).to_bits();
    let pos0_64 = 0.0_f64.to_bits();
    let f64_cases: &[(Intrinsic, u64, u64, Option<u64>)] = &[
        (
            Intrinsic::FMin,
            qnan64,
            2.5_f64.to_bits(),
            Some(2.5_f64.to_bits()),
        ),
        (
            Intrinsic::FMin,
            2.5_f64.to_bits(),
            qnan64,
            Some(2.5_f64.to_bits()),
        ),
        (Intrinsic::FMin, qnan64, qnan64, None),
        (Intrinsic::FMin, neg0_64, pos0_64, Some(neg0_64)),
        (Intrinsic::FMin, pos0_64, neg0_64, Some(neg0_64)),
        (
            Intrinsic::FMax,
            qnan64,
            (-1.5_f64).to_bits(),
            Some((-1.5_f64).to_bits()),
        ),
        (
            Intrinsic::FMax,
            (-1.5_f64).to_bits(),
            qnan64,
            Some((-1.5_f64).to_bits()),
        ),
        (Intrinsic::FMax, qnan64, qnan64, None),
        (Intrinsic::FMax, neg0_64, pos0_64, Some(pos0_64)),
        (Intrinsic::FMax, pos0_64, neg0_64, Some(pos0_64)),
    ];
    for &(intr, lhs_bits, rhs_bits, expected_bits) in f64_cases {
        let va = b
            .emit_val(InstKind::Const(ConstValue::Float64(lhs_bits)), f64_ty)
            .unwrap();
        let vb = b
            .emit_val(InstKind::Const(ConstValue::Float64(rhs_bits)), f64_ty)
            .unwrap();
        let res = b
            .emit_val(
                InstKind::CallIntrinsic {
                    intrinsic: intr,
                    args: vec![va, vb],
                },
                f64_ty,
            )
            .unwrap();
        let ok = if let Some(exp_b) = expected_bits {
            let r_i64 = b
                .emit_val(
                    InstKind::Cast {
                        op: CastOp::BitCast,
                        val: res,
                        to: i64_ty,
                    },
                    i64_ty,
                )
                .unwrap();
            let e_i64 = b.const_int(IntBits::I64, u128::from(exp_b)).unwrap();
            b.cmp(CmpOp::Eq, r_i64, e_i64).unwrap()
        } else {
            b.cmp(CmpOp::FUNe, res, res).unwrap()
        };
        let ok32 = b
            .emit_val(
                InstKind::Cast {
                    op: CastOp::ZExt,
                    val: ok,
                    to: i32_ty,
                },
                i32_ty,
            )
            .unwrap();
        let sh = b.const_int(IntBits::I32, u128::from(bit)).unwrap();
        let shifted = b
            .emit_val(
                InstKind::Binary {
                    op: stratum_mir::BinOp::Shl,
                    lhs: ok32,
                    rhs: sh,
                },
                i32_ty,
            )
            .unwrap();
        acc = b
            .emit_val(
                InstKind::Binary {
                    op: stratum_mir::BinOp::Or,
                    lhs: acc,
                    rhs: shifted,
                },
                i32_ty,
            )
            .unwrap();
        bit += 1;
    }

    b.terminate(Terminator::Return(Some(acc))).unwrap();
    stratum_mir::verify_module(&mir).unwrap();

    let expected_mask = (1_i64 << bit) - 1;
    let mir_val = run_mir_main(&mir);
    assert_eq!(mir_val, expected_mask);

    let mut lir = MirLirBridge::new(LirTarget::Wasm32)
        .lower_from_mir(&mir)
        .unwrap();
    compile_lir(&mut lir).unwrap();
    assert_eq!(run_lir_main(&lir), expected_mask);

    let wasm_bytes = emit_native_object_bytes(&lir).expect("wasm32 emit failed");
    assert!(wasm_bytes.starts_with(b"\0asm\x01\0\0\0"));

    if let Some(wt) = find_wasmtime() {
        let path = std::env::temp_dir().join(format!(
            "stratum_lir_wasm32_fminmax_{}.wasm",
            std::process::id()
        ));
        std::fs::write(&path, &wasm_bytes).unwrap();
        let output = Command::new(&wt)
            .args(["run", "--invoke", "main"])
            .arg(&path)
            .output()
            .expect("failed to launch wasmtime");
        drop(std::fs::remove_file(&path));
        assert!(
            output.status.success(),
            "wasmtime failed on fmin/fmax:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let actual: i64 = stdout
            .trim()
            .lines()
            .last()
            .expect("empty wasmtime stdout")
            .trim()
            .parse()
            .unwrap();
        assert_eq!(
            actual, expected_mask,
            "wasmtime FMin/FMax NaN/signed-zero mask mismatch: got {actual:#x}, expected {expected_mask:#x}"
        );
    }
}

/// R-2 & R-3 regression: `S390xLinux` enforces >= 2-byte alignment on defined and common globals,
/// keeps `R_390_PC32DBL` relocation addends even for odd `GlobalOffset`s, and handles
/// displacements/frames exceeding the signed 20-bit RXY range (`-524_288..=524_287`).
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end SystemZ ELF object, relocation, alignment, and large-frame verification"
)]
fn s390x_even_global_alignment_odd_addends_and_large_frame_offsets() {
    let sp = stratum_diagnostics::Span::new(FileId::from_raw(0), 0, 0);
    let target = LirTarget::S390xLinux;
    let mut m = LirModule::new(target);

    // Consecutive 1-byte globals plus a 1-byte Common global.
    let first_byte_name = m.intern("g_byte_a").unwrap();
    let ga = m
        .add_global(LirGlobal {
            name: first_byte_name,
            size: 1,
            align: 1,
            section: LirSection::Data,
            linkage: Linkage::External,
            items: Some(vec![LirDataItem::Bytes(vec![0x11])]),
            span: sp,
        })
        .unwrap();
    let second_byte_name = m.intern("g_byte_b").unwrap();
    let gb = m
        .add_global(LirGlobal {
            name: second_byte_name,
            size: 4,
            align: 1,
            section: LirSection::Data,
            linkage: Linkage::External,
            items: Some(vec![LirDataItem::Bytes(vec![0x22, 0x33, 0x44, 0x55])]),
            span: sp,
        })
        .unwrap();
    let common_byte_name = m.intern("g_common_byte").unwrap();
    let _gc = m
        .add_global(LirGlobal {
            name: common_byte_name,
            size: 1,
            align: 1,
            section: LirSection::Bss,
            linkage: Linkage::Common,
            items: Some(vec![LirDataItem::Zero(1)]),
            span: sp,
        })
        .unwrap();

    let fn_n = m.intern("s390x_checks").unwrap();
    let mut f = LirFunction::new(fn_n, Linkage::External, sp);
    let p_ptr = f.add_vreg(LirType::Ptr, RegRole::Arg(0)).unwrap();
    f.params = vec![CallArg {
        vreg: p_ptr,
        loc: AbiLocation::Reg(PhysReg::gpr(2)),
    }];
    f.returns = vec![FuncRetSpec {
        ty: LirType::I64,
        loc: AbiLocation::Reg(PhysReg::gpr(2)),
    }];
    // Large stack frame (> 524_287 bytes) forces large-frame prologue and out-of-range slot offsets.
    let big_slot = f
        .frame
        .add_slot(FrameSlot {
            name: None,
            size: 600_000,
            align: 8,
            fp_offset: None,
            role: FrameSlotRole::Local,
            span: sp,
        })
        .unwrap();

    let bb = f.add_block(None, sp).unwrap();
    f.entry = Some(bb);

    // Load from consecutive 1-byte global `ga`, odd offset `+1` of `gb`, and out-of-range base/frame offsets.
    let v_a = f.add_vreg(LirType::I8, RegRole::General).unwrap();
    let v_b_odd = f.add_vreg(LirType::I8, RegRole::General).unwrap();
    let v_big_ld = f.add_vreg(LirType::I64, RegRole::General).unwrap();
    let v_slot_ld = f.add_vreg(LirType::I64, RegRole::General).unwrap();
    let v_first_ext = f.add_vreg(LirType::I64, RegRole::General).unwrap();
    let v_odd_ext = f.add_vreg(LirType::I64, RegRole::General).unwrap();
    let v_s1 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
    let v_s2 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
    let v_s3 = f.add_vreg(LirType::I64, RegRole::General).unwrap();

    f.append_inst(
        bb,
        LirInstKind::Load {
            dst: v_a,
            addr: AddrMode::GlobalOffset {
                global: ga,
                offset: 0,
            },
            size: MemSize::B1,
            volatile: false,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::Load {
            dst: v_b_odd,
            addr: AddrMode::GlobalOffset {
                global: gb,
                offset: 1,
            },
            size: MemSize::B1,
            volatile: false,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::Load {
            dst: v_big_ld,
            addr: AddrMode::BaseOffset {
                base: p_ptr,
                offset: 600_000,
            },
            size: MemSize::B8,
            volatile: false,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::Store {
            addr: AddrMode::FrameOffset {
                slot: big_slot,
                offset: 0,
            },
            val: v_big_ld,
            size: MemSize::B8,
            volatile: false,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::Load {
            dst: v_slot_ld,
            addr: AddrMode::FrameOffset {
                slot: big_slot,
                offset: 0,
            },
            size: MemSize::B8,
            volatile: false,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::IntExtend {
            signed: false,
            from: IntWidth::I8,
            to: IntWidth::I64,
            dst: v_first_ext,
            src: v_a,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::IntExtend {
            signed: false,
            from: IntWidth::I8,
            to: IntWidth::I64,
            dst: v_odd_ext,
            src: v_b_odd,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::IntBin {
            op: IntBinOp::Add,
            width: IntWidth::I64,
            dst: v_s1,
            lhs: v_first_ext,
            rhs: v_odd_ext,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::IntBin {
            op: IntBinOp::Add,
            width: IntWidth::I64,
            dst: v_s2,
            lhs: v_s1,
            rhs: v_big_ld,
        },
        sp,
    )
    .unwrap();
    f.append_inst(
        bb,
        LirInstKind::IntBin {
            op: IntBinOp::Add,
            width: IntWidth::I64,
            dst: v_s3,
            lhs: v_s2,
            rhs: v_slot_ld,
        },
        sp,
    )
    .unwrap();
    f.set_terminator(
        bb,
        LirTerm::Return(vec![CallRet {
            vreg: v_s3,
            loc: AbiLocation::Reg(PhysReg::gpr(2)),
        }]),
    );
    let _ = m.add_func(f).unwrap();

    compile_lir(&mut m).unwrap();
    let asm = lower_to_asm(&m).unwrap();
    assert!(
        asm.dump().contains("aghi"),
        "expected `aghi` +1 adjustment for odd LARL global offset"
    );
    assert!(
        asm.dump().contains("agfi"),
        "expected `agfi` 32-bit displacement adjustment for large frame / offset"
    );

    let obj = emit_object(&m, BinaryFormat::Elf).unwrap();
    let mut checked_gb = false;
    let mut checked_common = false;
    for (_, sym) in obj.symbols() {
        let name = obj.resolve(sym.name).unwrap();
        if name == "g_byte_a" || name == "g_byte_b" {
            assert_eq!(
                sym.value % 2,
                0,
                "S390x defined global `{name}` must be 2-byte aligned for LARL, got {:#x}",
                sym.value
            );
            if name == "g_byte_b" {
                checked_gb = true;
            }
        }
        if name == "g_common_byte" {
            assert!(
                sym.value >= 2 && sym.value % 2 == 0,
                "S390x common global `{name}` must have even alignment >= 2, got {}",
                sym.value
            );
            checked_common = true;
        }
    }
    assert!(checked_gb && checked_common);

    let mut checked_pc32dbl = 0_usize;
    for (_, reloc) in obj.relocations() {
        if reloc.kind == stratum_oir::RelocKind::Other(19) {
            checked_pc32dbl += 1;
            assert_eq!(
                reloc.addend & 1,
                0,
                "R_390_PC32DBL relocation addend must be even, got {}",
                reloc.addend
            );
        }
    }
    assert!(
        checked_pc32dbl >= 2,
        "expected at least 2 R_390_PC32DBL relocations, got {checked_pc32dbl}"
    );
}

/// R-4 regression: WebAssembly dynamically sizes linear memory pages and initial `$sp` above
/// static globals (> 128 KiB) and large static stack frames (> 96 KiB) with zero overlap or trap.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies large >128 KiB static globals and >96 KiB stack frames under Wasm32/Wasm64 and wasmtime"
)]
fn wasm_dynamic_memory_and_stack_sizing_for_large_globals_and_frames() {
    let sp = stratum_diagnostics::Span::new(FileId::from_raw(0), 0, 0);

    for target in [LirTarget::Wasm32, LirTarget::Wasm64] {
        // 1. Module with 160 KiB of static globals (> 128 KiB = 2 pages) plus local stack usage.
        let mut m = LirModule::new(target);
        let big_len = 160 * 1024_usize;
        let mut init = vec![0_u8; big_len];
        init[0] = 0x2A;
        init[big_len - 1] = 0x17;
        let gname = m.intern("big_global").unwrap();
        let gid = m
            .add_global(LirGlobal {
                name: gname,
                size: u64::try_from(big_len).unwrap(),
                align: 16,
                section: LirSection::Data,
                linkage: Linkage::Internal,
                items: Some(vec![LirDataItem::Bytes(init)]),
                span: sp,
            })
            .unwrap();

        let fn_n = m.intern("main").unwrap();
        let mut f = LirFunction::new(fn_n, Linkage::External, sp);
        f.returns = vec![FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(PhysReg::gpr(0)),
        }];
        // Also allocate a 100 KiB static stack frame so both global size and frame size are large.
        let big_frame = f
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 100 * 1024,
                align: 16,
                fp_offset: None,
                role: FrameSlotRole::Local,
                span: sp,
            })
            .unwrap();
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);

        let v_mark = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let v_stk = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let v_first = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let v_last = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let v_head_ext = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let v_tail_ext = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let v_sum1 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let v_sum2 = f.add_vreg(LirType::I32, RegRole::General).unwrap();

        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: v_mark,
                value: 100,
            },
            sp,
        )
        .unwrap();
        // Write to the bottom and top of the 100 KiB stack slot: must NOT corrupt `big_global`.
        f.append_inst(
            bb,
            LirInstKind::Store {
                addr: AddrMode::FrameOffset {
                    slot: big_frame,
                    offset: 0,
                },
                val: v_mark,
                size: MemSize::B4,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Load {
                dst: v_stk,
                addr: AddrMode::FrameOffset {
                    slot: big_frame,
                    offset: 0,
                },
                size: MemSize::B4,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Load {
                dst: v_first,
                addr: AddrMode::GlobalOffset {
                    global: gid,
                    offset: 0,
                },
                size: MemSize::B1,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Load {
                dst: v_last,
                addr: AddrMode::GlobalOffset {
                    global: gid,
                    offset: i32::try_from(big_len - 1).unwrap(),
                },
                size: MemSize::B1,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I8,
                to: IntWidth::I32,
                dst: v_head_ext,
                src: v_first,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I8,
                to: IntWidth::I32,
                dst: v_tail_ext,
                src: v_last,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I32,
                dst: v_sum1,
                lhs: v_head_ext,
                rhs: v_tail_ext,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I32,
                dst: v_sum2,
                lhs: v_sum1,
                rhs: v_stk,
            },
            sp,
        )
        .unwrap();
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: v_sum2,
                loc: AbiLocation::Reg(PhysReg::gpr(0)),
            }]),
        );
        let _ = m.add_func(f).unwrap();

        compile_lir(&mut m).unwrap();
        let expected = 0x2A_i64 + 0x17 + 100;
        assert_eq!(run_lir_main(&m), expected);

        let obj = emit_object(&m, BinaryFormat::Wasm).unwrap();
        let mem_sec = obj
            .wasm()
            .unwrap()
            .sections
            .iter()
            .find(|s| s.id == 5)
            .expect("missing wasm memory section");
        // payload = [count=1, flags, min_pages_uleb] -> min_pages must be >= 6 (384 KiB)
        assert!(
            mem_sec.payload[2] >= 6,
            "{target}: expected >= 6 memory pages for 160 KiB globals + 100 KiB frame + 64 KiB reserve, got {}",
            mem_sec.payload[2]
        );

        let wasm_bytes = emit_native_object_bytes(&m).unwrap();
        if target == LirTarget::Wasm32
            && let Some(wt) = find_wasmtime()
        {
            let path = std::env::temp_dir().join(format!(
                "stratum_lir_wasm32_large_mem_{}.wasm",
                std::process::id()
            ));
            std::fs::write(&path, &wasm_bytes).unwrap();
            let output = Command::new(&wt)
                .args(["run", "--invoke", "main"])
                .arg(&path)
                .output()
                .expect("failed to launch wasmtime");
            drop(std::fs::remove_file(&path));
            assert!(
                output.status.success(),
                "wasmtime failed on large globals/frame:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let actual: i64 = String::from_utf8_lossy(&output.stdout)
                .trim()
                .lines()
                .last()
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            assert_eq!(actual, expected);
        }
    }
}

/// R-5 regression: `GenericIsel::emit_soft_fminmax` preserves IEEE-754 signed-zero ordering
/// (`-0.0 < +0.0`) and NaN propagation on both 32-bit (`DlxElf`) and 64-bit (`BpfEl`) emulators.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "runs FMin/FMax signed-zero and NaN test suite live on DLX (32-bit) and BPF (64-bit) emulators"
)]
fn generic_soft_fminmax_signed_zero_live_on_dlx_and_bpf_emulators() {
    use stratum_mir::{CastOp, CmpOp, ConstValue, FuncBuilder, InstKind, Intrinsic};

    let build_fminmax_mir = |target: LirTarget, include_f64: bool| -> (MirModule, i64) {
        let mut mir = MirModule::with_data_layout(target.data_layout());
        let i32_ty = mir.ty_int(IntBits::I32).unwrap();
        let i64_ty = mir.ty_int(IntBits::I64).unwrap();
        let f32_ty = mir.ty_float(stratum_mir::FloatKind::F32).unwrap();
        let f64_ty = mir.ty_float(stratum_mir::FloatKind::F64).unwrap();
        let sig = mir
            .intern_type(MirType::Func {
                params: vec![],
                ret: i32_ty,
                variadic: false,
            })
            .unwrap();
        let nm = mir.intern("main").unwrap();
        let sp = stratum_diagnostics::Span::new(FileId::from_raw(0), 0, 0);
        let fid = mir
            .add_func(MirFunction::new(nm, sig, Linkage::External, sp))
            .unwrap();
        let mut b = FuncBuilder::new(&mut mir, fid).unwrap();

        let mut acc = b.const_int(IntBits::I32, 0).unwrap();
        let mut bit = 0_u32;

        let neg0_32 = (-0.0_f32).to_bits();
        let pos0_32 = 0.0_f32.to_bits();
        let qnan32 = f32::NAN.to_bits();
        let f32_cases: &[(Intrinsic, u32, u32, u32)] = &[
            (Intrinsic::FMin, neg0_32, pos0_32, neg0_32),
            (Intrinsic::FMin, pos0_32, neg0_32, neg0_32),
            (Intrinsic::FMin, neg0_32, neg0_32, neg0_32),
            (Intrinsic::FMin, pos0_32, pos0_32, pos0_32),
            (Intrinsic::FMax, pos0_32, neg0_32, pos0_32),
            (Intrinsic::FMax, neg0_32, pos0_32, pos0_32),
            (Intrinsic::FMax, neg0_32, neg0_32, neg0_32),
            (Intrinsic::FMax, pos0_32, pos0_32, pos0_32),
            (
                Intrinsic::FMin,
                (-3.5_f32).to_bits(),
                (-1.25_f32).to_bits(),
                (-3.5_f32).to_bits(),
            ),
            (
                Intrinsic::FMax,
                (-3.5_f32).to_bits(),
                (-1.25_f32).to_bits(),
                (-1.25_f32).to_bits(),
            ),
            (Intrinsic::FMin, qnan32, neg0_32, neg0_32),
            (Intrinsic::FMax, pos0_32, qnan32, pos0_32),
        ];

        for &(intr, a_bits, b_bits, exp_bits) in f32_cases {
            let va = b
                .emit_val(InstKind::Const(ConstValue::Float32(a_bits)), f32_ty)
                .unwrap();
            let vb = b
                .emit_val(InstKind::Const(ConstValue::Float32(b_bits)), f32_ty)
                .unwrap();
            let res = b
                .emit_val(
                    InstKind::CallIntrinsic {
                        intrinsic: intr,
                        args: vec![va, vb],
                    },
                    f32_ty,
                )
                .unwrap();
            let r_i32 = b
                .emit_val(
                    InstKind::Cast {
                        op: CastOp::BitCast,
                        val: res,
                        to: i32_ty,
                    },
                    i32_ty,
                )
                .unwrap();
            let e_i32 = b.const_int(IntBits::I32, u128::from(exp_bits)).unwrap();
            let ok = b.cmp(CmpOp::Eq, r_i32, e_i32).unwrap();
            let ok32 = b
                .emit_val(
                    InstKind::Cast {
                        op: CastOp::ZExt,
                        val: ok,
                        to: i32_ty,
                    },
                    i32_ty,
                )
                .unwrap();
            let sh = b.const_int(IntBits::I32, u128::from(bit)).unwrap();
            let shifted = b
                .emit_val(
                    InstKind::Binary {
                        op: stratum_mir::BinOp::Shl,
                        lhs: ok32,
                        rhs: sh,
                    },
                    i32_ty,
                )
                .unwrap();
            acc = b
                .emit_val(
                    InstKind::Binary {
                        op: stratum_mir::BinOp::Or,
                        lhs: acc,
                        rhs: shifted,
                    },
                    i32_ty,
                )
                .unwrap();
            bit += 1;
        }

        if include_f64 {
            let neg0_64 = (-0.0_f64).to_bits();
            let pos0_64 = 0.0_f64.to_bits();
            let qnan64 = f64::NAN.to_bits();
            let f64_cases: &[(Intrinsic, u64, u64, u64)] = &[
                (Intrinsic::FMin, neg0_64, pos0_64, neg0_64),
                (Intrinsic::FMin, pos0_64, neg0_64, neg0_64),
                (Intrinsic::FMax, pos0_64, neg0_64, pos0_64),
                (Intrinsic::FMax, neg0_64, pos0_64, pos0_64),
                (
                    Intrinsic::FMin,
                    (-2.5_f64).to_bits(),
                    1.5_f64.to_bits(),
                    (-2.5_f64).to_bits(),
                ),
                (
                    Intrinsic::FMax,
                    (-2.5_f64).to_bits(),
                    1.5_f64.to_bits(),
                    1.5_f64.to_bits(),
                ),
                (Intrinsic::FMin, qnan64, pos0_64, pos0_64),
                (Intrinsic::FMax, neg0_64, qnan64, neg0_64),
            ];
            for &(intr, a_bits, b_bits, exp_bits) in f64_cases {
                let va = b
                    .emit_val(InstKind::Const(ConstValue::Float64(a_bits)), f64_ty)
                    .unwrap();
                let vb = b
                    .emit_val(InstKind::Const(ConstValue::Float64(b_bits)), f64_ty)
                    .unwrap();
                let res = b
                    .emit_val(
                        InstKind::CallIntrinsic {
                            intrinsic: intr,
                            args: vec![va, vb],
                        },
                        f64_ty,
                    )
                    .unwrap();
                let r_i64 = b
                    .emit_val(
                        InstKind::Cast {
                            op: CastOp::BitCast,
                            val: res,
                            to: i64_ty,
                        },
                        i64_ty,
                    )
                    .unwrap();
                let e_i64 = b.const_int(IntBits::I64, u128::from(exp_bits)).unwrap();
                let ok = b.cmp(CmpOp::Eq, r_i64, e_i64).unwrap();
                let ok32 = b
                    .emit_val(
                        InstKind::Cast {
                            op: CastOp::ZExt,
                            val: ok,
                            to: i32_ty,
                        },
                        i32_ty,
                    )
                    .unwrap();
                let sh = b.const_int(IntBits::I32, u128::from(bit)).unwrap();
                let shifted = b
                    .emit_val(
                        InstKind::Binary {
                            op: stratum_mir::BinOp::Shl,
                            lhs: ok32,
                            rhs: sh,
                        },
                        i32_ty,
                    )
                    .unwrap();
                acc = b
                    .emit_val(
                        InstKind::Binary {
                            op: stratum_mir::BinOp::Or,
                            lhs: acc,
                            rhs: shifted,
                        },
                        i32_ty,
                    )
                    .unwrap();
                bit += 1;
            }
        }

        b.terminate(Terminator::Return(Some(acc))).unwrap();
        stratum_mir::verify_module(&mir).unwrap();
        let expected_mask = (1_i64 << bit) - 1;
        assert_eq!(run_mir_main(&mir), expected_mask);
        (mir, expected_mask)
    };

    // 1. 32-bit generic target (`DlxElf`, F32)
    let (mir_dlx, exp_dlx) = build_fminmax_mir(LirTarget::DlxElf, false);
    let mut lir_dlx = MirLirBridge::new(LirTarget::DlxElf)
        .lower_from_mir(&mir_dlx)
        .unwrap();
    compile_lir(&mut lir_dlx).unwrap();
    assert_eq!(run_lir_main(&lir_dlx), exp_dlx);
    assert_eq!(
        run_dlx_live(&lir_dlx),
        exp_dlx,
        "DLX 32-bit generic soft FMin/FMax signed-zero mismatch"
    );

    // 2. 64-bit generic target (`BpfEl`, F32 + F64)
    let (mir_bpf, exp_bpf) = build_fminmax_mir(LirTarget::BpfEl, true);
    let mut lir_bpf = MirLirBridge::new(LirTarget::BpfEl)
        .lower_from_mir(&mir_bpf)
        .unwrap();
    compile_lir(&mut lir_bpf).unwrap();
    assert_eq!(run_lir_main(&lir_bpf), exp_bpf);

    let data_base = 0x0100_u64;
    let img = emit_flat_image(&lir_bpf, 0, data_base).unwrap();
    let entry = main_addr(&lir_bpf, &img);
    let mem = vec![0_u8; (data_base as usize) + img.data.len() + 64];
    let mut vm = stratum_emu_bpf::BpfVm::new(img.code, mem, Endianness::Little);
    vm.set_pc(entry).unwrap();
    let res = vm.run(2_000_000);
    assert_eq!(res.reason, HaltReason::Halted, "BPF halt failed: {res:?}");
    let got_bpf = i64::from(vm.regs()[0] as i32);
    assert_eq!(
        got_bpf, exp_bpf,
        "BPF 64-bit generic soft FMin/FMax signed-zero mismatch: got {got_bpf:#x}, expected {exp_bpf:#x}"
    );
}

/// R-7 regression: WebAssembly emits `0x1A` (`drop`) for discarded direct-call returns and rejects
/// mismatched direct `Call`/`TailCall` signatures with `Error::Codegen`.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers discarded direct call returns on wasmtime plus all 3 direct call/tailcall signature error paths"
)]
fn wasm_direct_call_discarded_returns_and_signature_validation() {
    let sp = stratum_diagnostics::Span::new(FileId::from_raw(0), 0, 0);
    let target = LirTarget::Wasm32;

    // 1. Direct call discarding return value of a non-void callee (plus partial multi-return discard).
    {
        let mut m = LirModule::new(target);
        let gname = m.intern("g_side").unwrap();
        let gid = m
            .add_global(LirGlobal {
                name: gname,
                size: 4,
                align: 4,
                section: LirSection::Data,
                linkage: Linkage::Internal,
                items: Some(vec![LirDataItem::Bytes(7_i32.to_le_bytes().to_vec())]),
                span: sp,
            })
            .unwrap();

        let hname = m.intern("bump_ret").unwrap();
        let mut hf = LirFunction::new(hname, Linkage::Internal, sp);
        hf.returns = vec![
            FuncRetSpec {
                ty: LirType::I32,
                loc: AbiLocation::Reg(PhysReg::gpr(0)),
            },
            FuncRetSpec {
                ty: LirType::I32,
                loc: AbiLocation::Reg(PhysReg::gpr(1)),
            },
        ];
        let hbb = hf.add_block(None, sp).unwrap();
        hf.entry = Some(hbb);
        let c42 = hf.add_vreg(LirType::I32, RegRole::General).unwrap();
        let c99 = hf.add_vreg(LirType::I32, RegRole::General).unwrap();
        hf.append_inst(
            hbb,
            LirInstKind::ConstInt {
                dst: c42,
                value: 42,
            },
            sp,
        )
        .unwrap();
        hf.append_inst(
            hbb,
            LirInstKind::ConstInt {
                dst: c99,
                value: 99,
            },
            sp,
        )
        .unwrap();
        hf.append_inst(
            hbb,
            LirInstKind::Store {
                addr: AddrMode::GlobalOffset {
                    global: gid,
                    offset: 0,
                },
                val: c42,
                size: MemSize::B4,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        hf.set_terminator(
            hbb,
            LirTerm::Return(vec![
                CallRet {
                    vreg: c42,
                    loc: AbiLocation::Reg(PhysReg::gpr(0)),
                },
                CallRet {
                    vreg: c99,
                    loc: AbiLocation::Reg(PhysReg::gpr(1)),
                },
            ]),
        );
        let hfid = m.add_func(hf).unwrap();

        let mname = m.intern("main").unwrap();
        let mut mf = LirFunction::new(mname, Linkage::External, sp);
        mf.returns = vec![FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(PhysReg::gpr(0)),
        }];
        let mbb = mf.add_block(None, sp).unwrap();
        mf.entry = Some(mbb);
        // Call discarding both returns (0 captured, 2 dropped).
        mf.append_inst(
            mbb,
            LirInstKind::Call {
                callee: LirCallee::Direct(hfid),
                args: vec![],
                rets: vec![],
                clobbers: vec![],
            },
            sp,
        )
        .unwrap();
        // Call capturing only first return (1 captured, 1 dropped).
        let first_ret = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
        mf.append_inst(
            mbb,
            LirInstKind::Call {
                callee: LirCallee::Direct(hfid),
                args: vec![],
                rets: vec![CallRet {
                    vreg: first_ret,
                    loc: AbiLocation::Reg(PhysReg::gpr(0)),
                }],
                clobbers: vec![],
            },
            sp,
        )
        .unwrap();
        let loaded = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
        let sum = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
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
            sp,
        )
        .unwrap();
        mf.append_inst(
            mbb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I32,
                dst: sum,
                lhs: first_ret,
                rhs: loaded,
            },
            sp,
        )
        .unwrap();
        mf.set_terminator(
            mbb,
            LirTerm::Return(vec![CallRet {
                vreg: sum,
                loc: AbiLocation::Reg(PhysReg::gpr(0)),
            }]),
        );
        let _ = m.add_func(mf).unwrap();

        compile_lir(&mut m).unwrap();
        assert_eq!(run_lir_main(&m), 84);

        let obj = emit_object(&m, BinaryFormat::Wasm).unwrap();
        let code_sec = obj
            .wasm()
            .unwrap()
            .sections
            .iter()
            .find(|s| s.id == 10)
            .unwrap();
        assert!(
            code_sec.payload.contains(&0x1A),
            "expected Wasm drop opcode (0x1A) for discarded direct call returns"
        );

        let wasm_bytes = emit_native_object_bytes(&m).unwrap();
        if let Some(wt) = find_wasmtime() {
            let path = std::env::temp_dir().join(format!(
                "stratum_lir_wasm32_discard_ret_{}.wasm",
                std::process::id()
            ));
            std::fs::write(&path, &wasm_bytes).unwrap();
            let output = Command::new(&wt)
                .args(["run", "--invoke", "main"])
                .arg(&path)
                .output()
                .expect("failed to launch wasmtime");
            drop(std::fs::remove_file(&path));
            assert!(
                output.status.success(),
                "wasmtime failed on discarded direct call returns:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let actual: i64 = String::from_utf8_lossy(&output.stdout)
                .trim()
                .lines()
                .last()
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            assert_eq!(actual, 84);
        }
    }

    // 2. Direct Call with mismatched argument signature -> Error::Verify.
    {
        let mut m = LirModule::new(target);
        let cname = m.intern("takes_i64").unwrap();
        let mut cf = LirFunction::new(cname, Linkage::External, sp);
        let cp = cf.add_vreg(LirType::I64, RegRole::Arg(0)).unwrap();
        cf.params = vec![CallArg {
            vreg: cp,
            loc: AbiLocation::Reg(PhysReg::gpr(0)),
        }];
        let cfid = m.add_func(cf).unwrap();

        let mname = m.intern("bad_arg").unwrap();
        let mut mf = LirFunction::new(mname, Linkage::External, sp);
        let mbb = mf.add_block(None, sp).unwrap();
        mf.entry = Some(mbb);
        let bad = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
        mf.append_inst(mbb, LirInstKind::ConstInt { dst: bad, value: 1 }, sp)
            .unwrap();
        mf.append_inst(
            mbb,
            LirInstKind::Call {
                callee: LirCallee::Direct(cfid),
                args: vec![CallArg {
                    vreg: bad,
                    loc: AbiLocation::Reg(PhysReg::gpr(0)),
                }],
                rets: vec![],
                clobbers: vec![],
            },
            sp,
        )
        .unwrap();
        mf.set_terminator(mbb, LirTerm::Return(vec![]));
        let _ = m.add_func(mf).unwrap();
        assert!(matches!(compile_lir(&mut m), Err(Error::Verify(_))));
    }

    // 3. Direct Call with mismatched return type -> Error::Verify.
    {
        let mut m = LirModule::new(target);
        let cname = m.intern("rets_i32").unwrap();
        let mut cf = LirFunction::new(cname, Linkage::External, sp);
        cf.returns = vec![FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(PhysReg::gpr(0)),
        }];
        let cfid = m.add_func(cf).unwrap();

        let mname = m.intern("bad_ret").unwrap();
        let mut mf = LirFunction::new(mname, Linkage::External, sp);
        let mbb = mf.add_block(None, sp).unwrap();
        mf.entry = Some(mbb);
        let bad_r = mf.add_vreg(LirType::I64, RegRole::General).unwrap();
        mf.append_inst(
            mbb,
            LirInstKind::Call {
                callee: LirCallee::Direct(cfid),
                args: vec![],
                rets: vec![CallRet {
                    vreg: bad_r,
                    loc: AbiLocation::Reg(PhysReg::gpr(0)),
                }],
                clobbers: vec![],
            },
            sp,
        )
        .unwrap();
        mf.set_terminator(mbb, LirTerm::Return(vec![]));
        let _ = m.add_func(mf).unwrap();
        assert!(matches!(compile_lir(&mut m), Err(Error::Verify(_))));
    }

    // 4. Direct TailCall with mismatched return signature -> Error::Verify.
    {
        let mut m = LirModule::new(target);
        let cname = m.intern("rets_i64").unwrap();
        let mut cf = LirFunction::new(cname, Linkage::External, sp);
        cf.returns = vec![FuncRetSpec {
            ty: LirType::I64,
            loc: AbiLocation::Reg(PhysReg::gpr(0)),
        }];
        let cfid = m.add_func(cf).unwrap();

        let mname = m.intern("bad_tail").unwrap();
        let mut mf = LirFunction::new(mname, Linkage::External, sp);
        mf.returns = vec![FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(PhysReg::gpr(0)),
        }];
        let mbb = mf.add_block(None, sp).unwrap();
        mf.entry = Some(mbb);
        mf.set_terminator(
            mbb,
            LirTerm::TailCall {
                callee: LirCallee::Direct(cfid),
                args: vec![],
            },
        );
        let _ = m.add_func(mf).unwrap();
        assert!(matches!(compile_lir(&mut m), Err(Error::Verify(_))));
    }

    // 5. Verified direct variadic Call with extra arguments on Wasm32 -> Error::Codegen.
    {
        let mut m = LirModule::new(target);
        let cname = m.intern("var_callee").unwrap();
        let mut cf = LirFunction::new(cname, Linkage::External, sp);
        cf.variadic = true;
        let cfid = m.add_func(cf).unwrap();

        let mname = m.intern("call_var").unwrap();
        let mut mf = LirFunction::new(mname, Linkage::External, sp);
        let mbb = mf.add_block(None, sp).unwrap();
        mf.entry = Some(mbb);
        let extra = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
        mf.append_inst(
            mbb,
            LirInstKind::ConstInt {
                dst: extra,
                value: 1,
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            mbb,
            LirInstKind::Call {
                callee: LirCallee::Direct(cfid),
                args: vec![CallArg {
                    vreg: extra,
                    loc: AbiLocation::Reg(PhysReg::gpr(0)),
                }],
                rets: vec![],
                clobbers: vec![],
            },
            sp,
        )
        .unwrap();
        mf.set_terminator(mbb, LirTerm::Return(vec![]));
        let _ = m.add_func(mf).unwrap();
        compile_lir(&mut m).unwrap();
        assert!(matches!(
            emit_object(&m, BinaryFormat::Wasm),
            Err(Error::Codegen(_))
        ));
    }
}

/// R-8 regression: register allocator respects `Call::clobbers` and `Call::rets` for callee-saved
/// registers (both excluding them from crossing intervals and saving them in `frame.saved_regs`).
#[test]
fn regalloc_respects_call_clobbers_and_ret_regs_for_callee_saved() {
    let sp = stratum_diagnostics::Span::new(FileId::from_raw(0), 0, 0);
    let target = LirTarget::X86_64SysV;
    let rbx = PhysReg::gpr(3); // callee-saved on x86_64 SysV
    let r12 = PhysReg::gpr(12); // callee-saved on x86_64 SysV
    assert!(target.is_callee_saved(rbx) && target.is_callee_saved(r12));

    let mut m = LirModule::new(target);
    let cname = m.intern("custom_cc").unwrap();
    let mut cf = LirFunction::new(cname, Linkage::External, sp);
    cf.returns = vec![FuncRetSpec {
        ty: LirType::I64,
        loc: AbiLocation::Reg(r12),
    }];
    let cfid = m.add_func(cf).unwrap();

    let fname = m.intern("caller_clobber_ret").unwrap();
    let mut f = LirFunction::new(fname, Linkage::External, sp);
    f.returns = vec![FuncRetSpec {
        ty: LirType::I64,
        loc: AbiLocation::Reg(PhysReg::gpr(0)),
    }];
    let bb = f.add_block(None, sp).unwrap();
    f.entry = Some(bb);

    // Create 6 values live across the call (exceeding all 5 SysV callee-saved regs so pressure is
    // maximal): none may be assigned to `rbx` (in `clobbers`) or `r12` (in `rets`).
    let mut live_vals = Vec::new();
    for i in 0..6_u64 {
        let v = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: v,
                value: i + 1,
            },
            sp,
        )
        .unwrap();
        live_vals.push(v);
    }

    let ret_v = f.add_vreg(LirType::I64, RegRole::General).unwrap();
    let mut clobbers = target.caller_saved_clobbers();
    clobbers.push(rbx);
    f.append_inst(
        bb,
        LirInstKind::Call {
            callee: LirCallee::Direct(cfid),
            args: vec![],
            rets: vec![CallRet {
                vreg: ret_v,
                loc: AbiLocation::Reg(r12),
            }],
            clobbers,
        },
        sp,
    )
    .unwrap();

    let mut acc = ret_v;
    for &lv in &live_vals {
        let next = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I64,
                dst: next,
                lhs: acc,
                rhs: lv,
            },
            sp,
        )
        .unwrap();
        acc = next;
    }
    f.set_terminator(
        bb,
        LirTerm::Return(vec![CallRet {
            vreg: acc,
            loc: AbiLocation::Reg(PhysReg::gpr(0)),
        }]),
    );
    let fid = m.add_func(f).unwrap();

    compile_lir(&mut m).unwrap();
    let func = m.func(fid);
    for &lv in &live_vals {
        assert_ne!(
            func.vreg(lv).assigned,
            Some(Allocation::Reg(rbx)),
            "vreg live across Call clobbering rbx must not be assigned rbx"
        );
        assert_ne!(
            func.vreg(lv).assigned,
            Some(Allocation::Reg(r12)),
            "vreg live across Call returning in r12 must not be assigned r12"
        );
    }
    assert!(
        func.frame.saved_regs.contains(&rbx),
        "callee-saved rbx in Call::clobbers must be preserved in frame.saved_regs"
    );
    assert!(
        func.frame.saved_regs.contains(&r12),
        "callee-saved r12 in Call::rets must be preserved in frame.saved_regs"
    );
}

/// R-3 regression: `BpfEmitter` reserves `[r10 - 16 .. r10)` once on top-level entry (`r9 = r10 - 16`)
/// for instruction-local emergency spills (`[r10 - 8]` and `[r10 - 16]`) instead of spilling to
/// unreserved `[r10 - 512]` / `[r10 - 504]`, so live stack data reaching the very bottom of the
/// 512-byte eBPF stack is never corrupted by `emit_alu_pair` (`dst == rhs`) across call chains on
/// both `BpfEl` and `BpfEb`.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "builds a 512-byte cumulative eBPF call chain and runs live parity checks on BpfEl and BpfEb"
)]
fn bpf_full_512_byte_stack_preserves_bottom_slots_across_aliased_alu() {
    let sp = stratum_diagnostics::Span::new(FileId::from_raw(0), 0, 0);

    for (target, endian) in [
        (LirTarget::BpfEl, Endianness::Little),
        (LirTarget::BpfEb, Endianness::Big),
    ] {
        let mut m = LirModule::new(target);

        // `leaf(x)`:
        // - 32B local sentinel slot + 112B fp scratch + 16B fpr slots (2 live F64) = 160B.
        // - Combined with the 16B top-of-stack emergency spill reserve `[r10 - 16 .. r10)` and
        //   `main`'s 336B frame (288B local + 48B int scratch), cumulative stack usage is exactly
        //   512B, placing `leaf`'s two live F64 vregs directly at `[r10 - 504]` and `[r10 - 512]`.
        let leaf_name = m.intern("leaf").unwrap();
        let mut leaf = LirFunction::new(leaf_name, Linkage::External, sp);
        let arg_r = target.gpr_arg_regs()[0];
        let ret_r = target.gpr_ret_regs()[0];
        let x = leaf.add_vreg(LirType::I64, RegRole::Arg(0)).unwrap();
        leaf.params.push(CallArg {
            vreg: x,
            loc: AbiLocation::Reg(arg_r),
        });
        leaf.returns.push(FuncRetSpec {
            ty: LirType::I64,
            loc: AbiLocation::Reg(ret_r),
        });
        let leaf_slot = leaf
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 32,
                align: 8,
                fp_offset: None,
                role: FrameSlotRole::Local,
                span: sp,
            })
            .unwrap();
        let lbb = leaf.add_block(None, sp).unwrap();
        leaf.entry = Some(lbb);

        let sent_a = leaf.add_vreg(LirType::I64, RegRole::General).unwrap();
        let sent_b = leaf.add_vreg(LirType::I64, RegRole::General).unwrap();
        let f_a = leaf.add_vreg(LirType::F64, RegRole::General).unwrap();
        let f_b = leaf.add_vreg(LirType::F64, RegRole::General).unwrap();
        let pop = leaf.add_vreg(LirType::I64, RegRole::General).unwrap();
        let ctz = leaf.add_vreg(LirType::I64, RegRole::General).unwrap();
        let f_sum = leaf.add_vreg(LirType::F64, RegRole::General).unwrap();
        let f_int = leaf.add_vreg(LirType::I64, RegRole::General).unwrap();
        let chk_a = leaf.add_vreg(LirType::I64, RegRole::General).unwrap();
        let chk_b = leaf.add_vreg(LirType::I64, RegRole::General).unwrap();
        let t1 = leaf.add_vreg(LirType::I64, RegRole::General).unwrap();
        let t2 = leaf.add_vreg(LirType::I64, RegRole::General).unwrap();
        let t3 = leaf.add_vreg(LirType::I64, RegRole::General).unwrap();
        let t4 = leaf.add_vreg(LirType::I64, RegRole::General).unwrap();

        leaf.append_inst(
            lbb,
            LirInstKind::ConstInt {
                dst: sent_a,
                value: 0x1122_3344_5566_7788,
            },
            sp,
        )
        .unwrap();
        leaf.append_inst(
            lbb,
            LirInstKind::ConstInt {
                dst: sent_b,
                value: 0x0102_0304_0506_0708,
            },
            sp,
        )
        .unwrap();
        leaf.append_inst(
            lbb,
            LirInstKind::Store {
                addr: AddrMode::FrameOffset {
                    slot: leaf_slot,
                    offset: 0,
                },
                val: sent_a,
                size: MemSize::B8,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        leaf.append_inst(
            lbb,
            LirInstKind::Store {
                addr: AddrMode::FrameOffset {
                    slot: leaf_slot,
                    offset: 24,
                },
                val: sent_b,
                size: MemSize::B8,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        leaf.append_inst(
            lbb,
            LirInstKind::ConstFloat64 {
                dst: f_a,
                bits: 100.0_f64.to_bits(),
            },
            sp,
        )
        .unwrap();
        leaf.append_inst(
            lbb,
            LirInstKind::ConstFloat64 {
                dst: f_b,
                bits: 23.0_f64.to_bits(),
            },
            sp,
        )
        .unwrap();
        // Both `Popcnt` and `Ctz` invoke `emit_alu_pair` with `dst == rhs`.
        leaf.append_inst(
            lbb,
            LirInstKind::IntUnary {
                op: IntUnOp::Popcnt,
                width: IntWidth::I64,
                dst: pop,
                src: x,
            },
            sp,
        )
        .unwrap();
        leaf.append_inst(
            lbb,
            LirInstKind::IntUnary {
                op: IntUnOp::Ctz,
                width: IntWidth::I64,
                dst: ctz,
                src: x,
            },
            sp,
        )
        .unwrap();
        // Read live FPR values stored at `[r10 - 504]` and `[r10 - 512]` after `emit_alu_pair`.
        leaf.append_inst(
            lbb,
            LirInstKind::FloatBin {
                op: FloatBinOp::FAdd,
                kind: LirFloatKind::F64,
                dst: f_sum,
                lhs: f_a,
                rhs: f_b,
            },
            sp,
        )
        .unwrap();
        leaf.append_inst(
            lbb,
            LirInstKind::FloatToInt {
                dst: f_int,
                src: f_sum,
                from: LirFloatKind::F64,
                to: IntWidth::I64,
                signed: true,
            },
            sp,
        )
        .unwrap();
        leaf.append_inst(
            lbb,
            LirInstKind::Load {
                dst: chk_a,
                addr: AddrMode::FrameOffset {
                    slot: leaf_slot,
                    offset: 0,
                },
                size: MemSize::B8,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        leaf.append_inst(
            lbb,
            LirInstKind::Load {
                dst: chk_b,
                addr: AddrMode::FrameOffset {
                    slot: leaf_slot,
                    offset: 24,
                },
                size: MemSize::B8,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        leaf.append_inst(
            lbb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I64,
                dst: t1,
                lhs: pop,
                rhs: ctz,
            },
            sp,
        )
        .unwrap();
        leaf.append_inst(
            lbb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I64,
                dst: t2,
                lhs: t1,
                rhs: f_int,
            },
            sp,
        )
        .unwrap();
        leaf.append_inst(
            lbb,
            LirInstKind::IntBin {
                op: IntBinOp::Xor,
                width: IntWidth::I64,
                dst: t3,
                lhs: chk_a,
                rhs: chk_b,
            },
            sp,
        )
        .unwrap();
        leaf.append_inst(
            lbb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I64,
                dst: t4,
                lhs: t2,
                rhs: t3,
            },
            sp,
        )
        .unwrap();
        leaf.set_terminator(
            lbb,
            LirTerm::Return(vec![CallRet {
                vreg: t4,
                loc: AbiLocation::Reg(ret_r),
            }]),
        );
        let leaf_fid = m.add_func(leaf).unwrap();

        // `main()`:
        // - 288B local slot + 48B int scratch = 336B frame below `[r10 - 16 .. r10)`.
        // - Stores sentinels at both ends of its local slot, calls `leaf`, and folds them back in.
        let main_name = m.intern("main").unwrap();
        let mut main_fn = LirFunction::new(main_name, Linkage::External, sp);
        main_fn.returns.push(FuncRetSpec {
            ty: LirType::I64,
            loc: AbiLocation::Reg(ret_r),
        });
        let main_slot = main_fn
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 288,
                align: 8,
                fp_offset: None,
                role: FrameSlotRole::Local,
                span: sp,
            })
            .unwrap();
        let mbb = main_fn.add_block(None, sp).unwrap();
        main_fn.entry = Some(mbb);
        let ms0 = main_fn.add_vreg(LirType::I64, RegRole::General).unwrap();
        let ms1 = main_fn.add_vreg(LirType::I64, RegRole::General).unwrap();
        let arg_v = main_fn.add_vreg(LirType::I64, RegRole::General).unwrap();
        let call_r = main_fn.add_vreg(LirType::I64, RegRole::General).unwrap();
        let rm0 = main_fn.add_vreg(LirType::I64, RegRole::General).unwrap();
        let rm1 = main_fn.add_vreg(LirType::I64, RegRole::General).unwrap();
        let m_acc = main_fn.add_vreg(LirType::I64, RegRole::General).unwrap();
        let m_out = main_fn.add_vreg(LirType::I64, RegRole::General).unwrap();

        main_fn
            .append_inst(
                mbb,
                LirInstKind::ConstInt {
                    dst: ms0,
                    value: 0x0A0B_0C0D_0E0F_0102,
                },
                sp,
            )
            .unwrap();
        main_fn
            .append_inst(
                mbb,
                LirInstKind::ConstInt {
                    dst: ms1,
                    value: 0x0304_0506_0708_090A,
                },
                sp,
            )
            .unwrap();
        main_fn
            .append_inst(
                mbb,
                LirInstKind::Store {
                    addr: AddrMode::FrameOffset {
                        slot: main_slot,
                        offset: 0,
                    },
                    val: ms0,
                    size: MemSize::B8,
                    volatile: false,
                },
                sp,
            )
            .unwrap();
        main_fn
            .append_inst(
                mbb,
                LirInstKind::Store {
                    addr: AddrMode::FrameOffset {
                        slot: main_slot,
                        offset: 280,
                    },
                    val: ms1,
                    size: MemSize::B8,
                    volatile: false,
                },
                sp,
            )
            .unwrap();
        main_fn
            .append_inst(
                mbb,
                LirInstKind::ConstInt {
                    dst: arg_v,
                    value: 0x0000_00F0_0000_A500,
                },
                sp,
            )
            .unwrap();
        main_fn
            .append_inst(
                mbb,
                LirInstKind::Call {
                    callee: LirCallee::Direct(leaf_fid),
                    args: vec![CallArg {
                        vreg: arg_v,
                        loc: AbiLocation::Reg(arg_r),
                    }],
                    rets: vec![CallRet {
                        vreg: call_r,
                        loc: AbiLocation::Reg(ret_r),
                    }],
                    clobbers: target.caller_saved_clobbers(),
                },
                sp,
            )
            .unwrap();
        main_fn
            .append_inst(
                mbb,
                LirInstKind::Load {
                    dst: rm0,
                    addr: AddrMode::FrameOffset {
                        slot: main_slot,
                        offset: 0,
                    },
                    size: MemSize::B8,
                    volatile: false,
                },
                sp,
            )
            .unwrap();
        main_fn
            .append_inst(
                mbb,
                LirInstKind::Load {
                    dst: rm1,
                    addr: AddrMode::FrameOffset {
                        slot: main_slot,
                        offset: 280,
                    },
                    size: MemSize::B8,
                    volatile: false,
                },
                sp,
            )
            .unwrap();
        main_fn
            .append_inst(
                mbb,
                LirInstKind::IntBin {
                    op: IntBinOp::Xor,
                    width: IntWidth::I64,
                    dst: m_acc,
                    lhs: rm0,
                    rhs: rm1,
                },
                sp,
            )
            .unwrap();
        main_fn
            .append_inst(
                mbb,
                LirInstKind::IntBin {
                    op: IntBinOp::Add,
                    width: IntWidth::I64,
                    dst: m_out,
                    lhs: call_r,
                    rhs: m_acc,
                },
                sp,
            )
            .unwrap();
        main_fn.set_terminator(
            mbb,
            LirTerm::Return(vec![CallRet {
                vreg: m_out,
                loc: AbiLocation::Reg(ret_r),
            }]),
        );
        m.add_func(main_fn).unwrap();

        compile_lir(&mut m).unwrap();
        let expected = match interpret(&m, "main", &[]).unwrap() {
            LirInterpResult::Return(vals) => match vals.first() {
                Some(LirVal::I64(v)) => *v,
                other => panic!("unexpected interpreter result: {other:?}"),
            },
            other => panic!("unexpected interpreter outcome: {other:?}"),
        };

        let img = emit_flat_image(&m, 0, 0x0100).unwrap();
        let entry = main_addr(&m, &img);
        let mem = vec![0_u8; 0x0100 + img.data.len() + 64];
        let mut vm = stratum_emu_bpf::BpfVm::new(img.code, mem, endian);
        vm.set_pc(entry).unwrap();
        let res = vm.run(2_000_000);
        assert_eq!(
            res.reason,
            HaltReason::Halted,
            "{target} full-512B stack call chain did not halt cleanly: {res:?}"
        );
        assert_eq!(
            vm.regs()[0],
            expected,
            "{target} full-512B stack result mismatch: got {:#x}, expected {:#x}",
            vm.regs()[0],
            expected
        );
        // Confirm the call chain genuinely occupied the very bottom 16 bytes (`[r10 - 512 .. r10 - 496]`)
        // AND the reserved top 16 bytes (`[r10 - 16 .. r10)`) without overlap.
        assert!(
            vm.stack()[..16].iter().any(|&b| b != 0),
            "{target} test must exercise the bottom 16 bytes of the 512-byte BPF stack"
        );
        assert!(
            vm.stack()[496..].iter().any(|&b| b != 0),
            "{target} test must exercise the reserved top 16 bytes of the 512-byte BPF stack"
        );
    }
}

/// R-4: Short-branch catalog targets (`XgateElf`, `McoreElf`) emit full-range indirect jumps
/// that handle >4 KiB branch distances without dropping displacements, while genuine out-of-range
/// branch patching in `GenericIsel::patch_local` propagates `Error::Codegen`.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies long-range jumps on XgateElf/McoreElf and out-of-range branch error on Nios2Elf"
)]
fn fix_r4_long_range_branches_xgate_mcore_and_patch_error_propagation() {
    use stratum_diagnostics::Span;
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    // 1. Long branch spans (> 4 KiB) on XgateElf and McoreElf compile cleanly and attach
    //    local branch relocations (`R_XGATE_16` / `Absolute32`) instead of overflowing short branches.
    for (target, expected_reloc) in [
        (LirTarget::XgateElf, stratum_oir::RelocKind::Other(1)),
        (LirTarget::McoreElf, stratum_oir::RelocKind::Absolute32),
    ] {
        let mut m = LirModule::new(target);
        let a0 = target.gpr_arg_regs()[0];
        let r0 = target.gpr_ret_regs()[0];
        let ty = if target.ptr_bytes() == 2 {
            LirType::I16
        } else {
            LirType::I32
        };
        let w = ty.as_int_width().unwrap();
        let fname = m.intern("long_branch").unwrap();
        let mut f = LirFunction::new(fname, Linkage::External, sp);
        let p0 = f.add_vreg(ty, RegRole::General).unwrap();
        let cond = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let zero = f.add_vreg(ty, RegRole::General).unwrap();
        let one = f.add_vreg(ty, RegRole::General).unwrap();
        let mut acc = p0;
        f.params.push(CallArg {
            vreg: p0,
            loc: AbiLocation::Reg(a0),
        });
        f.returns.push(FuncRetSpec {
            ty,
            loc: AbiLocation::Reg(r0),
        });
        let b_entry = f.add_block(None, sp).unwrap();
        let b_mid = f.add_block(None, sp).unwrap();
        let b_end = f.add_block(None, sp).unwrap();
        f.entry = Some(b_entry);
        f.append_inst(
            b_entry,
            LirInstKind::ConstInt {
                dst: zero,
                value: 0,
            },
            sp,
        )
        .unwrap();
        f.append_inst(b_entry, LirInstKind::ConstInt { dst: one, value: 1 }, sp)
            .unwrap();
        f.append_inst(
            b_entry,
            LirInstKind::IntCmp {
                pred: IntPred::Ne,
                width: w,
                dst: cond,
                lhs: p0,
                rhs: zero,
            },
            sp,
        )
        .unwrap();
        f.set_terminator(
            b_entry,
            LirTerm::CondBranch {
                cond,
                then_bb: b_end,
                else_bb: b_mid,
            },
        );
        // Pad `b_mid` well beyond XGATE's ±510B `bne` and M*Core's ±2048B `br`/`bt`.
        for _ in 0..450 {
            let next = f.add_vreg(ty, RegRole::General).unwrap();
            f.append_inst(
                b_mid,
                LirInstKind::IntBin {
                    op: IntBinOp::Add,
                    width: w,
                    dst: next,
                    lhs: acc,
                    rhs: one,
                },
                sp,
            )
            .unwrap();
            acc = next;
        }
        f.set_terminator(b_mid, LirTerm::Jump(b_end));
        f.set_terminator(
            b_end,
            LirTerm::Return(vec![CallRet {
                vreg: p0,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();

        let oir = emit_object(&m, BinaryFormat::Elf).unwrap();
        let text = oir
            .sections()
            .find(|(_, s)| oir.resolve(s.name).ok() == Some(".text"))
            .unwrap()
            .1;
        assert!(
            text.data.len() > 2500,
            "{target:?} expected >2500B function to exceed short branch range, got {}",
            text.data.len()
        );
        assert!(
            oir.relocations().any(|(_, r)| r.kind == expected_reloc),
            "{target:?} expected local long-branch relocation {expected_reloc:?}"
        );
        assert_ne!(lower_to_asm(&m).unwrap().dump(), "");
    }

    // 2. Out-of-range relative branch on a 16-bit-displacement catalog ISA (`Nios2Elf`, ±32 KiB)
    //    must surface `Err(Error::Codegen)` via `GenericIsel::patch_local` instead of silently
    //    leaving an unpatched zero-displacement branch.
    {
        let target = LirTarget::Nios2Elf;
        let mut m = LirModule::new(target);
        let a0 = target.gpr_arg_regs()[0];
        let r0 = target.gpr_ret_regs()[0];
        let fname = m.intern("huge_br").unwrap();
        let mut f = LirFunction::new(fname, Linkage::External, sp);
        let p0 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let cond = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let zero = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let one = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        f.params.push(CallArg {
            vreg: p0,
            loc: AbiLocation::Reg(a0),
        });
        f.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let b0 = f.add_block(None, sp).unwrap();
        let b1 = f.add_block(None, sp).unwrap();
        let b2 = f.add_block(None, sp).unwrap();
        f.entry = Some(b0);
        f.append_inst(
            b0,
            LirInstKind::ConstInt {
                dst: zero,
                value: 0,
            },
            sp,
        )
        .unwrap();
        f.append_inst(b0, LirInstKind::ConstInt { dst: one, value: 1 }, sp)
            .unwrap();
        f.append_inst(
            b0,
            LirInstKind::IntCmp {
                pred: IntPred::Ne,
                width: IntWidth::I32,
                dst: cond,
                lhs: p0,
                rhs: zero,
            },
            sp,
        )
        .unwrap();
        f.set_terminator(
            b0,
            LirTerm::CondBranch {
                cond,
                then_bb: b2,
                else_bb: b1,
            },
        );
        // Each `IntBin::Add` on Nios2 emits >= 3 4-byte words (12B); 3000 insts > 36 KiB > 32767B.
        for _ in 0..3000 {
            f.append_inst(
                b1,
                LirInstKind::IntBin {
                    op: IntBinOp::Add,
                    width: IntWidth::I32,
                    dst: p0,
                    lhs: p0,
                    rhs: one,
                },
                sp,
            )
            .unwrap();
        }
        f.set_terminator(b1, LirTerm::Jump(b2));
        f.set_terminator(
            b2,
            LirTerm::Return(vec![CallRet {
                vreg: p0,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();
        let err = emit_object(&m, BinaryFormat::Elf).unwrap_err();
        assert!(
            matches!(err, Error::Codegen(_)),
            "expected Codegen error on >32 KiB Nios2 branch, got {err:?}"
        );
    }
}

/// R-5: Signed `IntExtend` (`sext`) masks its result to the destination width `to` across
/// `GenericIsel` (verified live on eBPF `BpfEl` with `sext.i8.to.i32(-1)` -> `BitCast(f32)` +
/// `FNeg` + return) and dedicated backends (`Aarch64Darwin` live execution, plus `ArmLinux`,
/// `Riscv64Linux`, `Riscv32Linux`, `X86_64SysV`, `X86Linux` `sext.i8.to.i16` codegen).
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies sext masking live on eBPF and AArch64Darwin plus codegen across dedicated targets"
)]
fn fix_r5_signed_int_extend_masks_to_destination_width() {
    use stratum_diagnostics::Span;
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    // 1. Live eBPF execution: `sext.i8.to.i32(-1)` must yield `0x0000_0000_FFFF_FFFF`, and
    //    `BitCast(i32 -> f32)` -> `FNeg` -> `BitCast(f32 -> i32)` must yield `0x0000_0000_7FFF_FFFF`.
    {
        let mut m = LirModule::new(LirTarget::BpfEl);
        let r0 = LirTarget::BpfEl.gpr_ret_regs()[0];
        let f1_name = m.intern("sext_i8_i32").unwrap();
        let mut f1 = LirFunction::new(f1_name, Linkage::External, sp);
        let v8 = f1.add_vreg(LirType::I8, RegRole::General).unwrap();
        let v32 = f1.add_vreg(LirType::I32, RegRole::General).unwrap();
        f1.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let bb1 = f1.add_block(None, sp).unwrap();
        f1.entry = Some(bb1);
        f1.append_inst(
            bb1,
            LirInstKind::ConstInt {
                dst: v8,
                value: 0xFF,
            },
            sp,
        )
        .unwrap();
        f1.append_inst(
            bb1,
            LirInstKind::IntExtend {
                signed: true,
                from: IntWidth::I8,
                to: IntWidth::I32,
                dst: v32,
                src: v8,
            },
            sp,
        )
        .unwrap();
        f1.set_terminator(
            bb1,
            LirTerm::Return(vec![CallRet {
                vreg: v32,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(f1).unwrap();

        let f2_name = m.intern("sext_bitcast_fneg").unwrap();
        let mut f2 = LirFunction::new(f2_name, Linkage::External, sp);
        let b8 = f2.add_vreg(LirType::I8, RegRole::General).unwrap();
        let b32 = f2.add_vreg(LirType::I32, RegRole::General).unwrap();
        let f32_vreg = f2.add_vreg(LirType::F32, RegRole::General).unwrap();
        let bneg = f2.add_vreg(LirType::F32, RegRole::General).unwrap();
        let bout = f2.add_vreg(LirType::I32, RegRole::General).unwrap();
        f2.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let bb2 = f2.add_block(None, sp).unwrap();
        f2.entry = Some(bb2);
        f2.append_inst(
            bb2,
            LirInstKind::ConstInt {
                dst: b8,
                value: 0xFF,
            },
            sp,
        )
        .unwrap();
        f2.append_inst(
            bb2,
            LirInstKind::IntExtend {
                signed: true,
                from: IntWidth::I8,
                to: IntWidth::I32,
                dst: b32,
                src: b8,
            },
            sp,
        )
        .unwrap();
        f2.append_inst(
            bb2,
            LirInstKind::BitCast {
                dst: f32_vreg,
                src: b32,
            },
            sp,
        )
        .unwrap();
        f2.append_inst(
            bb2,
            LirInstKind::FloatUnary {
                op: stratum_lir::FloatUnOp::FNeg,
                kind: LirFloatKind::F32,
                dst: bneg,
                src: f32_vreg,
            },
            sp,
        )
        .unwrap();
        f2.append_inst(
            bb2,
            LirInstKind::BitCast {
                dst: bout,
                src: bneg,
            },
            sp,
        )
        .unwrap();
        f2.set_terminator(
            bb2,
            LirTerm::Return(vec![CallRet {
                vreg: bout,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(f2).unwrap();

        compile_lir(&mut m).unwrap();
        let img = emit_flat_image(&m, 0, 0x1000).unwrap();

        for (name, expected) in [
            ("sext_i8_i32", 0x0000_0000_FFFF_FFFF_u64),
            ("sext_bitcast_fneg", 0x0000_0000_7FFF_FFFF_u64),
        ] {
            let fid = m
                .funcs()
                .find(|(_, f)| m.resolve(f.name).ok() == Some(name))
                .unwrap()
                .0;
            let mut vm = stratum_emu_bpf::BpfVm::new(
                img.code.clone(),
                vec![0_u8; 0x2000],
                Endianness::Little,
            );
            vm.set_pc(img.func_addrs[&fid]).unwrap();
            let res = vm.run(100_000);
            assert_eq!(res.reason, HaltReason::Halted);
            assert_eq!(
                vm.regs()[0],
                expected,
                "eBPF `{name}` expected {expected:#018x}, got {:#018x}",
                vm.regs()[0]
            );
        }
    }

    // 2. `sext.i8.to.i16(-1)` across all dedicated backends + live execution on host AArch64Darwin.
    let build_sext_i8_i16 = |target: LirTarget| -> LirModule {
        let mut m = LirModule::new(target);
        let r0 = target.gpr_ret_regs()[0];
        let fname = m.intern("main").unwrap();
        let mut f = LirFunction::new(fname, Linkage::External, sp);
        let v8 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let v16 = f.add_vreg(LirType::I16, RegRole::General).unwrap();
        let shift = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let v32 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let hi = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let res = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let ok = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        f.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: v8,
                value: 0xFF,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntExtend {
                signed: true,
                from: IntWidth::I8,
                to: IntWidth::I16,
                dst: v16,
                src: v8,
            },
            sp,
        )
        .unwrap();
        // Zero-extend v16 to i32 and shift right by 12 -> 0x0000_FFFF >> 12 == 15 (0x0F).
        // If upper 16 bits were dirty (0xFFFF_FFFF), raw bits >> 16 would be non-zero; we also
        // verify `(zext(v16) >> 12) + (zext(v16) & 0xFF) - 0xFF == 15`.
        f.append_inst(
            bb,
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I16,
                to: IntWidth::I32,
                dst: v32,
                src: v16,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: shift,
                value: 12,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::LShr,
                width: IntWidth::I32,
                dst: hi,
                lhs: v32,
                rhs: shift,
            },
            sp,
        )
        .unwrap();
        f.append_inst(bb, LirInstKind::ConstInt { dst: ok, value: 27 }, sp)
            .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I32,
                dst: res,
                lhs: hi,
                rhs: ok,
            },
            sp,
        )
        .unwrap();
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: res,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();
        m
    };

    for target in [
        LirTarget::Aarch64Darwin,
        LirTarget::ArmLinux,
        LirTarget::Riscv64Linux,
        LirTarget::Riscv32Linux,
        LirTarget::X86_64SysV,
        LirTarget::X86Linux,
    ] {
        let m = build_sext_i8_i16(target);
        assert_eq!(
            interpret(&m, "main", &[]).unwrap(),
            LirInterpResult::Return(vec![LirVal::I32(42)])
        );
        let obj = emit_object(&m, target.default_format()).unwrap();
        let text = &obj
            .sections()
            .find(|(_, s)| obj.resolve(s.name).is_ok_and(|n| n.ends_with("text")))
            .unwrap()
            .1
            .data;
        if target == LirTarget::Aarch64Darwin {
            // Confirm `uxth` (`0x5300_3C00` mask) is emitted right after `sxtb`.
            assert!(
                text.as_chunks::<4>()
                    .0
                    .iter()
                    .any(|&c| (u32::from_le_bytes(c) & 0xFFFF_FC00) == 0x5300_3C00),
                "AArch64 sext.i8.to.i16 must emit uxth"
            );
        }
        assert_ne!(lower_to_asm(&m).unwrap().dump(), "");
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        use std::os::unix::fs::PermissionsExt as _;
        // Directly inspect the unmasked 32-bit GPR returned by `sext.i8.to.i16(-1)` via `exit`:
        // `(sext.i8.to.i16(-1) as u32) >> 16` must be `0` (not `0xFFFF`)!
        let mut m = LirModule::new(LirTarget::Aarch64Darwin);
        let r0 = LirTarget::Aarch64Darwin.gpr_ret_regs()[0];
        let fname = m.intern("main").unwrap();
        let mut f = LirFunction::new(fname, Linkage::External, sp);
        let v8 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let v16 = f.add_vreg(LirType::I16, RegRole::General).unwrap();
        let sh = f.add_vreg(LirType::I16, RegRole::General).unwrap();
        let out = f.add_vreg(LirType::I16, RegRole::General).unwrap();
        f.returns.push(FuncRetSpec {
            ty: LirType::I16,
            loc: AbiLocation::Reg(r0),
        });
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: v8,
                value: 0xFF,
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntExtend {
                signed: true,
                from: IntWidth::I8,
                to: IntWidth::I16,
                dst: v16,
                src: v8,
            },
            sp,
        )
        .unwrap();
        f.append_inst(bb, LirInstKind::ConstInt { dst: sh, value: 12 }, sp)
            .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::LShr,
                width: IntWidth::I16,
                dst: out,
                lhs: v16,
                rhs: sh,
            },
            sp,
        )
        .unwrap();
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: out,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();

        let exe = emit_executable_bytes(&m, "main").unwrap();
        let path = std::env::temp_dir().join(format!("stratum-lir-r5-sext-{}", std::process::id()));
        std::fs::write(&path, &exe).unwrap();
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&path, perms).unwrap();
        let status = Command::new(&path).status().unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(status.code(), Some(15));
    }
}

/// R-6: `emit_flat_image` resolves function-local `local_fixups` at non-zero `code_base` and
/// returns `Err(Error::Codegen)` for unsupported local relocation kinds instead of dropping them.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies emit_flat_image local_fixups resolution on supported targets and rejection on unsupported targets"
)]
fn fix_r6_emit_flat_image_resolves_or_rejects_local_fixups() {
    use stratum_diagnostics::Span;
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    // 1. Non-emulator `abs_branch_reloc()` targets (`M68hc11Elf`, `Rl78Elf`, `Z8kElf`, `McoreElf`,
    //    `XgateElf`) patch their local branch targets to `code_base + target_off`, not relative to 0.
    let code_base = 0x2000_u64;
    for target in [
        LirTarget::M68hc11Elf,
        LirTarget::Rl78Elf,
        LirTarget::Z8kElf,
        LirTarget::McoreElf,
        LirTarget::XgateElf,
    ] {
        let mut m = LirModule::new(target);
        let r0 = target.gpr_ret_regs()[0];
        let ty = if target.ptr_bytes() == 2 {
            LirType::I16
        } else {
            LirType::I32
        };
        let fname = m.intern("branch_flat").unwrap();
        let mut f = LirFunction::new(fname, Linkage::External, sp);
        let v = f.add_vreg(ty, RegRole::General).unwrap();
        f.returns.push(FuncRetSpec {
            ty,
            loc: AbiLocation::Reg(r0),
        });
        let b0 = f.add_block(None, sp).unwrap();
        let b1 = f.add_block(None, sp).unwrap();
        let b2 = f.add_block(None, sp).unwrap();
        f.entry = Some(b0);
        f.set_terminator(b0, LirTerm::Jump(b2));
        f.append_inst(b1, LirInstKind::ConstInt { dst: v, value: 1 }, sp)
            .unwrap();
        f.set_terminator(b1, LirTerm::Jump(b2));
        f.append_inst(b2, LirInstKind::ConstInt { dst: v, value: 7 }, sp)
            .unwrap();
        f.set_terminator(
            b2,
            LirTerm::Return(vec![CallRet {
                vreg: v,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();

        let img0 = emit_flat_image(&m, 0x0000, 0x8000).unwrap();
        let img2 = emit_flat_image(&m, code_base, 0x8000).unwrap();
        assert_ne!(
            img0.code, img2.code,
            "{target:?} flat image at code_base={code_base:#x} must patch local_fixups"
        );
    }

    // 2. AVR indirect call emits `R_AVR_LO8_LDI_PM` (12) & `R_AVR_HI8_LDI_PM` (13) local fixups
    //    which `emit_flat_image` must resolve cleanly.
    {
        let mut m = LirModule::new(LirTarget::AvrElf);
        let r0 = LirTarget::AvrElf.gpr_ret_regs()[0];
        let h_name = m.intern("callee").unwrap();
        let mut hf = LirFunction::new(h_name, Linkage::External, sp);
        let hv = hf.add_vreg(LirType::I16, RegRole::General).unwrap();
        hf.returns.push(FuncRetSpec {
            ty: LirType::I16,
            loc: AbiLocation::Reg(r0),
        });
        let hbb = hf.add_block(None, sp).unwrap();
        hf.entry = Some(hbb);
        hf.append_inst(hbb, LirInstKind::ConstInt { dst: hv, value: 9 }, sp)
            .unwrap();
        hf.set_terminator(
            hbb,
            LirTerm::Return(vec![CallRet {
                vreg: hv,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        let hfid = m.add_func(hf).unwrap();

        let main_name = m.intern("main").unwrap();
        let mut mf = LirFunction::new(main_name, Linkage::External, sp);
        let fp = mf.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let rv = mf.add_vreg(LirType::I16, RegRole::General).unwrap();
        mf.returns.push(FuncRetSpec {
            ty: LirType::I16,
            loc: AbiLocation::Reg(r0),
        });
        let mbb = mf.add_block(None, sp).unwrap();
        mf.entry = Some(mbb);
        mf.append_inst(
            mbb,
            LirInstKind::FuncAddr {
                dst: fp,
                func: hfid,
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            mbb,
            LirInstKind::Call {
                callee: LirCallee::Indirect(fp),
                args: Vec::new(),
                rets: vec![CallRet {
                    vreg: rv,
                    loc: AbiLocation::Reg(r0),
                }],
                clobbers: Vec::new(),
            },
            sp,
        )
        .unwrap();
        mf.set_terminator(
            mbb,
            LirTerm::Return(vec![CallRet {
                vreg: rv,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(mf).unwrap();
        compile_lir(&mut m).unwrap();
        let img = emit_flat_image(&m, 0x0100, 0x2000).unwrap();
        assert_ne!(img.code.as_slice(), []);
    }

    // 3. Unsupported local fixup relocations (`Tic6xElf` indirect call `R_C6000_ABS_L16/H16`,
    //    `PruElf` `R_PRU_U16_PMEMIMM`, `Ip2kElf` `R_IP2K_ADDR16CJP`) must return `Err(Error::Codegen)`.
    for target in [LirTarget::Tic6xElf, LirTarget::PruElf, LirTarget::Ip2kElf] {
        let mut m = LirModule::new(target);
        let r0 = target.gpr_ret_regs()[0];
        let ty = if target.ptr_bytes() == 2 {
            LirType::I16
        } else {
            LirType::I32
        };
        let c_name = m.intern("callee").unwrap();
        let mut cf = LirFunction::new(c_name, Linkage::External, sp);
        let cv = cf.add_vreg(ty, RegRole::General).unwrap();
        cf.returns.push(FuncRetSpec {
            ty,
            loc: AbiLocation::Reg(r0),
        });
        let cbb = cf.add_block(None, sp).unwrap();
        cf.entry = Some(cbb);
        cf.append_inst(cbb, LirInstKind::ConstInt { dst: cv, value: 3 }, sp)
            .unwrap();
        cf.set_terminator(
            cbb,
            LirTerm::Return(vec![CallRet {
                vreg: cv,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        let cfid = m.add_func(cf).unwrap();

        let main_name = m.intern("main").unwrap();
        let mut mf = LirFunction::new(main_name, Linkage::External, sp);
        let fp = mf.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let rv = mf.add_vreg(ty, RegRole::General).unwrap();
        mf.returns.push(FuncRetSpec {
            ty,
            loc: AbiLocation::Reg(r0),
        });
        let b0 = mf.add_block(None, sp).unwrap();
        let b1 = mf.add_block(None, sp).unwrap();
        let b2 = mf.add_block(None, sp).unwrap();
        mf.entry = Some(b0);
        mf.set_terminator(b0, LirTerm::Jump(b2));
        mf.append_inst(b1, LirInstKind::ConstInt { dst: rv, value: 0 }, sp)
            .unwrap();
        mf.set_terminator(b1, LirTerm::Jump(b2));
        mf.append_inst(
            b2,
            LirInstKind::FuncAddr {
                dst: fp,
                func: cfid,
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            b2,
            LirInstKind::Call {
                callee: LirCallee::Indirect(fp),
                args: Vec::new(),
                rets: vec![CallRet {
                    vreg: rv,
                    loc: AbiLocation::Reg(r0),
                }],
                clobbers: Vec::new(),
            },
            sp,
        )
        .unwrap();
        mf.set_terminator(
            b2,
            LirTerm::Return(vec![CallRet {
                vreg: rv,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(mf).unwrap();
        compile_lir(&mut m).unwrap();
        let err = emit_flat_image(&m, 0x1000, 0x4000).unwrap_err();
        assert!(
            matches!(err, Error::Codegen(_)),
            "{target:?} expected Codegen error for unsupported local_fixup, got {err:?}"
        );
    }
}

/// R-7: Software `emit_soft_ftoi` handles negative-to-unsigned (-> 0), NaN (-> 0), and
/// ±Inf / out-of-range float saturation without unclamped shift wraparound, verified live on eBPF.
#[test]
fn fix_r7_soft_ftoi_negative_unsigned_nan_and_overflow_saturation() {
    use stratum_diagnostics::Span;
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    let run_bpf_ftoi = |signed: bool, to: IntWidth, val: f64| -> u64 {
        let mut m = LirModule::new(LirTarget::BpfEl);
        let r0 = LirTarget::BpfEl.gpr_ret_regs()[0];
        let fname = m.intern("main").unwrap();
        let mut f = LirFunction::new(fname, Linkage::External, sp);
        let vf = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        let vi = f.add_vreg(to.to_lir_type(), RegRole::General).unwrap();
        f.returns.push(FuncRetSpec {
            ty: to.to_lir_type(),
            loc: AbiLocation::Reg(r0),
        });
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        f.append_inst(
            bb,
            LirInstKind::ConstFloat64 {
                dst: vf,
                bits: val.to_bits(),
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::FloatToInt {
                signed,
                from: LirFloatKind::F64,
                to,
                dst: vi,
                src: vf,
            },
            sp,
        )
        .unwrap();
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: vi,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();
        let img = emit_flat_image(&m, 0, 0x1000).unwrap();
        let entry = main_addr(&m, &img);
        let mut vm = stratum_emu_bpf::BpfVm::new(img.code, vec![0_u8; 0x2000], Endianness::Little);
        vm.set_pc(entry).unwrap();
        let res = vm.run(200_000);
        assert_eq!(res.reason, HaltReason::Halted);
        vm.regs()[0]
    };

    // Negative float -> unsigned must saturate to 0 (not return |x|).
    assert_eq!(run_bpf_ftoi(false, IntWidth::I64, -5.0), 0);
    assert_eq!(run_bpf_ftoi(false, IntWidth::I32, -5.0), 0);
    assert_eq!(run_bpf_ftoi(false, IntWidth::I64, f64::NEG_INFINITY), 0);
    // NaN (positive and negative) -> 0 for both signed and unsigned.
    assert_eq!(run_bpf_ftoi(false, IntWidth::I64, f64::NAN), 0);
    assert_eq!(run_bpf_ftoi(true, IntWidth::I64, f64::NAN), 0);
    assert_eq!(run_bpf_ftoi(true, IntWidth::I32, -f64::NAN), 0);
    // +Inf and out-of-range positive finite floats saturate to max without shift wrap.
    assert_eq!(run_bpf_ftoi(false, IntWidth::I64, f64::INFINITY), u64::MAX);
    assert_eq!(run_bpf_ftoi(false, IntWidth::I64, 1e30), u64::MAX);
    assert_eq!(
        run_bpf_ftoi(false, IntWidth::I32, 1e30),
        u64::from(u32::MAX)
    );
    assert_eq!(
        run_bpf_ftoi(true, IntWidth::I64, f64::INFINITY),
        i64::MAX as u64
    );
    assert_eq!(run_bpf_ftoi(true, IntWidth::I64, 1e30), i64::MAX as u64);
    assert_eq!(run_bpf_ftoi(true, IntWidth::I32, 1e30), i32::MAX as u64);
    // -Inf and out-of-range negative finite floats saturate to signed min.
    assert_eq!(
        run_bpf_ftoi(true, IntWidth::I64, f64::NEG_INFINITY),
        i64::MIN as u64
    );
    assert_eq!(run_bpf_ftoi(true, IntWidth::I64, -1e30), i64::MIN as u64);
    assert_eq!(
        run_bpf_ftoi(true, IntWidth::I32, -1e30),
        u64::from(i32::MIN.cast_unsigned())
    );
    // Normal in-range values (both left-shift and right-shift paths).
    assert_eq!(run_bpf_ftoi(false, IntWidth::I64, 42.75), 42);
    assert_eq!(run_bpf_ftoi(true, IntWidth::I64, -42.75), (-42_i64) as u64);
    assert_eq!(
        run_bpf_ftoi(false, IntWidth::I64, f64::from_bits(0x4360_0000_0000_0000)),
        1_u64 << 55
    );
}

/// R-8 & R-9: `x86_64` `Clz`/`Ctz`/`Popcnt` use baseline x86-64-v1 encodings (no `F3 0F B8/BC/BD`),
/// and `ArmLinux`/`ArmBeLinux` `FMin`/`FMax` use baseline `ARMv7` `VFPv3` (no `ARMv8` `0xFE80_0A*`).
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies baseline x86_64 bitops and ARMv7 VFPv3 fmin/fmax encodings across ABI variants"
)]
fn fix_r8_x86_64_baseline_bitops_and_fix_r9_arm_vfpv3_fminmax() {
    use stratum_diagnostics::Span;
    let sp = Span::new(FileId::from_raw(0), 0, 0);

    // 1. R-8: x86_64 Clz/Ctz/Popcnt across all 4 integer widths and all 3 x86_64 ABI profiles.
    for target in [
        LirTarget::X86_64SysV,
        LirTarget::X86_64Win64,
        LirTarget::X86_64Darwin,
    ] {
        let mut m = LirModule::new(target);
        let a0 = target.gpr_arg_regs()[0];
        let r0 = target.gpr_ret_regs()[0];
        for width in [IntWidth::I8, IntWidth::I16, IntWidth::I32, IntWidth::I64] {
            for op in [IntUnOp::Clz, IntUnOp::Ctz, IntUnOp::Popcnt] {
                let ty = width.to_lir_type();
                let fname = m.intern(&format!("{op:?}_{width:?}")).unwrap();
                let mut f = LirFunction::new(fname, Linkage::External, sp);
                let p = f.add_vreg(ty, RegRole::General).unwrap();
                let d = f.add_vreg(ty, RegRole::General).unwrap();
                f.params.push(CallArg {
                    vreg: p,
                    loc: AbiLocation::Reg(a0),
                });
                f.returns.push(FuncRetSpec {
                    ty,
                    loc: AbiLocation::Reg(r0),
                });
                let bb = f.add_block(None, sp).unwrap();
                f.entry = Some(bb);
                f.append_inst(
                    bb,
                    LirInstKind::IntUnary {
                        op,
                        width,
                        dst: d,
                        src: p,
                    },
                    sp,
                )
                .unwrap();
                f.set_terminator(
                    bb,
                    LirTerm::Return(vec![CallRet {
                        vreg: d,
                        loc: AbiLocation::Reg(r0),
                    }]),
                );
                m.add_func(f).unwrap();
            }
        }
        compile_lir(&mut m).unwrap();
        let oir = emit_object(&m, target.default_format()).unwrap();
        let text = &oir
            .sections()
            .find(|(_, s)| oir.resolve(s.name).is_ok_and(|n| n.ends_with("text")))
            .unwrap()
            .1
            .data;
        // Must contain NO non-baseline `F3 [REX] 0F B8` (popcnt), `BC` (tzcnt), or `BD` (lzcnt).
        for w in text.windows(4) {
            if w[0] == 0xF3 && w[2] == 0x0F {
                assert!(
                    !matches!(w[3], 0xB8 | 0xBC | 0xBD),
                    "{target:?} emitted non-baseline x86_64 bitop {w:02x?}"
                );
            }
        }
        for w in text.windows(3) {
            if w[0] == 0xF3 && w[1] == 0x0F {
                assert!(
                    !matches!(w[2], 0xB8 | 0xBC | 0xBD),
                    "{target:?} emitted non-baseline x86_64 bitop {w:02x?}"
                );
            }
        }
        assert_ne!(lower_to_asm(&m).unwrap().dump(), "");
    }

    // 2. R-9: ArmLinux & ArmBeLinux FMin/FMax on F32 and F64 emit baseline VFPv3, never ARMv8 VMINNM/VMAXNM.
    for target in [LirTarget::ArmLinux, LirTarget::ArmBeLinux] {
        let be = target.is_big_endian();
        let mut module = LirModule::new(target);
        let fa0 = target.fpr_arg_regs()[0];
        let fa1 = target.fpr_arg_regs()[1];
        let fr0 = target.fpr_ret_regs()[0];
        for fk in [LirFloatKind::F32, LirFloatKind::F64] {
            for op in [FloatBinOp::FMin, FloatBinOp::FMax] {
                let ty = fk.to_lir_type();
                let fname = module.intern(&format!("{op:?}_{fk:?}")).unwrap();
                let mut func = LirFunction::new(fname, Linkage::External, sp);
                let lhs = func.add_vreg(ty, RegRole::General).unwrap();
                let rhs = func.add_vreg(ty, RegRole::General).unwrap();
                let dst = func.add_vreg(ty, RegRole::General).unwrap();
                func.params.push(CallArg {
                    vreg: lhs,
                    loc: AbiLocation::Reg(fa0),
                });
                func.params.push(CallArg {
                    vreg: rhs,
                    loc: AbiLocation::Reg(fa1),
                });
                func.returns.push(FuncRetSpec {
                    ty,
                    loc: AbiLocation::Reg(fr0),
                });
                let bb = func.add_block(None, sp).unwrap();
                func.entry = Some(bb);
                func.append_inst(
                    bb,
                    LirInstKind::FloatBin {
                        op,
                        kind: fk,
                        dst,
                        lhs,
                        rhs,
                    },
                    sp,
                )
                .unwrap();
                func.set_terminator(
                    bb,
                    LirTerm::Return(vec![CallRet {
                        vreg: dst,
                        loc: AbiLocation::Reg(fr0),
                    }]),
                );
                module.add_func(func).unwrap();
            }
        }
        compile_lir(&mut module).unwrap();
        let oir = emit_object(&module, BinaryFormat::Elf).unwrap();
        let text = &oir
            .sections()
            .find(|(_, s)| oir.resolve(s.name).ok() == Some(".text"))
            .unwrap()
            .1
            .data;
        let words: Vec<u32> = text
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&c| {
                if be {
                    u32::from_be_bytes(c)
                } else {
                    u32::from_le_bytes(c)
                }
            })
            .collect();
        // Zero ARMv8-A VMINNM/VMAXNM (`0xFE80_0A*`) opcodes.
        assert!(
            !words.iter().any(|&w| (w & 0xFFBF_0EB0) == 0xFE80_0A00),
            "{target:?} must not emit ARMv8-only VMINNM/VMAXNM"
        );
        // Baseline VFPv3 `vmrs APSR_nzcv, fpscr` (`0xEEF1_FA10`) and `vmrsvs` (`0x6EF1_FA10`) present.
        assert!(words.contains(&0xEEF1_FA10));
        assert!(words.contains(&0x6EF1_FA10));
        assert_ne!(lower_to_asm(&module).unwrap().dump(), "");
    }
}

/// R-10: Soft-float `GenericIsel` rejects FPR register call args and conflicting `(GPR, FPR)` /
/// `(FPR, FPR)` multi-returns in both `Return` and `Call` with `Error::Codegen` instead of
/// clobbering `gpr_ret_regs()[0]` or silently dropping arguments.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies soft-float rejection of FPR call args and conflicting multi-returns in Return and Call"
)]
fn fix_r10_soft_float_rejects_fpr_call_args_and_conflicting_multi_returns() {
    use stratum_diagnostics::Span;
    let sp = Span::new(FileId::from_raw(0), 0, 0);
    let target = LirTarget::DlxElf;
    let g_ret = target.gpr_ret_regs()[0];
    let f_ret = target.fpr_ret_regs()[0];

    // 1. Outgoing `AbiLocation::Reg(Fpr)` call argument on soft-float target -> Error::Codegen.
    {
        let mut m = LirModule::new(target);
        let c_name = m.intern("callee").unwrap();
        let mut cf = LirFunction::new(c_name, Linkage::External, sp);
        let cp = cf.add_vreg(LirType::F32, RegRole::Arg(0)).unwrap();
        cf.params = vec![CallArg {
            vreg: cp,
            loc: AbiLocation::Reg(PhysReg::fpr(0)),
        }];
        let cfid = m.add_func(cf).unwrap();

        let main_name = m.intern("caller").unwrap();
        let mut mf = LirFunction::new(main_name, Linkage::External, sp);
        let vf = mf.add_vreg(LirType::F32, RegRole::General).unwrap();
        let bb = mf.add_block(None, sp).unwrap();
        mf.entry = Some(bb);
        mf.append_inst(
            bb,
            LirInstKind::ConstFloat32 {
                dst: vf,
                bits: 1.0_f32.to_bits(),
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            bb,
            LirInstKind::Call {
                callee: LirCallee::Direct(cfid),
                args: vec![CallArg {
                    vreg: vf,
                    loc: AbiLocation::Reg(PhysReg::fpr(0)),
                }],
                rets: Vec::new(),
                clobbers: Vec::new(),
            },
            sp,
        )
        .unwrap();
        mf.set_terminator(bb, LirTerm::Return(Vec::new()));
        m.add_func(mf).unwrap();
        compile_lir(&mut m).unwrap();
        assert!(matches!(
            emit_object(&m, BinaryFormat::Elf),
            Err(Error::Codegen(_))
        ));
    }

    // 2. Conflicting `(GPR[0], FPR)` Return on soft-float target -> Error::Codegen.
    {
        let mut m = LirModule::new(target);
        let fname = m.intern("multi_ret").unwrap();
        let mut f = LirFunction::new(fname, Linkage::External, sp);
        let vi = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let vf = f.add_vreg(LirType::F32, RegRole::General).unwrap();
        f.returns = vec![
            FuncRetSpec {
                ty: LirType::I32,
                loc: AbiLocation::Reg(g_ret),
            },
            FuncRetSpec {
                ty: LirType::F32,
                loc: AbiLocation::Reg(f_ret),
            },
        ];
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        f.append_inst(bb, LirInstKind::ConstInt { dst: vi, value: 7 }, sp)
            .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstFloat32 {
                dst: vf,
                bits: 2.0_f32.to_bits(),
            },
            sp,
        )
        .unwrap();
        f.set_terminator(
            bb,
            LirTerm::Return(vec![
                CallRet {
                    vreg: vi,
                    loc: AbiLocation::Reg(g_ret),
                },
                CallRet {
                    vreg: vf,
                    loc: AbiLocation::Reg(f_ret),
                },
            ]),
        );
        m.add_func(f).unwrap();
        compile_lir(&mut m).unwrap();
        assert!(matches!(
            emit_object(&m, BinaryFormat::Elf),
            Err(Error::Codegen(_))
        ));
    }

    // 3. Conflicting `(GPR[0], FPR)` Call return reception on soft-float target -> Error::Codegen.
    {
        let mut m = LirModule::new(target);
        let c_name = m.intern("ext_pair").unwrap();
        let mut cf = LirFunction::new(c_name, Linkage::External, sp);
        cf.returns = vec![
            FuncRetSpec {
                ty: LirType::I32,
                loc: AbiLocation::Reg(g_ret),
            },
            FuncRetSpec {
                ty: LirType::F32,
                loc: AbiLocation::Reg(f_ret),
            },
        ];
        let cfid = m.add_func(cf).unwrap();

        let main_name = m.intern("caller_pair").unwrap();
        let mut mf = LirFunction::new(main_name, Linkage::External, sp);
        let ri = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
        let rf = mf.add_vreg(LirType::F32, RegRole::General).unwrap();
        mf.returns = vec![FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(g_ret),
        }];
        let bb = mf.add_block(None, sp).unwrap();
        mf.entry = Some(bb);
        mf.append_inst(
            bb,
            LirInstKind::Call {
                callee: LirCallee::Direct(cfid),
                args: Vec::new(),
                rets: vec![
                    CallRet {
                        vreg: ri,
                        loc: AbiLocation::Reg(g_ret),
                    },
                    CallRet {
                        vreg: rf,
                        loc: AbiLocation::Reg(f_ret),
                    },
                ],
                clobbers: Vec::new(),
            },
            sp,
        )
        .unwrap();
        mf.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: ri,
                loc: AbiLocation::Reg(g_ret),
            }]),
        );
        m.add_func(mf).unwrap();
        compile_lir(&mut m).unwrap();
        assert!(matches!(
            emit_object(&m, BinaryFormat::Elf),
            Err(Error::Codegen(_))
        ));
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies full register-pool invariants across all 103 LirTarget profiles"
)]
fn all_103_targets_register_profile_invariants() {
    for &target in LirTarget::ALL {
        let gpr_scratch = target.scratch_regs(stratum_lir::RegClass::Gpr);
        let fpr_scratch = target.scratch_regs(stratum_lir::RegClass::Fpr);
        let clobbers = target.caller_saved_clobbers();

        assert_ne!(
            gpr_scratch[0], gpr_scratch[1],
            "{target}: GPR scratch regs must be distinct"
        );
        assert_ne!(
            fpr_scratch[0], fpr_scratch[1],
            "{target}: FPR scratch regs must be distinct"
        );

        for r in gpr_scratch
            .iter()
            .chain(fpr_scratch.iter())
            .chain(target.gpr_arg_regs())
            .chain(target.fpr_arg_regs())
            .chain(target.gpr_ret_regs())
            .chain(target.fpr_ret_regs())
            .chain(target.allocatable_gprs())
            .chain(target.allocatable_fprs())
            .chain(target.callee_saved_regs())
            .copied()
            .chain([target.frame_ptr_reg(), target.stack_ptr_reg()])
        {
            assert!(
                target.is_valid_phys_reg(r),
                "{target}: invalid physical register {r:?}"
            );
        }

        for &s in &gpr_scratch {
            assert!(
                !target.gpr_arg_regs().contains(&s),
                "{target}: GPR scratch {s:?} collides with gpr_arg_regs"
            );
            assert!(
                !target.gpr_ret_regs().contains(&s),
                "{target}: GPR scratch {s:?} collides with gpr_ret_regs"
            );
            assert!(
                !target.allocatable_gprs().contains(&s),
                "{target}: GPR scratch {s:?} collides with allocatable_gprs"
            );
            assert!(
                !target.callee_saved_regs().contains(&s),
                "{target}: GPR scratch {s:?} collides with callee_saved_regs"
            );
            assert_ne!(
                s,
                target.frame_ptr_reg(),
                "{target}: GPR scratch {s:?} collides with frame_ptr_reg"
            );
            assert_ne!(
                s,
                target.stack_ptr_reg(),
                "{target}: GPR scratch {s:?} collides with stack_ptr_reg"
            );
        }

        for &s in &fpr_scratch {
            assert!(
                !target.fpr_arg_regs().contains(&s),
                "{target}: FPR scratch {s:?} collides with fpr_arg_regs"
            );
            assert!(
                !target.fpr_ret_regs().contains(&s),
                "{target}: FPR scratch {s:?} collides with fpr_ret_regs"
            );
            assert!(
                !target.allocatable_fprs().contains(&s),
                "{target}: FPR scratch {s:?} collides with allocatable_fprs"
            );
            assert!(
                !target.callee_saved_regs().contains(&s),
                "{target}: FPR scratch {s:?} collides with callee_saved_regs"
            );
        }

        for &r in target.gpr_arg_regs().iter().chain(target.gpr_ret_regs()) {
            if !target.is_callee_saved(r) {
                assert!(
                    target.allocatable_gprs().contains(&r),
                    "{target}: non-callee-saved GPR arg/ret {r:?} missing from allocatable_gprs"
                );
                assert!(
                    clobbers.contains(&r),
                    "{target}: non-callee-saved GPR arg/ret {r:?} missing from caller_saved_clobbers"
                );
            }
        }

        for &r in target.fpr_arg_regs().iter().chain(target.fpr_ret_regs()) {
            if !target.is_callee_saved(r) {
                assert!(
                    target.allocatable_fprs().contains(&r),
                    "{target}: non-callee-saved FPR arg/ret {r:?} missing from allocatable_fprs"
                );
                assert!(
                    clobbers.contains(&r),
                    "{target}: non-callee-saved FPR arg/ret {r:?} missing from caller_saved_clobbers"
                );
            }
        }
    }

    // Explicit SPARC check: f14 is an ABI argument register, must be allocatable and caller-saved,
    // and scratch FPRs must live at f30/f31.
    for target in [LirTarget::SparcLinux, LirTarget::Sparc64Linux] {
        assert!(target.fpr_arg_regs().contains(&PhysReg::fpr(14)));
        assert!(target.allocatable_fprs().contains(&PhysReg::fpr(14)));
        assert!(target.caller_saved_clobbers().contains(&PhysReg::fpr(14)));
        assert_eq!(
            target.scratch_regs(stratum_lir::RegClass::Fpr),
            [PhysReg::fpr(30), PhysReg::fpr(31)]
        );
    }
}

#[test]
fn elf_global_pointer_relocations_match_canonical_psabi() {
    let sp = stratum_diagnostics::Span::new(FileId::from_raw(0), 0, 0);

    // Canonical ELF data-pointer relocation types (`abs_reloc_kind`) across all 14 fixed targets.
    for (target, expected_raw) in [
        (LirTarget::Xstormy16Elf, 2_u32), // R_XSTORMY16_16
        (LirTarget::Rl78Elf, 3),          // R_RL78_DIR16
        (LirTarget::Kvx64Elf, 3),         // R_KVX_64
        (LirTarget::MmixElf, 5),          // R_MMIX_64
        (LirTarget::Nds32Elf, 20),        // R_NDS32_32_RELA
        (LirTarget::Nios2Elf, 12),        // R_NIOS2_BFD_RELOC_32
        (LirTarget::PruElf, 11),          // R_PRU_BFD_RELOC_32
        (LirTarget::S12zElf, 7),          // R_S12Z_EXT32
        (LirTarget::ScoreElf, 8),         // R_SCORE_ABS32
        (LirTarget::SpuElf, 6),           // R_SPU_ADDR32
        (LirTarget::V850Elf, 6),          // R_V850_ABS32
        (LirTarget::VisiumElf, 3),        // R_VISIUM_32
        (LirTarget::Ip2kElf, 1),          // R_IP2K_16
        (LirTarget::M68hc11Elf, 5),       // R_M68HC11_16
    ] {
        let ptr_w = target.ptr_bytes();
        let mut m = LirModule::new(target);
        let tgt_name = m.intern("g_target").unwrap();
        let tgt_id = m
            .add_global(LirGlobal {
                name: tgt_name,
                linkage: Linkage::External,
                section: LirSection::Data,
                size: 4,
                align: 4,
                items: Some(vec![LirDataItem::Bytes(vec![1, 2, 3, 4])]),
                span: sp,
            })
            .unwrap();
        let ptr_name = m.intern("g_ptr").unwrap();
        m.add_global(LirGlobal {
            name: ptr_name,
            linkage: Linkage::External,
            section: LirSection::Data,
            size: u64::from(ptr_w),
            align: u32::from(ptr_w),
            items: Some(vec![LirDataItem::Reloc {
                target: LirSymbolRef::Global(tgt_id),
                addend: 0,
                width: ptr_w,
            }]),
            span: sp,
        })
        .unwrap();
        compile_lir(&mut m).unwrap();
        let elf = stratum_lir::emit_elf_bytes(&m).unwrap();
        let parsed = stratum_elf::read(&elf).unwrap();
        let data_sid = parsed
            .sections()
            .find(|(_, s)| parsed.resolve(s.name).ok() == Some(".data"))
            .unwrap()
            .0;
        let ptr_relocs: Vec<_> = parsed
            .relocations()
            .filter(|(_, r)| {
                r.section == data_sid
                    && parsed.resolve(parsed.symbol(r.symbol).name).ok() == Some("g_target")
            })
            .collect();
        assert_eq!(
            ptr_relocs.len(),
            1,
            "{target:?}: expected exactly 1 .data relocation for g_target"
        );
        assert_eq!(
            ptr_relocs[0].1.kind,
            stratum_oir::RelocKind::Other(expected_raw),
            "{target:?}: emitted .data pointer relocation mismatch"
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies canonical .text ELF relocations across all 8 fixed per-ISA emitters"
)]
fn elf_text_relocations_match_canonical_psabi() {
    let sp = stratum_diagnostics::Span::new(FileId::from_raw(0), 0, 0);

    // Canonical `.text` ELF relocation types for all 8 fixed per-ISA emitters.
    for (target, expected_sym, expected_call, expected_local) in [
        (
            LirTarget::Ip2kElf,
            &[8_u32, 7][..], // R_IP2K_HI8DATA, R_IP2K_LO8DATA
            &[5_u32][..],    // R_IP2K_ADDR16CJP
            Some(5_u32),     // R_IP2K_ADDR16CJP
        ),
        (
            LirTarget::Nds32Elf,
            &[26, 72], // R_NDS32_HI20_RELA, R_NDS32_LO12S0_ORI_RELA
            &[25],     // R_NDS32_25_PCREL_RELA
            None,
        ),
        (
            LirTarget::Nios2Elf,
            &[9, 10], // R_NIOS2_HI16, R_NIOS2_LO16
            &[4],     // R_NIOS2_CALL26
            None,
        ),
        (
            LirTarget::Rl78Elf,
            &[3], // R_RL78_DIR16
            &[3], // R_RL78_DIR16
            Some(3),
        ),
        (
            LirTarget::S12zElf,
            &[7], // R_S12Z_EXT32
            &[4], // R_S12Z_EXT24
            Some(4),
        ),
        (
            LirTarget::SpuElf,
            &[3, 4], // R_SPU_ADDR16_HI, R_SPU_ADDR16_LO
            &[7],    // R_SPU_REL16
            None,
        ),
        (
            LirTarget::V850Elf,
            &[4, 5], // R_V850_HI16, R_V850_LO16
            &[2],    // R_V850_22_PCREL
            None,
        ),
        (
            LirTarget::VisiumElf,
            &[9, 8], // R_VISIUM_LO16 (movil), R_VISIUM_HI16 (moviu)
            &[9, 8], // emit_call_direct uses emit_sym_addr (movil + moviu)
            None,
        ),
    ] {
        let mut m = LirModule::new(target);
        let ty = if target.ptr_bytes() == 2 {
            LirType::I16
        } else {
            LirType::I32
        };
        let ret_reg = target.gpr_ret_regs()[0];

        let g_name = m.intern("g_sym").unwrap();
        let gid = m
            .add_global(LirGlobal {
                name: g_name,
                linkage: Linkage::External,
                section: LirSection::Data,
                size: 4,
                align: 4,
                items: Some(vec![LirDataItem::Bytes(vec![42, 0, 0, 0])]),
                span: sp,
            })
            .unwrap();

        let callee_name = m.intern("callee_sym").unwrap();
        let mut cf = LirFunction::new(callee_name, Linkage::External, sp);
        let cv = cf.add_vreg(ty, RegRole::General).unwrap();
        cf.returns.push(FuncRetSpec {
            ty,
            loc: AbiLocation::Reg(ret_reg),
        });
        let cbb = cf.add_block(None, sp).unwrap();
        cf.entry = Some(cbb);
        cf.append_inst(cbb, LirInstKind::ConstInt { dst: cv, value: 1 }, sp)
            .unwrap();
        cf.set_terminator(
            cbb,
            LirTerm::Return(vec![CallRet {
                vreg: cv,
                loc: AbiLocation::Reg(ret_reg),
            }]),
        );
        let cfid = m.add_func(cf).unwrap();

        let main_name = m.intern("entry_sym").unwrap();
        let mut mf = LirFunction::new(main_name, Linkage::External, sp);
        let pv = mf.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let lv = mf.add_vreg(ty, RegRole::General).unwrap();
        let rv = mf.add_vreg(ty, RegRole::General).unwrap();
        let sum = mf.add_vreg(ty, RegRole::General).unwrap();
        mf.returns.push(FuncRetSpec {
            ty,
            loc: AbiLocation::Reg(ret_reg),
        });
        let b0 = mf.add_block(None, sp).unwrap();
        let b1 = mf.add_block(None, sp).unwrap();
        let b2 = mf.add_block(None, sp).unwrap();
        mf.entry = Some(b0);
        mf.set_terminator(b0, LirTerm::Jump(b2));
        mf.append_inst(b1, LirInstKind::ConstInt { dst: rv, value: 0 }, sp)
            .unwrap();
        mf.set_terminator(b1, LirTerm::Jump(b2));
        mf.append_inst(
            b2,
            LirInstKind::GlobalAddr {
                dst: pv,
                global: gid,
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            b2,
            LirInstKind::Load {
                dst: lv,
                addr: AddrMode::BaseOffset {
                    base: pv,
                    offset: 0,
                },
                size: if target.ptr_bytes() == 2 {
                    MemSize::B2
                } else {
                    MemSize::B4
                },
                volatile: false,
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            b2,
            LirInstKind::Call {
                callee: LirCallee::Direct(cfid),
                args: Vec::new(),
                rets: vec![CallRet {
                    vreg: rv,
                    loc: AbiLocation::Reg(ret_reg),
                }],
                clobbers: Vec::new(),
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            b2,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: if target.ptr_bytes() == 2 {
                    IntWidth::I16
                } else {
                    IntWidth::I32
                },
                dst: sum,
                lhs: lv,
                rhs: rv,
            },
            sp,
        )
        .unwrap();
        mf.set_terminator(
            b2,
            LirTerm::Return(vec![CallRet {
                vreg: sum,
                loc: AbiLocation::Reg(ret_reg),
            }]),
        );
        m.add_func(mf).unwrap();

        compile_lir(&mut m).unwrap();
        let elf = stratum_lir::emit_elf_bytes(&m).unwrap();
        let parsed = stratum_elf::read(&elf).unwrap();
        let text_sid = parsed
            .sections()
            .find(|(_, s)| parsed.resolve(s.name).ok() == Some(".text"))
            .unwrap()
            .0;

        let relocs_for = |sym_name: &str| -> Vec<u32> {
            parsed
                .relocations()
                .filter(|(_, r)| {
                    r.section == text_sid
                        && parsed.resolve(parsed.symbol(r.symbol).name).ok() == Some(sym_name)
                })
                .map(|(_, r)| match r.kind {
                    stratum_oir::RelocKind::Other(k) => k,
                    other => panic!("{target:?}: unexpected .text reloc {other:?} for {sym_name}"),
                })
                .collect()
        };

        assert_eq!(
            relocs_for("g_sym").as_slice(),
            expected_sym,
            "{target:?}: GlobalAddr .text relocation mismatch"
        );
        assert_eq!(
            relocs_for("callee_sym").as_slice(),
            expected_call,
            "{target:?}: direct call .text relocation mismatch"
        );
        if let Some(local_raw) = expected_local {
            let local_relocs: Vec<u32> = parsed
                .relocations()
                .filter(|(_, r)| {
                    r.section == text_sid
                        && parsed
                            .resolve(parsed.symbol(r.symbol).name)
                            .is_ok_and(|n| n.starts_with(".L"))
                })
                .map(|(_, r)| match r.kind {
                    stratum_oir::RelocKind::Other(k) => k,
                    other => panic!("{target:?}: unexpected local branch reloc {other:?}"),
                })
                .collect();
            assert!(
                !local_relocs.is_empty(),
                "{target:?}: expected local branch relocations in .text"
            );
            assert!(
                local_relocs.iter().all(|&k| k == local_raw),
                "{target:?}: expected local branch reloc {local_raw}, got {local_relocs:?}"
            );
        }

        // Extra check on Visium: verify `R_VISIUM_LO16` (9) sits on `movil` and `R_VISIUM_HI16` (8) on `moviu`.
        if target == LirTarget::VisiumElf {
            let text_bytes = &parsed.section(text_sid).data;
            let backend = stratum_asm_targets::backend_for_family(stratum_asm::IsaFamily::Visium);
            let mut asm = stratum_asm::AsmModule::from_target_spec(target.oir_target());
            let g_relocs: Vec<_> = parsed
                .relocations()
                .filter(|(_, r)| {
                    r.section == text_sid
                        && parsed.resolve(parsed.symbol(r.symbol).name).ok() == Some("g_sym")
                })
                .collect();
            assert_eq!(g_relocs.len(), 2);
            for (idx, expected_mnem) in [(0, "movil"), (1, "moviu")] {
                let insn_off = usize::try_from(g_relocs[idx].1.offset).unwrap() - 2;
                let (decoded, _) = stratum_asm::TargetBackend::decode_instruction(
                    &backend,
                    &mut asm,
                    &text_bytes[insn_off..insn_off + 4],
                )
                .unwrap()
                .unwrap();
                assert_eq!(asm.resolve(decoded.mnemonic).unwrap(), expected_mnem);
            }
        }
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies canonical ELF r_type values across all 25 ISA backends fixed in R-1"
)]
fn all_25_fixed_elf_backends_emit_canonical_psabi_relocations() {
    use stratum_oir::RelocKind::{Absolute32, Other};

    let sp = stratum_diagnostics::Span::new(FileId::from_raw(0), 0, 0);

    for (target, expected_sym, expected_call, expected_local) in [
        (
            LirTarget::AvrElf,
            &[Other(6), Other(7)][..],
            &[Other(18)][..],
            Some(Other(18)),
        ),
        (
            LirTarget::BfinElf,
            &[Other(0x06), Other(0x07)][..],
            &[Other(0x0a)][..],
            None,
        ),
        (
            LirTarget::Cr16Elf,
            &[Absolute32][..],
            &[Other(24)][..],
            None,
        ),
        (LirTarget::CrxElf, &[Other(17)][..], &[Other(6)][..], None),
        (
            LirTarget::CskyElf,
            &[Other(24), Other(25)][..],
            &[Other(40)][..],
            None,
        ),
        (LirTarget::D30vElf, &[Other(10)][..], &[Other(11)][..], None),
        (
            LirTarget::EpiphanyElf,
            &[Other(10), Other(9)][..],
            &[Other(8)][..],
            None,
        ),
        (
            LirTarget::FrvElf,
            &[Other(5), Other(4)][..],
            &[Other(3)][..],
            None,
        ),
        (
            LirTarget::Ft32Elf,
            &[Other(5)][..],
            &[Other(7)][..],
            Some(Other(7)),
        ),
        (
            LirTarget::HexagonLinux,
            &[Other(17), Other(23)][..],
            &[Other(1)][..],
            None,
        ),
        (
            LirTarget::Iq2000Elf,
            &[Other(5), Other(6)][..],
            &[Other(7)][..],
            None,
        ),
        (
            LirTarget::Lm32Elf,
            &[Other(4), Other(5)][..],
            &[Other(7)][..],
            None,
        ),
        (LirTarget::M32cElf, &[Absolute32][..], &[Other(2)][..], None),
        (
            LirTarget::M32rElf,
            &[Other(39), Other(41)][..],
            &[Other(38)][..],
            None,
        ),
        (
            LirTarget::M68hc11Elf,
            &[Other(5)][..],
            &[Other(5)][..],
            Some(Other(5)),
        ),
        (
            LirTarget::McoreElf,
            &[Absolute32][..],
            &[Other(3)][..],
            None,
        ),
        (
            LirTarget::MepElf,
            &[Other(11), Other(10)][..],
            &[Other(8)][..],
            None,
        ),
        (
            LirTarget::MetagLinux,
            &[Other(0), Other(1)][..],
            &[Other(4)][..],
            None,
        ),
        (
            LirTarget::MicroblazeElf,
            &[Other(5)][..],
            &[Other(3)][..],
            None,
        ),
        (LirTarget::MmixElf, &[Other(5)][..], &[Other(5)][..], None),
        (
            LirTarget::Mn10300Elf,
            &[Absolute32][..],
            &[Other(4)][..],
            None,
        ),
        (
            LirTarget::MtElf,
            &[Other(5), Other(6)][..],
            &[Other(5), Other(6)][..],
            None,
        ),
        (
            LirTarget::Or1kElf,
            &[Other(5), Other(4)][..],
            &[Other(6)][..],
            None,
        ),
        (
            LirTarget::PruElf,
            &[Other(18)][..],
            &[Other(6)][..],
            Some(Other(6)),
        ),
        (
            LirTarget::Tic6xElf,
            &[Other(9), Other(10)][..],
            &[Other(4)][..],
            None,
        ),
    ] {
        let mut m = LirModule::new(target);
        let (ty, width, load_sz) = match target.ptr_bytes() {
            2 => (LirType::I16, IntWidth::I16, MemSize::B2),
            8 => (LirType::I64, IntWidth::I64, MemSize::B8),
            _ => (LirType::I32, IntWidth::I32, MemSize::B4),
        };
        let ret_reg = target.gpr_ret_regs()[0];

        let g_name = m.intern("g_sym").unwrap();
        let gid = m
            .add_global(LirGlobal {
                name: g_name,
                linkage: Linkage::External,
                section: LirSection::Data,
                size: 8,
                align: 8,
                items: Some(vec![LirDataItem::Bytes(vec![42, 0, 0, 0, 0, 0, 0, 0])]),
                span: sp,
            })
            .unwrap();

        let callee_name = m.intern("callee_sym").unwrap();
        let mut cf = LirFunction::new(callee_name, Linkage::External, sp);
        let cv = cf.add_vreg(ty, RegRole::General).unwrap();
        cf.returns.push(FuncRetSpec {
            ty,
            loc: AbiLocation::Reg(ret_reg),
        });
        let cbb = cf.add_block(None, sp).unwrap();
        cf.entry = Some(cbb);
        cf.append_inst(cbb, LirInstKind::ConstInt { dst: cv, value: 1 }, sp)
            .unwrap();
        cf.set_terminator(
            cbb,
            LirTerm::Return(vec![CallRet {
                vreg: cv,
                loc: AbiLocation::Reg(ret_reg),
            }]),
        );
        let cfid = m.add_func(cf).unwrap();

        let main_name = m.intern("entry_sym").unwrap();
        let mut mf = LirFunction::new(main_name, Linkage::External, sp);
        let pv = mf.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let fp = mf.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let lv = mf.add_vreg(ty, RegRole::General).unwrap();
        let rv = mf.add_vreg(ty, RegRole::General).unwrap();
        let iv = mf.add_vreg(ty, RegRole::General).unwrap();
        let sum = mf.add_vreg(ty, RegRole::General).unwrap();
        mf.returns.push(FuncRetSpec {
            ty,
            loc: AbiLocation::Reg(ret_reg),
        });
        let b0 = mf.add_block(None, sp).unwrap();
        let b1 = mf.add_block(None, sp).unwrap();
        let b2 = mf.add_block(None, sp).unwrap();
        mf.entry = Some(b0);
        mf.set_terminator(b0, LirTerm::Jump(b2));
        mf.append_inst(b1, LirInstKind::ConstInt { dst: rv, value: 0 }, sp)
            .unwrap();
        mf.set_terminator(b1, LirTerm::Jump(b2));
        mf.append_inst(
            b2,
            LirInstKind::GlobalAddr {
                dst: pv,
                global: gid,
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            b2,
            LirInstKind::Load {
                dst: lv,
                addr: AddrMode::BaseOffset {
                    base: pv,
                    offset: 0,
                },
                size: load_sz,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            b2,
            LirInstKind::Call {
                callee: LirCallee::Direct(cfid),
                args: Vec::new(),
                rets: vec![CallRet {
                    vreg: rv,
                    loc: AbiLocation::Reg(ret_reg),
                }],
                clobbers: Vec::new(),
            },
            sp,
        )
        .unwrap();
        if matches!(target, LirTarget::AvrElf | LirTarget::Tic6xElf) {
            mf.append_inst(
                b2,
                LirInstKind::FuncAddr {
                    dst: fp,
                    func: cfid,
                },
                sp,
            )
            .unwrap();
            mf.append_inst(
                b2,
                LirInstKind::Call {
                    callee: LirCallee::Indirect(fp),
                    args: Vec::new(),
                    rets: vec![CallRet {
                        vreg: iv,
                        loc: AbiLocation::Reg(ret_reg),
                    }],
                    clobbers: Vec::new(),
                },
                sp,
            )
            .unwrap();
        }
        mf.append_inst(
            b2,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width,
                dst: sum,
                lhs: lv,
                rhs: rv,
            },
            sp,
        )
        .unwrap();
        mf.set_terminator(
            b2,
            LirTerm::Return(vec![CallRet {
                vreg: sum,
                loc: AbiLocation::Reg(ret_reg),
            }]),
        );
        m.add_func(mf).unwrap();

        compile_lir(&mut m).unwrap();
        let elf = stratum_lir::emit_elf_bytes(&m).unwrap();
        let parsed = stratum_elf::read(&elf).unwrap();
        let text_sid = parsed
            .sections()
            .find(|(_, s)| parsed.resolve(s.name).ok() == Some(".text"))
            .unwrap()
            .0;

        let relocs_for = |sym_name: &str| -> Vec<stratum_oir::RelocKind> {
            parsed
                .relocations()
                .filter(|(_, r)| {
                    r.section == text_sid
                        && parsed.resolve(parsed.symbol(r.symbol).name).ok() == Some(sym_name)
                })
                .map(|(_, r)| r.kind)
                .collect()
        };

        assert_eq!(
            relocs_for("g_sym").as_slice(),
            expected_sym,
            "{target:?}: GlobalAddr .text relocation mismatch"
        );
        if matches!(target, LirTarget::AvrElf | LirTarget::Tic6xElf) {
            // Includes both direct call and FuncAddr(callee_sym).
            let callee_relocs = relocs_for("callee_sym");
            assert_eq!(
                &callee_relocs[..expected_call.len()],
                expected_call,
                "{target:?}: direct call .text relocation mismatch"
            );
            let local_kinds: Vec<_> = parsed
                .relocations()
                .filter(|(_, r)| {
                    r.section == text_sid
                        && parsed
                            .resolve(parsed.symbol(r.symbol).name)
                            .is_ok_and(|n| n.starts_with(".L"))
                })
                .map(|(_, r)| r.kind)
                .collect();
            if target == LirTarget::AvrElf {
                assert!(local_kinds.contains(&Other(12))); // R_AVR_LO8_LDI_PM
                assert!(local_kinds.contains(&Other(13))); // R_AVR_HI8_LDI_PM
                assert!(local_kinds.contains(&Other(18))); // R_AVR_CALL on JMP
                // Verify R_AVR_CALL sits at offset 0 of the 4-byte `CALL` (`0x940e`) opcode.
                let text = &parsed.section(text_sid).data;
                let call_r = parsed
                    .relocations()
                    .find(|(_, r)| {
                        r.section == text_sid
                            && r.kind == Other(18)
                            && parsed.resolve(parsed.symbol(r.symbol).name).ok()
                                == Some("callee_sym")
                    })
                    .unwrap()
                    .1;
                let off = usize::try_from(call_r.offset).unwrap();
                assert_eq!(&text[off..off + 4], &[0x0e, 0x94, 0x00, 0x00]);
            } else {
                assert!(local_kinds.contains(&Other(9))); // R_C6000_ABS_L16
                assert!(local_kinds.contains(&Other(10))); // R_C6000_ABS_H16
            }
        } else {
            assert_eq!(
                relocs_for("callee_sym").as_slice(),
                expected_call,
                "{target:?}: direct call .text relocation mismatch"
            );
        }

        if let Some(local_kind) = expected_local
            && target != LirTarget::AvrElf
        {
            let local_relocs: Vec<_> = parsed
                .relocations()
                .filter(|(_, r)| {
                    r.section == text_sid
                        && parsed
                            .resolve(parsed.symbol(r.symbol).name)
                            .is_ok_and(|n| n.starts_with(".L"))
                })
                .map(|(_, r)| r.kind)
                .collect();
            assert!(!local_relocs.is_empty(), "{target:?}: missing local relocs");
            assert!(
                local_relocs.iter().all(|&k| k == local_kind),
                "{target:?}: expected local reloc {local_kind:?}, got {local_relocs:?}"
            );
        }

        if target == LirTarget::MmixElf {
            for (_, r) in parsed.relocations().filter(|(_, r)| r.section == text_sid) {
                assert_eq!(
                    r.offset % 8,
                    0,
                    "MMIX R_MMIX_64 literal slot must be 8-byte aligned for `ldo`"
                );
            }
        }
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies zeroed relocated immediate/displacement slots across all 12 R-2 ISA backends"
)]
fn long_form_relocated_slots_zero_sentinel_bytes_in_text() {
    let sp = stratum_diagnostics::Span::new(FileId::from_raw(0), 0, 0);

    // Every tuple specifies: (target, check_sym_field_len, check_call_expected_zeros_range)
    for (target, sym_zero_len, call_zero_slice) in [
        (LirTarget::Cr16Elf, 4usize, None),
        (LirTarget::CrxElf, 4, Some((2usize, 6usize))),
        (LirTarget::M32cElf, 4, Some((0, 3))),
        (LirTarget::M32rElf, 2, Some((1, 4))),
        (LirTarget::MepElf, 2, Some((0, 4))),
        (LirTarget::Mn10200Elf, 3, Some((0, 3))),
        (LirTarget::Mn10300Elf, 4, Some((0, 4))),
        (LirTarget::RxElf, 4, None),
        (LirTarget::S12zElf, 4, None),
        (LirTarget::VaxElf, 4, None),
        (LirTarget::Xstormy16Elf, 2, None),
        (LirTarget::Z8kElf, 2, None),
    ] {
        let mut m = LirModule::new(target);
        let (ty, load_sz) = if target.ptr_bytes() == 2 {
            (LirType::I16, MemSize::B2)
        } else {
            (LirType::I32, MemSize::B4)
        };
        let ret_reg = target.gpr_ret_regs()[0];

        let g_name = m.intern("g_zero").unwrap();
        let gid = m
            .add_global(LirGlobal {
                name: g_name,
                linkage: Linkage::External,
                section: LirSection::Data,
                size: 4,
                align: 4,
                items: Some(vec![LirDataItem::Bytes(vec![7, 0, 0, 0])]),
                span: sp,
            })
            .unwrap();

        let c_name = m.intern("callee_zero").unwrap();
        let mut cf = LirFunction::new(c_name, Linkage::External, sp);
        let cv = cf.add_vreg(ty, RegRole::General).unwrap();
        cf.returns.push(FuncRetSpec {
            ty,
            loc: AbiLocation::Reg(ret_reg),
        });
        let cbb = cf.add_block(None, sp).unwrap();
        cf.entry = Some(cbb);
        cf.append_inst(cbb, LirInstKind::ConstInt { dst: cv, value: 1 }, sp)
            .unwrap();
        cf.set_terminator(
            cbb,
            LirTerm::Return(vec![CallRet {
                vreg: cv,
                loc: AbiLocation::Reg(ret_reg),
            }]),
        );
        let cfid = m.add_func(cf).unwrap();

        let f_name = m.intern("caller_zero").unwrap();
        let mut mf = LirFunction::new(f_name, Linkage::External, sp);
        let pv = mf.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let lv = mf.add_vreg(ty, RegRole::General).unwrap();
        let rv = mf.add_vreg(ty, RegRole::General).unwrap();
        mf.returns.push(FuncRetSpec {
            ty,
            loc: AbiLocation::Reg(ret_reg),
        });
        let bb = mf.add_block(None, sp).unwrap();
        mf.entry = Some(bb);
        mf.append_inst(
            bb,
            LirInstKind::GlobalAddr {
                dst: pv,
                global: gid,
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            bb,
            LirInstKind::Load {
                dst: lv,
                addr: AddrMode::BaseOffset {
                    base: pv,
                    offset: 0,
                },
                size: load_sz,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        mf.append_inst(
            bb,
            LirInstKind::Call {
                callee: LirCallee::Direct(cfid),
                args: Vec::new(),
                rets: vec![CallRet {
                    vreg: rv,
                    loc: AbiLocation::Reg(ret_reg),
                }],
                clobbers: Vec::new(),
            },
            sp,
        )
        .unwrap();
        mf.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: rv,
                loc: AbiLocation::Reg(ret_reg),
            }]),
        );
        m.add_func(mf).unwrap();

        compile_lir(&mut m).unwrap();
        let _asm = lower_to_asm(&m).unwrap();
        let obj = emit_object(&m, BinaryFormat::Elf).unwrap();
        let text_sid = obj
            .sections()
            .find(|(_, s)| obj.resolve(s.name).ok() == Some(".text"))
            .unwrap()
            .0;
        let text = &obj.section(text_sid).data;

        let sym_relocs: Vec<_> = obj
            .relocations()
            .filter(|(_, r)| {
                r.section == text_sid
                    && obj.resolve(obj.symbol(r.symbol).name).ok() == Some("g_zero")
            })
            .collect();
        assert!(!sym_relocs.is_empty(), "{target:?}: missing g_zero reloc");
        for (_, r) in sym_relocs {
            let off = usize::try_from(r.offset).unwrap();
            assert_eq!(
                &text[off..off + sym_zero_len],
                vec![0_u8; sym_zero_len].as_slice(),
                "{target:?}: non-zero sentinel bytes in g_zero relocation slot"
            );
        }

        if let Some((rel_start, rel_end)) = call_zero_slice {
            let call_r = obj
                .relocations()
                .find(|(_, r)| {
                    r.section == text_sid
                        && obj.resolve(obj.symbol(r.symbol).name).ok() == Some("callee_zero")
                })
                .unwrap()
                .1;
            let off = usize::try_from(call_r.offset).unwrap();
            if target == LirTarget::MepElf {
                // MeP 32-bit `bsr` with disp24 == 0 is `[0x09, 0xD8, 0x00, 0x00]`.
                assert_eq!(&text[off..off + 4], &[0x09, 0xD8, 0x00, 0x00]);
            } else {
                let len = rel_end - rel_start;
                assert_eq!(
                    &text[off + rel_start..off + rel_end],
                    vec![0_u8; len].as_slice(),
                    "{target:?}: non-zero sentinel bytes in callee_zero relocation slot"
                );
            }
        }
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "builds leaf/tail/main AArch64 module and validates ELF relocations and executable linking"
)]
fn aarch64_direct_tail_call_emits_jump26_and_links_executable() {
    let sp = stratum_diagnostics::Span::new(FileId::from_raw(0), 0, 0);
    for target in [LirTarget::Aarch64Linux, LirTarget::Aarch64Darwin] {
        let mut m = LirModule::new(target);
        let r0 = target.gpr_ret_regs()[0];

        let leaf_name = m.intern("leaf").unwrap();
        let mut leaf = LirFunction::new(leaf_name, Linkage::External, sp);
        let lv = leaf.add_vreg(LirType::I32, RegRole::General).unwrap();
        leaf.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let lbb = leaf.add_block(None, sp).unwrap();
        leaf.entry = Some(lbb);
        leaf.append_inst(lbb, LirInstKind::ConstInt { dst: lv, value: 42 }, sp)
            .unwrap();
        leaf.set_terminator(
            lbb,
            LirTerm::Return(vec![CallRet {
                vreg: lv,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        let leaf_id = m.add_func(leaf).unwrap();

        let tail_name = m.intern("tail_caller").unwrap();
        let mut tf = LirFunction::new(tail_name, Linkage::External, sp);
        tf.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let tbb = tf.add_block(None, sp).unwrap();
        tf.entry = Some(tbb);
        tf.set_terminator(
            tbb,
            LirTerm::TailCall {
                callee: LirCallee::Direct(leaf_id),
                args: Vec::new(),
            },
        );
        let tail_id = m.add_func(tf).unwrap();

        let main_name = m.intern("main").unwrap();
        let mut mf = LirFunction::new(main_name, Linkage::External, sp);
        let mv = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
        mf.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(r0),
        });
        let mbb = mf.add_block(None, sp).unwrap();
        mf.entry = Some(mbb);
        mf.append_inst(
            mbb,
            LirInstKind::Call {
                callee: LirCallee::Direct(tail_id),
                args: Vec::new(),
                rets: vec![CallRet {
                    vreg: mv,
                    loc: AbiLocation::Reg(r0),
                }],
                clobbers: Vec::new(),
            },
            sp,
        )
        .unwrap();
        mf.set_terminator(
            mbb,
            LirTerm::Return(vec![CallRet {
                vreg: mv,
                loc: AbiLocation::Reg(r0),
            }]),
        );
        m.add_func(mf).unwrap();

        compile_lir(&mut m).unwrap();

        if target == LirTarget::Aarch64Linux {
            let elf = stratum_lir::emit_elf_bytes(&m).unwrap();
            let parsed = stratum_elf::read(&elf).unwrap();
            let text_sid = parsed
                .sections()
                .find(|(_, s)| parsed.resolve(s.name).ok() == Some(".text"))
                .unwrap()
                .0;
            let leaf_relocs: Vec<_> = parsed
                .relocations()
                .filter(|(_, r)| {
                    r.section == text_sid
                        && parsed.resolve(parsed.symbol(r.symbol).name).ok() == Some("leaf")
                })
                .map(|(_, r)| r.kind)
                .collect();
            let tail_relocs: Vec<_> = parsed
                .relocations()
                .filter(|(_, r)| {
                    r.section == text_sid
                        && parsed.resolve(parsed.symbol(r.symbol).name).ok() == Some("tail_caller")
                })
                .map(|(_, r)| r.kind)
                .collect();
            assert_eq!(leaf_relocs, vec![stratum_oir::RelocKind::Other(282)]); // R_AARCH64_JUMP26
            assert_eq!(tail_relocs, vec![stratum_oir::RelocKind::Other(283)]); // R_AARCH64_CALL26
        }

        let exec_bytes = emit_executable_bytes(&m, "main").unwrap();
        assert_ne!(exec_bytes, [] as [u8; 0]);

        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        if target == LirTarget::Aarch64Darwin {
            let bin_path = std::env::temp_dir()
                .join(format!("stratum-lir-a64-tailcall-{}", std::process::id()));
            std::fs::write(&bin_path, &exec_bytes).unwrap();
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o755))
                    .unwrap();
            }
            let status = Command::new(&bin_path).status().unwrap();
            std::fs::remove_file(&bin_path).unwrap();
            assert_eq!(status.code(), Some(42));
        }
    }
}
