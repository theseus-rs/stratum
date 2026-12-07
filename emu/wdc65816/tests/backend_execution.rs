//! End-to-end WDC 65C816 backend-to-emulator integration test.

use stratum_asm::{AsmModule, AsmTarget, Expr, Instruction, IsaFamily, Operand, TargetBackend};
use stratum_emu_wdc65816::{Emulator, HaltReason, Wdc65816};

type TestResult = Result<(), String>;

fn check_eq<T: Copy + PartialEq + core::fmt::Debug>(
    actual: T,
    expected: T,
    label: &str,
) -> TestResult {
    if actual == expected {
        Ok(())
    } else {
        Err(format!("{label}: expected {expected:?}, got {actual:?}"))
    }
}

fn check(cond: bool, msg: &str) -> TestResult {
    if cond { Ok(()) } else { Err(String::from(msg)) }
}

fn emit_asm<B: TargetBackend>(
    backend: &B,
    module: &mut AsmModule,
    out: &mut Vec<u8>,
    mnemonic: &str,
    operands: Vec<Operand>,
) -> TestResult {
    let interned = module
        .intern(mnemonic)
        .map_err(|err| format!("failed to intern `{mnemonic}`: {err}"))?;
    let mut insn = Instruction::new(0, interned);
    insn.operands = operands;
    let encoded = backend
        .encode_instruction(module, &insn)
        .map_err(|err| format!("failed to encode `{mnemonic}`: {err}"))?;
    out.extend_from_slice(&encoded);
    Ok(())
}

const fn imm(value: i128) -> Operand {
    Operand::Immediate(Expr::Integer(value))
}

const fn expr(value: i128) -> Operand {
    Operand::Expression(Expr::Integer(value))
}

fn target_spec(
    module: &mut AsmModule,
    kind: &str,
    fields: Vec<Operand>,
) -> Result<Operand, String> {
    let interned = module
        .intern(kind)
        .map_err(|err| format!("failed to intern target operand `{kind}`: {err}"))?;
    Ok(Operand::TargetSpecific {
        kind: interned,
        fields,
    })
}

#[test]
fn wdc65816_backend_native_16bit_fibonacci_executes() -> TestResult {
    let backend = stratum_asm_wdc65816::backend();
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Wdc65816));
    let native = module
        .intern("native")
        .map_err(|err| format!("intern native failed: {err}"))?;
    let m16 = module
        .intern("m16")
        .map_err(|err| format!("intern m16 failed: {err}"))?;
    let x16 = module
        .intern("x16")
        .map_err(|err| format!("intern x16 failed: {err}"))?;
    module.target_mut().mode = Some(native);
    module.target_mut().features.push(m16);
    module.target_mut().features.push(x16);

    // Switch to 16-bit native mode and compute fib(15) = 610 (0x0262 > 255) into C and $0300.
    let mut prog = Vec::new();
    emit_asm(&backend, &mut module, &mut prog, "clc", vec![])?; // $0200 (1)
    emit_asm(&backend, &mut module, &mut prog, "xce", vec![])?; // $0201 (1)
    emit_asm(&backend, &mut module, &mut prog, "rep", vec![imm(0x30)])?; // $0202 (2)
    let imm16_15 = target_spec(&mut module, "imm16", vec![imm(15)])?;
    let imm16_0 = target_spec(&mut module, "imm16", vec![imm(0)])?;
    let imm16_1 = target_spec(&mut module, "imm16", vec![imm(1)])?;
    let dp0 = target_spec(&mut module, "direct", vec![expr(0x00)])?;
    let dp2 = target_spec(&mut module, "direct", vec![expr(0x02)])?;
    let abs300 = target_spec(&mut module, "absolute", vec![expr(0x0300)])?;

    emit_asm(&backend, &mut module, &mut prog, "ldx", vec![imm16_15])?; // $0204 (3)
    emit_asm(&backend, &mut module, &mut prog, "lda", vec![imm16_0])?; // $0207 (3)
    emit_asm(&backend, &mut module, &mut prog, "sta", vec![dp0.clone()])?; // $020A (2)
    emit_asm(&backend, &mut module, &mut prog, "lda", vec![imm16_1])?; // $020C (3)
    emit_asm(&backend, &mut module, &mut prog, "sta", vec![dp2.clone()])?; // $020F (2)
    // Loop at $0211 (15 bytes):
    emit_asm(&backend, &mut module, &mut prog, "clc", vec![])?; // $0211 (1)
    emit_asm(&backend, &mut module, &mut prog, "lda", vec![dp0.clone()])?; // $0212 (2)
    emit_asm(&backend, &mut module, &mut prog, "adc", vec![dp2.clone()])?; // $0214 (2)
    emit_asm(&backend, &mut module, &mut prog, "tay", vec![])?; // $0216 (1)
    emit_asm(&backend, &mut module, &mut prog, "lda", vec![dp2.clone()])?; // $0217 (2)
    emit_asm(&backend, &mut module, &mut prog, "sta", vec![dp0.clone()])?; // $0219 (2)
    emit_asm(&backend, &mut module, &mut prog, "sty", vec![dp2])?; // $021B (2)
    emit_asm(&backend, &mut module, &mut prog, "dex", vec![])?; // $021D (1)
    emit_asm(&backend, &mut module, &mut prog, "bne", vec![imm(-15)])?; // $021E (2) -> $0211
    // Store 16-bit result to $0300 and halt with STP.
    emit_asm(&backend, &mut module, &mut prog, "lda", vec![dp0])?; // $0220 (2)
    emit_asm(&backend, &mut module, &mut prog, "sta", vec![abs300])?; // $0222 (3)
    emit_asm(&backend, &mut module, &mut prog, "stp", vec![])?; // $0225 (1)

    let mut cpu = Wdc65816::new();
    cpu.load_program(0x0200, &prog)
        .map_err(|err| format!("load failed: {err}"))?;
    cpu.set_pc(0x0200)
        .map_err(|err| format!("set_pc failed: {err}"))?;
    check_eq(cpu.run(500).reason, HaltReason::Halted, "wdc65816 halt")?;
    check(!cpu.emulation, "wdc65816 should be in 16-bit native mode")?;
    check_eq(cpu.c, 610, "wdc65816 C")?;
    check_eq(cpu.read_u16(0x0300), Ok(610), "wdc65816 mem[$0300]")
}

#[test]
fn wdc65816_backend_stack_indexed_load_and_emulator_api() -> TestResult {
    let backend = stratum_asm_wdc65816::backend();
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Wdc65816));
    let native = module
        .intern("native")
        .map_err(|err| format!("intern native failed: {err}"))?;
    let m16 = module
        .intern("m16")
        .map_err(|err| format!("intern m16 failed: {err}"))?;
    let x16 = module
        .intern("x16")
        .map_err(|err| format!("intern x16 failed: {err}"))?;
    module.target_mut().mode = Some(native);
    module.target_mut().features.push(m16);
    module.target_mut().features.push(x16);

    let imm16_val = target_spec(&mut module, "imm16", vec![imm(0x1234)])?;
    let imm16_zero = target_spec(&mut module, "imm16", vec![imm(0)])?;
    let dp0 = target_spec(&mut module, "direct", vec![expr(0x00)])?;

    let mut prog = Vec::new();
    emit_asm(&backend, &mut module, &mut prog, "clc", vec![])?;
    emit_asm(&backend, &mut module, &mut prog, "xce", vec![])?;
    emit_asm(&backend, &mut module, &mut prog, "rep", vec![imm(0x30)])?;
    emit_asm(&backend, &mut module, &mut prog, "lda", vec![imm16_val])?;
    emit_asm(&backend, &mut module, &mut prog, "pha", vec![])?;
    emit_asm(&backend, &mut module, &mut prog, "sta", vec![dp0.clone()])?;
    emit_asm(&backend, &mut module, &mut prog, "ldx", vec![dp0])?;
    emit_asm(&backend, &mut module, &mut prog, "lda", vec![imm16_zero])?;
    emit_asm(&backend, &mut module, &mut prog, "pla", vec![])?;
    emit_asm(&backend, &mut module, &mut prog, "stp", vec![])?;

    let mut cpu = Wdc65816::default();
    check_eq(cpu.register_names().len(), 8, "wdc65816 register count")?;
    cpu.write_reg("s", 0x01ff)
        .map_err(|err| format!("write s failed: {err}"))?;
    check_eq(cpu.read_reg("sp"), Ok(0x01ff), "wdc65816 sp")?;
    cpu.load_program(0x0200, &prog)
        .map_err(|err| format!("load failed: {err}"))?;
    cpu.set_pc(0x0200)
        .map_err(|err| format!("set_pc failed: {err}"))?;
    check_eq(cpu.pc(), 0x0200, "wdc65816 pc")?;
    check_eq(cpu.run(50).reason, HaltReason::Halted, "wdc65816 halt")?;
    check_eq(cpu.read_reg("c"), Ok(0x1234), "wdc65816 C after pla")?;
    check_eq(cpu.read_reg("x"), Ok(0x1234), "wdc65816 X from dp")?;

    cpu.reset();
    check_eq(cpu.pc(), 0, "wdc65816 pc after reset")?;
    check_eq(cpu.read_reg("c"), Ok(0), "wdc65816 C after reset")
}
