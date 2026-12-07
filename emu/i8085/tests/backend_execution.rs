//! End-to-end Intel 8085 backend-to-emulator integration test.

use stratum_asm::{
    AsmModule, AsmTarget, Expr, Instruction, IsaFamily, Operand, Register, TargetBackend,
};
use stratum_emu_i8085::{Emulator, HaltReason, I8085};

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

fn reg(module: &mut AsmModule, name: &str) -> Result<Operand, String> {
    let interned = module
        .intern(name)
        .map_err(|err| format!("failed to intern register `{name}`: {err}"))?;
    Ok(Operand::Register(Register {
        name: interned,
        class: None,
        index: None,
    }))
}

#[test]
fn i8085_backend_fibonacci_executes() -> TestResult {
    let backend = stratum_asm_i8085::backend();
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::I8085));

    let reg_a = reg(&mut module, "a")?;
    let reg_b = reg(&mut module, "b")?;
    let reg_c = reg(&mut module, "c")?;
    let reg_d = reg(&mut module, "d")?;

    // Program at $0100 computing fib(10) = 55 in A and storing to $0400.
    let mut prog = Vec::new();
    emit_asm(
        &backend,
        &mut module,
        &mut prog,
        "mvi",
        vec![reg_b.clone(), imm(10)],
    )?; // $0100 (2)
    emit_asm(
        &backend,
        &mut module,
        &mut prog,
        "mvi",
        vec![reg_c.clone(), imm(0)],
    )?; // $0102 (2)
    emit_asm(
        &backend,
        &mut module,
        &mut prog,
        "mvi",
        vec![reg_d.clone(), imm(1)],
    )?; // $0104 (2)
    // Loop at $0106:
    emit_asm(
        &backend,
        &mut module,
        &mut prog,
        "mov",
        vec![reg_a.clone(), reg_c.clone()],
    )?; // $0106 (1)
    emit_asm(&backend, &mut module, &mut prog, "add", vec![reg_d.clone()])?; // $0107 (1)
    emit_asm(
        &backend,
        &mut module,
        &mut prog,
        "mov",
        vec![reg_c.clone(), reg_d.clone()],
    )?; // $0108 (1)
    emit_asm(
        &backend,
        &mut module,
        &mut prog,
        "mov",
        vec![reg_d, reg_a.clone()],
    )?; // $0109 (1)
    emit_asm(&backend, &mut module, &mut prog, "dcr", vec![reg_b])?; // $010A (1)
    emit_asm(&backend, &mut module, &mut prog, "jnz", vec![expr(0x0106)])?; // $010B (3)
    emit_asm(&backend, &mut module, &mut prog, "mov", vec![reg_a, reg_c])?; // $010E (1)
    emit_asm(&backend, &mut module, &mut prog, "sta", vec![expr(0x0400)])?; // $010F (3)
    emit_asm(&backend, &mut module, &mut prog, "hlt", vec![])?; // $0112 (1)

    let mut cpu = I8085::new();
    cpu.load_program(0x0100, &prog)
        .map_err(|err| format!("load failed: {err}"))?;
    cpu.set_pc(0x0100)
        .map_err(|err| format!("set_pc failed: {err}"))?;
    check_eq(cpu.run(300).reason, HaltReason::Halted, "i8085 halt")?;
    check_eq(cpu.a, 55, "i8085 A")?;
    check_eq(cpu.read_u8(0x0400), Ok(55), "i8085 mem[$0400]")
}
