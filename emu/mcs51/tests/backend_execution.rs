//! End-to-end MCS-51 backend-to-emulator integration test.

use stratum_asm::{
    AsmModule, AsmTarget, Expr, Instruction, IsaFamily, Operand, Register, TargetBackend,
};
use stratum_emu_mcs51::{Emulator, HaltReason, Mcs51};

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
fn mcs51_backend_sum_loop_executes() -> TestResult {
    let backend = stratum_asm_mcs51::backend();
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mcs51));

    let reg_a = reg(&mut module, "a")?;
    let reg_r0 = reg(&mut module, "r0")?;
    let reg_r1 = reg(&mut module, "r1")?;

    // Compute sum(1..=10) = 55 in A using DJNZ R0, save in R1, and halt with architectural `sjmp -2`.
    let mut prog = Vec::new();
    emit_asm(
        &backend,
        &mut module,
        &mut prog,
        "mov",
        vec![reg_r0.clone(), imm(10)],
    )?; // 0x00 (2): R0 = 10
    emit_asm(&backend, &mut module, &mut prog, "clr", vec![reg_a.clone()])?; // 0x02 (1): A = 0
    // loop at 0x03:
    emit_asm(
        &backend,
        &mut module,
        &mut prog,
        "add",
        vec![reg_a.clone(), reg_r0.clone()],
    )?; // 0x03 (1): A += R0
    emit_asm(
        &backend,
        &mut module,
        &mut prog,
        "djnz",
        vec![reg_r0, imm(-3)],
    )?; // 0x04 (2): pc=0x06 - 3 = 0x03
    emit_asm(&backend, &mut module, &mut prog, "mov", vec![reg_r1, reg_a])?; // 0x06 (1): R1 = A
    emit_asm(&backend, &mut module, &mut prog, "sjmp", vec![imm(-2)])?; // 0x07 (2): SJMP $-2 -> halt

    let mut cpu = Mcs51::new();
    cpu.load_program(0x0000, &prog)
        .map_err(|err| err.to_string())?;
    check_eq(cpu.run(200).reason, HaltReason::Halted, "mcs51 halt")?;
    check_eq(cpu.a, 55, "mcs51 A")?;
    check_eq(cpu.iram.get(1).copied(), Some(55), "mcs51 iram[1] (R1)")
}
