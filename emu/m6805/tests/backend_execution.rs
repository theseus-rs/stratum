//! End-to-end backend-to-emulator integration test for the Motorola 6805 (`M6805`) CPU.

use stratum_asm::{
    AsmModule, AsmTarget, Expr, Instruction, IsaFamily, MemoryOperand, Operand, TargetBackend,
};
use stratum_emu_m6805::{Emulator, HaltReason, M6805};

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

fn mem_disp(displacement: i128) -> Operand {
    let mut mem = MemoryOperand::new();
    mem.displacement = Some(Expr::Integer(displacement));
    Operand::Memory(mem)
}

#[test]
fn m6805_backend_sum_loop_executes() -> TestResult {
    let backend = stratum_asm_m6805::backend();
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::M6805));

    // Compute sum(1..=10) = 55 in A using direct-page counter $20 and accumulator $21,
    // store final result to $0220, and halt with SWI.
    let mut prog = Vec::new();
    emit_asm(&backend, &mut module, &mut prog, "clra", vec![])?; // $0100 (1)
    emit_asm(
        &backend,
        &mut module,
        &mut prog,
        "sta",
        vec![mem_disp(0x21)],
    )?; // $0101 (2): sum = 0
    emit_asm(&backend, &mut module, &mut prog, "ldx", vec![imm(10)])?; // $0103 (2): X = 10
    // loop at $0105 (11 bytes):
    emit_asm(
        &backend,
        &mut module,
        &mut prog,
        "stx",
        vec![mem_disp(0x20)],
    )?; // $0105 (2): [$20] = X
    emit_asm(
        &backend,
        &mut module,
        &mut prog,
        "lda",
        vec![mem_disp(0x21)],
    )?; // $0107 (2): A = sum
    emit_asm(
        &backend,
        &mut module,
        &mut prog,
        "add",
        vec![mem_disp(0x20)],
    )?; // $0109 (2): A += X
    emit_asm(
        &backend,
        &mut module,
        &mut prog,
        "sta",
        vec![mem_disp(0x21)],
    )?; // $010B (2): sum = A
    emit_asm(&backend, &mut module, &mut prog, "decx", vec![])?; // $010D (1): X -= 1
    emit_asm(&backend, &mut module, &mut prog, "bne", vec![imm(-11)])?; // $010E (2): $0110 - 11 = $0105
    emit_asm(&backend, &mut module, &mut prog, "sta", vec![expr(0x0220)])?; // $0110 (3)
    emit_asm(&backend, &mut module, &mut prog, "swi", vec![])?; // $0113 (1)

    let mut cpu = M6805::new();
    cpu.load_program(0x0100, &prog)
        .map_err(|err| format!("load_program failed: {err}"))?;
    cpu.set_pc(0x0100)
        .map_err(|err| format!("set_pc failed: {err}"))?;
    check_eq(cpu.run(300).reason, HaltReason::Halted, "m6805 halt")?;
    check_eq(cpu.a, 55, "m6805 A")?;
    let mem = cpu
        .read_u8(0x0220)
        .map_err(|err| format!("read_u8 failed: {err}"))?;
    check_eq(mem, 55, "m6805 mem[$0220]")
}
