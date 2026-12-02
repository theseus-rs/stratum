//! End-to-end backend-to-emulator integration test for the Motorola 6809 (`M6809`) CPU.

use stratum_asm::{
    AsmModule, AsmTarget, Expr, Instruction, IsaFamily, MemoryOperand, Operand, TargetBackend,
};
use stratum_emu_m6809::{Emulator, HaltReason, M6809};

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
fn m6809_backend_sum_loop_executes() -> TestResult {
    let backend = stratum_asm_m6809::backend();
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::M6809));

    // Compute sum(1..=10) = 55 in A using direct-page temp $20, store to $0300, and halt with SWI.
    let mut prog = Vec::new();
    emit_asm(&backend, &mut module, &mut prog, "clra", vec![])?; // $0100 (1): A = 0
    emit_asm(&backend, &mut module, &mut prog, "ldb", vec![imm(10)])?; // $0101 (2): B = 10
    // loop at $0103 (7 bytes):
    emit_asm(
        &backend,
        &mut module,
        &mut prog,
        "stb",
        vec![mem_disp(0x20)],
    )?; // $0103 (2): [$20] = B
    emit_asm(
        &backend,
        &mut module,
        &mut prog,
        "adda",
        vec![mem_disp(0x20)],
    )?; // $0105 (2): A += [$20]
    emit_asm(&backend, &mut module, &mut prog, "decb", vec![])?; // $0107 (1): B -= 1
    emit_asm(&backend, &mut module, &mut prog, "bne", vec![imm(-7)])?; // $0108 (2): $010A - 7 = $0103
    emit_asm(&backend, &mut module, &mut prog, "sta", vec![expr(0x0300)])?; // $010A (3)
    emit_asm(&backend, &mut module, &mut prog, "swi", vec![])?; // $010D (1)

    let mut cpu = M6809::new();
    cpu.load_program(0x0100, &prog)
        .map_err(|err| format!("load_program failed: {err}"))?;
    cpu.set_pc(0x0100)
        .map_err(|err| format!("set_pc failed: {err}"))?;
    check_eq(cpu.run(300).reason, HaltReason::Halted, "m6809 halt")?;
    check_eq(cpu.a, 55, "m6809 A")?;
    let mem = cpu
        .read_u8(0x0300)
        .map_err(|err| format!("read_u8 failed: {err}"))?;
    check_eq(mem, 55, "m6809 mem[$0300]")
}
