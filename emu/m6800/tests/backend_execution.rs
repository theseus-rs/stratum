//! End-to-end backend-to-emulator integration test for the Motorola 6800 (`M6800`) CPU.

use stratum_asm::{AsmModule, AsmTarget, Expr, Instruction, IsaFamily, Operand, TargetBackend};
use stratum_emu_m6800::{Emulator, HaltReason, M6800};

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

#[test]
fn m6800_backend_sum_loop_executes() -> TestResult {
    let backend = stratum_asm_m6800::backend();
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::M6800));

    // Compute sum(1..=10) = 55 in A, store to $0300, and halt with SWI.
    let mut prog = Vec::new();
    emit_asm(&backend, &mut module, &mut prog, "clra", vec![])?; // $0100 (1): A = 0
    emit_asm(&backend, &mut module, &mut prog, "ldab", vec![imm(10)])?; // $0101 (2): B = 10
    // loop at $0103 (4 bytes):
    emit_asm(&backend, &mut module, &mut prog, "aba", vec![])?; // $0103 (1): A += B
    emit_asm(&backend, &mut module, &mut prog, "decb", vec![])?; // $0104 (1): B -= 1
    emit_asm(&backend, &mut module, &mut prog, "bne", vec![imm(-4)])?; // $0105 (2): $0107 - 4 = $0103
    emit_asm(&backend, &mut module, &mut prog, "staa", vec![expr(0x0300)])?; // $0107 (3)
    emit_asm(&backend, &mut module, &mut prog, "swi", vec![])?; // $010A (1)

    let mut cpu = M6800::new();
    cpu.load_program(0x0100, &prog)
        .map_err(|err| format!("load_program failed: {err}"))?;
    cpu.set_pc(0x0100)
        .map_err(|err| format!("set_pc failed: {err}"))?;
    check_eq(cpu.run(200).reason, HaltReason::Halted, "m6800 halt")?;
    check_eq(cpu.a, 55, "m6800 A")?;
    let mem = cpu
        .read_u8(0x0300)
        .map_err(|err| format!("read_u8 failed: {err}"))?;
    check_eq(mem, 55, "m6800 mem[$0300]")
}
