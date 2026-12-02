//! End-to-end MOS 6502 backend-to-emulator integration test.

use stratum_asm::{
    AsmModule, AsmTarget, Expr, Instruction, IsaFamily, MemoryOperand, Operand, TargetBackend,
};
use stratum_emu_mos6502::{Emulator, HaltReason, Mos6502, TargetSpec};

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
fn mos6502_backend_fibonacci_executes() -> TestResult {
    let backend = stratum_asm_mos6502::backend();
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mos6502));

    // Main at $0200: LDA #10; JSR $0210; STA $10; BRK
    let mut main = Vec::new();
    emit_asm(&backend, &mut module, &mut main, "lda", vec![imm(10)])?;
    emit_asm(&backend, &mut module, &mut main, "jsr", vec![expr(0x0210)])?;
    emit_asm(
        &backend,
        &mut module,
        &mut main,
        "sta",
        vec![mem_disp(0x10)],
    )?;
    emit_asm(&backend, &mut module, &mut main, "brk", vec![])?;

    // Fib subroutine at $0210: computes fib(A) into A via zero-page $00/$01 and RTS.
    let mut fib = Vec::new();
    emit_asm(&backend, &mut module, &mut fib, "tax", vec![])?; // $0210 (1)
    emit_asm(&backend, &mut module, &mut fib, "lda", vec![imm(0)])?; // $0211 (2)
    emit_asm(&backend, &mut module, &mut fib, "sta", vec![mem_disp(0x00)])?; // $0213 (2)
    emit_asm(&backend, &mut module, &mut fib, "lda", vec![imm(1)])?; // $0215 (2)
    emit_asm(&backend, &mut module, &mut fib, "sta", vec![mem_disp(0x01)])?; // $0217 (2)
    emit_asm(&backend, &mut module, &mut fib, "cpx", vec![imm(0)])?; // $0219 (2)
    emit_asm(&backend, &mut module, &mut fib, "beq", vec![imm(15)])?; // $021B (2) -> $022C
    // Loop body at $021D (15 bytes):
    emit_asm(&backend, &mut module, &mut fib, "clc", vec![])?; // $021D (1)
    emit_asm(&backend, &mut module, &mut fib, "lda", vec![mem_disp(0x00)])?; // $021E (2)
    emit_asm(&backend, &mut module, &mut fib, "adc", vec![mem_disp(0x01)])?; // $0220 (2)
    emit_asm(&backend, &mut module, &mut fib, "tay", vec![])?; // $0222 (1)
    emit_asm(&backend, &mut module, &mut fib, "lda", vec![mem_disp(0x01)])?; // $0223 (2)
    emit_asm(&backend, &mut module, &mut fib, "sta", vec![mem_disp(0x00)])?; // $0225 (2)
    emit_asm(&backend, &mut module, &mut fib, "sty", vec![mem_disp(0x01)])?; // $0227 (2)
    emit_asm(&backend, &mut module, &mut fib, "dex", vec![])?; // $0229 (1)
    emit_asm(&backend, &mut module, &mut fib, "bne", vec![imm(-15)])?; // $022A (2) -> $021D
    // Done at $022C:
    emit_asm(&backend, &mut module, &mut fib, "lda", vec![mem_disp(0x00)])?; // $022C (2)
    emit_asm(&backend, &mut module, &mut fib, "rts", vec![])?; // $022E (1)

    let mut cpu = Mos6502::new();
    cpu.load_program(0x0200, &main)
        .map_err(|err| format!("load main failed: {err}"))?;
    cpu.load_program(0x0210, &fib)
        .map_err(|err| format!("load fib failed: {err}"))?;
    cpu.set_pc(0x0200)
        .map_err(|err| format!("set_pc failed: {err}"))?;
    check_eq(cpu.run(500).reason, HaltReason::Halted, "mos6502 halt")?;
    check_eq(cpu.a, 55, "mos6502 A")?;
    check_eq(cpu.read_u8(0x10), Ok(55), "mos6502 mem[$10]")
}

#[test]
fn mos6502_emulator_api_and_addressing_modes() {
    let mut cpu = Mos6502::default();
    assert_eq!(cpu.target(), TargetSpec::mos6502());
    assert_eq!(cpu.pc(), 0);
    assert!(cpu.register_names().contains(&"a"));
    assert_eq!(cpu.write_reg("s", 0xf0), Ok(()));
    assert_eq!(cpu.read_reg("sp"), Ok(0xf0));

    assert_eq!(cpu.load_program(0x0022, &[0x00, 0x04]), Ok(()));
    assert_eq!(cpu.load_program(0x0030, &[0x00, 0x05]), Ok(()));
    assert_eq!(cpu.write_u8(0x0400, 0x11), Ok(()));
    assert_eq!(cpu.write_u8(0x0402, 0x22), Ok(()));
    assert_eq!(cpu.write_u8(0x0403, 0x33), Ok(()));
    assert_eq!(cpu.write_u8(0x0503, 0x21), Ok(()));
    assert_eq!(
        cpu.load_program(
            0x0200,
            &[
                0xa2, 0x02, // LDX #2
                0xa0, 0x03, // LDY #3
                0xb5, 0x20, // LDA $20,X
                0xb6, 0x20, // LDX $20,Y
                0xa2, 0x02, // LDX #2
                0xad, 0x00, 0x04, // LDA $0400
                0xbd, 0x00, 0x04, // LDA $0400,X
                0xb9, 0x00, 0x04, // LDA $0400,Y
                0xa1, 0x20, // LDA ($20,X)
                0xb1, 0x30, // LDA ($30),Y
                0x0a, // ASL A
                0x00, // BRK
            ],
        ),
        Ok(())
    );

    assert_eq!(cpu.set_pc(0x0200), Ok(()));
    assert_eq!(cpu.pc(), 0x0200);
    assert_eq!(cpu.run(100).reason, HaltReason::Halted);
    assert_eq!(cpu.read_reg("a"), Ok(0x42));

    cpu.reset();
    assert_eq!(cpu.pc(), 0);
    assert_eq!(cpu.read_reg("a"), Ok(0));
}
