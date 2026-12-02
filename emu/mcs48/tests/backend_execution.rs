//! End-to-end MCS-48 backend-to-emulator integration tests.

use stratum_asm::{
    AsmModule, AsmTarget, Expr, Instruction, IsaFamily, MemoryOperand, Operand, Register,
    TargetBackend,
};
use stratum_emu_mcs48::{Emulator, HaltReason, Mcs48, PSW_CY, TargetSpec, Trap};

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

fn emit<B: TargetBackend>(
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

fn reg(module: &mut AsmModule, name: &str) -> Result<Operand, String> {
    let sym = module
        .intern(name)
        .map_err(|err| format!("failed to intern `{name}`: {err}"))?;
    Ok(Operand::Register(Register {
        name: sym,
        class: None,
        index: None,
    }))
}

fn indirect(module: &mut AsmModule, base: &str) -> Result<Operand, String> {
    let sym = module
        .intern(base)
        .map_err(|err| format!("failed to intern `{base}`: {err}"))?;
    let mut mem = MemoryOperand::new();
    mem.base = Some(Register {
        name: sym,
        class: None,
        index: None,
    });
    Ok(Operand::Memory(mem))
}

const fn imm(value: i128) -> Operand {
    Operand::Immediate(Expr::Integer(value))
}

const fn expr(value: i128) -> Operand {
    Operand::Expression(Expr::Integer(value))
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end assembly emission and execution test for Fibonacci subroutine"
)]
fn mcs48_backend_fibonacci_subroutine_executes() -> TestResult {
    let backend = stratum_asm_mcs48::backend();
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mcs48));

    let a = reg(&mut module, "a")?;
    let r0 = reg(&mut module, "r0")?;
    let r1 = reg(&mut module, "r1")?;
    let r2 = reg(&mut module, "r2")?;
    let r3 = reg(&mut module, "r3")?;
    let at_r0 = indirect(&mut module, "r0")?;

    // Main at 0x000:
    //   MOV R1, #10        ; n = 10
    //   CALL 0x040         ; A = fib(R1)
    //   MOV R0, #0x30      ; store result in IRAM[0x30] and XRAM[0x30]
    //   MOV @R0, A
    //   MOVX @R0, A
    //   INSN8 0x01         ; undefined opcode trap sentinel
    let mut main = Vec::new();
    emit(
        &backend,
        &mut module,
        &mut main,
        "mov",
        vec![r1.clone(), imm(10)],
    )?;
    emit(&backend, &mut module, &mut main, "call", vec![expr(0x040)])?;
    emit(&backend, &mut module, &mut main, "mov", vec![r0, imm(0x30)])?;
    emit(
        &backend,
        &mut module,
        &mut main,
        "mov",
        vec![at_r0.clone(), a.clone()],
    )?;
    emit(
        &backend,
        &mut module,
        &mut main,
        "movx",
        vec![at_r0, a.clone()],
    )?;
    emit(&backend, &mut module, &mut main, "insn8", vec![imm(0x01)])?;

    // Subroutine fib at 0x040: computes fib(R1) into A using R2=a, R3=b.
    //   0x040: MOV R2, #0
    //   0x042: MOV R3, #1
    //   0x044: MOV A, R1
    //   0x045: JZ  0x4E
    //   loop (0x047):
    //   0x047: MOV A, R2
    //   0x048: ADD A, R3
    //   0x049: XCH A, R3      ; R3 = a+b, A = old b
    //   0x04A: MOV R2, A      ; R2 = old b
    //   0x04B: DJNZ R1, 0x47
    //   done (0x04D):
    //   0x04D: MOV A, R2
    //   0x04E: RET
    let mut fib = Vec::new();
    emit(
        &backend,
        &mut module,
        &mut fib,
        "mov",
        vec![r2.clone(), imm(0)],
    )?;
    emit(
        &backend,
        &mut module,
        &mut fib,
        "mov",
        vec![r3.clone(), imm(1)],
    )?;
    emit(
        &backend,
        &mut module,
        &mut fib,
        "mov",
        vec![a.clone(), r1.clone()],
    )?;
    emit(&backend, &mut module, &mut fib, "jz", vec![expr(0x4d)])?;
    let loop_addr = 0x40 + fib.len();
    check_eq(loop_addr, 0x47, "loop offset")?;
    emit(
        &backend,
        &mut module,
        &mut fib,
        "mov",
        vec![a.clone(), r2.clone()],
    )?;
    emit(
        &backend,
        &mut module,
        &mut fib,
        "add",
        vec![a.clone(), r3.clone()],
    )?;
    emit(&backend, &mut module, &mut fib, "xch", vec![a.clone(), r3])?;
    emit(
        &backend,
        &mut module,
        &mut fib,
        "mov",
        vec![r2.clone(), a.clone()],
    )?;
    emit(
        &backend,
        &mut module,
        &mut fib,
        "djnz",
        vec![r1, expr(0x47)],
    )?;
    let done_addr = 0x40 + fib.len();
    check_eq(done_addr, 0x4d, "done offset")?;
    emit(&backend, &mut module, &mut fib, "mov", vec![a, r2])?;
    emit(&backend, &mut module, &mut fib, "ret", vec![])?;

    let mut cpu = Mcs48::new();
    cpu.load_program(0x000, &main)
        .map_err(|err| format!("load main: {err}"))?;
    cpu.load_program(0x040, &fib)
        .map_err(|err| format!("load fib: {err}"))?;

    let res = cpu.run(500);
    check_eq(
        res.reason,
        HaltReason::Trap(Trap::IllegalInstruction("undefined mcs48 opcode")),
        "fibonacci trap sentinel",
    )?;
    check_eq(cpu.a, 55, "fib(10) in A")?;
    check_eq(cpu.read_u8(0x30), Ok(55), "fib(10) in IRAM[0x30]")?;
    check_eq(cpu.read_xram(0x30), 55, "fib(10) in XRAM[0x30]")
}

#[test]
fn mcs48_backend_bcd_table_and_ports_execute() -> TestResult {
    let backend = stratum_asm_mcs48::backend();
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mcs48));

    let a = reg(&mut module, "a")?;
    let at_a = indirect(&mut module, "a")?;
    let p1 = reg(&mut module, "p1")?;
    let p5 = reg(&mut module, "p5")?;
    let c = reg(&mut module, "c")?;
    let rb1 = reg(&mut module, "rb1")?;
    let r4 = reg(&mut module, "r4")?;

    // Program at 0x000:
    //   CLR C
    //   MOV A, #0x05
    //   MOVP3 A, @A       ; loads 0x47 from page 3 (0x305)
    //   ADD A, #0x58      ; 0x47 + 0x58 = 0x9F
    //   DA A              ; BCD adjust -> 0x05, CY=1
    //   OUTL P1, A        ; P1 = 0x05
    //   MOVD P5, A        ; P5 = 0x05
    //   SEL RB1
    //   MOV R4, A         ; IRAM[0x1C] = 0x05
    //   INSN8 0xF3        ; trap sentinel
    let mut prog = Vec::new();
    emit(&backend, &mut module, &mut prog, "clr", vec![c])?;
    emit(
        &backend,
        &mut module,
        &mut prog,
        "mov",
        vec![a.clone(), imm(0x05)],
    )?;
    emit(
        &backend,
        &mut module,
        &mut prog,
        "movp3",
        vec![a.clone(), at_a],
    )?;
    emit(
        &backend,
        &mut module,
        &mut prog,
        "add",
        vec![a.clone(), imm(0x58)],
    )?;
    emit(&backend, &mut module, &mut prog, "da", vec![a.clone()])?;
    emit(
        &backend,
        &mut module,
        &mut prog,
        "outl",
        vec![p1, a.clone()],
    )?;
    emit(
        &backend,
        &mut module,
        &mut prog,
        "movd",
        vec![p5, a.clone()],
    )?;
    emit(&backend, &mut module, &mut prog, "sel", vec![rb1])?;
    emit(&backend, &mut module, &mut prog, "mov", vec![r4, a])?;
    emit(&backend, &mut module, &mut prog, "insn8", vec![imm(0xf3)])?;

    let mut cpu = Mcs48::new();
    cpu.load_program(0x000, &prog)
        .map_err(|err| format!("load prog: {err}"))?;
    cpu.load_program(0x305, &[0x47])
        .map_err(|err| format!("load page3 table: {err}"))?;

    let res = cpu.run(50);
    check_eq(
        res.reason,
        HaltReason::Trap(Trap::IllegalInstruction("undefined mcs48 opcode")),
        "bcd program sentinel",
    )?;
    check_eq(cpu.a, 0x05, "BCD sum low digits")?;
    check_eq(cpu.psw & PSW_CY, PSW_CY, "BCD carry flag")?;
    check_eq(cpu.p1, 0x05, "P1 latch")?;
    check_eq(cpu.expander[1], 0x05, "P5 expander nibble")?;
    check_eq(cpu.read_u8(0x1c), Ok(0x05), "Bank 1 R4 at IRAM[0x1C]")
}

#[test]
fn mcs48_emulator_public_api_and_counter() -> TestResult {
    let mut cpu = Mcs48::default();
    check_eq(cpu.target(), TargetSpec::mcs48(), "target spec")?;
    check_eq(cpu.register_names().len(), 22, "register count")?;

    cpu.xram_mut()[0x10] = 0x3C;
    check_eq(cpu.xram()[0x10], 0x3C, "xram view")?;
    cpu.write_xram(0x11, 0xC3);
    check_eq(cpu.read_xram(0x11), 0xC3, "write/read xram")?;

    cpu.write_reg("r0", 0x20)
        .map_err(|err| format!("write r0: {err}"))?;
    check_eq(cpu.read_reg("r0"), Ok(0x20), "read r0")?;
    cpu.write_reg("p4", 0x09)
        .map_err(|err| format!("write p4: {err}"))?;
    check_eq(cpu.read_reg("p4"), Ok(0x09), "read p4")?;
    cpu.write_mem(0x20, &[0x6B])
        .map_err(|err| format!("write iram: {err}"))?;
    check_eq(cpu.iram()[0x20], 0x6B, "iram view")?;

    // 0x010: STRT CNT (0x45), MOV A, @R0 (0xF0)
    cpu.load_program(0x010, &[0x45, 0xF0])
        .map_err(|err| format!("load prog: {err}"))?;
    check_eq(cpu.rom()[0x010], 0x45, "rom view")?;
    cpu.set_pc(0x010).map_err(|err| format!("set_pc: {err}"))?;
    check_eq(cpu.pc(), 0x010, "pc after set_pc")?;

    cpu.set_t1(true);
    let _ = cpu.run(2);
    check_eq(cpu.a, 0x6B, "MOV A, @R0")?;
    cpu.set_t1(false);
    check_eq(cpu.t, 1, "counter incremented on T1 falling edge")?;

    cpu.reset();
    check_eq(cpu.pc(), 0, "pc after reset")
}
