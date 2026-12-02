//! End-to-end TI MSP430 backend-to-emulator integration test.

use stratum_emu_msp430::{Emulator, HaltReason, Msp430};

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

fn assemble_gas<E: core::fmt::Display>(
    encode: fn(&str, &str) -> Result<Vec<u8>, E>,
    program: &[(&str, &str)],
) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    for &(mnemonic, operands) in program {
        let encoded = encode(mnemonic, operands)
            .map_err(|err| format!("failed to assemble `{mnemonic} {operands}`: {err}"))?;
        bytes.extend_from_slice(&encoded);
    }
    Ok(bytes)
}

#[test]
fn msp430_backend_fibonacci_executes() -> TestResult {
    // Compute fib(10) = 55 in R12 via CALL/RET subroutine, store to &0x0300, and halt via CPUOFF.
    let main = assemble_gas(
        stratum_gas_msp430::encode,
        &[
            ("mov", "#10, r4"),      // 0x0200 (4 bytes)
            ("call", "#0x0220"),     // 0x0204 (4 bytes)
            ("mov", "r12, &0x0300"), // 0x0208 (4 bytes)
            ("bis", "#0x0010, r2"),  // 0x020C (4 bytes): SR_CPUOFF -> halt
        ],
    )?;
    let fib = assemble_gas(
        stratum_gas_msp430::encode,
        &[
            ("mov", "#0, r12"), // 0x0220 (2 bytes, CG)
            ("mov", "#1, r13"), // 0x0222 (2 bytes, CG)
            // loop at 0x0224:
            ("mov", "r12, r14"), // 0x0224 (2 bytes)
            ("add", "r13, r14"), // 0x0226 (2 bytes)
            ("mov", "r13, r12"), // 0x0228 (2 bytes)
            ("mov", "r14, r13"), // 0x022A (2 bytes)
            ("sub", "#1, r4"),   // 0x022C (2 bytes, CG)
            ("jne", "-6"),       // 0x022E (2 bytes): pc=0x0230 - 12 = 0x0224
            ("ret", ""),         // 0x0230 (2 bytes)
        ],
    )?;

    let mut cpu = Msp430::new();
    cpu.set_pc(0x0200)
        .map_err(|err| format!("set_pc failed: {err}"))?;
    cpu.write_reg("sp", 0x0400)
        .map_err(|err| format!("set sp failed: {err}"))?;
    cpu.load_program(0x0200, &main)
        .map_err(|err| format!("load main failed: {err}"))?;
    cpu.load_program(0x0220, &fib)
        .map_err(|err| format!("load fib failed: {err}"))?;
    check_eq(cpu.run(300).reason, HaltReason::Halted, "msp430 halt")?;
    check_eq(cpu.regs[12], 55, "msp430 R12")?;
    check_eq(cpu.read_u16(0x0300), Ok(55), "msp430 mem[0x0300]")
}

#[test]
fn msp430_backend_dadd_reti_and_emulator_api() -> TestResult {
    let prog = assemble_gas(
        stratum_gas_msp430::encode,
        &[
            ("mov", "#0x0019, r4"), // 0x0200 (4 bytes)
            ("dadd", "#1, r4"),     // 0x0204 (2 bytes): BCD 19 + 1 = 0x0020
            ("push", "#0x0220"),    // 0x0206 (4 bytes): return PC
            ("push", "#0"),         // 0x020A (2 bytes): return SR
            ("reti", ""),           // 0x020C (2 bytes): pop SR, PC -> 0x0220
        ],
    )?;
    let target = assemble_gas(
        stratum_gas_msp430::encode,
        &[("bis", "#0x0010, r2")], // 0x0220: SR_CPUOFF -> halt
    )?;

    let mut cpu = Msp430::default();
    check_eq(cpu.register_names().len(), 16, "msp430 register count")?;
    cpu.set_pc(0x0200)
        .map_err(|err| format!("set_pc failed: {err}"))?;
    check_eq(cpu.pc(), 0x0200, "msp430 pc")?;
    cpu.write_reg("sp", 0x0400)
        .map_err(|err| format!("set sp failed: {err}"))?;
    cpu.load_program(0x0200, &prog)
        .map_err(|err| format!("load prog failed: {err}"))?;
    cpu.load_program(0x0220, &target)
        .map_err(|err| format!("load target failed: {err}"))?;
    check_eq(cpu.run(50).reason, HaltReason::Halted, "msp430 reti halt")?;
    check_eq(cpu.read_reg("R4"), Ok(0x0020), "msp430 BCD R4")?;
    check_eq(cpu.read_reg("cg1"), Ok(0x0010), "msp430 CG1/SR")?;
    check_eq(cpu.read_reg("cg2"), Ok(0), "msp430 CG2")?;

    cpu.reset();
    check_eq(cpu.pc(), 0, "msp430 pc after reset")?;
    check_eq(cpu.read_reg("R4"), Ok(0), "msp430 R4 after reset")
}
