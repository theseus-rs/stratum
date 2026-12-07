//! End-to-end backend-to-emulator integration test for `LatticeMico32`
//! (`stratum_gas_lm32` -> `Lm32`).

use stratum_emu_lm32::{Emulator, HaltReason, Lm32};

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

/// Assembles a list of `(mnemonic, operands)` pairs through a GAS encoder function.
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
fn lm32_backend_fibonacci_executes() -> TestResult {
    // Compute fib(10) = 55 in r1, store to (r0+0x200), and halt via `break`.
    let prog = assemble_gas(
        stratum_gas_lm32::encode,
        &[
            ("addi", "r4, r0, 10"), // 0x00: n = 10
            ("addi", "r1, r0, 0"),  // 0x04: a = 0
            ("addi", "r2, r0, 1"),  // 0x08: b = 1
            // loop at 0x0C:
            ("add", "r3, r1, r2"),    // 0x0C: tmp = a + b
            ("add", "r1, r2, r0"),    // 0x10: a = b
            ("add", "r2, r3, r0"),    // 0x14: b = tmp
            ("addi", "r4, r4, -1"),   // 0x18: n -= 1
            ("bne", "r4, r0, -4"),    // 0x1C: insn_pc=0x1C - 4*4 = 0x0C
            ("sw", "(r0+0x200), r1"), // 0x20: mem[0x200] = r1
            ("break", ""),            // 0x24: halt
        ],
    )?;

    let mut cpu = Lm32::new(4096);
    cpu.load_program(0, &prog).map_err(|err| err.to_string())?;
    check_eq(cpu.run(300).reason, HaltReason::Halted, "lm32 halt")?;
    check_eq(cpu.regs[1], 55, "lm32 r1")?;
    check_eq(cpu.read_u32(0x200), Ok(55), "lm32 mem[0x200]")
}
