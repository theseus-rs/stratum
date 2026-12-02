//! End-to-end backend-to-emulator integration test for Moxie (`stratum_gas_moxie` -> `Moxie`).

use stratum_emu_moxie::{Emulator, HaltReason, Moxie};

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
fn moxie_backend_fibonacci_executes() -> TestResult {
    // Compute fib(10) = 55 in $r0 (cpu.regs[2]), store to 0x0200 via sta.l, and halt via `brk`.
    // Note: Moxie GAS registers are $fp=0, $sp=1, $r0=2, $r1=3, $r2=4, $r3=5, $r4=6.
    let prog = assemble_gas(
        stratum_gas_moxie::encode,
        &[
            ("ldi.l", "$r0, 0"),  // 0x00 (6): a = 0
            ("ldi.l", "$r1, 1"),  // 0x06 (6): b = 1
            ("ldi.l", "$r2, 10"), // 0x0C (6): n = 10
            ("ldi.l", "$r4, 0"),  // 0x12 (6): zero constant
            // loop at 0x18 (14 bytes = 7 halfwords):
            ("mov", "$r3, $r0"),      // 0x18 (2): tmp = a
            ("add", "$r3, $r1"),      // 0x1A (2): tmp += b
            ("mov", "$r0, $r1"),      // 0x1C (2): a = b
            ("mov", "$r1, $r3"),      // 0x1E (2): b = tmp
            ("dec", "$r2, 1"),        // 0x20 (2): n -= 1
            ("cmp", "$r2, $r4"),      // 0x22 (2): compare n vs 0
            ("bne", "-12"),           // 0x24 (2): target = 0x24 - 12 = 0x18
            ("sta.l", "0x0200, $r0"), // 0x26 (6): mem[0x0200] = $r0
            ("brk", ""),              // 0x2C (2): halt
        ],
    )?;

    let mut cpu = Moxie::new(4096);
    cpu.regs[1] = 0x0f00; // $sp
    cpu.load_program(0, &prog).map_err(|err| err.to_string())?;
    check_eq(cpu.run(300).reason, HaltReason::Halted, "moxie halt")?;
    check_eq(cpu.regs[2], 55, "moxie $r0")?;
    check_eq(cpu.read_u32(0x0200), Ok(55), "moxie mem[0x0200]")
}
