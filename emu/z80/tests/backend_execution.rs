//! End-to-end Zilog Z80 backend-to-emulator integration test.

use stratum_emu_z80::{Emulator, HaltReason, Z80};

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
fn z80_backend_fibonacci_executes() -> TestResult {
    // Compute fib(10) = 55 in A using DJNZ, store to (0x0400), and HALT.
    let prog = assemble_gas(
        stratum_gas_z80::encode,
        &[
            ("ld", "b, 10"),       // $0100 (2)
            ("ld", "c, 0"),        // $0102 (2)
            ("ld", "d, 1"),        // $0104 (2)
            ("ld", "a, c"),        // $0106 (1) <- loop
            ("add", "a, d"),       // $0107 (1)
            ("ld", "c, d"),        // $0108 (1)
            ("ld", "d, a"),        // $0109 (1)
            ("djnz", "-6"),        // $010A (2) -> $010C - 6 = $0106
            ("ld", "a, c"),        // $010C (1)
            ("ld", "(0x0400), a"), // $010D (3)
            ("halt", ""),          // $0110 (1)
        ],
    )?;

    let mut cpu = Z80::new();
    cpu.load_program(0x0100, &prog)
        .map_err(|err| format!("load failed: {err}"))?;
    cpu.set_pc(0x0100)
        .map_err(|err| format!("set_pc failed: {err}"))?;
    check_eq(cpu.run(300).reason, HaltReason::Halted, "z80 halt")?;
    check_eq(cpu.a, 55, "z80 A")?;
    check_eq(cpu.read_u8(0x0400), Ok(55), "z80 mem[$0400]")
}
