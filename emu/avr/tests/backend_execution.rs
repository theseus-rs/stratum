//! End-to-end AVR backend-to-emulator integration test.

use stratum_emu_avr::{Avr, Emulator, HaltReason};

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
fn avr_backend_fibonacci_executes() -> TestResult {
    // Compute fib(10) = 55 in r16 using RCALL/RET + BRNE, store to SRAM 0x0100, and BREAK.
    let prog = assemble_gas(
        stratum_gas_avr::encode,
        &[
            ("ldi", "r18, 10"),     // word 0: n = 10
            ("rcall", "3"),         // word 1: call word 5 (fib)
            ("sts", "0x0100, r16"), // words 2..3: store fib(10) to SRAM
            ("break", ""),          // word 4: halt
            // fib at word 5:
            ("ldi", "r16, 0"), // word 5: a = 0
            ("ldi", "r17, 1"), // word 6: b = 1
            // loop at word 7:
            ("mov", "r19, r16"), // word 7: tmp = a
            ("add", "r19, r17"), // word 8: tmp += b
            ("mov", "r16, r17"), // word 9: a = b
            ("mov", "r17, r19"), // word 10: b = tmp
            ("dec", "r18"),      // word 11: n -= 1
            ("brne", "-6"),      // word 12: pc=13-6=7 (loop)
            ("ret", ""),         // word 13: return
        ],
    )?;

    let mut cpu = Avr::from_le_bytes(&prog);
    check_eq(cpu.run(300).reason, HaltReason::Halted, "avr halt")?;
    check_eq(cpu.regs.get(16).copied(), Some(55), "avr r16")?;
    check_eq(cpu.read_sram(0x0100), 55, "avr sram[0x0100]")
}
