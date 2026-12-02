//! End-to-end eBPF backend-to-emulator integration test.

use stratum_emu_bpf::{BpfVm, Emulator, HaltReason, STACK_SIZE};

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
fn bpf_backend_fibonacci_executes() -> TestResult {
    // Compute fib(10) = 55 in %r0, store to stack [%r10-8], reload into %r4, and exit.
    let program = assemble_gas(
        stratum_gas_bpf::encode,
        &[
            ("mov", "%r1, 10"),         // slot 0: n = 10
            ("mov", "%r0, 0"),          // slot 1: a = 0
            ("mov", "%r2, 1"),          // slot 2: b = 1
            ("jeq", "%r1, 0, 6"),       // slot 3: if n == 0 -> slot 10 (done)
            ("mov", "%r3, %r0"),        // slot 4 (loop): tmp = a
            ("add", "%r3, %r2"),        // slot 5: tmp += b
            ("mov", "%r0, %r2"),        // slot 6: a = b
            ("mov", "%r2, %r3"),        // slot 7: b = tmp
            ("sub", "%r1, 1"),          // slot 8: n -= 1
            ("jne", "%r1, 0, -6"),      // slot 9: if n != 0 -> slot 4
            ("stxdw", "[%r10-8], %r0"), // slot 10: store result on stack
            ("ldxdw", "%r4, [%r10-8]"), // slot 11: reload result
            ("exit", ""),               // slot 12: return %r0
        ],
    )?;

    let mut vm = BpfVm::new_le(program);
    let res = vm.run(200);
    check_eq(res.reason, HaltReason::Halted, "bpf halt")?;
    check_eq(vm.r0(), 55, "bpf vm.r0()")?;
    check_eq(vm.regs().get(4).copied(), Some(55), "bpf reloaded r4")?;
    let stack_tail = vm
        .stack()
        .get(STACK_SIZE - 8..STACK_SIZE)
        .ok_or_else(|| String::from("stack tail out of bounds"))?;
    let stack_word = u64::from_le_bytes(
        stack_tail
            .try_into()
            .map_err(|_| String::from("expected 8-byte stack slot"))?,
    );
    check_eq(stack_word, 55, "bpf stack word")
}
