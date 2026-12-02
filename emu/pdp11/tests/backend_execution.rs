//! End-to-end PDP-11 assembler-to-emulator integration tests.

use stratum_emu_pdp11::{Emulator, HaltReason, Pdp11};

type TestResult = Result<(), String>;

fn check_eq<T: PartialEq + core::fmt::Debug>(actual: &T, expected: &T, label: &str) -> TestResult {
    if actual == expected {
        Ok(())
    } else {
        Err(format!("{label}: expected {expected:?}, got {actual:?}"))
    }
}

fn assemble(base_pc: u16, lines: &[(&str, &str)]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pc = base_pc;
    for &(mnemonic, operands) in lines {
        let bytes = stratum_gas_pdp11::encode_at(mnemonic, operands, pc).map_err(|err| {
            format!("failed to encode `{mnemonic} {operands}` at {pc:#06x}: {err}")
        })?;
        let len = u16::try_from(bytes.len()).map_err(|_| String::from("instruction too long"))?;
        pc = pc.wrapping_add(len);
        out.extend_from_slice(&bytes);
    }
    Ok(out)
}

#[test]
fn pdp11_assembled_fibonacci_subroutine_executes() -> TestResult {
    let main = assemble(
        0x0200,
        &[
            ("mov", "$0x1000, sp"),
            ("mov", "$10, r0"),
            ("jsr", "pc, @$0x0240"),
            ("mov", "r0, @$0x0300"),
            ("halt", ""),
        ],
    )?;

    let fib = assemble(
        0x0240,
        &[
            ("clr", "r1"),
            ("mov", "$1, r2"),
            ("tst", "r0"),
            ("beq", ".+12"),
            ("mov", "r1, r3"),
            ("add", "r2, r3"),
            ("mov", "r2, r1"),
            ("mov", "r3, r2"),
            ("sob", "r0, .-8"),
            ("mov", "r1, r0"),
            ("rts", "pc"),
        ],
    )?;

    let mut cpu = Pdp11::new();
    cpu.load_program(0x0200, &main)
        .map_err(|err| format!("load main: {err}"))?;
    cpu.load_program(0x0240, &fib)
        .map_err(|err| format!("load fib: {err}"))?;
    cpu.set_pc(0x0200).map_err(|err| format!("set_pc: {err}"))?;

    let result = cpu.run(500);
    check_eq(&result.reason, &HaltReason::Halted, "fib halt reason")?;
    check_eq(&cpu.read_reg("r0"), &Ok(55), "fib(10) in r0")?;
    check_eq(&cpu.read_reg("sp"), &Ok(0x1000), "sp balanced")?;
    check_eq(&cpu.read_u16(0x0300), &Ok(55), "fib(10) stored in RAM")?;
    Ok(())
}

#[test]
fn pdp11_assembled_addressing_modes_and_byte_ops() -> TestResult {
    let prog = assemble(
        0x0400,
        &[
            ("mov", "$0x0500, r1"),
            ("mov", "$4, r4"),
            ("clr", "r0"),
            ("movb", "(r1)+, r2"),
            ("add", "r2, r0"),
            ("sob", "r4, .-4"),
            ("mov", "$0x0510, r3"),
            ("mov", "r0, 4(r3)"),
            ("halt", ""),
        ],
    )?;

    let mut cpu = Pdp11::new();
    cpu.load_program(0x0400, &prog)
        .map_err(|err| format!("load prog: {err}"))?;
    cpu.write_mem(0x0500, &[10_u8, 0xfd_u8, 20_u8, 0xf9_u8])
        .map_err(|err| format!("write data: {err}"))?;
    cpu.set_pc(0x0400).map_err(|err| format!("set_pc: {err}"))?;

    let result = cpu.run(200);
    check_eq(&result.reason, &HaltReason::Halted, "byte sum halt reason")?;
    check_eq(&cpu.read_reg("r0"), &Ok(20), "signed byte sum in r0")?;
    check_eq(&cpu.read_reg("r1"), &Ok(0x0504), "r1 autoinc by 1")?;
    check_eq(&cpu.read_u16(0x0514), &Ok(20), "indexed store at 4(r3)")?;
    Ok(())
}

#[test]
fn pdp11_assembled_eis_status_and_trap_roundtrip() -> TestResult {
    let handler = assemble(0x0600, &[("xor", "r3, r5"), ("rti", "")])?;
    let main = assemble(
        0x0300,
        &[
            ("mov", "$0x1000, sp"),
            ("mfpt", ""),
            ("mul", "$1000, r0"),
            ("ashc", "$4, r0"),
            ("div", "$100, r0"),
            ("mov", "$0x00ff, r3"),
            ("mov", "$0x0f0f, r5"),
            ("spl", "5"),
            ("trap", "0"),
            ("halt", ""),
        ],
    )?;

    let mut cpu = Pdp11::new();
    cpu.write_u16(0x001c, 0x0600)
        .map_err(|err| format!("vec pc: {err}"))?;
    cpu.write_u16(0x001e, 0x0000)
        .map_err(|err| format!("vec psw: {err}"))?;
    cpu.load_program(0x0600, &handler)
        .map_err(|err| format!("load handler: {err}"))?;
    cpu.load_program(0x0300, &main)
        .map_err(|err| format!("load main: {err}"))?;
    cpu.set_pc(0x0300).map_err(|err| format!("set_pc: {err}"))?;

    let result = cpu.run(200);
    check_eq(&result.reason, &HaltReason::Halted, "eis halt reason")?;
    check_eq(&cpu.read_reg("r0"), &Ok(800), "div quotient")?;
    check_eq(&cpu.read_reg("r1"), &Ok(0), "div remainder")?;
    check_eq(&cpu.read_reg("r5"), &Ok(0x0ff0), "trap handler xor result")?;
    check_eq(
        &cpu.read_reg("psw").map(|p| (p >> 5) & 7),
        &Ok(5),
        "spl ipl",
    )?;
    Ok(())
}
