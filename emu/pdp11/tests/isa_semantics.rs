//! Architectural instruction semantics tests for `stratum_emu_pdp11`.

use stratum_emu_pdp11::{
    EmuError, Emulator, FLAG_C, FLAG_N, FLAG_V, FLAG_Z, HaltReason, IPL_MASK, MemorySpace, Pdp11,
    StepStatus, Trap,
};

type TestResult = Result<(), String>;

fn check_eq<T: PartialEq + core::fmt::Debug>(actual: &T, expected: &T, label: &str) -> TestResult {
    if actual == expected {
        Ok(())
    } else {
        Err(format!("{label}: expected {expected:?}, got {actual:?}"))
    }
}

fn check_bool(cond: bool, label: &str) -> TestResult {
    if cond {
        Ok(())
    } else {
        Err(format!("assertion failed: {label}"))
    }
}

fn run_lines(base_pc: u16, lines: &[(&str, &str)], max_steps: usize) -> Result<Pdp11, String> {
    let mut cpu = Pdp11::new();
    let mut pc = base_pc;
    for &(mn, ops) in lines {
        let bytes = stratum_gas_pdp11::encode_at(mn, ops, pc)
            .map_err(|e| format!("encode `{mn} {ops}`: {e}"))?;
        cpu.load_program(u64::from(pc), &bytes)
            .map_err(|e| format!("load: {e}"))?;
        let len = u16::try_from(bytes.len()).map_err(|_| String::from("too long"))?;
        pc = pc.wrapping_add(len);
    }
    cpu.set_pc(u64::from(base_pc))
        .map_err(|e| format!("set_pc: {e}"))?;
    let res = cpu.run(max_steps);
    if res.reason != HaltReason::Halted {
        return Err(format!("expected Halted, got {:?}", res.reason));
    }
    Ok(cpu)
}

#[test]
fn alu_condition_codes_borrow_and_rotates() -> TestResult {
    let cpu = run_lines(
        0x0200,
        &[
            ("mov", "$5, r0"),
            ("mov", "$10, r1"),
            ("cmp", "r0, r1"),
            ("halt", ""),
        ],
        10,
    )?;
    check_bool(cpu.flag_n(), "cmp N")?;
    check_bool(!cpu.flag_z(), "cmp !Z")?;
    check_bool(!cpu.flag_v(), "cmp !V")?;
    check_bool(cpu.flag_c(), "cmp C borrow")?;

    let cpu = run_lines(
        0x0200,
        &[
            ("mov", "$10, r0"),
            ("mov", "$5, r1"),
            ("sub", "r0, r1"),
            ("halt", ""),
        ],
        10,
    )?;
    check_eq(&cpu.reg(1), &0xfffb, "sub dst")?;
    check_bool(cpu.flag_n(), "sub N")?;
    check_bool(cpu.flag_c(), "sub C borrow")?;

    let cpu = run_lines(
        0x0200,
        &[
            ("sec", ""),
            ("sev", ""),
            ("mov", "$0x8001, r0"),
            ("swab", "r0"),
            ("halt", ""),
        ],
        10,
    )?;
    check_eq(&cpu.reg(0), &0x0180, "swab")?;
    check_bool(cpu.flag_n(), "swab N")?;
    check_bool(!cpu.flag_z(), "swab !Z")?;
    check_bool(!cpu.flag_v(), "swab !V")?;
    check_bool(!cpu.flag_c(), "swab !C")?;

    let cpu = run_lines(0x0200, &[("sen", ""), ("sxt", "r2"), ("halt", "")], 10)?;
    check_eq(&cpu.reg(2), &0xffff, "sxt")?;
    check_bool(!cpu.flag_z(), "sxt !Z")?;

    let cpu = run_lines(
        0x0200,
        &[
            ("sec", ""),
            ("mov", "$0x0002, r0"),
            ("ror", "r0"),
            ("halt", ""),
        ],
        10,
    )?;
    check_eq(&cpu.reg(0), &0x8001, "ror")?;
    check_bool(cpu.flag_n(), "ror N")?;
    check_bool(!cpu.flag_c(), "ror !C")?;
    check_bool(cpu.flag_v(), "ror V")?;
    Ok(())
}

#[test]
fn mfps_mtps_and_constants_work() -> TestResult {
    check_eq(&(FLAG_N | FLAG_Z | FLAG_V | FLAG_C), &0x000f, "NZVC mask")?;
    check_eq(&IPL_MASK, &0x00e0, "IPL mask")?;

    let cpu = run_lines(
        0x0200,
        &[
            ("mov", "$0x1000, sp"),
            ("mtps", "$0x88"),
            ("mfps", "r0"),
            ("halt", ""),
        ],
        10,
    )?;
    check_eq(&cpu.reg(0), &0xff88, "mfps sign ext")?;
    check_eq(&cpu.sp(), &0x1000, "sp")?;
    check_eq(&cpu.pc_u16(), &0x020c, "pc_u16")?;
    Ok(())
}

#[test]
fn traps_and_unaligned_pc_rejected() {
    let mut cpu = Pdp11::new();
    assert!(cpu.set_pc(0x0201).is_err());

    let bytes = stratum_gas_pdp11::encode("jmp", "r0").unwrap_or_default();
    assert!(cpu.load_program(0x0200, &bytes).is_ok());
    assert!(cpu.set_pc(0x0200).is_ok());
    let res = cpu.run(5);
    assert_eq!(
        res.reason,
        HaltReason::Trap(Trap::InvalidOperand("jmp mode 0 is illegal"))
    );

    cpu.reset();
    assert_eq!(cpu.pc_u16(), 0);
    assert_eq!(cpu.reg(0), 0);
}

const fn op6(mode: u16, reg: u16) -> u16 {
    ((mode & 7) << 3) | (reg & 7)
}

const fn double_op(op: u16, src6: u16, dst6: u16) -> u16 {
    (op << 12) | ((src6 & 0x3f) << 6) | (dst6 & 0x3f)
}

const fn single_op(base: u16, dst6: u16) -> u16 {
    base | (dst6 & 0x3f)
}

const fn eis_op(base: u16, reg: u16, src6: u16) -> u16 {
    base | ((reg & 7) << 6) | (src6 & 0x3f)
}

fn load_words(cpu: &mut Pdp11, base: u16, words: &[u16]) -> TestResult {
    let mut addr = u64::from(base);
    for &w in words {
        cpu.write_space(MemorySpace::Code, addr, &w.to_le_bytes())
            .map_err(|e| format!("write word at {addr:#x}: {e}"))?;
        addr += 2;
    }
    Ok(())
}

fn run_words(
    base: u16,
    words: &[u16],
    init: impl FnOnce(&mut Pdp11) -> TestResult,
) -> Result<Pdp11, String> {
    let mut cpu = Pdp11::new();
    init(&mut cpu)?;
    load_words(&mut cpu, base, words)?;
    cpu.set_pc(u64::from(base))
        .map_err(|e| format!("set_pc: {e}"))?;
    let res = cpu.run(64);
    if res.reason != HaltReason::Halted {
        return Err(format!("expected Halted, got {:?}", res.reason));
    }
    Ok(cpu)
}

fn put_u16(cpu: &mut Pdp11, addr: u64, val: u16) -> TestResult {
    cpu.write_u16(addr, val)
        .map_err(|e| format!("write_u16({addr:#x}): {e}"))
}

#[test]
fn default_and_register_api_roundtrip() -> TestResult {
    let mut cpu = Pdp11::default();
    check_eq(
        &cpu.register_names(),
        &["r0", "r1", "r2", "r3", "r4", "r5", "sp", "pc", "psw"].as_slice(),
        "register_names",
    )?;
    check_eq(&cpu.pc(), &0, "initial pc")?;

    cpu.set_reg(8, 0xbeef);
    check_eq(&cpu.reg(8), &0, "out-of-range reg ignored")?;

    let names: [(&str, u64); 11] = [
        ("r0", 0x0010),
        ("R1", 0x0020),
        ("r2", 0x0030),
        ("r3", 0x0040),
        ("r4", 0x0050),
        ("r5", 0x0060),
        ("r6", 0x0070),
        ("sp", 0x0072),
        ("r7", 0x0200),
        ("PC", 0x0204),
        ("psw", 0x00ef),
    ];
    for (name, val) in names {
        cpu.write_reg(name, val)
            .map_err(|e| format!("write_reg {name}: {e}"))?;
        check_eq(&cpu.read_reg(name), &Ok(val), name)?;
    }
    check_eq(&cpu.pc(), &0x0204, "pc after write_reg")?;
    check_eq(&cpu.read_reg("r6"), &Ok(0x0072), "r6 alias matches sp")?;
    check_eq(&cpu.read_reg("r7"), &Ok(0x0204), "r7 alias matches pc")?;
    check_eq(
        &cpu.read_reg("nope"),
        &Err(EmuError::UnknownRegister),
        "unknown read_reg",
    )?;
    check_eq(
        &cpu.write_reg("nope", 0),
        &Err(EmuError::UnknownRegister),
        "unknown write_reg",
    )?;
    check_bool(cpu.write_reg("pc", 0x0201).is_err(), "odd pc write_reg")?;
    check_bool(
        cpu.write_reg("r0", 0x1_0000).is_err(),
        "u16 overflow write_reg",
    )?;

    cpu.write_space(MemorySpace::Code, 0x0300, &[0x34, 0x12])
        .map_err(|e| format!("write code: {e}"))?;
    let mut buf = [0u8; 2];
    cpu.read_space(MemorySpace::Code, 0x0300, &mut buf)
        .map_err(|e| format!("read code: {e}"))?;
    check_eq(&buf, &[0x34, 0x12], "code space roundtrip")?;
    Ok(())
}

#[test]
fn addressing_modes_and_unaligned_traps() -> TestResult {
    // Exercise modes 1 (r), 4 -(r), 5 @-(r), and 7 @X(r).
    let cpu = run_words(
        0x0200,
        &[
            // mov (r1), r0          [mode 1]
            double_op(1, op6(1, 1), op6(0, 0)),
            // mov -(r2), r3         [mode 4 word]
            double_op(1, op6(4, 2), op6(0, 3)),
            // movb -(r2), r4        [mode 4 byte, step=1]
            double_op(9, op6(4, 2), op6(0, 4)),
            // mov @-(r5), r1        [mode 5]
            double_op(1, op6(5, 5), op6(0, 1)),
            // mov @4(r1), r2        [mode 7]
            double_op(1, op6(7, 1), op6(0, 2)),
            0x0004,
            // halt
            0x0000,
        ],
        |c| {
            c.set_reg(1, 0x0500);
            c.set_reg(2, 0x0506);
            c.set_reg(5, 0x0512);
            put_u16(c, 0x0500, 0x1122)?;
            c.write_mem(0x0503, &[0x85])
                .map_err(|e| format!("write_mem: {e}"))?;
            put_u16(c, 0x0504, 0x3344)?;
            put_u16(c, 0x0510, 0x0520)?;
            put_u16(c, 0x0520, 0x0600)?;
            put_u16(c, 0x0604, 0x0700)?;
            put_u16(c, 0x0700, 0xabcd)?;
            Ok(())
        },
    )?;
    check_eq(&cpu.reg(0), &0x1122, "mode 1 (r1)")?;
    check_eq(&cpu.reg(3), &0x3344, "mode 4 -(r2)")?;
    check_eq(&cpu.reg(4), &0xff85, "mode 4 byte -(r2)")?;
    check_eq(&cpu.reg(1), &0x0600, "mode 5 @-(r5)")?;
    check_eq(&cpu.reg(5), &0x0510, "mode 5 updated r5")?;
    check_eq(&cpu.reg(2), &0xabcd, "mode 7 @4(r1)")?;

    // Unaligned word read trap: mov (r1), r0 with r1 = 0x0501.
    let mut cpu_r = Pdp11::new();
    cpu_r.set_reg(1, 0x0501);
    load_words(&mut cpu_r, 0x0200, &[double_op(1, op6(1, 1), op6(0, 0))])?;
    cpu_r.set_pc(0x0200).map_err(|e| format!("{e}"))?;
    check_eq(
        &cpu_r.step(),
        &StepStatus::Trap(Trap::MemoryOutOfBounds("unaligned 16-bit word read")),
        "unaligned word read trap",
    )?;

    // Unaligned word write trap: clr (r1) with r1 = 0x0501.
    let mut cpu_w = Pdp11::new();
    cpu_w.set_reg(1, 0x0501);
    load_words(&mut cpu_w, 0x0200, &[single_op(0x0a00, op6(1, 1))])?;
    cpu_w.set_pc(0x0200).map_err(|e| format!("{e}"))?;
    check_eq(
        &cpu_w.step(),
        &StepStatus::Trap(Trap::MemoryOutOfBounds("unaligned 16-bit word write")),
        "unaligned word write trap",
    )?;
    Ok(())
}

#[test]
fn double_word_and_double_byte_ops() -> TestResult {
    // Double-word: bit, bic, bis.
    let cpu = run_words(
        0x0200,
        &[
            double_op(3, op6(0, 0), op6(0, 1)), // bit r0, r1
            double_op(4, op6(0, 0), op6(0, 1)), // bic r0, r1
            double_op(5, op6(0, 2), op6(0, 1)), // bis r2, r1
            0x0000,
        ],
        |c| {
            c.set_reg(0, 0x00ff);
            c.set_reg(1, 0x1234);
            c.set_reg(2, 0x000f);
            Ok(())
        },
    )?;
    check_eq(&cpu.reg(1), &0x120f, "bic then bis word")?;

    // Double-byte: movb to mem, cmpb, bitb, bicb (reg + mem), bisb (reg + mem).
    let cpu = run_words(
        0x0200,
        &[
            double_op(9, op6(0, 0), op6(1, 5)),   // movb r0, (r5)
            double_op(0xa, op6(0, 0), op6(0, 1)), // cmpb r0, r1
            double_op(0xb, op6(0, 0), op6(0, 1)), // bitb r0, r1
            double_op(0xc, op6(0, 2), op6(0, 1)), // bicb r2, r1 (reg)
            double_op(0xd, op6(0, 3), op6(0, 1)), // bisb r3, r1 (reg)
            double_op(0xc, op6(0, 2), op6(1, 5)), // bicb r2, (r5) (mem)
            double_op(0xd, op6(0, 3), op6(1, 5)), // bisb r3, (r5) (mem)
            0x0000,
        ],
        |c| {
            c.set_reg(0, 0x00aa);
            c.set_reg(1, 0x55ff);
            c.set_reg(2, 0x00f0);
            c.set_reg(3, 0x0020);
            c.set_reg(5, 0x0500);
            Ok(())
        },
    )?;
    check_eq(&cpu.reg(1), &0x552f, "bicb/bisb preserve high byte of reg")?;
    let mut byte_out = [0u8; 1];
    cpu.read_mem(0x0500, &mut byte_out)
        .map_err(|e| format!("{e}"))?;
    check_eq(&byte_out, &[0x2a], "movb/bicb/bisb memory target")?;
    Ok(())
}

#[test]
fn single_word_ops_and_shifts() -> TestResult {
    // com, inc, dec, neg, rol, asr, asl, sxt (with N=0).
    let cpu = run_words(
        0x0200,
        &[
            single_op(0x0a40, op6(0, 0)), // com r0: 0x00ff -> 0xff00
            single_op(0x0a80, op6(0, 1)), // inc r1: 0x7fff -> 0x8000
            single_op(0x0ac0, op6(0, 2)), // dec r2: 0x8000 -> 0x7fff
            single_op(0x0b00, op6(0, 3)), // neg r3: 0x0005 -> 0xfffb
            0x00b1,                       // sec
            single_op(0x0c40, op6(0, 4)), // rol r4: 0x8001 -> 0x0003, C=1
            single_op(0x0c80, op6(0, 0)), // asr r0: 0xff00 -> 0xff80
            single_op(0x0cc0, op6(0, 4)), // asl r4: 0x0003 -> 0x0006
            0x00a8,                       // cln
            single_op(0x0dc0, op6(0, 5)), // sxt r5 with N=0 -> 0x0000
            0x0000,
        ],
        |c| {
            c.set_reg(0, 0x00ff);
            c.set_reg(1, 0x7fff);
            c.set_reg(2, 0x8000);
            c.set_reg(3, 0x0005);
            c.set_reg(4, 0x8001);
            c.set_reg(5, 0x1234);
            Ok(())
        },
    )?;
    check_eq(&cpu.reg(0), &0xff80, "com + asr")?;
    check_eq(&cpu.reg(1), &0x8000, "inc")?;
    check_eq(&cpu.reg(2), &0x7fff, "dec")?;
    check_eq(&cpu.reg(3), &0xfffb, "neg")?;
    check_eq(&cpu.reg(4), &0x0006, "rol + asl")?;
    check_eq(&cpu.reg(5), &0x0000, "sxt with N=0")?;
    check_bool(cpu.flag_z(), "sxt N=0 sets Z")?;

    // adc and sbc covering all carry/overflow/wrap branch combinations.
    let cpu = run_words(
        0x0200,
        &[
            0x00a1,                       // clc
            single_op(0x0b40, op6(0, 0)), // adc r0 (C=0)
            0x00b1,                       // sec
            single_op(0x0b40, op6(0, 1)), // adc r1 (C=1, 0x7fff -> V=1, C=0)
            0x00b1,                       // sec
            single_op(0x0b40, op6(0, 2)), // adc r2 (C=1, 0xffff -> V=0, C=1)
            0x00a1,                       // clc
            single_op(0x0b80, op6(0, 3)), // sbc r3 (C=0)
            0x00b1,                       // sec
            single_op(0x0b80, op6(0, 4)), // sbc r4 (C=1, 0x8000 -> V=1, C=0)
            0x00b1,                       // sec
            single_op(0x0b80, op6(0, 5)), // sbc r5 (C=1, 0x0000 -> V=0, C=1)
            0x0000,
        ],
        |c| {
            c.set_reg(0, 0x0001);
            c.set_reg(1, 0x7fff);
            c.set_reg(2, 0xffff);
            c.set_reg(3, 0x0001);
            c.set_reg(4, 0x8000);
            c.set_reg(5, 0x0000);
            Ok(())
        },
    )?;
    check_eq(&cpu.reg(0), &0x0001, "adc C=0")?;
    check_eq(&cpu.reg(1), &0x8000, "adc 0x7fff")?;
    check_eq(&cpu.reg(2), &0x0000, "adc 0xffff")?;
    check_eq(&cpu.reg(3), &0x0001, "sbc C=0")?;
    check_eq(&cpu.reg(4), &0x7fff, "sbc 0x8000")?;
    check_eq(&cpu.reg(5), &0xffff, "sbc 0x0000")?;
    check_bool(cpu.flag_c(), "sbc 0x0000 sets C")?;
    Ok(())
}

#[test]
fn single_byte_ops_shifts_and_illegal() -> TestResult {
    let cpu = run_words(
        0x0200,
        &[
            single_op(0x8a00, op6(0, 0)), // clrb r0
            single_op(0x8a40, op6(0, 1)), // comb r1
            single_op(0x8a80, op6(0, 2)), // incb r2
            single_op(0x8ac0, op6(0, 3)), // decb r3
            single_op(0x8b00, op6(0, 4)), // negb r4
            single_op(0x8bc0, op6(0, 4)), // tstb r4
            0x00b1,                       // sec
            single_op(0x8c00, op6(0, 1)), // rorb r1
            single_op(0x8c40, op6(0, 1)), // rolb r1
            single_op(0x8c80, op6(0, 2)), // asrb r2
            single_op(0x8cc0, op6(0, 3)), // aslb r3
            0x0000,
        ],
        |c| {
            c.set_reg(0, 0xaa55);
            c.set_reg(1, 0xbb0f);
            c.set_reg(2, 0xcc7f);
            c.set_reg(3, 0xdd80);
            c.set_reg(4, 0xee05);
            Ok(())
        },
    )?;
    check_eq(&cpu.reg(0), &0xaa00, "clrb")?;
    check_eq(&cpu.reg(1), &0xbbf0, "comb + rorb + rolb")?;
    check_eq(&cpu.reg(2), &0xccc0, "incb 0x7f + asrb")?;
    check_eq(&cpu.reg(3), &0xddfe, "decb 0x80 + aslb")?;
    check_eq(&cpu.reg(4), &0xeefb, "negb")?;

    // adcb and sbcb covering all carry/overflow/wrap branch combinations.
    let cpu = run_words(
        0x0200,
        &[
            0x00a1,                       // clc
            single_op(0x8b40, op6(0, 0)), // adcb r0 (C=0)
            0x00b1,                       // sec
            single_op(0x8b40, op6(0, 1)), // adcb r1 (C=1, 0x7f)
            0x00b1,                       // sec
            single_op(0x8b40, op6(0, 2)), // adcb r2 (C=1, 0xff)
            0x00a1,                       // clc
            single_op(0x8b80, op6(0, 3)), // sbcb r3 (C=0)
            0x00b1,                       // sec
            single_op(0x8b80, op6(0, 4)), // sbcb r4 (C=1, 0x80)
            0x00b1,                       // sec
            single_op(0x8b80, op6(0, 5)), // sbcb r5 (C=1, 0x00)
            0x0000,
        ],
        |c| {
            c.set_reg(0, 0x1101);
            c.set_reg(1, 0x227f);
            c.set_reg(2, 0x33ff);
            c.set_reg(3, 0x4401);
            c.set_reg(4, 0x5580);
            c.set_reg(5, 0x6600);
            Ok(())
        },
    )?;
    check_eq(&cpu.reg(0), &0x1101, "adcb C=0")?;
    check_eq(&cpu.reg(1), &0x2280, "adcb 0x7f")?;
    check_eq(&cpu.reg(2), &0x3300, "adcb 0xff")?;
    check_eq(&cpu.reg(3), &0x4401, "sbcb C=0")?;
    check_eq(&cpu.reg(4), &0x557f, "sbcb 0x80")?;
    check_eq(&cpu.reg(5), &0x66ff, "sbcb 0x00")?;

    // Illegal single-byte opcode (0x8d40 is inside 0x8a00..=0x8dff but unhandled).
    let mut bad = Pdp11::new();
    load_words(&mut bad, 0x0200, &[0x8d40])?;
    bad.set_pc(0x0200).map_err(|e| format!("{e}"))?;
    check_eq(
        &bad.step(),
        &StepStatus::Trap(Trap::IllegalInstruction("invalid single-byte opcode")),
        "invalid single-byte opcode trap",
    )?;
    Ok(())
}

#[test]
fn all_branch_opcodes_taken_and_not_taken() -> TestResult {
    // (opcode, psw_taken, psw_not_taken)
    let cases: [(u16, u16, Option<u16>); 15] = [
        (0x0100, 0, None),                       // br (always)
        (0x0200, 0, Some(FLAG_Z)),               // bne
        (0x0300, FLAG_Z, Some(0)),               // beq
        (0x0400, 0, Some(FLAG_N)),               // bge
        (0x0500, FLAG_N, Some(FLAG_N | FLAG_V)), // blt
        (0x0600, 0, Some(FLAG_Z)),               // bgt
        (0x0700, FLAG_Z, Some(0)),               // ble
        (0x8000, 0, Some(FLAG_N)),               // bpl
        (0x8100, FLAG_N, Some(0)),               // bmi
        (0x8200, 0, Some(FLAG_C)),               // bhi
        (0x8300, FLAG_C, Some(0)),               // blos
        (0x8400, 0, Some(FLAG_V)),               // bvc
        (0x8500, FLAG_V, Some(0)),               // bvs
        (0x8600, 0, Some(FLAG_C)),               // bcc
        (0x8700, FLAG_C, Some(0)),               // bcs
    ];

    for (base_op, taken_psw, not_taken_psw) in cases {
        let mut cpu = Pdp11::new();
        // Forward offset +2 words (+4 bytes) from PC after fetch (0x0202 -> 0x0206).
        load_words(&mut cpu, 0x0200, &[base_op | 0x02])?;
        cpu.write_reg("psw", u64::from(taken_psw))
            .map_err(|e| format!("{e}"))?;
        cpu.set_pc(0x0200).map_err(|e| format!("{e}"))?;
        check_eq(&cpu.step(), &StepStatus::Continue, "branch taken step")?;
        check_eq(&cpu.pc_u16(), &0x0206, "branch taken target")?;

        if let Some(nt_psw) = not_taken_psw {
            let mut cpu_nt = Pdp11::new();
            load_words(&mut cpu_nt, 0x0200, &[base_op | 0x02])?;
            cpu_nt
                .write_reg("psw", u64::from(nt_psw))
                .map_err(|e| format!("{e}"))?;
            cpu_nt.set_pc(0x0200).map_err(|e| format!("{e}"))?;
            check_eq(
                &cpu_nt.step(),
                &StepStatus::Continue,
                "branch not-taken step",
            )?;
            check_eq(&cpu_nt.pc_u16(), &0x0202, "branch not-taken fallthrough")?;
        }
    }
    Ok(())
}

#[test]
fn eis_mul_div_ash_and_ashc_edge_cases() -> TestResult {
    // MUL with odd register (low 16-bit only, r2 untouched).
    let cpu = run_words(0x0200, &[eis_op(0x7000, 1, op6(0, 3)), 0x0000], |c| {
        c.set_reg(1, 0x0007);
        c.set_reg(2, 0xbeef);
        c.set_reg(3, 0x0006);
        Ok(())
    })?;
    check_eq(&cpu.reg(1), &42, "odd mul result")?;
    check_eq(&cpu.reg(2), &0xbeef, "odd mul leaves r2 untouched")?;

    // DIV edge cases: den == 0; num == i32::MIN && den == -1; num == i32::MIN && den == 2 (overflow).
    let cpu_z = run_words(0x0200, &[eis_op(0x7200, 0, op6(0, 2)), 0x0000], |c| {
        c.set_reg(0, 0);
        c.set_reg(1, 10);
        c.set_reg(2, 0);
        Ok(())
    })?;
    check_bool(cpu_z.flag_z(), "div0 Z")?;
    check_bool(cpu_z.flag_v(), "div0 V")?;
    check_bool(cpu_z.flag_c(), "div0 C")?;

    let cpu_min_neg1 = run_words(0x0200, &[eis_op(0x7200, 0, op6(0, 2)), 0x0000], |c| {
        c.set_reg(0, 0x8000);
        c.set_reg(1, 0x0000);
        c.set_reg(2, 0xffff);
        Ok(())
    })?;
    check_bool(cpu_min_neg1.flag_n(), "div i32::MIN/-1 N")?;
    check_bool(cpu_min_neg1.flag_v(), "div i32::MIN/-1 V")?;

    let cpu_ovf = run_words(0x0200, &[eis_op(0x7200, 0, op6(0, 2)), 0x0000], |c| {
        c.set_reg(0, 0x8000);
        c.set_reg(1, 0x0000);
        c.set_reg(2, 0x0002);
        Ok(())
    })?;
    check_bool(cpu_ovf.flag_n(), "div overflow N")?;
    check_bool(cpu_ovf.flag_v(), "div overflow V")?;

    // ASH: left without sign change, left with sign change (V=1), right (<0), zero (==0).
    let cpu_ash = run_words(
        0x0200,
        &[
            eis_op(0x7400, 0, op6(0, 3)), // shift +1 no sign flip
            eis_op(0x7400, 1, op6(0, 3)), // shift +1 sign flip (0x4000 -> 0x8000)
            eis_op(0x7400, 1, op6(0, 4)), // shift -2 (0x8000 -> 0xe000)
            eis_op(0x7400, 2, op6(0, 5)), // shift 0
            0x0000,
        ],
        |c| {
            c.set_reg(0, 0x0003);
            c.set_reg(1, 0x4000);
            c.set_reg(2, 0x1234);
            c.set_reg(3, 0x0001);
            c.set_reg(4, 0x003e); // -2 in 6-bit signed
            c.set_reg(5, 0x0000);
            Ok(())
        },
    )?;
    check_eq(&cpu_ash.reg(0), &0x0006, "ash +1")?;
    check_eq(&cpu_ash.reg(1), &0xe000, "ash +1 then -2")?;
    check_eq(&cpu_ash.reg(2), &0x1234, "ash 0")?;

    // ASHC: left with sign change, right (<0), zero (==0).
    let cpu_ashc = run_words(
        0x0200,
        &[
            eis_op(0x7600, 0, op6(0, 4)), // shift +1 sign flip (0x4000_0000 -> 0x8000_0000)
            eis_op(0x7600, 0, op6(0, 5)), // shift -1 (0x8000_0000 -> 0xc000_0000)
            eis_op(0x7600, 2, op6(0, 3)), // shift 0
            0x0000,
        ],
        |c| {
            c.set_reg(0, 0x4000);
            c.set_reg(1, 0x0000);
            c.set_reg(2, 0x00ab);
            c.set_reg(3, 0x0000);
            c.set_reg(4, 0x0001);
            c.set_reg(5, 0x003f); // -1 in 6-bit signed
            Ok(())
        },
    )?;
    check_eq(&cpu_ashc.reg(0), &0xc000, "ashc hi")?;
    check_eq(&cpu_ashc.reg(1), &0x0000, "ashc lo")?;
    check_eq(&cpu_ashc.reg(2), &0x00ab, "ashc 0")?;
    Ok(())
}

#[test]
fn control_misc_traps_and_illegal_opcodes() -> TestResult {
    // wait, reset, bpt -> rtt, iot -> rti, emt -> rti, jmp (r0), mark 2.
    let cpu = run_words(
        0x0200,
        &[
            0x0001, // wait
            0x0005, // reset
            0x0003, // bpt (vec 0o014 -> 0x0400: rtt)
            0x0004, // iot (vec 0o020 -> 0x0410: rti)
            0x8801, // emt (vec 0o030 -> 0x0410: rti)
            0x0048, // jmp (r0) -> 0x0220
            0x0000,
        ],
        |c| {
            c.set_reg(6, 0x1000);
            c.set_reg(0, 0x0220);
            c.set_reg(5, 0x0240);
            put_u16(c, 0o014, 0x0400)?;
            put_u16(c, 0o016, 0x0000)?;
            put_u16(c, 0o020, 0x0410)?;
            put_u16(c, 0o022, 0x0000)?;
            put_u16(c, 0o030, 0x0410)?;
            put_u16(c, 0o032, 0x0000)?;
            put_u16(c, 0x0400, 0x0006)?; // rtt
            put_u16(c, 0x0410, 0x0002)?; // rti
            // At 0x0220: mark 2 (0x0d02), followed by 2 arg words and saved r5 = 0x5678 at 0x0226.
            put_u16(c, 0x0220, 0x0d02)?;
            put_u16(c, 0x0226, 0x5678)?;
            // At 0x0240 (old r5): halt.
            put_u16(c, 0x0240, 0x0000)?;
            Ok(())
        },
    )?;
    check_eq(&cpu.reg(5), &0x5678, "mark restored r5")?;
    check_eq(&cpu.sp(), &0x0228, "mark updated sp")?;
    check_eq(&cpu.pc_u16(), &0x0242, "mark jumped to old r5 and halted")?;

    // jsr mode 0 trap.
    let mut cpu_jsr = Pdp11::new();
    load_words(&mut cpu_jsr, 0x0200, &[0x09c0])?; // jsr pc, r0
    cpu_jsr.set_pc(0x0200).map_err(|e| format!("{e}"))?;
    check_eq(
        &cpu_jsr.step(),
        &StepStatus::Trap(Trap::InvalidOperand("jsr mode 0 is illegal")),
        "jsr mode 0 trap",
    )?;

    // Illegal/unimplemented top-level opcode.
    let mut cpu_ill = Pdp11::new();
    load_words(&mut cpu_ill, 0x0200, &[0x0008])?;
    cpu_ill.set_pc(0x0200).map_err(|e| format!("{e}"))?;
    check_eq(
        &cpu_ill.step(),
        &StepStatus::Trap(Trap::IllegalInstruction(
            "illegal or unimplemented PDP-11 instruction",
        )),
        "illegal top-level opcode trap",
    )?;
    Ok(())
}
