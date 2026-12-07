//! Integration tests (`provenance` and codec roundtrips) for `stratum_asm_pdp11`.

use stratum_asm::{
    AsmModule, AsmTarget, Error, Expr, Instruction, IsaFamily, MemoryOperand, Operand, OperandKind,
    Register, TargetBackend,
};
use stratum_asm_pdp11::{INSTRUCTION_FORMS, INSTRUCTIONS, METADATA, backend, operand_has_ext_word};

type TestResult = Result<(), Box<dyn core::error::Error>>;

fn check_eq<T: PartialEq + core::fmt::Debug>(
    actual: &T,
    expected: &T,
    label: &str,
) -> Result<(), String> {
    if actual == expected {
        Ok(())
    } else {
        Err(format!("{label}: expected {expected:?}, got {actual:?}"))
    }
}

#[test]
fn provenance_separates_specification_and_implementation() {
    assert_eq!(METADATA.family, IsaFamily::Pdp11);
    assert_eq!(METADATA.instruction_forms, INSTRUCTION_FORMS);
    assert_eq!(INSTRUCTION_FORMS, 204);
    const { assert!(INSTRUCTION_FORMS >= 181) };
    const { assert!(!INSTRUCTIONS.is_empty()) };
    assert_eq!(INSTRUCTIONS.len(), INSTRUCTION_FORMS);
    assert_eq!(backend().instruction_count(), INSTRUCTION_FORMS);
    assert_eq!(METADATA.provenance.len(), 2);

    if let [specification, implementation] = METADATA.provenance {
        assert!(specification.source.contains("AUDIT.md"));
        assert!(specification.source.contains("pdp11.toml"));
        assert!(specification.license.contains("neutral facts only"));
        assert!(!specification.license.contains("Apache-2.0 OR MIT"));
        assert!(specification.baseline.starts_with("2026-12-02;"));
        assert!(specification.baseline.contains("cleanroom-black-box"));

        assert_eq!(
            implementation.source,
            "Stratum first-party PDP-11 backend implementation"
        );
        assert_eq!(implementation.license, "Apache-2.0 OR MIT");
        assert!(implementation.baseline.starts_with("2026-12-02;"));
    }
}

#[test]
fn operand_ext_word_predicate_matches_pdp11_modes() {
    for mode in 0u16..8 {
        for reg in 0u16..8 {
            let op6 = (mode << 3) | reg;
            let expected = mode == 6 || mode == 7 || (reg == 7 && (mode == 2 || mode == 3));
            assert_eq!(operand_has_ext_word(op6), expected);
        }
    }
}

#[test]
fn structured_and_raw_roundtrips() -> TestResult {
    let b = backend();
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Pdp11));

    // mov $0x1234, 4(r3) -> 0x15f3 (src=027, dst=063), 0x1234, 0x0004
    let r3 = Register {
        name: module.intern("r3")?,
        class: Some(module.intern("gpr")?),
        index: Some(3),
    };
    let mut mov = Instruction::new(0, module.intern("mov")?);
    mov.operands.push(Operand::Immediate(Expr::Integer(0x1234)));
    mov.operands.push(Operand::Memory(MemoryOperand {
        base: Some(r3),
        index: None,
        scale: 1,
        displacement: Some(Expr::Integer(4)),
    }));
    let bytes = b.encode_instruction(&module, &mov)?;
    check_eq(
        &bytes.as_slice(),
        &[0xf3, 0x15, 0x34, 0x12, 0x04, 0x00].as_slice(),
        "mov bytes",
    )?;

    let (mut decoded, used) = b
        .decode_instruction(&mut module, &bytes)?
        .ok_or("expected decoded mov instruction")?;
    check_eq(&used, &6, "mov len")?;
    check_eq(&module.resolve(decoded.mnemonic)?, &"mov", "mov mnemonic")?;
    decoded.encoding = None;
    check_eq(
        &b.encode_instruction(&module, &decoded)?,
        &bytes,
        "mov roundtrip",
    )?;

    // Truncated extension word falls back losslessly to insn
    let (trunc, used_trunc) = b
        .decode_instruction(&mut module, &[0xf3, 0x15, 0x34])?
        .ok_or("expected decoded truncated instruction")?;
    check_eq(&used_trunc, &2, "trunc len")?;
    check_eq(&module.resolve(trunc.mnemonic)?, &"insn", "trunc mnemonic")?;

    // nop -> 0x00a0 ([0xa0, 0x00])
    let nop = Instruction::new(0, module.intern("nop")?);
    let nop_bytes = b.encode_instruction(&module, &nop)?;
    check_eq(&nop_bytes.as_slice(), &[0xa0, 0x00].as_slice(), "nop bytes")?;
    let (decoded_nop, nop_used) = b
        .decode_instruction(&mut module, &nop_bytes)?
        .ok_or("expected decoded nop")?;
    check_eq(&nop_used, &2, "nop len")?;
    check_eq(
        &module.resolve(decoded_nop.mnemonic)?,
        &"nop",
        "nop mnemonic",
    )?;

    // l2d r1 -> 0x7c11, l3d r3 -> 0x7c33
    let r1 = Register {
        name: module.intern("r1")?,
        class: Some(module.intern("gpr")?),
        index: Some(1),
    };
    let mut l2d = Instruction::new(0, module.intern("l2d")?);
    l2d.operands.push(Operand::Register(r1));
    check_eq(
        &b.encode_instruction(&module, &l2d)?.as_slice(),
        &[0x11, 0x7c].as_slice(),
        "l2d r1",
    )?;
    let mut l3d = Instruction::new(0, module.intern("l3d")?);
    l3d.operands.push(Operand::Register(r3));
    check_eq(
        &b.encode_instruction(&module, &l3d)?.as_slice(),
        &[0x33, 0x7c].as_slice(),
        "l3d r3",
    )?;

    // Odd trailing byte falls back to insn8
    let (odd, used_odd) = b
        .decode_instruction(&mut module, &[0x5a])?
        .ok_or("expected decoded odd byte")?;
    check_eq(&used_odd, &1, "odd len")?;
    check_eq(&module.resolve(odd.mnemonic)?, &"insn8", "odd mnemonic")?;
    Ok(())
}

fn new_module() -> AsmModule {
    AsmModule::new(AsmTarget::new(IsaFamily::Pdp11))
}

fn enc_res(
    module: &mut AsmModule,
    opcode: u32,
    mnemonic: &str,
    operands: Vec<Operand>,
) -> Result<stratum_asm::Result<Vec<u8>>, Box<dyn core::error::Error>> {
    let mut insn = Instruction::new(opcode, module.intern(mnemonic)?);
    insn.operands = operands;
    Ok(backend().encode_instruction(module, &insn))
}

fn enc_ok(
    module: &mut AsmModule,
    opcode: u32,
    mnemonic: &str,
    operands: Vec<Operand>,
) -> Result<Vec<u8>, Box<dyn core::error::Error>> {
    Ok(enc_res(module, opcode, mnemonic, operands)??)
}

fn named_reg(
    module: &mut AsmModule,
    name: &str,
    class: Option<&str>,
    index: Option<u16>,
) -> Result<Register, Box<dyn core::error::Error>> {
    let class_sym = match class {
        Some(c) => Some(module.intern(c)?),
        None => None,
    };
    Ok(Register {
        name: module.intern(name)?,
        class: class_sym,
        index,
    })
}

fn assert_err_malformed<T: core::fmt::Debug>(
    res: stratum_asm::Result<T>,
    label: &str,
) -> TestResult {
    match res {
        Err(Error::Malformed(_)) => Ok(()),
        other => Err(format!("{label}: expected Malformed, got {other:?}").into()),
    }
}

fn assert_err_range<T: core::fmt::Debug>(res: stratum_asm::Result<T>, label: &str) -> TestResult {
    match res {
        Err(Error::ValueOutOfRange(_)) => Ok(()),
        other => Err(format!("{label}: expected ValueOutOfRange, got {other:?}").into()),
    }
}

fn assert_err_unsupported<T: core::fmt::Debug>(
    res: stratum_asm::Result<T>,
    label: &str,
) -> TestResult {
    match res {
        Err(Error::Unsupported(_)) => Ok(()),
        other => Err(format!("{label}: expected Unsupported, got {other:?}").into()),
    }
}

#[test]
fn backend_metadata_and_static_defs() -> TestResult {
    let b = backend();
    check_eq(&b.family(), &IsaFamily::Pdp11, "family")?;
    check_eq(&b.instruction_count(), &INSTRUCTION_FORMS, "count")?;
    let meta = b.metadata();
    check_eq(&meta.family, &METADATA.family, "meta family")?;
    check_eq(&meta.instruction_forms, &INSTRUCTION_FORMS, "meta forms")?;

    let first = INSTRUCTIONS.first().ok_or("missing first def")?;
    check_eq(&first.mnemonic, &"mov", "first mnemonic")?;
    check_eq(
        &first.operands,
        &[OperandKind::Memory, OperandKind::Memory].as_slice(),
        "mov operands",
    )?;
    check_eq(&first.little, &[0x00, 0x10].as_slice(), "mov little")?;
    check_eq(&first.big, &None, "mov big")?;
    Ok(())
}

#[test]
fn gpr_name_class_and_index_resolution() -> TestResult {
    let mut m = new_module();
    let gpr_cases = [
        ("r0", 0u8),
        ("r1", 1),
        ("r2", 2),
        ("r3", 3),
        ("r4", 4),
        ("r5", 5),
        ("r6", 6),
        ("sp", 6),
        ("r7", 7),
        ("pc", 7),
    ];
    for (name, idx) in gpr_cases {
        let reg = named_reg(&mut m, name, None, None)?;
        check_eq(
            &enc_ok(&mut m, 0, "rts", vec![Operand::Register(reg)])?,
            &vec![0x80 | idx, 0x00],
            name,
        )?;
    }

    let fpr_as_gpr = named_reg(&mut m, "r0", Some("fpr"), Some(0))?;
    assert_err_malformed(
        enc_res(&mut m, 0, "rts", vec![Operand::Register(fpr_as_gpr)])?,
        "fpr class for gpr",
    )?;
    let bad_gpr_idx = named_reg(&mut m, "r8", Some("gpr"), Some(8))?;
    assert_err_range(
        enc_res(&mut m, 0, "rts", vec![Operand::Register(bad_gpr_idx)])?,
        "gpr idx 8",
    )?;
    let unknown_gpr = named_reg(&mut m, "r9", None, None)?;
    assert_err_malformed(
        enc_res(&mut m, 0, "rts", vec![Operand::Register(unknown_gpr)])?,
        "unknown gpr",
    )?;
    assert_err_malformed(
        enc_res(&mut m, 0, "rts", vec![Operand::Immediate(Expr::Integer(0))])?,
        "non-reg for reg3",
    )?;
    Ok(())
}

#[test]
fn fpr_name_class_and_index_resolution() -> TestResult {
    let mut m = new_module();
    let fpr_cases = [
        ("fr0", 0u8),
        ("ac0", 0),
        ("fr1", 1),
        ("ac1", 1),
        ("fr2", 2),
        ("ac2", 2),
        ("fr3", 3),
        ("ac3", 3),
        ("fr4", 4),
        ("ac4", 4),
        ("fr5", 5),
        ("ac5", 5),
    ];
    for (name, idx) in fpr_cases {
        let reg = named_reg(&mut m, name, None, None)?;
        check_eq(
            &enc_ok(&mut m, 0, "clrf", vec![Operand::Register(reg)])?,
            &vec![idx, 0xf1],
            name,
        )?;
    }

    let fpr_indexed = named_reg(&mut m, "fr2", Some("fpr"), Some(2))?;
    check_eq(
        &enc_ok(&mut m, 0, "clrf", vec![Operand::Register(fpr_indexed)])?,
        &vec![0x02, 0xf1],
        "clrf fr2 indexed",
    )?;
    let gpr_as_fpr = named_reg(&mut m, "fr0", Some("gpr"), Some(0))?;
    assert_err_malformed(
        enc_res(&mut m, 0, "clrf", vec![Operand::Register(gpr_as_fpr)])?,
        "gpr class for fpr",
    )?;
    let fpr_idx6 = named_reg(&mut m, "fr6", Some("fpr"), Some(6))?;
    assert_err_range(
        enc_res(&mut m, 0, "clrf", vec![Operand::Register(fpr_idx6)])?,
        "fpr idx 6",
    )?;
    let fpr_idx4 = named_reg(&mut m, "fr4", Some("fpr"), Some(4))?;
    let fr0 = named_reg(&mut m, "fr0", Some("fpr"), Some(0))?;
    assert_err_range(
        enc_res(
            &mut m,
            0,
            "addf",
            vec![Operand::Register(fr0), Operand::Register(fpr_idx4)],
        )?,
        "ac2 idx 4",
    )?;
    let unknown_fpr = named_reg(&mut m, "fr9", None, None)?;
    assert_err_malformed(
        enc_res(&mut m, 0, "clrf", vec![Operand::Register(unknown_fpr)])?,
        "unknown fpr",
    )?;
    assert_err_malformed(
        enc_res(
            &mut m,
            0,
            "addf",
            vec![Operand::Register(fr0), Operand::Immediate(Expr::Integer(0))],
        )?,
        "non-reg ac2",
    )?;
    Ok(())
}

#[test]
fn encode_op6_immediate_and_valid_memory() -> TestResult {
    let mut m = new_module();
    let r2 = named_reg(&mut m, "r2", Some("gpr"), Some(2))?;
    let sym = m.intern("sym")?;

    check_eq(
        &enc_ok(
            &mut m,
            0,
            "clr",
            vec![Operand::Immediate(Expr::Integer(-1))],
        )?,
        &vec![0x17, 0x0a, 0xff, 0xff],
        "clr $-1",
    )?;
    assert_err_range(
        enc_res(
            &mut m,
            0,
            "clr",
            vec![Operand::Immediate(Expr::Integer(70_000))],
        )?,
        "imm out of range",
    )?;
    assert_err_unsupported(
        enc_res(
            &mut m,
            0,
            "clr",
            vec![Operand::Immediate(Expr::Symbol(sym))],
        )?,
        "symbolic imm",
    )?;

    check_eq(
        &enc_ok(
            &mut m,
            0,
            "clr",
            vec![Operand::Memory(MemoryOperand {
                base: Some(r2),
                index: None,
                scale: 1,
                displacement: None,
            })],
        )?,
        &vec![0x0a, 0x0a],
        "clr (r2)",
    )?;
    check_eq(
        &enc_ok(
            &mut m,
            0,
            "clr",
            vec![Operand::Memory(MemoryOperand {
                base: None,
                index: None,
                scale: 1,
                displacement: Some(Expr::Integer(0x1000)),
            })],
        )?,
        &vec![0x1f, 0x0a, 0x00, 0x10],
        "clr *$0x1000",
    )?;
    Ok(())
}

#[test]
fn encode_op6_memory_errors() -> TestResult {
    let mut m = new_module();
    let r0 = named_reg(&mut m, "r0", Some("gpr"), Some(0))?;
    let r2 = named_reg(&mut m, "r2", Some("gpr"), Some(2))?;
    let sym = m.intern("sym")?;

    for (label, mem) in [
        (
            "indexed",
            MemoryOperand {
                base: Some(r0),
                index: Some(r2),
                scale: 1,
                displacement: None,
            },
        ),
        (
            "scaled",
            MemoryOperand {
                base: Some(r0),
                index: None,
                scale: 2,
                displacement: None,
            },
        ),
        (
            "sym base",
            MemoryOperand {
                base: Some(r0),
                index: None,
                scale: 1,
                displacement: Some(Expr::Symbol(sym)),
            },
        ),
        (
            "sym abs",
            MemoryOperand {
                base: None,
                index: None,
                scale: 1,
                displacement: Some(Expr::Symbol(sym)),
            },
        ),
    ] {
        assert_err_unsupported(
            enc_res(&mut m, 0, "clr", vec![Operand::Memory(mem)])?,
            label,
        )?;
    }
    assert_err_malformed(
        enc_res(
            &mut m,
            0,
            "clr",
            vec![Operand::Memory(MemoryOperand {
                base: None,
                index: None,
                scale: 1,
                displacement: None,
            })],
        )?,
        "empty mem",
    )?;
    assert_err_malformed(
        enc_res(
            &mut m,
            0,
            "clr",
            vec![Operand::Expression(Expr::Integer(0))],
        )?,
        "invalid op6 kind",
    )?;
    Ok(())
}

#[test]
fn encode_op6_target_specific_variants() -> TestResult {
    let mut m = new_module();
    let op6_kind = m.intern("pdp11_op6")?;
    let bad_kind = m.intern("other_op")?;

    check_eq(
        &enc_ok(
            &mut m,
            0,
            "clr",
            vec![Operand::TargetSpecific {
                kind: op6_kind,
                fields: vec![Operand::Immediate(Expr::Integer(0o20))],
            }],
        )?,
        &vec![0x10, 0x0a],
        "clr (r0)+",
    )?;
    check_eq(
        &enc_ok(
            &mut m,
            0,
            "clr",
            vec![Operand::TargetSpecific {
                kind: op6_kind,
                fields: vec![
                    Operand::Immediate(Expr::Integer(0o67)),
                    Operand::Immediate(Expr::Integer(-8)),
                ],
            }],
        )?,
        &vec![0x37, 0x0a, 0xf8, 0xff],
        "clr -8(pc)",
    )?;
    assert_err_unsupported(
        enc_res(
            &mut m,
            0,
            "clr",
            vec![Operand::TargetSpecific {
                kind: bad_kind,
                fields: vec![],
            }],
        )?,
        "wrong target kind",
    )?;
    for (label, fields) in [
        ("missing op6", vec![]),
        ("missing ext", vec![Operand::Immediate(Expr::Integer(0o67))]),
        (
            "unexpected ext",
            vec![
                Operand::Immediate(Expr::Integer(0o20)),
                Operand::Immediate(Expr::Integer(0)),
            ],
        ),
    ] {
        assert_err_malformed(
            enc_res(
                &mut m,
                0,
                "clr",
                vec![Operand::TargetSpecific {
                    kind: op6_kind,
                    fields,
                }],
            )?,
            label,
        )?;
    }
    for (label, val) in [("negative op6", -1), ("op6 > 0o77", 0o100)] {
        assert_err_range(
            enc_res(
                &mut m,
                0,
                "clr",
                vec![Operand::TargetSpecific {
                    kind: op6_kind,
                    fields: vec![Operand::Immediate(Expr::Integer(val))],
                }],
            )?,
            label,
        )?;
    }
    Ok(())
}

#[test]
fn encode_branch_variants() -> TestResult {
    let mut m = new_module();
    let r1 = named_reg(&mut m, "r1", Some("gpr"), Some(1))?;
    let sym = m.intern("target")?;

    check_eq(
        &enc_ok(
            &mut m,
            0,
            "br",
            vec![Operand::Expression(Expr::Integer(-4))],
        )?,
        &vec![0xfe, 0x01],
        "br -4",
    )?;
    check_eq(
        &enc_ok(
            &mut m,
            0,
            "br",
            vec![Operand::Immediate(Expr::Integer(254))],
        )?,
        &vec![0x7f, 0x01],
        "br 254",
    )?;
    assert_err_range(
        enc_res(&mut m, 0, "br", vec![Operand::Expression(Expr::Integer(3))])?,
        "odd branch",
    )?;
    assert_err_range(
        enc_res(
            &mut m,
            0,
            "br",
            vec![Operand::Expression(Expr::Integer(256))],
        )?,
        "branch overflow",
    )?;
    assert_err_unsupported(
        enc_res(
            &mut m,
            0,
            "br",
            vec![Operand::Expression(Expr::Symbol(sym))],
        )?,
        "sym branch expr",
    )?;
    assert_err_unsupported(
        enc_res(&mut m, 0, "br", vec![Operand::Immediate(Expr::Symbol(sym))])?,
        "sym branch imm",
    )?;
    assert_err_malformed(
        enc_res(&mut m, 0, "br", vec![Operand::Register(r1)])?,
        "reg branch",
    )?;
    Ok(())
}

#[test]
fn encode_imm_variants() -> TestResult {
    let mut m = new_module();
    let r1 = named_reg(&mut m, "r1", Some("gpr"), Some(1))?;
    let sym = m.intern("target")?;

    check_eq(
        &enc_ok(
            &mut m,
            0,
            "emt",
            vec![Operand::Immediate(Expr::Integer(0x2a))],
        )?,
        &vec![0x2a, 0x88],
        "emt",
    )?;
    check_eq(
        &enc_ok(
            &mut m,
            0,
            "mark",
            vec![Operand::Expression(Expr::Integer(0x3f))],
        )?,
        &vec![0x3f, 0x0d],
        "mark",
    )?;
    check_eq(
        &enc_ok(&mut m, 0, "spl", vec![Operand::Immediate(Expr::Integer(7))])?,
        &vec![0x9f, 0x00],
        "spl",
    )?;
    assert_err_range(
        enc_res(
            &mut m,
            0,
            "emt",
            vec![Operand::Immediate(Expr::Integer(-1))],
        )?,
        "imm negative",
    )?;
    assert_err_range(
        enc_res(&mut m, 0, "spl", vec![Operand::Immediate(Expr::Integer(8))])?,
        "imm > max",
    )?;
    assert_err_unsupported(
        enc_res(
            &mut m,
            0,
            "emt",
            vec![Operand::Immediate(Expr::Symbol(sym))],
        )?,
        "imm sym",
    )?;
    assert_err_malformed(
        enc_res(&mut m, 0, "emt", vec![Operand::Register(r1)])?,
        "imm reg",
    )?;
    Ok(())
}

#[test]
fn encode_sob_variants() -> TestResult {
    let mut m = new_module();
    let r1 = named_reg(&mut m, "r1", Some("gpr"), Some(1))?;
    let sym = m.intern("target")?;

    check_eq(
        &enc_ok(
            &mut m,
            0,
            "sob",
            vec![
                Operand::Register(r1),
                Operand::Expression(Expr::Integer(-10)),
            ],
        )?,
        &vec![0x45, 0x7e],
        "sob expr",
    )?;
    check_eq(
        &enc_ok(
            &mut m,
            0,
            "sob",
            vec![Operand::Register(r1), Operand::Immediate(Expr::Integer(63))],
        )?,
        &vec![0x7f, 0x7e],
        "sob imm",
    )?;
    for bad in [
        Operand::Expression(Expr::Integer(2)),
        Operand::Expression(Expr::Integer(-1)),
        Operand::Expression(Expr::Integer(-128)),
        Operand::Expression(Expr::Integer(-200_000)),
        Operand::Immediate(Expr::Integer(-1)),
        Operand::Immediate(Expr::Integer(64)),
    ] {
        assert_err_range(
            enc_res(&mut m, 0, "sob", vec![Operand::Register(r1), bad])?,
            "sob range",
        )?;
    }
    assert_err_unsupported(
        enc_res(
            &mut m,
            0,
            "sob",
            vec![
                Operand::Register(r1),
                Operand::Expression(Expr::Symbol(sym)),
            ],
        )?,
        "sob sym expr",
    )?;
    assert_err_unsupported(
        enc_res(
            &mut m,
            0,
            "sob",
            vec![Operand::Register(r1), Operand::Immediate(Expr::Symbol(sym))],
        )?,
        "sob sym imm",
    )?;
    assert_err_malformed(
        enc_res(
            &mut m,
            0,
            "sob",
            vec![Operand::Register(r1), Operand::Register(r1)],
        )?,
        "sob reg",
    )?;
    Ok(())
}

#[test]
fn encode_raw_directives() -> TestResult {
    let mut m = new_module();
    let r0 = named_reg(&mut m, "r0", Some("gpr"), Some(0))?;
    let sym = m.intern("sym")?;

    check_eq(
        &enc_ok(
            &mut m,
            0,
            "insn8",
            vec![Operand::Immediate(Expr::Integer(0x5a))],
        )?,
        &vec![0x5a],
        "insn8",
    )?;
    check_eq(
        &enc_ok(
            &mut m,
            0,
            ".byte",
            vec![Operand::Expression(Expr::Integer(0xa5))],
        )?,
        &vec![0xa5],
        ".byte",
    )?;
    assert_err_malformed(enc_res(&mut m, 0, "insn8", vec![])?, "insn8 arity")?;
    assert_err_range(
        enc_res(
            &mut m,
            0,
            "insn8",
            vec![Operand::Immediate(Expr::Integer(256))],
        )?,
        "insn8 range",
    )?;
    assert_err_unsupported(
        enc_res(
            &mut m,
            0,
            ".byte",
            vec![Operand::Immediate(Expr::Symbol(sym))],
        )?,
        ".byte sym",
    )?;
    assert_err_malformed(
        enc_res(&mut m, 0, "insn8", vec![Operand::Register(r0)])?,
        "insn8 reg",
    )?;

    for dir in ["insn", "insn16", ".word", ".inst"] {
        check_eq(
            &enc_ok(
                &mut m,
                0,
                dir,
                vec![Operand::Immediate(Expr::Integer(0x1234))],
            )?,
            &vec![0x34, 0x12],
            dir,
        )?;
    }
    check_eq(
        &enc_ok(
            &mut m,
            0,
            ".word",
            vec![Operand::Expression(Expr::Integer(-2))],
        )?,
        &vec![0xfe, 0xff],
        ".word expr",
    )?;
    assert_err_malformed(enc_res(&mut m, 0, "insn", vec![])?, "insn arity")?;
    assert_err_unsupported(
        enc_res(
            &mut m,
            0,
            "insn16",
            vec![Operand::Expression(Expr::Symbol(sym))],
        )?,
        "insn16 sym",
    )?;
    assert_err_malformed(
        enc_res(&mut m, 0, ".inst", vec![Operand::Register(r0)])?,
        ".inst reg",
    )?;
    Ok(())
}

#[test]
fn encode_form_lookup_and_shapes() -> TestResult {
    let mut m = new_module();
    let r0 = named_reg(&mut m, "r0", Some("gpr"), Some(0))?;
    let fr0 = named_reg(&mut m, "fr0", Some("fpr"), Some(0))?;

    check_eq(
        &enc_ok(
            &mut m,
            2,
            "cmp",
            vec![Operand::Register(r0), Operand::Register(r0)],
        )?,
        &vec![0x00, 0x20],
        "cmp opcode 2",
    )?;
    check_eq(
        &enc_ok(
            &mut m,
            1,
            "add",
            vec![Operand::Register(r0), Operand::Register(r0)],
        )?,
        &vec![0x00, 0x60],
        "opcode 1 mnemonic add fallback",
    )?;
    assert_err_unsupported(
        enc_res(&mut m, 0, "bogus_insn", vec![])?,
        "unknown mnemonic",
    )?;

    check_eq(
        &enc_ok(
            &mut m,
            0,
            "jsr",
            vec![Operand::Register(r0), Operand::Register(r0)],
        )?,
        &vec![0x00, 0x08],
        "jsr",
    )?;
    check_eq(
        &enc_ok(
            &mut m,
            0,
            "mul",
            vec![Operand::Register(r0), Operand::Register(r0)],
        )?,
        &vec![0x00, 0x70],
        "mul",
    )?;
    check_eq(
        &enc_ok(
            &mut m,
            0,
            "addf",
            vec![Operand::Register(fr0), Operand::Register(fr0)],
        )?,
        &vec![0x00, 0xf4],
        "addf",
    )?;
    check_eq(
        &enc_ok(
            &mut m,
            0,
            "ldexp",
            vec![Operand::Register(r0), Operand::Register(fr0)],
        )?,
        &vec![0x00, 0xfd],
        "ldexp",
    )?;
    check_eq(
        &enc_ok(
            &mut m,
            0,
            "stf",
            vec![Operand::Register(fr0), Operand::Register(fr0)],
        )?,
        &vec![0x00, 0xf8],
        "stf",
    )?;
    check_eq(
        &enc_ok(
            &mut m,
            0,
            "stexp",
            vec![Operand::Register(fr0), Operand::Register(r0)],
        )?,
        &vec![0x00, 0xfa],
        "stexp",
    )?;
    Ok(())
}

#[test]
fn encode_arity_errors() -> TestResult {
    let mut m = new_module();
    let r0 = named_reg(&mut m, "r0", Some("gpr"), Some(0))?;
    let fr0 = named_reg(&mut m, "fr0", Some("fpr"), Some(0))?;

    let arity_errors = [
        ("nop", vec![Operand::Register(r0)]),
        ("mov", vec![Operand::Register(r0)]),
        ("clr", vec![]),
        ("clrf", vec![]),
        ("br", vec![]),
        ("jsr", vec![Operand::Register(r0)]),
        ("mul", vec![Operand::Register(r0)]),
        ("rts", vec![]),
        ("sob", vec![Operand::Register(r0)]),
        ("addf", vec![Operand::Register(fr0)]),
        ("ldexp", vec![Operand::Register(r0)]),
        ("stf", vec![Operand::Register(fr0)]),
        ("stexp", vec![Operand::Register(fr0)]),
        ("emt", vec![]),
        ("mark", vec![]),
        ("spl", vec![]),
    ];
    for (mnem, ops) in arity_errors {
        assert_err_malformed(enc_res(&mut m, 0, mnem, ops)?, mnem)?;
    }
    Ok(())
}

#[test]
fn decode_all_shapes_modes_and_fallbacks() -> TestResult {
    let b = backend();
    let mut m = new_module();

    check_eq(&b.decode_instruction(&mut m, &[])?, &None, "empty")?;

    let (unmapped, used) = b
        .decode_instruction(&mut m, &[0x08, 0x00])?
        .ok_or("expected unmapped fallback")?;
    check_eq(&used, &2, "unmapped len")?;
    check_eq(&m.resolve(unmapped.mnemonic)?, &"insn", "unmapped mnem")?;

    let canonical_cases: &[(&str, &[u8])] = &[
        ("mov", &[0x01, 0x10]),
        ("mov", &[0x09, 0x12]),
        ("mov", &[0x11, 0x14]),
        ("mov", &[0xf7, 0x17, 0x34, 0x12, 0xfc, 0xff]),
        ("clr", &[0x00, 0x0a]),
        ("clr", &[0x31, 0x0a, 0x04, 0x00]),
        ("clrf", &[0x00, 0xf1]),
        ("clrf", &[0x08, 0xf1]),
        ("clrf", &[0x31, 0xf1, 0x04, 0x00]),
        ("br", &[0x02, 0x01]),
        ("br", &[0xfe, 0x01]),
        ("jsr", &[0x48, 0x09]),
        ("jsr", &[0x70, 0x09, 0x04, 0x00]),
        ("mul", &[0x01, 0x70]),
        ("mul", &[0x17, 0x70, 0x0a, 0x00]),
        ("rts", &[0x87, 0x00]),
        ("sob", &[0x45, 0x7e]),
        ("emt", &[0x2a, 0x88]),
        ("mark", &[0x05, 0x0d]),
        ("spl", &[0x9f, 0x00]),
        ("addf", &[0x42, 0xf4]),
        ("addf", &[0x48, 0xf4]),
        ("addf", &[0x70, 0xf4, 0x04, 0x00]),
        ("ldexp", &[0x06, 0xfd]),
        ("ldexp", &[0x17, 0xfd, 0x05, 0x00]),
        ("stf", &[0x42, 0xf8]),
        ("stf", &[0x70, 0xf8, 0x04, 0x00]),
        ("stexp", &[0x46, 0xfa]),
        ("stexp", &[0x70, 0xfa, 0x04, 0x00]),
    ];

    for &(expected_mnem, bytes) in canonical_cases {
        let (mut decoded, used) = b
            .decode_instruction(&mut m, bytes)?
            .ok_or("expected canonical decode")?;
        check_eq(&used, &bytes.len(), expected_mnem)?;
        check_eq(&m.resolve(decoded.mnemonic)?, &expected_mnem, expected_mnem)?;
        decoded.encoding = None;
        check_eq(
            &b.encode_instruction(&m, &decoded)?.as_slice(),
            &bytes,
            expected_mnem,
        )?;
    }

    let fallback_cases: &[(&str, &[u8])] = &[
        ("mov trunc src 0", &[0xc1, 0x15]),
        ("mov trunc src 1", &[0xc1, 0x15, 0x34]),
        ("mov trunc dst 0", &[0xf3, 0x15, 0x34, 0x12]),
        ("mov trunc dst 1", &[0xf3, 0x15, 0x34, 0x12, 0x04]),
        ("clr trunc", &[0x31, 0x0a]),
        ("clrf bad reg 6", &[0x06, 0xf1]),
        ("clrf trunc", &[0x31, 0xf1]),
        ("jsr trunc", &[0x70, 0x09]),
        ("mul trunc", &[0x17, 0x70]),
        ("addf bad reg 6", &[0x06, 0xf4]),
        ("addf trunc", &[0x70, 0xf4]),
        ("ldexp trunc", &[0x17, 0xfd]),
        ("stf bad reg 6", &[0x06, 0xf8]),
        ("stf trunc", &[0x70, 0xf8]),
        ("stexp trunc", &[0x70, 0xfa]),
    ];
    for &(label, bytes) in fallback_cases {
        let (decoded, used) = b
            .decode_instruction(&mut m, bytes)?
            .ok_or("expected fallback decode")?;
        check_eq(&used, &2, label)?;
        check_eq(&m.resolve(decoded.mnemonic)?, &"insn", label)?;
    }
    Ok(())
}
