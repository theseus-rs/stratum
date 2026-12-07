//! Integration tests covering C-SKY V2 encoding, decoding, feature gating, and raw preservation.

use stratum_asm::{
    AsmModule, AsmTarget, Error, Expr, Instruction, InstructionEncoding, IsaFamily, MemoryOperand,
    Operand, Register, Result, TargetBackend,
};
use stratum_asm_csky::{
    DEFAULT_ELF_FLAGS, INSTRUCTION_FORMS, METADATA, backend, parse_cr_name, parse_fpr_name,
    parse_gpr_name,
};
use stratum_oir::{Architecture, Endianness, PtrWidth, TargetSpec};

fn reg(module: &mut AsmModule, name: &str, index: Option<u16>) -> Result<Register> {
    Ok(Register {
        name: module.intern(name)?,
        class: None,
        index,
    })
}

fn insn(
    module: &mut AsmModule,
    opcode: u32,
    mnemonic: &str,
    operands: Vec<Operand>,
) -> Result<Instruction> {
    let mut i = Instruction::new(opcode, module.intern(mnemonic)?);
    i.operands = operands;
    Ok(i)
}

fn module_with_features(features: &[&str]) -> Result<AsmModule> {
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Csky));
    for feat in features {
        let sym = module.intern(feat)?;
        module.target_mut().add_feature(sym);
    }
    Ok(module)
}

#[test]
fn backend_accessors_and_register_parsers() {
    let be = backend();
    assert_eq!(be.family(), IsaFamily::Csky);
    assert_eq!(be.instruction_count(), INSTRUCTION_FORMS);
    assert_eq!(be.metadata().family, METADATA.family);
    assert_eq!(DEFAULT_ELF_FLAGS, 0x2100_001F);

    for (name, expected) in [
        ("a0", 0),
        ("a1", 1),
        ("a2", 2),
        ("a3", 3),
        ("l0", 4),
        ("l1", 5),
        ("l2", 6),
        ("l3", 7),
        ("l4", 8),
        ("l5", 9),
        ("t0", 12),
        ("t1", 13),
        ("sp", 14),
        ("lr", 15),
        ("fp", 23),
        ("gb", 28),
        ("tls", 31),
        ("r0", 0),
        ("r10", 10),
        ("R31", 31),
    ] {
        assert_eq!(parse_gpr_name(name), Some(expected));
    }
    for invalid in ["", "r", "r00", "r32", "r100", "rx", "xx"] {
        assert_eq!(parse_gpr_name(invalid), None);
    }

    for (name, expected) in [
        ("vr0", 0),
        ("VR1", 1),
        ("Vr2", 2),
        ("vR3", 3),
        ("fr4", 4),
        ("FR5", 5),
        ("Fr6", 6),
        ("fR31", 31),
    ] {
        assert_eq!(parse_fpr_name(name), Some(expected));
    }
    for invalid in ["vr", "vr32", "fr100", "xx"] {
        assert_eq!(parse_fpr_name(invalid), None);
    }

    for (name, expected) in [
        ("psr", 0),
        ("vbr", 1),
        ("epsr", 2),
        ("fpsr", 3),
        ("epc", 4),
        ("gcr", 11),
        ("gsr", 12),
        ("cpid", 13),
        ("ccr", 18),
        ("capr", 19),
        ("pacr", 20),
        ("prsr", 21),
        ("cr0", 0),
        ("CR1", 1),
        ("Cr2", 2),
        ("cR31", 31),
    ] {
        assert_eq!(parse_cr_name(name), Some(expected));
    }
    for invalid in ["cr", "cr32", "cr00", "xx"] {
        assert_eq!(parse_cr_name(invalid), None);
    }
}

#[test]
fn endianness_and_register_classes_roundtrip() {
    let be = backend();
    for endian in [Endianness::Little, Endianness::Big] {
        let mut module =
            AsmModule::from_target_spec(TargetSpec::new(Architecture::Csky, endian, PtrWidth::W32));

        let r5 = reg(&mut module, "r5", None).unwrap();
        let jmp = insn(&mut module, 0, "jmp16", vec![Operand::Register(r5)]).unwrap();
        let jmp_bytes = be.encode_instruction(&module, &jmp).unwrap();
        assert_eq!(jmp_bytes.len(), 2);
        let (mut jmp_dec, jmp_len) = be
            .decode_instruction(&mut module, &jmp_bytes)
            .unwrap()
            .unwrap();
        assert_eq!(jmp_len, 2);
        assert_eq!(module.resolve(jmp_dec.mnemonic).unwrap(), "jmp16");
        jmp_dec.encoding = None;
        assert_eq!(be.encode_instruction(&module, &jmp_dec).unwrap(), jmp_bytes);

        let vr16 = reg(&mut module, "vr16", Some(16)).unwrap();
        let vr1 = reg(&mut module, "vr1", None).unwrap();
        let vr2 = reg(&mut module, "vr2", None).unwrap();
        let r2 = reg(&mut module, "r2", Some(2)).unwrap();
        let flds = insn(
            &mut module,
            0,
            "flds",
            vec![
                Operand::Register(vr16),
                Operand::Register(r2),
                Operand::Immediate(Expr::Integer(16)),
            ],
        )
        .unwrap();
        let flds_bytes = be.encode_instruction(&module, &flds).unwrap();
        let (mut flds_dec, flds_len) = be
            .decode_instruction(&mut module, &flds_bytes)
            .unwrap()
            .unwrap();
        assert_eq!(flds_len, 4);
        assert_eq!(module.resolve(flds_dec.mnemonic).unwrap(), "flds");
        flds_dec.encoding = None;
        assert_eq!(
            be.encode_instruction(&module, &flds_dec).unwrap(),
            flds_bytes
        );

        let fadds = insn(
            &mut module,
            0,
            "fadds",
            vec![
                Operand::Register(vr16),
                Operand::Register(vr1),
                Operand::Register(vr2),
            ],
        )
        .unwrap();
        let fadds_bytes = be.encode_instruction(&module, &fadds).unwrap();
        let (fadds_dec, _) = be
            .decode_instruction(&mut module, &fadds_bytes)
            .unwrap()
            .unwrap();
        assert_eq!(module.resolve(fadds_dec.mnemonic).unwrap(), "fadds");

        let r3 = reg(&mut module, "r3", Some(3)).unwrap();
        let psr = reg(&mut module, "psr", Some(0)).unwrap();
        let mfcr = insn(
            &mut module,
            0,
            "mfcr32",
            vec![Operand::Register(r3), Operand::Register(psr)],
        )
        .unwrap();
        let mfcr_bytes = be.encode_instruction(&module, &mfcr).unwrap();
        let (mut mfcr_dec, mfcr_len) = be
            .decode_instruction(&mut module, &mfcr_bytes)
            .unwrap()
            .unwrap();
        assert_eq!(mfcr_len, 4);
        assert_eq!(module.resolve(mfcr_dec.mnemonic).unwrap(), "mfcr32");
        mfcr_dec.encoding = None;
        assert_eq!(
            be.encode_instruction(&module, &mfcr_dec).unwrap(),
            mfcr_bytes
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "comprehensive feature-gating encode/decode test matrix"
)]
fn feature_gating_encode_and_decode() {
    let be = backend();

    let mut m_860f = module_with_features(&["ck860f"]).unwrap();
    let vr0 = reg(&mut m_860f, "vr0", None).unwrap();
    let fadds = insn(
        &mut m_860f,
        0,
        "fadds",
        vec![
            Operand::Register(vr0),
            Operand::Register(vr0),
            Operand::Register(vr0),
        ],
    )
    .unwrap();
    let fadds_bytes = be.encode_instruction(&m_860f, &fadds).unwrap();

    for feat in ["ck860", "ck800"] {
        let mut m = module_with_features(&[feat]).unwrap();
        let r0 = reg(&mut m, "r0", None).unwrap();
        let mul = insn(
            &mut m,
            0,
            "mul.s32",
            vec![
                Operand::Register(r0),
                Operand::Register(r0),
                Operand::Register(r0),
            ],
        )
        .unwrap();
        assert!(be.encode_instruction(&m, &mul).is_ok());

        let vr = reg(&mut m, "vr0", None).unwrap();
        let fp = insn(
            &mut m,
            0,
            "fadds",
            vec![
                Operand::Register(vr),
                Operand::Register(vr),
                Operand::Register(vr),
            ],
        )
        .unwrap();
        assert!(matches!(
            be.encode_instruction(&m, &fp),
            Err(Error::Unsupported(_))
        ));
    }

    let mut m_810 = module_with_features(&["ck810"]).unwrap();
    let r0 = reg(&mut m_810, "r0", None).unwrap();
    let mov32 = insn(
        &mut m_810,
        0,
        "mov32",
        vec![Operand::Register(r0), Operand::Register(r0)],
    )
    .unwrap();
    assert!(be.encode_instruction(&m_810, &mov32).is_ok());
    let mul32 = insn(
        &mut m_810,
        0,
        "mul.s32",
        vec![
            Operand::Register(r0),
            Operand::Register(r0),
            Operand::Register(r0),
        ],
    )
    .unwrap();
    assert!(matches!(
        be.encode_instruction(&m_810, &mul32),
        Err(Error::Unsupported(_))
    ));

    let mut m_802 = module_with_features(&["ck802"]).unwrap();
    let bt32 = insn(
        &mut m_802,
        0,
        "bt32",
        vec![Operand::Immediate(Expr::Integer(4))],
    )
    .unwrap();
    assert!(be.encode_instruction(&m_802, &bt32).is_ok());
    let r0 = reg(&mut m_802, "r0", None).unwrap();
    let mov32 = insn(
        &mut m_802,
        0,
        "mov32",
        vec![Operand::Register(r0), Operand::Register(r0)],
    )
    .unwrap();
    assert!(matches!(
        be.encode_instruction(&m_802, &mov32),
        Err(Error::Unsupported(_))
    ));

    let mut m_801 = module_with_features(&["ck801"]).unwrap();
    let nop16 = insn(&mut m_801, 0, "nop16", vec![]).unwrap();
    assert!(be.encode_instruction(&m_801, &nop16).is_ok());
    let bt32 = insn(
        &mut m_801,
        0,
        "bt32",
        vec![Operand::Immediate(Expr::Integer(4))],
    )
    .unwrap();
    assert!(matches!(
        be.encode_instruction(&m_801, &bt32),
        Err(Error::Unsupported(_))
    ));
    let (dec_fadds, len) = be
        .decode_instruction(&mut m_801, &fadds_bytes)
        .unwrap()
        .unwrap();
    assert_eq!(len, 4);
    assert_eq!(m_801.resolve(dec_fadds.mnemonic).unwrap(), "insn32");

    let mut m_unk = module_with_features(&["unknown"]).unwrap();
    let nop16 = insn(&mut m_unk, 0, "nop16", vec![]).unwrap();
    assert!(matches!(
        be.encode_instruction(&m_unk, &nop16),
        Err(Error::Unsupported(_))
    ));
    let (dec_zero, len_zero) = be
        .decode_instruction(&mut m_unk, &[0x00, 0x00])
        .unwrap()
        .unwrap();
    assert_eq!(len_zero, 2);
    assert_eq!(m_unk.resolve(dec_zero.mnemonic).unwrap(), "insn16");
}

#[test]
fn register_validation_errors_and_explicit_indices() {
    let be = backend();
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Csky));

    let bad_idx = reg(&mut module, "r2", Some(3)).unwrap();
    let i_bad_idx = insn(&mut module, 0, "jmp16", vec![Operand::Register(bad_idx)]).unwrap();
    assert!(matches!(
        be.encode_instruction(&module, &i_bad_idx),
        Err(Error::Malformed(_))
    ));

    let no_idx = reg(&mut module, "", None).unwrap();
    let i_no_idx = insn(&mut module, 0, "jmp16", vec![Operand::Register(no_idx)]).unwrap();
    assert!(matches!(
        be.encode_instruction(&module, &i_no_idx),
        Err(Error::Malformed(_))
    ));

    let huge_idx = reg(&mut module, "", Some(300)).unwrap();
    let i_huge = insn(&mut module, 0, "jmp16", vec![Operand::Register(huge_idx)]).unwrap();
    assert!(matches!(
        be.encode_instruction(&module, &i_huge),
        Err(Error::ValueOutOfRange(_))
    ));

    let anon_r3 = reg(&mut module, "", Some(3)).unwrap();
    let i_anon = insn(&mut module, 0, "jmp16", vec![Operand::Register(anon_r3)]).unwrap();
    assert!(be.encode_instruction(&module, &i_anon).is_ok());

    let vr0 = reg(&mut module, "vr0", Some(0)).unwrap();
    let i_class = insn(&mut module, 0, "jmp16", vec![Operand::Register(vr0)]).unwrap();
    assert!(matches!(
        be.encode_instruction(&module, &i_class),
        Err(Error::Unsupported(_))
    ));

    let r16 = reg(&mut module, "r16", Some(16)).unwrap();
    let i_low16 = insn(&mut module, 0, "jmp16", vec![Operand::Register(r16)]).unwrap();
    assert!(matches!(
        be.encode_instruction(&module, &i_low16),
        Err(Error::ValueOutOfRange(_))
    ));

    let r8 = reg(&mut module, "r8", Some(8)).unwrap();
    let i_low8 = insn(
        &mut module,
        0,
        "movi16",
        vec![Operand::Register(r8), Operand::Immediate(Expr::Integer(1))],
    )
    .unwrap();
    assert!(matches!(
        be.encode_instruction(&module, &i_low8),
        Err(Error::ValueOutOfRange(_))
    ));

    let anon32 = reg(&mut module, "", Some(32)).unwrap();
    let i_gpr32 = insn(&mut module, 0, "jmp32", vec![Operand::Register(anon32)]).unwrap();
    assert!(matches!(
        be.encode_instruction(&module, &i_gpr32),
        Err(Error::ValueOutOfRange(_))
    ));
}

#[test]
fn sp_relative_arithmetic_forms() {
    let be = backend();
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Csky));
    let r0 = reg(&mut module, "r0", Some(0)).unwrap();
    let r1 = reg(&mut module, "r1", Some(1)).unwrap();
    let sp = reg(&mut module, "sp", Some(14)).unwrap();

    for (mn, ops) in [
        (
            "addi16",
            vec![
                Operand::Register(sp),
                Operand::Register(sp),
                Operand::Immediate(Expr::Integer(8)),
            ],
        ),
        (
            "addi16",
            vec![Operand::Register(sp), Operand::Expression(Expr::Integer(8))],
        ),
        ("addi16", vec![Operand::Immediate(Expr::Integer(8))]),
        (
            "addi16",
            vec![
                Operand::Register(r0),
                Operand::Register(sp),
                Operand::Immediate(Expr::Integer(12)),
            ],
        ),
        (
            "addi16",
            vec![Operand::Register(r0), Operand::Immediate(Expr::Integer(12))],
        ),
        (
            "subi16",
            vec![
                Operand::Register(sp),
                Operand::Register(sp),
                Operand::Immediate(Expr::Integer(8)),
            ],
        ),
        (
            "subi16",
            vec![Operand::Register(sp), Operand::Immediate(Expr::Integer(8))],
        ),
        (
            "subi16",
            vec![
                Operand::Register(r0),
                Operand::Register(r1),
                Operand::Immediate(Expr::Integer(4)),
            ],
        ),
    ] {
        let i = insn(&mut module, 0, mn, ops).unwrap();
        assert_eq!(be.encode_instruction(&module, &i).unwrap().len(), 2);
    }

    for (mn, ops) in [
        (
            "addi16",
            vec![
                Operand::Register(sp),
                Operand::Register(r1),
                Operand::Immediate(Expr::Integer(8)),
            ],
        ),
        (
            "addi16",
            vec![
                Operand::Register(r0),
                Operand::Register(r1),
                Operand::Immediate(Expr::Integer(100)),
            ],
        ),
    ] {
        let i = insn(&mut module, 0, mn, ops).unwrap();
        assert!(be.encode_instruction(&module, &i).is_err());
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "comprehensive sp-relative load/store test matrix"
)]
fn sp_relative_load_store_forms() {
    let be = backend();
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Csky));
    let r0 = reg(&mut module, "r0", Some(0)).unwrap();
    let r1 = reg(&mut module, "r1", Some(1)).unwrap();
    let r2 = reg(&mut module, "r2", Some(2)).unwrap();
    let sp = reg(&mut module, "sp", Some(14)).unwrap();

    for (mn, ops) in [
        (
            "ld16.w",
            vec![
                Operand::Register(r0),
                Operand::Register(r1),
                Operand::Immediate(Expr::Integer(4)),
            ],
        ),
        (
            "st16.w",
            vec![
                Operand::Register(r0),
                Operand::Register(r1),
                Operand::Immediate(Expr::Integer(4)),
            ],
        ),
        (
            "ld16.w",
            vec![
                Operand::Register(r0),
                Operand::Register(sp),
                Operand::Immediate(Expr::Integer(8)),
            ],
        ),
        (
            "st16.w",
            vec![
                Operand::Register(r0),
                Operand::Register(sp),
                Operand::Immediate(Expr::Integer(8)),
            ],
        ),
        (
            "ld16.w",
            vec![Operand::Register(r0), Operand::Immediate(Expr::Integer(8))],
        ),
        (
            "ld16.w",
            vec![
                Operand::Register(r0),
                Operand::Memory(MemoryOperand {
                    base: Some(sp),
                    index: None,
                    scale: 1,
                    displacement: Some(Expr::Integer(8)),
                }),
            ],
        ),
        (
            "st16.w",
            vec![
                Operand::Register(r0),
                Operand::Memory(MemoryOperand {
                    base: Some(sp),
                    index: None,
                    scale: 1,
                    displacement: None,
                }),
            ],
        ),
    ] {
        let i = insn(&mut module, 0, mn, ops).unwrap();
        assert_eq!(be.encode_instruction(&module, &i).unwrap().len(), 2);
    }

    let ld_non_sp_reg = insn(
        &mut module,
        0,
        "ld16.w",
        vec![
            Operand::Register(r0),
            Operand::Register(r1),
            Operand::Immediate(Expr::Integer(200)),
        ],
    )
    .unwrap();
    assert!(be.encode_instruction(&module, &ld_non_sp_reg).is_err());

    let ld_non_sp_mem = insn(
        &mut module,
        0,
        "ld16.w",
        vec![
            Operand::Register(r0),
            Operand::Memory(MemoryOperand {
                base: Some(r1),
                index: None,
                scale: 1,
                displacement: Some(Expr::Integer(200)),
            }),
        ],
    )
    .unwrap();
    assert!(be.encode_instruction(&module, &ld_non_sp_mem).is_err());

    let ld_sp_indexed = insn(
        &mut module,
        0,
        "ld16.w",
        vec![
            Operand::Register(r0),
            Operand::Memory(MemoryOperand {
                base: Some(sp),
                index: Some(r2),
                scale: 1,
                displacement: None,
            }),
        ],
    )
    .unwrap();
    assert!(matches!(
        be.encode_instruction(&module, &ld_sp_indexed),
        Err(Error::Unsupported(_))
    ));

    let ld_sp_nobase = insn(
        &mut module,
        240,
        "ld16.w",
        vec![
            Operand::Register(r0),
            Operand::Memory(MemoryOperand {
                base: None,
                index: None,
                scale: 1,
                displacement: None,
            }),
        ],
    )
    .unwrap();
    assert!(matches!(
        be.encode_instruction(&module, &ld_sp_nobase),
        Err(Error::Malformed(_))
    ));
}

#[test]
fn displacement_memory_operand_forms() {
    let be = backend();
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Csky));
    let r0 = reg(&mut module, "r0", Some(0)).unwrap();
    let r1 = reg(&mut module, "r1", Some(1)).unwrap();
    let r2 = reg(&mut module, "r2", Some(2)).unwrap();

    let ld32_ok = insn(
        &mut module,
        0,
        "ld32.w",
        vec![
            Operand::Register(r0),
            Operand::Memory(MemoryOperand {
                base: Some(r1),
                index: None,
                scale: 1,
                displacement: Some(Expr::Integer(12)),
            }),
        ],
    )
    .unwrap();
    assert_eq!(be.encode_instruction(&module, &ld32_ok).unwrap().len(), 4);

    let ld32_nodisp = insn(
        &mut module,
        0,
        "ld32.w",
        vec![
            Operand::Register(r0),
            Operand::Memory(MemoryOperand {
                base: Some(r1),
                index: None,
                scale: 1,
                displacement: None,
            }),
        ],
    )
    .unwrap();
    assert_eq!(
        be.encode_instruction(&module, &ld32_nodisp).unwrap().len(),
        4
    );

    let ld32_indexed = insn(
        &mut module,
        0,
        "ld32.w",
        vec![
            Operand::Register(r0),
            Operand::Memory(MemoryOperand {
                base: Some(r1),
                index: Some(r2),
                scale: 1,
                displacement: None,
            }),
        ],
    )
    .unwrap();
    assert!(matches!(
        be.encode_instruction(&module, &ld32_indexed),
        Err(Error::Unsupported(_))
    ));

    let ld32_nobase = insn(
        &mut module,
        0,
        "ld32.w",
        vec![
            Operand::Register(r0),
            Operand::Memory(MemoryOperand {
                base: None,
                index: None,
                scale: 1,
                displacement: None,
            }),
        ],
    )
    .unwrap();
    assert!(matches!(
        be.encode_instruction(&module, &ld32_nobase),
        Err(Error::Malformed(_))
    ));

    let mov_mem = insn(
        &mut module,
        0,
        "mov16",
        vec![
            Operand::Register(r0),
            Operand::Memory(MemoryOperand {
                base: Some(r1),
                index: None,
                scale: 1,
                displacement: None,
            }),
        ],
    )
    .unwrap();
    assert!(matches!(
        be.encode_instruction(&module, &mov_mem),
        Err(Error::Unsupported(_))
    ));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "comprehensive indexed memory operand test matrix"
)]
fn indexed_memory_operand_forms() {
    let be = backend();
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Csky));
    let r0 = reg(&mut module, "r0", Some(0)).unwrap();
    let r1 = reg(&mut module, "r1", Some(1)).unwrap();
    let r2 = reg(&mut module, "r2", Some(2)).unwrap();

    for scale in [0, 1, 2, 4, 8] {
        let ldr = insn(
            &mut module,
            0,
            "ldr32.w",
            vec![
                Operand::Register(r0),
                Operand::Memory(MemoryOperand {
                    base: Some(r1),
                    index: Some(r2),
                    scale,
                    displacement: None,
                }),
            ],
        )
        .unwrap();
        let bytes = be.encode_instruction(&module, &ldr).unwrap();
        let (dec, len) = be.decode_instruction(&mut module, &bytes).unwrap().unwrap();
        assert_eq!(len, 4);
        assert_eq!(module.resolve(dec.mnemonic).unwrap(), "ldr32.w");
    }

    let ldr_bad_scale = insn(
        &mut module,
        0,
        "ldr32.w",
        vec![
            Operand::Register(r0),
            Operand::Memory(MemoryOperand {
                base: Some(r1),
                index: Some(r2),
                scale: 3,
                displacement: None,
            }),
        ],
    )
    .unwrap();
    assert!(matches!(
        be.encode_instruction(&module, &ldr_bad_scale),
        Err(Error::ValueOutOfRange(_))
    ));

    let ldr_disp = insn(
        &mut module,
        0,
        "ldr32.w",
        vec![
            Operand::Register(r0),
            Operand::Memory(MemoryOperand {
                base: Some(r1),
                index: Some(r2),
                scale: 1,
                displacement: Some(Expr::Integer(4)),
            }),
        ],
    )
    .unwrap();
    assert!(matches!(
        be.encode_instruction(&module, &ldr_disp),
        Err(Error::Unsupported(_))
    ));

    let ldr_nobase = insn(
        &mut module,
        0,
        "ldr32.w",
        vec![
            Operand::Register(r0),
            Operand::Memory(MemoryOperand {
                base: None,
                index: Some(r2),
                scale: 1,
                displacement: None,
            }),
        ],
    )
    .unwrap();
    assert!(matches!(
        be.encode_instruction(&module, &ldr_nobase),
        Err(Error::Malformed(_))
    ));

    let ldr_noindex = insn(
        &mut module,
        0,
        "ldr32.w",
        vec![
            Operand::Register(r0),
            Operand::Memory(MemoryOperand {
                base: Some(r1),
                index: None,
                scale: 1,
                displacement: None,
            }),
        ],
    )
    .unwrap();
    assert!(matches!(
        be.encode_instruction(&module, &ldr_noindex),
        Err(Error::Malformed(_))
    ));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "comprehensive immediate, branch, ins32, and dispatch-error test matrix"
)]
fn immediates_branches_ins32_and_dispatch_errors() {
    let be = backend();
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Csky));
    let r0 = reg(&mut module, "r0", Some(0)).unwrap();
    let r1 = reg(&mut module, "r1", Some(1)).unwrap();
    let r2 = reg(&mut module, "r2", Some(2)).unwrap();
    let sym = module.intern("label").unwrap();

    let sym_trap = insn(
        &mut module,
        0,
        "trap",
        vec![Operand::Expression(Expr::Symbol(sym))],
    )
    .unwrap();
    assert!(matches!(
        be.encode_instruction(&module, &sym_trap),
        Err(Error::Unsupported(_))
    ));

    let trap_lo = insn(
        &mut module,
        0,
        "trap",
        vec![Operand::Immediate(Expr::Integer(-1))],
    )
    .unwrap();
    assert!(matches!(
        be.encode_instruction(&module, &trap_lo),
        Err(Error::ValueOutOfRange(_))
    ));
    let trap_hi = insn(
        &mut module,
        0,
        "trap",
        vec![Operand::Immediate(Expr::Integer(4))],
    )
    .unwrap();
    assert!(matches!(
        be.encode_instruction(&module, &trap_hi),
        Err(Error::ValueOutOfRange(_))
    ));
    let ld_misaligned = insn(
        &mut module,
        0,
        "ld16.w",
        vec![
            Operand::Register(r0),
            Operand::Register(r1),
            Operand::Immediate(Expr::Integer(3)),
        ],
    )
    .unwrap();
    assert!(matches!(
        be.encode_instruction(&module, &ld_misaligned),
        Err(Error::ValueOutOfRange(_))
    ));

    let ins_ok = insn(
        &mut module,
        0,
        "ins32",
        vec![
            Operand::Register(r0),
            Operand::Register(r1),
            Operand::Immediate(Expr::Integer(9)),
            Operand::Immediate(Expr::Integer(3)),
        ],
    )
    .unwrap();
    let ins_bytes = be.encode_instruction(&module, &ins_ok).unwrap();
    let (ins_dec, _) = be
        .decode_instruction(&mut module, &ins_bytes)
        .unwrap()
        .unwrap();
    assert_eq!(module.resolve(ins_dec.mnemonic).unwrap(), "ins32");

    let ins_bad_order = insn(
        &mut module,
        0,
        "ins32",
        vec![
            Operand::Register(r0),
            Operand::Register(r1),
            Operand::Immediate(Expr::Integer(2)),
            Operand::Immediate(Expr::Integer(5)),
        ],
    )
    .unwrap();
    assert!(matches!(
        be.encode_instruction(&module, &ins_bad_order),
        Err(Error::ValueOutOfRange(_))
    ));

    let ins_bad_lsb = insn(
        &mut module,
        0,
        "ins32",
        vec![
            Operand::Register(r0),
            Operand::Register(r1),
            Operand::Immediate(Expr::Integer(7)),
            Operand::Register(r2),
        ],
    )
    .unwrap();
    assert!(matches!(
        be.encode_instruction(&module, &ins_bad_lsb),
        Err(Error::Malformed(_))
    ));

    for disp in [12_i128, -12, -1024, 1022] {
        let br = insn(
            &mut module,
            0,
            "br16",
            vec![Operand::Expression(Expr::Integer(disp))],
        )
        .unwrap();
        let bytes = be.encode_instruction(&module, &br).unwrap();
        let (dec, len) = be.decode_instruction(&mut module, &bytes).unwrap().unwrap();
        assert_eq!(len, 2);
        assert_eq!(module.resolve(dec.mnemonic).unwrap(), "br16");
        assert_eq!(dec.operands, vec![Operand::Expression(Expr::Integer(disp))]);
    }
    for disp in [-1026_i128, 1024, 3] {
        let br = insn(
            &mut module,
            0,
            "br16",
            vec![Operand::Immediate(Expr::Integer(disp))],
        )
        .unwrap();
        assert!(matches!(
            be.encode_instruction(&module, &br),
            Err(Error::ValueOutOfRange(_))
        ));
    }

    let nop_extra = insn(&mut module, 0, "nop16", vec![Operand::Register(r0)]).unwrap();
    assert!(matches!(
        be.encode_instruction(&module, &nop_extra),
        Err(Error::Unsupported(_))
    ));
    let jmp_imm = insn(
        &mut module,
        0,
        "jmp16",
        vec![Operand::Immediate(Expr::Integer(0))],
    )
    .unwrap();
    assert!(matches!(
        be.encode_instruction(&module, &jmp_imm),
        Err(Error::Unsupported(_))
    ));

    let addu3 = insn(
        &mut module,
        80,
        "addu16",
        vec![
            Operand::Register(r0),
            Operand::Register(r1),
            Operand::Register(r2),
        ],
    )
    .unwrap();
    assert_eq!(be.encode_instruction(&module, &addu3).unwrap().len(), 2);

    let addu0 = insn(&mut module, 0, "addu16", vec![]).unwrap();
    assert!(matches!(
        be.encode_instruction(&module, &addu0),
        Err(Error::Unsupported(_))
    ));

    let unknown = insn(&mut module, 0, "not_a_csky_mnemonic", vec![]).unwrap();
    assert!(matches!(
        be.encode_instruction(&module, &unknown),
        Err(Error::Unsupported(_))
    ));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "comprehensive raw encoding test matrix"
)]
fn raw_encoding_paths() {
    let be = backend();

    for endian in [Endianness::Little, Endianness::Big] {
        let mut module =
            AsmModule::from_target_spec(TargetSpec::new(Architecture::Csky, endian, PtrWidth::W32));

        for (mn, bytes) in [
            ("insn8", vec![0x42]),
            (".byte", vec![0x43]),
            ("insn16", vec![0x03, 0x6c]),
            (".short", vec![0x03, 0x6c]),
            ("insn32", vec![0x00, 0xc4, 0x20, 0x48]),
            (".word", vec![0x78, 0x56, 0x34, 0x12]),
            ("insn", vec![0x42]),
            ("insn", vec![0x03, 0x6c]),
            ("insn", vec![0x00, 0xc4, 0x20, 0x48]),
        ] {
            let mut i = insn(&mut module, 0, mn, vec![]).unwrap();
            i.encoding = Some(InstructionEncoding {
                bytes: bytes.clone(),
                canonical: false,
            });
            assert_eq!(be.encode_instruction(&module, &i).unwrap(), bytes);
        }

        for (mn, bad_len, val, expect_len) in [
            ("insn8", vec![1, 2], 0x7a_i128, 1_usize),
            ("insn16", vec![1], 0x1234, 2),
            ("insn32", vec![1, 2], 0xc400_4820, 4),
            (".word", vec![1, 2], 0x1234_5678, 4),
            ("insn", vec![1, 2, 3], 0x1234, 2),
        ] {
            let mut i = insn(
                &mut module,
                0,
                mn,
                vec![Operand::Expression(Expr::Integer(val))],
            )
            .unwrap();
            i.encoding = Some(InstructionEncoding {
                bytes: bad_len,
                canonical: false,
            });
            assert_eq!(
                be.encode_instruction(&module, &i).unwrap().len(),
                expect_len
            );
        }

        let i_insn32 = insn(
            &mut module,
            0,
            "insn",
            vec![Operand::Immediate(Expr::Integer(0xc400_4820))],
        )
        .unwrap();
        assert_eq!(be.encode_instruction(&module, &i_insn32).unwrap().len(), 4);

        let i_inst = insn(
            &mut module,
            0,
            ".inst",
            vec![Operand::Immediate(Expr::Integer(0xc400_4820))],
        )
        .unwrap();
        assert_eq!(be.encode_instruction(&module, &i_inst).unwrap().len(), 4);

        let i_word = insn(
            &mut module,
            0,
            ".word",
            vec![Operand::Immediate(Expr::Integer(0x1234_5678))],
        )
        .unwrap();
        let expected_word = match endian {
            Endianness::Little => vec![0x78, 0x56, 0x34, 0x12],
            Endianness::Big => vec![0x12, 0x34, 0x56, 0x78],
        };
        assert_eq!(
            be.encode_instruction(&module, &i_word).unwrap(),
            expected_word
        );
    }

    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Csky));
    let r0 = reg(&mut module, "r0", Some(0)).unwrap();
    let raw_empty = insn(&mut module, 0, "insn8", vec![]).unwrap();
    assert!(matches!(
        be.encode_instruction(&module, &raw_empty),
        Err(Error::Malformed(_))
    ));
    let raw_reg = insn(&mut module, 0, "insn8", vec![Operand::Register(r0)]).unwrap();
    assert!(matches!(
        be.encode_instruction(&module, &raw_reg),
        Err(Error::Malformed(_))
    ));

    for (mn, val) in [
        ("insn8", 256_i128),
        ("insn16", 65_536),
        ("insn32", 1_i128 << 32),
        (".word", 1_i128 << 32),
        ("insn", -1),
    ] {
        let i = insn(
            &mut module,
            0,
            mn,
            vec![Operand::Immediate(Expr::Integer(val))],
        )
        .unwrap();
        assert!(matches!(
            be.encode_instruction(&module, &i),
            Err(Error::ValueOutOfRange(_))
        ));
    }
}

#[test]
fn decode_fallbacks_and_edge_cases() {
    let be = backend();
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Csky));

    assert!(be.decode_instruction(&mut module, &[]).unwrap().is_none());

    let (d1, l1) = be
        .decode_instruction(&mut module, &[0x7f])
        .unwrap()
        .unwrap();
    assert_eq!((module.resolve(d1.mnemonic).unwrap(), l1), ("insn8", 1));

    let (d_trunc2, l_trunc2) = be
        .decode_instruction(&mut module, &[0x00, 0xc4])
        .unwrap()
        .unwrap();
    assert_eq!(
        (module.resolve(d_trunc2.mnemonic).unwrap(), l_trunc2),
        ("insn16", 2)
    );

    let (d_trunc3, l_trunc3) = be
        .decode_instruction(&mut module, &[0x00, 0xc4, 0x20])
        .unwrap()
        .unwrap();
    assert_eq!(
        (module.resolve(d_trunc3.mnemonic).unwrap(), l_trunc3),
        ("insn16", 2)
    );

    let (d_bkpt, l_bkpt) = be
        .decode_instruction(&mut module, &[0x00, 0x00])
        .unwrap()
        .unwrap();
    assert_eq!(
        (module.resolve(d_bkpt.mnemonic).unwrap(), l_bkpt),
        ("bkpt", 2)
    );
    assert_eq!(d_bkpt.opcode, 235);

    let (d_unk16, l_unk16) = be
        .decode_instruction(&mut module, &[0x01, 0x00])
        .unwrap()
        .unwrap();
    assert_eq!(
        (module.resolve(d_unk16.mnemonic).unwrap(), l_unk16),
        ("insn16", 2)
    );

    // ldr32.w with invalid shift bits 0b0000 -> word 0xd000_0800 -> LE [0x00, 0xd0, 0x00, 0x08]
    let (d_bad_shift, shift_len) = be
        .decode_instruction(&mut module, &[0x00, 0xd0, 0x00, 0x08])
        .unwrap()
        .unwrap();
    assert_eq!(
        (module.resolve(d_bad_shift.mnemonic).unwrap(), shift_len),
        ("insn32", 4)
    );

    // ins32 with lsb = 20, raw = 20 -> msb = 40 > 31 -> word 0xc400_5e94 -> LE [0x00, 0xc4, 0x94, 0x5e]
    let (d_bad_ins, ins_len) = be
        .decode_instruction(&mut module, &[0x00, 0xc4, 0x94, 0x5e])
        .unwrap()
        .unwrap();
    assert_eq!(
        (module.resolve(d_bad_ins.mnemonic).unwrap(), ins_len),
        ("insn32", 4)
    );

    let (d_unk32, l_u32) = be
        .decode_instruction(&mut module, &[0x00, 0xff, 0xaa, 0x55])
        .unwrap()
        .unwrap();
    assert_eq!(
        (module.resolve(d_unk32.mnemonic).unwrap(), l_u32),
        ("insn32", 4)
    );
}
