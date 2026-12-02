//! Integration tests for `stratum_asm_kvx` codec, tables, and `TargetBackend`.

#![expect(
    clippy::unwrap_used,
    reason = "integration tests unwrap known-valid values"
)]

use stratum_asm::{
    AsmBridge, AsmModule, Expr, Instruction, IsaFamily, MemoryOperand, ObjectLowering, Operand,
    Register, TargetBackend,
};
use stratum_asm_kvx::codec::{
    emit_words, encode_imm_alu, encode_imm_lsu, encode_imm_mau, encode_make, encode_word_disp,
    immx, parse_gpr, parse_gpr_pair, parse_gpr_quad, parse_register_operand, parse_sfr,
};
use stratum_asm_kvx::tables::{
    ELF_FLAGS_KV3_V1, ELF_FLAGS_KV3_V2, EU_ALU, EU_LSU, EU_MAU, NamedSfr, PARALLEL_BIT, Revision,
    branch_cond_name, fp_cond_name, fp_rounding_name, int_cond_name, parse_branch_cond,
    parse_fp_cond, parse_fp_rounding, parse_int_cond, sfr_name,
};
use stratum_asm_kvx::{INSTRUCTION_FORMS, KVX_FORMS, METADATA, backend};
use stratum_oir::{BinaryFormat, TargetSpec};

fn kvx_module(revision: Revision) -> AsmModule {
    let mut module = AsmModule::from_target_spec(TargetSpec::kvx());
    let mode = module.intern(revision.mode_name()).unwrap();
    module.target_mut().mode = Some(mode);
    module
}

fn reg(module: &mut AsmModule, name: &str, class: &str, index: u16) -> Operand {
    Operand::Register(Register {
        name: module.intern(name).unwrap(),
        class: Some(module.intern(class).unwrap()),
        index: Some(index),
    })
}

#[test]
fn register_and_modifier_tables_round_trip() {
    assert_eq!(parse_gpr("$r0"), Some(0));
    assert_eq!(parse_gpr("$r63"), Some(63));
    assert_eq!(parse_gpr("$sp"), Some(12));
    assert_eq!(parse_gpr("$tp"), Some(13));
    assert_eq!(parse_gpr("$fp"), Some(14));
    assert_eq!(parse_gpr("$r64"), None);

    assert_eq!(parse_gpr_pair("$r0r1"), Some(0));
    assert_eq!(parse_gpr_pair("$r62r63"), Some(62));
    assert_eq!(parse_gpr_pair("$r1r2"), None);
    assert_eq!(parse_gpr_pair("$r0r2"), None);

    assert_eq!(parse_gpr_quad("$r0r1r2r3"), Some(0));
    assert_eq!(parse_gpr_quad("$r60r61r62r63"), Some(60));
    assert_eq!(parse_gpr_quad("$r2r3r4r5"), None);

    assert_eq!(parse_sfr("$pc"), Some(0));
    assert_eq!(parse_sfr("$ps"), Some(1));
    assert_eq!(parse_sfr("$spc"), Some(128));
    assert_eq!(sfr_name(128), Some("$spc"));

    for code in 0..=12_u8 {
        let name = int_cond_name(code).unwrap();
        assert_eq!(parse_int_cond(name), Some(code));
    }
    for code in 0..=13_u8 {
        let name = branch_cond_name(code).unwrap();
        assert_eq!(parse_branch_cond(name), Some(code));
    }
    for code in 0..=7_u8 {
        let name = fp_cond_name(code).unwrap();
        assert_eq!(parse_fp_cond(name), Some(code));
    }
    for code in [0, 1, 2, 3, 4, 8, 9, 10, 11, 15] {
        let name = fp_rounding_name(code).unwrap();
        assert_eq!(parse_fp_rounding(name), Some(code));
    }
}

#[test]
fn immx_and_displacement_helpers_match_oracle_words() {
    assert_eq!(immx(EU_ALU, 0x48d, false), 0x0000_048d);
    assert_eq!(immx(EU_LSU, 0x48d, true), 0x9800_048d);
    assert_eq!(encode_word_disp(-16, 17).unwrap(), 0x1fffc);
    assert!(encode_word_disp(2, 17).is_err());

    let addd_imm = encode_imm_alu(0x6100_0001, 0x12_3456).unwrap();
    assert_eq!(addd_imm, [0xe100_1581, 0x0000_048d]);

    let ld_imm = encode_imm_lsu(0x380c_0004, 0x12_3456).unwrap();
    assert_eq!(ld_imm, [0xb80c_1584, 0x1800_048d]);

    let make16 = encode_make(0, 0x7fff).unwrap();
    assert_eq!(make16, [0x6000_7fff]);

    let make43 = encode_make(0, 0x8000).unwrap();
    assert_eq!(make43, [0xe000_0000, 0x0000_0020]);

    let make64 = encode_make(2, 0x1234_5678_9abc_def0_u64.cast_signed().into()).unwrap();
    assert_eq!(make64, [0xe008_bc00, 0x8626_af37, 0x0091_a2b3]);

    let bytes = emit_words(&[0x7f03_f000 | PARALLEL_BIT]);
    assert_eq!(bytes, [0x00, 0xf0, 0x03, 0xff]);
}

#[test]
fn encode_and_decode_round_trips_both_revisions() {
    let b = backend();
    for rev in [Revision::Kv3V1, Revision::Kv3V2] {
        let mut module = kvx_module(rev);
        // nop
        let nop = Instruction::new(0, module.intern("nop").unwrap());
        let nop_bytes = b.encode_instruction(&module, &nop).unwrap();
        assert_eq!(nop_bytes, 0x7f03_f000_u32.to_le_bytes());
        let (decoded, len) = b
            .decode_instruction(&mut module, &nop_bytes)
            .unwrap()
            .unwrap();
        assert_eq!(len, 4);
        assert_eq!(module.resolve(decoded.mnemonic).unwrap(), "nop");

        // addw reg-reg (differs between kv3-v1 and kv3-v2)
        let mut addw = Instruction::new(0, module.intern("addw").unwrap());
        addw.operands = vec![
            reg(&mut module, "$r4", "gpr", 4),
            reg(&mut module, "$r1", "gpr", 1),
            reg(&mut module, "$r2", "gpr", 2),
        ];
        let addw_bytes = b.encode_instruction(&module, &addw).unwrap();
        let expected_addw = match rev {
            Revision::Kv3V1 => 0x7111_1081_u32,
            Revision::Kv3V2 => 0x7211_1081_u32,
        };
        assert_eq!(addw_bytes, expected_addw.to_le_bytes());
        let (decoded, len) = b
            .decode_instruction(&mut module, &addw_bytes)
            .unwrap()
            .unwrap();
        assert_eq!(len, 4);
        assert_eq!(module.resolve(decoded.mnemonic).unwrap(), "addw");
        let reencoded = b.encode_instruction(&module, &decoded).unwrap();
        assert_eq!(reencoded, addw_bytes);

        // make 64-bit IMMX roundtrip
        let mut make = Instruction::new(0, module.intern("make").unwrap());
        make.operands = vec![
            reg(&mut module, "$r2", "gpr", 2),
            Operand::Immediate(Expr::Integer(0x1234_5678_9abc_def0)),
        ];
        let make_bytes = b.encode_instruction(&module, &make).unwrap();
        assert_eq!(make_bytes.len(), 12);
        let (decoded_make, len) = b
            .decode_instruction(&mut module, &make_bytes)
            .unwrap()
            .unwrap();
        assert_eq!(len, 12);
        assert_eq!(module.resolve(decoded_make.mnemonic).unwrap(), "make");
        assert_eq!(
            b.encode_instruction(&module, &decoded_make).unwrap(),
            make_bytes
        );
    }
}

#[test]
fn memory_and_pair_quad_round_trips() {
    let b = backend();
    let mut module = kvx_module(Revision::Kv3V1);

    let mut lq = Instruction::new(0, module.intern("lq").unwrap());
    let mut mem = MemoryOperand::new();
    mem.base = Some(Register {
        name: module.intern("$r1").unwrap(),
        class: Some(module.intern("gpr").unwrap()),
        index: Some(1),
    });
    mem.displacement = Some(Expr::Integer(16));
    lq.operands = vec![
        reg(&mut module, "$r4r5", "gpr_pair", 4),
        Operand::Memory(mem),
    ];
    let bytes = b.encode_instruction(&module, &lq).unwrap();
    assert_eq!(bytes, 0x3c10_0401_u32.to_le_bytes());
    let (decoded, len) = b.decode_instruction(&mut module, &bytes).unwrap().unwrap();
    assert_eq!(len, 4);
    assert_eq!(module.resolve(decoded.mnemonic).unwrap(), "lq");
    assert_eq!(b.encode_instruction(&module, &decoded).unwrap(), bytes);

    // Raw transport
    let mut raw = Instruction::new(0, module.intern("insn32").unwrap());
    raw.operands = vec![Operand::Immediate(Expr::Integer(0xdead_beef))];
    assert_eq!(
        b.encode_instruction(&module, &raw).unwrap(),
        0xdead_beef_u32.to_le_bytes()
    );

    // Truncated input returns Ok(None)
    assert!(
        b.decode_instruction(&mut module, &[0x00, 0x01])
            .unwrap()
            .is_none()
    );
    assert_eq!(KVX_FORMS.len(), 406);

    // iorw / iord / eorw / eord forms
    for (mnem, expected) in [
        ("iorw", 0x7a01_1081_u32),
        ("iord", 0x7a01_0081_u32),
        ("eorw", 0x7c01_1081_u32),
        ("eord", 0x7c01_0081_u32),
    ] {
        let mut insn = Instruction::new(0, module.intern(mnem).unwrap());
        insn.operands = vec![
            reg(&mut module, "$r0", "gpr", 0),
            reg(&mut module, "$r1", "gpr", 1),
            reg(&mut module, "$r2", "gpr", 2),
        ];
        assert_eq!(
            b.encode_instruction(&module, &insn).unwrap(),
            expected.to_le_bytes()
        );
    }
}

#[test]
fn elf_header_flags_lower_cleanly() {
    let bridge = ObjectLowering::new(backend());
    for (rev, flags) in [
        (Revision::Kv3V1, ELF_FLAGS_KV3_V1),
        (Revision::Kv3V2, ELF_FLAGS_KV3_V2),
    ] {
        let module = kvx_module(rev);
        let obj = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
        assert_eq!(obj.elf().unwrap().header_flags, flags);
    }
}

fn make_insn(
    module: &mut AsmModule,
    mnem: &str,
    build_ops: impl FnOnce(&mut AsmModule) -> Vec<Operand>,
) -> Instruction {
    let operands = build_ops(module);
    let mut insn = Instruction::new(0, module.intern(mnem).unwrap());
    insn.operands = operands;
    insn
}

fn make_mem(
    module: &mut AsmModule,
    base: Option<&str>,
    index: Option<&str>,
    disp: Option<i128>,
    scale: u8,
) -> Operand {
    let mut mem = MemoryOperand::new();
    mem.scale = scale;
    if let Some(name) = base {
        mem.base = Some(Register {
            name: module.intern(name).unwrap(),
            class: Some(module.intern("gpr").unwrap()),
            index: None,
        });
    }
    if let Some(name) = index {
        mem.index = Some(Register {
            name: module.intern(name).unwrap(),
            class: Some(module.intern("gpr").unwrap()),
            index: None,
        });
    }
    if let Some(d) = disp {
        mem.displacement = Some(Expr::Integer(d));
    }
    Operand::Memory(mem)
}

#[test]
fn backend_metadata_and_revision_helpers() {
    let b = backend();
    assert_eq!(b.family(), IsaFamily::Kvx);
    assert_eq!(b.metadata(), METADATA);
    assert_eq!(b.instruction_count(), INSTRUCTION_FORMS);

    assert_eq!(Revision::Kv3V1.elf_flags(), ELF_FLAGS_KV3_V1);
    assert_eq!(Revision::Kv3V2.elf_flags(), ELF_FLAGS_KV3_V2);
    assert_eq!(Revision::from_mode("kv3-v1"), Some(Revision::Kv3V1));
    assert_eq!(Revision::from_mode("kv3-1"), Some(Revision::Kv3V1));
    assert_eq!(Revision::from_mode("kv3-v2"), Some(Revision::Kv3V2));
    assert_eq!(Revision::from_mode("kv3-2"), Some(Revision::Kv3V2));
    assert_eq!(Revision::from_mode("unknown"), None);

    let mut plain = AsmModule::from_target_spec(TargetSpec::kvx());
    assert_eq!(Revision::from_module(&plain).unwrap(), Revision::Kv3V1);

    plain.set_elf_header_flags(ELF_FLAGS_KV3_V1);
    assert_eq!(Revision::from_module(&plain).unwrap(), Revision::Kv3V1);

    plain.set_elf_header_flags(ELF_FLAGS_KV3_V2);
    assert_eq!(Revision::from_module(&plain).unwrap(), Revision::Kv3V2);

    plain.set_elf_header_flags(0x9999);
    assert!(Revision::from_module(&plain).is_err());

    let mut bad_mode = AsmModule::from_target_spec(TargetSpec::kvx());
    bad_mode.target_mut().mode = Some(bad_mode.intern("kv4-v1").unwrap());
    assert!(Revision::from_module(&bad_mode).is_err());

    let mut matching = kvx_module(Revision::Kv3V1);
    matching.set_elf_header_flags(ELF_FLAGS_KV3_V1);
    assert_eq!(Revision::from_module(&matching).unwrap(), Revision::Kv3V1);

    let mut conflict = kvx_module(Revision::Kv3V1);
    conflict.set_elf_header_flags(ELF_FLAGS_KV3_V2);
    assert!(Revision::from_module(&conflict).is_err());
}

#[test]
fn named_sfr_and_modifier_error_paths() {
    let all_sfrs = [
        NamedSfr::Pc,
        NamedSfr::Ps,
        NamedSfr::Pcr,
        NamedSfr::Ra,
        NamedSfr::Cs,
        NamedSfr::Ls,
        NamedSfr::Le,
        NamedSfr::Lc,
        NamedSfr::Pmc,
        NamedSfr::Pm0,
        NamedSfr::Pm1,
        NamedSfr::Pm2,
        NamedSfr::Pm3,
        NamedSfr::Ile,
        NamedSfr::Ilr,
        NamedSfr::Mmc,
        NamedSfr::Tel,
        NamedSfr::Teh,
        NamedSfr::Syo,
        NamedSfr::Mo,
        NamedSfr::Ws,
        NamedSfr::Spc,
        NamedSfr::Sps,
        NamedSfr::Ea,
        NamedSfr::Ev,
        NamedSfr::Sr,
        NamedSfr::Es,
    ];
    for sfr in all_sfrs {
        assert_eq!(parse_sfr(sfr.name()), Some(sfr.code()));
        assert_eq!(sfr_name(sfr.code()), Some(sfr.name()));
    }
    assert_eq!(parse_sfr("$s0"), Some(0));
    assert_eq!(parse_sfr("$s1"), Some(1));
    assert_eq!(parse_sfr("$s2"), Some(2));
    assert_eq!(parse_sfr("$s3"), Some(3));
    assert_eq!(parse_sfr("$s5"), Some(5));
    assert_eq!(parse_sfr("$s255"), Some(255));
    assert_eq!(parse_sfr("$s256"), None);
    assert_eq!(parse_sfr("$sabc"), None);
    assert_eq!(parse_sfr("$x0"), None);
    assert_eq!(sfr_name(5), None);

    assert_eq!(parse_int_cond("bad"), None);
    assert_eq!(int_cond_name(13), None);
    assert_eq!(parse_branch_cond("bad"), None);
    assert_eq!(branch_cond_name(14), None);
    assert_eq!(parse_fp_cond("bad"), None);
    assert_eq!(fp_cond_name(8), None);
    assert_eq!(parse_fp_rounding("bad"), None);
    assert_eq!(fp_rounding_name(5), None);
}

#[test]
fn register_parsers_and_operand_validation() {
    assert_eq!(parse_gpr("$x0"), None);
    assert_eq!(parse_gpr("$r"), None);
    assert_eq!(parse_gpr("$r0a"), None);
    assert_eq!(parse_gpr("$r99999"), None);

    assert_eq!(parse_gpr_pair("$x0r1"), None);
    assert_eq!(parse_gpr_pair("$r0"), None);
    assert_eq!(parse_gpr_pair("$rr1"), None);
    assert_eq!(parse_gpr_pair("$r0r"), None);
    assert_eq!(parse_gpr_pair("$r0ar1"), None);
    assert_eq!(parse_gpr_pair("$r0r1a"), None);
    assert_eq!(parse_gpr_pair("$r99999r100000"), None);
    assert_eq!(parse_gpr_pair("$r0r99999"), None);
    assert_eq!(parse_gpr_pair("$r64r65"), None);

    assert_eq!(parse_gpr_quad("$x0r1r2r3"), None);
    assert_eq!(parse_gpr_quad("$r0r1r2"), None);
    assert_eq!(parse_gpr_quad("$r0r1r2r3r4"), None);
    assert_eq!(parse_gpr_quad("$rr1r2r3"), None);
    assert_eq!(parse_gpr_quad("$r0r1ar2r3"), None);
    assert_eq!(parse_gpr_quad("$r64r65r66r67"), None);
    assert_eq!(parse_gpr_quad("$r0r2r2r3"), None);
    assert_eq!(parse_gpr_quad("$r0r1r3r3"), None);
    assert_eq!(parse_gpr_quad("$r0r1r2r4"), None);

    let mut module = kvx_module(Revision::Kv3V1);
    let r1_plain = Register {
        name: module.intern("$r1").unwrap(),
        class: None,
        index: None,
    };
    assert_eq!(parse_register_operand(&module, &r1_plain, None).unwrap(), 1);
    assert_eq!(
        parse_register_operand(&module, &r1_plain, Some("gpr")).unwrap(),
        1
    );

    let pair_plain = Register {
        name: module.intern("$r2r3").unwrap(),
        class: None,
        index: None,
    };
    assert_eq!(
        parse_register_operand(&module, &pair_plain, None).unwrap(),
        2
    );
    assert_eq!(
        parse_register_operand(&module, &pair_plain, Some("gpr_pair")).unwrap(),
        2
    );

    let quad_plain = Register {
        name: module.intern("$r4r5r6r7").unwrap(),
        class: None,
        index: None,
    };
    assert_eq!(
        parse_register_operand(&module, &quad_plain, None).unwrap(),
        4
    );
    assert_eq!(
        parse_register_operand(&module, &quad_plain, Some("gpr_quad")).unwrap(),
        4
    );

    let sfr_plain = Register {
        name: module.intern("$pc").unwrap(),
        class: None,
        index: None,
    };
    assert_eq!(
        parse_register_operand(&module, &sfr_plain, None).unwrap(),
        0
    );
    assert_eq!(
        parse_register_operand(&module, &sfr_plain, Some("sfr")).unwrap(),
        0
    );

    let bad_reg = Register {
        name: module.intern("$bad").unwrap(),
        class: None,
        index: None,
    };
    assert!(parse_register_operand(&module, &bad_reg, None).is_err());
    assert!(parse_register_operand(&module, &r1_plain, Some("bogus")).is_err());

    let wrong_class = Register {
        name: module.intern("$r1").unwrap(),
        class: Some(module.intern("sfr").unwrap()),
        index: Some(1),
    };
    assert!(parse_register_operand(&module, &wrong_class, Some("gpr")).is_err());

    let wrong_index = Register {
        name: module.intern("$r1").unwrap(),
        class: Some(module.intern("gpr").unwrap()),
        index: Some(9),
    };
    assert!(parse_register_operand(&module, &wrong_index, Some("gpr")).is_err());
}

#[test]
fn immediate_and_displacement_helper_edge_cases() {
    assert_eq!(emit_words(&[]), Vec::<u8>::new());

    let mau_short = encode_imm_mau(0x4400_0001, 5).unwrap();
    assert_eq!(mau_short, [0x4400_0141]);

    let mau_64 = encode_imm_mau(0x4400_0001, 0x1234_5678_9abc_def0).unwrap();
    assert_eq!(mau_64.len(), 3);
    assert_eq!(
        mau_64.get(1).copied().unwrap() & 0x7800_0000,
        u32::from(EU_MAU) << 27
    );
    assert_eq!(
        mau_64.get(2).copied().unwrap() & 0x7800_0000,
        u32::from(EU_MAU) << 27
    );

    let unsigned_u64 = encode_imm_alu(0x6100_0001, i128::from(u64::MAX)).unwrap();
    assert_eq!(unsigned_u64.len(), 1);
    let high_u64 = encode_imm_alu(0x6100_0001, i128::from(1_u64 << 63)).unwrap();
    assert_eq!(high_u64.len(), 3);

    assert!(encode_imm_alu(0x6100_0001, i128::from(u64::MAX) + 1).is_err());
    assert!(encode_imm_lsu(0x380c_0004, i128::from(i64::MIN) - 1).is_err());

    assert!(encode_make(64, 0).is_err());
    assert!(encode_make(0, i128::from(u64::MAX) + 1).is_err());

    assert!(encode_word_disp(0, 0).is_err());
    assert!(encode_word_disp(0, 33).is_err());
    assert!(encode_word_disp(1 << 20, 17).is_err());
    assert_eq!(encode_word_disp(-4, 32).unwrap(), 0xffff_ffff);
}

#[test]
fn raw_transport_and_bcu_extra_round_trips() {
    let b = backend();
    let mut module = kvx_module(Revision::Kv3V1);

    for mnem in ["insn", "insn32", ".word", ".inst"] {
        let pos = make_insn(&mut module, mnem, |_| {
            vec![Operand::Immediate(Expr::Integer(0x1234_5678))]
        });
        assert_eq!(
            b.encode_instruction(&module, &pos).unwrap(),
            0x1234_5678_u32.to_le_bytes()
        );
        let neg = make_insn(&mut module, mnem, |_| {
            vec![Operand::Expression(Expr::Integer(-1))]
        });
        assert_eq!(
            b.encode_instruction(&module, &neg).unwrap(),
            0xffff_ffff_u32.to_le_bytes()
        );
    }
    let bad_cnt32 = make_insn(&mut module, "insn", |_| vec![]);
    assert!(b.encode_instruction(&module, &bad_cnt32).is_err());
    let bad_range32 = make_insn(&mut module, "insn32", |_| {
        vec![Operand::Immediate(Expr::Integer(0x1_0000_0000))]
    });
    assert!(b.encode_instruction(&module, &bad_range32).is_err());
    let bad_sym = make_insn(&mut module, "insn32", |m| {
        vec![Operand::Immediate(Expr::Symbol(m.intern("lbl").unwrap()))]
    });
    assert!(b.encode_instruction(&module, &bad_sym).is_err());
    let bad_kind = make_insn(&mut module, "insn32", |m| vec![reg(m, "$r0", "gpr", 0)]);
    assert!(b.encode_instruction(&module, &bad_kind).is_err());

    for mnem in ["insn8", ".byte"] {
        let pos = make_insn(&mut module, mnem, |_| {
            vec![Operand::Immediate(Expr::Integer(0xab))]
        });
        assert_eq!(b.encode_instruction(&module, &pos).unwrap(), [0xab]);
        let neg = make_insn(&mut module, mnem, |_| {
            vec![Operand::Immediate(Expr::Integer(-5))]
        });
        assert_eq!(b.encode_instruction(&module, &neg).unwrap(), [0xfb]);
    }
    let bad_cnt8 = make_insn(&mut module, "insn8", |_| vec![]);
    assert!(b.encode_instruction(&module, &bad_cnt8).is_err());
    let bad_range8 = make_insn(&mut module, ".byte", |_| {
        vec![Operand::Immediate(Expr::Integer(256))]
    });
    assert!(b.encode_instruction(&module, &bad_range8).is_err());

    for rev in [Revision::Kv3V1, Revision::Kv3V2] {
        let mut m = kvx_module(rev);
        for (mnem, ops) in [
            (
                "set",
                vec![reg(&mut m, "$pc", "sfr", 0), reg(&mut m, "$r1", "gpr", 1)],
            ),
            (
                "wfxl",
                vec![reg(&mut m, "$s5", "sfr", 5), reg(&mut m, "$r2", "gpr", 2)],
            ),
            (
                "wfxm",
                vec![reg(&mut m, "$ra", "sfr", 3), reg(&mut m, "$r3", "gpr", 3)],
            ),
            ("iget", vec![reg(&mut m, "$r4", "gpr", 4)]),
        ] {
            let insn = make_insn(&mut m, mnem, |_| ops);
            let bytes = b.encode_instruction(&m, &insn).unwrap();
            let (decoded, len) = b.decode_instruction(&mut m, &bytes).unwrap().unwrap();
            assert_eq!(len, 4);
            assert_eq!(m.resolve(decoded.mnemonic).unwrap(), mnem);
            assert_eq!(b.encode_instruction(&m, &decoded).unwrap(), bytes);
        }
    }
    let bad_set = make_insn(&mut module, "set", |m| vec![reg(m, "$pc", "sfr", 0)]);
    assert!(b.encode_instruction(&module, &bad_set).is_err());
}

#[test]
fn scalar_immediates_bitfields_branches_and_sfr_round_trips() {
    let b = backend();
    let mut m = kvx_module(Revision::Kv3V1);

    let cases: Vec<(&str, Vec<Operand>)> = vec![
        (
            "sllw",
            vec![
                reg(&mut m, "$r1", "gpr", 1),
                reg(&mut m, "$r2", "gpr", 2),
                Operand::Immediate(Expr::Integer(5)),
            ],
        ),
        ("scall", vec![Operand::Immediate(Expr::Integer(-12))]),
        ("immx.alu", vec![Operand::Immediate(Expr::Integer(0x1234))]),
        (
            "extfz",
            vec![
                reg(&mut m, "$r1", "gpr", 1),
                reg(&mut m, "$r2", "gpr", 2),
                Operand::Immediate(Expr::Integer(35)),
                Operand::Immediate(Expr::Integer(3)),
            ],
        ),
        (
            "cb.wnez",
            vec![
                reg(&mut m, "$r1", "gpr", 1),
                Operand::Immediate(Expr::Integer(-16)),
            ],
        ),
        ("goto", vec![Operand::Immediate(Expr::Integer(32))]),
        (
            "get",
            vec![reg(&mut m, "$r1", "gpr", 1), reg(&mut m, "$s5", "sfr", 5)],
        ),
        (
            "make",
            vec![
                reg(&mut m, "$r3", "gpr", 3),
                Operand::Immediate(Expr::Integer(-123)),
            ],
        ),
        (
            "make",
            vec![
                reg(&mut m, "$r3", "gpr", 3),
                Operand::Immediate(Expr::Integer(0x12_3456)),
            ],
        ),
        (
            "addd",
            vec![
                reg(&mut m, "$r1", "gpr", 1),
                reg(&mut m, "$r2", "gpr", 2),
                Operand::Immediate(Expr::Integer(0x12_3456)),
            ],
        ),
        (
            "addd",
            vec![
                reg(&mut m, "$r1", "gpr", 1),
                reg(&mut m, "$r2", "gpr", 2),
                Operand::Immediate(Expr::Integer(0x1234_5678_9abc_def0)),
            ],
        ),
    ];

    for (mnem, ops) in cases {
        let insn = make_insn(&mut m, mnem, |_| ops);
        let bytes = b.encode_instruction(&m, &insn).unwrap();
        let (decoded, len) = b.decode_instruction(&mut m, &bytes).unwrap().unwrap();
        assert_eq!(len, bytes.len());
        assert_eq!(m.resolve(decoded.mnemonic).unwrap(), mnem);
        assert_eq!(b.encode_instruction(&m, &decoded).unwrap(), bytes);
    }
}

#[test]
fn scalar_immediate_out_of_range_errors() {
    let b = backend();
    let mut m = kvx_module(Revision::Kv3V1);

    let bad_cases: Vec<(&str, Vec<Operand>)> = vec![
        (
            "sllw",
            vec![
                reg(&mut m, "$r1", "gpr", 1),
                reg(&mut m, "$r2", "gpr", 2),
                Operand::Immediate(Expr::Integer(-33)),
            ],
        ),
        (
            "sllw",
            vec![
                reg(&mut m, "$r1", "gpr", 1),
                reg(&mut m, "$r2", "gpr", 2),
                Operand::Immediate(Expr::Integer(64)),
            ],
        ),
        ("scall", vec![Operand::Immediate(Expr::Integer(-2049))]),
        ("scall", vec![Operand::Immediate(Expr::Integer(2048))]),
        ("immx.alu", vec![Operand::Immediate(Expr::Integer(-1))]),
        ("immx.alu", vec![Operand::Immediate(Expr::Integer(1 << 27))]),
        (
            "extfz",
            vec![
                reg(&mut m, "$r1", "gpr", 1),
                reg(&mut m, "$r2", "gpr", 2),
                Operand::Immediate(Expr::Integer(-1)),
                Operand::Immediate(Expr::Integer(0)),
            ],
        ),
        (
            "extfz",
            vec![
                reg(&mut m, "$r1", "gpr", 1),
                reg(&mut m, "$r2", "gpr", 2),
                Operand::Immediate(Expr::Integer(64)),
                Operand::Immediate(Expr::Integer(0)),
            ],
        ),
        (
            "cb.wnez",
            vec![
                reg(&mut m, "$r1", "gpr", 1),
                Operand::Immediate(Expr::Integer(i128::MAX)),
            ],
        ),
        ("goto", vec![Operand::Immediate(Expr::Integer(i128::MAX))]),
        (
            "copyw",
            vec![
                Operand::Immediate(Expr::Integer(1)),
                reg(&mut m, "$r1", "gpr", 1),
            ],
        ),
    ];
    for (mnem, ops) in bad_cases {
        let insn = make_insn(&mut m, mnem, |_| ops);
        assert!(b.encode_instruction(&m, &insn).is_err());
    }
}

#[test]
fn memory_load_store_cache_variants_and_errors() {
    let b = backend();
    let mut m = kvx_module(Revision::Kv3V1);

    let ok_cases: Vec<(&str, Vec<Operand>)> = vec![
        (
            "ld",
            vec![
                reg(&mut m, "$r2", "gpr", 2),
                make_mem(&mut m, Some("$r1"), None, None, 1),
            ],
        ),
        (
            "lo",
            vec![
                reg(&mut m, "$r4r5r6r7", "gpr_quad", 4),
                make_mem(&mut m, Some("$r1"), None, Some(32), 1),
            ],
        ),
        (
            "lbz",
            vec![
                reg(&mut m, "$r2", "gpr", 2),
                make_mem(&mut m, Some("$r1"), Some("$r3"), None, 1),
            ],
        ),
        (
            "lbz.xs",
            vec![
                reg(&mut m, "$r2", "gpr", 2),
                make_mem(&mut m, Some("$r1"), Some("$r3"), None, 1),
            ],
        ),
        (
            "sd",
            vec![
                make_mem(&mut m, Some("$r1"), None, Some(8), 1),
                reg(&mut m, "$r2", "gpr", 2),
            ],
        ),
        (
            "sd",
            vec![
                make_mem(&mut m, Some("$r1"), None, None, 1),
                reg(&mut m, "$r2", "gpr", 2),
            ],
        ),
        (
            "sq",
            vec![
                make_mem(&mut m, Some("$r1"), None, Some(16), 1),
                reg(&mut m, "$r4r5", "gpr_pair", 4),
            ],
        ),
        (
            "so",
            vec![
                make_mem(&mut m, Some("$r1"), None, Some(32), 1),
                reg(&mut m, "$r4r5r6r7", "gpr_quad", 4),
            ],
        ),
        (
            "sb",
            vec![
                make_mem(&mut m, Some("$r1"), Some("$r2"), None, 1),
                reg(&mut m, "$r3", "gpr", 3),
            ],
        ),
        (
            "sb.xs",
            vec![
                make_mem(&mut m, Some("$r1"), Some("$r2"), None, 1),
                reg(&mut m, "$r3", "gpr", 3),
            ],
        ),
        (
            "dtouchl",
            vec![make_mem(&mut m, Some("$r1"), None, Some(64), 1)],
        ),
        (
            "dtouchl",
            vec![make_mem(&mut m, Some("$r1"), None, None, 1)],
        ),
    ];
    for (mnem, ops) in ok_cases {
        let insn = make_insn(&mut m, mnem, |_| ops);
        let bytes = b.encode_instruction(&m, &insn).unwrap();
        let (decoded, len) = b.decode_instruction(&mut m, &bytes).unwrap().unwrap();
        assert_eq!(len, bytes.len());
        assert_eq!(m.resolve(decoded.mnemonic).unwrap(), mnem);
        assert_eq!(b.encode_instruction(&m, &decoded).unwrap(), bytes);
    }
}

#[test]
fn memory_operand_error_paths() {
    let b = backend();
    let mut m = kvx_module(Revision::Kv3V1);

    let err_cases: Vec<(&str, Vec<Operand>)> = vec![
        (
            "ld",
            vec![
                reg(&mut m, "$r2", "gpr", 2),
                make_mem(&mut m, Some("$r1"), None, Some(8), 2),
            ],
        ),
        (
            "ld",
            vec![
                reg(&mut m, "$r2", "gpr", 2),
                make_mem(&mut m, None, None, Some(8), 1),
            ],
        ),
        (
            "lq",
            vec![
                reg(&mut m, "$r4r5", "gpr_pair", 4),
                make_mem(&mut m, Some("$r1"), Some("$r2"), None, 1),
            ],
        ),
        (
            "lbz.xs",
            vec![
                reg(&mut m, "$r2", "gpr", 2),
                make_mem(&mut m, Some("$r1"), None, Some(4), 1),
            ],
        ),
        (
            "dtouchl",
            vec![make_mem(&mut m, Some("$r1"), Some("$r2"), None, 1)],
        ),
    ];
    for (mnem, ops) in err_cases {
        let insn = make_insn(&mut m, mnem, |_| ops);
        assert!(b.encode_instruction(&m, &insn).is_err());
    }
}

#[test]
fn fp_rounding_and_overload_paths() {
    let b = backend();
    for rev in [Revision::Kv3V1, Revision::Kv3V2] {
        let mut m = kvx_module(rev);

        let fadd_rns = make_insn(&mut m, "faddw.rn.s", |m| {
            vec![
                reg(m, "$r1", "gpr", 1),
                reg(m, "$r2", "gpr", 2),
                reg(m, "$r3", "gpr", 3),
            ]
        });
        let bytes = b.encode_instruction(&m, &fadd_rns).unwrap();
        let (decoded, len) = b.decode_instruction(&mut m, &bytes).unwrap().unwrap();
        assert_eq!(len, 4);
        assert_eq!(m.resolve(decoded.mnemonic).unwrap(), "faddw.rn.s");

        let float_rn = make_insn(&mut m, "floatw.rn", |m| {
            vec![
                reg(m, "$r1", "gpr", 1),
                reg(m, "$r2", "gpr", 2),
                Operand::Immediate(Expr::Integer(0)),
            ]
        });
        let bytes = b.encode_instruction(&m, &float_rn).unwrap();
        let (decoded, len) = b.decode_instruction(&mut m, &bytes).unwrap().unwrap();
        assert_eq!(len, 4);
        assert_eq!(m.resolve(decoded.mnemonic).unwrap(), "floatw.rn");

        assert!(
            b.decode_instruction(&mut m, &0x5c02_5000_u32.to_le_bytes())
                .unwrap()
                .is_none()
        );
        assert!(
            b.decode_instruction(&mut m, &0x7fff_8fff_u32.to_le_bytes())
                .unwrap()
                .is_none()
        );
    }

    let mut m1 = kvx_module(Revision::Kv3V1);
    let mut m2 = kvx_module(Revision::Kv3V2);

    let mut addw_op = Instruction::new(138, m1.intern("addw").unwrap());
    addw_op.operands = vec![
        reg(&mut m1, "$r1", "gpr", 1),
        reg(&mut m1, "$r2", "gpr", 2),
        Operand::Immediate(Expr::Integer(7)),
    ];
    assert_eq!(b.encode_instruction(&m1, &addw_op).unwrap().len(), 4);

    let mut fadd_op_ok = Instruction::new(184, m1.intern("faddw.rn.s").unwrap());
    fadd_op_ok.operands = vec![
        reg(&mut m1, "$r1", "gpr", 1),
        reg(&mut m1, "$r2", "gpr", 2),
        reg(&mut m1, "$r3", "gpr", 3),
    ];
    assert_eq!(b.encode_instruction(&m1, &fadd_op_ok).unwrap().len(), 4);

    let mut fadd_op_bad = Instruction::new(999, m1.intern("faddw.rn.s").unwrap());
    fadd_op_bad.operands = fadd_op_ok.operands;
    assert!(b.encode_instruction(&m1, &fadd_op_bad).is_err());

    let dzerol_v2 = make_insn(&mut m2, "dzerol", |m| {
        vec![make_mem(m, Some("$r1"), None, None, 1)]
    });
    assert!(b.encode_instruction(&m2, &dzerol_v2).is_err());

    let bad_addw = make_insn(&mut m1, "addw", |m| vec![reg(m, "$r1", "gpr", 1)]);
    assert!(b.encode_instruction(&m1, &bad_addw).is_err());
    let bad_fadd_rn = make_insn(&mut m1, "faddw.rn", |m| vec![reg(m, "$r1", "gpr", 1)]);
    assert!(b.encode_instruction(&m1, &bad_fadd_rn).is_err());
    let bad_fadd_rns = make_insn(&mut m1, "faddw.rn.s", |m| vec![reg(m, "$r1", "gpr", 1)]);
    assert!(b.encode_instruction(&m1, &bad_fadd_rns).is_err());
    let non_fp_rnd = make_insn(&mut m1, "addw.rn", |m| {
        vec![
            reg(m, "$r1", "gpr", 1),
            reg(m, "$r2", "gpr", 2),
            reg(m, "$r3", "gpr", 3),
        ]
    });
    assert!(b.encode_instruction(&m1, &non_fp_rnd).is_err());
    let unknown_mnem = make_insn(&mut m1, "totally_unknown", |_| vec![]);
    assert!(b.encode_instruction(&m1, &unknown_mnem).is_err());

    let bad_reg_idx = Operand::Register(Register {
        name: m1.intern("$r1").unwrap(),
        class: Some(m1.intern("gpr").unwrap()),
        index: Some(9),
    });
    let mal_main = make_insn(&mut m1, "addw", |m| {
        vec![
            bad_reg_idx.clone(),
            reg(m, "$r2", "gpr", 2),
            reg(m, "$r3", "gpr", 3),
        ]
    });
    assert!(b.encode_instruction(&m1, &mal_main).is_err());
    let mal_fp = make_insn(&mut m1, "faddw.rn.s", |m| {
        vec![
            bad_reg_idx,
            reg(m, "$r2", "gpr", 2),
            reg(m, "$r3", "gpr", 3),
        ]
    });
    assert!(b.encode_instruction(&m1, &mal_fp).is_err());
}

#[test]
fn wrapped32_immediate_paths() {
    let b = backend();
    let mut m1 = kvx_module(Revision::Kv3V1);
    let mut m2 = kvx_module(Revision::Kv3V2);

    let compw_u = make_insn(&mut m2, "compw.eq", |m| {
        vec![
            reg(m, "$r1", "gpr", 1),
            reg(m, "$r2", "gpr", 2),
            Operand::Immediate(Expr::Integer(0x1234_5678)),
        ]
    });
    assert_eq!(b.encode_instruction(&m2, &compw_u).unwrap().len(), 8);

    let compw_s = make_insn(&mut m1, "compw.ne", |m| {
        vec![
            reg(m, "$r1", "gpr", 1),
            reg(m, "$r2", "gpr", 2),
            Operand::Expression(Expr::Integer(-12)),
        ]
    });
    assert_eq!(b.encode_instruction(&m1, &compw_s).unwrap().len(), 8);

    let compw_bad_cnt = make_insn(&mut m1, "compw.eq", |m| {
        vec![reg(m, "$r1", "gpr", 1), reg(m, "$r2", "gpr", 2)]
    });
    assert!(b.encode_instruction(&m1, &compw_bad_cnt).is_err());

    let compw_bogus = make_insn(&mut m1, "compw.bogus", |m| {
        vec![
            reg(m, "$r1", "gpr", 1),
            reg(m, "$r2", "gpr", 2),
            Operand::Immediate(Expr::Integer(1)),
        ]
    });
    assert!(b.encode_instruction(&m1, &compw_bogus).is_err());

    let muld_v2_imm = make_insn(&mut m2, "muld", |m| {
        vec![
            reg(m, "$r1", "gpr", 1),
            reg(m, "$r2", "gpr", 2),
            Operand::Immediate(Expr::Integer(0x1234_5678)),
        ]
    });
    assert_eq!(b.encode_instruction(&m2, &muld_v2_imm).unwrap().len(), 8);

    let maddd_v2_imm = make_insn(&mut m2, "maddd", |m| {
        vec![
            reg(m, "$r1", "gpr", 1),
            reg(m, "$r2", "gpr", 2),
            Operand::Immediate(Expr::Integer(-10)),
        ]
    });
    assert_eq!(b.encode_instruction(&m2, &maddd_v2_imm).unwrap().len(), 8);

    let bad_addw_v2 = make_insn(&mut m2, "addw", |m| vec![reg(m, "$r1", "gpr", 1)]);
    assert!(b.encode_instruction(&m2, &bad_addw_v2).is_err());
    let bad_muld_v1 = make_insn(&mut m1, "muld", |m| vec![reg(m, "$r1", "gpr", 1)]);
    assert!(b.encode_instruction(&m1, &bad_muld_v1).is_err());
}

#[test]
fn decode_immx_edge_cases() {
    let b = backend();
    let mut m = kvx_module(Revision::Kv3V1);

    let nop_par = (0x7f03_f000_u32 | PARALLEL_BIT).to_le_bytes();
    let (dec, len) = b.decode_instruction(&mut m, &nop_par).unwrap().unwrap();
    assert_eq!(len, 4);
    assert_eq!(m.resolve(dec.mnemonic).unwrap(), "nop");

    let addd_par = (0x6100_0001_u32 | PARALLEL_BIT).to_le_bytes();
    let (_, len) = b.decode_instruction(&mut m, &addd_par).unwrap().unwrap();
    assert_eq!(len, 4);

    let wrong_ext0 = emit_words(&[0x6100_0001 | PARALLEL_BIT, immx(EU_LSU, 0x10, false)]);
    let (_, len) = b.decode_instruction(&mut m, &wrong_ext0).unwrap().unwrap();
    assert_eq!(len, 4);

    let missing_ext1 = emit_words(&[0x6000_0000 | PARALLEL_BIT, immx(EU_ALU, 0x10, true)]);
    let (_, len) = b
        .decode_instruction(&mut m, &missing_ext1)
        .unwrap()
        .unwrap();
    assert_eq!(len, 4);

    let wrong_ext1 = emit_words(&[
        0x6000_0000 | PARALLEL_BIT,
        immx(EU_ALU, 0x10, true),
        immx(EU_LSU, 0x20, false),
    ]);
    let (_, len) = b.decode_instruction(&mut m, &wrong_ext1).unwrap().unwrap();
    assert_eq!(len, 4);
}
