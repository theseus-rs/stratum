//! Integration tests exercising public Xtensa encoder and decoder paths.

use stratum_asm::{
    AsmModule, AsmSection, AsmTarget, BinaryOp, Error, Expr, Instruction, IsaFamily, Operand,
    Register, TargetBackend, UnaryOp,
};
use stratum_asm_xtensa::{Backend, METADATA, backend};
use stratum_oir::{SectionFlags, SectionKind};

fn make_module() -> AsmModule {
    AsmModule::new(AsmTarget::new(IsaFamily::Xtensa))
}

fn make_reg(
    module: &mut AsmModule,
    name: &str,
    class: Option<&str>,
    index: Option<u16>,
) -> stratum_asm::Result<Operand> {
    let name_sym = module.intern(name)?;
    let class_sym = class.map(|c| module.intern(c)).transpose()?;
    Ok(Operand::Register(Register {
        name: name_sym,
        class: class_sym,
        index,
    }))
}

fn encode(
    module: &mut AsmModule,
    opcode: u32,
    mnemonic: &str,
    operands: Vec<Operand>,
) -> stratum_asm::Result<Vec<u8>> {
    let mnem = module.intern(mnemonic)?;
    let mut insn = Instruction::new(opcode, mnem);
    insn.operands = operands;
    backend().encode_instruction(module, &insn)
}

fn imm(value: i128) -> Operand {
    Operand::Immediate(Expr::Integer(value))
}

fn expr_imm(value: i128) -> Operand {
    Operand::Expression(Expr::Integer(value))
}

fn assert_oor(res: &stratum_asm::Result<Vec<u8>>, expected: &str) {
    assert!(matches!(res, Err(Error::ValueOutOfRange(msg)) if *msg == expected));
}

fn assert_malformed(res: &stratum_asm::Result<Vec<u8>>, expected: &str) {
    assert!(matches!(res, Err(Error::Malformed(msg)) if *msg == expected));
}

fn assert_unsupported(res: &stratum_asm::Result<Vec<u8>>, expected: &str) {
    assert!(matches!(res, Err(Error::Unsupported(msg)) if *msg == expected));
}

#[test]
fn backend_metadata_and_handles() {
    let be = backend();
    assert_eq!(be, Backend::new());
    assert_eq!(be, Backend);
    assert_eq!(be.family(), IsaFamily::Xtensa);
    assert_eq!(be.metadata(), METADATA);
    assert_eq!(be.instruction_count(), METADATA.instruction_forms);
}

#[test]
fn raw_mnemonics_encode_and_errors() {
    let mut module = make_module();

    // Valid raw encodings (Immediate and Expression operands)
    assert_eq!(
        encode(&mut module, 0, "insn24", vec![imm(0x0033_2214)]).unwrap(),
        [0x14, 0x22, 0x33]
    );
    assert_eq!(
        encode(&mut module, 0, "insn24", vec![expr_imm(0x00ff_ffff)]).unwrap(),
        [0xff, 0xff, 0xff]
    );
    assert_eq!(
        encode(&mut module, 0, "insn16", vec![imm(0x221e)]).unwrap(),
        [0x1e, 0x22]
    );
    assert_eq!(
        encode(&mut module, 0, "insn8", vec![imm(0xab)]).unwrap(),
        [0xab]
    );
    assert_eq!(
        encode(&mut module, 0, ".byte", vec![imm(0x42)]).unwrap(),
        [0x42]
    );
    assert_eq!(
        encode(&mut module, 0, ".INST", vec![imm(0x7f)]).unwrap(),
        [0x7f]
    );

    // Out-of-range raw encodings
    assert_oor(&encode(&mut module, 0, "insn24", vec![imm(-1)]), "insn24");
    assert_oor(
        &encode(&mut module, 0, "insn24", vec![imm(0x0100_0000)]),
        "insn24",
    );
    assert_oor(
        &encode(&mut module, 0, "insn16", vec![imm(0x1_0000)]),
        "insn16",
    );
    assert_oor(&encode(&mut module, 0, "insn8", vec![imm(0x100)]), "insn8");

    // Malformed raw operands
    assert_malformed(
        &encode(&mut module, 0, "insn8", Vec::new()),
        "raw Xtensa instruction operand count",
    );
    let r = make_reg(&mut module, "a2", None, None).unwrap();
    assert_malformed(
        &encode(&mut module, 0, "insn8", vec![r]),
        "raw Xtensa instruction operand",
    );
}

#[test]
fn raw_decode_fallbacks() {
    let mut module = make_module();
    let be = backend();

    assert!(be.decode_instruction(&mut module, &[]).unwrap().is_none());

    let (d24, len24) = be
        .decode_instruction(&mut module, &[0x14, 0x22, 0x33])
        .unwrap()
        .unwrap();
    assert_eq!(len24, 3);
    assert_eq!(module.resolve(d24.mnemonic).unwrap(), "insn24");
    assert!(!d24.encoding.as_ref().unwrap().canonical);

    let (d16, len16) = be
        .decode_instruction(&mut module, &[0x1e, 0x22])
        .unwrap()
        .unwrap();
    assert_eq!(len16, 2);
    assert_eq!(module.resolve(d16.mnemonic).unwrap(), "insn16");

    let (d16_trunc, len16_trunc) = be
        .decode_instruction(&mut module, &[0x14, 0x22])
        .unwrap()
        .unwrap();
    assert_eq!(len16_trunc, 2);
    assert_eq!(module.resolve(d16_trunc.mnemonic).unwrap(), "insn16");

    let (d8, len8) = be
        .decode_instruction(&mut module, &[0x00])
        .unwrap()
        .unwrap();
    assert_eq!(len8, 1);
    assert_eq!(module.resolve(d8.mnemonic).unwrap(), "insn8");
}

#[test]
fn lookup_and_operand_shape_errors() {
    let mut module = make_module();

    // Unknown mnemonic and mismatched nonzero opcode
    assert_unsupported(
        &encode(&mut module, 0, "unknown_xtensa_op", Vec::new()),
        "Xtensa instruction encoding",
    );
    assert_unsupported(
        &encode(&mut module, 999, "nop", Vec::new()),
        "Xtensa instruction encoding",
    );
    assert_eq!(
        encode(&mut module, 1, "nop", Vec::new()).unwrap(),
        [0xf0, 0x20, 0x00]
    );

    // Wrong operand count
    let a2 = make_reg(&mut module, "a2", None, None).unwrap();
    let a3 = make_reg(&mut module, "a3", None, None).unwrap();
    assert_unsupported(
        &encode(&mut module, 0, "add", vec![a2.clone(), a3.clone()]),
        "Xtensa instruction operand count",
    );

    // Non-register where register is expected
    assert_unsupported(
        &encode(&mut module, 0, "mov.n", vec![imm(1), a2.clone()]),
        "Xtensa expected register operand",
    );

    // Register where immediate is expected: operand_idx != 1 and operand_idx == 1 non-SR/UR
    let a4 = make_reg(&mut module, "a4", None, None).unwrap();
    assert_unsupported(
        &encode(&mut module, 0, "addi", vec![a2.clone(), a3.clone(), a4]),
        "Xtensa expected immediate operand",
    );
    assert_unsupported(
        &encode(&mut module, 0, "movi", vec![a2.clone(), a3]),
        "Xtensa expected immediate operand",
    );

    // Immediate exceeding i32 range
    let overflow = i128::from(i32::MAX) + 1;
    assert_oor(
        &encode(&mut module, 0, "movi", vec![a2, imm(overflow)]),
        "Xtensa immediate",
    );
}

#[test]
fn register_parsing_class_and_alignment_checks() {
    let mut module = make_module();
    let be = backend();

    // Register class mismatch for Ar, Fr, Br
    let f2_fr = make_reg(&mut module, "f2", Some("fr"), Some(2)).unwrap();
    let a2_ar = make_reg(&mut module, "a2", Some("ar"), Some(2)).unwrap();
    assert_unsupported(
        &encode(&mut module, 0, "mov.n", vec![f2_fr.clone(), a2_ar.clone()]),
        "Xtensa register class",
    );
    assert_unsupported(
        &encode(&mut module, 0, "abs.s", vec![a2_ar.clone(), f2_fr]),
        "Xtensa register class",
    );
    assert_unsupported(
        &encode(&mut module, 0, "bt", vec![a2_ar.clone(), expr_imm(8)]),
        "Xtensa register class",
    );

    // Register name/index mismatch
    let bad_idx = make_reg(&mut module, "a2", Some("AR"), Some(3)).unwrap();
    assert_malformed(
        &encode(&mut module, 0, "mov.n", vec![bad_idx, a2_ar.clone()]),
        "Xtensa register name/index mismatch",
    );

    // Invalid prefixed register names: empty, wrong prefix, no digits, leading zero, non-digit, >= 16
    for bad_name in ["", "x2", "a", "a01", "ax", "a16"] {
        let bad = make_reg(&mut module, bad_name, None, None).unwrap();
        assert_unsupported(
            &encode(&mut module, 0, "mov.n", vec![bad, a2_ar.clone()]),
            "Xtensa register name",
        );
    }

    // Valid multi-digit registers across Ar, Fr, Br and sp alias
    let a10 = make_reg(&mut module, "a10", Some("ar"), Some(10)).unwrap();
    let sp = make_reg(&mut module, "SP", Some("ar"), Some(1)).unwrap();
    let mov_bytes = encode(&mut module, 0, "mov.n", vec![sp, a10]).unwrap();
    let (decoded_mov, _) = be
        .decode_instruction(&mut module, &mov_bytes)
        .unwrap()
        .unwrap();
    assert_eq!(module.resolve(decoded_mov.mnemonic).unwrap(), "mov.n");

    let f12 = make_reg(&mut module, "f12", Some("FR"), Some(12)).unwrap();
    let f15 = make_reg(&mut module, "f15", Some("FR"), Some(15)).unwrap();
    let abs_bytes = encode(&mut module, 0, "abs.s", vec![f12, f15]).unwrap();
    let (decoded_abs, _) = be
        .decode_instruction(&mut module, &abs_bytes)
        .unwrap()
        .unwrap();
    assert_eq!(module.resolve(decoded_abs.mnemonic).unwrap(), "abs.s");

    // Alignment constraints for all4 / all8
    let b0 = make_reg(&mut module, "b0", Some("BR"), Some(0)).unwrap();
    let b1 = make_reg(&mut module, "b1", Some("BR"), Some(1)).unwrap();
    let b4 = make_reg(&mut module, "b4", Some("BR"), Some(4)).unwrap();
    let b8 = make_reg(&mut module, "b8", Some("BR"), Some(8)).unwrap();
    assert_oor(
        &encode(&mut module, 0, "all4", vec![b0.clone(), b1]),
        "Xtensa register alignment",
    );
    let all4_bytes = encode(&mut module, 0, "all4", vec![b0.clone(), b4.clone()]).unwrap();
    let (decoded_all4, _) = be
        .decode_instruction(&mut module, &all4_bytes)
        .unwrap()
        .unwrap();
    assert_eq!(module.resolve(decoded_all4.mnemonic).unwrap(), "all4");

    assert_oor(
        &encode(&mut module, 0, "all8", vec![b0.clone(), b4]),
        "Xtensa register alignment",
    );
    let all8_bytes = encode(&mut module, 0, "all8", vec![b0, b8]).unwrap();
    let (decoded_all8, _) = be
        .decode_instruction(&mut module, &all8_bytes)
        .unwrap()
        .unwrap();
    assert_eq!(module.resolve(decoded_all8.mnemonic).unwrap(), "all8");
}

#[test]
fn special_and_user_register_operands() {
    let mut module = make_module();
    let a2 = make_reg(&mut module, "a2", Some("ar"), Some(2)).unwrap();

    // Special registers by name (rsr/wsr/xsr), case-insensitive, with matching/missing index
    let sar = make_reg(&mut module, "sar", None, None).unwrap();
    let special_by_name = encode(&mut module, 0, "rsr", vec![a2.clone(), sar]).unwrap();
    let special_by_imm = encode(&mut module, 0, "rsr", vec![a2.clone(), imm(3)]).unwrap();
    assert_eq!(special_by_name, special_by_imm);

    let ps_ok = make_reg(&mut module, "PS", None, Some(230)).unwrap();
    assert!(encode(&mut module, 0, "wsr", vec![a2.clone(), ps_ok]).is_ok());

    // Special register index mismatch
    let lbeg_bad = make_reg(&mut module, "lbeg", None, Some(9)).unwrap();
    assert_malformed(
        &encode(&mut module, 0, "xsr", vec![a2.clone(), lbeg_bad]),
        "Xtensa special register index mismatch",
    );

    // Unknown special register with valid explicit index (<= 255), invalid (> 255), or none
    let custom_sr_ok = make_reg(&mut module, "custom_sr", None, Some(200)).unwrap();
    assert!(encode(&mut module, 0, "rsr", vec![a2.clone(), custom_sr_ok]).is_ok());

    let custom_sr_oob = make_reg(&mut module, "custom_sr", None, Some(256)).unwrap();
    assert_unsupported(
        &encode(&mut module, 0, "rsr", vec![a2.clone(), custom_sr_oob]),
        "Xtensa special/user register name",
    );

    let unknown_sr = make_reg(&mut module, "unknown_sr", None, None).unwrap();
    assert_unsupported(
        &encode(&mut module, 0, "rsr", vec![a2.clone(), unknown_sr]),
        "Xtensa special/user register name",
    );

    // User registers (rur/wur)
    let threadptr = make_reg(&mut module, "threadptr", None, None).unwrap();
    let user_by_name = encode(&mut module, 0, "rur", vec![a2.clone(), threadptr]).unwrap();
    let user_by_imm = encode(&mut module, 0, "rur", vec![a2.clone(), imm(231)]).unwrap();
    assert_eq!(user_by_name, user_by_imm);

    let threadptr_ok = make_reg(&mut module, "THREADPTR", None, Some(231)).unwrap();
    assert!(encode(&mut module, 0, "wur", vec![a2.clone(), threadptr_ok]).is_ok());

    let threadptr_bad = make_reg(&mut module, "threadptr", None, Some(1)).unwrap();
    assert_malformed(
        &encode(&mut module, 0, "wur", vec![a2, threadptr_bad]),
        "Xtensa special register index mismatch",
    );
}

#[test]
fn unsigned_and_signed_immediate_codecs() {
    let mut module = make_module();
    let be = backend();
    let a2 = make_reg(&mut module, "a2", Some("ar"), Some(2)).unwrap();
    let a3 = make_reg(&mut module, "a3", Some("ar"), Some(3)).unwrap();

    // Unsigned bounds & alignment (l32i: 0..=1020 step 4)
    assert_oor(
        &encode(
            &mut module,
            0,
            "l32i",
            vec![a2.clone(), a3.clone(), imm(-4)],
        ),
        "Xtensa unsigned immediate",
    );
    assert_oor(
        &encode(
            &mut module,
            0,
            "l32i",
            vec![a2.clone(), a3.clone(), imm(1024)],
        ),
        "Xtensa unsigned immediate",
    );
    assert_oor(
        &encode(&mut module, 0, "l32i", vec![a2.clone(), a3.clone(), imm(3)]),
        "Xtensa immediate alignment",
    );
    let l32i_bytes = encode(
        &mut module,
        0,
        "l32i",
        vec![a2.clone(), a3.clone(), imm(12)],
    )
    .unwrap();
    let (dec_l32i, _) = be
        .decode_instruction(&mut module, &l32i_bytes)
        .unwrap()
        .unwrap();
    assert_eq!(dec_l32i.operands, vec![a2.clone(), a3.clone(), imm(12)]);

    // Signed bounds, alignment, and both positive & negative decode
    assert_oor(
        &encode(
            &mut module,
            0,
            "addmi",
            vec![a2.clone(), a3.clone(), imm(-33_024)],
        ),
        "Xtensa signed immediate",
    );
    assert_oor(
        &encode(
            &mut module,
            0,
            "addmi",
            vec![a2.clone(), a3.clone(), imm(32_768)],
        ),
        "Xtensa signed immediate",
    );
    assert_oor(
        &encode(
            &mut module,
            0,
            "addmi",
            vec![a2.clone(), a3.clone(), imm(1)],
        ),
        "Xtensa immediate alignment",
    );
    for val in [-512_i128, 512_i128] {
        let bytes = encode(
            &mut module,
            0,
            "addmi",
            vec![a2.clone(), a3.clone(), imm(val)],
        )
        .unwrap();
        let (dec, _) = be.decode_instruction(&mut module, &bytes).unwrap().unwrap();
        assert_eq!(dec.operands, vec![a2.clone(), a3.clone(), imm(val)]);
    }
}

#[test]
fn slli_addin_and_movin_codecs() {
    let mut module = make_module();
    let be = backend();
    let a2 = make_reg(&mut module, "a2", Some("ar"), Some(2)).unwrap();
    let a3 = make_reg(&mut module, "a3", Some("ar"), Some(3)).unwrap();

    // SlliShift: bounds + valid round-trip + illegal raw=0 decode fallback
    assert_oor(
        &encode(&mut module, 0, "slli", vec![a2.clone(), a3.clone(), imm(0)]),
        "slli shift amount",
    );
    assert_oor(
        &encode(
            &mut module,
            0,
            "slli",
            vec![a2.clone(), a3.clone(), imm(32)],
        ),
        "slli shift amount",
    );
    let slli_bytes = encode(&mut module, 0, "slli", vec![a2.clone(), a3.clone(), imm(7)]).unwrap();
    let (dec_slli, _) = be
        .decode_instruction(&mut module, &slli_bytes)
        .unwrap()
        .unwrap();
    assert_eq!(module.resolve(dec_slli.mnemonic).unwrap(), "slli");

    // slli word 0x0001_0000 has sa_raw = 0 -> shift = 32 (illegal), falls back to insn24
    let (bad_slli, len_slli) = be
        .decode_instruction(&mut module, &[0x00, 0x00, 0x01])
        .unwrap()
        .unwrap();
    assert_eq!(len_slli, 3);
    assert_eq!(module.resolve(bad_slli.mnemonic).unwrap(), "insn24");
    assert!(!bad_slli.encoding.as_ref().unwrap().canonical);

    // AddiN: -1, positive 1..=15, and out-of-range 0 / 16
    for val in [-1_i128, 5_i128] {
        let bytes = encode(
            &mut module,
            0,
            "addi.n",
            vec![a2.clone(), a3.clone(), imm(val)],
        )
        .unwrap();
        let (dec, _) = be.decode_instruction(&mut module, &bytes).unwrap().unwrap();
        assert_eq!(dec.operands, vec![a2.clone(), a3.clone(), imm(val)]);
    }
    assert_oor(
        &encode(
            &mut module,
            0,
            "addi.n",
            vec![a2.clone(), a3.clone(), imm(0)],
        ),
        "addi.n immediate",
    );
    assert_oor(
        &encode(&mut module, 0, "addi.n", vec![a2.clone(), a3, imm(16)]),
        "addi.n immediate",
    );

    // MoviN: negative, non-negative, and out-of-range
    for val in [-12_i128, 42_i128] {
        let bytes = encode(&mut module, 0, "movi.n", vec![a2.clone(), imm(val)]).unwrap();
        let (dec, _) = be.decode_instruction(&mut module, &bytes).unwrap().unwrap();
        assert_eq!(dec.operands, vec![a2.clone(), imm(val)]);
    }
    assert_oor(
        &encode(&mut module, 0, "movi.n", vec![a2.clone(), imm(-33)]),
        "movi.n immediate",
    );
    assert_oor(
        &encode(&mut module, 0, "movi.n", vec![a2, imm(96)]),
        "movi.n immediate",
    );
}

#[test]
fn b4const_l32r_and_extui_codecs() {
    let mut module = make_module();
    let be = backend();
    let a2 = make_reg(&mut module, "a2", Some("ar"), Some(2)).unwrap();
    let a3 = make_reg(&mut module, "a3", Some("ar"), Some(3)).unwrap();

    // B4Const and B4ConstU: valid and invalid
    let beqi_bytes = encode(
        &mut module,
        0,
        "beqi",
        vec![a2.clone(), imm(5), expr_imm(8)],
    )
    .unwrap();
    let (dec_beqi, _) = be
        .decode_instruction(&mut module, &beqi_bytes)
        .unwrap()
        .unwrap();
    assert_eq!(module.resolve(dec_beqi.mnemonic).unwrap(), "beqi");
    assert_oor(
        &encode(
            &mut module,
            0,
            "beqi",
            vec![a2.clone(), imm(9), expr_imm(8)],
        ),
        "b4const immediate",
    );

    let bltui_bytes = encode(
        &mut module,
        0,
        "bltui",
        vec![a2.clone(), imm(32_768), expr_imm(8)],
    )
    .unwrap();
    let (dec_bltui, _) = be
        .decode_instruction(&mut module, &bltui_bytes)
        .unwrap()
        .unwrap();
    assert_eq!(module.resolve(dec_bltui.mnemonic).unwrap(), "bltui");
    assert_oor(
        &encode(
            &mut module,
            0,
            "bltui",
            vec![a2.clone(), imm(1), expr_imm(8)],
        ),
        "b4constu immediate",
    );

    // L32rOffset: valid, out of range, misaligned
    let l32r_bytes = encode(&mut module, 0, "l32r", vec![a2.clone(), imm(-16)]).unwrap();
    let (dec_l32r, _) = be
        .decode_instruction(&mut module, &l32r_bytes)
        .unwrap()
        .unwrap();
    assert_eq!(module.resolve(dec_l32r.mnemonic).unwrap(), "l32r");
    assert_oor(
        &encode(&mut module, 0, "l32r", vec![a2.clone(), imm(0)]),
        "l32r offset",
    );
    assert_oor(
        &encode(&mut module, 0, "l32r", vec![a2.clone(), imm(-262_148)]),
        "l32r offset",
    );
    assert_oor(
        &encode(&mut module, 0, "l32r", vec![a2.clone(), imm(-6)]),
        "l32r offset",
    );

    // extui: valid round-trip, illegal encode, and illegal decode fallback
    let extui_bytes = encode(
        &mut module,
        0,
        "extui",
        vec![a2.clone(), a3.clone(), imm(4), imm(8)],
    )
    .unwrap();
    let (dec_extui, _) = be
        .decode_instruction(&mut module, &extui_bytes)
        .unwrap()
        .unwrap();
    assert_eq!(module.resolve(dec_extui.mnemonic).unwrap(), "extui");

    assert_oor(
        &encode(&mut module, 0, "extui", vec![a2, a3, imm(31), imm(16)]),
        "extui shift + mask exceeds 32",
    );

    // extui word 0x00f5_0f00 has shift = 31, mask = 16 -> shift + mask = 47 > 32
    let (bad_extui, len_extui) = be
        .decode_instruction(&mut module, &[0x00, 0x0f, 0xf5])
        .unwrap()
        .unwrap();
    assert_eq!(len_extui, 3);
    assert_eq!(module.resolve(bad_extui.mnemonic).unwrap(), "insn24");
    assert!(!bad_extui.encoding.as_ref().unwrap().canonical);
}

#[test]
fn expression_evaluation_unary_and_binary_ops() {
    let mut module = make_module();
    let be = backend();
    let a2 = make_reg(&mut module, "a2", Some("ar"), Some(2)).unwrap();
    let a3 = make_reg(&mut module, "a3", Some("ar"), Some(3)).unwrap();

    let assert_addi = |module: &mut AsmModule, expr: Expr, expected: i128| {
        let bytes = encode(
            module,
            0,
            "addi",
            vec![a2.clone(), a3.clone(), Operand::Immediate(expr)],
        )
        .unwrap();
        let (dec, _) = be.decode_instruction(module, &bytes).unwrap().unwrap();
        assert_eq!(dec.operands.get(2), Some(&imm(expected)));
    };

    // Unary operators
    assert_addi(&mut module, Expr::unary(UnaryOp::Neg, Expr::Integer(5)), -5);
    assert_addi(
        &mut module,
        Expr::unary(UnaryOp::BitNot, Expr::Integer(0)),
        -1,
    );
    assert_addi(
        &mut module,
        Expr::unary(UnaryOp::LogicalNot, Expr::Integer(0)),
        1,
    );
    assert_addi(
        &mut module,
        Expr::unary(UnaryOp::LogicalNot, Expr::Integer(5)),
        0,
    );

    // Arithmetic, bitwise, shift, and comparison binary operators
    let cases = [
        (BinaryOp::Add, 2, 3, 5),
        (BinaryOp::Sub, 10, 3, 7),
        (BinaryOp::Mul, 3, 4, 12),
        (BinaryOp::Div, 15, 3, 5),
        (BinaryOp::Rem, 17, 5, 2),
        (BinaryOp::BitAnd, 0x0f, 0x06, 6),
        (BinaryOp::BitOr, 0x04, 0x02, 6),
        (BinaryOp::BitXor, 0x07, 0x03, 4),
        (BinaryOp::Shl, 1, 3, 8),
        (BinaryOp::Shr, 32, 2, 8),
        (BinaryOp::Eq, 3, 3, -1),
        (BinaryOp::Eq, 3, 4, 0),
        (BinaryOp::Ne, 3, 3, 0),
        (BinaryOp::Ne, 3, 4, -1),
        (BinaryOp::Lt, 2, 3, -1),
        (BinaryOp::Lt, 3, 2, 0),
        (BinaryOp::Gt, 3, 2, -1),
        (BinaryOp::Gt, 2, 3, 0),
        (BinaryOp::Le, 2, 2, -1),
        (BinaryOp::Le, 3, 2, 0),
        (BinaryOp::Ge, 3, 3, -1),
        (BinaryOp::Ge, 2, 3, 0),
    ];
    for (op, lhs, rhs, expected) in cases {
        let expr = Expr::binary(op, Expr::Integer(lhs), Expr::Integer(rhs));
        assert_addi(&mut module, expr, expected);
    }
}

#[test]
fn expression_evaluation_overflow_and_relocatable_errors() {
    let mut module = make_module();
    let a2 = make_reg(&mut module, "a2", Some("ar"), Some(2)).unwrap();
    let a3 = make_reg(&mut module, "a3", Some("ar"), Some(3)).unwrap();

    // Overflow / invalid arithmetic errors
    let overflow_exprs = [
        Expr::unary(UnaryOp::Neg, Expr::Integer(i128::MIN)),
        Expr::binary(BinaryOp::Add, Expr::Integer(i128::MAX), Expr::Integer(1)),
        Expr::binary(BinaryOp::Sub, Expr::Integer(i128::MIN), Expr::Integer(1)),
        Expr::binary(BinaryOp::Mul, Expr::Integer(i128::MAX), Expr::Integer(2)),
        Expr::binary(BinaryOp::Div, Expr::Integer(5), Expr::Integer(0)),
        Expr::binary(BinaryOp::Rem, Expr::Integer(5), Expr::Integer(0)),
        Expr::binary(BinaryOp::Shl, Expr::Integer(1), Expr::Integer(-1)),
        Expr::binary(BinaryOp::Shl, Expr::Integer(1), Expr::Integer(128)),
        Expr::binary(BinaryOp::Shr, Expr::Integer(1), Expr::Integer(-1)),
        Expr::binary(BinaryOp::Shr, Expr::Integer(1), Expr::Integer(128)),
    ];
    for expr in overflow_exprs {
        assert_oor(
            &encode(
                &mut module,
                0,
                "addi",
                vec![a2.clone(), a3.clone(), Operand::Immediate(expr)],
            ),
            "expression",
        );
    }

    // Relocatable expressions
    let sym = module.intern("target_label").unwrap();
    let text_name = module.intern(".text").unwrap();
    let sec = module
        .add_section(AsmSection::new(
            text_name,
            SectionKind::Text,
            4,
            SectionFlags::code(),
        ))
        .unwrap();
    let reloc_exprs = [
        Expr::Symbol(sym),
        Expr::SectionOffset {
            section: sec,
            offset: 0,
        },
        Expr::reloc_modifier(sym, Expr::Integer(0)),
    ];
    for expr in reloc_exprs {
        assert_unsupported(
            &encode(
                &mut module,
                0,
                "addi",
                vec![a2.clone(), a3.clone(), Operand::Immediate(expr)],
            ),
            "relocatable expression",
        );
    }
}
