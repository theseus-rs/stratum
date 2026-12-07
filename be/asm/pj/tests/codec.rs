//! Clean-room codec unit and integration test suite for `stratum_asm_pj`.

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, Error, Expr, Instruction, InstructionEncoding, IsaFamily, Operand, TargetBackend,
};
use stratum_asm_pj::{INSTRUCTION_FORMS, INSTRUCTIONS, METADATA, backend};
use stratum_oir::{Architecture, Endianness, PtrWidth, TargetSpec};

fn pj_module() -> AsmModule {
    AsmModule::from_target_spec(TargetSpec::new(
        Architecture::Pj,
        Endianness::Big,
        PtrWidth::W32,
    ))
}

fn encode_with_opcode(
    module: &mut AsmModule,
    opcode: u32,
    mnem: &str,
    operands: Vec<Operand>,
    address: u64,
) -> stratum_asm::Result<Vec<u8>> {
    let sym = module.intern(mnem)?;
    let mut insn = Instruction::new(opcode, sym);
    insn.operands = operands;
    backend().encode_instruction_at(module, &insn, address)
}

const fn imm(value: i128) -> Operand {
    Operand::Immediate(Expr::Integer(value))
}

fn imms(values: &[i128]) -> Vec<Operand> {
    values.iter().copied().map(imm).collect()
}

fn assert_raw_fallback(module: &mut AsmModule, bytes: &[u8]) {
    let expected_byte = bytes.first().copied();
    assert!(expected_byte.is_some());
    let decoded = backend().decode_instruction(module, bytes);
    assert!(matches!(decoded, Ok(Some(_))));
    if let Ok(Some((insn, used))) = decoded {
        assert_eq!(used, 1);
        assert_eq!(module.resolve(insn.mnemonic).ok(), Some("insn8"));
        assert_eq!(insn.opcode, 0x2_0101);
        assert_eq!(
            insn.operands,
            expected_byte.map_or_else(Vec::new, |b| vec![imm(i128::from(b))])
        );
        assert_eq!(
            insn.encoding,
            expected_byte.map(|b| InstructionEncoding {
                bytes: vec![b],
                canonical: false,
            })
        );
    }
}

#[test]
fn metadata_and_backend_accessors() {
    let b = backend();
    assert_eq!(b.family(), IsaFamily::Pj);
    assert_eq!(b.instruction_count(), INSTRUCTION_FORMS);
    assert_eq!(b.metadata(), METADATA);
    assert_eq!(INSTRUCTIONS.len(), INSTRUCTION_FORMS);
}

#[test]
fn encode_dispatch_errors_and_opcode_filters() {
    let mut m = pj_module();

    // Unknown mnemonic -> Unsupported("instruction encoding")
    assert!(matches!(
        encode_with_opcode(&mut m, 0, "no_such_pj_mnemonic", Vec::new(), 0),
        Err(Error::Unsupported("instruction encoding"))
    ));

    // Known mnemonic with mismatched explicit opcode -> Unsupported("instruction encoding")
    assert!(matches!(
        encode_with_opcode(&mut m, 0x9999, "nop", Vec::new(), 0),
        Err(Error::Unsupported("instruction encoding"))
    ));

    // Dual-form explicit opcode disambiguation skips ZeroPad2 (0x12) and hits ImmU8 (0x10012)
    assert_eq!(
        encode_with_opcode(&mut m, 0x1_0012, "ldc", imms(&[0x33]), 0).unwrap(),
        [0x12, 0x33]
    );

    // Zero-operand tableswitch and lookupswitch fall through to Zero1 forms
    assert_eq!(
        encode_with_opcode(&mut m, 0, "tableswitch", Vec::new(), 0).unwrap(),
        [0xaa]
    );
    assert_eq!(
        encode_with_opcode(&mut m, 0, "lookupswitch", Vec::new(), 0).unwrap(),
        [0xab]
    );

    // tableswitch / lookupswitch with operands and wrong explicit opcode
    assert!(matches!(
        encode_with_opcode(&mut m, 0x10, "tableswitch", imms(&[0, 0, 0, 0]), 0),
        Err(Error::Unsupported("instruction encoding"))
    ));
    assert!(matches!(
        encode_with_opcode(&mut m, 0x10, "lookupswitch", imms(&[0, 0]), 0),
        Err(Error::Unsupported("instruction encoding"))
    ));

    // lookupswitch with matching explicit opcode
    assert_eq!(
        encode_with_opcode(&mut m, 0xab, "lookupswitch", imms(&[12, 0]), 3).unwrap(),
        [0xab, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00]
    );

    // Recognized mnemonic failing multiple forms preserves first operand error
    assert!(matches!(
        encode_with_opcode(&mut m, 0, "wide", imms(&[0x15]), 0),
        Err(Error::Unsupported("instruction operand form"))
    ));
}

#[test]
fn encode_raw_paths_and_errors() {
    let mut m = pj_module();
    let b = backend();

    // Empty operands + pre-attached encoding bytes
    let sym_insn8 = m.intern("insn8").unwrap();
    let mut raw_1 = Instruction::new(0, sym_insn8);
    raw_1.encoding = Some(InstructionEncoding {
        bytes: vec![0x7f],
        canonical: false,
    });
    assert_eq!(b.encode_instruction(&m, &raw_1).unwrap(), [0x7f]);

    // insn8 rejects multi-byte encoding transport
    let mut raw_bad_len = Instruction::new(0, sym_insn8);
    raw_bad_len.encoding = Some(InstructionEncoding {
        bytes: vec![0x01, 0x02],
        canonical: false,
    });
    assert!(matches!(
        b.encode_instruction(&m, &raw_bad_len),
        Err(Error::Malformed("raw-byte transport width"))
    ));

    let sym_insn = m.intern("insn").unwrap();
    let mut raw_multi = Instruction::new(0, sym_insn);
    raw_multi.encoding = Some(InstructionEncoding {
        bytes: vec![0xde, 0xad],
        canonical: false,
    });
    assert_eq!(b.encode_instruction(&m, &raw_multi).unwrap(), [0xde, 0xad]);

    let mut raw_empty = Instruction::new(0, sym_insn);
    raw_empty.encoding = Some(InstructionEncoding {
        bytes: Vec::new(),
        canonical: false,
    });
    assert!(matches!(
        b.encode_instruction(&m, &raw_empty),
        Err(Error::Malformed("raw-byte transport width"))
    ));

    // Operand count errors (0 operands without encoding, and 2 operands)
    assert!(matches!(
        encode_with_opcode(&mut m, 0, "insn8", Vec::new(), 0),
        Err(Error::Malformed("raw-byte operand count"))
    ));
    assert!(matches!(
        encode_with_opcode(&mut m, 0, "insn8", imms(&[1, 2]), 0),
        Err(Error::Malformed("raw-byte operand count"))
    ));

    // insn8 / .byte valid and out of range
    assert_eq!(
        encode_with_opcode(&mut m, 0, "insn8", imms(&[0xba]), 0).unwrap(),
        [0xba]
    );
    assert_eq!(
        encode_with_opcode(&mut m, 0, ".byte", imms(&[0xfe]), 0).unwrap(),
        [0xfe]
    );
    assert!(matches!(
        encode_with_opcode(&mut m, 0, "insn8", imms(&[0x100]), 0),
        Err(Error::ValueOutOfRange("raw byte"))
    ));
    assert!(matches!(
        encode_with_opcode(&mut m, 0, ".byte", imms(&[-1]), 0),
        Err(Error::ValueOutOfRange("raw byte"))
    ));

    // insn / .inst width tiers: u8, u16, u32, and out of range
    assert_eq!(
        encode_with_opcode(&mut m, 0, "insn", imms(&[0x42]), 0).unwrap(),
        [0x42]
    );
    assert_eq!(
        encode_with_opcode(&mut m, 0, "insn", imms(&[0xff80]), 0).unwrap(),
        [0xff, 0x80]
    );
    assert_eq!(
        encode_with_opcode(&mut m, 0, ".inst", imms(&[0x0102_0304]), 0).unwrap(),
        [0x01, 0x02, 0x03, 0x04]
    );
    assert!(matches!(
        encode_with_opcode(&mut m, 0, "insn", imms(&[-1]), 0),
        Err(Error::ValueOutOfRange("raw instruction"))
    ));
    assert!(matches!(
        encode_with_opcode(&mut m, 0, ".inst", imms(&[0x1_0000_0000]), 0),
        Err(Error::ValueOutOfRange("raw instruction"))
    ));
}

#[test]
fn eval_operand_kinds_and_immediate_bounds() {
    let mut m = pj_module();
    let sym = m.intern("target_label").unwrap();

    // Operand::Expression(Expr::Integer) works identically to Operand::Immediate
    assert_eq!(
        encode_with_opcode(
            &mut m,
            0,
            "bipush",
            vec![Operand::Expression(Expr::Integer(-5))],
            0,
        )
        .unwrap(),
        [0x10, 0xfb]
    );

    // Symbolic Immediate / Expression -> Unsupported("symbolic immediate expression")
    assert!(matches!(
        encode_with_opcode(
            &mut m,
            0,
            "bipush",
            vec![Operand::Immediate(Expr::Symbol(sym))],
            0,
        ),
        Err(Error::Unsupported("symbolic immediate expression"))
    ));
    assert!(matches!(
        encode_with_opcode(
            &mut m,
            0,
            "bipush",
            vec![Operand::Expression(Expr::Symbol(sym))],
            0,
        ),
        Err(Error::Unsupported("symbolic immediate expression"))
    ));

    // Non-immediate / non-expression operand -> Unsupported("instruction operand form")
    assert!(matches!(
        encode_with_opcode(&mut m, 0, "bipush", vec![Operand::VectorLane(0)], 0),
        Err(Error::Unsupported("instruction operand form"))
    ));

    // Out-of-range checks for every integer helper
    assert!(matches!(
        encode_with_opcode(&mut m, 0, "iload", imms(&[256]), 0),
        Err(Error::ValueOutOfRange("u8 immediate"))
    ));
    assert!(matches!(
        encode_with_opcode(&mut m, 0, "bipush", imms(&[128]), 0),
        Err(Error::ValueOutOfRange("i8 immediate"))
    ));
    assert!(matches!(
        encode_with_opcode(&mut m, 0, "getstatic", imms(&[65_536]), 0),
        Err(Error::ValueOutOfRange("u16 immediate"))
    ));
    assert!(matches!(
        encode_with_opcode(&mut m, 0, "sipush", imms(&[32_768]), 0),
        Err(Error::ValueOutOfRange("i16 immediate"))
    ));
    assert!(matches!(
        encode_with_opcode(&mut m, 0, "goto_w", imms(&[i128::from(i32::MAX) + 1]), 0),
        Err(Error::ValueOutOfRange("i32 immediate"))
    ));

    // eval_u32_bits via ipush: positive, negative, negative OOB, positive OOB
    assert_eq!(
        encode_with_opcode(&mut m, 0, "ipush", imms(&[0x1234_5678]), 0).unwrap(),
        [0x11, 0x56, 0x78, 0xed, 0x12, 0x34]
    );
    assert_eq!(
        encode_with_opcode(&mut m, 0, "ipush", imms(&[-1]), 0).unwrap(),
        [0x11, 0xff, 0xff, 0xed, 0xff, 0xff]
    );
    assert!(matches!(
        encode_with_opcode(&mut m, 0, "ipush", imms(&[i128::from(i32::MIN) - 1]), 0),
        Err(Error::ValueOutOfRange("32-bit immediate"))
    ));
    assert!(matches!(
        encode_with_opcode(&mut m, 0, "ipush", imms(&[i128::from(u32::MAX) + 1]), 0),
        Err(Error::ValueOutOfRange("32-bit immediate"))
    ));
}

#[test]
fn encode_fixed_and_dual_form_kinds() {
    let mut m = pj_module();

    assert_eq!(
        encode_with_opcode(&mut m, 0, "nop", Vec::new(), 0).unwrap(),
        [0x00]
    );
    assert_eq!(
        encode_with_opcode(&mut m, 0, "load_ubyte", Vec::new(), 0).unwrap(),
        [0xff, 0x00]
    );
    assert_eq!(
        encode_with_opcode(&mut m, 0, "ldc", Vec::new(), 0).unwrap(),
        [0x12, 0x00]
    );
    assert_eq!(
        encode_with_opcode(&mut m, 0, "ldc", imms(&[0x42]), 0).unwrap(),
        [0x12, 0x42]
    );
    assert_eq!(
        encode_with_opcode(&mut m, 0, "breakpoint", Vec::new(), 0).unwrap(),
        [0xca, 0x00, 0x00]
    );
    assert_eq!(
        encode_with_opcode(&mut m, 0, "multianewarray", Vec::new(), 0).unwrap(),
        [0xc5, 0x00, 0x00, 0x00]
    );
    assert_eq!(
        encode_with_opcode(&mut m, 0, "multianewarray", imms(&[0x1234, 3]), 0).unwrap(),
        [0xc5, 0x12, 0x34, 0x03]
    );
    assert_eq!(
        encode_with_opcode(&mut m, 0, "bipush", imms(&[-1]), 0).unwrap(),
        [0x10, 0xff]
    );
    assert_eq!(
        encode_with_opcode(&mut m, 0, "iload", imms(&[7]), 0).unwrap(),
        [0x15, 0x07]
    );
    assert_eq!(
        encode_with_opcode(&mut m, 0, "sipush", imms(&[0x1234]), 0).unwrap(),
        [0x11, 0x12, 0x34]
    );
    assert_eq!(
        encode_with_opcode(&mut m, 0, "ifeq", imms(&[-8]), 0).unwrap(),
        [0x99, 0xff, 0xf8]
    );
    assert_eq!(
        encode_with_opcode(&mut m, 0, "getstatic", imms(&[0xabcd]), 0).unwrap(),
        [0xb2, 0xab, 0xcd]
    );
    assert_eq!(
        encode_with_opcode(&mut m, 0, "goto_w", imms(&[0x0102_0304]), 0).unwrap(),
        [0xc8, 0x01, 0x02, 0x03, 0x04]
    );
    assert_eq!(
        encode_with_opcode(&mut m, 0, "iinc", imms(&[2, -1]), 0).unwrap(),
        [0x84, 0x02, 0xff]
    );
}

#[test]
fn encode_invokeinterface_wide_and_arity_checks() {
    let mut m = pj_module();

    // invokeinterface: 2 ops, 3 ops (pad == 0), 3 ops (pad != 0), bad arity
    assert_eq!(
        encode_with_opcode(&mut m, 0, "invokeinterface", imms(&[0x1234, 5]), 0).unwrap(),
        [0xb9, 0x12, 0x34, 0x05, 0x00]
    );
    assert_eq!(
        encode_with_opcode(&mut m, 0, "invokeinterface", imms(&[0x1234, 5, 0]), 0).unwrap(),
        [0xb9, 0x12, 0x34, 0x05, 0x00]
    );
    assert!(matches!(
        encode_with_opcode(&mut m, 0, "invokeinterface", imms(&[0x1234, 5, 1]), 0),
        Err(Error::ValueOutOfRange("invokeinterface trailing zero byte"))
    ));
    assert!(matches!(
        encode_with_opcode(&mut m, 0, "invokeinterface", imms(&[0x1234]), 0),
        Err(Error::Unsupported("instruction operand form"))
    ));

    // wide Format 0, Format 1, Format 2, and subop validation errors
    assert_eq!(
        encode_with_opcode(&mut m, 0, "wide", Vec::new(), 0).unwrap(),
        [0xc4]
    );
    assert_eq!(
        encode_with_opcode(&mut m, 0, "wide", imms(&[0x15, 0x0123]), 0).unwrap(),
        [0xc4, 0x15, 0x01, 0x23]
    );
    assert_eq!(
        encode_with_opcode(&mut m, 0, "wide", imms(&[0x84, 0x0102, -300]), 0).unwrap(),
        [0xc4, 0x84, 0x01, 0x02, 0xfe, 0xd4]
    );
    assert!(matches!(
        encode_with_opcode(&mut m, 0x1_00c4, "wide", imms(&[0x84, 0x0123]), 0),
        Err(Error::Unsupported("wide iinc requires 3 operands"))
    ));
    assert!(matches!(
        encode_with_opcode(&mut m, 0x2_00c4, "wide", imms(&[0x15, 0x0102, 1]), 0),
        Err(Error::Unsupported("3-operand wide requires iinc subop"))
    ));

    // Arity mismatch for every single-form and dual-form kind
    for (mnem, bad_ops) in [
        ("nop", imms(&[1])),
        ("load_ubyte", imms(&[1])),
        ("breakpoint", imms(&[1])),
        ("bipush", Vec::new()),
        ("iload", Vec::new()),
        ("sipush", Vec::new()),
        ("getstatic", Vec::new()),
        ("goto_w", Vec::new()),
        ("iinc", imms(&[1])),
        ("multianewarray", imms(&[1])),
        ("ipush", Vec::new()),
    ] {
        assert!(
            matches!(
                encode_with_opcode(&mut m, 0, mnem, bad_ops, 0),
                Err(Error::Unsupported("instruction operand form"))
            ),
            "expected operand form error for {mnem}"
        );
    }
}

#[test]
fn tableswitch_encode_and_decode_all_branches() {
    let mut m = pj_module();
    let b = backend();

    // encode_tableswitch error cases
    assert!(matches!(
        encode_with_opcode(&mut m, 0, "tableswitch", imms(&[0, 1]), 0),
        Err(Error::Unsupported(
            "tableswitch requires default, low, high"
        ))
    ));
    assert!(matches!(
        encode_with_opcode(&mut m, 0, "tableswitch", imms(&[0, 5, 2]), 0),
        Err(Error::ValueOutOfRange("tableswitch low > high"))
    ));
    assert!(matches!(
        encode_with_opcode(&mut m, 0, "tableswitch", imms(&[0, 1, 3, 10]), 0),
        Err(Error::Malformed("tableswitch jump offset count mismatch"))
    ));

    // Roundtrip tableswitch across all 4 alignment residues (with trailing byte)
    for (addr, pad) in [(0_u64, 3_usize), (1, 2), (2, 1), (3, 0)] {
        let mut bytes =
            encode_with_opcode(&mut m, 0xaa, "tableswitch", imms(&[16, 1, 2, 8, 12]), addr)
                .unwrap();
        assert_eq!(bytes.len(), 1 + pad + 20);
        bytes.push(0x00);
        let (dec, used) = b
            .decode_instruction_at(&mut m, &bytes, addr)
            .unwrap()
            .unwrap();
        assert_eq!(used, 1 + pad + 20);
        assert_eq!(dec.opcode, 0xaa);
        assert_eq!(dec.operands, imms(&[16, 1, 2, 8, 12]));
    }

    // decode_tableswitch fallback cases -> 1-byte Zero1 tableswitch
    let ts_fallbacks: &[(u64, Vec<u8>)] = &[
        (0, vec![0xaa, 0x00]),
        (
            0,
            vec![
                0xaa, 0x00, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
        ),
        (0, vec![0xaa, 0x00, 0x00, 0x00, 0x00, 0x00]),
        (
            3,
            vec![0xaa, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 0],
        ),
        (
            3,
            vec![0xaa, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 8],
        ),
    ];
    for (addr, bytes) in ts_fallbacks {
        let (dec, used) = b
            .decode_instruction_at(&mut m, bytes, *addr)
            .unwrap()
            .unwrap();
        assert_eq!(used, 1);
        assert_eq!(m.resolve(dec.mnemonic).unwrap(), "tableswitch");
        assert_eq!(dec.operands, []);
    }
}

#[test]
fn lookupswitch_encode_and_decode_all_branches() {
    let mut m = pj_module();
    let b = backend();

    // encode_lookupswitch error cases
    assert!(matches!(
        encode_with_opcode(&mut m, 0, "lookupswitch", imms(&[0]), 0),
        Err(Error::Unsupported(
            "lookupswitch requires default and npairs"
        ))
    ));
    assert!(matches!(
        encode_with_opcode(&mut m, 0, "lookupswitch", imms(&[0, -1]), 0),
        Err(Error::ValueOutOfRange("lookupswitch negative npairs"))
    ));
    assert!(matches!(
        encode_with_opcode(&mut m, 0, "lookupswitch", imms(&[0, 1, 42]), 0),
        Err(Error::Malformed("lookupswitch pair operand count mismatch"))
    ));

    // Roundtrip lookupswitch at addr 0 (pad=3) and addr 3 (pad=0), npairs=0 and npairs=1
    for (addr, pad) in [(0_u64, 3_usize), (3, 0)] {
        let bytes0 = encode_with_opcode(&mut m, 0, "lookupswitch", imms(&[20, 0]), addr).unwrap();
        assert_eq!(bytes0.len(), 1 + pad + 8);
        let (dec0, used0) = b
            .decode_instruction_at(&mut m, &bytes0, addr)
            .unwrap()
            .unwrap();
        assert_eq!(used0, bytes0.len());
        assert_eq!(dec0.operands, imms(&[20, 0]));

        let mut bytes1 =
            encode_with_opcode(&mut m, 0, "lookupswitch", imms(&[20, 1, 42, 12]), addr).unwrap();
        assert_eq!(bytes1.len(), 1 + pad + 16);
        bytes1.push(0x00);
        let (dec1, used1) = b
            .decode_instruction_at(&mut m, &bytes1, addr)
            .unwrap()
            .unwrap();
        assert_eq!(used1, 1 + pad + 16);
        assert_eq!(dec1.operands, imms(&[20, 1, 42, 12]));
    }

    // decode_lookupswitch fallback cases -> 1-byte Zero1 lookupswitch
    let ls_fallbacks: &[(u64, Vec<u8>)] = &[
        (0, vec![0xab, 0x00]),
        (0, vec![0xab, 0x00, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0]),
        (0, vec![0xab, 0x00, 0x00, 0x00, 0x00]),
        (3, vec![0xab, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]),
        (
            3,
            vec![0xab, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 4],
        ),
    ];
    for (addr, bytes) in ls_fallbacks {
        let (dec, used) = b
            .decode_instruction_at(&mut m, bytes, *addr)
            .unwrap()
            .unwrap();
        assert_eq!(used, 1);
        assert_eq!(m.resolve(dec.mnemonic).unwrap(), "lookupswitch");
        assert_eq!(dec.operands, []);
    }
}

#[test]
fn decode_extended_and_wide_all_branches() {
    let mut m = pj_module();
    let b = backend();

    // Empty input -> None
    assert!(b.decode_instruction(&mut m, &[]).unwrap().is_none());

    // Extended prefix 0xff: valid, truncated, unassigned
    let (ext_dec, ext_used) = b
        .decode_instruction(&mut m, &[0xff, 0x00])
        .unwrap()
        .unwrap();
    assert_eq!(ext_used, 2);
    assert_eq!(m.resolve(ext_dec.mnemonic).unwrap(), "load_ubyte");
    assert_raw_fallback(&mut m, &[0xff]);
    assert_raw_fallback(&mut m, &[0xff, 0x08]);

    // decode_wide: Format 2, Format 1 (from 6-byte and 4-byte slices), and Zero1 fallback
    let (w2, used_w2) = b
        .decode_instruction(&mut m, &[0xc4, 0x84, 0x01, 0x02, 0xfe, 0xd4])
        .unwrap()
        .unwrap();
    assert_eq!(used_w2, 6);
    assert_eq!(w2.opcode, 0x2_00c4);
    assert_eq!(w2.operands, imms(&[0x84, 0x0102, -300]));

    for subop in [0x15_u8, 0x36, 0xa9] {
        let (w1, used_w1) = b
            .decode_instruction(&mut m, &[0xc4, subop, 0x01, 0x23, 0x00, 0x00])
            .unwrap()
            .unwrap();
        assert_eq!(used_w1, 4);
        assert_eq!(w1.opcode, 0x1_00c4);
        assert_eq!(w1.operands, imms(&[i128::from(subop), 0x0123]));
    }
    let (w1_exact, used_w1_exact) = b
        .decode_instruction(&mut m, &[0xc4, 0x15, 0x00, 0x05])
        .unwrap()
        .unwrap();
    assert_eq!(used_w1_exact, 4);
    assert_eq!(w1_exact.operands, imms(&[0x15, 5]));

    for fallback in [
        &[0xc4][..],
        &[0xc4, 0x84, 0x00, 0x00][..],
        &[0xc4, 0x00, 0x00, 0x00][..],
    ] {
        let (w0, used_w0) = b.decode_instruction(&mut m, fallback).unwrap().unwrap();
        assert_eq!(used_w0, 1);
        assert_eq!(w0.opcode, 0xc4);
        assert_eq!(w0.operands, []);
    }
}

#[test]
fn decode_dual_and_fixed_primary_all_branches() {
    let mut m = pj_module();
    let b = backend();

    // decode_dual_form: U8, U16, Branch16, MultiANewArray -> zero-pad, operandized, truncated
    let (ldc_z, n) = b
        .decode_instruction(&mut m, &[0x12, 0x00])
        .unwrap()
        .unwrap();
    assert_eq!((n, ldc_z.opcode, ldc_z.operands.len()), (2, 0x12, 0));
    let (ldc_op, n) = b
        .decode_instruction(&mut m, &[0x12, 0x42])
        .unwrap()
        .unwrap();
    assert_eq!(
        (n, ldc_op.opcode, ldc_op.operands),
        (2, 0x1_0012, imms(&[0x42]))
    );
    assert_raw_fallback(&mut m, &[0x12]);

    let (wide_ldc_zero, n) = b
        .decode_instruction(&mut m, &[0x13, 0x00, 0x00])
        .unwrap()
        .unwrap();
    assert_eq!(
        (n, wide_ldc_zero.opcode, wide_ldc_zero.operands.len()),
        (3, 0x13, 0)
    );
    let (wide_ldc_op, n) = b
        .decode_instruction(&mut m, &[0x13, 0x12, 0x34])
        .unwrap()
        .unwrap();
    assert_eq!(
        (n, wide_ldc_op.opcode, wide_ldc_op.operands),
        (3, 0x1_0013, imms(&[0x1234]))
    );
    assert_raw_fallback(&mut m, &[0x13, 0x00]);

    let (ifnull_z, n) = b
        .decode_instruction(&mut m, &[0xc6, 0x00, 0x00])
        .unwrap()
        .unwrap();
    assert_eq!((n, ifnull_z.opcode, ifnull_z.operands.len()), (3, 0xc6, 0));
    let (ifnull_op, n) = b
        .decode_instruction(&mut m, &[0xc6, 0xff, 0xfc])
        .unwrap()
        .unwrap();
    assert_eq!(
        (n, ifnull_op.opcode, ifnull_op.operands),
        (3, 0x1_00c6, imms(&[-4]))
    );
    assert_raw_fallback(&mut m, &[0xc6, 0x00]);

    let (multi_z, n) = b
        .decode_instruction(&mut m, &[0xc5, 0x00, 0x00, 0x00])
        .unwrap()
        .unwrap();
    assert_eq!((n, multi_z.opcode, multi_z.operands.len()), (4, 0xc5, 0));
    let (multi_op, n) = b
        .decode_instruction(&mut m, &[0xc5, 0x12, 0x34, 0x03])
        .unwrap()
        .unwrap();
    assert_eq!(
        (n, multi_op.opcode, multi_op.operands),
        (4, 0x1_00c5, imms(&[0x1234, 3]))
    );
    assert_raw_fallback(&mut m, &[0xc5, 0x00, 0x00]);

    // decode_fixed_primary: valid + truncated/invalid for all 9 PrimaryDecodeKind variants
    let valid_primary: &[(&[u8], &str, Vec<Operand>)] = &[
        (&[0x00], "nop", Vec::new()),
        (&[0xca, 0x00, 0x00], "breakpoint", Vec::new()),
        (&[0x10, 0xfe], "bipush", imms(&[-2])),
        (&[0x15, 0x07], "iload", imms(&[7])),
        (&[0x11, 0xff, 0xfe], "sipush", imms(&[-2])),
        (&[0x99, 0x00, 0x04], "ifeq", imms(&[4])),
        (&[0xb2, 0x12, 0x34], "getstatic", imms(&[0x1234])),
        (&[0xc8, 0x00, 0x00, 0x01, 0x00], "goto_w", imms(&[0x100])),
        (&[0x84, 0x03, 0xfb], "iinc", imms(&[3, -5])),
        (
            &[0xb9, 0x01, 0x02, 0x04, 0x00],
            "invokeinterface",
            imms(&[0x0102, 4]),
        ),
    ];
    for (bytes, mnem, expected_ops) in valid_primary {
        let (dec, used) = b.decode_instruction(&mut m, bytes).unwrap().unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(m.resolve(dec.mnemonic).unwrap(), *mnem);
        assert_eq!(&dec.operands, expected_ops);
    }

    // Truncated / non-zero pad / unassigned primary bytes -> raw byte fallback
    for raw_case in [
        &[0xba][..],
        &[0xca, 0x00][..],
        &[0xca, 0x00, 0x01][..],
        &[0x10][..],
        &[0x15][..],
        &[0x11, 0x00][..],
        &[0xb2, 0x00][..],
        &[0xc8, 0x00, 0x00, 0x00][..],
        &[0x84, 0x03][..],
        &[0xb9, 0x01, 0x02, 0x04][..],
        &[0xb9, 0x01, 0x02, 0x04, 0x01][..],
    ] {
        assert_raw_fallback(&mut m, raw_case);
    }
}
