//! Exhaustive backend round-trip and negative validation tests for `stratum_asm_loongarch`.

use stratum_asm::{
    AsmModule, AsmTarget, BinaryOp, Expr, Instruction, IsaFamily, MemoryOperand, Operand, Register,
    TargetBackend,
};
use stratum_asm_loongarch::{INSTRUCTION_FORMS, INSTRUCTIONS, backend};
use stratum_oir::{Architecture, Endianness, PtrWidth, TargetSpec};

#[test]
fn all_451_static_forms_round_trip_through_decode_and_encode() {
    let b = backend();
    let mut module = AsmModule::from_target_spec(TargetSpec::loongarch64());
    assert_eq!(INSTRUCTIONS.len(), 451);
    assert_eq!(INSTRUCTION_FORMS, 454);

    for def in INSTRUCTIONS {
        assert!(b.supports_mnemonic(def.mnemonic));
        let bytes = def.little;
        assert_eq!(bytes.len(), 4);

        // Decoding def.little (note: andi $r0,$r0,0 -> nop, jirl $r0,$r0,0 -> jirl)
        // must produce a valid instruction that re-encodes to the exact same 4 bytes!
        let (decoded, consumed) = b.decode_instruction(&mut module, bytes).unwrap().unwrap();
        assert_eq!(consumed, 4);
        let reencoded = b.encode_instruction(&module, &decoded).unwrap();
        assert_eq!(
            reencoded.as_slice(),
            bytes,
            "roundtrip failed for {}",
            def.mnemonic
        );
    }
}

#[test]
fn feature_gating_and_endianness_are_enforced() {
    let b = backend();
    let mut base_only = AsmModule::new(AsmTarget::new(IsaFamily::LoongArch));
    let base_feat = base_only.intern("base").unwrap();
    base_only.target_mut().add_feature(base_feat);

    let mut vadd = Instruction::new(0, base_only.intern("vadd.b").unwrap());
    vadd.operands = vec![
        Operand::Register(Register {
            name: base_only.intern("$vr0").unwrap(),
            class: None,
            index: Some(0),
        }),
        Operand::Register(Register {
            name: base_only.intern("$vr1").unwrap(),
            class: None,
            index: Some(1),
        }),
        Operand::Register(Register {
            name: base_only.intern("$vr2").unwrap(),
            class: None,
            index: Some(2),
        }),
    ];
    assert!(b.encode_instruction(&base_only, &vadd).is_err());

    let lsx_feat = base_only.intern("lsx").unwrap();
    base_only.target_mut().add_feature(lsx_feat);
    assert_eq!(
        b.encode_instruction(&base_only, &vadd).unwrap(),
        [0x20, 0x08, 0x0a, 0x70]
    );

    let mut big = AsmModule::from_target_spec(TargetSpec::new(
        Architecture::LoongArch64,
        Endianness::Big,
        PtrWidth::W64,
    ));
    let nop = Instruction::new(0, big.intern("nop").unwrap());
    assert!(b.encode_instruction(&big, &nop).is_err());
    assert!(b.decode_instruction(&mut big, &[0, 0, 0, 0]).is_err());
}

#[test]
fn rejects_out_of_range_and_misaligned_operands() {
    let b = backend();
    let mut module = AsmModule::from_target_spec(TargetSpec::loongarch64());

    let mut bl = Instruction::new(0, module.intern("bl").unwrap());
    bl.operands = vec![Operand::Expression(Expr::Integer(2))];
    assert!(b.encode_instruction(&module, &bl).is_err());

    let mut alsl = Instruction::new(0, module.intern("alsl.w").unwrap());
    alsl.operands = vec![
        Operand::Register(Register {
            name: module.intern("$a0").unwrap(),
            class: None,
            index: None,
        }),
        Operand::Register(Register {
            name: module.intern("$a1").unwrap(),
            class: None,
            index: None,
        }),
        Operand::Register(Register {
            name: module.intern("$a2").unwrap(),
            class: None,
            index: None,
        }),
        Operand::Immediate(Expr::Integer(5)),
    ];
    assert!(b.encode_instruction(&module, &alsl).is_err());
}

#[test]
fn memory_operands_flatten_for_base_disp_and_indexed_forms() {
    let b = backend();
    let mut module = AsmModule::from_target_spec(TargetSpec::loongarch64());

    let mut ld = Instruction::new(0, module.intern("ld.d").unwrap());
    ld.operands = vec![
        Operand::Register(Register {
            name: module.intern("a0").unwrap(),
            class: None,
            index: Some(4),
        }),
        Operand::Memory(MemoryOperand {
            base: Some(Register {
                name: module.intern("sp").unwrap(),
                class: None,
                index: Some(3),
            }),
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(16)),
        }),
    ];
    assert_eq!(
        b.encode_instruction(&module, &ld).unwrap(),
        [0x64, 0x40, 0xc0, 0x28]
    );

    let mut st = Instruction::new(0, module.intern("st.d").unwrap());
    st.operands = vec![
        Operand::Register(Register {
            name: module.intern("ra").unwrap(),
            class: None,
            index: Some(1),
        }),
        Operand::Memory(MemoryOperand {
            base: Some(Register {
                name: module.intern("sp").unwrap(),
                class: None,
                index: Some(3),
            }),
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(8)),
        }),
    ];
    assert_eq!(
        b.encode_instruction(&module, &st).unwrap(),
        [0x61, 0x20, 0xc0, 0x29]
    );

    // Omitted displacement defaults to 0
    let mut vld = Instruction::new(0, module.intern("vld").unwrap());
    vld.operands = vec![
        Operand::Register(Register {
            name: module.intern("vr0").unwrap(),
            class: None,
            index: Some(0),
        }),
        Operand::Memory(MemoryOperand {
            base: Some(Register {
                name: module.intern("sp").unwrap(),
                class: None,
                index: Some(3),
            }),
            index: None,
            scale: 1,
            displacement: None,
        }),
    ];
    assert_eq!(
        b.encode_instruction(&module, &vld).unwrap(),
        [0x60, 0x00, 0x00, 0x2c]
    );

    // Indexed form
    let mut ldx = Instruction::new(0, module.intern("ldx.d").unwrap());
    ldx.operands = vec![
        Operand::Register(Register {
            name: module.intern("a0").unwrap(),
            class: None,
            index: Some(4),
        }),
        Operand::Memory(MemoryOperand {
            base: Some(Register {
                name: module.intern("sp").unwrap(),
                class: None,
                index: Some(3),
            }),
            index: Some(Register {
                name: module.intern("a1").unwrap(),
                class: None,
                index: Some(5),
            }),
            scale: 1,
            displacement: None,
        }),
    ];
    assert_eq!(
        b.encode_instruction(&module, &ldx).unwrap(),
        [0x64, 0x14, 0x0c, 0x38]
    );

    // Reject scaled memory operand on LoongArch
    let mut bad = ld;
    if let Some(Operand::Memory(mem)) = bad.operands.get_mut(1) {
        mem.scale = 4;
    }
    assert!(b.encode_instruction(&module, &bad).is_err());
}

#[test]
fn raw_transport_and_shift_expression_errors_via_public_api() {
    let b = backend();
    let mut module = AsmModule::from_target_spec(TargetSpec::loongarch64());

    let mut raw8 = Instruction::new(0, module.intern("insn8").unwrap());
    raw8.operands = vec![Operand::Immediate(Expr::Integer(0xab))];
    assert_eq!(b.encode_instruction(&module, &raw8).unwrap(), [0xab]);
    raw8.operands = vec![Operand::Immediate(Expr::Integer(256))];
    assert!(b.encode_instruction(&module, &raw8).is_err());

    let mut raw32 = Instruction::new(0, module.intern("insn32").unwrap());
    raw32.operands = vec![Operand::Immediate(Expr::Integer(0x1234_5678))];
    assert_eq!(
        b.encode_instruction(&module, &raw32).unwrap(),
        [0x78, 0x56, 0x34, 0x12]
    );
    raw32.operands = vec![Operand::Immediate(Expr::Integer(-1))];
    assert!(b.encode_instruction(&module, &raw32).is_err());

    raw32.operands = vec![Operand::Immediate(Expr::binary(
        BinaryOp::Shl,
        Expr::Integer(1),
        Expr::Integer(-1),
    ))];
    assert!(b.encode_instruction(&module, &raw32).is_err());

    raw32.operands = vec![Operand::Immediate(Expr::binary(
        BinaryOp::Shr,
        Expr::Integer(16),
        Expr::Integer(-1),
    ))];
    assert!(b.encode_instruction(&module, &raw32).is_err());
}
