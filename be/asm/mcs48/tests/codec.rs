//! Integration tests (`codec`) for `stratum_asm_mcs48`.

use stratum_asm::{
    AsmModule, AsmTarget, Expr, Instruction, IsaFamily, MemoryOperand, Operand, Register,
    TargetBackend,
};
use stratum_asm_mcs48::{Backend, INSTRUCTION_FORMS, METADATA, backend};

#[expect(clippy::expect_used, reason = "test helper should fail loudly")]
fn must<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
    result.expect("mcs48 integration test operation should succeed")
}

#[expect(clippy::expect_used, reason = "test helper should fail loudly")]
fn some<T>(option: Option<T>) -> T {
    option.expect("mcs48 decode should produce an instruction")
}

fn reg(module: &mut AsmModule, name: &str) -> Register {
    Register {
        name: must(module.intern(name)),
        class: None,
        index: None,
    }
}

fn mem_base(module: &mut AsmModule, name: &str) -> MemoryOperand {
    let mut mem = MemoryOperand::new();
    mem.base = Some(reg(module, name));
    mem
}

fn encode_err(b: Backend, module: &AsmModule, insn: &Instruction) -> Option<String> {
    b.encode_instruction(module, insn)
        .err()
        .map(|err| format!("{err}"))
}

fn encode_at_err(
    b: Backend,
    module: &AsmModule,
    insn: &Instruction,
    address: u64,
) -> Option<String> {
    b.encode_instruction_at(module, insn, address)
        .err()
        .map(|err| format!("{err}"))
}

#[test]
fn backend_api_metadata_and_round_trip() {
    let b = backend();
    assert_eq!(b.family(), IsaFamily::Mcs48);
    assert_eq!(b.instruction_count(), INSTRUCTION_FORMS);
    assert_eq!(b.metadata(), METADATA);

    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mcs48));
    for opcode in 0_u8..=u8::MAX {
        let bytes = [opcode, 0x5a];
        let (mut insn, len) = some(must(b.decode_instruction(&mut module, &bytes)));
        assert!(matches!(len, 1 | 2));
        insn.encoding = None;
        let out = must(b.encode_instruction(&module, &insn));
        assert_eq!(bytes.get(..len), Some(out.as_slice()));
    }

    assert_eq!(must(b.decode_instruction(&mut module, &[])), None);
    let (mut raw_insn, len) = some(must(b.decode_instruction(&mut module, &[0x23])));
    assert_eq!(len, 1);
    raw_insn.encoding = None;
    assert_eq!(must(b.encode_instruction(&module, &raw_insn)), vec![0x23]);
}

#[test]
fn raw_bytes_and_jb_aliases() {
    let b = backend();
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mcs48));

    for (name, expected) in [
        ("insn8", 0x11_u8),
        ("insn", 0x22),
        (".byte", 0x33),
        (".inst", 0x44),
    ] {
        let sym = must(module.intern(name));
        let mut insn = Instruction::new(0, sym);
        insn.operands = vec![Operand::Immediate(Expr::Integer(i128::from(expected)))];
        assert_eq!(must(b.encode_instruction(&module, &insn)), vec![expected]);
    }

    let insn_sym = must(module.intern("insn"));
    let mut bad_raw_op = Instruction::new(1, insn_sym);
    bad_raw_op.operands = vec![Operand::Immediate(Expr::Integer(0x10))];
    assert_eq!(
        encode_err(b, &module, &bad_raw_op).as_deref(),
        Some("unsupported: instruction encoding")
    );

    let empty_raw = Instruction::new(0, insn_sym);
    assert_eq!(
        encode_err(b, &module, &empty_raw).as_deref(),
        Some("malformed assembly: raw-byte operand count")
    );

    let mut oob_raw = Instruction::new(0, insn_sym);
    oob_raw.operands = vec![Operand::Immediate(Expr::Integer(256))];
    assert_eq!(
        encode_err(b, &module, &oob_raw).as_deref(),
        Some("value out of range: raw byte")
    );

    let jb3 = must(module.intern("jb3"));
    let mut jb_alias = Instruction::new(100, jb3);
    jb_alias.operands = vec![Operand::Expression(Expr::Integer(0x42))];
    assert_eq!(
        must(b.encode_instruction(&module, &jb_alias)),
        vec![0x72, 0x42]
    );

    let mut jb_bad_op = Instruction::new(1, jb3);
    jb_bad_op.operands = vec![Operand::Expression(Expr::Integer(0x42))];
    assert_eq!(
        encode_err(b, &module, &jb_bad_op).as_deref(),
        Some("unsupported: instruction encoding")
    );

    let jb_no_ops = Instruction::new(0, jb3);
    assert_eq!(
        encode_err(b, &module, &jb_no_ops).as_deref(),
        Some("unsupported: instruction operand form")
    );

    let jb8 = must(module.intern("jb8"));
    let mut jb_bad_bit = Instruction::new(0, jb8);
    jb_bad_bit.operands = vec![Operand::Expression(Expr::Integer(0x42))];
    assert_eq!(
        encode_err(b, &module, &jb_bad_bit).as_deref(),
        Some("unsupported: instruction encoding")
    );
}

#[test]
fn intrapage_ranges_and_operand_forms() {
    let b = backend();
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mcs48));

    let jz = must(module.intern("jz"));
    let mut jz_insn = Instruction::new(0, jz);
    jz_insn.operands = vec![Operand::Expression(Expr::Integer(0x14d))];
    assert_eq!(
        must(b.encode_instruction_at(&module, &jz_insn, 0x100)),
        vec![0xc6, 0x4d]
    );
    assert_eq!(
        encode_at_err(b, &module, &jz_insn, 0x200).as_deref(),
        Some("value out of range: intra-page branch target")
    );
    assert_eq!(
        encode_err(b, &module, &jz_insn).as_deref(),
        Some("value out of range: intra-page branch target")
    );

    let add = must(module.intern("add"));
    let a = reg(&mut module, "a");
    let mut bad_imm = Instruction::new(0, add);
    bad_imm.operands = vec![Operand::Register(a), Operand::Immediate(Expr::Integer(256))];
    assert_eq!(
        encode_err(b, &module, &bad_imm).as_deref(),
        Some("value out of range: imm8")
    );

    let jb = must(module.intern("jb"));
    let mut bad_jb = Instruction::new(0, jb);
    bad_jb.operands = vec![
        Operand::Immediate(Expr::Integer(-1)),
        Operand::Expression(Expr::Integer(0x10)),
    ];
    assert_eq!(
        encode_err(b, &module, &bad_jb).as_deref(),
        Some("value out of range: bit selector")
    );

    let jmp = must(module.intern("jmp"));
    let mut bad_jmp = Instruction::new(0, jmp);
    bad_jmp.operands = vec![Operand::Expression(Expr::Integer(-1))];
    assert_eq!(
        encode_err(b, &module, &bad_jmp).as_deref(),
        Some("value out of range: 11-bit branch target")
    );

    let en = must(module.intern("en"));
    let i_sym = must(module.intern("i"));
    let mut en_opaque = Instruction::new(0, en);
    en_opaque.operands = vec![Operand::Opaque(i_sym)];
    assert_eq!(must(b.encode_instruction(&module, &en_opaque)), vec![0x05]);

    let inc = must(module.intern("inc"));
    let mut inc_at_r0 = Instruction::new(0, inc);
    inc_at_r0.operands = vec![Operand::Memory(mem_base(&mut module, "@r0"))];
    assert_eq!(must(b.encode_instruction(&module, &inc_at_r0)), vec![0x10]);

    let jmpp = must(module.intern("jmpp"));
    let mut jmpp_at_a = Instruction::new(0, jmpp);
    jmpp_at_a.operands = vec![Operand::Memory(mem_base(&mut module, "@a"))];
    assert_eq!(must(b.encode_instruction(&module, &jmpp_at_a)), vec![0xb3]);

    let orld = must(module.intern("orld"));
    let mut orld_p4 = Instruction::new(0, orld);
    orld_p4.operands = vec![
        Operand::Register(reg(&mut module, "p4")),
        Operand::Register(a),
    ];
    assert_eq!(must(b.encode_instruction(&module, &orld_p4)), vec![0x8c]);
}
