//! Integration tests (`backend`) for `stratum_asm_ia64`.

use stratum_asm::{
    AsmModule, AsmTarget, Expr, Instruction, InstructionEncoding, IsaFamily, Operand, Symbol,
    TargetBackend,
};
use stratum_asm_ia64::{INSTRUCTION_FORMS, backend};

const BUNDLE_SIZE: usize = 16;

#[expect(
    clippy::unwrap_used,
    reason = "test helper should abort only when a preceding assertion setup is invalid"
)]
fn must<T, E>(result: Result<T, E>) -> T {
    result.ok().unwrap()
}

#[expect(
    clippy::unwrap_used,
    reason = "test helper should abort only when a preceding assertion setup is invalid"
)]
fn some<T>(option: Option<T>) -> T {
    option.unwrap()
}

fn module() -> AsmModule {
    AsmModule::new(AsmTarget::new(IsaFamily::Ia64))
}

#[test]
fn metadata_reports_full_bundle_coverage() {
    let backend = backend();
    assert_eq!(backend.family(), IsaFamily::Ia64);
    assert_eq!(backend.instruction_count(), INSTRUCTION_FORMS);
}

#[test]
fn raw_bundle_decodes_and_reencodes_exact_bytes() {
    let backend = backend();
    let mut module = module();
    let bytes = [
        0x1f, 0x00, 0x80, 0xff, 0x01, 0x02, 0x03, 0x04, 0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96,
        0x87,
    ];

    let (instruction, len) = some(must(backend.decode_instruction(&mut module, &bytes)));
    assert_eq!(len, BUNDLE_SIZE);
    assert_eq!(must(module.resolve(instruction.mnemonic)), "bundle");
    assert_eq!(instruction.operands.len(), BUNDLE_SIZE);
    assert_eq!(
        must(backend.encode_instruction(&module, &instruction)),
        bytes
    );
}

#[test]
fn preserved_encoding_accepts_every_bundle_bit_pattern() {
    let backend = backend();
    let mut module = module();
    let bytes = [0xff; BUNDLE_SIZE];
    let (instruction, len) = some(must(backend.decode_instruction(&mut module, &bytes)));
    assert_eq!(len, BUNDLE_SIZE);
    assert_eq!(
        must(backend.encode_instruction(&module, &instruction)),
        bytes
    );
}

#[test]
fn raw_bundle_encodes_from_aliases_byte_operands_and_halves() {
    let backend = backend();
    let mut module = module();
    let bundle = must(module.intern("bundle"));
    let aliases = ["insn", ".bundle", ".inst"];

    for alias in aliases {
        let mnemonic = must(module.intern(alias));
        assert_eq!(
            must(backend.encode_instruction(&module, &Instruction::new(0, mnemonic))),
            [0; BUNDLE_SIZE]
        );
    }

    let instruction = Instruction::new(0, bundle);
    assert_eq!(
        must(backend.encode_instruction(&module, &instruction)),
        [0; BUNDLE_SIZE]
    );

    let mut instruction = Instruction::new(0, bundle);
    instruction.operands = (0_u8..16)
        .map(|byte| Operand::Immediate(Expr::Integer(i128::from(byte))))
        .collect();
    assert_eq!(
        must(backend.encode_instruction(&module, &instruction)),
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
    );

    let mut instruction = Instruction::new(0, bundle);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0x0123_4567_89ab_cdef)));
    assert_eq!(
        must(backend.encode_instruction(&module, &instruction)),
        [
            0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01, 0, 0, 0, 0, 0, 0, 0, 0,
        ]
    );

    let mut instruction = Instruction::new(0, bundle);
    instruction.operands = vec![
        Operand::Immediate(Expr::Integer(0x0123_4567_89ab_cdef)),
        Operand::Immediate(Expr::Integer(0xfedc_ba98_7654_3210)),
    ];
    assert_eq!(
        must(backend.encode_instruction(&module, &instruction)),
        [
            0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba,
            0xdc, 0xfe,
        ]
    );
}

#[test]
fn invalid_raw_bundle_forms_are_rejected() {
    let backend = backend();
    let mut module = module();
    let bundle = must(module.intern("bundle"));

    let mut instruction = Instruction::new(0, bundle);
    instruction.encoding = Some(InstructionEncoding {
        bytes: vec![0; 15],
        canonical: false,
    });
    assert!(backend.encode_instruction(&module, &instruction).is_err());

    let mut instruction = Instruction::new(0, bundle);
    instruction.operands = vec![Operand::Immediate(Expr::Integer(-1))];
    assert!(backend.encode_instruction(&module, &instruction).is_err());

    let mut instruction = Instruction::new(0, bundle);
    instruction.operands = vec![
        Operand::Immediate(Expr::Integer(-1)),
        Operand::Immediate(Expr::Integer(0)),
    ];
    assert!(backend.encode_instruction(&module, &instruction).is_err());

    let mut instruction = Instruction::new(0, bundle);
    instruction.operands = vec![
        Operand::Immediate(Expr::Integer(0)),
        Operand::Immediate(Expr::Integer(-1)),
    ];
    assert!(backend.encode_instruction(&module, &instruction).is_err());

    let mut instruction = Instruction::new(0, bundle);
    instruction.operands = vec![
        Operand::Immediate(Expr::Integer(0)),
        Operand::Immediate(Expr::Integer(0)),
        Operand::Immediate(Expr::Integer(0)),
    ];
    assert!(backend.encode_instruction(&module, &instruction).is_err());

    let mut instruction = Instruction::new(0, bundle);
    instruction.operands = vec![Operand::Opaque(must(module.intern("opaque")))];
    assert!(backend.encode_instruction(&module, &instruction).is_err());

    let mut instruction = Instruction::new(0, bundle);
    instruction.operands = vec![
        Operand::Immediate(Expr::Integer(0)),
        Operand::Opaque(must(module.intern("opaque"))),
    ];
    assert!(backend.encode_instruction(&module, &instruction).is_err());

    let mut instruction = Instruction::new(0, bundle);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Symbol(must(module.intern("sym")))));
    assert!(backend.encode_instruction(&module, &instruction).is_err());

    let mut instruction = Instruction::new(0, bundle);
    instruction
        .operands
        .push(Operand::Expression(Expr::Integer(0)));
    assert_eq!(
        must(backend.encode_instruction(&module, &instruction)),
        [0; BUNDLE_SIZE]
    );

    let mut instruction = Instruction::new(0, bundle);
    instruction.operands = (0_u8..16)
        .map(|byte| Operand::Immediate(Expr::Integer(i128::from(byte))))
        .collect();
    instruction.operands.clear();
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(256)));
    instruction
        .operands
        .extend((1_u8..16).map(|byte| Operand::Immediate(Expr::Integer(i128::from(byte)))));
    assert!(backend.encode_instruction(&module, &instruction).is_err());

    let mut instruction = Instruction::new(0, bundle);
    instruction
        .operands
        .push(Operand::Opaque(must(module.intern("opaque-byte"))));
    instruction
        .operands
        .extend((1_u8..16).map(|byte| Operand::Immediate(Expr::Integer(i128::from(byte)))));
    assert!(backend.encode_instruction(&module, &instruction).is_err());

    let unknown = must(module.intern("add"));
    assert!(
        backend
            .encode_instruction(&module, &Instruction::new(0, unknown))
            .is_err()
    );
    let empty_module = AsmModule::new(AsmTarget::new(IsaFamily::Ia64));
    assert!(
        backend
            .encode_instruction(&empty_module, &Instruction::new(0, Symbol::default()))
            .is_err()
    );
    assert!(must(backend.decode_instruction(&mut module, &[0; 15])).is_none());
}
