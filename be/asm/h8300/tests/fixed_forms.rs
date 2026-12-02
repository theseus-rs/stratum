//! Integration tests (`fixed_forms`) for `stratum_asm_h8300`.

use stratum_asm::{
    AsmModule, AsmTarget, Expr, Instruction, IsaFamily, MemoryOperand, Operand, Register,
    TargetBackend,
};
use stratum_asm_h8300::{Backend, INSTRUCTION_FORMS, METADATA, backend};

const FIXED_FORMS: &[(u32, &str, &[u8])] = &[
    (71, "nop", &[0x00, 0x00]),
    (72, "sleep", &[0x01, 0x80]),
    (73, "eepmov", &[0x7b, 0x5c, 0x59, 0x8f]),
    (101, "rts", &[0x54, 0x70]),
    (102, "rte", &[0x56, 0x70]),
];

#[test]
fn operand_free_forms_round_trip_with_the_complete_backend() {
    let backend = backend();
    assert_eq!(backend.family(), IsaFamily::H8300);
    assert_eq!(backend.instruction_count(), INSTRUCTION_FORMS);
    assert_eq!(INSTRUCTION_FORMS, 156);
    assert_eq!(backend.metadata(), METADATA);
    assert_eq!(Backend::default().family(), IsaFamily::H8300);

    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::H8300));

    for &(opcode, name, expected) in FIXED_FORMS {
        let mnemonic = module.intern(name).unwrap();
        let instruction = Instruction::new(opcode, mnemonic);

        assert_eq!(
            backend.encode_instruction(&module, &instruction).unwrap(),
            expected
        );

        let (decoded, used) = backend
            .decode_instruction(&mut module, expected)
            .unwrap()
            .unwrap();
        assert_eq!(used, expected.len());
        assert_eq!(decoded.opcode, opcode);
        assert_eq!(module.resolve(decoded.mnemonic).unwrap(), name);
        assert_eq!(decoded.operands, [] as [Operand; 0]);
        assert_eq!(decoded.encoding.unwrap().bytes, expected);
    }
}

fn reg(
    module: &mut AsmModule,
    name: &str,
    class: Option<&str>,
    index: Option<u16>,
) -> stratum_asm::Result<Register> {
    Ok(Register {
        name: module.intern(name)?,
        class: class.map(|label| module.intern(label)).transpose()?,
        index,
    })
}

#[test]
fn operand_forms_round_trip_and_reject_out_of_range_values() {
    let backend = backend();
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::H8300));

    let r0h = reg(&mut module, "r0h", Some("gpr8"), Some(0)).unwrap();
    let r3l = reg(&mut module, "r3l", Some("gpr8"), Some(11)).unwrap();
    let r0 = reg(&mut module, "r0", Some("gpr16"), Some(0)).unwrap();
    let r2 = reg(&mut module, "r2", Some("gpr16"), Some(2)).unwrap();
    let r5 = reg(&mut module, "r5", Some("gpr16"), Some(5)).unwrap();
    let ccr = reg(&mut module, "ccr", Some("control"), None).unwrap();

    let cases: [(u32, &str, Vec<Operand>, &[u8]); 6] = [
        (
            1,
            "mov",
            vec![
                Operand::Immediate(Expr::Integer(0x5a)),
                Operand::Register(r3l),
            ],
            &[0xfb, 0x5a],
        ),
        (
            3,
            "mov",
            vec![Operand::Register(r2), Operand::Register(r5)],
            &[0x0d, 0x25],
        ),
        (
            6,
            "mov",
            vec![
                Operand::Memory(MemoryOperand {
                    base: Some(r2),
                    index: None,
                    scale: 1,
                    displacement: Some(Expr::Integer(0x1234)),
                }),
                Operand::Register(r3l),
            ],
            &[0x6e, 0x2b, 0x12, 0x34],
        ),
        (
            7,
            "mov",
            vec![
                Operand::TargetSpecific {
                    kind: module.intern("post-increment").unwrap(),
                    fields: vec![Operand::Register(r0)],
                },
                Operand::Register(r0h),
            ],
            &[0x6c, 0x00],
        ),
        (
            68,
            "andc",
            vec![
                Operand::Immediate(Expr::Integer(0x0f)),
                Operand::Register(ccr),
            ],
            &[0x06, 0x0f],
        ),
        (
            97,
            "jmp",
            vec![Operand::TargetSpecific {
                kind: module.intern("memory-indirect").unwrap(),
                fields: vec![Operand::Expression(Expr::Integer(0x10))],
            }],
            &[0x5b, 0x10],
        ),
    ];

    for (opcode, name, operands, expected) in cases {
        let mut insn = Instruction::new(opcode, module.intern(name).unwrap());
        insn.operands = operands;
        let encoded = backend.encode_instruction(&module, &insn).unwrap();
        assert_eq!(encoded, expected);
        let (decoded, used) = backend
            .decode_instruction(&mut module, &encoded)
            .unwrap()
            .unwrap();
        assert_eq!(used, expected.len());
        assert_eq!(decoded.opcode, opcode);
        assert_eq!(
            backend.encode_instruction(&module, &decoded).unwrap(),
            expected
        );
    }

    let mut neg_imm = Instruction::new(1, module.intern("mov").unwrap());
    neg_imm.operands = vec![
        Operand::Immediate(Expr::Integer(-1)),
        Operand::Register(r0h),
    ];
    assert!(backend.encode_instruction(&module, &neg_imm).is_err());

    let mut bad_reg = Instruction::new(1, module.intern("mov").unwrap());
    bad_reg.operands = vec![
        Operand::Immediate(Expr::Integer(0)),
        Operand::Register(reg(&mut module, "bad", None, Some(256)).unwrap()),
    ];
    assert!(backend.encode_instruction(&module, &bad_reg).is_err());
}
