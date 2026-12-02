//! Public API integration tests for `stratum_asm_frv`.

use stratum_asm::{
    AsmModule, AsmTarget, Expr, Instruction, IsaFamily, MemoryOperand, Operand, Register, Result,
    TargetBackend,
};
use stratum_asm_frv::{Backend, INSTRUCTION_FORMS, METADATA, backend};

fn reg(module: &mut AsmModule, name: &str) -> Result<Register> {
    Ok(Register {
        name: module.intern(name)?,
        class: None,
        index: None,
    })
}

fn reg_op(module: &mut AsmModule, name: &str) -> Result<Operand> {
    Ok(Operand::Register(reg(module, name)?))
}

const fn imm(value: i128) -> Operand {
    Operand::Immediate(Expr::Integer(value))
}

#[test]
fn backend_metadata_and_round_trip_api() {
    let be = backend();
    assert_eq!(Backend::new().family(), IsaFamily::Frv);
    assert_eq!(be.family(), IsaFamily::Frv);
    assert_eq!(be.instruction_count(), INSTRUCTION_FORMS);
    assert_eq!(be.metadata(), METADATA);

    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Frv));
    let gr1 = reg_op(&mut module, "gr1").unwrap();
    let gr2 = reg_op(&mut module, "gr2").unwrap();
    let gr3 = reg_op(&mut module, "gr3").unwrap();
    let icc0 = reg_op(&mut module, "icc0").unwrap();
    let fcc0 = reg_op(&mut module, "fcc0").unwrap();
    let cc4 = reg_op(&mut module, "cc4").unwrap();
    let mem_idx = Operand::Memory(MemoryOperand {
        base: Some(reg(&mut module, "gr1").unwrap()),
        index: Some(reg(&mut module, "gr2").unwrap()),
        scale: 1,
        displacement: None,
    });
    let mem_disp = Operand::Memory(MemoryOperand {
        base: Some(reg(&mut module, "gr1").unwrap()),
        index: None,
        scale: 1,
        displacement: Some(Expr::Integer(-8)),
    });

    let round_trip_cases: Vec<(&str, Vec<Operand>, &str)> = vec![
        ("add", vec![gr1.clone(), gr2.clone(), gr3.clone()], "add"),
        ("addi", vec![gr1.clone(), imm(-42), gr3.clone()], "addi"),
        ("setlo", vec![imm(0x1234), gr1.clone()], "setlo"),
        ("call", vec![imm(-16)], "call"),
        (
            "movgs",
            vec![gr1.clone(), reg_op(&mut module, "lr").unwrap()],
            "movgs",
        ),
        ("ld", vec![mem_idx, gr3.clone()], "ld"),
        ("ldi", vec![mem_disp, gr3.clone()], "ldi"),
        ("cadd", vec![gr1, gr2, gr3, cc4.clone(), imm(1)], "cadd"),
        ("nop", Vec::new(), "ori"),
        ("fcbeqlr", vec![fcc0.clone(), imm(1), imm(2)], "fcbeqlr"),
        ("fbeqlr", vec![fcc0, imm(2)], "fbeqlr"),
        ("bceqlr", vec![icc0.clone(), imm(1), imm(2)], "bceqlr"),
        ("beqlr", vec![icc0.clone(), imm(2)], "beqlr"),
        ("ckeq", vec![icc0, cc4], "ckeq"),
    ];

    for (mnemonic, operands, canonical) in round_trip_cases {
        let mut insn = Instruction::new(0, module.intern(mnemonic).unwrap());
        insn.operands = operands;
        let bytes = be.encode_instruction(&module, &insn).unwrap();
        let (mut decoded, consumed) = be.decode_instruction(&mut module, &bytes).unwrap().unwrap();
        assert_eq!(consumed, bytes.len());
        assert_eq!(module.resolve(decoded.mnemonic).unwrap(), canonical);
        decoded.encoding = None;
        assert_eq!(be.encode_instruction(&module, &decoded).unwrap(), bytes);
    }
}

#[test]
fn backend_error_paths_via_public_api() {
    let be = backend();
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Frv));
    let gr1 = reg_op(&mut module, "gr1").unwrap();
    let gr2 = reg_op(&mut module, "gr2").unwrap();

    let error_cases: Vec<(&str, Vec<Operand>)> = vec![
        ("add", Vec::new()),
        ("add", vec![imm(0), gr1.clone(), gr2.clone()]),
        ("addi", vec![gr1, imm(4096), gr2]),
        ("unknown_frv_op", Vec::new()),
    ];

    for (mnemonic, operands) in error_cases {
        let mut insn = Instruction::new(0, module.intern(mnemonic).unwrap());
        insn.operands = operands;
        assert!(be.encode_instruction(&module, &insn).is_err());
    }
}
