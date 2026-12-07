use alloc::{vec, vec::Vec};
use stratum_asm::{
    AsmModule, AsmTarget, Expr, Instruction, IsaFamily, MemoryOperand, Operand, Register,
    TargetBackend,
};

fn reg(module: &mut AsmModule, name: &str) -> Operand {
    Operand::Register(Register {
        name: module.intern(name).unwrap(),
        class: None,
        index: None,
    })
}

fn r(module: &mut AsmModule, name: &str) -> Register {
    Register {
        name: module.intern(name).unwrap(),
        class: None,
        index: None,
    }
}

fn imm(v: i128) -> Operand {
    Operand::Immediate(Expr::Integer(v))
}

fn mem(
    base: Option<Register>,
    index: Option<Register>,
    scale: u8,
    displacement: Option<Expr>,
) -> Operand {
    Operand::Memory(MemoryOperand {
        base,
        index,
        scale,
        displacement,
    })
}

fn encode_rt(backend: Backend, module: &mut AsmModule, mnem: &str, ops: Vec<Operand>) -> u32 {
    let mut insn = Instruction::new(0, module.intern(mnem).unwrap());
    insn.operands = ops;
    let bytes = backend.encode_instruction(module, &insn).unwrap();
    assert_eq!(bytes.len(), 4);
    let (mut dec, consumed) = backend.decode_instruction(module, &bytes).unwrap().unwrap();
    assert_eq!(consumed, 4);
    assert!(dec.encoding.as_ref().unwrap().canonical);
    dec.encoding = None;
    let re = backend.encode_instruction(module, &dec).unwrap();
    assert_eq!(re, bytes, "round-trip mismatch for {mnem}");
    u32::from_le_bytes([
        *bytes.first().unwrap(),
        *bytes.get(1).unwrap(),
        *bytes.get(2).unwrap(),
        *bytes.get(3).unwrap(),
    ])
}

fn decode_rt_word(backend: Backend, module: &mut AsmModule, word: u32) -> (Instruction, bool) {
    let bytes = word.to_le_bytes();
    let (mut dec, consumed) = backend.decode_instruction(module, &bytes).unwrap().unwrap();
    assert_eq!(consumed, 4);
    let canonical = dec.encoding.as_ref().unwrap().canonical;
    dec.encoding = None;
    assert_eq!(
        backend.encode_instruction(module, &dec).unwrap(),
        bytes,
        "decode->re-encode mismatch for 0x{word:08X}"
    );
    (dec, canonical)
}

#[test]
fn metadata_smoke_and_raw_fallbacks() {
    let backend = backend();
    assert_eq!(Backend::new().family(), IsaFamily::Metag);
    assert_eq!(Backend.family(), IsaFamily::Metag);
    assert_eq!(backend.instruction_count(), INSTRUCTION_FORMS);
    assert_eq!(backend.metadata(), METADATA);
    const {
        assert!(INSTRUCTION_FORMS == 272);
        assert!(!INSTRUCTIONS.is_empty());
    }

    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Metag));
    assert!(
        backend
            .decode_instruction(&mut module, &[])
            .unwrap()
            .is_none()
    );

    for def in INSTRUCTIONS {
        let mut insn = Instruction::new(0, module.intern(def.mnemonic).unwrap());
        let bytes = backend.encode_instruction(&module, &insn).unwrap();
        assert_eq!(bytes.as_slice(), def.little);
        let (mut dec, consumed) = backend
            .decode_instruction(&mut module, &bytes)
            .unwrap()
            .unwrap();
        assert_eq!(consumed, 4);
        assert_eq!(module.resolve(dec.mnemonic).unwrap(), def.mnemonic);
        dec.encoding = None;
        assert_eq!(backend.encode_instruction(&module, &dec).unwrap(), bytes);
        insn.operands.clear();
    }

    // Trailing <4 bytes decode as insn8
    for b in [0x00_u8, 0x5A, 0xFF] {
        let (mut dec, consumed) = backend
            .decode_instruction(&mut module, &[b, 0x11])
            .unwrap()
            .unwrap();
        assert_eq!(consumed, 1);
        assert_eq!(module.resolve(dec.mnemonic).unwrap(), "insn8");
        assert!(!dec.encoding.as_ref().unwrap().canonical);
        dec.encoding = None;
        assert_eq!(backend.encode_instruction(&module, &dec).unwrap(), [b]);
    }

    // Unallocated opcode space decodes as insn32
    for w in [0x9600_0000_u32, 0xA100_0000, 0xE012_3456, 0xFF00_0001] {
        let (dec, canonical) = decode_rt_word(backend, &mut module, w);
        assert!(!canonical);
        assert_eq!(module.resolve(dec.mnemonic).unwrap(), "insn32");
    }
}

#[test]
#[expect(clippy::too_many_lines, reason = "comprehensive core ALU test vectors")]
fn round_trips_core_alu_shifts_mul_cmp() {
    let backend = backend();
    let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Metag));
    let d00 = reg(&mut m, "d0.0");
    let d01 = reg(&mut m, "d0.1");
    let d02 = reg(&mut m, "d0.2");
    let d10 = reg(&mut m, "d1.0");
    let d11 = reg(&mut m, "d1.1");
    let d12 = reg(&mut m, "d1.2");
    let a00 = reg(&mut m, "a0.0");
    let a01 = reg(&mut m, "a0.1");
    let a02 = reg(&mut m, "a0.2");
    let a03 = reg(&mut m, "a0.3");
    let a10 = reg(&mut m, "a1.0");
    let a11 = reg(&mut m, "a1.1");
    let a12 = reg(&mut m, "a1.2");
    let a13 = reg(&mut m, "a1.3");
    let cpc0 = reg(&mut m, "cpc0");
    let cpc1 = reg(&mut m, "cpc1");
    let rd = reg(&mut m, "rd");

    // Spec exact encodings:
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "add",
            vec![d00.clone(), d01.clone(), imm(0x12)]
        ),
        0x0600_44A2
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "add",
            vec![a00.clone(), a01.clone(), imm(0x12)]
        ),
        0x8600_44A6
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "addeq",
            vec![d00.clone(), d01.clone(), imm(5)]
        ),
        0x0600_4142
    );

    // 3-reg same-unit & cross-unit O2R on all 4 GP units
    for mnem in [
        "add", "adds", "sub", "subs", "and", "ands", "or", "ors", "xor", "xors",
    ] {
        encode_rt(
            backend,
            &mut m,
            mnem,
            vec![d00.clone(), d01.clone(), d02.clone()],
        );
        encode_rt(
            backend,
            &mut m,
            mnem,
            vec![d00.clone(), d01.clone(), d12.clone()],
        );
        encode_rt(
            backend,
            &mut m,
            mnem,
            vec![d00.clone(), d01.clone(), a02.clone()],
        );
        encode_rt(
            backend,
            &mut m,
            mnem,
            vec![d00.clone(), d01.clone(), a12.clone()],
        );
        encode_rt(
            backend,
            &mut m,
            mnem,
            vec![d00.clone(), d01.clone(), rd.clone()],
        );
        encode_rt(
            backend,
            &mut m,
            mnem,
            vec![d10.clone(), d11.clone(), d02.clone()],
        );
    }
    // Address unit ADD/SUB with CPC0/CPC1 and cross-unit O2R
    encode_rt(backend, &mut m, "add", vec![a00.clone(), cpc0, a01.clone()]);
    encode_rt(backend, &mut m, "sub", vec![a10.clone(), cpc1, a11.clone()]);
    encode_rt(
        backend,
        &mut m,
        "add",
        vec![a00.clone(), a01.clone(), d10.clone()],
    );
    encode_rt(backend, &mut m, "sub", vec![a10.clone(), a11, d10.clone()]);
    encode_rt(
        backend,
        &mut m,
        "add",
        vec![a00.clone(), a00.clone(), imm(-16)],
    );
    encode_rt(backend, &mut m, "subt", vec![a10.clone(), a10, imm(0x2A4C)]);

    // MOV / NEG same-unit, imm16, top, negative, MOVS cross-unit, conditional
    encode_rt(backend, &mut m, "mov", vec![d00.clone(), d01.clone()]);
    encode_rt(backend, &mut m, "movs", vec![d00.clone(), d11.clone()]);
    encode_rt(backend, &mut m, "mov", vec![a00.clone(), a01.clone()]);
    encode_rt(backend, &mut m, "mov", vec![d00.clone(), imm(0x2A4C)]);
    encode_rt(backend, &mut m, "mov", vec![d00.clone(), imm(-42)]);
    encode_rt(backend, &mut m, "movt", vec![d00.clone(), imm(0xABCD)]);
    encode_rt(backend, &mut m, "neg", vec![d00.clone(), d01.clone()]);
    encode_rt(backend, &mut m, "negs", vec![d10.clone(), d01.clone()]);
    encode_rt(backend, &mut m, "neg", vec![a00.clone(), imm(10)]);
    encode_rt(backend, &mut m, "negt", vec![d00.clone(), imm(0x100)]);

    // 16-bit immediate & 2-op alias & MB/MT & Quad-mask
    encode_rt(
        backend,
        &mut m,
        "add",
        vec![d00.clone(), d00.clone(), imm(0x3B5D)],
    );
    encode_rt(backend, &mut m, "add", vec![d00.clone(), imm(-100)]);
    encode_rt(
        backend,
        &mut m,
        "addt",
        vec![d00.clone(), d00.clone(), imm(0x00FF)],
    );
    encode_rt(
        backend,
        &mut m,
        "andmb",
        vec![d00.clone(), d00.clone(), imm(0x0F0F)],
    );
    encode_rt(
        backend,
        &mut m,
        "ormt",
        vec![d10.clone(), d10.clone(), imm(0xF0F0)],
    );
    encode_rt(backend, &mut m, "xormb", vec![d00.clone(), imm(0x00AA)]);
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "andq",
            vec![d00.clone(), d01.clone(), d02.clone(), a02.clone()],
        ),
        0x2000_4440
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "orsq",
            vec![d00.clone(), d01.clone(), d02.clone(), a03],
        ),
        0x3800_44C0
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "xorq",
            vec![d10.clone(), d11.clone(), d12.clone(), a12.clone()],
        ),
        0x4100_4440
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "andsq",
            vec![d10.clone(), d11.clone(), d12.clone(), a13],
        ),
        0x2900_44C0
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "orq",
            vec![d00.clone(), d01.clone(), imm(0x42), a02.clone()],
        ),
        0x3600_50A3
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "xorsq",
            vec![a00.clone(), d11.clone(), imm(0xFF), a12],
        ),
        0x4F00_7FE7
    );

    // Conditional 3-reg & cross-unit dest
    encode_rt(
        backend,
        &mut m,
        "addne",
        vec![a00.clone(), d01.clone(), d02.clone()],
    );
    encode_rt(backend, &mut m, "subge", vec![d00.clone(), a01, a02]);
    encode_rt(
        backend,
        &mut m,
        "add",
        vec![a00.clone(), d01.clone(), d02.clone()],
    );
    encode_rt(backend, &mut m, "add", vec![a00, d01.clone(), imm(9)]);

    // Shifts (reg, cross-reg, imm5, conditional)
    for mnem in [
        "lsl", "lsls", "lsr", "lsrs", "asr", "asrs", "lslgt", "asrle", "asl",
    ] {
        encode_rt(
            backend,
            &mut m,
            mnem,
            vec![d00.clone(), d01.clone(), d02.clone()],
        );
        encode_rt(
            backend,
            &mut m,
            mnem,
            vec![d00.clone(), d01.clone(), imm(7)],
        );
    }

    // Multiply (reg, cond, imm16, top, negative)
    for mnem in ["mulw", "mulws", "muld", "mulds", "mul", "mulwlt"] {
        encode_rt(
            backend,
            &mut m,
            mnem,
            vec![d00.clone(), d01.clone(), d02.clone()],
        );
    }
    encode_rt(
        backend,
        &mut m,
        "mulw",
        vec![d00.clone(), d00.clone(), imm(123)],
    );
    encode_rt(backend, &mut m, "mulwt", vec![d00.clone(), imm(0x55)]);
    encode_rt(
        backend,
        &mut m,
        "muld",
        vec![d10.clone(), d10.clone(), imm(-7)],
    );
    encode_rt(
        backend,
        &mut m,
        "muldt",
        vec![d10.clone(), d10.clone(), imm(0x44)],
    );

    // CMP / TST & Group 7 specials
    for mnem in ["cmp", "tst", "cmpeq", "tstnz"] {
        encode_rt(backend, &mut m, mnem, vec![d01.clone(), d02.clone()]);
        encode_rt(backend, &mut m, mnem, vec![d01.clone(), imm(20)]);
    }
    encode_rt(backend, &mut m, "cmp", vec![d01.clone(), imm(-5)]);
    encode_rt(backend, &mut m, "cmpt", vec![d01.clone(), imm(0x100)]);
    encode_rt(backend, &mut m, "cmpmb", vec![d01.clone(), imm(0xFF)]);
    encode_rt(backend, &mut m, "tstmt", vec![d11.clone(), imm(0xAA)]);
    for mnem in ["ffb", "norm", "abs"] {
        encode_rt(backend, &mut m, mnem, vec![d00.clone(), d01.clone()]);
    }
    for mnem in ["min", "max", "nmin"] {
        encode_rt(
            backend,
            &mut m,
            mnem,
            vec![d10.clone(), d11.clone(), d12.clone()],
        );
    }
}

#[test]
fn round_trips_control_and_cross_unit_ops() {
    let backend = backend();
    let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Metag));
    let d00 = reg(&mut m, "d0.0");
    let d01 = reg(&mut m, "d0.1");
    let d10 = reg(&mut m, "d1.0");
    let d11 = reg(&mut m, "d1.1");
    let d14 = reg(&mut m, "d1.4");
    let a00 = reg(&mut m, "a0.0");
    let a01 = reg(&mut m, "a0.1");
    let a03 = reg(&mut m, "a0.3");
    let a12 = reg(&mut m, "a1.2");
    let a14 = reg(&mut m, "a1.4");
    let a00_r = r(&mut m, "a0.0");
    let txenable = reg(&mut m, "txenable");
    let txstat = reg(&mut m, "txstat");
    let gtexec = reg(&mut m, "gtexec");

    encode_rt(backend, &mut m, "b", vec![imm(16)]);
    encode_rt(backend, &mut m, "beq", vec![imm(-12)]);
    encode_rt(backend, &mut m, "bnz", vec![imm(64)]);
    encode_rt(backend, &mut m, "br", vec![imm(8)]);
    encode_rt(backend, &mut m, "callr", vec![d14, imm(-20)]);
    encode_rt(backend, &mut m, "jump", vec![a01, imm(-4)]);
    encode_rt(backend, &mut m, "call", vec![a12, imm(0x100)]);
    encode_rt(backend, &mut m, "switch", vec![imm(0x12_3456)]);

    encode_rt(backend, &mut m, "mov", vec![d00.clone(), d10.clone()]);
    encode_rt(backend, &mut m, "mov", vec![txenable, d00.clone()]);
    let pcx = reg(&mut m, "pcx");
    let ttexec = reg(&mut m, "ttexec");
    encode_rt(backend, &mut m, "mov", vec![pcx, d00.clone()]);
    encode_rt(backend, &mut m, "mov", vec![ttexec, d00.clone()]);
    encode_rt(backend, &mut m, "mova", vec![d00.clone(), d01.clone()]);
    encode_rt(backend, &mut m, "moveq", vec![d00.clone(), d01.clone()]);
    encode_rt(backend, &mut m, "swap", vec![d00.clone(), d10.clone()]);
    encode_rt(backend, &mut m, "swapne", vec![d00.clone(), a00]);
    encode_rt(backend, &mut m, "kick", vec![d00.clone(), txstat]);
    encode_rt(backend, &mut m, "ttmov", vec![gtexec.clone(), a03]);
    encode_rt(backend, &mut m, "ttmov", vec![gtexec, a14]);

    for mnem in ["setbeq", "setwne", "setdlt", "setla"] {
        encode_rt(
            backend,
            &mut m,
            mnem,
            vec![mem(Some(a00_r), None, MEM_NO_UPDATE, None), d00.clone()],
        );
    }
    for mnem in ["xsdb", "bexd", "rtdw", "xsdsb", "xsdsw", "bexsd"] {
        encode_rt(backend, &mut m, mnem, vec![d00.clone(), d01.clone()]);
    }
    encode_rt(backend, &mut m, "bexl", vec![d00, d11.clone()]);
    encode_rt(backend, &mut m, "bexd", vec![d10, d11]);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "comprehensive memory and XFR test vectors"
)]
fn round_trips_loads_stores_cache_multi_xfr() {
    let backend = backend();
    let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Metag));
    let d00 = reg(&mut m, "d0.0");
    let d01 = reg(&mut m, "d0.1");
    let d02 = reg(&mut m, "d0.2");
    let d03 = reg(&mut m, "d0.3");
    let a00_r = r(&mut m, "a0.0");
    let a01_r = r(&mut m, "a0.1");
    let a02_r = r(&mut m, "a0.2");
    let a10_r = r(&mut m, "a1.0");
    let a11_r = r(&mut m, "a1.1");
    let d00_r = r(&mut m, "d0.0");
    let d01_r = r(&mut m, "d0.1");
    let ra = reg(&mut m, "ra");
    let rawx = reg(&mut m, "rawx");
    let fx0 = reg(&mut m, "fx.0");
    let fx1 = reg(&mut m, "fx.1");
    let fx2 = reg(&mut m, "fx.2");
    let pc = reg(&mut m, "pc");

    for sz in ["b", "w", "d", "l"] {
        let setm = alloc::format!("set{sz}");
        let getm = alloc::format!("get{sz}");
        let movm = alloc::format!("mov{sz}");
        encode_rt(
            backend,
            &mut m,
            &setm,
            vec![
                mem(Some(a00_r), None, MEM_NO_UPDATE, Some(Expr::Integer(8))),
                d00.clone(),
            ],
        );
        encode_rt(
            backend,
            &mut m,
            &getm,
            vec![d00.clone(), mem(Some(a01_r), None, MEM_NO_UPDATE, None)],
        );
        encode_rt(
            backend,
            &mut m,
            &movm,
            vec![
                ra.clone(),
                mem(Some(a00_r), None, MEM_NO_UPDATE, Some(Expr::Integer(-8))),
            ],
        );
        encode_rt(
            backend,
            &mut m,
            &setm,
            vec![
                mem(Some(a02_r), None, MEM_NO_UPDATE, Some(Expr::Integer(8))),
                d00.clone(),
            ],
        );
        encode_rt(
            backend,
            &mut m,
            &getm,
            vec![pc.clone(), mem(Some(a00_r), None, MEM_NO_UPDATE, None)],
        );
        encode_rt(
            backend,
            &mut m,
            &getm,
            vec![fx0.clone(), mem(Some(a00_r), None, MEM_POST_UPDATE, None)],
        );
        encode_rt(
            backend,
            &mut m,
            &setm,
            vec![mem(Some(a00_r), None, MEM_PRE_UPDATE, None), d00.clone()],
        );
        encode_rt(
            backend,
            &mut m,
            &getm,
            vec![d00.clone(), mem(Some(a00_r), None, MEM_POST_DEC, None)],
        );
        encode_rt(
            backend,
            &mut m,
            &setm,
            vec![mem(Some(a00_r), None, MEM_PRE_DEC, None), d00.clone()],
        );
        encode_rt(
            backend,
            &mut m,
            &movm,
            vec![
                rawx.clone(),
                mem(Some(a02_r), None, MEM_POST_UPDATE, Some(Expr::Integer(8))),
            ],
        );
        encode_rt(
            backend,
            &mut m,
            &getm,
            vec![
                d00.clone(),
                mem(Some(a00_r), Some(a01_r), MEM_NO_UPDATE, None),
            ],
        );
        encode_rt(
            backend,
            &mut m,
            &setm,
            vec![
                mem(Some(a00_r), Some(a01_r), MEM_PRE_UPDATE, None),
                d00.clone(),
            ],
        );
        encode_rt(
            backend,
            &mut m,
            &movm,
            vec![
                ra.clone(),
                mem(Some(a00_r), Some(a01_r), MEM_POST_UPDATE, None),
            ],
        );
    }

    let d10 = reg(&mut m, "d1.0");
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dcache",
            vec![
                mem(Some(a00_r), None, MEM_NO_UPDATE, Some(Expr::Integer(64))),
                d00.clone(),
            ],
        ),
        0xAD00_0168
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "cachewd",
            vec![
                mem(Some(a00_r), None, MEM_NO_UPDATE, Some(Expr::Integer(-64))),
                d00.clone(),
            ],
        ),
        0xAD00_3F69
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "cachewl",
            vec![
                mem(Some(a00_r), None, MEM_NO_UPDATE, Some(Expr::Integer(128))),
                d00.clone(),
                d10.clone(),
            ],
        ),
        0xAD00_026B
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "cacherd",
            vec![
                d00.clone(),
                mem(Some(a00_r), None, MEM_NO_UPDATE, Some(Expr::Integer(-4))),
            ],
        ),
        0xAD00_3FE9
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "cacherl",
            vec![
                d00.clone(),
                d10.clone(),
                mem(Some(a00_r), None, MEM_NO_UPDATE, Some(Expr::Integer(16))),
            ],
        ),
        0xAD00_02EB
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "lnkgetb",
            vec![
                d00.clone(),
                mem(Some(a00_r), None, MEM_NO_UPDATE, Some(Expr::Integer(31))),
            ],
        ),
        0xAD00_1FE8
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "lnkgetw",
            vec![
                d00.clone(),
                mem(Some(a00_r), None, MEM_NO_UPDATE, Some(Expr::Integer(62))),
            ],
        ),
        0xAD00_1FEA
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "lnkgetd",
            vec![
                d00.clone(),
                mem(Some(a00_r), None, MEM_NO_UPDATE, Some(Expr::Integer(124))),
            ],
        ),
        0xAD00_1FEC
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "lnkgetl",
            vec![
                d00.clone(),
                d10,
                mem(Some(a00_r), None, MEM_NO_UPDATE, Some(Expr::Integer(248))),
            ],
        ),
        0xAD00_1FEE
    );
    assert_eq!(
        encode_rt(backend, &mut m, "icache", vec![imm(-64), imm(3)]),
        0xAEFF_8006
    );

    let a00_post = mem(Some(a00_r), None, MEM_POST_UPDATE, None);
    encode_rt(
        backend,
        &mut m,
        "msetd",
        vec![a00_post.clone(), d00.clone(), d01.clone()],
    );
    encode_rt(
        backend,
        &mut m,
        "msetd",
        vec![a00_post.clone(), d00.clone(), d02.clone()],
    );
    encode_rt(
        backend,
        &mut m,
        "msetl",
        vec![
            a00_post.clone(),
            d00.clone(),
            d01.clone(),
            d02.clone(),
            d03.clone(),
        ],
    );
    encode_rt(
        backend,
        &mut m,
        "mgetd",
        vec![d00.clone(), d01.clone(), d03, a00_post.clone()],
    );
    encode_rt(
        backend,
        &mut m,
        "mgetl",
        vec![d00.clone(), d01.clone(), a00_post.clone()],
    );
    encode_rt(
        backend,
        &mut m,
        "mgetd",
        vec![fx0.clone(), fx1, fx2.clone(), a00_post.clone()],
    );
    encode_rt(
        backend,
        &mut m,
        "mgetl",
        vec![fx0.clone(), fx2.clone(), a00_post.clone()],
    );
    encode_rt(
        backend,
        &mut m,
        "mmovd",
        vec![ra.clone(), ra, a00_post.clone()],
    );
    encode_rt(
        backend,
        &mut m,
        "mmovl",
        vec![rawx.clone(), rawx.clone(), rawx.clone(), rawx, a00_post],
    );
    let rd = reg(&mut m, "rd");
    encode_rt(
        backend,
        &mut m,
        "mmovd",
        vec![d00.clone(), d01.clone(), d02, rd.clone()],
    );
    encode_rt(backend, &mut m, "mmovl", vec![d00, d01, rd.clone()]);
    encode_rt(backend, &mut m, "mmovd", vec![fx0.clone(), rd.clone()]);
    encode_rt(backend, &mut m, "mmovl", vec![fx0, fx2, rd]);
    for n in 1..=8 {
        encode_rt(backend, &mut m, "mdrd", vec![imm(n)]);
    }
    encode_rt(
        backend,
        &mut m,
        "xfrd",
        vec![
            mem(Some(a00_r), Some(a01_r), MEM_NO_UPDATE, None),
            mem(Some(a10_r), Some(a11_r), MEM_NO_UPDATE, None),
        ],
    );
    encode_rt(
        backend,
        &mut m,
        "xfrd",
        vec![
            mem(Some(a00_r), Some(a01_r), MEM_POST_UPDATE, None),
            mem(Some(a10_r), Some(a11_r), MEM_NO_UPDATE, None),
        ],
    );
    encode_rt(
        backend,
        &mut m,
        "xfrl",
        vec![
            mem(Some(d00_r), Some(d01_r), MEM_PRE_UPDATE, None),
            mem(Some(a10_r), Some(a11_r), MEM_PRE_UPDATE, None),
        ],
    );
}

#[test]
fn round_trips_fpu_extension() {
    let backend = backend();
    let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Metag));
    let fx0 = reg(&mut m, "fx.0");
    let fx1 = reg(&mut m, "fx.1");
    let fx2 = reg(&mut m, "fx.2");
    let fx4 = reg(&mut m, "fx.4");
    let fpu_acc = reg(&mut m, "acf.0");

    encode_rt(backend, &mut m, "f mov", vec![fx0.clone(), fx1.clone()]);
    encode_rt(backend, &mut m, "fd mov", vec![fx0.clone(), imm(0x3F80)]);
    encode_rt(backend, &mut m, "fl abs", vec![fx0.clone(), fx2.clone()]);
    encode_rt(backend, &mut m, "fd neg", vec![fx0.clone(), fx2.clone()]);
    encode_rt(
        backend,
        &mut m,
        "f pack",
        vec![fx0.clone(), fx1.clone(), fx2.clone()],
    );
    for mnem in [
        "f add", "fd sub", "fli mul", "f min", "fl max", "fl addre", "fl subre", "fl mulre",
    ] {
        encode_rt(
            backend,
            &mut m,
            mnem,
            vec![fx0.clone(), fx2.clone(), fx4.clone()],
        );
    }
    encode_rt(backend, &mut m, "f cmp", vec![fx0.clone(), fx1.clone()]);
    encode_rt(backend, &mut m, "fdaq cmp", vec![fx0.clone(), imm(0)]);
    for mnem in ["f mxa", "fd mxa1", "fli mxas", "fi mxas1"] {
        encode_rt(
            backend,
            &mut m,
            mnem,
            vec![fx0.clone(), fx2.clone(), fx4.clone()],
        );
    }
    encode_rt(
        backend,
        &mut m,
        "fdiq mac",
        vec![fpu_acc, fx2.clone(), fx4.clone()],
    );
    for mnem in [
        "f mar", "fd mars", "fl maw", "fi maw1", "fq maws", "f maws1", "f muz", "f muz1", "f muzs",
        "f muzs1",
    ] {
        encode_rt(
            backend,
            &mut m,
            mnem,
            vec![fx0.clone(), fx2.clone(), fx4.clone()],
        );
    }
    encode_rt(backend, &mut m, "fdiq rcp", vec![fx0.clone(), fx2.clone()]);
    encode_rt(backend, &mut m, "fl rsq", vec![fx0.clone(), fx2]);
    for conv in [
        "f ftoi", "flz ftoi", "f itof", "fz dtoi", "f itod", "fl ftoh", "f htof", "f dtoh",
        "f htod", "f ftod", "f dtof", "fz dtol", "f ltod",
    ] {
        encode_rt(backend, &mut m, conv, vec![fx0.clone(), fx1.clone()]);
    }
    for conv in [
        "f ftox", "fl xtof", "f dtox", "f xtod", "f dtoxl", "f xltod",
    ] {
        encode_rt(
            backend,
            &mut m,
            conv,
            vec![fx0.clone(), fx1.clone(), imm(12)],
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "comprehensive DSP extension test vectors"
)]
fn round_trips_dsp_extension() {
    let backend = backend();
    let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Metag));
    let d00 = reg(&mut m, "d0.0");
    let d01 = reg(&mut m, "d0.1");
    let d02 = reg(&mut m, "d0.2");
    let d10 = reg(&mut m, "d1.0");
    let d11 = reg(&mut m, "d1.1");
    let d12 = reg(&mut m, "d1.2");
    let a02 = reg(&mut m, "a0.2");
    let a03 = reg(&mut m, "a0.3");
    let a13 = reg(&mut m, "a1.3");
    let acc00 = reg(&mut m, "ac0.0");
    let acc01 = reg(&mut m, "ac0.1");
    let acc10 = reg(&mut m, "ac1.0");
    let acc11 = reg(&mut m, "ac1.1");
    let aw0 = mem(Some(r(&mut m, "d0aw.0")), None, MEM_NO_UPDATE, None);
    let aw1 = mem(Some(r(&mut m, "d0aw.1")), None, MEM_POST_UPDATE, None);
    let bw0 = mem(
        Some(r(&mut m, "d0bw.0")),
        Some(r(&mut m, "d0bwi.0")),
        MEM_POST_UPDATE,
        None,
    );
    let bw1 = mem(
        Some(r(&mut m, "d0bw.1")),
        Some(r(&mut m, "d0bwi.1")),
        MEM_POST_UPDATE,
        None,
    );
    let ar0 = mem(Some(r(&mut m, "d0ar.0")), None, MEM_NO_UPDATE, None);
    let ar1 = mem(Some(r(&mut m, "d0ar.1")), None, MEM_POST_UPDATE, None);
    let br0 = mem(
        Some(r(&mut m, "d0br.0")),
        Some(r(&mut m, "d0bri.0")),
        MEM_POST_UPDATE,
        None,
    );
    let br1 = mem(
        Some(r(&mut m, "d0br.1")),
        Some(r(&mut m, "d0bri.1")),
        MEM_POST_UPDATE,
        None,
    );
    let a00_r = r(&mut m, "a0.0");
    let a01_r = r(&mut m, "a0.1");
    let a07_r = r(&mut m, "a0.7");
    let a10_r = r(&mut m, "a1.0");
    let a11_r = r(&mut m, "a1.1");
    let t0 = reg(&mut m, "t0");
    let ta = reg(&mut m, "ta");
    let tf = reg(&mut m, "tf");
    let ra = reg(&mut m, "ra");
    let rd = reg(&mut m, "rd");

    // DSP ALU with RAM pointers (all 4 inc modes), AC, RD
    encode_rt(
        backend,
        &mut m,
        "dlmo add",
        vec![aw0.clone(), ar0.clone(), acc00.clone()],
    );
    encode_rt(
        backend,
        &mut m,
        "d add",
        vec![d00.clone(), ar1.clone(), br0.clone()],
    );
    encode_rt(
        backend,
        &mut m,
        "d sub",
        vec![d00.clone(), br0.clone(), d02.clone()],
    );
    encode_rt(backend, &mut m, "d subs", vec![aw1, ar0.clone(), ar1]);
    encode_rt(backend, &mut m, "dm mov", vec![bw0, br0]);
    encode_rt(backend, &mut m, "do negs", vec![bw1, br1]);
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "do add",
            vec![d00.clone(), d00.clone(), rd.clone()],
        ),
        0x0000_2121
    );
    assert_eq!(
        encode_rt(backend, &mut m, "d mov", vec![d00.clone(), rd.clone()]),
        0x0000_2105
    );
    // DSP imm16
    encode_rt(
        backend,
        &mut m,
        "d add",
        vec![d00.clone(), d00.clone(), imm(-100)],
    );
    encode_rt(
        backend,
        &mut m,
        "dl sub",
        vec![d10.clone(), d10.clone(), imm(0x2A4C)],
    );
    encode_rt(backend, &mut m, "d add", vec![d00.clone(), imm(42)]);
    encode_rt(
        backend,
        &mut m,
        "dl mul",
        vec![d00.clone(), d00.clone(), imm(-7)],
    );
    encode_rt(backend, &mut m, "du mul", vec![d00.clone(), imm(16)]);

    // DSP logic & QUICKRoT
    encode_rt(
        backend,
        &mut m,
        "dl and",
        vec![d00.clone(), d01.clone(), d02.clone()],
    );
    encode_rt(
        backend,
        &mut m,
        "d ors",
        vec![d00.clone(), d01.clone(), rd.clone()],
    );
    encode_rt(
        backend,
        &mut m,
        "d xor",
        vec![d00.clone(), d01.clone(), acc00.clone()],
    );
    encode_rt(
        backend,
        &mut m,
        "dlq andq",
        vec![d00.clone(), d01.clone(), d02.clone(), a02.clone()],
    );
    encode_rt(
        backend,
        &mut m,
        "dq orsq",
        vec![d00.clone(), d01.clone(), rd.clone(), a03.clone()],
    );
    encode_rt(
        backend,
        &mut m,
        "do xorq",
        vec![d10.clone(), d11.clone(), d12.clone(), a13],
    );

    // Packed 8-bit (*B8 / *T8) with M at bit 7, O at bit 5, L at bit 4
    for mnem in [
        "d addb8",
        "dlmo addt8s",
        "dm subb8",
        "do subt8",
        "dlm mulb8",
        "dl mult8s",
    ] {
        encode_rt(
            backend,
            &mut m,
            mnem,
            vec![d00.clone(), d01.clone(), d02.clone()],
        );
    }

    // DSP Shifts (LSL, LSR, ASL, ASR; reg & #u5 imm; AC in Rs1 sets bit 0)
    for mnem in [
        "d lsl", "dlr lsls", "dg lsr", "db asrs", "d asl", "dlb asls",
    ] {
        encode_rt(
            backend,
            &mut m,
            mnem,
            vec![d00.clone(), d01.clone(), d02.clone()],
        );
        encode_rt(
            backend,
            &mut m,
            mnem,
            vec![d00.clone(), acc01.clone(), imm(7)],
        );
    }
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d asl",
            vec![d00.clone(), acc01.clone(), imm(5)],
        ),
        0x5204_4B81
    );

    // DSP MUL & MAC
    encode_rt(
        backend,
        &mut m,
        "dlmoup mul",
        vec![acc00.clone(), d01.clone(), d02.clone()],
    );
    encode_rt(
        backend,
        &mut m,
        "dn muls",
        vec![acc01.clone(), d01.clone(), d02.clone()],
    );
    encode_rt(
        backend,
        &mut m,
        "dz mul",
        vec![acc10.clone(), d10.clone(), d11.clone()],
    );
    encode_rt(
        backend,
        &mut m,
        "d mul",
        vec![d00.clone(), d01.clone(), rd.clone()],
    );

    // DSP Group 7 (CMP, TST, ABS, FFB, NORM, MIN, MAX, NMIN)
    encode_rt(backend, &mut m, "dl cmp", vec![d01.clone(), acc00.clone()]);
    encode_rt(backend, &mut m, "d tst", vec![d01.clone(), rd.clone()]);
    for mnem in ["dl abs", "d ffb", "dl norm"] {
        encode_rt(backend, &mut m, mnem, vec![d00.clone(), d01.clone()]);
    }
    for mnem in ["d min", "dl max", "d nmin"] {
        encode_rt(
            backend,
            &mut m,
            mnem,
            vec![d00.clone(), d01.clone(), d02.clone()],
        );
    }

    // DSP 0x91 & 0x92 MOV to/from DSP pointer/inc/AC regs
    for dsp_name in [
        "d0ar.0", "d0ar.1", "d0aw.0", "d0aw.1", "d0br.0", "d0br.1", "d0bw.0", "d0bw.1", "d0ari.0",
        "d0ari.1", "d0awi.0", "d0awi.1", "d0bri.0", "d0bri.1", "d0bwi.0", "d0bwi.1",
    ] {
        let dr = reg(&mut m, dsp_name);
        encode_rt(backend, &mut m, "d mov", vec![dr.clone(), d01.clone()]);
        encode_rt(backend, &mut m, "dl mov", vec![dr.clone(), imm(-12)]);
        encode_rt(backend, &mut m, "d mov", vec![d01.clone(), dr]);
    }
    encode_rt(backend, &mut m, "d mov", vec![acc00.clone(), ar0.clone()]);
    encode_rt(backend, &mut m, "dl mov", vec![acc10.clone(), imm(0x2A4C)]);
    let d0ar0_tmp = reg(&mut m, "d0ar.0");
    encode_rt(backend, &mut m, "dl mov", vec![aw0.clone(), d0ar0_tmp]);
    encode_rt(backend, &mut m, "d mov", vec![d00.clone(), acc00.clone()]);

    // DSP 0xAA bit ops
    encode_rt(backend, &mut m, "d xsdw", vec![d00.clone(), d01.clone()]);
    encode_rt(backend, &mut m, "d rtdsw", vec![d10.clone(), d11.clone()]);

    // DSP 0x90 / 0x93 template definitions (T0..TF, 3-op and 4-op, imm/reg/AC/RAM/RD)
    for tid in 0_u8..16 {
        let tm = alloc::format!("d t{tid:x}");
        encode_rt(backend, &mut m, &tm, vec![imm(1), imm(2), imm(3)]);
        encode_rt(backend, &mut m, &tm, vec![imm(1), imm(2), imm(3), imm(4)]);
    }
    encode_rt(
        backend,
        &mut m,
        "d t2",
        vec![d01.clone(), acc01.clone(), ar0, rd.clone()],
    );
    encode_rt(backend, &mut m, "d tb", vec![aw0, d01.clone(), d02.clone()]);

    // DSP DT / DWT parallel template execution across ALL classes
    let a07_dec = mem(Some(a07_r), None, MEM_POST_DEC, None);
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dwt add",
            vec![d00.clone(), d00.clone(), d00.clone(), a07_dec, t0.clone()],
        ),
        0x003C_C103
    );
    let a0_idx = mem(Some(a00_r), Some(a01_r), MEM_POST_UPDATE, None);
    let a1_inc = mem(Some(a10_r), None, MEM_POST_UPDATE, None);
    let a0_plain = mem(Some(a00_r), None, MEM_NO_UPDATE, None);
    let a1_idx = mem(Some(a10_r), Some(a11_r), MEM_POST_UPDATE, None);
    encode_rt(
        backend,
        &mut m,
        "dlmt sub",
        vec![
            d00.clone(),
            d01.clone(),
            acc00.clone(),
            ta.clone(),
            a0_idx.clone(),
        ],
    );
    encode_rt(
        backend,
        &mut m,
        "dot negs",
        vec![d10.clone(), d11.clone(), a1_inc.clone(), tf.clone()],
    );
    encode_rt(
        backend,
        &mut m,
        "dwt mov",
        vec![d00.clone(), acc00.clone(), a0_plain.clone(), t0.clone()],
    );
    encode_rt(
        backend,
        &mut m,
        "dlt and",
        vec![
            d00.clone(),
            d01.clone(),
            d02.clone(),
            t0.clone(),
            a0_plain.clone(),
        ],
    );
    encode_rt(
        backend,
        &mut m,
        "dwt or",
        vec![
            d00.clone(),
            d01.clone(),
            acc00.clone(),
            a0_plain.clone(),
            t0.clone(),
        ],
    );
    encode_rt(
        backend,
        &mut m,
        "dt xor",
        vec![
            d00.clone(),
            d01.clone(),
            d02.clone(),
            t0.clone(),
            a0_plain.clone(),
        ],
    );
    encode_rt(
        backend,
        &mut m,
        "dlqwt andsq",
        vec![
            d00.clone(),
            d01.clone(),
            d02.clone(),
            a03,
            a0_plain.clone(),
            t0.clone(),
        ],
    );
    encode_rt(
        backend,
        &mut m,
        "dt orq",
        vec![
            d00.clone(),
            d01.clone(),
            d02.clone(),
            a02,
            t0.clone(),
            a0_plain.clone(),
        ],
    );
    encode_rt(
        backend,
        &mut m,
        "dlmowt addb8",
        vec![
            d00.clone(),
            d01.clone(),
            d02.clone(),
            a0_plain.clone(),
            t0.clone(),
        ],
    );
    encode_rt(
        backend,
        &mut m,
        "dt subt8s",
        vec![
            d00.clone(),
            d01.clone(),
            d02.clone(),
            t0.clone(),
            a0_plain.clone(),
        ],
    );
    encode_rt(
        backend,
        &mut m,
        "dt mulb8",
        vec![
            d00.clone(),
            d01.clone(),
            d02.clone(),
            t0.clone(),
            a0_plain.clone(),
        ],
    );
    encode_rt(
        backend,
        &mut m,
        "dt mult8",
        vec![
            d00.clone(),
            d01.clone(),
            d02.clone(),
            t0.clone(),
            a0_plain.clone(),
        ],
    );
    // Shifts with DT & W at bit 5, AC at bit 0, imm & reg
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dlbwt asr",
            vec![d10.clone(), acc10, d12, a1_inc.clone(), ta.clone(),],
        ),
        0x5184_55FF
    );
    encode_rt(
        backend,
        &mut m,
        "dgwt lsl",
        vec![
            d00.clone(),
            d01.clone(),
            imm(3),
            a0_plain.clone(),
            t0.clone(),
        ],
    );
    encode_rt(
        backend,
        &mut m,
        "drt lsr",
        vec![
            d00.clone(),
            d01.clone(),
            d02.clone(),
            t0.clone(),
            a0_plain.clone(),
        ],
    );
    encode_rt(
        backend,
        &mut m,
        "dt asl",
        vec![
            d00.clone(),
            d01.clone(),
            d02.clone(),
            t0.clone(),
            a0_plain.clone(),
        ],
    );
    // MUL/MAC with DT
    encode_rt(
        backend,
        &mut m,
        "dlmoupt mul",
        vec![
            acc00.clone(),
            d01.clone(),
            d02.clone(),
            t0.clone(),
            a0_plain.clone(),
        ],
    );
    encode_rt(
        backend,
        &mut m,
        "dnwt muls",
        vec![
            acc00.clone(),
            d01.clone(),
            d02.clone(),
            a0_plain.clone(),
            t0.clone(),
        ],
    );
    encode_rt(
        backend,
        &mut m,
        "dzt mul",
        vec![
            acc00.clone(),
            d01.clone(),
            d02.clone(),
            t0.clone(),
            a0_plain.clone(),
        ],
    );
    // Group 7 with DT
    encode_rt(
        backend,
        &mut m,
        "dwt cmp",
        vec![d00.clone(), acc00.clone(), a0_plain.clone(), t0.clone()],
    );
    encode_rt(
        backend,
        &mut m,
        "dlt tst",
        vec![d00.clone(), d01.clone(), t0.clone(), a0_plain.clone()],
    );
    for mnem in ["dt ffb", "dt norm", "dt abs"] {
        encode_rt(
            backend,
            &mut m,
            mnem,
            vec![d00.clone(), d01.clone(), t0.clone(), a0_plain.clone()],
        );
    }
    for mnem in ["dt min", "dlt max", "dwt nmin"] {
        encode_rt(
            backend,
            &mut m,
            mnem,
            vec![
                d00.clone(),
                d01.clone(),
                d02.clone(),
                t0.clone(),
                a0_plain.clone(),
            ],
        );
    }
    // Short 2-op DT syntax also works
    for mnem in [
        "dt add", "dt and", "dt andq", "dt addb8", "dt lsl", "dt mul", "dt cmp",
    ] {
        encode_rt(backend, &mut m, mnem, vec![t0.clone(), a0_plain.clone()]);
    }

    // DSP 0x94 GETD/GETL/SETD/SETL
    let d0ar0 = reg(&mut m, "d0ar.0");
    let d1ar0 = reg(&mut m, "d1ar.0");
    encode_rt(backend, &mut m, "d getd", vec![d0ar0.clone(), a0_plain]);
    encode_rt(
        backend,
        &mut m,
        "d getl",
        vec![d0ar0.clone(), d1ar0, a0_idx],
    );
    encode_rt(backend, &mut m, "dh getd", vec![acc01.clone(), a1_inc]);
    encode_rt(backend, &mut m, "dh setl", vec![a1_idx, acc01, acc11]);
    encode_rt(
        backend,
        &mut m,
        "d setd",
        vec![mem(Some(a00_r), None, MEM_POST_DEC, None), d0ar0],
    );
    encode_rt(
        backend,
        &mut m,
        "d getl",
        vec![ta, mem(Some(a00_r), None, MEM_POST_UPDATE, None)],
    );
    encode_rt(
        backend,
        &mut m,
        "d setl",
        vec![mem(Some(a00_r), None, MEM_NO_UPDATE, None), tf],
    );
    encode_rt(
        backend,
        &mut m,
        "d setl",
        vec![mem(Some(a00_r), None, MEM_NO_UPDATE, None), acc00],
    );

    // DSP MMOVD / MMOVL (0xCA/0xCB port-mem and 0xCC/0xCD RD)
    let a00_post = mem(Some(a00_r), None, MEM_POST_UPDATE, None);
    for mnem in ["db mmovd", "dbh mmovd", "db mmovl", "dbh mmovl", "dw mmovl"] {
        encode_rt(
            backend,
            &mut m,
            mnem,
            vec![ra.clone(), ra.clone(), ra.clone(), a00_post.clone()],
        );
    }
    for mnem in ["d mmovd", "do mmovd", "dw mmovd", "dw mmovl"] {
        encode_rt(backend, &mut m, mnem, vec![d00.clone(), rd.clone()]);
    }
    encode_rt(backend, &mut m, "dw mmovl", vec![d00, d10, d01, d11, rd]);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "comprehensive RD/RA port and flag-modifier bit-level encoding checks"
)]
fn verifies_rd_ra_port_and_flags_encodings() {
    let backend = backend();
    let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Metag));
    let d00 = reg(&mut m, "d0re0");
    let d10 = reg(&mut m, "d1re0");
    let a00 = reg(&mut m, "a0stp");
    let a10 = reg(&mut m, "a1gbp");
    let a00_r = r(&mut m, "a0stp");
    let rd = reg(&mut m, "rd");
    let ra = reg(&mut m, "ra");

    // Core ALU with RD
    assert_eq!(
        encode_rt(backend, &mut m, "mov", vec![d00.clone(), rd.clone()]),
        0x0000_2005
    );
    assert_eq!(
        encode_rt(backend, &mut m, "neg", vec![d00.clone(), rd.clone()]),
        0x1000_2005
    );
    assert_eq!(
        encode_rt(backend, &mut m, "mov", vec![a00, rd.clone()]),
        0x8000_2005
    );
    assert_eq!(
        encode_rt(backend, &mut m, "neg", vec![a10, rd.clone()]),
        0x8900_2005
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "add",
            vec![d10.clone(), d00.clone(), rd.clone()],
        ),
        0x0400_2041
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "addeq",
            vec![d00.clone(), d00.clone(), rd.clone()],
        ),
        0x0400_2023
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "muld",
            vec![d00.clone(), d00.clone(), rd.clone()],
        ),
        0x6000_2041
    );
    assert_eq!(
        encode_rt(backend, &mut m, "cmp", vec![d00.clone(), rd.clone()]),
        0x7000_2001
    );
    // 0xA3 moves with RD/RA
    assert_eq!(
        encode_rt(backend, &mut m, "moveq", vec![d00.clone(), rd.clone()]),
        0xA300_1822
    );
    assert_eq!(
        encode_rt(backend, &mut m, "mova", vec![d00.clone(), rd.clone()]),
        0xA300_1820
    );
    assert_eq!(
        encode_rt(backend, &mut m, "mov", vec![rd.clone(), d00.clone()]),
        0xA300_04C0
    );
    assert_eq!(
        encode_rt(backend, &mut m, "mov", vec![ra, d00.clone()]),
        0xA304_04C0
    );
    // SET* / LNKSET* with RD and split size bits
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "setd",
            vec![
                mem(Some(a00_r), None, MEM_NO_UPDATE, Some(Expr::Integer(4))),
                rd.clone(),
            ],
        ),
        0xB680_016C
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "setdeq",
            vec![mem(Some(a00_r), None, MEM_NO_UPDATE, None), rd.clone()],
        ),
        0xA480_1A62
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "lnksetb",
            vec![mem(Some(a00_r), None, MEM_NO_UPDATE, None), d00.clone()],
        ),
        0xA400_04E0
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "lnksetwne",
            vec![mem(Some(a00_r), None, MEM_NO_UPDATE, None), d00.clone()],
        ),
        0xA400_04E5
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "lnksetd",
            vec![mem(Some(a00_r), None, MEM_NO_UPDATE, None), rd],
        ),
        0xA480_1AE0
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "lnksetl",
            vec![mem(Some(a00_r), None, MEM_NO_UPDATE, None), d00, d10],
        ),
        0xA400_06E1
    );
    // GETL / SETL 3-op partner pair shorthand
    let a0 = reg(&mut m, "a0.0");
    let a1 = reg(&mut m, "a1.0");
    encode_rt(
        backend,
        &mut m,
        "getl",
        vec![
            a0.clone(),
            a1.clone(),
            mem(Some(a00_r), None, MEM_NO_UPDATE, None),
        ],
    );
    encode_rt(
        backend,
        &mut m,
        "setl",
        vec![mem(Some(a00_r), None, MEM_NO_UPDATE, None), a0, a1],
    );
}

#[test]
#[expect(clippy::too_many_lines, reason = "unallocated opcode test table")]
fn exercises_decode_unallocated_words() {
    let backend = backend();
    let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Metag));
    let unallocated: &[u32] = &[
        0x0000_0008,
        0x0000_4004,
        0x0000_0005,
        0x0200_0002,
        0x0600_0001,
        0x0600_0022,
        0x0600_003E,
        0x2600_0001,
        0x2680_0027,
        0x2600_003F,
        0x0400_01C0,
        0x5000_0080,
        0x5000_0120,
        0x5000_0002,
        0x5000_2001,
        0x5400_0022,
        0x5400_003E,
        0x5480_0026,
        0x5400_0021,
        0x6000_0080,
        0x6200_0002,
        0x6400_0022,
        0x6400_003E,
        0x6480_0026,
        0x6600_003E,
        0x6680_0026,
        0x6600_0022,
        0x7008_0000,
        0x7800_0004,
        0x7000_0204,
        0x7000_0010,
        0x7000_2021,
        0x7200_0002,
        0x7608_0000,
        0x7408_0000,
        0x8080_0000,
        0x8000_2200,
        0x8280_0004,
        0x8480_0060,
        0x8680_0000,
        0x8680_0026,
        0xA000_0003,
        0xA180_01E0,
        0xA184_0060,
        0xA200_0000,
        0xA280_01E0,
        0xA284_0060,
        0xA200_0001,
        0xA288_2181,
        0xA204_6181,
        0xA300_03E1,
        0xA304_0261,
        0xA300_0003,
        0xA302_0001,
        0xA380_0061,
        0xA300_0620,
        0xA300_3C00,
        0xA400_0100,
        0xA400_1800,
        0xA400_3C00,
        0xA600_0008,
        0xA600_0000,
        0xA608_0000,
        0xA780_0018,
        0xA800_0002,
        0xA900_0002,
        0xA980_0004,
        0xAA00_0020,
        0xAA00_0002,
        0xAA00_0120,
        0xAA00_0104,
        0xAC88_0003,
        0xAD00_0004,
        0xAD00_0002,
        0xAD00_2080,
        0xAD80_0098,
        0xAD88_0000,
        0xAE00_0001,
        0xB600_000C,
        0xC600_000C,
        0xC600_0002,
        0xC600_0001,
        0xC400_0102,
        0xC400_2062,
        0xC680_0006,
        0xC600_001E,
        0xB800_0001,
        0xB8F8_0088,
        0xB8E0_3F88,
        0xCE80_0080,
        0xCE00_4006,
        0xCF08_0006,
        0xCA00_0002,
        0xCA00_0000,
        0xCA00_0080,
        0xCA08_0080,
        0xCC00_0102,
        0xCC00_0020,
        0xCC00_4000,
        0xCC80_0018,
        0xD100_0000,
        0xD088_000F,
        0xF000_0007,
        0xF080_0001,
        0xF000_0002,
        0xF000_0060,
        0xF000_01A0,
        0xF080_0180,
        0xF000_0200,
        0xF080_0000,
        0xF100_0002,
        0xF100_0061,
        0xF100_0000,
        0xF180_0001,
        0xF200_0002,
        0xF200_0060,
        0xF280_0000,
        0xF200_0102,
        0xF200_1100,
        0xF280_2100,
        0xF300_0002,
        0xF300_0061,
        0xF300_0101,
        0xF380_0001,
        0xF310_0000,
        0xF304_0000,
        0xF300_0300,
        0xF300_2000,
        0xF400_0002,
        0xF400_0101,
        0xF408_0000,
        0xF500_0002,
        0xF500_0060,
        0xF580_0000,
        0xF600_0060,
        0xF600_0001,
        0xF608_0000,
        0xF680_0004,
        0xF604_0004,
        0xF700_0001,
        0xF700_0600,
        0xF700_0060,
        0xF780_0000,
        0x91A0_0000,
        0x9100_0008,
        0x9200_0008,
        0x9204_0000,
        0x9300_0010,
        0x9400_0008,
        0x9400_2400,
        0x9480_0002,
        0x9400_0003,
        0x94A0_0000,
        0x6A00_0003,
        0x0000_2301,
        0x0000_0140,
        0x0880_01C4,
        0x2400_23C1,
        0xBE00_0000,
        0xBE04_0002,
        0xBE03_C082,
        0xBEF8_0082,
        0xF008_01C0,
        0x0000_4104,
        0x0000_0180,
        0x0400_23E1,
        0x2000_0144,
        0x2000_2341,
        0x2000_0120,
        0x2000_0104,
        0x2000_2309,
        0x5000_0120,
        0x5000_0101,
        0x5400_0121,
        0x5400_0122,
        0x5480_0126,
        0x5400_013E,
        0x0086_0B03,
        0x5086_0B22,
        0xF200_1101,
        0xF200_0141,
        0xF200_0080,
        0xF200_00E0,
        0xF280_00A0,
        0x0000_0181,
        0x60A0_0180,
        0x7000_0140,
        0x7008_0100,
        0x7800_0120,
        0x7000_0328,
        0x7000_010C,
        0x0800_0142,
        0x0004_8102,
        0x2000_0146,
        0x2000_0122,
        0x2000_0106,
        0x7000_0142,
        0x7800_0122,
        0x7000_0186,
        0x7000_010E,
        0x5000_2201,
        0x6000_2201,
        0x7400_2201,
        0x7000_2201,
        0x7000_2221,
        0x8004_4000,
        0x8604_4000,
        0xB804_40E0,
    ];
    for &w in unallocated {
        let (_dec, canonical) = decode_rt_word(backend, &mut m, w);
        assert!(!canonical, "expected 0x{w:08X} to fall back to insn32");
    }
}

fn assert_err_cases(backend: Backend, m: &mut AsmModule, cases: &[(&str, Vec<Operand>)]) {
    for (mnem, ops) in cases {
        let mut insn = Instruction::new(0, m.intern(mnem).unwrap());
        insn.operands.clone_from(ops);
        assert!(
            backend.encode_instruction(m, &insn).is_err(),
            "expected error for {mnem} {ops:?}"
        );
    }
}

#[test]
fn exercises_core_alu_encode_error_paths() {
    let backend = backend();
    let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Metag));
    let d00 = reg(&mut m, "d0.0");
    let d01 = reg(&mut m, "d0.1");
    let d10 = reg(&mut m, "d1.0");
    let a00 = reg(&mut m, "a0.0");
    let cpc0 = reg(&mut m, "cpc0");
    let sym = Operand::Immediate(Expr::Symbol(m.intern("lbl").unwrap()));
    let cases: &[(&str, Vec<Operand>)] = &[
        ("x add", vec![]),
        ("bogus", vec![]),
        ("insn8", vec![]),
        ("insn8", vec![imm(256)]),
        ("insn32", vec![]),
        ("insn32", vec![imm(-1)]),
        ("nop", vec![imm(0)]),
        ("add", vec![d00.clone()]),
        ("add", vec![imm(0), d00.clone(), d01.clone()]),
        ("add", vec![cpc0.clone(), imm(1)]),
        ("add", vec![cpc0.clone(), d00.clone(), imm(1)]),
        ("mov", vec![d00.clone(), imm(100_000)]),
        ("mulw", vec![d00.clone(), d00.clone(), imm(100_000)]),
        ("setxeq", vec![d00.clone(), d01.clone()]),
        ("add", vec![cpc0.clone(), d00.clone(), d01.clone()]),
        ("add", vec![d00.clone(), d01.clone(), cpc0.clone()]),
        ("add", vec![d00.clone(), d01.clone(), reg(&mut m, "pc")]),
        ("add", vec![d00.clone(), d01.clone(), reg(&mut m, "d1.20")]),
        ("adds", vec![a00.clone(), a00.clone(), a00.clone()]),
        ("addt", vec![d00.clone(), d01.clone(), d01.clone()]),
        ("addt", vec![d00.clone(), d01.clone(), imm(1)]),
        ("addmb", vec![d00.clone(), d00.clone(), imm(1)]),
        ("add", vec![d00.clone(), d00.clone(), imm(100_000)]),
        ("addeq", vec![d00.clone(), imm(1)]),
        ("addeq", vec![a00.clone(), d00.clone(), imm(1)]),
        ("movmb", vec![d00.clone(), imm(1)]),
        ("mov", vec![d00.clone()]),
        ("movseq", vec![d00.clone(), d01.clone()]),
        ("mov", vec![cpc0.clone(), imm(1)]),
        ("movt", vec![d00.clone(), d01.clone()]),
        ("mov", vec![cpc0, d00.clone()]),
        ("addq", vec![d00.clone(), d01.clone(), d01.clone()]),
        ("andq", vec![d00.clone()]),
        (
            "andq",
            vec![a00.clone(), a00.clone(), a00.clone(), a00.clone()],
        ),
        (
            "andq",
            vec![d00.clone(), d01.clone(), d01.clone(), a00.clone()],
        ),
        ("andq", vec![d00.clone(), d10, d01.clone()]),
        ("lslt", vec![d00.clone(), d01.clone(), imm(1)]),
        ("lsl", vec![d00.clone()]),
        ("lsl", vec![a00.clone(), a00.clone(), imm(1)]),
        ("lsl", vec![d00.clone(), d01.clone(), imm(32)]),
        ("mulwmb", vec![d00.clone(), d00.clone(), imm(1)]),
        ("mulw", vec![d00.clone()]),
        ("mulwt", vec![d00.clone(), d01.clone(), d01.clone()]),
        ("mulw", vec![a00.clone(), a00.clone(), a00.clone()]),
        ("mulweq", vec![reg(&mut m, "pc"), d00.clone(), imm(1)]),
        ("mulwt", vec![d00.clone(), d01.clone(), imm(1)]),
        ("mulw", vec![d00.clone(), d01.clone(), imm(256)]),
        ("mulw", vec![reg(&mut m, "cpc0"), d00.clone(), imm(1)]),
        ("mulw", vec![reg(&mut m, "cpc0"), d00.clone(), d01.clone()]),
        ("mulweq", vec![reg(&mut m, "pc"), d00.clone(), d01.clone()]),
        ("lsl", vec![reg(&mut m, "cpc0"), d00.clone(), d01.clone()]),
        ("lsleq", vec![reg(&mut m, "pc"), d00.clone(), d01.clone()]),
        ("cmpq", vec![d00.clone(), d01.clone()]),
        ("cmp", vec![d00.clone()]),
        ("cmp", vec![a00.clone(), a00.clone()]),
        ("cmpt", vec![d00.clone(), d01]),
        ("cmpt", vec![d00.clone(), sym]),
        ("ffb", vec![d00.clone()]),
        ("ffb", vec![a00.clone(), a00.clone()]),
        ("min", vec![d00]),
        ("min", vec![a00.clone(), a00.clone(), a00]),
    ];
    assert_err_cases(backend, &mut m, cases);
}

#[test]
#[expect(clippy::too_many_lines, reason = "comprehensive core error test table")]
fn exercises_core_mem_and_control_encode_error_paths() {
    let backend = backend();
    let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Metag));
    let d00 = reg(&mut m, "d0.0");
    let d01 = reg(&mut m, "d0.1");
    let d10 = reg(&mut m, "d1.0");
    let hi_d0 = reg(&mut m, "d0.20");
    let a00 = reg(&mut m, "a0.0");
    let a00_r = r(&mut m, "a0.0");
    let a01_r = r(&mut m, "a0.1");
    let a10_r = r(&mut m, "a1.0");
    let cpc0 = reg(&mut m, "cpc0");
    let fx0 = reg(&mut m, "fx.0");
    let fx1 = reg(&mut m, "fx.1");
    let cases: &[(&str, Vec<Operand>)] = &[
        ("b", vec![]),
        ("b", vec![imm(-262_145)]),
        ("b", vec![imm(262_144)]),
        ("swapbad", vec![d00.clone(), d10.clone()]),
        ("swap", vec![d00.clone()]),
        ("swap", vec![d00.clone(), d01.clone()]),
        ("swap", vec![cpc0.clone(), d00.clone()]),
        ("kick", vec![d00.clone()]),
        ("kick", vec![d00.clone(), d01.clone()]),
        ("ttmov", vec![d00.clone()]),
        ("ttmovbad", vec![d00.clone(), a00.clone()]),
        ("ttmov", vec![cpc0.clone(), d00.clone()]),
        ("setdeq", vec![d00.clone()]),
        ("setdeq", vec![d00.clone(), d01.clone()]),
        (
            "setdeq",
            vec![mem(Some(a00_r), None, MEM_POST_UPDATE, None), d00.clone()],
        ),
        (
            "setdeq",
            vec![mem(None, None, MEM_NO_UPDATE, None), d00.clone()],
        ),
        (
            "setdeq",
            vec![
                mem(Some(r(&mut m, "pc")), None, MEM_NO_UPDATE, None),
                d00.clone(),
            ],
        ),
        ("getd", vec![d00.clone()]),
        (
            "movd",
            vec![d00.clone(), mem(Some(a00_r), None, MEM_NO_UPDATE, None)],
        ),
        (
            "getd",
            vec![cpc0, mem(Some(a00_r), None, MEM_NO_UPDATE, None)],
        ),
        ("getd", vec![d00.clone(), d01.clone()]),
        (
            "getd",
            vec![
                d00.clone(),
                mem(
                    Some(a00_r),
                    Some(a01_r),
                    MEM_NO_UPDATE,
                    Some(Expr::Integer(4)),
                ),
            ],
        ),
        (
            "getd",
            vec![
                d00.clone(),
                mem(Some(a00_r), Some(a10_r), MEM_NO_UPDATE, None),
            ],
        ),
        (
            "getd",
            vec![
                d00.clone(),
                mem(Some(a00_r), Some(a01_r), MEM_POST_DEC, None),
            ],
        ),
        ("getd", vec![d00.clone(), mem(Some(a00_r), None, 99, None)]),
        ("xsdb", vec![d00.clone()]),
        ("xsdb", vec![a00.clone(), a00.clone()]),
        ("callr", vec![d00.clone()]),
        ("callr", vec![reg(&mut m, "pc"), imm(0)]),
        ("callr", vec![hi_d0.clone(), imm(0)]),
        ("jump", vec![a00.clone()]),
        ("jump", vec![reg(&mut m, "pc"), imm(0)]),
        ("jump", vec![a00, imm(100_000)]),
        ("dcache", vec![d00.clone()]),
        (
            "dcache",
            vec![
                mem(Some(a00_r), None, MEM_NO_UPDATE, None),
                reg(&mut m, "pc"),
            ],
        ),
        ("dcache", vec![d00.clone(), d01.clone()]),
        (
            "dcache",
            vec![mem(Some(a00_r), None, MEM_POST_UPDATE, None), d00.clone()],
        ),
        (
            "dcache",
            vec![
                mem(
                    Some(a00_r),
                    None,
                    MEM_NO_UPDATE,
                    Some(Expr::Symbol(m.intern("x").unwrap())),
                ),
                d00.clone(),
            ],
        ),
        ("icache", vec![imm(0)]),
        ("icache", vec![imm(0), imm(16)]),
        ("switch", vec![]),
        ("switch", vec![imm(0x100_0000)]),
        ("msetd", vec![d00.clone()]),
        ("msetd", vec![d00.clone(), d01.clone(), d10.clone()]),
        (
            "msetd",
            vec![
                mem(Some(a00_r), None, MEM_NO_UPDATE, None),
                d00.clone(),
                d01.clone(),
            ],
        ),
        (
            "msetd",
            vec![
                mem(Some(a00_r), None, MEM_POST_UPDATE, None),
                d00.clone(),
                d10,
            ],
        ),
        (
            "msetd",
            vec![
                mem(Some(a00_r), None, MEM_POST_UPDATE, None),
                d00.clone(),
                d01.clone(),
                d01.clone(),
            ],
        ),
        (
            "msetd",
            vec![
                mem(Some(a00_r), None, MEM_POST_UPDATE, None),
                d00.clone(),
                d01.clone(),
                hi_d0,
            ],
        ),
        (
            "msetd",
            vec![mem(Some(a00_r), None, MEM_POST_UPDATE, None), fx0, fx1],
        ),
        ("mmovd", vec![d00.clone()]),
        (
            "mmovd",
            vec![d00.clone(), mem(Some(a00_r), None, MEM_POST_UPDATE, None)],
        ),
        ("mmovd", vec![reg(&mut m, "ra"), d00.clone()]),
        (
            "mmovd",
            vec![
                reg(&mut m, "ra"),
                mem(Some(a00_r), None, MEM_NO_UPDATE, None),
            ],
        ),
        (
            "mmovd",
            vec![
                reg(&mut m, "ra"),
                mem(Some(a00_r), None, MEM_POST_UPDATE, None),
                imm(1),
            ],
        ),
        ("mdrd", vec![]),
        ("mdrd", vec![imm(9)]),
        ("xfrd", vec![d00.clone()]),
        ("xfrd", vec![d00, d01]),
        (
            "xfrd",
            vec![
                mem(
                    Some(a00_r),
                    Some(a01_r),
                    MEM_NO_UPDATE,
                    Some(Expr::Integer(4)),
                ),
                mem(Some(a00_r), Some(a01_r), MEM_NO_UPDATE, None),
            ],
        ),
        (
            "xfrd",
            vec![
                mem(Some(a00_r), Some(a10_r), MEM_NO_UPDATE, None),
                mem(Some(a00_r), Some(a01_r), MEM_NO_UPDATE, None),
            ],
        ),
        (
            "xfrd",
            vec![
                mem(Some(a00_r), Some(a01_r), MEM_POST_DEC, None),
                mem(Some(a00_r), Some(a01_r), MEM_NO_UPDATE, None),
            ],
        ),
        (
            "xfrd",
            vec![
                mem(Some(a00_r), Some(a01_r), MEM_POST_UPDATE, None),
                mem(Some(a00_r), Some(a01_r), MEM_PRE_UPDATE, None),
            ],
        ),
    ];
    assert_err_cases(backend, &mut m, cases);
}

#[test]
fn exercises_fpu_encode_error_paths() {
    let backend = backend();
    let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Metag));
    let fx0 = reg(&mut m, "fx.0");
    let fx1 = reg(&mut m, "fx.1");
    let bad = reg(&mut m, "bogus_reg");
    let sym = Operand::Immediate(Expr::Symbol(m.intern("lbl").unwrap()));
    let cases: &[(&str, Vec<Operand>)] = &[
        ("f mov", vec![fx0.clone(), sym]),
        ("fx add", vec![fx0.clone(), fx0.clone(), fx0.clone()]),
        ("fdd add", vec![fx0.clone(), fx0.clone(), fx0.clone()]),
        ("fdl add", vec![fx0.clone(), fx0.clone(), fx0.clone()]),
        ("f mov", vec![imm(0), fx0.clone()]),
        ("f mov", vec![bad, fx0.clone()]),
        ("fd mov", vec![fx1, fx0.clone()]),
        ("f mov", vec![fx0.clone(), imm(70_000)]),
        ("f ftox", vec![fx0.clone(), fx0.clone(), fx0.clone()]),
        ("f ftox", vec![fx0.clone(), fx0.clone(), imm(32)]),
        ("fd pack", vec![fx0.clone(), fx0.clone(), fx0.clone()]),
        ("f pack", vec![fx0.clone()]),
        ("fi mov", vec![fx0.clone(), fx0.clone()]),
        ("f mov", vec![fx0.clone()]),
        ("fa add", vec![fx0.clone(), fx0.clone(), fx0.clone()]),
        ("f add", vec![fx0.clone()]),
        ("fi min", vec![fx0.clone(), fx0.clone(), fx0.clone()]),
        ("f min", vec![fx0.clone()]),
        ("fi cmp", vec![fx0.clone(), fx0.clone()]),
        ("f cmp", vec![fx0.clone()]),
        ("f addre", vec![fx0.clone(), fx0.clone(), fx0.clone()]),
        ("fl addre", vec![fx0.clone()]),
        ("fa mxa", vec![fx0.clone(), fx0.clone(), fx0.clone()]),
        ("f mxa", vec![fx0.clone()]),
        ("fa rcp", vec![fx0.clone(), fx0.clone()]),
        ("f rcp", vec![fx0.clone()]),
        ("fa mac", vec![fx0.clone(), fx0.clone(), fx0.clone()]),
        ("f mac", vec![fx0.clone()]),
        ("f mac", vec![imm(0), fx0.clone(), fx0.clone()]),
        ("f mac", vec![fx0.clone(), fx0.clone(), fx0.clone()]),
        ("f bogus", vec![fx0.clone(), fx0.clone()]),
        ("fd ftoi", vec![fx0.clone(), fx0.clone()]),
        ("f ftox", vec![fx0.clone()]),
        ("f ftoi", vec![fx0]),
    ];
    assert_err_cases(backend, &mut m, cases);
}

#[test]
#[expect(clippy::too_many_lines, reason = "comprehensive DSP error test table")]
fn exercises_dsp_encode_error_paths() {
    let backend = backend();
    let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Metag));
    let d00 = reg(&mut m, "d0.0");
    let d01 = reg(&mut m, "d0.1");
    let d10 = reg(&mut m, "d1.0");
    let d18 = reg(&mut m, "d1.8");
    let a00 = reg(&mut m, "a0.0");
    let a00_r = r(&mut m, "a0.0");
    let a01_r = r(&mut m, "a0.1");
    let acc00 = reg(&mut m, "ac0.0");
    let aw0 = mem(Some(r(&mut m, "d0aw.0")), None, MEM_NO_UPDATE, None);
    let ar0 = mem(Some(r(&mut m, "d0ar.0")), None, MEM_NO_UPDATE, None);
    let bad = reg(&mut m, "bogus_reg");
    let pc = reg(&mut m, "pc");
    let cpc0 = reg(&mut m, "cpc0");
    let cases: &[(&str, Vec<Operand>)] = &[
        ("dx add", vec![d00.clone(), d01.clone(), d01.clone()]),
        ("dhmi addmi", vec![d00.clone(), d01.clone(), d01.clone()]),
        ("dlne add", vec![d00.clone(), d01.clone(), d01.clone()]),
        ("dlne and", vec![d00.clone(), d01.clone(), d01.clone()]),
        ("dlne lsl", vec![d00.clone(), d01.clone(), d01.clone()]),
        ("dw addeq", vec![d00.clone(), d01.clone(), d01.clone()]),
        ("d addeq", vec![d00.clone()]),
        ("d addeq", vec![d00.clone(), d10.clone(), d01.clone()]),
        ("dr lsleq", vec![d00.clone(), d01.clone(), d01.clone()]),
        ("d t0", vec![a00.clone(), imm(0), imm(0), imm(0)]),
        ("d t0", vec![imm(32), imm(0), imm(0), imm(0)]),
        ("dq t0", vec![imm(0), imm(0), imm(0), imm(0)]),
        ("d t7", vec![imm(0)]),
        ("d tf", vec![imm(0)]),
        ("d t0", vec![imm(0)]),
        (
            "d add",
            vec![
                mem(Some(r(&mut m, "d0aw.0")), None, MEM_PRE_UPDATE, None),
                d00.clone(),
                d01.clone(),
            ],
        ),
        (
            "d add",
            vec![
                mem(Some(r(&mut m, "d0xx.0")), None, MEM_NO_UPDATE, None),
                d00.clone(),
                d01.clone(),
            ],
        ),
        ("d add", vec![a00.clone(), d00.clone(), d01.clone()]),
        ("d add", vec![bad.clone(), d00.clone(), d01.clone()]),
        ("dp mul", vec![aw0.clone(), d00.clone(), d01.clone()]),
        ("d add", vec![ar0.clone(), d00.clone(), d01.clone()]),
        ("d add", vec![imm(0), d00.clone(), d01.clone()]),
        ("d add", vec![d00.clone(), a00.clone(), d01.clone()]),
        ("d add", vec![d00.clone(), bad.clone(), d01.clone()]),
        ("d add", vec![d00.clone(), aw0.clone(), d01.clone()]),
        (
            "d add",
            vec![
                d00.clone(),
                mem(Some(r(&mut m, "d0ar.0")), Some(a00_r), MEM_NO_UPDATE, None),
                d01.clone(),
            ],
        ),
        ("d add", vec![d00.clone(), imm(0), d01.clone()]),
        ("d add", vec![d00.clone(), d01.clone(), pc]),
        ("d add", vec![d00.clone(), d01.clone(), bad]),
        ("d add", vec![d00.clone(), d01.clone(), aw0.clone()]),
        (
            "d add",
            vec![
                d00.clone(),
                d01.clone(),
                mem(Some(r(&mut m, "d0ar.0")), Some(a00_r), MEM_NO_UPDATE, None),
            ],
        ),
        ("d add", vec![d00.clone(), d01.clone(), imm(0)]),
        (
            "dl getd",
            vec![acc00.clone(), mem(Some(a00_r), None, MEM_NO_UPDATE, None)],
        ),
        ("d getd", vec![acc00.clone()]),
        ("d getd", vec![acc00.clone(), d00.clone()]),
        (
            "d getd",
            vec![
                acc00.clone(),
                mem(Some(a00_r), None, MEM_NO_UPDATE, Some(Expr::Integer(4))),
            ],
        ),
        (
            "d getd",
            vec![
                acc00.clone(),
                mem(Some(r(&mut m, "d0.0")), None, MEM_NO_UPDATE, None),
            ],
        ),
        (
            "d getd",
            vec![
                acc00.clone(),
                mem(Some(r(&mut m, "cpc0")), None, MEM_NO_UPDATE, None),
            ],
        ),
        (
            "d getd",
            vec![acc00, mem(Some(a00_r), None, MEM_PRE_UPDATE, None)],
        ),
        (
            "dh getd",
            vec![
                reg(&mut m, "t0"),
                mem(Some(a00_r), None, MEM_NO_UPDATE, None),
            ],
        ),
        (
            "d getd",
            vec![d00.clone(), mem(Some(a00_r), None, MEM_NO_UPDATE, None)],
        ),
        (
            "dh getd",
            vec![aw0, mem(Some(a00_r), None, MEM_NO_UPDATE, None)],
        ),
        (
            "d getd",
            vec![ar0, mem(Some(a00_r), None, MEM_NO_UPDATE, None)],
        ),
        (
            "d getd",
            vec![imm(0), mem(Some(a00_r), None, MEM_NO_UPDATE, None)],
        ),
        (
            "dl mmovd",
            vec![
                reg(&mut m, "ra"),
                mem(Some(a00_r), None, MEM_POST_UPDATE, None),
                imm(2),
            ],
        ),
        (
            "dw mmovd",
            vec![
                reg(&mut m, "ra"),
                mem(Some(a00_r), None, MEM_POST_UPDATE, None),
                imm(2),
            ],
        ),
        ("db mmovd", vec![reg(&mut m, "ra")]),
        (
            "db mmovd",
            vec![
                imm(0),
                mem(Some(a00_r), None, MEM_POST_UPDATE, None),
                imm(2),
            ],
        ),
        (
            "db mmovd",
            vec![
                d00.clone(),
                mem(Some(a00_r), None, MEM_POST_UPDATE, None),
                imm(2),
            ],
        ),
        ("db mmovd", vec![reg(&mut m, "ra"), d00.clone(), imm(2)]),
        (
            "db mmovd",
            vec![
                reg(&mut m, "ra"),
                mem(Some(a00_r), None, MEM_NO_UPDATE, None),
                imm(2),
            ],
        ),
        (
            "db mmovd",
            vec![
                reg(&mut m, "ra"),
                mem(Some(a00_r), None, MEM_POST_UPDATE, None),
                d00.clone(),
            ],
        ),
        (
            "db mmovd",
            vec![
                reg(&mut m, "ra"),
                mem(Some(a00_r), None, MEM_POST_UPDATE, None),
                imm(1),
            ],
        ),
        ("dm xsdw", vec![d00.clone(), d01.clone()]),
        ("d xsdw", vec![d00.clone()]),
        ("d xsdw", vec![imm(0), d00.clone()]),
        ("d xsdw", vec![a00, d00.clone()]),
        ("d xsdw", vec![d00.clone(), d10.clone()]),
        (
            "dth add",
            vec![
                reg(&mut m, "t0"),
                mem(Some(a00_r), None, MEM_NO_UPDATE, None),
            ],
        ),
        (
            "dt bogus",
            vec![
                reg(&mut m, "t0"),
                mem(Some(a00_r), None, MEM_NO_UPDATE, None),
            ],
        ),
        ("dt add", vec![reg(&mut m, "t0")]),
        ("dt add", vec![d00.clone(), d01.clone()]),
        (
            "dt add",
            vec![d00.clone(), mem(Some(a00_r), None, MEM_NO_UPDATE, None)],
        ),
        (
            "dt add",
            vec![
                reg(&mut m, "t0"),
                mem(Some(a00_r), Some(a01_r), MEM_POST_DEC, None),
            ],
        ),
        (
            "dt add",
            vec![
                reg(&mut m, "t0"),
                mem(Some(r(&mut m, "d0.0")), None, MEM_NO_UPDATE, None),
            ],
        ),
        (
            "dt add",
            vec![
                reg(&mut m, "t0"),
                mem(Some(r(&mut m, "cpc0")), None, MEM_NO_UPDATE, None),
            ],
        ),
        (
            "dt add",
            vec![
                reg(&mut m, "t0"),
                mem(Some(a00_r), None, MEM_PRE_UPDATE, None),
            ],
        ),
        ("d bogus", vec![d00.clone()]),
        ("du add", vec![d00.clone(), d01.clone(), d01.clone()]),
        ("d mov", vec![d00.clone()]),
        ("d mov", vec![d00.clone(), d18.clone()]),
        ("d add", vec![d00.clone()]),
        ("d add", vec![d00.clone(), d10.clone(), d01.clone()]),
        ("dm and", vec![d00.clone(), d01.clone(), d01.clone()]),
        ("d and", vec![d00.clone()]),
        ("d and", vec![d00.clone(), d10.clone(), d01.clone()]),
        ("dbr lsl", vec![d00.clone(), d01.clone(), d01.clone()]),
        ("d lsl", vec![d00.clone()]),
        ("d lsl", vec![cpc0, d10.clone(), d01.clone()]),
        ("dpn mul", vec![d00.clone(), d01.clone(), d01.clone()]),
        ("d mul", vec![d00.clone()]),
        ("d mul", vec![d00.clone(), d10.clone(), d01.clone()]),
        ("dm cmp", vec![d00.clone(), d01.clone()]),
        ("d cmp", vec![d00.clone()]),
        ("d cmp", vec![d00.clone(), d18]),
        ("d abs", vec![d00.clone()]),
        ("d abs", vec![d00.clone(), d10.clone()]),
        ("d min", vec![d00.clone()]),
        ("d min", vec![d00, d10, d01]),
    ];
    assert_err_cases(backend, &mut m, cases);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "comprehensive core/FPU/DSP edge-case and error-path coverage"
)]
fn exercises_core_edge_and_error_coverage() {
    let backend = backend();
    let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Metag));
    let d00 = reg(&mut m, "d0.0");
    let d01 = reg(&mut m, "d0.1");
    let d02 = reg(&mut m, "d0.2");
    let d10 = reg(&mut m, "d1.0");
    let a00 = reg(&mut m, "a0.0");
    let a02 = reg(&mut m, "a0.2");
    let a03 = reg(&mut m, "a0.3");
    let a10 = reg(&mut m, "a1.0");
    let a00_r = r(&mut m, "a0.0");
    let a10_r = r(&mut m, "a1.0");
    let fx0 = reg(&mut m, "fx.0");
    let fx1 = reg(&mut m, "fx.1");
    let fx3 = reg(&mut m, "fx.3");
    let fx8 = reg(&mut m, "fx.8");
    let cpc0 = reg(&mut m, "cpc0");
    let pc = reg(&mut m, "pc");
    let rd = reg(&mut m, "rd");
    let ra = reg(&mut m, "ra");
    let rawx = reg(&mut m, "rawx");
    let acc00 = reg(&mut m, "ac0.0");
    let d0ar0 = reg(&mut m, "d0ar.0");
    let d0ar1 = reg(&mut m, "d0ar.1");
    let d1ar0 = reg(&mut m, "d1ar.0");
    let t0 = reg(&mut m, "t0");
    let tz = reg(&mut m, "tz");
    let a0_plain = mem(Some(a00_r), None, MEM_NO_UPDATE, None);
    let a0_post = mem(Some(a00_r), None, MEM_POST_UPDATE, None);
    let sym = Operand::Immediate(Expr::Symbol(m.intern("sym").unwrap()));
    let d0aw0_m = mem(Some(r(&mut m, "d0aw.0")), None, MEM_NO_UPDATE, None);
    let d0ar0_disp = mem(
        Some(r(&mut m, "d0ar.0")),
        None,
        MEM_NO_UPDATE,
        Some(Expr::Integer(4)),
    );
    let d0ar0_bad_inc = mem(
        Some(r(&mut m, "d0ar.0")),
        Some(r(&mut m, "d0bri.0")),
        MEM_POST_UPDATE,
        None,
    );
    let a0_bad_idx = mem(Some(a00_r), Some(a10_r), MEM_POST_UPDATE, None);

    // Positive edge-case round-trips
    encode_rt(
        backend,
        &mut m,
        "lnkgetl",
        vec![d10.clone(), d00.clone(), a0_plain.clone()],
    );
    encode_rt(
        backend,
        &mut m,
        "lnkgetl",
        vec![a10.clone(), a00.clone(), a0_plain.clone()],
    );
    encode_rt(
        backend,
        &mut m,
        "lnkgetl",
        vec![a00.clone(), a10, a0_plain.clone()],
    );
    encode_rt(
        backend,
        &mut m,
        "lsl",
        vec![d00.clone(), d01.clone(), d10.clone()],
    );
    encode_rt(
        backend,
        &mut m,
        "setl",
        vec![a0_plain.clone(), fx0.clone(), fx1.clone()],
    );
    encode_rt(
        backend,
        &mut m,
        "dcache",
        vec![a0_plain.clone(), d00.clone()],
    );
    for count in 5..=8 {
        let mut ops = vec![ra.clone(); count];
        ops.push(a0_post.clone());
        encode_rt(backend, &mut m, "mmovd", ops);
    }
    encode_rt(backend, &mut m, "d mov", vec![d1ar0, d10.clone()]);
    encode_rt(
        backend,
        &mut m,
        "dp mul",
        vec![d00.clone(), d01.clone(), d02.clone()],
    );
    encode_rt(
        backend,
        &mut m,
        "dt xorq",
        vec![
            d00.clone(),
            d01.clone(),
            d02.clone(),
            a02.clone(),
            t0.clone(),
            a0_plain.clone(),
        ],
    );
    encode_rt(
        backend,
        &mut m,
        "dt addt8",
        vec![
            d00.clone(),
            d01.clone(),
            d02.clone(),
            t0.clone(),
            a0_plain.clone(),
        ],
    );
    encode_rt(
        backend,
        &mut m,
        "dt subb8",
        vec![
            d00.clone(),
            d01.clone(),
            d02.clone(),
            t0.clone(),
            a0_plain.clone(),
        ],
    );

    // Unallocated DSP decode edge cases
    for w in [0x2000_0180_u32, 0x7000_0180, 0x7000_01A0] {
        let (_dec, canonical) = decode_rt_word(backend, &mut m, w);
        assert!(!canonical, "expected 0x{w:08X} to fall back to insn32");
    }

    // Error paths
    let cases: &[(&str, Vec<Operand>)] = &[
        (
            "lnkgetb",
            vec![
                d00.clone(),
                mem(Some(a00_r), None, MEM_NO_UPDATE, Some(Expr::Integer(-1))),
            ],
        ),
        (
            "lnkgetb",
            vec![
                d00.clone(),
                mem(Some(a00_r), None, MEM_NO_UPDATE, Some(Expr::Integer(32))),
            ],
        ),
        (
            "andq",
            vec![cpc0.clone(), d00.clone(), d01.clone(), a02.clone()],
        ),
        ("andq", vec![d00.clone(), d01.clone(), imm(1), a03]),
        (
            "andq",
            vec![d10.clone(), d01.clone(), d02.clone(), a02.clone()],
        ),
        ("lsl", vec![d00.clone(), d01.clone(), rd.clone()]),
        ("min", vec![d00.clone(), d01.clone(), rd.clone()]),
        ("lnksetl", vec![a0_plain.clone(), d00.clone(), d01.clone()]),
        ("lnksetl", vec![a0_plain.clone(), pc.clone(), pc]),
        ("setdeq", vec![a0_plain.clone(), ra.clone()]),
        ("setl", vec![a0_plain.clone(), d00.clone(), d01.clone()]),
        ("getd", vec![ra.clone(), a0_plain.clone()]),
        ("setd", vec![a0_plain.clone(), ra.clone()]),
        ("cachewl", vec![a0_plain.clone(), d00.clone()]),
        ("cachewl", vec![a0_plain.clone(), d00.clone(), d01.clone()]),
        ("cacherd", vec![cpc0.clone(), a0_plain.clone()]),
        ("msetd", vec![a0_post.clone(), cpc0.clone()]),
        ("mgetl", vec![fx1.clone(), fx3, a0_post.clone()]),
        ("mgetd", vec![fx0.clone(), d01.clone(), a0_post.clone()]),
        ("mgetl", vec![fx0.clone(), fx1, a0_post.clone()]),
        ("mgetd", vec![fx0.clone(), fx8, a0_post.clone()]),
        ("msetd", vec![a0_post.clone(), d00.clone(), cpc0]),
        (
            "msetl",
            vec![
                a0_post.clone(),
                d00.clone(),
                d10.clone(),
                d01.clone(),
                d02.clone(),
            ],
        ),
        ("db mmovd", vec![d00.clone(), rd.clone()]),
        ("dw mmovd", vec![fx0, rd]),
        ("d mmovd", vec![ra.clone(), ra.clone(), a0_post.clone()]),
        ("mmovd", vec![d00.clone(), d00.clone(), a0_post.clone()]),
        ("mmovd", vec![ra, rawx, a0_post]),
        ("d add", vec![d00.clone(), d00.clone(), sym.clone()]),
        ("d lsl", vec![d00.clone(), d01.clone(), sym]),
        ("d add", vec![d00.clone(), d0ar0_disp, d01.clone()]),
        ("d add", vec![d00.clone(), d0ar0_bad_inc, d01.clone()]),
        ("d getd", vec![d0ar0.clone(), a0_bad_idx]),
        ("d and", vec![d00.clone(), d01.clone(), imm(0)]),
        ("d t0", vec![a0_plain.clone(), imm(0), imm(0)]),
        (
            "d andq",
            vec![d00.clone(), d01.clone(), d02.clone(), imm(0)],
        ),
        ("d andq", vec![d00.clone(), d01.clone(), d02.clone(), a00]),
        ("dh getd", vec![d0ar0.clone(), a0_plain.clone()]),
        ("d getl", vec![d0ar0.clone(), d0ar1, a0_plain.clone()]),
        ("dt add", vec![]),
        ("dt add", vec![tz, a0_plain.clone()]),
        (
            "dt mov",
            vec![
                d00.clone(),
                reg(&mut m, "d1.8"),
                t0.clone(),
                a0_plain.clone(),
            ],
        ),
        (
            "dt add",
            vec![
                d00.clone(),
                d10.clone(),
                d01.clone(),
                t0.clone(),
                a0_plain.clone(),
            ],
        ),
        ("dt add", vec![d00.clone(), t0.clone(), a0_plain.clone()]),
        ("dmt and", vec![t0.clone(), a0_plain.clone()]),
        (
            "dt and",
            vec![
                d00.clone(),
                d10.clone(),
                d01.clone(),
                t0.clone(),
                a0_plain.clone(),
            ],
        ),
        ("dt and", vec![d00.clone(), t0.clone(), a0_plain.clone()]),
        ("dmt andq", vec![t0.clone(), a0_plain.clone()]),
        (
            "dt andq",
            vec![
                d00.clone(),
                d10.clone(),
                d01.clone(),
                a02.clone(),
                t0.clone(),
                a0_plain.clone(),
            ],
        ),
        ("dt andq", vec![d00.clone(), t0.clone(), a0_plain.clone()]),
        ("dqt addb8", vec![t0.clone(), a0_plain.clone()]),
        (
            "dt addb8",
            vec![
                d00.clone(),
                d10.clone(),
                d01.clone(),
                t0.clone(),
                a0_plain.clone(),
            ],
        ),
        ("dt addb8", vec![d00.clone(), t0.clone(), a0_plain.clone()]),
        ("dmt lsl", vec![t0.clone(), a0_plain.clone()]),
        (
            "dt lsl",
            vec![
                d00.clone(),
                d10.clone(),
                imm(1),
                t0.clone(),
                a0_plain.clone(),
            ],
        ),
        (
            "dt lsl",
            vec![
                d00.clone(),
                d01.clone(),
                d10.clone(),
                t0.clone(),
                a0_plain.clone(),
            ],
        ),
        ("dt lsl", vec![d00.clone(), t0.clone(), a0_plain.clone()]),
        ("dqt mul", vec![t0.clone(), a0_plain.clone()]),
        (
            "dt mul",
            vec![
                d00.clone(),
                d10.clone(),
                d01.clone(),
                t0.clone(),
                a0_plain.clone(),
            ],
        ),
        ("dt mul", vec![d00.clone(), t0.clone(), a0_plain.clone()]),
        ("dmt cmp", vec![t0.clone(), a0_plain.clone()]),
        (
            "dt cmp",
            vec![
                d00.clone(),
                reg(&mut m, "d1.8"),
                t0.clone(),
                a0_plain.clone(),
            ],
        ),
        (
            "dt abs",
            vec![d00.clone(), d10.clone(), t0.clone(), a0_plain.clone()],
        ),
        (
            "dt min",
            vec![
                d00.clone(),
                d10.clone(),
                d01.clone(),
                t0.clone(),
                a0_plain.clone(),
            ],
        ),
        ("dt cmp", vec![d00.clone(), t0, a0_plain]),
        ("dm add", vec![d00.clone(), d00.clone(), imm(1)]),
        ("d add", vec![d0aw0_m.clone(), d0aw0_m, imm(1)]),
        ("dm mov", vec![d0ar0.clone(), d00.clone()]),
        ("d mov", vec![d0ar0.clone(), d10.clone()]),
        ("dm mov", vec![d00.clone(), d0ar0.clone()]),
        ("d mov", vec![d10.clone(), d0ar0]),
        (
            "dm andq",
            vec![d00.clone(), d01.clone(), d02.clone(), a02.clone()],
        ),
        ("d andq", vec![d00.clone()]),
        ("d andq", vec![d00.clone(), d10.clone(), d01.clone(), a02]),
        ("d lsl", vec![reg(&mut m, "cpc0"), d10.clone(), imm(1)]),
        ("d lsl", vec![d00, d01.clone(), d10]),
        ("d add", vec![acc00, d01, d02]),
    ];
    assert_err_cases(backend, &mut m, cases);
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::similar_names,
    reason = "verifies extended FPU, cross-unit, and DSP template encodings with register-named bindings"
)]
fn verifies_extended_fpu_cross_unit_and_dsp_encodings() {
    let backend = backend();
    let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Metag));
    let d00 = reg(&mut m, "d0re0");
    let d01 = reg(&mut m, "d0.1");
    let d02 = reg(&mut m, "d0.2");
    let d03 = reg(&mut m, "d0.3");
    let d07 = reg(&mut m, "d0.7");
    let d10 = reg(&mut m, "d1re0");
    let d12 = reg(&mut m, "d1.2");
    let d17 = reg(&mut m, "d1.7");
    let a00 = reg(&mut m, "a0.0");
    let a01 = reg(&mut m, "a0.1");
    let a02 = reg(&mut m, "a0.2");
    let a03 = reg(&mut m, "a0.3");
    let a07 = reg(&mut m, "a0.7");
    let a0frp = reg(&mut m, "a0frp");
    let a1lbp = reg(&mut m, "a1lbp");
    let a13 = reg(&mut m, "a1.3");
    let a17 = reg(&mut m, "a1.7");
    let cpc0 = reg(&mut m, "cpc0");
    let cpc1 = reg(&mut m, "cpc1");
    let pc = reg(&mut m, "pc");
    let txenable = reg(&mut m, "txenable");
    let txstat = reg(&mut m, "txstat");
    let ttexec = reg(&mut m, "ttexec");
    let fx0 = reg(&mut m, "fx.0");
    let fx1 = reg(&mut m, "fx.1");
    let fx2 = reg(&mut m, "fx.2");
    let fx3 = reg(&mut m, "fx.3");
    let fx4 = reg(&mut m, "fx.4");
    let fx6 = reg(&mut m, "fx.6");
    let ac00 = reg(&mut m, "ac0.0");
    let ac10 = reg(&mut m, "ac1.0");
    let t3 = reg(&mut m, "t3");
    let t5 = reg(&mut m, "t5");
    let t7 = reg(&mut m, "t7");

    // FPU conversions (0xF2)
    assert_eq!(
        encode_rt(backend, &mut m, "f dtof", vec![fx6.clone(), fx1.clone()]),
        0xF230_4121
    );
    assert_eq!(
        encode_rt(backend, &mut m, "f ftod", vec![fx0.clone(), fx2.clone()]),
        0xF200_8101
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "f dtoxl",
            vec![fx2.clone(), fx4.clone(), imm(6)],
        ),
        0xF211_06A0
    );
    assert_eq!(
        encode_rt(backend, &mut m, "f dtoxl", vec![fx4.clone(), fx6, imm(63)],),
        0xF221_BFA0
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "f xltod",
            vec![fx2.clone(), fx4.clone(), imm(7)],
        ),
        0xF211_07A1
    );
    assert_eq!(
        encode_rt(backend, &mut m, "fz ftoi", vec![fx1.clone(), fx2.clone()]),
        0xF208_B100
    );
    assert_eq!(
        encode_rt(backend, &mut m, "fz dtol", vec![fx2.clone(), fx4.clone()]),
        0xF211_3320
    );
    assert_eq!(
        encode_rt(backend, &mut m, "fz dtoi", vec![fx2.clone(), fx4.clone()]),
        0xF211_3120
    );
    // FZ is no-op on FTOX/DTOX/DTOXL
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "fz dtoxl",
            vec![fx2.clone(), fx4.clone(), imm(6)],
        ),
        0xF211_06A0
    );

    // F/FD/FL prefix on core GP ALU & cross-unit FX ops
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "f add",
            vec![fx0.clone(), d00.clone(), d00.clone()],
        ),
        0x0400_0120
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "f add",
            vec![fx0.clone(), d01.clone(), d12],
        ),
        0x0400_5521
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "f add",
            vec![fx0.clone(), d01.clone(), imm(5)],
        ),
        0x0600_4172
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "f sub",
            vec![fx0.clone(), d01.clone(), d02.clone()],
        ),
        0x1400_4520
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "f mul",
            vec![fx0.clone(), d01.clone(), d02.clone()],
        ),
        0x6400_4472
    );
    assert_eq!(
        encode_rt(backend, &mut m, "f mov", vec![fx0.clone(), d01.clone()]),
        0xA308_0520
    );
    assert_eq!(
        encode_rt(backend, &mut m, "f mov", vec![d01.clone(), fx2.clone()]),
        0xA310_6420
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "f add",
            vec![d01.clone(), d02.clone(), d03.clone()],
        ),
        0x0008_8600
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "f min",
            vec![d01.clone(), d02.clone(), d03.clone()],
        ),
        0x7008_8620
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "f max",
            vec![d01.clone(), d02.clone(), d03.clone()],
        ),
        0x7008_8624
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "fd or",
            vec![d01.clone(), d02.clone(), d03],
        ),
        0x3008_8600
    );

    // FPU memory operations
    let d1_pre_d1 = mem(
        Some(r(&mut m, "d1re0")),
        Some(r(&mut m, "d1re0")),
        MEM_PRE_UPDATE,
        None,
    );
    let d0_add_d07 = mem(
        Some(r(&mut m, "d0re0")),
        Some(r(&mut m, "d0.7")),
        MEM_NO_UPDATE,
        None,
    );
    let a0stp_8 = mem(
        Some(r(&mut m, "a0stp")),
        None,
        MEM_NO_UPDATE,
        Some(Expr::Integer(8)),
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "f setb",
            vec![d1_pre_d1.clone(), fx0.clone()],
        ),
        0xB000_00D2
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "f getb",
            vec![fx0.clone(), d1_pre_d1.clone()],
        ),
        0xC000_00D2
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "f setw",
            vec![d0_add_d07.clone(), fx0.clone()],
        ),
        0xB100_0E32
    );
    assert_eq!(
        encode_rt(backend, &mut m, "f getw", vec![fx0.clone(), d0_add_d07],),
        0xC100_0E32
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "f setd",
            vec![d1_pre_d1.clone(), fx0.clone()],
        ),
        0xB400_00D2
    );
    assert_eq!(
        encode_rt(backend, &mut m, "f getd", vec![fx0.clone(), d1_pre_d1]),
        0xC400_00D2
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "f setl",
            vec![a0stp_8.clone(), fx2.clone(), fx3.clone()],
        ),
        0xB710_0172
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "f getl",
            vec![fx2.clone(), fx3, a0stp_8.clone()],
        ),
        0xC710_0172
    );
    // Odd adjacent FX pair (FX.1, FX.2)
    encode_rt(
        backend,
        &mut m,
        "getl",
        vec![fx1.clone(), fx2.clone(), a0stp_8.clone()],
    );

    // Core cross-unit shifts (0x54..0x5F)
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "lsl",
            vec![pc.clone(), d00.clone(), d07.clone()],
        ),
        0x5400_0E2A
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "lsr",
            vec![pc.clone(), d07.clone(), d00.clone()],
        ),
        0x5401_C06A
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "lsls",
            vec![pc.clone(), d00.clone(), d07.clone()],
        ),
        0x5C00_0E2A
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "lsrs",
            vec![pc.clone(), d07.clone(), d00.clone()],
        ),
        0x5C01_C06A
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "asr",
            vec![txenable.clone(), d00.clone(), d00.clone()],
        ),
        0x5400_00E0
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "asrs",
            vec![txenable.clone(), d00.clone(), d00.clone()],
        ),
        0x5C00_00E0
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "lsl",
            vec![pc.clone(), d00.clone(), imm(5)],
        ),
        0x5600_0A2A
    );

    // Core cross-unit MULW/MULD (0x64..0x67)
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "mulw",
            vec![pc.clone(), d00.clone(), d07.clone()],
        ),
        0x6400_0E2A
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "muld",
            vec![d10.clone(), d00.clone(), d00.clone()],
        ),
        0x6400_0064
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "muld",
            vec![pc.clone(), d00.clone(), a13.clone()],
        ),
        0x6400_066B
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "mulweq",
            vec![d01.clone(), d02.clone(), a13.clone()],
        ),
        0x6408_8603
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "mulw",
            vec![pc.clone(), d00.clone(), imm(5)],
        ),
        0x6600_016A
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "muld",
            vec![d10.clone(), d00.clone(), imm(5)],
        ),
        0x6600_0165
    );

    // DSP shifts with cross-unit destination
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d lsr",
            vec![d10.clone(), d00.clone(), d07.clone()],
        ),
        0x5400_0F64
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d lsl",
            vec![ttexec, d00.clone(), d00.clone()],
        ),
        0x5400_0130
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d lsls",
            vec![d10.clone(), d00.clone(), d00.clone()],
        ),
        0x5C00_0124
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d lsrs",
            vec![txstat.clone(), d00.clone(), d00.clone()],
        ),
        0x5C00_016E
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d asl",
            vec![pc.clone(), d00.clone(), d07.clone()],
        ),
        0x5400_0FAA
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d asls",
            vec![txstat.clone(), ac00.clone(), d00.clone()],
        ),
        0x5C04_01AF
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d asr",
            vec![txstat, d00.clone(), d07.clone()],
        ),
        0x5400_0FEE
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d asrs",
            vec![d10.clone(), ac00.clone(), d00.clone()],
        ),
        0x5C04_01E5
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d lsl",
            vec![pc.clone(), d00.clone(), imm(5)],
        ),
        0x5600_0B2A
    );
    // Cross-unit DSP shift note: <cc> ORs CC<<1 into bits 4:1
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d lslne",
            vec![pc.clone(), d00.clone(), d00.clone()],
        ),
        0x5400_012E
    );

    // DSP O2R = 1 cross-unit Rs2
    let d0ar0 = mem(Some(r(&mut m, "d0ar.0")), None, MEM_NO_UPDATE, None);
    let d0aw0 = mem(Some(r(&mut m, "d0aw.0")), None, MEM_NO_UPDATE, None);
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d add",
            vec![d00.clone(), d00.clone(), a1lbp.clone()],
        ),
        0x0000_0301
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "do sub",
            vec![d00.clone(), d00.clone(), a1lbp.clone()],
        ),
        0x1000_0321
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "do adds",
            vec![d00.clone(), d00.clone(), a1lbp.clone()],
        ),
        0x0800_0321
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dmo subs",
            vec![d00.clone(), d00.clone(), a17.clone()],
        ),
        0x1800_0F29
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d mul",
            vec![d00.clone(), d00.clone(), a17.clone()],
        ),
        0x6000_0F01
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dm mul",
            vec![d00.clone(), d00.clone(), d17],
        ),
        0x6000_1F09
    );
    assert_eq!(
        encode_rt(backend, &mut m, "dl neg", vec![d00.clone(), a17.clone()],),
        0x1000_0F15
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d or",
            vec![d00.clone(), d00.clone(), d10.clone()],
        ),
        0x3000_1101
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d ors",
            vec![d00.clone(), d0ar0.clone(), d10.clone()],
        ),
        0x3804_1101
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d xor",
            vec![d00.clone(), d07.clone(), a07.clone()],
        ),
        0x4001_FF01
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d xors",
            vec![d00.clone(), d00.clone(), d10.clone()],
        ),
        0x4800_1101
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d ands",
            vec![d00.clone(), d00.clone(), a17.clone()],
        ),
        0x2800_0F01
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d andq",
            vec![d00.clone(), d07.clone(), a17.clone(), a02.clone()],
        ),
        0x2001_CF41
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d andsq",
            vec![d00.clone(), d00.clone(), a07, a02.clone()],
        ),
        0x2800_3F41
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d orq",
            vec![d00.clone(), d00.clone(), a13.clone(), a02.clone()],
        ),
        0x3000_0741
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d orsq",
            vec![d00.clone(), d00.clone(), a1lbp.clone(), a02.clone()],
        ),
        0x3800_0341
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d xorq",
            vec![d00.clone(), d07.clone(), a17.clone(), a02.clone()],
        ),
        0x4001_CF41
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d xorsq",
            vec![d00.clone(), d00.clone(), a13.clone(), a02.clone()],
        ),
        0x4800_0741
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d orq",
            vec![d10.clone(), d10.clone(), a03, a13],
        ),
        0x3100_37C1
    );

    // Core CPC0/CPC1 & NV
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "addnv",
            vec![txenable.clone(), a0frp.clone(), cpc0.clone()],
        ),
        0x8400_601E
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "subnv",
            vec![txenable.clone(), a0frp, cpc0.clone()],
        ),
        0x8C00_601E
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "addnv",
            vec![txenable.clone(), a1lbp.clone(), cpc1.clone()],
        ),
        0x8500_601E
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "subnv",
            vec![txenable, a1lbp, cpc1.clone()],
        ),
        0x8D00_601E
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "addnv",
            vec![pc, a01.clone(), cpc0.clone()],
        ),
        0x8400_60BE
    );
    assert_eq!(
        encode_rt(backend, &mut m, "add", vec![a01, cpc0.clone(), imm(4)],),
        0x8288_0020
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "sub",
            vec![a02.clone(), cpc0.clone(), imm(4)],
        ),
        0x8A90_0020
    );
    assert_eq!(
        encode_rt(backend, &mut m, "addeq", vec![a02, cpc0.clone(), imm(4)],),
        0x8614_0102
    );
    let a11 = reg(&mut m, "a1.1");
    encode_rt(backend, &mut m, "add", vec![a11, cpc1, imm(4)]);

    // Conditional DSP ALU, Shifts, and Dual-Condition Prefixes
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d subnv",
            vec![d00.clone(), d00.clone(), a17.clone()],
        ),
        0x1400_0FFF
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d subnv",
            vec![d0aw0.clone(), d0ar0.clone(), a17],
        ),
        0x1484_0FFF
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d addeq",
            vec![d00.clone(), d00.clone(), d01.clone()],
        ),
        0x0400_03E2
    );
    encode_rt(
        backend,
        &mut m,
        "d addseq",
        vec![d00.clone(), d00.clone(), d01.clone()],
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d asrsnv",
            vec![d00.clone(), d00.clone(), d00.clone()],
        ),
        0x5C00_01DE
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d asrnv",
            vec![d00.clone(), d00.clone(), d00.clone()],
        ),
        0x5400_01DE
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d aslsnv",
            vec![d00.clone(), ac00.clone(), d00.clone()],
        ),
        0x5C04_019F
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d asrnv",
            vec![d00.clone(), d00.clone(), imm(5)],
        ),
        0x5600_0BDE
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dhne addpl",
            vec![d00.clone(), d00.clone(), d07.clone()],
        ),
        0x0400_0FEC
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dlne addne",
            vec![d00.clone(), d07.clone(), d0ar0.clone()],
        ),
        0x0401_E1E4
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dlls addls",
            vec![d00.clone(), d00.clone(), d0ar0.clone()],
        ),
        0x0400_21F4
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dllne addne",
            vec![d00.clone(), d00.clone(), d07.clone()],
        ),
        0x0400_0FF4
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dlpl addpl",
            vec![d00.clone(), d00.clone(), d07],
        ),
        0x0400_0FFC
    );

    // Template operations with DSP RAM addresses
    let d0aw0_inc = mem(Some(r(&mut m, "d0aw.0")), None, MEM_POST_UPDATE, None);
    let d0aw0_i0 = mem(
        Some(r(&mut m, "d0aw.0")),
        Some(r(&mut m, "d0awi.0")),
        MEM_POST_UPDATE,
        None,
    );
    let d0aw0_i1 = mem(
        Some(r(&mut m, "d0aw.0")),
        Some(r(&mut m, "d0awi.1")),
        MEM_POST_UPDATE,
        None,
    );
    let d1bw1 = mem(Some(r(&mut m, "d1bw.1")), None, MEM_NO_UPDATE, None);
    let d1bw1_i1 = mem(
        Some(r(&mut m, "d1bw.1")),
        Some(r(&mut m, "d1bwi.1")),
        MEM_POST_UPDATE,
        None,
    );
    let d0br1_i1 = mem(
        Some(r(&mut m, "d0br.1")),
        Some(r(&mut m, "d0bri.1")),
        MEM_POST_UPDATE,
        None,
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "drt lsr",
            vec![
                d00.clone(),
                d00.clone(),
                d00.clone(),
                d0aw0_inc.clone(),
                t5.clone(),
            ],
        ),
        0x508E_0B46
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "drt lsrs",
            vec![
                d00.clone(),
                d00.clone(),
                d00.clone(),
                d0aw0.clone(),
                t5.clone(),
            ],
        ),
        0x5886_0B46
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "drt lsl",
            vec![
                d00.clone(),
                d00.clone(),
                d00.clone(),
                d0aw0_inc.clone(),
                t5.clone(),
            ],
        ),
        0x508E_0B06
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "drt asl",
            vec![
                d00.clone(),
                d00.clone(),
                d00.clone(),
                d0aw0_inc.clone(),
                t5.clone(),
            ],
        ),
        0x508E_0B86
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "drt asr",
            vec![
                d00.clone(),
                d00.clone(),
                d00.clone(),
                d0aw0_inc.clone(),
                t5.clone(),
            ],
        ),
        0x508E_0BC6
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "drt lsr",
            vec![
                d00.clone(),
                ac00.clone(),
                d00.clone(),
                d0aw0_inc.clone(),
                t5.clone(),
            ],
        ),
        0x508E_0B47
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dgt asrs",
            vec![d00.clone(), ac00, d00.clone(), d0aw0_i0.clone(), t3,],
        ),
        0x5896_07CB
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dbt asls",
            vec![d10.clone(), ac10, d10.clone(), d1bw1_i1, t7],
        ),
        0x59FE_0F8F
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dt add",
            vec![d00.clone(), d00.clone(), d00.clone(), d0aw0_i1, t5.clone(),],
        ),
        0x009E_0B02
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dt add",
            vec![
                d10.clone(),
                d10.clone(),
                d10.clone(),
                d1bw1.clone(),
                t5.clone(),
            ],
        ),
        0x01E6_0B02
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dt add",
            vec![
                d00.clone(),
                d00.clone(),
                d00.clone(),
                t5.clone(),
                d0ar0.clone(),
            ],
        ),
        0x0086_2B02
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dt add",
            vec![d00.clone(), d00.clone(), d00.clone(), t5.clone(), d0br1_i1,],
        ),
        0x00FE_2B02
    );
    // DWT on DSP RAM emits identical word to DT (W sets neither bit 0 nor bit 5)
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dwt add",
            vec![
                d00.clone(),
                d00.clone(),
                d00.clone(),
                d0aw0_inc.clone(),
                t5.clone(),
            ],
        ),
        0x008E_0B02
    );

    // DSP 0xAA extended bit ops
    let d0ar0_inc = mem(Some(r(&mut m, "d0ar.0")), None, MEM_POST_UPDATE, None);
    let d0ar0_i0 = mem(
        Some(r(&mut m, "d0ar.0")),
        Some(r(&mut m, "d0ari.0")),
        MEM_POST_UPDATE,
        None,
    );
    let d1bw1_inc = mem(Some(r(&mut m, "d1bw.1")), None, MEM_POST_UPDATE, None);
    let d1br1_i1 = mem(
        Some(r(&mut m, "d1br.1")),
        Some(r(&mut m, "d1bri.1")),
        MEM_POST_UPDATE,
        None,
    );
    let d1br0 = mem(Some(r(&mut m, "d1br.0")), None, MEM_NO_UPDATE, None);
    let d0aw1 = mem(Some(r(&mut m, "d0aw.1")), None, MEM_NO_UPDATE, None);
    let d0br0_inc = mem(Some(r(&mut m, "d0br.0")), None, MEM_POST_UPDATE, None);
    let d1aw0_i1 = mem(
        Some(r(&mut m, "d1aw.0")),
        Some(r(&mut m, "d1awi.1")),
        MEM_POST_UPDATE,
        None,
    );
    let d1ar1 = mem(Some(r(&mut m, "d1ar.1")), None, MEM_NO_UPDATE, None);
    assert_eq!(
        encode_rt(backend, &mut m, "d xsdw", vec![d0aw0.clone(), d00.clone()]),
        0xAA80_0102
    );
    assert_eq!(
        encode_rt(backend, &mut m, "d xsdw", vec![d0aw0_inc, d0ar0],),
        0xAA8C_0102
    );
    assert_eq!(
        encode_rt(backend, &mut m, "d xsdw", vec![d0aw0_i0, d0ar0_i0.clone()],),
        0xAA94_8102
    );
    assert_eq!(
        encode_rt(backend, &mut m, "d xsdw", vec![d1bw1_inc.clone(), d1br1_i1],),
        0xAAEF_C103
    );
    assert_eq!(
        encode_rt(backend, &mut m, "d rtdsw", vec![d0aw0.clone(), d0ar0_i0],),
        0xAA84_810E
    );
    assert_eq!(
        encode_rt(backend, &mut m, "dl xsdsb", vec![d0aw0, d0ar0_inc]),
        0xAA84_4118
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dl xsdsb",
            vec![d1bw1.clone(), d10.clone()]
        ),
        0xAAE0_0119
    );
    assert_eq!(
        encode_rt(backend, &mut m, "d xsdb", vec![d1bw1_inc, d1br0]),
        0xAAEE_0101
    );
    assert_eq!(
        encode_rt(backend, &mut m, "dl xsdsw", vec![d0aw1, d0br0_inc]),
        0xAAA6_411A
    );
    assert_eq!(
        encode_rt(backend, &mut m, "dl rtdw", vec![d1aw0_i1, d1ar1]),
        0xAA9D_0117
    );

    // Extended FPU/cross-unit/DSP error cases for 100% branch coverage
    let err_cases: &[(&str, Vec<Operand>)] = &[
        // FPU prefix & conversion errors
        ("f dtoxl", vec![fx2.clone(), fx4, imm(64)]),
        ("f dtoxl", vec![fx2.clone()]),
        ("fz ftod", vec![fx0.clone(), fx2.clone()]),
        ("f rcp", vec![imm(0), fx0.clone()]),
        ("f abs", vec![fx0.clone(), fx1.clone(), fx2.clone()]),
        ("f add", vec![fx0.clone(), fx1.clone()]),
        ("f min", vec![fx0.clone(), fx1.clone()]),
        ("f add", vec![d00.clone(), fx0.clone(), fx1.clone()]),
        ("f add", vec![fx0.clone(), fx1.clone(), d02.clone()]),
        ("f cmp", vec![fx1, d02.clone()]),
        ("f muz", vec![fx0.clone(), d01.clone(), d02.clone()]),
        ("f rcp", vec![d01.clone(), d02]),
        ("f getl", vec![fx0.clone(), a0stp_8.clone()]),
        ("f getl", vec![d00.clone(), d10.clone(), a0stp_8.clone()]),
        ("f getl", vec![fx0.clone(), fx2.clone(), a0stp_8.clone()]),
        ("f setl", vec![a0stp_8.clone(), fx0.clone()]),
        ("f setl", vec![a0stp_8, fx0, fx2]),
        // Core cross-unit shift & mul error cases
        ("lsl", vec![reg(&mut m, "pc"), d00.clone(), d10]),
        ("mulweq", vec![d00.clone(), imm(1)]),
        ("mulw", vec![a00.clone(), imm(1)]),
        // DSP unit mismatch cases
        (
            "d add",
            vec![d00.clone(), d01.clone(), reg(&mut m, "ac1.0")],
        ),
        (
            "d add",
            vec![
                d00.clone(),
                d01.clone(),
                mem(Some(r(&mut m, "d1ar.0")), None, MEM_NO_UPDATE, None),
            ],
        ),
        ("d lsl", vec![d1bw1.clone(), d00.clone(), d01]),
        // CPC error cases
        ("add", vec![a00.clone(), cpc0.clone(), imm(100_000)]),
        ("add", vec![a00.clone(), reg(&mut m, "cpc1"), imm(400)]),
        ("addt", vec![a00, cpc0, imm(-1)]),
        // DSP RAM template unit mismatch & missing base
        (
            "dt add",
            vec![d00.clone(), d00.clone(), d00, d1bw1, t5.clone()],
        ),
        ("dt add", vec![mem(None, None, MEM_NO_UPDATE, None), t5]),
    ];
    assert_err_cases(backend, &mut m, err_cases);
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::similar_names,
    reason = "verifies register-alias, port-move, branch, and DSP accumulator edge cases"
)]
fn verifies_port_alias_branch_and_dsp_edge_cases() {
    let backend = backend();
    let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Metag));
    let d00 = reg(&mut m, "d0re0");
    let d01 = reg(&mut m, "d0.1");
    let d02 = reg(&mut m, "d0.2");
    let d05 = reg(&mut m, "d0.5");
    let d07 = reg(&mut m, "d0.7");
    let d016 = reg(&mut m, "d0.16");
    let d017 = reg(&mut m, "d0.17");
    let d018 = reg(&mut m, "d0.18");
    let d10 = reg(&mut m, "d1re0");
    let d11 = reg(&mut m, "d1.1");
    let d12 = reg(&mut m, "d1.2");
    let d13 = reg(&mut m, "d1.3");
    let d15 = reg(&mut m, "d1.5");
    let d17 = reg(&mut m, "d1.7");
    let a01 = reg(&mut m, "a0.1");
    let a02 = reg(&mut m, "a0.2");
    let a07 = reg(&mut m, "a0.7");
    let a0frp = reg(&mut m, "a0frp");
    let a1lbp = reg(&mut m, "a1lbp");
    let a13 = reg(&mut m, "a1.3");
    let a17 = reg(&mut m, "a1.7");
    let cpc0 = reg(&mut m, "cpc0");
    let cpc1 = reg(&mut m, "cpc1");
    let pc = reg(&mut m, "pc");
    let pcx = reg(&mut m, "pcx");
    let rd = reg(&mut m, "rd");
    let ra = reg(&mut m, "ra");
    let ram8x = reg(&mut m, "ram8x");
    let rawz = reg(&mut m, "rawz");
    let txenable = reg(&mut m, "txenable");
    let txidlecyc = reg(&mut m, "txidlecyc");
    let txstat = reg(&mut m, "txstat");
    let txgpioi = reg(&mut m, "txgpioi");
    let txgpioo = reg(&mut m, "txgpioo");
    let ttexec = reg(&mut m, "ttexec");
    let ttrec = reg(&mut m, "ttrec");
    let gtexec = reg(&mut m, "gtexec");
    let fx0 = reg(&mut m, "fx.0");
    let fx1 = reg(&mut m, "fx.1");
    let fx2 = reg(&mut m, "fx.2");
    let fx3 = reg(&mut m, "fx.3");
    let fx4 = reg(&mut m, "fx.4");
    let fx6 = reg(&mut m, "fx.6");
    let fx7 = reg(&mut m, "fx.7");
    let ac00 = reg(&mut m, "ac0.0");
    let ac02 = reg(&mut m, "ac0.2");
    let ac10 = reg(&mut m, "ac1.0");
    let ac13 = reg(&mut m, "ac1.3");
    let t0 = reg(&mut m, "t0");
    let t1 = reg(&mut m, "t1");
    let a00_post = mem(Some(r(&mut m, "a0.0")), None, MEM_POST_UPDATE, None);
    let d11_post = mem(Some(r(&mut m, "d1.1")), None, MEM_POST_UPDATE, None);

    // Register aliases
    assert_eq!(
        encode_rt(backend, &mut m, "movgt", vec![d00.clone(), txgpioi]),
        0xA328_1C3A
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "addge",
            vec![txgpioo, d00.clone(), a17.clone()],
        ),
        0x0438_0EF7
    );
    assert_eq!(
        encode_rt(backend, &mut m, "movt", vec![txidlecyc, imm(0x7FFF)]),
        0xA9FB_FFF9
    );
    assert_eq!(
        encode_rt(backend, &mut m, "movl", vec![rawz.clone(), d11_post]),
        0xC7C8_41CD
    );
    assert_eq!(
        encode_rt(backend, &mut m, "mmovd", vec![rawz.clone(), rawz, a00_post],),
        0xCAC8_00E0
    );

    // Conditional MULW<cc>/MULD<cc> imm8 (0x66/0x67)
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "mulwpl",
            vec![d00.clone(), d00.clone(), imm(0xFF)],
        ),
        0x6600_3FCC
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "mulwnv",
            vec![d00.clone(), d07.clone(), imm(0x7F)],
        ),
        0x6601_DFDE
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "muldvs",
            vec![d00.clone(), d00.clone(), imm(0x80)],
        ),
        0x6600_200F
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "muldge",
            vec![d07.clone(), d07.clone(), imm(0x80)],
        ),
        0x6639_E017
    );
    assert_eq!(
        encode_rt(backend, &mut m, "muldne", vec![d11.clone(), d12, imm(5)],),
        0x6708_8145
    );

    // Port moves (0xA1)
    assert_eq!(
        encode_rt(backend, &mut m, "movbnv", vec![d10.clone(), rd.clone()]),
        0xA180_005E
    );
    assert_eq!(
        encode_rt(backend, &mut m, "movdne", vec![pc.clone(), rd.clone()]),
        0xA180_02A4
    );
    assert_eq!(
        encode_rt(backend, &mut m, "movdpl", vec![pcx, rd.clone()]),
        0xA180_42AC
    );
    assert_eq!(
        encode_rt(backend, &mut m, "movdle", vec![ram8x, rd.clone()]),
        0xA185_C2DC
    );
    assert_eq!(
        encode_rt(backend, &mut m, "movdcc", vec![ra, rd.clone()]),
        0xA184_02C8
    );
    assert_eq!(
        encode_rt(backend, &mut m, "f movwle", vec![fx0.clone(), rd.clone()]),
        0xA180_013D
    );
    assert_eq!(
        encode_rt(backend, &mut m, "f movw", vec![fx1.clone(), rd.clone()]),
        0xA180_4121
    );
    assert_eq!(
        encode_rt(backend, &mut m, "f movdgt", vec![fx3.clone(), rd.clone()]),
        0xA180_C33A
    );
    assert_eq!(
        encode_rt(backend, &mut m, "f movbeq", vec![fx7, rd.clone()]),
        0xA181_C122
    );
    assert_eq!(
        encode_rt(backend, &mut m, "f movlle", vec![fx2.clone(), rd.clone()]),
        0xA180_833D
    );

    // Read-port 64-bit pair move (0xA2 bit 0=0)
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "movlle",
            vec![d10.clone(), d07.clone(), rd.clone()],
        ),
        0xA280_0E5C
    );
    assert_eq!(
        encode_rt(backend, &mut m, "movl", vec![d10.clone(), d07.clone(), rd],),
        0xA280_0E40
    );

    // Trace-record 64-bit pair move (0xA2 bit 0=1)
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "movllt",
            vec![ttrec.clone(), a0frp.clone(), a1lbp.clone()],
        ),
        0xA208_6199
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "movlnv",
            vec![ttrec.clone(), a07.clone(), cpc1],
        ),
        0xA23C_219F
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "movl",
            vec![ttrec.clone(), d02.clone(), d15.clone()],
        ),
        0xA211_6081
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "movl",
            vec![ttrec.clone(), cpc0, a17.clone()],
        ),
        0xA281_E181
    );
    encode_rt(
        backend,
        &mut m,
        "movl",
        vec![ttrec.clone(), d10.clone(), d01.clone()],
    );
    encode_rt(
        backend,
        &mut m,
        "movl",
        vec![ttrec.clone(), a1lbp.clone(), a0frp.clone()],
    );

    // Control / Trace imm16 (0xA9)
    assert_eq!(
        encode_rt(backend, &mut m, "mov", vec![ttexec, imm(0xFFFF)]),
        0xA907_FFFC
    );
    assert_eq!(
        encode_rt(backend, &mut m, "movt", vec![txenable.clone(), imm(0x7FFF)]),
        0xA903_FFF9
    );
    assert_eq!(
        encode_rt(backend, &mut m, "mov", vec![txenable.clone(), imm(-1)]),
        0xA907_FFFA
    );

    // Cross-data-unit BEXL (0xAA)
    assert_eq!(
        encode_rt(backend, &mut m, "bexl", vec![d00.clone(), d17.clone()]),
        0xAA01_C015
    );
    assert_eq!(
        encode_rt(backend, &mut m, "bexl", vec![d13.clone(), d05]),
        0xAA19_4014
    );

    // Conditional & unconditional TTMOV (0xA3)
    assert_eq!(
        encode_rt(backend, &mut m, "ttmovnv", vec![txenable, d00.clone()]),
        0xA300_061F
    );
    assert_eq!(
        encode_rt(backend, &mut m, "ttmovge", vec![txstat, d10.clone()]),
        0xA300_0AF7
    );
    assert_eq!(
        encode_rt(backend, &mut m, "ttmovgt", vec![pc, a1lbp.clone()]),
        0xA308_12BB
    );
    assert_eq!(
        encode_rt(backend, &mut m, "ttmovle", vec![a17.clone(), a1lbp]),
        0xA309_D29D
    );
    assert_eq!(
        encode_rt(backend, &mut m, "ttmov", vec![gtexec, a01]),
        0xA309_0F01
    );

    // Branch (0xA0) & CALLR (0xAB) 19-bit signed word offsets
    assert_eq!(
        encode_rt(backend, &mut m, "bnv", vec![imm(262_143)]),
        0xA07F_FFFE
    );
    assert_eq!(
        encode_rt(backend, &mut m, "bcc", vec![imm(262_143)]),
        0xA07F_FFE8
    );
    assert_eq!(
        encode_rt(backend, &mut m, "blt", vec![imm(262_143)]),
        0xA07F_FFF8
    );
    assert_eq!(
        encode_rt(backend, &mut m, "b", vec![imm(-262_144)]),
        0xA080_0000
    );
    assert_eq!(encode_rt(backend, &mut m, "br", vec![imm(1)]), 0xA000_0021);
    assert_eq!(
        encode_rt(backend, &mut m, "callr", vec![a17.clone(), imm(262_143)]),
        0xAB7F_FFE7
    );
    assert_eq!(
        encode_rt(backend, &mut m, "callr", vec![a17.clone(), imm(-1)]),
        0xABFF_FFE7
    );
    assert_eq!(
        encode_rt(backend, &mut m, "callr", vec![a17, imm(4)]),
        0xAB00_0087
    );

    // Additional FPU forms
    assert_eq!(
        encode_rt(backend, &mut m, "f movl", vec![d00.clone(), fx0.clone()]),
        0x0800_0154
    );
    assert_eq!(
        encode_rt(backend, &mut m, "f movd", vec![fx1.clone(), d00.clone()]),
        0x0808_01C4
    );
    assert_eq!(
        encode_rt(backend, &mut m, "f movl", vec![fx2.clone(), d11]),
        0x0910_03D4
    );
    assert_eq!(
        encode_rt(backend, &mut m, "f movd", vec![d13.clone(), fx1.clone()]),
        0x0918_0344
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "f mmovd",
            vec![
                d10.clone(),
                d13.clone(),
                d17.clone(),
                fx0.clone(),
                fx1.clone(),
                fx2.clone(),
            ],
        ),
        0xBE00_2203
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "f mmovd",
            vec![
                fx0.clone(),
                fx1.clone(),
                fx2.clone(),
                d10.clone(),
                d13.clone(),
                d17.clone(),
            ],
        ),
        0xCE00_2203
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "f mmovl",
            vec![
                d00.clone(),
                d01.clone(),
                d07.clone(),
                fx2.clone(),
                fx4.clone(),
                fx6.clone(),
            ],
        ),
        0xBF00_A082
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "f mmovl",
            vec![fx4.clone(), fx6.clone(), d13, d15],
        ),
        0xCF19_0103
    );
    let rd_fmmov = reg(&mut m, "rd");
    encode_rt(
        backend,
        &mut m,
        "f mmovd",
        vec![fx0.clone(), fx1.clone(), rd_fmmov],
    );
    assert_eq!(
        encode_rt(backend, &mut m, "fl swap", vec![fx6.clone(), fx0.clone()]),
        0xF030_01C0
    );
    assert_eq!(
        encode_rt(backend, &mut m, "f maw1", vec![fx0.clone(), fx6.clone()]),
        0xF600_0C09
    );
    assert_eq!(
        encode_rt(backend, &mut m, "fd maw1", vec![fx4.clone(), fx6.clone()]),
        0xF601_0C29
    );
    assert_eq!(
        encode_rt(backend, &mut m, "f maws1", vec![fx0.clone(), fx6.clone()]),
        0xF600_0D09
    );
    assert_eq!(
        encode_rt(backend, &mut m, "fz rcp", vec![fx3.clone(), fx1.clone()]),
        0xF718_4400
    );
    assert_eq!(
        encode_rt(backend, &mut m, "fdz rcp", vec![fx0.clone(), fx2.clone()]),
        0xF700_8420
    );
    assert_eq!(
        encode_rt(backend, &mut m, "flz rcp", vec![fx6.clone(), fx4.clone()]),
        0xF731_0440
    );
    assert_eq!(
        encode_rt(backend, &mut m, "fiz rcp", vec![fx3.clone(), fx1.clone()]),
        0xF718_4480
    );
    assert_eq!(
        encode_rt(backend, &mut m, "fdiz rcp", vec![fx0.clone(), fx2.clone()]),
        0xF700_84A0
    );
    assert_eq!(
        encode_rt(backend, &mut m, "fliz rcp", vec![fx6.clone(), fx4.clone()]),
        0xF731_04C0
    );
    assert_eq!(
        encode_rt(backend, &mut m, "fliz rsq", vec![fx6.clone(), fx4.clone()]),
        0xF731_05C0
    );
    assert_eq!(
        encode_rt(backend, &mut m, "fqz rcp", vec![fx3.clone(), fx1.clone()]),
        0xF718_4400
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "fli addre",
            vec![fx6.clone(), fx4, fx2.clone()],
        ),
        0xF431_0480
    );

    // DE<pcc> dual-condition prefix & Conditional DSP QUICKRoT
    let d0ar0 = mem(Some(r(&mut m, "d0ar.0")), None, MEM_NO_UPDATE, None);
    let d0ar0_inc = mem(Some(r(&mut m, "d0ar.0")), None, MEM_POST_UPDATE, None);
    let d0ar0_i0 = mem(
        Some(r(&mut m, "d0ar.0")),
        Some(r(&mut m, "d0ari.0")),
        MEM_POST_UPDATE,
        None,
    );
    let d0aw0 = mem(Some(r(&mut m, "d0aw.0")), None, MEM_NO_UPDATE, None);
    let d0aw0_inc = mem(Some(r(&mut m, "d0aw.0")), None, MEM_POST_UPDATE, None);
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "decs addle",
            vec![d00.clone(), d00.clone(), a0frp.clone()],
        ),
        0x0400_33FD
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "decs andqle",
            vec![d016.clone(), d00.clone(), d10.clone(), a02.clone()],
        ),
        0x2480_11DD
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "deeq addeq",
            vec![d00.clone(), d00.clone(), d07.clone()],
        ),
        0x0400_0FE2
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "delo addlo",
            vec![d00.clone(), d00.clone(), d07.clone()],
        ),
        0x0400_0FE6
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d andqnv",
            vec![d00.clone(), d0ar0.clone(), d17.clone(), a02.clone()],
        ),
        0x2404_1FDF
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d orsqnv",
            vec![d00.clone(), d00.clone(), d07.clone(), a02.clone()],
        ),
        0x3C00_0FDE
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d xorqnv",
            vec![d00.clone(), d07.clone(), d07.clone(), a02.clone()],
        ),
        0x4401_CFDE
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dhne andqpl",
            vec![d00.clone(), d00.clone(), a0frp, a02.clone()],
        ),
        0x2400_33CD
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dlne andqne",
            vec![d00.clone(), d00.clone(), d07.clone(), a02.clone()],
        ),
        0x2400_0FC4
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dlls andqls",
            vec![d00.clone(), d00.clone(), d0ar0.clone(), a02.clone()],
        ),
        0x2400_21D4
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dhcs andsqvs",
            vec![d07.clone(), d0ar0.clone(), d0ar0_i0, a02.clone()],
        ),
        0x2C3C_25CE
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d orqeq",
            vec![d10.clone(), d10.clone(), d17, a13],
        ),
        0x3500_0FE2
    );

    // DSP 3-accumulator ADD/SUB (non-template & DT/DWT template)
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d add",
            vec![ac00.clone(), ac00.clone(), ac10.clone()],
        ),
        0x0080_0140
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d add",
            vec![ac00.clone(), ac02, ac10.clone()],
        ),
        0x0090_0140
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d sub",
            vec![ac10.clone(), ac13, ac00.clone()],
        ),
        0x1198_0140
    );
    let a0frp_a07 = mem(
        Some(r(&mut m, "a0frp")),
        Some(r(&mut m, "a0.7")),
        MEM_POST_UPDATE,
        None,
    );
    let a07_dec = mem(Some(r(&mut m, "a0.7")), None, MEM_POST_DEC, None);
    let a0frp_a0frp = mem(
        Some(r(&mut m, "a0frp")),
        Some(r(&mut m, "a0frp")),
        MEM_POST_UPDATE,
        None,
    );
    let a1lbp_a1lbp = mem(
        Some(r(&mut m, "a1lbp")),
        Some(r(&mut m, "a1lbp")),
        MEM_POST_UPDATE,
        None,
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dt add",
            vec![
                ac00.clone(),
                ac00.clone(),
                ac10.clone(),
                a0frp_a07,
                t0.clone()
            ],
        ),
        0x0009_C142
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dwt add",
            vec![
                ac00.clone(),
                ac00.clone(),
                ac10.clone(),
                a07_dec.clone(),
                t0.clone()
            ],
        ),
        0x003C_C143
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dt sub",
            vec![
                ac00.clone(),
                ac00.clone(),
                ac10.clone(),
                t1.clone(),
                a0frp_a0frp
            ],
        ),
        0x1008_6342
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dwt sub",
            vec![ac00.clone(), ac00.clone(), ac10.clone(), t1, a1lbp_a1lbp],
        ),
        0x1088_6343
    );

    // Unified DSP imm16 across ALU/Logic/MUL/CMP/TST + DSP RAM
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d add",
            vec![d0aw0.clone(), d0ar0.clone(), imm(-1)],
        ),
        0x0287_FFFB
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dl adds",
            vec![d00.clone(), d00.clone(), imm(-0x8000)],
        ),
        0x0A04_0007
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dl sub",
            vec![d0aw0_inc, d0ar0_inc.clone(), imm(0x7FFF)],
        ),
        0x128B_FFFF
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dl subs",
            vec![d07.clone(), d07.clone(), imm(0x7FFF)],
        ),
        0x1A3B_FFFF
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d and",
            vec![d00.clone(), d00.clone(), imm(-0x8000)],
        ),
        0x2204_0003
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d ands",
            vec![d00.clone(), d00.clone(), imm(0x7FFF)],
        ),
        0x2A03_FFFB
    );
    assert_eq!(
        encode_rt(backend, &mut m, "d and", vec![d00.clone(), imm(0x12)]),
        0x2200_0093
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d or",
            vec![d07.clone(), d07.clone(), imm(0x7FFF)],
        ),
        0x323B_FFFB
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d ors",
            vec![d00.clone(), d00.clone(), imm(-1)],
        ),
        0x3A07_FFFB
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d xor",
            vec![d00.clone(), d00.clone(), imm(0x7FFF)],
        ),
        0x4203_FFFB
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d xors",
            vec![d07.clone(), d07.clone(), imm(0x7FFF)],
        ),
        0x4A3B_FFFB
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d mul",
            vec![d0aw0.clone(), d0ar0.clone(), imm(-1)],
        ),
        0x6287_FFFB
    );
    assert_eq!(
        encode_rt(backend, &mut m, "d cmp", vec![d00.clone(), imm(-0x8000)]),
        0x7204_0003
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d cmp",
            vec![d0ar0_inc.clone(), imm(0x7FFF)],
        ),
        0x728B_FFFB
    );
    assert_eq!(
        encode_rt(backend, &mut m, "d tst", vec![d00.clone(), imm(-1)]),
        0x7A07_FFFB
    );
    assert_eq!(
        encode_rt(backend, &mut m, "d tst", vec![d0ar0.clone(), imm(0x7FFF)]),
        0x7A83_FFFB
    );

    // DH template definition (0x95 vs 0x93)
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dh tf",
            vec![imm(0), imm(0), imm(0), imm(3)],
        ),
        0x9500_003F
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dh t0",
            vec![imm(0), imm(0), imm(0), imm(3)],
        ),
        0x9500_0030
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dh t5",
            vec![imm(1), imm(2), imm(3), imm(4)],
        ),
        0x9508_8645
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dh t0",
            vec![d00.clone(), d01.clone(), d02],
        ),
        0x9300_4400
    );

    // High data registers (D0.16..31 / D1.16..31) in DSP instructions
    let d0aw0_r = reg(&mut m, "d0aw.0");
    let d0awi0_r = reg(&mut m, "d0awi.0");
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d lsrsnv",
            vec![d016.clone(), ac00.clone(), d07.clone()],
        ),
        0x5C84_0F5F
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d asrsnv",
            vec![d016.clone(), d00.clone(), imm(0xF)],
        ),
        0x5E80_1FDE
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d addnv",
            vec![d016.clone(), d00.clone(), d10.clone()],
        ),
        0x0480_11FF
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dlq andq",
            vec![d00.clone(), d0ar0_inc.clone(), d016.clone(), a02.clone()],
        ),
        0x2004_6170
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "dlm addb8",
            vec![d00.clone(), d016.clone(), d07.clone()],
        ),
        0x2004_0F98
    );
    assert_eq!(
        encode_rt(backend, &mut m, "dl mov", vec![d016.clone(), d0aw0_r]),
        0x9280_8004
    );
    assert_eq!(
        encode_rt(backend, &mut m, "dl mov", vec![d016.clone(), d0awi0_r]),
        0x9282_8004
    );
    assert_eq!(
        encode_rt(backend, &mut m, "d add", vec![d016.clone(), d017, d018],),
        0x0084_6500
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "d add",
            vec![d016.clone(), d016, imm(0x2A4C)],
        ),
        0x0281_5263
    );

    // Port, FPU, and DSP error cases for 100% branch coverage
    let err_cases: &[(&str, Vec<Operand>)] = &[
        // Port moves, TTREC, BEXL errors
        ("movb", vec![d00.clone(), d01.clone()]),
        ("movl", vec![d00.clone()]),
        ("movl", vec![ttrec.clone(), fx0.clone(), fx1.clone()]),
        ("movl", vec![ttrec, d00.clone(), d01.clone()]),
        ("movl", vec![d00.clone(), d10.clone(), d01.clone()]),
        ("movl", vec![d00.clone(), d01.clone(), reg(&mut m, "rd")]),
        ("bexl", vec![d00.clone(), d01.clone()]),
        // FPU errors
        ("f movd", vec![fx0.clone(), a07.clone()]),
        ("f mmovd", vec![d00.clone()]),
        ("f mmovd", vec![a07, fx0.clone()]),
        ("f mmovl", vec![d00.clone(), fx1.clone()]),
        ("f mmovd", vec![d00.clone(), d01.clone(), fx0.clone(), fx2]),
        ("f swap", vec![fx6.clone(), fx0]),
        ("fl swap", vec![fx6]),
        ("fzq rcp", vec![fx3, fx1]),
        // DSP errors
        ("dene addne", vec![d00.clone(), d00.clone(), d07.clone()]),
        (
            "dw andqne",
            vec![d00.clone(), d00.clone(), d07.clone(), a02.clone()],
        ),
        ("d andqne", vec![d00.clone()]),
        ("d andqne", vec![d00.clone(), d10, d07, a02]),
        ("dl add", vec![ac00.clone(), ac00.clone(), ac10.clone()]),
        ("d add", vec![ac00.clone(), d00.clone(), ac10.clone()]),
        ("d add", vec![ac00.clone(), d00.clone(), d00.clone()]),
        ("d add", vec![ac00.clone(), ac00.clone(), ac00.clone()]),
        (
            "dlt add",
            vec![ac00.clone(), ac00.clone(), ac10.clone(), a07_dec, t0],
        ),
        ("d add", vec![ac00, imm(0), ac10]),
        ("d addb8", vec![d00.clone(), d01.clone(), imm(0)]),
        (
            "getd",
            vec![
                d00.clone(),
                mem(
                    Some(r(&mut m, "a0.0")),
                    None,
                    MEM_NO_UPDATE,
                    Some(Expr::Integer(3)),
                ),
            ],
        ),
        ("d add", vec![d0aw0, d0ar0_inc, imm(1)]),
        ("d add", vec![d00.clone(), d0ar0, imm(1)]),
        ("d add", vec![d00, d01, imm(1)]),
    ];
    assert_err_cases(backend, &mut m, err_cases);
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::similar_names,
    reason = "register-named test bindings for 0xA2 BU2, port alias, and F SWAP encodings"
)]
fn verifies_a2_bu2_ports_and_f_swap() {
    let backend = backend();
    let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Metag));
    let d00 = reg(&mut m, "d0re0");
    let d07 = reg(&mut m, "d0.7");
    let d10 = reg(&mut m, "d1re0");
    let d17 = reg(&mut m, "d1.7");
    let a0frp = reg(&mut m, "a0frp");
    let a07 = reg(&mut m, "a0.7");
    let a1lbp = reg(&mut m, "a1lbp");
    let a13 = reg(&mut m, "a1.3");
    let a17 = reg(&mut m, "a1.7");
    let pc = reg(&mut m, "pc");
    let rd = reg(&mut m, "rd");
    let radz = reg(&mut m, "radz");
    let rabx = reg(&mut m, "rabx");
    let radx = reg(&mut m, "radx");
    let ram16x = reg(&mut m, "ram16x");
    let fx0 = reg(&mut m, "fx.0");
    let fx1 = reg(&mut m, "fx.1");
    let fx2 = reg(&mut m, "fx.2");
    let fx4 = reg(&mut m, "fx.4");
    let fx15 = reg(&mut m, "fx.15");
    let d02_post = mem(Some(r(&mut m, "d0.2")), None, MEM_POST_UPDATE, None);
    let d12_post = mem(Some(r(&mut m, "d1.2")), None, MEM_POST_UPDATE, None);
    let d13_post = mem(Some(r(&mut m, "d1.3")), None, MEM_POST_UPDATE, None);
    let a02_post = mem(Some(r(&mut m, "a0.2")), None, MEM_POST_UPDATE, None);

    // 0xA2 MOVL[<cc>] Rd1, Rd2, RD using 2-bit BU2 at bits 6:5
    assert_eq!(
        encode_rt(backend, &mut m, "movlle", vec![a1lbp, a07, rd.clone()],),
        0xA280_4E1C
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "movllt",
            vec![a17.clone(), a0frp.clone(), rd.clone()],
        ),
        0xA281_C218
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "movlle",
            vec![d00.clone(), d17, rd.clone()],
        ),
        0xA280_0E3C
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "movlle",
            vec![d10.clone(), d07, rd.clone()],
        ),
        0xA280_0E5C
    );
    assert_eq!(
        encode_rt(
            backend,
            &mut m,
            "movlle",
            vec![a0frp.clone(), a17, rd.clone()],
        ),
        0xA280_4E7C
    );

    // Complete Port (U = 6) register aliases
    assert_eq!(
        encode_rt(backend, &mut m, "mov", vec![radz.clone(), d00.clone()]),
        0xA306_84C0
    );
    assert_eq!(
        encode_rt(backend, &mut m, "movl", vec![radz, d02_post]),
        0xC7D0_81AD
    );
    assert_eq!(
        encode_rt(backend, &mut m, "mov", vec![rabx.clone(), d00.clone()]),
        0xA307_04C0
    );
    assert_eq!(
        encode_rt(backend, &mut m, "movl", vec![rabx, d12_post]),
        0xC7E0_81CD
    );
    assert_eq!(
        encode_rt(backend, &mut m, "mov", vec![radx.clone(), d00.clone()]),
        0xA307_84C0
    );
    assert_eq!(
        encode_rt(backend, &mut m, "movl", vec![radx, d13_post]),
        0xC7F0_C1CD
    );
    assert_eq!(
        encode_rt(backend, &mut m, "mov", vec![ram16x.clone(), d00.clone()]),
        0xA307_C4C0
    );
    assert_eq!(
        encode_rt(backend, &mut m, "movl", vec![ram16x, a02_post]),
        0xC7F8_81ED
    );

    // Cross-unit F SWAP[<cc>] FX.n, GP / GP, FX.n (0xA3)
    assert_eq!(
        encode_rt(backend, &mut m, "f swap", vec![fx2.clone(), d10.clone()]),
        0xA300_8B20
    );
    assert_eq!(
        encode_rt(backend, &mut m, "f swap", vec![fx4.clone(), d00.clone()]),
        0xA301_0720
    );
    assert_eq!(
        encode_rt(backend, &mut m, "f swap", vec![fx15, d00]),
        0xA303_C720
    );
    assert_eq!(
        encode_rt(backend, &mut m, "f swap", vec![d10.clone(), fx1.clone()]),
        0xA308_2640
    );
    assert_eq!(
        encode_rt(backend, &mut m, "f swap", vec![a13, fx1.clone()]),
        0xA308_E680
    );
    assert_eq!(
        encode_rt(backend, &mut m, "f swap", vec![fx4, a0frp]),
        0xA309_0F20
    );
    assert_eq!(
        encode_rt(backend, &mut m, "f swapeq", vec![fx2, d10]),
        0xA300_8B22
    );
    assert_eq!(
        encode_rt(backend, &mut m, "f swap", vec![pc, fx1.clone()]),
        0xA308_26A0
    );

    // Error case: non-GP partner unit on 0xA2 MOVL Rd1, Rd2, RD
    assert_err_cases(backend, &mut m, &[("movl", vec![fx0, fx1, rd])]);

    // Out-of-range immediate and DSP/FPU/reg-alias coverage cases
    let d00 = reg(&mut m, "d0.0");
    let d01 = reg(&mut m, "d0.1");
    let a02 = reg(&mut m, "a0.2");
    let fx0 = reg(&mut m, "fx.0");
    assert_err_cases(
        backend,
        &mut m,
        &[
            ("andq", vec![d00.clone(), d01.clone(), imm(256), a02]),
            ("lsl", vec![d00.clone(), d01.clone(), imm(-1)]),
            ("cmpeq", vec![d00.clone(), imm(256)]),
            ("icache", vec![imm(0), imm(-1)]),
            ("switch", vec![imm(-1)]),
            ("f ftox", vec![fx0.clone(), fx0, imm(-1)]),
            ("d add", vec![d00.clone(), d00.clone(), imm(40_000)]),
            ("d lsl", vec![d00.clone(), d01.clone(), imm(-1)]),
        ],
    );
    let _ = encode_rt(backend, &mut m, "d movs", vec![d00, d01]);
    let ac0 = reg(&mut m, "ac0");
    let ac1 = reg(&mut m, "ac1");
    let mut insn = Instruction::new(0, m.intern("d add").unwrap());
    insn.operands = vec![ac0.clone(), ac0, ac1];
    assert_eq!(
        backend.encode_instruction(&m, &insn).unwrap(),
        0x0080_0140_u32.to_le_bytes()
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exhaustive branch coverage test vectors"
)]
fn exercises_remaining_branch_outcomes() {
    let backend = backend();
    let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Metag));

    let d00 = reg(&mut m, "d0.0");
    let d01 = reg(&mut m, "d0.1");
    let d02 = reg(&mut m, "d0.2");
    let d10 = reg(&mut m, "d1.0");
    let d11 = reg(&mut m, "d1.1");
    let a00 = reg(&mut m, "a0.0");
    let a01 = reg(&mut m, "a0.1");
    let a02 = reg(&mut m, "a0.2");
    let a10 = reg(&mut m, "a1.0");
    let a12 = reg(&mut m, "a1.2");
    let fx0 = reg(&mut m, "fx.0");
    let fx1 = reg(&mut m, "fx.1");
    let fx2 = reg(&mut m, "fx.2");
    let fx4 = reg(&mut m, "fx.4");
    let fx15 = reg(&mut m, "fx.15");
    let cpc0 = reg(&mut m, "cpc0");
    let cpc1 = reg(&mut m, "cpc1");
    let rd = reg(&mut m, "rd");
    let ra = reg(&mut m, "ra");
    let pc = reg(&mut m, "pc");
    let ttexec = reg(&mut m, "ttexec");
    let txstat = reg(&mut m, "txstat");
    let txenable = reg(&mut m, "txenable");
    let txmode = reg(&mut m, "txmode");
    let acc0 = reg(&mut m, "ac0.0");
    let acc1 = reg(&mut m, "ac1.0");
    let t0 = reg(&mut m, "t0");
    let bogus = reg(&mut m, "bogus");

    let a00_r = r(&mut m, "a0.0");
    let a01_r = r(&mut m, "a0.1");
    let a02_r = r(&mut m, "a0.2");
    let cpc0_r = r(&mut m, "cpc0");
    let src_ptr0 = r(&mut m, "d0ar.0");
    let src_ptr1 = r(&mut m, "d1ar.0");
    let dst_ptr0 = r(&mut m, "d0aw.0");
    let write_inc0 = r(&mut m, "d0awi.0");
    let read_inc1 = r(&mut m, "d1ari.0");

    let mem_a00 = mem(Some(a00_r), None, MEM_NO_UPDATE, None);
    let mem_a00_post = mem(Some(a00_r), None, MEM_POST_UPDATE, None);

    // Round-trip valid instructions covering previously unexercised branches
    let _ = encode_rt(backend, &mut m, "movs", vec![d00.clone(), imm(5)]);
    let _ = encode_rt(backend, &mut m, "mov", vec![d00.clone(), ra.clone()]);
    let _ = encode_rt(backend, &mut m, "mov", vec![fx0.clone(), rd.clone()]);
    let _ = encode_rt(backend, &mut m, "mov", vec![txenable, txmode]);
    let _ = encode_rt(backend, &mut m, "movd", vec![a00.clone(), rd.clone()]);
    let _ = encode_rt(backend, &mut m, "kick", vec![a00.clone(), txstat.clone()]);
    let _ = encode_rt(
        backend,
        &mut m,
        "andeq",
        vec![d00.clone(), d01.clone(), d02.clone()],
    );
    let _ = encode_rt(
        backend,
        &mut m,
        "and",
        vec![d00.clone(), d00.clone(), imm(-32_768)],
    );
    let _ = encode_rt(
        backend,
        &mut m,
        "and",
        vec![a00.clone(), d00.clone(), imm(5)],
    );
    let _ = encode_rt(
        backend,
        &mut m,
        "add",
        vec![a01.clone(), a00.clone(), imm(5)],
    );
    let _ = encode_rt(
        backend,
        &mut m,
        "add",
        vec![d00.clone(), a00.clone(), imm(5)],
    );
    let _ = encode_rt(
        backend,
        &mut m,
        "lsl",
        vec![a00.clone(), d00.clone(), imm(1)],
    );
    let _ = encode_rt(
        backend,
        &mut m,
        "mulw",
        vec![d01.clone(), d00.clone(), imm(5)],
    );
    let _ = encode_rt(
        backend,
        &mut m,
        "mulw",
        vec![a00.clone(), d00.clone(), imm(5)],
    );
    let _ = encode_rt(
        backend,
        &mut m,
        "mulw",
        vec![a00.clone(), d00.clone(), d01.clone()],
    );
    let _ = encode_rt(backend, &mut m, "setleq", vec![mem_a00.clone(), rd.clone()]);
    let _ = encode_rt(
        backend,
        &mut m,
        "setleq",
        vec![mem_a00.clone(), a00.clone(), a10.clone()],
    );
    let _ = encode_rt(
        backend,
        &mut m,
        "setleq",
        vec![mem_a00.clone(), cpc0.clone()],
    );
    let _ = encode_rt(
        backend,
        &mut m,
        "getd",
        vec![
            a02.clone(),
            mem(Some(a02_r), None, MEM_NO_UPDATE, Some(Expr::Integer(4))),
        ],
    );
    let _ = encode_rt(
        backend,
        &mut m,
        "mgetl",
        vec![d00.clone(), d01.clone(), d02.clone(), mem_a00_post.clone()],
    );
    let _ = encode_rt(
        backend,
        &mut m,
        "d lsl",
        vec![a00.clone(), d10.clone(), d11],
    );
    let _ = encode_rt(
        backend,
        &mut m,
        "dt adds",
        vec![
            d00.clone(),
            d00.clone(),
            d00.clone(),
            t0.clone(),
            mem_a00.clone(),
        ],
    );
    let _ = encode_rt(
        backend,
        &mut m,
        "dt andq",
        vec![
            d10.clone(),
            d10.clone(),
            d10.clone(),
            a12.clone(),
            t0.clone(),
            mem_a00.clone(),
        ],
    );
    let _ = encode_rt(
        backend,
        &mut m,
        "dt min",
        vec![
            d00.clone(),
            d00.clone(),
            acc0.clone(),
            t0.clone(),
            mem_a00.clone(),
        ],
    );

    // Non-canonical aliases / forms that encode cleanly
    for (mnem, ops) in [
        ("f movd", vec![fx0.clone(), rd.clone()]),
        (
            "dt add",
            vec![
                mem(Some(dst_ptr0), None, MEM_NO_UPDATE, None),
                d00.clone(),
                d01.clone(),
                t0.clone(),
                mem_a00.clone(),
            ],
        ),
        ("d addsb8", vec![d00.clone(), d01.clone(), d02.clone()]),
        ("dheq lsleq", vec![d00.clone(), d01.clone(), d02.clone()]),
    ] {
        let mut insn = Instruction::new(0, m.intern(mnem).unwrap());
        insn.operands = ops;
        assert!(
            backend.encode_instruction(&m, &insn).is_ok(),
            "expected ok for {mnem}"
        );
    }

    // Error-path branch coverage across FPU, regs, DSP, and core codec
    assert_err_cases(
        backend,
        &mut m,
        &[
            // FPU
            ("flq addre", vec![fx0.clone(), fx2.clone(), fx4]),
            ("fl dtoi", vec![fx0.clone(), fx2.clone()]),
            // Regs (is_partner_pair)
            ("setl", vec![mem_a00.clone(), cpc0.clone(), cpc1.clone()]),
            ("setl", vec![mem_a00.clone(), fx0.clone(), d00.clone()]),
            ("setl", vec![mem_a00.clone(), fx15, fx0.clone()]),
            // DSP
            ("dxheq add", vec![d00.clone(), d01.clone(), d02.clone()]),
            ("dheqx add", vec![d00.clone(), d01.clone(), d02.clone()]),
            ("d add", vec![acc0.clone(), acc1.clone(), acc1.clone()]),
            (
                "d add",
                vec![
                    d00.clone(),
                    mem(Some(src_ptr0), Some(read_inc1), MEM_POST_UPDATE, None),
                    d01.clone(),
                ],
            ),
            (
                "d add",
                vec![
                    d00.clone(),
                    mem(Some(src_ptr0), Some(src_ptr0), MEM_POST_UPDATE, None),
                    d01.clone(),
                ],
            ),
            (
                "d add",
                vec![
                    d00.clone(),
                    mem(Some(src_ptr0), Some(write_inc0), MEM_POST_UPDATE, None),
                    d01.clone(),
                ],
            ),
            (
                "d getd",
                vec![
                    acc0.clone(),
                    mem(Some(a00_r), Some(cpc0_r), MEM_POST_UPDATE, None),
                ],
            ),
            ("dp mul", vec![bogus.clone(), d00.clone(), d01.clone()]),
            ("d lsl", vec![d00.clone(), bogus, d01.clone()]),
            ("d mul", vec![d00.clone(), d01.clone(), acc0.clone()]),
            ("d t0", vec![ra.clone(), d00.clone(), d01.clone()]),
            (
                "d andq",
                vec![d00.clone(), d01.clone(), d02.clone(), a12.clone()],
            ),
            ("d getd", vec![acc0.clone(), acc1.clone(), mem_a00.clone()]),
            ("d getl", vec![t0.clone(), acc1, mem_a00.clone()]),
            ("d getl", vec![acc0.clone(), t0.clone(), mem_a00.clone()]),
            ("d getl", vec![acc0.clone(), acc0.clone(), mem_a00.clone()]),
            (
                "dbl mmovd",
                vec![ra.clone(), ra.clone(), mem_a00_post.clone()],
            ),
            ("dtbg lsl", vec![t0.clone(), mem_a00.clone()]),
            ("dtpn mul", vec![t0, mem_a00.clone()]),
            (
                "dheq andq",
                vec![d00.clone(), d01.clone(), d02.clone(), a02],
            ),
            ("d add", vec![a00.clone(), a00.clone(), imm(1)]),
            (
                "d add",
                vec![
                    mem(Some(dst_ptr0), None, MEM_NO_UPDATE, None),
                    mem(Some(src_ptr1), None, MEM_NO_UPDATE, None),
                    imm(1),
                ],
            ),
            ("dm lsl", vec![d00.clone(), d01.clone(), d02.clone()]),
            ("d lsl", vec![acc0, d00.clone(), d01.clone()]),
            ("dq mul", vec![d00.clone(), d01.clone(), d02.clone()]),
            // Core codec
            ("and", vec![a00.clone(), a01.clone(), a01]),
            ("adds", vec![a10.clone(), a10.clone(), a10.clone()]),
            ("and", vec![a10.clone(), a10.clone(), a10.clone()]),
            (
                "lnkgetw",
                vec![
                    d00.clone(),
                    mem(Some(a00_r), None, MEM_NO_UPDATE, Some(Expr::Integer(1))),
                ],
            ),
            ("f mmovd", vec![d00.clone(), d01.clone(), fx0.clone()]),
            ("f mmovd", vec![d00.clone(), d01.clone()]),
            (
                "f mmovd",
                vec![fx0.clone(), d00.clone(), d00.clone(), d01.clone()],
            ),
            ("f swap", vec![]),
            ("f movd", vec![fx0.clone()]),
            ("f movd", vec![fx0.clone(), fx1.clone()]),
            ("f getl", vec![fx0.clone(), d00.clone(), mem_a00.clone()]),
            ("movdzz", vec![d00.clone(), rd.clone()]),
            ("lnkset", vec![mem_a00.clone(), d00.clone()]),
            ("lnksetx", vec![mem_a00.clone(), d00.clone()]),
            ("set", vec![mem_a00.clone(), d00.clone()]),
            ("setdzz", vec![mem_a00.clone(), d00.clone()]),
            ("negeq", vec![d00.clone(), d01.clone()]),
            ("add", vec![pc.clone(), pc, imm(1)]),
            ("andq", vec![d00.clone(), d01.clone(), imm(5), a12.clone()]),
            ("andq", vec![d00.clone(), d01.clone(), d02, a12]),
            ("mulw", vec![a00.clone(), a00.clone(), imm(5)]),
            ("abs", vec![d00.clone(), d10.clone()]),
            ("min", vec![d00.clone(), d10.clone(), d01]),
            ("movd", vec![cpc0.clone(), rd.clone()]),
            ("movd", vec![d00.clone(), ra.clone()]),
            ("movd", vec![d00.clone(), d10.clone(), rd.clone()]),
            ("movl", vec![ttexec, d00.clone(), rd.clone()]),
            ("movl", vec![d00.clone(), d10.clone(), ra.clone()]),
            ("movl", vec![cpc0.clone(), a10, rd.clone()]),
            ("movl", vec![a00.clone(), cpc1, rd.clone()]),
            ("swap", vec![d00.clone(), cpc0.clone()]),
            ("kick", vec![cpc0, txstat]),
            ("setdeq", vec![mem_a00.clone(), d00.clone(), d10.clone()]),
            (
                "setdeq",
                vec![
                    mem(Some(a00_r), Some(a01_r), MEM_NO_UPDATE, None),
                    d00.clone(),
                ],
            ),
            (
                "setdeq",
                vec![
                    mem(Some(a00_r), None, MEM_NO_UPDATE, Some(Expr::Integer(4))),
                    d00.clone(),
                ],
            ),
            ("getd", vec![d00.clone(), d10.clone(), mem_a00.clone()]),
            ("movd", vec![rd.clone(), mem_a00.clone()]),
            (
                "getd",
                vec![
                    d00.clone(),
                    mem(Some(a00_r), Some(cpc0_r), MEM_NO_UPDATE, None),
                ],
            ),
            ("bexl", vec![a00.clone(), d10.clone()]),
            ("bexl", vec![d00.clone(), a00]),
            ("xsdb", vec![d00.clone(), d10]),
            ("cacherl", vec![fx0, fx1.clone(), mem_a00]),
            (
                "dcache",
                vec![
                    mem(Some(a00_r), Some(a01_r), MEM_NO_UPDATE, None),
                    d00.clone(),
                ],
            ),
            ("mgetd", vec![fx2, fx1, mem_a00_post.clone()]),
            (
                "mgetd",
                vec![
                    d00.clone(),
                    mem(Some(a00_r), Some(a01_r), MEM_POST_UPDATE, None),
                ],
            ),
            (
                "mgetd",
                vec![
                    d00.clone(),
                    mem(Some(a00_r), None, MEM_POST_UPDATE, Some(Expr::Integer(4))),
                ],
            ),
            ("mmovd", vec![d00, ra.clone()]),
            (
                "mmovd",
                vec![
                    ra.clone(),
                    ra.clone(),
                    mem(Some(a00_r), Some(a01_r), MEM_POST_UPDATE, None),
                ],
            ),
            (
                "mmovd",
                vec![
                    ra.clone(),
                    ra,
                    mem(Some(a00_r), None, MEM_POST_UPDATE, Some(Expr::Integer(4))),
                ],
            ),
            ("mmovd", vec![rd.clone(), rd, mem_a00_post]),
            (
                "xfrd",
                vec![
                    mem(Some(cpc0_r), Some(a01_r), MEM_NO_UPDATE, None),
                    mem(Some(a00_r), Some(a01_r), MEM_NO_UPDATE, None),
                ],
            ),
            (
                "xfrd",
                vec![
                    mem(Some(a00_r), Some(cpc0_r), MEM_NO_UPDATE, None),
                    mem(Some(a00_r), Some(a01_r), MEM_NO_UPDATE, None),
                ],
            ),
        ],
    );

    // Unallocated decode words covering remaining decoder branches
    for word in [
        0xF000_03C0_u32, // FPU F0 FL SWAP with non-zero fs2
        0xA300_84A0,     // MOV PC.2, D0.0 (invalid PC index > 1)
        0x5005_0101,     // DSP shift with invalid AC field (0x14)
        0x1800_0144,     // DSP SUBS with bit 6 set (not F MOVD/L)
        0x0800_0140,     // DSP ADDS with bit 6 set, bad mask
        0x7000_0105,     // DSP group 7 non-cmp with is_rd set
        0x7000_0184,     // DSP group 7 FFB with ac2 set
        0x0000_0146,     // DT group 0 acc-triple with non-zero reserved bits
        0x8200_0003,     // Addr ALU imm16 with is_se && is_top
        0x2204_0006,     // Data ALU AND imm16 with is_se && mask
        0x860C_0026,     // Addr ALU imm8 with cpc_same
        0x5200_0001,     // Shift imm with bit 0 set
        0x6000_0002,     // Mul reg with !c && reserved bits set
        0x7400_0020,     // Cmp cond reg with reserved bits set
        0x7204_0006,     // Cmp imm16 with is_se && is_mask
        0x7600_0020,     // Cmp cond imm8 with reserved bits set
        0xA280_2060,     // MOVL A0.0, A1.16, RD (rd2 > 15)
        0xA304_0460,     // MOV CPC0, D0.0 (dst_idx > 15 on A0)
        0xA380_0E20,     // SWAP D0.0, CPC0 (src_idx > 15 on A0)
        0xA900_0003,     // CT/TT MOV imm16 with is_se && is_top
        0xC680_006C,     // Full mem MOVD RA, [A0.0] (non-canonical short base)
        0xBF00_4002,     // F MMOVL D0, FX with odd first_fx
        0xD004_000C,     // XFR with A0 src_idx > 15
        0xD000_2003,     // XFR with A0 dst_base > 15
        0xD000_0103,     // XFR with A0 dst_idx > 15
    ] {
        let (dec, canonical) = decode_rt_word(backend, &mut m, word);
        assert!(!canonical, "expected unallocated word 0x{word:08X}");
        assert_eq!(m.resolve(dec.mnemonic).unwrap(), "insn32");
    }
}
