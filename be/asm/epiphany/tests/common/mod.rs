use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, AsmTarget, Error, Expr, Instruction, IsaFamily, Operand, Register, Result,
    TargetBackend,
};
use stratum_asm_epiphany::{Backend, INSTRUCTION_FORMS, INSTRUCTIONS, METADATA, backend};

struct Roundtrip {
    consumed: usize,
    mnemonic: String,
    canonical: bool,
    cached: Vec<u8>,
    reencoded: Vec<u8>,
}

fn decode_and_reencode(bytes: &[u8]) -> Result<Roundtrip> {
    let b = backend();
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Epiphany));
    let (mut insn, consumed) = b
        .decode_instruction(&mut module, bytes)?
        .ok_or(Error::Malformed("expected decoded instruction"))?;
    let mnemonic = module.resolve(insn.mnemonic)?.to_string();
    let canonical = insn
        .encoding
        .as_ref()
        .ok_or(Error::Malformed("expected instruction encoding"))?
        .canonical;
    let cached = b.encode_instruction(&module, &insn)?;
    insn.encoding = None;
    let reencoded = b.encode_instruction(&module, &insn)?;
    Ok(Roundtrip {
        consumed,
        mnemonic,
        canonical,
        cached,
        reencoded,
    })
}

fn reg(module: &mut AsmModule, idx: u16) -> Result<Operand> {
    Ok(Operand::Register(Register {
        name: module.intern(&format!("r{idx}"))?,
        class: Some(module.intern("gpr")?),
        index: Some(idx),
    }))
}

fn encode_result(module: &mut AsmModule, mnem: &str, ops: Vec<Operand>) -> Result<Vec<u8>> {
    let b = backend();
    let mut insn = Instruction::new(0, module.intern(mnem)?);
    insn.operands = ops;
    b.encode_instruction(module, &insn)
}

macro_rules! assert_roundtrip {
    ($bytes:expr, $mnem:expr, $canonical:expr) => {{
        let bytes: &[u8] = $bytes;
        let rt = decode_and_reencode(bytes).unwrap();
        assert_eq!(rt.consumed, bytes.len());
        assert_eq!(rt.mnemonic, $mnem);
        assert_eq!(rt.canonical, $canonical);
        assert_eq!(rt.cached, bytes);
        assert_eq!(rt.reencoded, bytes);
    }};
}

macro_rules! assert_encode_err {
    ($module:expr, $mnem:expr, $ops:expr) => {{
        let mnem: &str = $mnem;
        assert!(encode_result($module, mnem, $ops).is_err(), "{mnem}");
    }};
}

#[test]
fn metadata_and_smoke_table_are_consistent() {
    let b = backend();
    assert_eq!(Backend::new().family(), IsaFamily::Epiphany);
    assert_eq!(Backend.family(), IsaFamily::Epiphany);
    assert_eq!(b.instruction_count(), INSTRUCTION_FORMS);
    assert_eq!(b.metadata(), METADATA);
    const { assert!(INSTRUCTION_FORMS > 1) };
    assert_eq!(INSTRUCTIONS.len(), 3);
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Epiphany));
    assert!(b.decode_instruction(&mut module, &[]).unwrap().is_none());
}

#[test]
fn roundtrips_all_16bit_instruction_families() {
    // System & control 16-bit
    for (word, name) in [
        (0x0182_u16, "wand"),
        (0x0192, "gie"),
        (0x0392, "gid"),
        (0x01A2, "nop"),
        (0x03A2, "snop"),
        (0x01B2, "idle"),
        (0x01C2, "bkpt"),
        (0x03C2, "mbkpt"),
        (0x01D2, "rti"),
        (0x01E2, "swi"),
        (0x01F2, "sync"),
    ] {
        assert_roundtrip!(&word.to_le_bytes(), name, true);
    }
    assert_roundtrip!(&(0x03E2_u16 | (21 << 10)).to_le_bytes(), "trap", true);
    // 16-bit branches
    for (cc, name) in [(0_u16, "beq.s"), (1, "bne.s"), (14, "b.s"), (15, "bl.s")] {
        assert_roundtrip!(&(0xFE00_u16 | (cc << 4)).to_le_bytes(), name, true);
        assert_roundtrip!(&(0x0200_u16 | (cc << 4)).to_le_bytes(), name, true);
    }
    // 16-bit jr / jalr / movfs / movts / mov<cc>
    assert_roundtrip!(&(0x0142_u16 | (3 << 10)).to_le_bytes(), "jr", true);
    assert_roundtrip!(&(0x0152_u16 | (4 << 10)).to_le_bytes(), "jalr", true);
    assert_roundtrip!(
        &(0x0102_u16 | (2 << 13) | (5 << 10)).to_le_bytes(),
        "movts",
        true
    );
    assert_roundtrip!(
        &(0x0112_u16 | (2 << 13) | (1 << 10)).to_le_bytes(),
        "movfs",
        true
    );
    assert_roundtrip!(
        &(0x0002_u16 | (1 << 13) | (2 << 10) | (14 << 4)).to_le_bytes(),
        "mov",
        true
    );
    assert_roundtrip!(
        &(0x0002_u16 | (1 << 13) | (2 << 10) | (1 << 4)).to_le_bytes(),
        "movne",
        true
    );
    // 16-bit mov.b, add.s, sub.s
    assert_roundtrip!(
        &(0x0003_u16 | (3 << 13) | (0x55 << 5)).to_le_bytes(),
        "mov.b",
        true
    );
    assert_roundtrip!(
        &(0x0013_u16 | (1 << 13) | (2 << 10) | (7 << 7)).to_le_bytes(),
        "add.s",
        true
    );
    assert_roundtrip!(
        &(0x0033_u16 | (1 << 13) | (2 << 10) | (3 << 7)).to_le_bytes(),
        "sub.s",
        true
    );
}

#[test]
fn roundtrips_16bit_memory_alu_and_fpu_families() {
    // 16-bit loads & stores (disp, pre-idx, post-idx)
    for (sz, ld, st) in [
        (0_u16, "ldrb", "strb"),
        (1, "ldrh", "strh"),
        (2, "ldr", "str"),
        (3, "ldrd", "strd"),
    ] {
        assert_roundtrip!(
            &(0x0004_u16 | (2 << 13) | (3 << 10) | (5 << 7) | (sz << 5)).to_le_bytes(),
            ld,
            true
        );
        assert_roundtrip!(
            &(0x0014_u16 | (2 << 13) | (3 << 10) | (5 << 7) | (sz << 5)).to_le_bytes(),
            st,
            true
        );
        assert_roundtrip!(
            &(0x0001_u16 | (2 << 13) | (3 << 10) | (4 << 7) | (sz << 5)).to_le_bytes(),
            ld,
            true
        );
        assert_roundtrip!(
            &(0x0011_u16 | (2 << 13) | (3 << 10) | (4 << 7) | (sz << 5)).to_le_bytes(),
            st,
            true
        );
        assert_roundtrip!(
            &(0x0005_u16 | (2 << 13) | (5 << 10) | (4 << 7) | (sz << 5)).to_le_bytes(),
            ld,
            true
        );
        assert_roundtrip!(
            &(0x0015_u16 | (2 << 13) | (2 << 10) | (4 << 7) | (sz << 5)).to_le_bytes(),
            st,
            true
        );
    }
    // 16-bit post-modify ldrd/strd allow odd rd (without rd/rn overlap)
    assert_roundtrip!(&[0xE5, 0x68], "ldrd", true);
    assert_roundtrip!(&[0xF5, 0x68], "strd", true);
    assert_roundtrip!(&[0xE5, 0xA8], "ldrd", true);
    // 16-bit ALU, shifts, bitr, FPU
    for (op, name) in [
        (0_u16, "eor"),
        (1, "add"),
        (2, "lsl"),
        (3, "sub"),
        (4, "lsr"),
        (5, "and"),
        (6, "asr"),
        (7, "orr"),
    ] {
        assert_roundtrip!(
            &(0x000A_u16 | (1 << 13) | (2 << 10) | (3 << 7) | (op << 4)).to_le_bytes(),
            name,
            true
        );
    }
    assert_roundtrip!(
        &(0x0006_u16 | (1 << 13) | (2 << 10) | (15 << 5)).to_le_bytes(),
        "lsr",
        true
    );
    assert_roundtrip!(
        &(0x0016_u16 | (1 << 13) | (2 << 10) | (15 << 5)).to_le_bytes(),
        "lsl",
        true
    );
    assert_roundtrip!(
        &(0x000E_u16 | (1 << 13) | (2 << 10) | (15 << 5)).to_le_bytes(),
        "asr",
        true
    );
    assert_roundtrip!(
        &(0x001E_u16 | (1 << 13) | (2 << 10)).to_le_bytes(),
        "bitr",
        true
    );
    for (op, name) in [
        (0_u16, "fadd"),
        (1, "fsub"),
        (2, "fmul"),
        (3, "fmadd"),
        (4, "fmsub"),
    ] {
        assert_roundtrip!(
            &(0x0007_u16 | (1 << 13) | (2 << 10) | (3 << 7) | (op << 4)).to_le_bytes(),
            name,
            true
        );
    }
    assert_roundtrip!(
        &(0x0057_u16 | (1 << 13) | (2 << 10)).to_le_bytes(),
        "float",
        true
    );
    assert_roundtrip!(
        &(0x0067_u16 | (1 << 13) | (2 << 10)).to_le_bytes(),
        "fix",
        true
    );
}

#[test]
fn roundtrips_all_32bit_instruction_families() {
    assert_roundtrip!(&0x000F_000F_u32.to_le_bytes(), "unimpl", true);
    assert_roundtrip!(&0x0402_194F_u32.to_le_bytes(), "rts", true);
    assert_roundtrip!(
        &(0x0002_014F_u32 | (1 << 26) | (2 << 10)).to_le_bytes(),
        "jr",
        true
    );
    assert_roundtrip!(
        &(0x0002_015F_u32 | (2 << 26) | (3 << 10)).to_le_bytes(),
        "jalr",
        true
    );
    // 32-bit branch
    assert_roundtrip!(
        &(0x0000_00E8_u32 | (0x0000_0100 << 8)).to_le_bytes(),
        "b.l",
        true
    );
    assert_roundtrip!(
        &(0x0000_00F8_u32 | (0x00FF_FF00 << 8)).to_le_bytes(),
        "bl.l",
        true
    );
    // 32-bit mov / movt / mov<cc> / movfs / movts
    assert_roundtrip!(
        &(0x0002_000B_u32 | (1 << 29) | (0x12 << 20) | (0x34 << 5)).to_le_bytes(),
        "mov.l",
        true
    );
    assert_roundtrip!(
        &(0x1002_000B_u32 | (1 << 29) | (0xAB << 20) | (0xCD << 5)).to_le_bytes(),
        "movt.l",
        true
    );
    assert_roundtrip!(
        &(0x0002_00EF_u32 | (1 << 29) | (2 << 26)).to_le_bytes(),
        "mov.l",
        true
    );
    assert_roundtrip!(
        &(0x0002_000F_u32 | (1 << 29) | (2 << 26)).to_le_bytes(),
        "moveq.l",
        true
    );
    assert_roundtrip!(
        &(0x0002_010F_u32 | (1 << 20) | (1 << 29) | (3 << 10)).to_le_bytes(),
        "movts.l",
        true
    );
    assert_roundtrip!(
        &(0x0002_011F_u32 | (3 << 20) | (1 << 29) | (1 << 10)).to_le_bytes(),
        "movfs.l",
        true
    );
    // 32-bit add/sub imm
    assert_roundtrip!(
        &(0x0000_001B_u32 | (1 << 29) | (0x10 << 16) | (5 << 7)).to_le_bytes(),
        "add.l",
        true
    );
    assert_roundtrip!(
        &(0x0000_003B_u32 | (1 << 29) | (0xFF << 16) | (7 << 7)).to_le_bytes(),
        "sub.l",
        true
    );
}

#[test]
fn roundtrips_32bit_memory_alu_and_fpu_families() {
    // 32-bit loads/stores (disp pre/post +/-, idx pre/post +/-, testset)
    for (sz, ld, st) in [
        (0_u32, "ldrb.l", "strb.l"),
        (1, "ldrh.l", "strh.l"),
        (2, "ldr.l", "str.l"),
        (3, "ldrd.l", "strd.l"),
    ] {
        assert_roundtrip!(
            &(0x0000_000C_u32 | (2 << 13) | (3 << 10) | (1 << 24) | (4 << 16) | (sz << 5))
                .to_le_bytes(),
            ld,
            true
        );
        assert_roundtrip!(
            &(0x0000_001C_u32 | (2 << 13) | (2 << 10) | (1 << 25) | (4 << 16) | (sz << 5))
                .to_le_bytes(),
            st,
            true
        );
        assert_roundtrip!(
            &(0x0000_0009_u32 | (2 << 13) | (3 << 10) | (4 << 7) | (1 << 20) | (sz << 5))
                .to_le_bytes(),
            ld,
            true
        );
        assert_roundtrip!(
            &(0x0000_001D_u32 | (2 << 13) | (2 << 10) | (4 << 7) | (sz << 5)).to_le_bytes(),
            st,
            true
        );
    }
    assert_roundtrip!(
        &(0x0020_0009_u32 | (2 << 13) | (3 << 10) | (4 << 7)).to_le_bytes(),
        "testsetb.l",
        true
    );
    assert_roundtrip!(
        &(0x0020_0029_u32 | (2 << 13) | (3 << 10) | (4 << 7)).to_le_bytes(),
        "testseth.l",
        true
    );
    assert_roundtrip!(
        &(0x0030_0049_u32 | (2 << 13) | (3 << 10) | (4 << 7)).to_le_bytes(),
        "testset.l",
        true
    );
    // 32-bit ALU, extended bitfield, shifts, bitr, FPU
    assert_roundtrip!(
        &(0x000A_001F_u32 | (1 << 29) | (2 << 26) | (3 << 23)).to_le_bytes(),
        "add.l",
        true
    );
    assert_roundtrip!(&(0x001A_000F_u32 | (1 << 29)).to_le_bytes(), "fext", true);
    assert_roundtrip!(&(0x001A_001F_u32 | (1 << 29)).to_le_bytes(), "fdep", true);
    assert_roundtrip!(&(0x001A_002F_u32 | (1 << 29)).to_le_bytes(), "lfsr", true);
    assert_roundtrip!(
        &(0x0006_000F_u32 | (1 << 29) | (5 << 5)).to_le_bytes(),
        "lsr.l",
        true
    );
    assert_roundtrip!(
        &(0x0006_001F_u32 | (1 << 29) | (5 << 5)).to_le_bytes(),
        "lsl.l",
        true
    );
    assert_roundtrip!(
        &(0x000E_000F_u32 | (1 << 29) | (5 << 5)).to_le_bytes(),
        "asr.l",
        true
    );
    assert_roundtrip!(&(0x000E_001F_u32 | (1 << 29)).to_le_bytes(), "bitr.l", true);
    assert_roundtrip!(&(0x0007_000F_u32 | (1 << 29)).to_le_bytes(), "fadd.l", true);
    assert_roundtrip!(
        &(0x0007_005F_u32 | (1 << 29)).to_le_bytes(),
        "float.l",
        true
    );
    assert_roundtrip!(&(0x0007_006F_u32 | (1 << 29)).to_le_bytes(), "fix.l", true);
    assert_roundtrip!(&(0x0007_007F_u32 | (1 << 29)).to_le_bytes(), "fabs", true);
    assert_roundtrip!(&(0x0017_000F_u32 | (1 << 29)).to_le_bytes(), "frecip", true);
    assert_roundtrip!(&(0x0017_001F_u32 | (1 << 29)).to_le_bytes(), "fsqrt", true);
}

#[test]
fn resolves_aliases_auto_widths_and_preserves_unallocated_encodings() {
    let b = backend();
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Epiphany));
    // Auto-width selection & ABI register aliases
    for (alias, expected_idx) in [
        ("a1", 0_u32),
        ("a2", 1),
        ("a3", 2),
        ("a4", 3),
        ("v1", 4),
        ("v2", 5),
        ("v3", 6),
        ("v4", 7),
        ("v5", 8),
        ("v6", 9),
        ("sb", 9),
        ("v7", 10),
        ("sl", 10),
        ("v8", 11),
        ("fp", 11),
        ("ip", 12),
        ("sp", 13),
        ("lr", 14),
        ("r63", 63),
    ] {
        let mut insn = Instruction::new(0, module.intern("jr").unwrap());
        insn.operands.push(Operand::Register(Register {
            name: module.intern(alias).unwrap(),
            class: None,
            index: None,
        }));
        let bytes = b.encode_instruction(&module, &insn).unwrap();
        assert_eq!(bytes.len(), if expected_idx < 8 { 2 } else { 4 });
    }
    // Unsuffixed branch, mov imm, movfs with Opaque sreg, iadd alias, and add imm auto-width
    let r1 = reg(&mut module, 1).unwrap();
    let r2 = reg(&mut module, 2).unwrap();
    let r3 = reg(&mut module, 3).unwrap();
    let cfg = Operand::Opaque(module.intern("config").unwrap());
    for (mnem, ops, expected_len) in [
        ("b", vec![Operand::Expression(Expr::Integer(8))], 2_usize),
        ("b", vec![Operand::Expression(Expr::Integer(512))], 4),
        (
            "mov",
            vec![r1.clone(), Operand::Immediate(Expr::Integer(42))],
            2,
        ),
        (
            "mov",
            vec![r1.clone(), Operand::Immediate(Expr::Integer(300))],
            4,
        ),
        ("movfs", vec![r1.clone(), cfg], 2),
        ("iadd", vec![r1.clone(), r2.clone(), r3], 2),
        (
            "add",
            vec![r1.clone(), r2.clone(), Operand::Immediate(Expr::Integer(2))],
            2,
        ),
        (
            "add",
            vec![r1, r2, Operand::Immediate(Expr::Integer(200))],
            4,
        ),
    ] {
        assert_eq!(
            encode_result(&mut module, mnem, ops).unwrap().len(),
            expected_len
        );
    }
}

#[test]
fn auto_widens_memory_and_move_encodings_to_32bit() {
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Epiphany));
    let r0 = reg(&mut module, 0).unwrap();
    let r1 = reg(&mut module, 1).unwrap();
    let r2 = reg(&mut module, 2).unwrap();
    let r8 = reg(&mut module, 8).unwrap();
    let imm0 = Operand::Immediate(Expr::Integer(0));
    let mem_disp = module.intern("mem_disp").unwrap();
    let mem_idx = module.intern("mem_idx").unwrap();

    // mem_disp widening: pm, negative offset, rd >= 8, rn >= 8, mag > 7
    let disp_cases = [
        (r0.clone(), r1.clone(), 0_i128, 1_i128),
        (r0.clone(), r1.clone(), -1, 0),
        (r8.clone(), r1.clone(), 0, 0),
        (r0.clone(), r8.clone(), 0, 0),
        (r0.clone(), r1.clone(), 8, 0),
    ];
    for (rd, rn, off, pm) in disp_cases {
        let bytes = encode_result(
            &mut module,
            "ldr",
            vec![
                rd,
                Operand::TargetSpecific {
                    kind: mem_disp,
                    fields: vec![
                        rn,
                        Operand::Immediate(Expr::Integer(off)),
                        Operand::Immediate(Expr::Integer(pm)),
                    ],
                },
            ],
        )
        .unwrap();
        assert_eq!(bytes.len(), 4);
    }

    // mem_idx widening: sub, explicit_sign, rd >= 8, rn >= 8, rm >= 8
    let idx_cases = [
        (r0.clone(), r1.clone(), r2.clone(), 1_i128, 0_i128),
        (r0.clone(), r1.clone(), r2.clone(), 0, 1),
        (r8.clone(), r1.clone(), r2.clone(), 0, 0),
        (r0.clone(), r8.clone(), r2, 0, 0),
        (r0, r1.clone(), r8.clone(), 0, 0),
    ];
    for (rd, rn, rm, sub, exp) in idx_cases {
        let bytes = encode_result(
            &mut module,
            "ldr",
            vec![
                rd,
                Operand::TargetSpecific {
                    kind: mem_idx,
                    fields: vec![
                        rn,
                        rm,
                        imm0.clone(),
                        Operand::Immediate(Expr::Integer(sub)),
                        Operand::Immediate(Expr::Integer(exp)),
                    ],
                },
            ],
        )
        .unwrap();
        assert_eq!(bytes.len(), 4);
    }

    // mov<cc>, movfs, and mov widening
    let sreg_cfg = Operand::Opaque(module.intern("config").unwrap());
    let sreg_dma = Operand::Opaque(module.intern("dma0config").unwrap());
    let sreg_iret = Operand::Opaque(module.intern("iret").unwrap());
    for (mnem, ops) in [
        ("moveq", vec![r8.clone(), r1.clone()]),
        ("moveq", vec![r1.clone(), r8.clone()]),
        ("movfs", vec![r8.clone(), sreg_cfg]),
        ("movfs", vec![r1.clone(), sreg_dma]),
        ("movfs", vec![r1.clone(), sreg_iret]),
        ("mov", vec![r8.clone(), r1.clone()]),
        ("mov", vec![r1, r8.clone()]),
        ("mov", vec![r8, Operand::Immediate(Expr::Integer(42))]),
    ] {
        assert_eq!(encode_result(&mut module, mnem, ops).unwrap().len(), 4);
    }
}

#[test]
fn auto_widens_alu_shift_and_fpu_encodings_to_32bit() {
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Epiphany));
    let r1 = reg(&mut module, 1).unwrap();
    let r2 = reg(&mut module, 2).unwrap();
    let r8 = reg(&mut module, 8).unwrap();
    let imm1 = Operand::Immediate(Expr::Integer(1));
    let imm3 = Operand::Immediate(Expr::Integer(3));

    for (mnem, ops) in [
        ("bitr", vec![r8.clone(), r1.clone()]),
        ("bitr", vec![r1.clone(), r8.clone()]),
        ("add", vec![r8.clone(), r1.clone(), r2.clone()]),
        ("add", vec![r1.clone(), r8.clone(), r2.clone()]),
        ("add", vec![r1.clone(), r2.clone(), r8.clone()]),
        ("add", vec![r8.clone(), r1.clone(), imm1.clone()]),
        ("add", vec![r1.clone(), r8.clone(), imm1]),
        ("lsl", vec![r8.clone(), r1.clone(), imm3.clone()]),
        ("lsl", vec![r1.clone(), r8.clone(), imm3]),
        ("fadd", vec![r8.clone(), r1.clone(), r2.clone()]),
        ("fadd", vec![r1.clone(), r8.clone(), r2.clone()]),
        ("fadd", vec![r1.clone(), r2, r8.clone()]),
        ("float", vec![r8.clone(), r1.clone()]),
        ("float", vec![r1, r8]),
    ] {
        assert_eq!(encode_result(&mut module, mnem, ops).unwrap().len(), 4);
    }
}

#[test]
fn preserves_unallocated_and_truncated_encodings() {
    // Unallocated 16-bit patterns -> insn16
    for half in [
        0x2061_u16, // ldrd pre-indexed odd rd=1
        0x0045,     // post-modify ldr with rd == rn
        0x4E65,     // post-modify ldrd with rd+1 == rn (rd=2, rn=3)
        0x2064,     // ldrd disp odd rd=1
        0x0053,     // op=5 on 0x3
        0x0077,     // op=7 on 16-bit FPU
        0x00D7,     // float (op3=5) with non-zero rm=1 on 16-bit FPU
        0x003E,     // bitr with non-zero S field
        0x00F2,     // mov with CC=15 on 0x2
        0x0122,     // op2 with bits[9:8] != 0 not matching system/movfs/movts/jr/jalr
    ] {
        assert_roundtrip!(&half.to_le_bytes(), "insn16", false);
    }
    // Unallocated 32-bit patterns -> insn32
    for word in [
        0x0001_0009_u32, // non-zero bits[19:16] on 0x9
        0x0020_0069,     // testsetd (B=3)
        0x0020_000D,     // testset with post-modify (nibble 0xD)
        0x0020_0019,     // testset with store bit set
        0x0060_0009,     // TS=3 on 0x9
        0x0000_2069,     // ldrd.l odd rd=1
        0x0000_004D,     // 32-bit post-modify indexed ldr with rd == rn
        0x0000_005B,     // invalid op on 0xB
        0x0100_000C,     // sub=1 with mag=0 on 0xC
        0x0000_206C,     // 32-bit disp ldrd with odd rd=1
        0x0200_004C,     // 32-bit disp post-modify ldr with rd == rn
        0x0002_014F,     // 32-bit jr with r0 (< 8)
        0x0002_015F,     // 32-bit jalr with r0 (< 8)
        0x0032_1D1F,     // invalid sreg group=3 index=7
        0x0002_00FF,     // 32-bit mov with CC=15
        0x001A_003F,     // extended bitfield op3=3 (> 2)
        0x0007_00FF,     // unallocated 0xF
    ] {
        assert_roundtrip!(&word.to_le_bytes(), "insn32", false);
    }
    // Truncated 32-bit instruction (2 bytes with 32-bit nibble) -> insn16; 1 byte -> insn8
    assert_roundtrip!(&[0x08, 0x00], "insn16", false);
    assert_roundtrip!(&[0xAB], "insn8", false);
}

#[test]
fn rejects_invalid_suffixes_operands_and_ranges() {
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Epiphany));
    let r0 = reg(&mut module, 0).unwrap();
    let r1 = reg(&mut module, 1).unwrap();
    let imm0 = Operand::Immediate(Expr::Integer(0));
    let bad_reg_idx = Operand::Register(Register {
        name: module.intern("r64").unwrap(),
        class: None,
        index: Some(64),
    });
    let bad_reg_name = Operand::Register(Register {
        name: module.intern("bad").unwrap(),
        class: None,
        index: None,
    });

    assert_encode_err!(&mut module, "unknown", vec![]);
    assert_encode_err!(&mut module, "nop.l", vec![]);
    assert_encode_err!(&mut module, "nop", vec![imm0.clone()]);
    assert_encode_err!(&mut module, "rts.l", vec![]);
    assert_encode_err!(&mut module, "rts", vec![imm0.clone()]);
    assert_encode_err!(&mut module, "unimpl.l", vec![]);
    assert_encode_err!(&mut module, "unimpl", vec![imm0.clone()]);
    assert_encode_err!(&mut module, "trap", vec![]);
    assert_encode_err!(
        &mut module,
        "trap",
        vec![Operand::Immediate(Expr::Integer(64))]
    );
    assert_encode_err!(&mut module, "jr.l", vec![r0.clone()]);
    assert_encode_err!(&mut module, "jr", vec![]);
    assert_encode_err!(&mut module, "jr", vec![bad_reg_idx]);
    assert_encode_err!(&mut module, "jr", vec![bad_reg_name]);
    assert_encode_err!(&mut module, "jr", vec![imm0.clone()]);
    assert_encode_err!(&mut module, "b.b", vec![imm0.clone()]);
    assert_encode_err!(&mut module, "b", vec![]);
    assert_encode_err!(
        &mut module,
        "b.s",
        vec![Operand::Expression(Expr::Integer(512))]
    );
    assert_encode_err!(
        &mut module,
        "b.l",
        vec![Operand::Expression(Expr::Integer(1 << 26))]
    );
    assert_encode_err!(&mut module, "b", vec![r0.clone()]);
    assert_encode_err!(&mut module, "ldr.s", vec![r0.clone(), imm0.clone()]);
    assert_encode_err!(&mut module, "ldr", vec![r0.clone()]);
    assert_encode_err!(&mut module, "ldr", vec![r0, imm0.clone()]);
    assert_encode_err!(&mut module, "ldrd", vec![r1, imm0]);
}

#[test]
fn rejects_invalid_memory_target_specific_operands() {
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Epiphany));
    let r0 = reg(&mut module, 0).unwrap();
    let r1 = reg(&mut module, 1).unwrap();
    let imm0 = Operand::Immediate(Expr::Integer(0));
    let mem_disp = module.intern("mem_disp").unwrap();
    assert_encode_err!(
        &mut module,
        "testset",
        vec![
            r0.clone(),
            Operand::TargetSpecific {
                kind: mem_disp,
                fields: vec![r1.clone(), imm0.clone(), imm0.clone()],
            },
        ]
    );
    assert_encode_err!(
        &mut module,
        "ldr",
        vec![
            r0.clone(),
            Operand::TargetSpecific {
                kind: mem_disp,
                fields: vec![],
            },
        ]
    );
    assert_encode_err!(
        &mut module,
        "ldr",
        vec![
            r0.clone(),
            Operand::TargetSpecific {
                kind: mem_disp,
                fields: vec![
                    r0.clone(),
                    imm0.clone(),
                    Operand::Immediate(Expr::Integer(1)),
                ],
            },
        ]
    );
    assert_encode_err!(
        &mut module,
        "ldr",
        vec![
            r0.clone(),
            Operand::TargetSpecific {
                kind: mem_disp,
                fields: vec![
                    r1.clone(),
                    Operand::Immediate(Expr::Integer(-2048)),
                    imm0.clone(),
                ],
            },
        ]
    );
    assert_encode_err!(
        &mut module,
        "ldrd",
        vec![
            r1.clone(),
            Operand::TargetSpecific {
                kind: mem_disp,
                fields: vec![r0.clone(), imm0.clone(), imm0.clone()],
            },
        ]
    );
    assert_encode_err!(
        &mut module,
        "ldrd",
        vec![
            r0,
            Operand::TargetSpecific {
                kind: mem_disp,
                fields: vec![r1, imm0, Operand::Immediate(Expr::Integer(1))],
            },
        ]
    );
}

#[test]
fn rejects_invalid_indexed_memory_operands() {
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Epiphany));
    let r0 = reg(&mut module, 0).unwrap();
    let r1 = reg(&mut module, 1).unwrap();
    let imm0 = Operand::Immediate(Expr::Integer(0));
    let mem_idx = module.intern("mem_idx").unwrap();
    let mem_bad = module.intern("mem_bad").unwrap();
    assert_encode_err!(
        &mut module,
        "ldr",
        vec![
            r0.clone(),
            Operand::TargetSpecific {
                kind: mem_idx,
                fields: vec![],
            },
        ]
    );
    assert_encode_err!(
        &mut module,
        "testset",
        vec![
            r0.clone(),
            Operand::TargetSpecific {
                kind: mem_idx,
                fields: vec![
                    r1.clone(),
                    r1.clone(),
                    Operand::Immediate(Expr::Integer(1)),
                    imm0.clone(),
                    imm0.clone(),
                ],
            },
        ]
    );
    assert_encode_err!(
        &mut module,
        "ldr",
        vec![
            r0.clone(),
            Operand::TargetSpecific {
                kind: mem_idx,
                fields: vec![
                    r0.clone(),
                    r1,
                    Operand::Immediate(Expr::Integer(1)),
                    imm0.clone(),
                    imm0,
                ],
            },
        ]
    );
    assert_encode_err!(
        &mut module,
        "ldr",
        vec![
            r0,
            Operand::TargetSpecific {
                kind: mem_bad,
                fields: vec![],
            },
        ]
    );
}

#[test]
fn rejects_invalid_doubleword_indexed_operands() {
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Epiphany));
    let r0 = reg(&mut module, 0).unwrap();
    let r1 = reg(&mut module, 1).unwrap();
    let r2 = reg(&mut module, 2).unwrap();
    let r4 = reg(&mut module, 4).unwrap();
    let imm0 = Operand::Immediate(Expr::Integer(0));
    let mem_idx = module.intern("mem_idx").unwrap();
    // 32-bit post-modify and indexed ldrd enforce even rd; ldrd post-modify rejects rd+1 == rn
    assert_encode_err!(
        &mut module,
        "ldrd",
        vec![
            r1.clone(),
            Operand::TargetSpecific {
                kind: mem_idx,
                fields: vec![
                    r0.clone(),
                    r2.clone(),
                    imm0.clone(),
                    imm0.clone(),
                    imm0.clone(),
                ],
            },
        ]
    );
    assert_encode_err!(
        &mut module,
        "ldrd",
        vec![
            r1.clone(),
            Operand::TargetSpecific {
                kind: mem_idx,
                fields: vec![
                    r4,
                    r0.clone(),
                    Operand::Immediate(Expr::Integer(1)),
                    imm0.clone(),
                    Operand::Immediate(Expr::Integer(1)),
                ],
            },
        ]
    );
    assert_encode_err!(
        &mut module,
        "ldrd",
        vec![
            r0,
            Operand::TargetSpecific {
                kind: mem_idx,
                fields: vec![
                    r1,
                    r2,
                    Operand::Immediate(Expr::Integer(1)),
                    imm0.clone(),
                    imm0,
                ],
            },
        ]
    );
}

#[test]
fn rejects_invalid_move_alu_fpu_and_raw_operands() {
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Epiphany));
    let r0 = reg(&mut module, 0).unwrap();
    let r1 = reg(&mut module, 1).unwrap();
    let r8 = reg(&mut module, 8).unwrap();
    let imm0 = Operand::Immediate(Expr::Integer(0));
    let sreg_cfg = Operand::Opaque(module.intern("config").unwrap());
    let bad_sreg = Operand::Opaque(module.intern("badsreg").unwrap());
    assert_encode_err!(&mut module, "mov", vec![r0.clone()]);
    assert_encode_err!(&mut module, "mov.s", vec![r0.clone(), imm0.clone()]);
    assert_encode_err!(&mut module, "mov.b", vec![r8.clone(), imm0.clone()]);
    assert_encode_err!(
        &mut module,
        "mov.b",
        vec![r0.clone(), Operand::Immediate(Expr::Integer(256))]
    );
    assert_encode_err!(
        &mut module,
        "mov.l",
        vec![r0.clone(), Operand::Immediate(Expr::Integer(70_000))]
    );
    assert_encode_err!(&mut module, "movt", vec![r0.clone()]);
    assert_encode_err!(&mut module, "moveq", vec![r0.clone()]);
    assert_encode_err!(&mut module, "movfs", vec![r0.clone()]);
    assert_encode_err!(&mut module, "movfs", vec![r0.clone(), bad_sreg]);
    assert_encode_err!(&mut module, "movfs", vec![r0.clone(), imm0.clone()]);
    assert_encode_err!(&mut module, "movts", vec![sreg_cfg]);
    assert_encode_err!(&mut module, "fext", vec![r0.clone()]);
    assert_encode_err!(&mut module, "bitr", vec![r0.clone()]);
    assert_encode_err!(&mut module, "add", vec![r0.clone()]);
    assert_encode_err!(
        &mut module,
        "add.b",
        vec![r0.clone(), r1.clone(), imm0.clone()]
    );
    assert_encode_err!(
        &mut module,
        "add.s",
        vec![r8.clone(), r1.clone(), imm0.clone()]
    );
    assert_encode_err!(&mut module, "add.s", vec![r0.clone(), r8, imm0.clone()]);
    assert_encode_err!(
        &mut module,
        "add.s",
        vec![r0.clone(), r1.clone(), Operand::Immediate(Expr::Integer(4))]
    );
    assert_encode_err!(
        &mut module,
        "add.l",
        vec![
            r0.clone(),
            r1.clone(),
            Operand::Immediate(Expr::Integer(1024)),
        ]
    );
    assert_encode_err!(&mut module, "eor", vec![r0.clone(), r1.clone(), imm0]);
    assert_encode_err!(
        &mut module,
        "lsl",
        vec![r0.clone(), r1, Operand::Immediate(Expr::Integer(32))]
    );
    assert_encode_err!(&mut module, "fadd", vec![r0.clone()]);
    assert_encode_err!(&mut module, "float", vec![r0.clone()]);
    assert_encode_err!(&mut module, "fabs", vec![r0]);
    assert_encode_err!(&mut module, "insn32", vec![]);
    assert_encode_err!(
        &mut module,
        "insn32",
        vec![Operand::Immediate(Expr::Integer(-1))]
    );
    assert_encode_err!(&mut module, "insn16", vec![]);
    assert_encode_err!(
        &mut module,
        "insn16",
        vec![Operand::Immediate(Expr::Integer(70_000))]
    );
    assert_encode_err!(&mut module, "insn8", vec![]);
    assert_encode_err!(
        &mut module,
        "insn8",
        vec![Operand::Immediate(Expr::Integer(256))]
    );
}
