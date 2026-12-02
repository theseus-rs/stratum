use crate::short::{
    acc_op, even_gpr, even_gpr_op, gpr_op, imm_val, make_acc_op, make_gpr, make_gpr_op, parse_acc,
    single_imm, u16_range,
};
use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{AsmModule, Error, Expr, MemoryOperand, Operand, Result};

const ALU3_OPS: &[(&str, u32)] = &[
    ("add3", 0xC100_0000),
    ("or3", 0xC400_0000),
    ("xor3", 0xC500_0000),
    ("and3", 0xC600_0000),
];

const IMM16_REG_OPS: &[(&str, u32)] = &[
    ("cmpeqi.l", 0xC200_0000),
    ("cmpi.l", 0xC300_0000),
    ("tst0i", 0xC700_0000),
    ("tst1i", 0xCF00_0000),
    ("ldi.l", 0xE000_0000),
    ("cmpui", 0xE300_0000),
];

const BRANCH_L_OPS: &[(&str, u32)] = &[
    ("bra.l", 0xE400_0000),
    ("bl.l", 0xE480_0000),
    ("brf0f.l", 0xE500_0000),
    ("brf0t.l", 0xE580_0000),
];

const DISP_MEM_OPS: &[(&str, u32, bool)] = &[
    ("ld", 0xF000_0000, false),
    ("ld2w", 0xF100_0000, true),
    ("st", 0xF400_0000, false),
    ("st2w", 0xF500_0000, true),
    ("ldb", 0xF800_0000, false),
    ("ldub", 0xF900_0000, false),
    ("stb", 0xFC00_0000, false),
];

const ABS_MEM_OPS: &[(&str, u32, bool)] = &[
    ("ld", 0xF201_0000, false),
    ("ld2w", 0xF301_0000, true),
    ("st", 0xF601_0000, false),
    ("st2w", 0xF701_0000, true),
];

const ACC3_OPS: &[(&str, u32)] = &[
    ("subac3", 0xD700_0000),
    ("subac3s", 0xD700_1000),
    ("addac3", 0xD700_0200),
    ("addac3s", 0xD700_1200),
];

pub(crate) fn encode_long(
    module: &AsmModule,
    mnemonic: &str,
    ops: &[Operand],
) -> Result<Option<u32>> {
    for &(name, base) in ALU3_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            let [o0, o1, o2] = ops else {
                return Err(Error::Malformed("d10v alu3 operand count"));
            };
            let rd = u32::from(gpr_op(module, o0)?);
            let rs = u32::from(gpr_op(module, o1)?);
            let imm = u32::from(imm16(imm_val(o2)?)?);
            return Ok(Some(base | (rd << 20) | (rs << 16) | imm));
        }
    }
    for &(name, base) in IMM16_REG_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            let [o0, o1] = ops else {
                return Err(Error::Malformed("d10v imm16 operand count"));
            };
            let rd = u32::from(gpr_op(module, o0)?);
            let imm = u32::from(imm16(imm_val(o1)?)?);
            return Ok(Some(base | (rd << 20) | imm));
        }
    }
    for &(name, base) in BRANCH_L_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            let disp = single_imm(ops)?;
            if !(-32768..=32767).contains(&disp) {
                return Err(Error::ValueOutOfRange("d10v long branch"));
            }
            #[expect(clippy::cast_sign_loss, reason = "masked to 16 bits")]
            let d16 = (disp & 0xFFFF) as u32;
            return Ok(Some(base | d16));
        }
    }
    if mnemonic.eq_ignore_ascii_case("rep") {
        let [o0, o1] = ops else {
            return Err(Error::Malformed("d10v rep operand count"));
        };
        let rs = u32::from(gpr_op(module, o0)?);
        let disp = u32::from(imm16(imm_val(o1)?)?);
        return Ok(Some(0xE700_0000 | (rs << 16) | disp));
    }
    if mnemonic.eq_ignore_ascii_case("repi") {
        let [o0, o1] = ops else {
            return Err(Error::Malformed("d10v repi operand count"));
        };
        let cnt = u32::from(u16_range(imm_val(o0)?, 0, 255, "d10v repi count")?);
        let disp = u32::from(imm16(imm_val(o1)?)?);
        return Ok(Some(0xEF00_0000 | (cnt << 16) | disp));
    }
    if let Some(word) = encode_long_mem(module, mnemonic, ops)? {
        return Ok(Some(word));
    }
    encode_long_dsp(module, mnemonic, ops)
}

fn encode_long_mem(module: &AsmModule, mnemonic: &str, ops: &[Operand]) -> Result<Option<u32>> {
    let [o0, Operand::Memory(mem)] = ops else {
        return Ok(None);
    };
    if mem.index.is_some() || mem.scale != 1 {
        return Ok(None);
    }
    let Some(Expr::Integer(disp_val)) = &mem.displacement else {
        return Ok(None);
    };
    if let Some(base_reg) = &mem.base {
        for &(name, base_op, even) in DISP_MEM_OPS {
            if mnemonic.eq_ignore_ascii_case(name) {
                let r = if even {
                    even_gpr_op(module, o0)?
                } else {
                    gpr_op(module, o0)?
                };
                let rb = crate::short::parse_gpr(module.resolve(base_reg.name)?)?;
                let d16 = u32::from(imm16(*disp_val)?);
                return Ok(Some(
                    base_op | (u32::from(r) << 20) | (u32::from(rb) << 16) | d16,
                ));
            }
        }
    } else {
        for &(name, base_op, even) in ABS_MEM_OPS {
            if mnemonic.eq_ignore_ascii_case(name) {
                let r = if even {
                    even_gpr_op(module, o0)?
                } else {
                    gpr_op(module, o0)?
                };
                let addr16 = u32::from(imm16(*disp_val)?);
                return Ok(Some(base_op | (u32::from(r) << 20) | addr16));
            }
        }
    }
    Ok(None)
}

fn encode_long_dsp(module: &AsmModule, mnemonic: &str, ops: &[Operand]) -> Result<Option<u32>> {
    if mnemonic.eq_ignore_ascii_case("divs") {
        let [o0, o1] = ops else {
            return Err(Error::Malformed("d10v divs operand count"));
        };
        let rd = u32::from(even_gpr_op(module, o0)?);
        let rs = u32::from(gpr_op(module, o1)?);
        return Ok(Some(
            0xD400_2800 | (rd << 20) | (rs << 16) | (rd << 5) | (rs << 1),
        ));
    }
    if mnemonic.eq_ignore_ascii_case("exp") {
        let [o0, Operand::Register(r1)] = ops else {
            return Err(Error::Malformed("d10v exp operand count"));
        };
        let rd = u32::from(gpr_op(module, o0)?);
        let r1_name = module.resolve(r1.name)?;
        if let Some(as_) = parse_acc(r1_name) {
            return Ok(Some(0xD500_2A02 | (rd << 5) | (u32::from(as_) << 4)));
        }
        let rs = u32::from(even_gpr(r1_name)?);
        return Ok(Some(0xD500_2A00 | (rd << 5) | (rs << 1)));
    }
    for &(name, base) in ACC3_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            let [o0, Operand::Register(r1), o2] = ops else {
                return Err(Error::Malformed("d10v acc3 operand count"));
            };
            let rd = u32::from(even_gpr_op(module, o0)?);
            let as2 = u32::from(acc_op(module, o2)?);
            let r1_name = module.resolve(r1.name)?;
            if let Some(as1) = parse_acc(r1_name) {
                return Ok(Some(base | 0x2 | (rd << 5) | (u32::from(as1) << 4) | as2));
            }
            let rs = u32::from(even_gpr(r1_name)?);
            return Ok(Some(base | (rd << 5) | (rs << 1) | as2));
        }
    }
    Ok(None)
}

pub(crate) fn decode_long(
    module: &mut AsmModule,
    word: u32,
) -> Result<Option<(&'static str, Vec<Operand>)>> {
    let rd = ((word >> 20) & 0xF) as u16;
    let rs = ((word >> 16) & 0xF) as u16;
    let imm_u = i128::from(word & 0xFFFF);
    let imm_s = i128::from(((word & 0xFFFF) as u16).cast_signed());

    for &(name, base) in ALU3_OPS {
        if (word & 0xFF00_0000) == base {
            return Ok(Some((
                name,
                vec![
                    make_gpr_op(module, rd)?,
                    make_gpr_op(module, rs)?,
                    Operand::Immediate(Expr::Integer(imm_u)),
                ],
            )));
        }
    }
    for &(name, base) in IMM16_REG_OPS {
        if (word & 0xFF0F_0000) == base {
            return Ok(Some((
                name,
                vec![
                    make_gpr_op(module, rd)?,
                    Operand::Immediate(Expr::Integer(imm_u)),
                ],
            )));
        }
    }
    for &(name, base) in BRANCH_L_OPS {
        if (word & 0xFFFF_0000) == base {
            return Ok(Some((name, vec![Operand::Immediate(Expr::Integer(imm_s))])));
        }
    }
    if (word & 0xFFF0_0000) == 0xE700_0000 {
        return Ok(Some((
            "rep",
            vec![
                make_gpr_op(module, rs)?,
                Operand::Immediate(Expr::Integer(imm_u)),
            ],
        )));
    }
    if (word & 0xFF00_0000) == 0xEF00_0000 {
        let cnt = i128::from((word >> 16) & 0xFF);
        return Ok(Some((
            "repi",
            vec![
                Operand::Immediate(Expr::Integer(cnt)),
                Operand::Immediate(Expr::Integer(imm_u)),
            ],
        )));
    }
    for &(name, base, even) in DISP_MEM_OPS {
        if (word & 0xFF00_0000) == base && (!even || (rd & 1) == 0) {
            return Ok(Some((
                name,
                vec![
                    make_gpr_op(module, rd)?,
                    Operand::Memory(MemoryOperand {
                        base: Some(make_gpr(module, rs)?),
                        index: None,
                        scale: 1,
                        displacement: Some(Expr::Integer(imm_u)),
                    }),
                ],
            )));
        }
    }
    for &(name, base, even) in ABS_MEM_OPS {
        if (word & 0xFF0F_0000) == base && (!even || (rd & 1) == 0) {
            return Ok(Some((
                name,
                vec![
                    make_gpr_op(module, rd)?,
                    Operand::Memory(MemoryOperand {
                        base: None,
                        index: None,
                        scale: 1,
                        displacement: Some(Expr::Integer(imm_u)),
                    }),
                ],
            )));
        }
    }
    decode_long_dsp(module, word)
}

fn decode_long_dsp(
    module: &mut AsmModule,
    word: u32,
) -> Result<Option<(&'static str, Vec<Operand>)>> {
    let dst_lo = ((word >> 5) & 0xF) as u16;
    let src_lo = ((word >> 1) & 0xF) as u16;
    if (word & 0xFF00_FE01) == 0xD400_2800 {
        let dst_hi = ((word >> 20) & 0xF) as u16;
        let src_hi = ((word >> 16) & 0xF) as u16;
        if dst_hi == dst_lo && src_hi == src_lo && (dst_lo & 1) == 0 {
            return Ok(Some((
                "divs",
                vec![make_gpr_op(module, dst_lo)?, make_gpr_op(module, src_lo)?],
            )));
        }
    }
    if (word & 0xFFFF_FE0F) == 0xD500_2A02 {
        let as_ = ((word >> 4) & 1) as u16;
        return Ok(Some((
            "exp",
            vec![make_gpr_op(module, dst_lo)?, make_acc_op(module, as_)?],
        )));
    }
    if (word & 0xFFFF_FE01) == 0xD500_2A00 && (src_lo & 1) == 0 {
        return Ok(Some((
            "exp",
            vec![make_gpr_op(module, dst_lo)?, make_gpr_op(module, src_lo)?],
        )));
    }
    for &(name, base) in ACC3_OPS {
        if (word & 0xFFFF_FE0E) == (base | 0x2) && (dst_lo & 1) == 0 {
            let as1 = ((word >> 4) & 1) as u16;
            let as2 = (word & 1) as u16;
            return Ok(Some((
                name,
                vec![
                    make_gpr_op(module, dst_lo)?,
                    make_acc_op(module, as1)?,
                    make_acc_op(module, as2)?,
                ],
            )));
        }
        if (word & 0xFFFF_FE02) == base && (dst_lo & 1) == 0 {
            let as2 = (word & 1) as u16;
            return Ok(Some((
                name,
                vec![
                    make_gpr_op(module, dst_lo)?,
                    make_gpr_op(module, src_lo)?,
                    make_acc_op(module, as2)?,
                ],
            )));
        }
    }
    Ok(None)
}

fn imm16(v: i128) -> Result<u16> {
    if !(-32768..=65535).contains(&v) {
        return Err(Error::ValueOutOfRange("d10v imm16"));
    }
    #[expect(clippy::cast_sign_loss, reason = "masked to 16 bits")]
    Ok((v & 0xFFFF) as u16)
}
