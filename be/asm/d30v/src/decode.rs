use crate::encode::{
    ALU3_OPS, BIT_OPS, BR1_OPS, BR2_DISP6_OPS, BR2_REG_OPS, CMP_SIGNED, CMP_UNSIGNED, FLAG_OPS,
    IU_REG3_OPS, MEM_OPS, NOP_SUB31, SHIFT_SHORT_OPS, Unit,
};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{AsmModule, Expr, MemoryOperand, Operand, Register, Result};

const CC_SUFFIXES: [&str; 7] = ["", "/tx", "/fx", "/xt", "/xf", "/tt", "/tf"];

pub(crate) fn decode_long(
    module: &mut AsmModule,
    w_l: u32,
    w_r: u32,
) -> Result<Option<(String, Vec<Operand>)>> {
    if (w_r & 0xF00C_0000) != 0x8000_0000 {
        return Ok(None);
    }
    let cc = (w_l >> 28) & 7;
    if cc == 7 {
        return Ok(None);
    }
    let imm32 = ((w_l & 0x3F) << 26) | (((w_r >> 20) & 0xFF) << 18) | (w_r & 0x3_FFFF);
    let imm_i = i128::from(imm32.cast_signed());
    let base_l = w_l & 0x0FFF_FFC0;
    let ra = (w_l >> 12) & 0x3F;
    let rb = (w_l >> 6) & 0x3F;

    // ALU & Logic long (I = 1, bit 18 = 0)
    if (base_l & 0x000C_0000) == 0x0008_0000 {
        let top = base_l & 0x0FF0_0000;
        for &(mn, base) in ALU3_OPS {
            if top == base {
                let ops = vec![
                    make_gpr_op(module, ra)?,
                    make_gpr_op(module, rb)?,
                    Operand::Immediate(Expr::Integer(imm_i)),
                ];
                return Ok(Some((fmt_mnem(mn, true, cc), ops)));
            }
        }
        // Compares
        if matches!(top, 0x02C0_0000 | 0x02D0_0000) {
            let cmp_cc = (w_l >> 15) & 7;
            let fd = (w_l >> 12) & 7;
            let table = if top == 0x02C0_0000 {
                CMP_SIGNED
            } else {
                CMP_UNSIGNED
            };
            for &(mn, code) in table {
                if code == cmp_cc {
                    let ops = vec![
                        make_flag_op(module, fd)?,
                        make_gpr_op(module, rb)?,
                        Operand::Immediate(Expr::Integer(imm_i)),
                    ];
                    return Ok(Some((fmt_mnem(mn, true, cc), ops)));
                }
            }
        }
        // Memory disp long (M = 10 -> bit 19 = 1, bit 18 = 0)
        for &(mn, base, even_ra) in MEM_OPS {
            if top == base && (!even_ra || (ra & 1) == 0) {
                let mem = Operand::Memory(MemoryOperand {
                    base: Some(make_gpr(module, rb)?),
                    index: None,
                    scale: 1,
                    displacement: Some(Expr::Integer(imm_i)),
                });
                let ops = vec![make_gpr_op(module, ra)?, mem];
                return Ok(Some((fmt_mnem(mn, true, cc), ops)));
            }
        }
    }

    // Long branches / jumps / repeat (bit 19 = 1)
    if (base_l & 0x0008_0000) != 0 {
        return decode_long_branch(module, base_l, cc, imm_i);
    }
    Ok(None)
}

fn decode_long_branch(
    module: &mut AsmModule,
    base_l: u32,
    cc: u32,
    imm_i: i128,
) -> Result<Option<(String, Vec<Operand>)>> {
    let ra = (base_l >> 12) & 0x3F;
    let rb = (base_l >> 6) & 0x3F;
    for &(mn, base) in BR1_OPS {
        if base_l == (base | 0x0008_0000) {
            return Ok(Some((
                fmt_mnem(mn, true, cc),
                vec![Operand::Immediate(Expr::Integer(imm_i))],
            )));
        }
    }
    if rb != 0 {
        return Ok(None);
    }
    let masked = base_l & 0x0FFC_0000;
    for &(mn, base) in BR2_REG_OPS {
        if masked == (base | 0x0008_0000) {
            return Ok(Some((
                fmt_mnem(mn, true, cc),
                vec![
                    make_gpr_op(module, ra)?,
                    Operand::Immediate(Expr::Integer(imm_i)),
                ],
            )));
        }
    }
    for &(mn, base) in BR2_DISP6_OPS {
        if masked == (base | 0x0008_0000) {
            return Ok(Some((
                fmt_mnem(mn, true, cc),
                vec![
                    Operand::Immediate(Expr::Integer(i128::from(ra) << 3)),
                    Operand::Immediate(Expr::Integer(imm_i)),
                ],
            )));
        }
    }
    if masked == 0x01A8_0000 {
        return Ok(Some((
            fmt_mnem("repeati", true, cc),
            vec![
                Operand::Immediate(Expr::Integer(i128::from(ra))),
                Operand::Immediate(Expr::Integer(imm_i)),
            ],
        )));
    }
    Ok(None)
}

pub(crate) fn decode_short(
    module: &mut AsmModule,
    sub: u32,
) -> Result<Option<(String, Vec<Operand>, Unit)>> {
    let sub = sub & 0x7FFF_FFFF;
    let cc = (sub >> 28) & 7;
    if cc == 7 {
        return Ok(None);
    }
    let body = sub & 0x0FFF_FFFF;

    if body == NOP_SUB31 {
        return Ok(Some((fmt_mnem("nop", false, cc), Vec::new(), Unit::Either)));
    }
    if body == 0x0080_0000 {
        return Ok(Some((fmt_mnem("reit", false, cc), Vec::new(), Unit::Mu)));
    }
    if let Some(res) = decode_short_alu_logic(module, body, cc)? {
        return Ok(Some(res));
    }
    if let Some(res) = decode_short_mem_branch_sys(module, body, cc)? {
        return Ok(Some(res));
    }
    decode_short_iu(module, body, cc)
}

fn decode_short_alu_logic(
    module: &mut AsmModule,
    body: u32,
    cc: u32,
) -> Result<Option<(String, Vec<Operand>, Unit)>> {
    let top = body & 0x0FF0_0000;
    let i_bit = (body >> 19) & 1;
    let sub1 = (body >> 18) & 1;
    let ra = (body >> 12) & 0x3F;
    let rb = (body >> 6) & 0x3F;
    let rc = body & 0x3F;

    if sub1 == 0 {
        if (body & 0x0FFC_003F) == 0x0880_0000 {
            return Ok(Some((
                fmt_mnem("abs", false, cc),
                vec![make_gpr_op(module, ra)?, make_gpr_op(module, rb)?],
                Unit::Either,
            )));
        }
        if (body & 0x0FFC_003F) == 0x0390_0000 {
            return Ok(Some((
                fmt_mnem("not", false, cc),
                vec![make_gpr_op(module, ra)?, make_gpr_op(module, rb)?],
                Unit::Either,
            )));
        }
        for &(mn, base) in ALU3_OPS.iter().chain(SHIFT_SHORT_OPS.iter()) {
            if top == base {
                let rhs = reg_or_simm6(module, i_bit, rc)?;
                return Ok(Some((
                    fmt_mnem(mn, false, cc),
                    vec![make_gpr_op(module, ra)?, make_gpr_op(module, rb)?, rhs],
                    Unit::Either,
                )));
            }
        }
        for &(mn, base, dst_flag) in BIT_OPS {
            if top == base {
                if dst_flag && ra >= 8 {
                    return Ok(None);
                }
                if i_bit == 1 && rc >= 32 {
                    return Ok(None);
                }
                let o0 = if dst_flag {
                    make_flag_op(module, ra)?
                } else {
                    make_gpr_op(module, ra)?
                };
                let o2 = if i_bit == 0 {
                    make_gpr_op(module, rc)?
                } else {
                    Operand::Immediate(Expr::Integer(i128::from(rc)))
                };
                return Ok(Some((
                    fmt_mnem(mn, false, cc),
                    vec![o0, make_gpr_op(module, rb)?, o2],
                    Unit::Either,
                )));
            }
        }
        if (body & 0x0FFC_003F) == 0x0290_0000 && ra < 8 && rb < 8 {
            return Ok(Some((
                fmt_mnem("notfg", false, cc),
                vec![make_flag_op(module, ra)?, make_flag_op(module, rb)?],
                Unit::Either,
            )));
        }
        return decode_short_flags_cmp(module, body, cc);
    }
    Ok(None)
}

fn decode_short_flags_cmp(
    module: &mut AsmModule,
    body: u32,
    cc: u32,
) -> Result<Option<(String, Vec<Operand>, Unit)>> {
    let top = body & 0x0FF0_0000;
    let i_bit = (body >> 19) & 1;
    let ra = (body >> 12) & 0x3F;
    let rb = (body >> 6) & 0x3F;
    let rc = body & 0x3F;

    for &(mn, base) in FLAG_OPS {
        if top == base && ra < 8 && rb < 8 {
            if i_bit == 0 && rc >= 8 {
                return Ok(None);
            }
            let o2 = if i_bit == 0 {
                make_flag_op(module, rc)?
            } else {
                Operand::Immediate(Expr::Integer(i128::from(rc)))
            };
            return Ok(Some((
                fmt_mnem(mn, false, cc),
                vec![make_flag_op(module, ra)?, make_flag_op(module, rb)?, o2],
                Unit::Either,
            )));
        }
    }
    if matches!(top, 0x02C0_0000 | 0x02D0_0000) {
        let cmp_cc = (body >> 15) & 7;
        let fd = (body >> 12) & 7;
        let table = if top == 0x02C0_0000 {
            CMP_SIGNED
        } else {
            CMP_UNSIGNED
        };
        for &(mn, code) in table {
            if code == cmp_cc {
                let o2 = if i_bit == 0 {
                    make_gpr_op(module, rc)?
                } else if top == 0x02C0_0000 {
                    Operand::Immediate(Expr::Integer(sign_ext(rc, 6)))
                } else {
                    Operand::Immediate(Expr::Integer(i128::from(rc)))
                };
                return Ok(Some((
                    fmt_mnem(mn, false, cc),
                    vec![make_flag_op(module, fd)?, make_gpr_op(module, rb)?, o2],
                    Unit::Either,
                )));
            }
        }
    }
    Ok(None)
}

fn decode_short_mem_branch_sys(
    module: &mut AsmModule,
    body: u32,
    cc: u32,
) -> Result<Option<(String, Vec<Operand>, Unit)>> {
    let top = body & 0x0FF0_0000;
    let ra = (body >> 12) & 0x3F;
    let rb = (body >> 6) & 0x3F;
    let rc = body & 0x3F;

    for &(mn, base, even_ra) in MEM_OPS {
        if top == base && (!even_ra || (ra & 1) == 0) {
            let mode = (body >> 18) & 3;
            let mem = match mode {
                0 => MemoryOperand {
                    base: Some(make_gpr(module, rb)?),
                    index: Some(make_gpr(module, rc)?),
                    scale: 1,
                    displacement: None,
                },
                1 => MemoryOperand {
                    base: Some(make_gpr(module, rb)?),
                    index: Some(make_gpr(module, rc)?),
                    scale: 2,
                    displacement: None,
                },
                3 => MemoryOperand {
                    base: Some(make_gpr(module, rb)?),
                    index: Some(make_gpr(module, rc)?),
                    scale: 3,
                    displacement: None,
                },
                _ => MemoryOperand {
                    base: Some(make_gpr(module, rb)?),
                    index: None,
                    scale: 1,
                    displacement: Some(Expr::Integer(sign_ext(rc, 6))),
                },
            };
            return Ok(Some((
                fmt_mnem(mn, false, cc),
                vec![make_gpr_op(module, ra)?, Operand::Memory(mem)],
                Unit::Mu,
            )));
        }
    }
    if (body & 0x0FF7_F000) == 0x0474_0000 {
        let mn = if (body & 0x0008_0000) != 0 {
            "moddec"
        } else {
            "modinc"
        };
        return Ok(Some((
            fmt_mnem(mn, false, cc),
            vec![
                make_gpr_op(module, rb)?,
                Operand::Immediate(Expr::Integer(sign_ext(rc, 6))),
            ],
            Unit::Mu,
        )));
    }
    decode_short_branch_and_sys(module, body, cc)
}

fn decode_short_branch_and_sys(
    module: &mut AsmModule,
    body: u32,
    cc: u32,
) -> Result<Option<(String, Vec<Operand>, Unit)>> {
    let i_bit = (body >> 19) & 1;
    let ra = (body >> 12) & 0x3F;
    let rb = (body >> 6) & 0x3F;
    let rc = body & 0x3F;

    for &(mn, base) in BR1_OPS {
        if (body & 0x0FF4_0000) == base {
            if i_bit == 0 {
                if (body & 0x0003_FFC0) == 0 {
                    return Ok(Some((
                        fmt_mnem(mn, false, cc),
                        vec![make_gpr_op(module, rc)?],
                        Unit::Mu,
                    )));
                }
            } else {
                let s18 = sign_ext(body & 0x3_FFFF, 18) << 3;
                return Ok(Some((
                    fmt_mnem(mn, false, cc),
                    vec![Operand::Immediate(Expr::Integer(s18))],
                    Unit::Mu,
                )));
            }
        }
    }
    let masked = body & 0x0FF4_0000;
    for &(mn, base) in BR2_REG_OPS {
        if masked == base {
            let first = make_gpr_op(module, ra)?;
            return decode_br12_target(module, mn, cc, first, i_bit, body);
        }
    }
    for &(mn, base) in BR2_DISP6_OPS {
        if masked == base {
            return decode_br12_target(
                module,
                mn,
                cc,
                Operand::Immediate(Expr::Integer(i128::from(ra) << 3)),
                i_bit,
                body,
            );
        }
    }
    if masked == 0x01A0_0000 {
        return decode_br12_target(
            module,
            "repeati",
            cc,
            Operand::Immediate(Expr::Integer(i128::from(ra))),
            i_bit,
            body,
        );
    }
    if (body & 0x0FF7_FFC0) == 0x0090_0000 {
        if i_bit == 0 {
            return Ok(Some((
                fmt_mnem("trap", false, cc),
                vec![make_gpr_op(module, rc)?],
                Unit::Mu,
            )));
        }
        if rc < 32 {
            return Ok(Some((
                fmt_mnem("trap", false, cc),
                vec![Operand::Immediate(Expr::Integer(i128::from(rc)))],
                Unit::Mu,
            )));
        }
    }
    if (body & 0x0FFC_003C) == 0x00E0_0000
        && let Some(sys) = decode_sys_op(module, ra, body & 3)?
    {
        return Ok(Some((
            fmt_mnem("mvtsys", false, cc),
            vec![sys, make_gpr_op(module, rb)?],
            Unit::Mu,
        )));
    }
    if (body & 0x0FFC_003C) == 0x01E0_0000
        && let Some(sys) = decode_sys_op(module, rb, body & 3)?
    {
        return Ok(Some((
            fmt_mnem("mvfsys", false, cc),
            vec![make_gpr_op(module, ra)?, sys],
            Unit::Mu,
        )));
    }
    Ok(None)
}

fn decode_br12_target(
    module: &mut AsmModule,
    mn: &str,
    cc: u32,
    first: Operand,
    i_bit: u32,
    body: u32,
) -> Result<Option<(String, Vec<Operand>, Unit)>> {
    if i_bit == 0 {
        if (body & 0x0000_0FC0) == 0 {
            return Ok(Some((
                fmt_mnem(mn, false, cc),
                vec![first, make_gpr_op(module, body & 0x3F)?],
                Unit::Mu,
            )));
        }
        return Ok(None);
    }
    let s12 = sign_ext(body & 0xFFF, 12) << 3;
    Ok(Some((
        fmt_mnem(mn, false, cc),
        vec![first, Operand::Immediate(Expr::Integer(s12))],
        Unit::Mu,
    )))
}

fn decode_short_iu(
    module: &mut AsmModule,
    body: u32,
    cc: u32,
) -> Result<Option<(String, Vec<Operand>, Unit)>> {
    let i_bit = (body >> 19) & 1;
    let ra = (body >> 12) & 0x3F;
    let rb = (body >> 6) & 0x3F;
    let rc = body & 0x3F;
    let masked = body & 0x0FF4_0000;

    for &(mn, base, even_ra) in IU_REG3_OPS {
        if masked == base && (!even_ra || (ra & 1) == 0) {
            let rhs = reg_or_simm6(module, i_bit, rc)?;
            return Ok(Some((
                fmt_mnem(mn, false, cc),
                vec![make_gpr_op(module, ra)?, make_gpr_op(module, rb)?, rhs],
                Unit::Iu,
            )));
        }
    }
    if (body & 0x0FFC_0000) == 0x0AF0_0000 && ra < 2 {
        return Ok(Some((
            fmt_mnem("mvtacc", false, cc),
            vec![
                make_acc_op(module, ra)?,
                make_gpr_op(module, rb)?,
                make_gpr_op(module, rc)?,
            ],
            Unit::Iu,
        )));
    }
    if matches!(masked, 0x0B80_0000 | 0x0B90_0000) && ra < 2 {
        let mn = if masked == 0x0B80_0000 {
            "mulx"
        } else {
            "mulxs"
        };
        let rhs = reg_or_simm6(module, i_bit, rc)?;
        return Ok(Some((
            fmt_mnem(mn, false, cc),
            vec![make_acc_op(module, ra)?, make_gpr_op(module, rb)?, rhs],
            Unit::Iu,
        )));
    }
    if masked == 0x0BF0_0000 && rb < 2 {
        let rhs = reg_or_simm6(module, i_bit, rc)?;
        return Ok(Some((
            fmt_mnem("mvfacc", false, cc),
            vec![make_gpr_op(module, ra)?, make_acc_op(module, rb)?, rhs],
            Unit::Iu,
        )));
    }
    Ok(None)
}

fn reg_or_simm6(module: &mut AsmModule, i_bit: u32, rc: u32) -> Result<Operand> {
    if i_bit == 0 {
        make_gpr_op(module, rc)
    } else {
        Ok(Operand::Immediate(Expr::Integer(sign_ext(rc, 6))))
    }
}

const fn sign_ext(val: u32, bits: u32) -> i128 {
    let shift = 32 - bits;
    ((val << shift).cast_signed() >> shift) as i128
}

fn fmt_mnem(base: &str, is_long: bool, cc: u32) -> String {
    let suffix = CC_SUFFIXES.get(cc as usize).copied().unwrap_or("");
    if is_long {
        format!("{base}.l{suffix}")
    } else {
        format!("{base}{suffix}")
    }
}

fn make_gpr(module: &mut AsmModule, idx: u32) -> Result<Register> {
    let name = format!("r{idx}");
    #[expect(clippy::cast_possible_truncation, reason = "idx is 6-bit 0..=63")]
    let index = Some(idx as u16);
    Ok(Register {
        name: module.intern(&name)?,
        class: None,
        index,
    })
}

fn make_gpr_op(module: &mut AsmModule, idx: u32) -> Result<Operand> {
    Ok(Operand::Register(make_gpr(module, idx)?))
}

fn make_acc_op(module: &mut AsmModule, idx: u32) -> Result<Operand> {
    let name = if idx == 0 { "a0" } else { "a1" };
    Ok(Operand::Register(Register {
        name: module.intern(name)?,
        class: None,
        index: Some(u16::from(idx != 0)),
    }))
}

fn make_flag_op(module: &mut AsmModule, idx: u32) -> Result<Operand> {
    let name = format!("f{idx}");
    #[expect(clippy::cast_possible_truncation, reason = "idx is 3-bit 0..=7")]
    let index = Some(idx as u16);
    Ok(Operand::Register(Register {
        name: module.intern(&name)?,
        class: None,
        index,
    }))
}

fn decode_sys_op(module: &mut AsmModule, cr: u32, sub2: u32) -> Result<Option<Operand>> {
    match sub2 {
        0 if cr <= 18 => {
            let name = format!("cr{cr}");
            #[expect(clippy::cast_possible_truncation, reason = "cr is 0..=18")]
            let index = Some(cr as u16);
            Ok(Some(Operand::Register(Register {
                name: module.intern(&name)?,
                class: None,
                index,
            })))
        }
        1 if cr == 0 => Ok(Some(Operand::Register(Register {
            name: module.intern("pswl")?,
            class: None,
            index: None,
        }))),
        2 if cr == 0 => Ok(Some(Operand::Register(Register {
            name: module.intern("pswh")?,
            class: None,
            index: None,
        }))),
        3 if cr < 8 => Ok(Some(make_flag_op(module, cr)?)),
        _ => Ok(None),
    }
}
