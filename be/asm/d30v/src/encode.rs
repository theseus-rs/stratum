use alloc::vec::Vec;
use stratum_asm::{AsmModule, Error, Expr, MemoryOperand, Operand, Result};

pub const NOP_SUB31: u32 = 0x00F0_0000;

/// Execution unit affinity of a D30V 31-bit sub-instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    /// Either MU or IU (left-default standalone).
    Either,
    /// Memory / branch / system unit (left slot).
    Mu,
    /// Integer / DSP multiply unit (right slot).
    Iu,
}

/// Encoded D30V instruction result (either a 31-bit short sub-instruction or a 64-bit long pair).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Encoded {
    Short(u32, Unit),
    Long(u32, u32),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum WidthPref {
    Auto,
    Short,
    Long,
}

pub(crate) const ALU3_OPS: &[(&str, u32)] = &[
    ("add", 0x0800_0000),
    ("add2h", 0x0810_0000),
    ("sub", 0x0820_0000),
    ("sub2h", 0x0830_0000),
    ("addc", 0x0840_0000),
    ("subb", 0x0850_0000),
    ("adds", 0x0860_0000),
    ("adds2h", 0x0870_0000),
    ("avg", 0x08A0_0000),
    ("avg2h", 0x08B0_0000),
    ("joinll", 0x08C0_0000),
    ("joinlh", 0x08D0_0000),
    ("joinhl", 0x08E0_0000),
    ("joinhh", 0x08F0_0000),
    ("addhlll", 0x0900_0000),
    ("addhllh", 0x0910_0000),
    ("addhlhl", 0x0920_0000),
    ("addhlhh", 0x0930_0000),
    ("addhhll", 0x0940_0000),
    ("addhhlh", 0x0950_0000),
    ("addhhhl", 0x0960_0000),
    ("addhhhh", 0x0970_0000),
    ("subhlll", 0x0980_0000),
    ("subhllh", 0x0990_0000),
    ("subhlhl", 0x09A0_0000),
    ("subhlhh", 0x09B0_0000),
    ("subhhll", 0x09C0_0000),
    ("subhhlh", 0x09D0_0000),
    ("subhhhl", 0x09E0_0000),
    ("subhhhh", 0x09F0_0000),
    ("and", 0x0380_0000),
    ("or", 0x03A0_0000),
    ("xor", 0x03B0_0000),
];

pub(crate) const SHIFT_SHORT_OPS: &[(&str, u32)] = &[
    ("sra", 0x0300_0000),
    ("sra2h", 0x0310_0000),
    ("srl", 0x0320_0000),
    ("srl2h", 0x0330_0000),
    ("rot", 0x0340_0000),
    ("rot2h", 0x0350_0000),
    ("src", 0x0360_0000),
];

pub(crate) const BIT_OPS: &[(&str, u32, bool)] = &[
    ("btst", 0x0200_0000, true),
    ("bnot", 0x0210_0000, false),
    ("bset", 0x0220_0000, false),
    ("bclr", 0x0230_0000, false),
];

pub(crate) const FLAG_OPS: &[(&str, u32)] = &[
    ("andfg", 0x0280_0000),
    ("orfg", 0x02A0_0000),
    ("xorfg", 0x02B0_0000),
];

pub(crate) const CMP_SIGNED: &[(&str, u32)] = &[
    ("cmpeq", 0),
    ("cmpne", 1),
    ("cmpgt", 2),
    ("cmpge", 3),
    ("cmplt", 4),
    ("cmple", 5),
    ("cmpps", 6),
    ("cmpng", 7),
];

pub(crate) const CMP_UNSIGNED: &[(&str, u32)] =
    &[("cmpugt", 2), ("cmpuge", 3), ("cmpult", 4), ("cmpule", 5)];

pub(crate) const MEM_OPS: &[(&str, u32, bool)] = &[
    ("ldb", 0x0400_0000, false),
    ("ldhh", 0x0410_0000, false),
    ("ldh", 0x0420_0000, false),
    ("ld2h", 0x0430_0000, false),
    ("ldw", 0x0440_0000, false),
    ("ld4bh", 0x0450_0000, false),
    ("ld2w", 0x0460_0000, true),
    ("ldbu", 0x0490_0000, false),
    ("ldhu", 0x04A0_0000, false),
    ("ld4bhu", 0x04D0_0000, false),
    ("stb", 0x0500_0000, false),
    ("sthh", 0x0510_0000, false),
    ("sth", 0x0520_0000, false),
    ("st2h", 0x0530_0000, false),
    ("stw", 0x0540_0000, false),
    ("st4hb", 0x0550_0000, false),
    ("st2w", 0x0560_0000, true),
];

pub(crate) const BR1_OPS: &[(&str, u32)] = &[
    ("bra", 0x0000_0000),
    ("jmp", 0x0010_0000),
    ("bsr", 0x0020_0000),
    ("jsr", 0x0030_0000),
];

pub(crate) const BR2_REG_OPS: &[(&str, u32)] = &[
    ("bratzr", 0x0040_0000),
    ("bratnz", 0x0044_0000),
    ("jmptzr", 0x0050_0000),
    ("jmptnz", 0x0054_0000),
    ("bsrtzr", 0x0060_0000),
    ("bsrtnz", 0x0064_0000),
    ("jsrtzr", 0x0070_0000),
    ("jsrtnz", 0x0074_0000),
    ("dbra", 0x0100_0000),
    ("djmp", 0x0110_0000),
    ("dbsr", 0x0120_0000),
    ("djsr", 0x0130_0000),
    ("repeat", 0x0180_0000),
];

pub(crate) const BR2_DISP6_OPS: &[(&str, u32)] = &[
    ("dbrai", 0x0140_0000),
    ("djmpi", 0x0150_0000),
    ("dbsri", 0x0160_0000),
    ("djsri", 0x0170_0000),
];

pub(crate) const IU_REG3_OPS: &[(&str, u32, bool)] = &[
    ("mul2h", 0x0A00_0000, false),
    ("mulx2h", 0x0A10_0000, true),
    ("mulhxll", 0x0A40_0000, false),
    ("mulhxlh", 0x0A50_0000, false),
    ("mulhxhl", 0x0A60_0000, false),
    ("mulhxhh", 0x0A70_0000, false),
    ("sat", 0x0A80_0000, false),
    ("sat2h", 0x0A90_0000, false),
    ("satz", 0x0AA0_0000, false),
    ("satz2h", 0x0AB0_0000, false),
    ("mul", 0x0B00_0000, false),
    ("mac0", 0x0B40_0000, false),
    ("mac1", 0x0B44_0000, false),
    ("macs0", 0x0B50_0000, false),
    ("macs1", 0x0B54_0000, false),
    ("msub0", 0x0B60_0000, false),
    ("msub1", 0x0B64_0000, false),
    ("msubs0", 0x0B70_0000, false),
    ("msubs1", 0x0B74_0000, false),
    ("sathl", 0x0BC0_0000, false),
    ("sathh", 0x0BD0_0000, false),
];

pub(crate) fn encode_mnemonic(
    module: &AsmModule,
    mnemonic: &str,
    ops: &[Operand],
    _force_short: bool,
) -> Result<Encoded> {
    let (base_mnem, cc, width) = split_mnemonic(mnemonic)?;
    let cc_bits = cc << 28;

    if let Some(enc) = encode_alu_logic(module, base_mnem, cc_bits, width, ops)? {
        return Ok(enc);
    }
    if let Some(enc) = encode_mem_and_branch(module, base_mnem, cc_bits, width, ops)? {
        return Ok(enc);
    }
    if let Some(enc) = encode_iu_and_sys(module, base_mnem, cc_bits, width, ops)? {
        return Ok(enc);
    }
    Err(Error::Unsupported("d30v instruction"))
}

fn split_mnemonic(mnemonic: &str) -> Result<(&str, u32, WidthPref)> {
    let (before_cc, cc) = if let Some((head, cond)) = mnemonic.split_once('/') {
        let code = match cond.to_ascii_lowercase().as_str() {
            "al" => 0,
            "tx" => 1,
            "fx" => 2,
            "xt" => 3,
            "xf" => 4,
            "tt" => 5,
            "tf" => 6,
            _ => return Err(Error::Unsupported("d30v condition suffix")),
        };
        (head, code)
    } else {
        (mnemonic, 0)
    };
    if let Some(base) = before_cc
        .strip_suffix(".l")
        .or_else(|| before_cc.strip_suffix(".L"))
    {
        Ok((base, cc, WidthPref::Long))
    } else if let Some(base) = before_cc
        .strip_suffix(".s")
        .or_else(|| before_cc.strip_suffix(".S"))
    {
        Ok((base, cc, WidthPref::Short))
    } else {
        Ok((before_cc, cc, WidthPref::Auto))
    }
}

fn pack_long(sub31_base: u32, imm: i128) -> Result<Encoded> {
    if !(i128::from(i32::MIN)..=i128::from(u32::MAX)).contains(&imm) {
        return Err(Error::ValueOutOfRange("d30v imm32"));
    }
    #[expect(clippy::cast_sign_loss, reason = "masked to 32 bits")]
    let u32_val = (imm & 0xFFFF_FFFF) as u32;
    let w_l = 0x8000_0000 | sub31_base | ((u32_val >> 26) & 0x3F);
    let w_r = 0x8000_0000 | (((u32_val >> 18) & 0xFF) << 20) | (u32_val & 0x3_FFFF);
    Ok(Encoded::Long(w_l, w_r))
}

fn encode_alu_logic(
    module: &AsmModule,
    name: &str,
    cc: u32,
    width: WidthPref,
    ops: &[Operand],
) -> Result<Option<Encoded>> {
    for &(mn, base) in ALU3_OPS {
        if name.eq_ignore_ascii_case(mn) {
            return Ok(Some(encode_reg3_simm(
                module,
                cc | base,
                width,
                true,
                false,
                Unit::Either,
                ops,
            )?));
        }
    }
    if name.eq_ignore_ascii_case("abs") || name.eq_ignore_ascii_case("not") {
        reject_long(width)?;
        let [o0, o1] = ops else {
            return Err(Error::Malformed("d30v 2-op operand count"));
        };
        let base = if name.eq_ignore_ascii_case("abs") {
            0x0880_0000
        } else {
            0x0390_0000
        };
        let ra = gpr_op(module, o0)?;
        let rb = gpr_op(module, o1)?;
        return Ok(Some(Encoded::Short(
            cc | base | (ra << 12) | (rb << 6),
            Unit::Either,
        )));
    }
    for &(mn, base) in SHIFT_SHORT_OPS {
        if name.eq_ignore_ascii_case(mn) {
            return Ok(Some(encode_reg3_simm(
                module,
                cc | base,
                width,
                false,
                false,
                Unit::Either,
                ops,
            )?));
        }
    }
    for &(mn, base, dst_flag) in BIT_OPS {
        if name.eq_ignore_ascii_case(mn) {
            reject_long(width)?;
            let [o0, o1, o2] = ops else {
                return Err(Error::Malformed("d30v bit-op operand count"));
            };
            let ra = if dst_flag {
                flag_op(module, o0)?
            } else {
                gpr_op(module, o0)?
            };
            let rb = gpr_op(module, o1)?;
            let (i_bit, rc) = if let Operand::Register(_) = o2 {
                (0, gpr_op(module, o2)?)
            } else {
                let u5 = u32_range(imm_val(o2)?, 0, 31, "d30v uimm5")?;
                (0x0008_0000, u5)
            };
            return Ok(Some(Encoded::Short(
                cc | base | i_bit | (ra << 12) | (rb << 6) | rc,
                Unit::Either,
            )));
        }
    }
    encode_flags_and_cmp(module, name, cc, width, ops)
}

fn encode_flags_and_cmp(
    module: &AsmModule,
    name: &str,
    cc: u32,
    width: WidthPref,
    ops: &[Operand],
) -> Result<Option<Encoded>> {
    if name.eq_ignore_ascii_case("notfg") {
        reject_long(width)?;
        let [o0, o1] = ops else {
            return Err(Error::Malformed("d30v notfg operand count"));
        };
        let fd = flag_op(module, o0)?;
        let fs1 = flag_op(module, o1)?;
        return Ok(Some(Encoded::Short(
            cc | 0x0290_0000 | (fd << 12) | (fs1 << 6),
            Unit::Either,
        )));
    }
    for &(mn, base) in FLAG_OPS {
        if name.eq_ignore_ascii_case(mn) {
            reject_long(width)?;
            let [o0, o1, o2] = ops else {
                return Err(Error::Malformed("d30v flag-op operand count"));
            };
            let fd = flag_op(module, o0)?;
            let fs1 = flag_op(module, o1)?;
            let (i_bit, rhs) = if let Operand::Register(_) = o2 {
                (0, flag_op(module, o2)?)
            } else {
                (0x0008_0000, u32_range(imm_val(o2)?, 0, 63, "d30v uimm6")?)
            };
            return Ok(Some(Encoded::Short(
                cc | base | i_bit | (fd << 12) | (fs1 << 6) | rhs,
                Unit::Either,
            )));
        }
    }
    for &(mn, cmp_cc) in CMP_SIGNED {
        if name.eq_ignore_ascii_case(mn) {
            return Ok(Some(encode_cmp(
                module,
                cc | 0x02C0_0000 | (cmp_cc << 15),
                width,
                false,
                ops,
            )?));
        }
    }
    for &(mn, cmp_cc) in CMP_UNSIGNED {
        if name.eq_ignore_ascii_case(mn) {
            return Ok(Some(encode_cmp(
                module,
                cc | 0x02D0_0000 | (cmp_cc << 15),
                width,
                true,
                ops,
            )?));
        }
    }
    Ok(None)
}

fn encode_cmp(
    module: &AsmModule,
    base: u32,
    width: WidthPref,
    unsigned: bool,
    ops: &[Operand],
) -> Result<Encoded> {
    let [o0, o1, o2] = ops else {
        return Err(Error::Malformed("d30v cmp operand count"));
    };
    let fd = flag_op(module, o0)?;
    let rb = gpr_op(module, o1)?;
    let head = base | (fd << 12) | (rb << 6);
    if let Operand::Register(_) = o2 {
        reject_long(width)?;
        return Ok(Encoded::Short(head | gpr_op(module, o2)?, Unit::Either));
    }
    let imm = imm_val(o2)?;
    let in_short = if unsigned {
        (0..=63).contains(&imm)
    } else {
        (-32..=31).contains(&imm)
    };
    if width == WidthPref::Long || (width == WidthPref::Auto && !in_short) {
        return pack_long(head | 0x0008_0000, imm);
    }
    if !in_short {
        return Err(Error::ValueOutOfRange("d30v cmp imm6"));
    }
    #[expect(clippy::cast_sign_loss, reason = "masked to 6 bits")]
    let imm6 = (imm & 0x3F) as u32;
    Ok(Encoded::Short(head | 0x0008_0000 | imm6, Unit::Either))
}

fn encode_reg3_simm(
    module: &AsmModule,
    base: u32,
    width: WidthPref,
    allow_long: bool,
    even_ra: bool,
    unit: Unit,
    ops: &[Operand],
) -> Result<Encoded> {
    let [o0, o1, o2] = ops else {
        return Err(Error::Malformed("d30v 3-op operand count"));
    };
    let ra = if even_ra {
        even_gpr_op(module, o0)?
    } else {
        gpr_op(module, o0)?
    };
    let rb = gpr_op(module, o1)?;
    let head = base | (ra << 12) | (rb << 6);
    encode_reg_or_simm6(module, head, width, allow_long, unit, o2)
}

fn encode_reg_or_simm6(
    module: &AsmModule,
    head: u32,
    width: WidthPref,
    allow_long: bool,
    unit: Unit,
    o2: &Operand,
) -> Result<Encoded> {
    if let Operand::Register(_) = o2 {
        reject_long(width)?;
        return Ok(Encoded::Short(head | gpr_op(module, o2)?, unit));
    }
    let imm = imm_val(o2)?;
    let in_short = (-32..=31).contains(&imm);
    if width == WidthPref::Long || (width == WidthPref::Auto && !in_short) {
        if !allow_long {
            return Err(Error::ValueOutOfRange("d30v short simm6"));
        }
        return pack_long(head | 0x0008_0000, imm);
    }
    if !in_short {
        return Err(Error::ValueOutOfRange("d30v simm6"));
    }
    #[expect(clippy::cast_sign_loss, reason = "masked to 6 bits")]
    let simm6 = (imm & 0x3F) as u32;
    Ok(Encoded::Short(head | 0x0008_0000 | simm6, unit))
}

fn encode_mem_and_branch(
    module: &AsmModule,
    name: &str,
    cc: u32,
    width: WidthPref,
    ops: &[Operand],
) -> Result<Option<Encoded>> {
    for &(mn, base, even_ra) in MEM_OPS {
        if name.eq_ignore_ascii_case(mn) {
            let [o0, Operand::Memory(mem)] = ops else {
                return Err(Error::Malformed("d30v mem operand count"));
            };
            let ra = if even_ra {
                even_gpr_op(module, o0)?
            } else {
                gpr_op(module, o0)?
            };
            return Ok(Some(encode_mem_op(module, cc | base, ra, width, mem)?));
        }
    }
    if name.eq_ignore_ascii_case("modinc") || name.eq_ignore_ascii_case("moddec") {
        reject_long(width)?;
        let [o0, o1] = ops else {
            return Err(Error::Malformed("d30v mod operand count"));
        };
        let rb = gpr_op(module, o0)?;
        let imm = imm_val(o1)?;
        if !(-32..=31).contains(&imm) {
            return Err(Error::ValueOutOfRange("d30v mod simm6"));
        }
        #[expect(clippy::cast_sign_loss, reason = "masked to 6 bits")]
        let s6 = (imm & 0x3F) as u32;
        let base = if name.eq_ignore_ascii_case("modinc") {
            0x0474_0000
        } else {
            0x047C_0000
        };
        return Ok(Some(Encoded::Short(cc | base | (rb << 6) | s6, Unit::Mu)));
    }
    encode_branch(module, name, cc, width, ops)
}

fn encode_mem_op(
    module: &AsmModule,
    base: u32,
    ra: u32,
    width: WidthPref,
    mem: &MemoryOperand,
) -> Result<Encoded> {
    let base_reg = mem
        .base
        .as_ref()
        .ok_or(Error::Unsupported("d30v memory base"))?;
    let rb = parse_gpr(module.resolve(base_reg.name)?)?;
    let head = base | (ra << 12) | (rb << 6);

    if let Some(idx) = &mem.index {
        reject_long(width)?;
        if mem.displacement.is_some() {
            return Err(Error::Unsupported("d30v indexed memory with displacement"));
        }
        let rc = parse_gpr(module.resolve(idx.name)?)?;
        let mode = match mem.scale {
            1 => 0x0000_0000,
            2 => 0x0004_0000,
            3 => 0x000C_0000,
            _ => return Err(Error::Unsupported("d30v memory mode")),
        };
        return Ok(Encoded::Short(head | mode | rc, Unit::Mu));
    }

    if mem.scale != 1 {
        return Err(Error::Unsupported("d30v displacement memory scale"));
    }
    let disp = match &mem.displacement {
        None => 0,
        Some(Expr::Integer(v)) => *v,
        Some(_) => return Err(Error::Unsupported("d30v non-constant displacement")),
    };
    let in_short = (-32..=31).contains(&disp);
    if width == WidthPref::Long || (width == WidthPref::Auto && !in_short) {
        return pack_long(head | 0x0008_0000, disp);
    }
    if !in_short {
        return Err(Error::ValueOutOfRange("d30v short mem disp"));
    }
    #[expect(clippy::cast_sign_loss, reason = "masked to 6 bits")]
    let s6 = (disp & 0x3F) as u32;
    Ok(Encoded::Short(head | 0x0008_0000 | s6, Unit::Mu))
}

fn encode_branch(
    module: &AsmModule,
    name: &str,
    cc: u32,
    width: WidthPref,
    ops: &[Operand],
) -> Result<Option<Encoded>> {
    for &(mn, base) in BR1_OPS {
        if name.eq_ignore_ascii_case(mn) {
            let [o0] = ops else {
                return Err(Error::Malformed("d30v br1 operand count"));
            };
            if let Operand::Register(_) = o0 {
                reject_long(width)?;
                return Ok(Some(Encoded::Short(
                    cc | base | gpr_op(module, o0)?,
                    Unit::Mu,
                )));
            }
            let disp = imm_val(o0)?;
            let fits_short = (-0x10_0000..=0x0F_FFFF).contains(&disp);
            if width == WidthPref::Long || (width == WidthPref::Auto && !fits_short) {
                return Ok(Some(pack_long(cc | base | 0x0008_0000, disp)?));
            }
            if !fits_short {
                return Err(Error::ValueOutOfRange("d30v short branch18"));
            }
            #[expect(clippy::cast_sign_loss, reason = "masked to 18 bits")]
            let s18 = ((disp >> 3) & 0x3_FFFF) as u32;
            return Ok(Some(Encoded::Short(
                cc | base | 0x0008_0000 | s18,
                Unit::Mu,
            )));
        }
    }
    for &(mn, base) in BR2_REG_OPS {
        if name.eq_ignore_ascii_case(mn) {
            let [o0, o1] = ops else {
                return Err(Error::Malformed("d30v br2 operand count"));
            };
            let ra = gpr_op(module, o0)?;
            return Ok(Some(encode_br12(module, cc | base, ra, width, o1)?));
        }
    }
    for &(mn, base) in BR2_DISP6_OPS {
        if name.eq_ignore_ascii_case(mn) {
            let [o0, o1] = ops else {
                return Err(Error::Malformed("d30v br2 disp6 operand count"));
            };
            let d6 = imm_val(o0)?;
            if (d6 & 7) != 0 || !(-256..=504).contains(&d6) {
                return Err(Error::ValueOutOfRange("d30v disp6"));
            }
            #[expect(clippy::cast_sign_loss, reason = "masked to 6 bits")]
            let field = ((d6 >> 3) & 0x3F) as u32;
            return Ok(Some(encode_br12(module, cc | base, field, width, o1)?));
        }
    }
    if name.eq_ignore_ascii_case("repeati") {
        let [o0, o1] = ops else {
            return Err(Error::Malformed("d30v repeati operand count"));
        };
        let u6 = u32_range(imm_val(o0)?, 0, 63, "d30v repeati count")?;
        return Ok(Some(encode_br12(module, cc | 0x01A0_0000, u6, width, o1)?));
    }
    Ok(None)
}

fn encode_br12(
    module: &AsmModule,
    base: u32,
    field_a: u32,
    width: WidthPref,
    target: &Operand,
) -> Result<Encoded> {
    let head = base | (field_a << 12);
    if let Operand::Register(_) = target {
        reject_long(width)?;
        return Ok(Encoded::Short(head | gpr_op(module, target)?, Unit::Mu));
    }
    let disp = imm_val(target)?;
    let fits_short = (-0x4000..=0x3FFF).contains(&disp);
    if width == WidthPref::Long || (width == WidthPref::Auto && !fits_short) {
        return pack_long(head | 0x0008_0000, disp);
    }
    if !fits_short {
        return Err(Error::ValueOutOfRange("d30v short branch12"));
    }
    #[expect(clippy::cast_sign_loss, reason = "masked to 12 bits")]
    let s12 = ((disp >> 3) & 0xFFF) as u32;
    Ok(Encoded::Short(head | 0x0008_0000 | s12, Unit::Mu))
}

fn encode_iu_and_sys(
    module: &AsmModule,
    name: &str,
    cc: u32,
    width: WidthPref,
    ops: &[Operand],
) -> Result<Option<Encoded>> {
    if name.eq_ignore_ascii_case("nop") || name.eq_ignore_ascii_case("reit") {
        reject_long(width)?;
        if !ops.is_empty() {
            return Err(Error::Malformed("d30v fixed operand count"));
        }
        let (base, unit) = if name.eq_ignore_ascii_case("nop") {
            (NOP_SUB31, Unit::Either)
        } else {
            (0x0080_0000, Unit::Mu)
        };
        return Ok(Some(Encoded::Short(cc | base, unit)));
    }
    if name.eq_ignore_ascii_case("trap") {
        reject_long(width)?;
        let [o0] = ops else {
            return Err(Error::Malformed("d30v trap operand count"));
        };
        let (i_bit, rhs) = if let Operand::Register(_) = o0 {
            (0, gpr_op(module, o0)?)
        } else {
            (0x0008_0000, u32_range(imm_val(o0)?, 0, 31, "d30v trap")?)
        };
        return Ok(Some(Encoded::Short(
            cc | 0x0090_0000 | i_bit | rhs,
            Unit::Mu,
        )));
    }
    if name.eq_ignore_ascii_case("mvtsys") {
        reject_long(width)?;
        let [o0, o1] = ops else {
            return Err(Error::Malformed("d30v mvtsys operand count"));
        };
        let (cr, sub2) = sys_op(module, o0)?;
        let rb = gpr_op(module, o1)?;
        return Ok(Some(Encoded::Short(
            cc | 0x00E0_0000 | (cr << 12) | (rb << 6) | sub2,
            Unit::Mu,
        )));
    }
    if name.eq_ignore_ascii_case("mvfsys") {
        reject_long(width)?;
        let [o0, o1] = ops else {
            return Err(Error::Malformed("d30v mvfsys operand count"));
        };
        let ra = gpr_op(module, o0)?;
        let (cr, sub2) = sys_op(module, o1)?;
        return Ok(Some(Encoded::Short(
            cc | 0x01E0_0000 | (ra << 12) | (cr << 6) | sub2,
            Unit::Mu,
        )));
    }
    encode_iu_ops(module, name, cc, width, ops)
}

fn encode_iu_ops(
    module: &AsmModule,
    name: &str,
    cc: u32,
    width: WidthPref,
    ops: &[Operand],
) -> Result<Option<Encoded>> {
    for &(mn, base, even_ra) in IU_REG3_OPS {
        if name.eq_ignore_ascii_case(mn) {
            return Ok(Some(encode_reg3_simm(
                module,
                cc | base,
                width,
                false,
                even_ra,
                Unit::Iu,
                ops,
            )?));
        }
    }
    if name.eq_ignore_ascii_case("mvtacc") {
        reject_long(width)?;
        let [o0, o1, o2] = ops else {
            return Err(Error::Malformed("d30v mvtacc operand count"));
        };
        let ad = acc_op(module, o0)?;
        let rb = gpr_op(module, o1)?;
        let rc = gpr_op(module, o2)?;
        return Ok(Some(Encoded::Short(
            cc | 0x0AF0_0000 | (ad << 12) | (rb << 6) | rc,
            Unit::Iu,
        )));
    }
    if name.eq_ignore_ascii_case("mulx") || name.eq_ignore_ascii_case("mulxs") {
        let [o0, o1, o2] = ops else {
            return Err(Error::Malformed("d30v mulx operand count"));
        };
        let base = if name.eq_ignore_ascii_case("mulx") {
            0x0B80_0000
        } else {
            0x0B90_0000
        };
        let ad = acc_op(module, o0)?;
        let rb = gpr_op(module, o1)?;
        return Ok(Some(encode_reg_or_simm6(
            module,
            cc | base | (ad << 12) | (rb << 6),
            width,
            false,
            Unit::Iu,
            o2,
        )?));
    }
    if name.eq_ignore_ascii_case("mvfacc") {
        let [o0, o1, o2] = ops else {
            return Err(Error::Malformed("d30v mvfacc operand count"));
        };
        let ra = gpr_op(module, o0)?;
        let as_ = acc_op(module, o1)?;
        return Ok(Some(encode_reg_or_simm6(
            module,
            cc | 0x0BF0_0000 | (ra << 12) | (as_ << 6),
            width,
            false,
            Unit::Iu,
            o2,
        )?));
    }
    Ok(None)
}

fn reject_long(width: WidthPref) -> Result<()> {
    if width == WidthPref::Long {
        Err(Error::Unsupported("d30v instruction does not support .l"))
    } else {
        Ok(())
    }
}

pub(crate) fn parse_gpr(name: &str) -> Result<u32> {
    if name.eq_ignore_ascii_case("link") {
        return Ok(62);
    }
    if name.eq_ignore_ascii_case("sp") {
        return Ok(63);
    }
    let digits = name
        .strip_prefix('r')
        .or_else(|| name.strip_prefix('R'))
        .ok_or(Error::Unsupported("d30v gpr"))?;
    let idx: u32 = digits.parse().map_err(|_| Error::Unsupported("d30v gpr"))?;
    if idx < 64 {
        Ok(idx)
    } else {
        Err(Error::ValueOutOfRange("d30v gpr"))
    }
}

fn even_gpr_op(module: &AsmModule, op: &Operand) -> Result<u32> {
    let idx = gpr_op(module, op)?;
    if (idx & 1) == 0 {
        Ok(idx)
    } else {
        Err(Error::Unsupported("d30v even register required"))
    }
}

fn gpr_op(module: &AsmModule, op: &Operand) -> Result<u32> {
    let Operand::Register(reg) = op else {
        return Err(Error::Unsupported("d30v expected gpr"));
    };
    parse_gpr(module.resolve(reg.name)?)
}

fn acc_op(module: &AsmModule, op: &Operand) -> Result<u32> {
    let Operand::Register(reg) = op else {
        return Err(Error::Unsupported("d30v expected accumulator"));
    };
    let name = module.resolve(reg.name)?;
    if name.eq_ignore_ascii_case("a0") {
        Ok(0)
    } else if name.eq_ignore_ascii_case("a1") {
        Ok(1)
    } else {
        Err(Error::Unsupported("d30v accumulator"))
    }
}

pub(crate) fn parse_flag(name: &str) -> Option<u32> {
    match name.to_ascii_lowercase().as_str() {
        "f0" => Some(0),
        "f1" => Some(1),
        "f2" => Some(2),
        "f3" => Some(3),
        "f4" | "s" => Some(4),
        "f5" | "v" => Some(5),
        "f6" | "va" => Some(6),
        "f7" | "c" => Some(7),
        _ => None,
    }
}

fn flag_op(module: &AsmModule, op: &Operand) -> Result<u32> {
    let Operand::Register(reg) = op else {
        return Err(Error::Unsupported("d30v expected flag"));
    };
    parse_flag(module.resolve(reg.name)?).ok_or(Error::Unsupported("d30v flag"))
}

fn sys_op(module: &AsmModule, op: &Operand) -> Result<(u32, u32)> {
    let Operand::Register(reg) = op else {
        return Err(Error::Unsupported("d30v expected control register"));
    };
    let lower = module.resolve(reg.name)?.to_ascii_lowercase();
    if let Some(f) = parse_flag(&lower) {
        return Ok((f, 3));
    }
    let mapped = match lower.as_str() {
        "psw" => (0, 0),
        "pswl" => (0, 1),
        "pswh" => (0, 2),
        "bpsw" => (1, 0),
        "pc" => (2, 0),
        "bpc" => (3, 0),
        "dpsw" => (4, 0),
        "dpc" => (5, 0),
        "rpt_c" => (7, 0),
        "rpt_s" => (8, 0),
        "rpt_e" => (9, 0),
        "mod_s" => (10, 0),
        "mod_e" => (11, 0),
        "iba" => (14, 0),
        "eit_vb" => (15, 0),
        "int_s" => (16, 0),
        "int_m" => (17, 0),
        _ => {
            let digits = lower
                .strip_prefix("cr")
                .ok_or(Error::Unsupported("d30v control register"))?;
            let idx: u32 = digits
                .parse()
                .map_err(|_| Error::Unsupported("d30v control register"))?;
            if idx <= 18 {
                (idx, 0)
            } else {
                return Err(Error::ValueOutOfRange("d30v control register"));
            }
        }
    };
    Ok(mapped)
}

pub(crate) fn single_imm(ops: &[Operand]) -> Result<i128> {
    let [op] = ops else {
        return Err(Error::Malformed("d30v operand count"));
    };
    imm_val(op)
}

pub(crate) fn imm_val(op: &Operand) -> Result<i128> {
    match op {
        Operand::Immediate(Expr::Integer(v)) | Operand::Expression(Expr::Integer(v)) => Ok(*v),
        _ => Err(Error::Unsupported("d30v expected integer immediate")),
    }
}

pub(crate) fn u32_range(v: i128, min: u32, max: u32, what: &'static str) -> Result<u32> {
    if v < i128::from(min) || v > i128::from(max) {
        return Err(Error::ValueOutOfRange(what));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "checked within u32 bounds"
    )]
    Ok(v as u32)
}

pub(crate) fn pair_be(w_l: u32, w_r: u32) -> Vec<u8> {
    let a = w_l.to_be_bytes();
    let b = w_r.to_be_bytes();
    alloc::vec![a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3]]
}
