use alloc::format;
use stratum_asm::{
    AsmModule, Error, Expr, Instruction, InstructionEncoding, MemoryOperand, Operand, Register,
    Result,
};

/// Number of extended V68 standalone instruction forms beyond the 4 forms in `ASSIGNMENTS`.
pub const EXTENDED_FORMS: usize = 42;

const PP: u32 = 0x0000_c000;

pub fn encode_v68(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<Option<u32>> {
    if let Some(word) = encode_arith(module, mnemonic, operands)? {
        return Ok(Some(word));
    }
    if let Some(word) = encode_logic_and_move(module, mnemonic, operands)? {
        return Ok(Some(word));
    }
    if let Some(word) = encode_shift_and_cmp(module, mnemonic, operands)? {
        return Ok(Some(word));
    }
    if let Some(word) = encode_mem(module, mnemonic, operands)? {
        return Ok(Some(word));
    }
    encode_flow(module, mnemonic, operands)
}

fn encode_arith(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<Option<u32>> {
    match mnemonic {
        "add" => {
            let [dst, src, rhs] = expect_arr(operands, "hexagon add")?;
            if is_imm(rhs) {
                return Ok(Some(enc_addi(
                    gpr(module, dst)?,
                    gpr(module, src)?,
                    imm_signed(module, rhs, 16, "hexagon addi")?,
                )));
            }
            Ok(Some(
                0xf300_c000
                    | (u32::from(gpr(module, src)?) << 16)
                    | (u32::from(gpr(module, rhs)?) << 8)
                    | u32::from(gpr(module, dst)?),
            ))
        }
        "addi" => {
            let [dst, src, imm] = expect_arr(operands, "hexagon addi")?;
            Ok(Some(enc_addi(
                gpr(module, dst)?,
                gpr(module, src)?,
                imm_signed(module, imm, 16, "hexagon addi")?,
            )))
        }
        "sub" => {
            let [dst, lhs, rhs] = expect_arr(operands, "hexagon sub")?;
            if is_imm(lhs) {
                return Ok(Some(enc_s10(
                    0x7640_c000,
                    gpr(module, dst)?,
                    gpr(module, rhs)?,
                    imm_signed(module, lhs, 10, "hexagon subi")?,
                )));
            }
            // A2_sub encodes Rd = sub(Rt, Rs) = lhs - rhs -> Rt=lhs, Rs=rhs.
            Ok(Some(
                0xf320_c000
                    | (u32::from(gpr(module, rhs)?) << 16)
                    | (u32::from(gpr(module, lhs)?) << 8)
                    | u32::from(gpr(module, dst)?),
            ))
        }
        "subi" => {
            let [dst, imm, src] = expect_arr(operands, "hexagon subi")?;
            Ok(Some(enc_s10(
                0x7640_c000,
                gpr(module, dst)?,
                gpr(module, src)?,
                imm_signed(module, imm, 10, "hexagon subi")?,
            )))
        }
        "mpyi" => {
            let [dst, src, rhs] = expect_arr(operands, "hexagon mpyi")?;
            Ok(Some(
                0xed00_c000
                    | (u32::from(gpr(module, src)?) << 16)
                    | (u32::from(gpr(module, rhs)?) << 8)
                    | u32::from(gpr(module, dst)?),
            ))
        }
        _ => Ok(None),
    }
}

fn encode_logic_and_move(
    module: &AsmModule,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<Option<u32>> {
    match mnemonic {
        "and" | "or" | "xor" => {
            let [dst, src, rhs] = expect_arr(operands, "hexagon logic")?;
            if is_imm(rhs) && mnemonic != "xor" {
                let base = if mnemonic == "and" {
                    0x7600_c000
                } else {
                    0x7680_c000
                };
                return Ok(Some(enc_s10(
                    base,
                    gpr(module, dst)?,
                    gpr(module, src)?,
                    imm_signed(module, rhs, 10, "hexagon logic imm")?,
                )));
            }
            let base = match mnemonic {
                "and" => 0xf100_c000,
                "or" => 0xf120_c000,
                _ => 0xf160_c000,
            };
            Ok(Some(
                base | (u32::from(gpr(module, src)?) << 16)
                    | (u32::from(gpr(module, rhs)?) << 8)
                    | u32::from(gpr(module, dst)?),
            ))
        }
        "andi" | "ori" => {
            let [dst, src, imm] = expect_arr(operands, "hexagon logic imm")?;
            let base = if mnemonic == "andi" {
                0x7600_c000
            } else {
                0x7680_c000
            };
            Ok(Some(enc_s10(
                base,
                gpr(module, dst)?,
                gpr(module, src)?,
                imm_signed(module, imm, 10, "hexagon logic imm")?,
            )))
        }
        "neg" | "not" => {
            let [dst, src] = expect_arr(operands, "hexagon unary")?;
            let imm = if mnemonic == "neg" { 0 } else { 0x3ff };
            Ok(Some(enc_s10(
                0x7640_c000,
                gpr(module, dst)?,
                gpr(module, src)?,
                imm,
            )))
        }
        "tfr" => {
            let [dst, src] = expect_arr(operands, "hexagon tfr")?;
            Ok(Some(
                0x7060_c000 | (u32::from(gpr(module, src)?) << 16) | u32::from(gpr(module, dst)?),
            ))
        }
        "tfri" => {
            let [dst, imm] = expect_arr(operands, "hexagon tfri")?;
            Ok(Some(enc_tfrsi(
                gpr(module, dst)?,
                imm_signed(module, imm, 16, "hexagon tfri")?,
            )))
        }
        "mov" => {
            let [dst, src] = expect_arr(operands, "hexagon mov")?;
            let rd = gpr(module, dst)?;
            if is_imm(src) {
                Ok(Some(enc_tfrsi(
                    rd,
                    imm_signed(module, src, 16, "hexagon mov")?,
                )))
            } else {
                Ok(Some(
                    0x7060_c000 | (u32::from(gpr(module, src)?) << 16) | u32::from(rd),
                ))
            }
        }
        _ => Ok(None),
    }
}

fn encode_shift_and_cmp(
    module: &AsmModule,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<Option<u32>> {
    match mnemonic {
        "asr" | "lsr" | "asl" => {
            let [dst, src, amt] = expect_arr(operands, "hexagon shift")?;
            let rd = gpr(module, dst)?;
            let rs = gpr(module, src)?;
            if is_imm(amt) {
                let u5 = imm_unsigned(module, amt, 5, "hexagon shift imm")?;
                let base = match mnemonic {
                    "asr" => 0x8c00_c000,
                    "lsr" => 0x8c00_c020,
                    _ => 0x8c00_c040,
                };
                return Ok(Some(
                    base | (u32::from(rs) << 16) | (u5 << 8) | u32::from(rd),
                ));
            }
            let base = match mnemonic {
                "asr" => 0xc600_c000,
                "lsr" => 0xc640_c040,
                _ => 0xc600_c080,
            };
            Ok(Some(
                base | (u32::from(rs) << 16) | (u32::from(gpr(module, amt)?) << 8) | u32::from(rd),
            ))
        }
        "asri" | "lsri" | "asli" => {
            let [dst, src, amt] = expect_arr(operands, "hexagon shift imm")?;
            let u5 = imm_unsigned(module, amt, 5, "hexagon shift imm")?;
            let base = match mnemonic {
                "asri" => 0x8c00_c000,
                "lsri" => 0x8c00_c020,
                _ => 0x8c00_c040,
            };
            Ok(Some(
                base | (u32::from(gpr(module, src)?) << 16)
                    | (u5 << 8)
                    | u32::from(gpr(module, dst)?),
            ))
        }
        "cmp.eq" | "cmp.gt" | "cmp.gtu" => {
            let [dst, src, rhs] = expect_arr(operands, "hexagon cmp")?;
            let pd = pred(module, dst)?;
            let rs = gpr(module, src)?;
            if is_imm(rhs) {
                if mnemonic == "cmp.gtu" {
                    let u9 = imm_unsigned(module, rhs, 9, "hexagon cmp.gtu imm")?;
                    return Ok(Some(
                        0x7580_c000 | (u32::from(rs) << 16) | (u9 << 5) | u32::from(pd),
                    ));
                }
                let base = if mnemonic == "cmp.eq" {
                    0x7500_c000
                } else {
                    0x7540_c000
                };
                let s10 = imm_signed(module, rhs, 10, "hexagon cmp imm")?;
                return Ok(Some(enc_s10(base, pd, rs, s10)));
            }
            let base = match mnemonic {
                "cmp.eq" => 0xf200_c000,
                "cmp.gt" => 0xf240_c000,
                _ => 0xf260_c000,
            };
            Ok(Some(
                base | (u32::from(rs) << 16) | (u32::from(gpr(module, rhs)?) << 8) | u32::from(pd),
            ))
        }
        "cmp.eqi" | "cmp.gti" => {
            let [dst, src, imm] = expect_arr(operands, "hexagon cmp imm")?;
            let base = if mnemonic == "cmp.eqi" {
                0x7500_c000
            } else {
                0x7540_c000
            };
            Ok(Some(enc_s10(
                base,
                pred(module, dst)?,
                gpr(module, src)?,
                imm_signed(module, imm, 10, "hexagon cmp imm")?,
            )))
        }
        "cmp.gtui" => {
            let [dst, src, imm] = expect_arr(operands, "hexagon cmp.gtui")?;
            let u9 = imm_unsigned(module, imm, 9, "hexagon cmp.gtui")?;
            Ok(Some(
                0x7580_c000
                    | (u32::from(gpr(module, src)?) << 16)
                    | (u9 << 5)
                    | u32::from(pred(module, dst)?),
            ))
        }
        _ => Ok(None),
    }
}

fn encode_mem(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<Option<u32>> {
    match mnemonic {
        "memb" | "memub" | "memh" | "memuh" | "memw" | "memd" => {
            if let [Operand::Memory(mem), val] = operands {
                let (ty, scale, pair) = match mnemonic {
                    "memb" => (0, 1, false),
                    "memh" => (2, 2, false),
                    "memw" => (4, 4, false),
                    "memd" => (6, 8, true),
                    _ => return Err(Error::Unsupported("hexagon unsigned store")),
                };
                return Ok(Some(encode_store(module, ty, scale, pair, mem, val)?));
            }
            let (ty, scale, pair) = match mnemonic {
                "memb" => (0, 1, false),
                "memub" => (1, 1, false),
                "memh" => (2, 2, false),
                "memuh" => (3, 2, false),
                "memw" => (4, 4, false),
                _ => (6, 8, true),
            };
            Ok(Some(encode_load(module, ty, scale, pair, operands)?))
        }
        "st.memb" | "st.memh" | "st.memw" | "st.memd" => {
            let (ty, scale, pair) = match mnemonic {
                "st.memb" => (0, 1, false),
                "st.memh" => (2, 2, false),
                "st.memw" => (4, 4, false),
                _ => (6, 8, true),
            };
            let [Operand::Memory(mem), val] = operands else {
                return Err(Error::Malformed("hexagon store"));
            };
            Ok(Some(encode_store(module, ty, scale, pair, mem, val)?))
        }
        _ => Ok(None),
    }
}

fn encode_load(
    module: &AsmModule,
    ty: u32,
    scale: i128,
    pair: bool,
    operands: &[Operand],
) -> Result<u32> {
    let [dst, Operand::Memory(mem)] = operands else {
        return Err(Error::Malformed("hexagon load"));
    };
    let rd = gpr(module, dst)?;
    if pair && !rd.is_multiple_of(2) {
        return Err(Error::ValueOutOfRange("hexagon memd pair register"));
    }
    let (rs, s11) = mem_base_offset(module, mem, scale)?;
    Ok(0x9100_c000
        | ((s11 >> 9) << 25)
        | (ty << 21)
        | (u32::from(rs) << 16)
        | ((s11 & 0x1ff) << 5)
        | u32::from(rd))
}

fn encode_store(
    module: &AsmModule,
    ty: u32,
    scale: i128,
    pair: bool,
    mem: &MemoryOperand,
    val: &Operand,
) -> Result<u32> {
    let rt = gpr(module, val)?;
    if pair && !rt.is_multiple_of(2) {
        return Err(Error::ValueOutOfRange("hexagon memd pair register"));
    }
    let (rs, s11) = mem_base_offset(module, mem, scale)?;
    Ok(0xa100_c000
        | ((s11 >> 9) << 25)
        | (ty << 21)
        | (u32::from(rs) << 16)
        | (((s11 >> 8) & 1) << 13)
        | (u32::from(rt) << 8)
        | (s11 & 0xff))
}

fn encode_flow(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<Option<u32>> {
    match mnemonic {
        "jump" | "call" => {
            let [disp] = expect_arr(operands, "hexagon branch")?;
            let off = scaled_signed(module, disp, 22, 4, "hexagon branch offset")?;
            let base = if mnemonic == "jump" {
                0x5800_c000
            } else {
                0x5a00_c000
            };
            Ok(Some(base | ((off >> 13) << 16) | ((off & 0x1fff) << 1)))
        }
        "jumpt" | "jumpf" | "if_jump" | "if_not_jump" => {
            let [cond, disp] = expect_arr(operands, "hexagon conditional jump")?;
            let pu = pred(module, cond)?;
            let off = scaled_signed(module, disp, 15, 4, "hexagon conditional jump offset")?;
            let sense = u32::from(matches!(mnemonic, "jumpf" | "if_not_jump"));
            Ok(Some(
                0x5c00_c000
                    | (((off >> 13) & 3) << 22)
                    | (sense << 21)
                    | (((off >> 8) & 0x1f) << 16)
                    | (((off >> 7) & 1) << 13)
                    | (u32::from(pu) << 8)
                    | ((off & 0x7f) << 1),
            ))
        }
        "allocframe" => {
            let [size] = expect_arr(operands, "hexagon allocframe")?;
            let val = imm_i128(module, size, "hexagon allocframe")?;
            if !(0..=16_376).contains(&val) || val % 8 != 0 {
                return Err(Error::ValueOutOfRange("hexagon allocframe"));
            }
            let u11 = u32::try_from(val / 8).unwrap_or(0);
            Ok(Some(0xa09d_c000 | u11))
        }
        "deallocframe" => {
            if !operands.is_empty() {
                return Err(Error::Malformed("hexagon deallocframe"));
            }
            Ok(Some(0x901e_c01e))
        }
        _ => Ok(None),
    }
}

pub fn decode_v68(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Option<Instruction>> {
    if word & PP != PP {
        return Ok(None);
    }
    let iclass = word >> 28;
    match iclass {
        0x5 => decode_iclass_5(module, word, raw),
        0x7 => decode_iclass_7(module, word, raw),
        0x8 => decode_iclass_8(module, word, raw),
        0x9 => decode_iclass_9(module, word, raw),
        0xa => decode_iclass_a(module, word, raw),
        0xb => decode_iclass_b(module, word, raw),
        0xc => decode_iclass_c(module, word, raw),
        0xe => decode_iclass_e(module, word, raw),
        0xf => decode_iclass_f(module, word, raw),
        _ => Ok(None),
    }
}

fn decode_iclass_5(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Option<Instruction>> {
    if word & 0xfe00_c001 == 0x5800_c000 || word & 0xfe00_c001 == 0x5a00_c000 {
        let mnemonic = if word & 0x0200_0000 == 0 {
            "jump"
        } else {
            "call"
        };
        let off = (((word >> 16) & 0x1ff) << 13) | ((word >> 1) & 0x1fff);
        let mut insn = make_insn(module, mnemonic, raw)?;
        insn.operands.push(dec_imm(sign_extend(off, 22) * 4));
        return Ok(Some(insn));
    }
    if word & 0xff00_dc01 == 0x5c00_c000 {
        let mnemonic = if word & (1 << 21) == 0 {
            "jumpt"
        } else {
            "jumpf"
        };
        let pu = u8::try_from((word >> 8) & 3).unwrap_or(0);
        let off = (((word >> 22) & 3) << 13)
            | (((word >> 16) & 0x1f) << 8)
            | (((word >> 13) & 1) << 7)
            | ((word >> 1) & 0x7f);
        let mut insn = make_insn(module, mnemonic, raw)?;
        insn.operands.push(dec_pred(module, pu)?);
        insn.operands.push(dec_imm(sign_extend(off, 15) * 4));
        return Ok(Some(insn));
    }
    Ok(None)
}

fn decode_iclass_7(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Option<Instruction>> {
    if word & 0xffe0_ffe0 == 0x7060_c000 {
        let mut insn = make_insn(module, "tfr", raw)?;
        insn.operands.push(dec_gpr(module, reg_d(word))?);
        insn.operands.push(dec_gpr(module, reg_s(word))?);
        return Ok(Some(insn));
    }
    if word & 0xff20_c000 == 0x7800_c000 {
        let imm = (((word >> 22) & 3) << 14) | (((word >> 16) & 0x1f) << 9) | ((word >> 5) & 0x1ff);
        let mut insn = make_insn(module, "tfri", raw)?;
        insn.operands.push(dec_gpr(module, reg_d(word))?);
        insn.operands.push(dec_imm(sign_extend(imm, 16)));
        return Ok(Some(insn));
    }
    if word & 0xffc0_c000 == 0x7640_c000 {
        let s10 = dec_s10(word);
        if s10 == 0 || s10 == -1 {
            let mnemonic = if s10 == 0 { "neg" } else { "not" };
            let mut insn = make_insn(module, mnemonic, raw)?;
            insn.operands.push(dec_gpr(module, reg_d(word))?);
            insn.operands.push(dec_gpr(module, reg_s(word))?);
            return Ok(Some(insn));
        }
        let mut insn = make_insn(module, "subi", raw)?;
        insn.operands.push(dec_gpr(module, reg_d(word))?);
        insn.operands.push(dec_imm(s10));
        insn.operands.push(dec_gpr(module, reg_s(word))?);
        return Ok(Some(insn));
    }
    if word & 0xffc0_c000 == 0x7600_c000 || word & 0xffc0_c000 == 0x7680_c000 {
        let mnemonic = if word & 0x0080_0000 == 0 {
            "andi"
        } else {
            "ori"
        };
        let mut insn = make_insn(module, mnemonic, raw)?;
        insn.operands.push(dec_gpr(module, reg_d(word))?);
        insn.operands.push(dec_gpr(module, reg_s(word))?);
        insn.operands.push(dec_imm(dec_s10(word)));
        return Ok(Some(insn));
    }
    if word & 0xffc0_c01c == 0x7500_c000 || word & 0xffc0_c01c == 0x7540_c000 {
        let mnemonic = if word & 0x0040_0000 == 0 {
            "cmp.eqi"
        } else {
            "cmp.gti"
        };
        let mut insn = make_insn(module, mnemonic, raw)?;
        insn.operands.push(dec_pred(module, reg_p(word))?);
        insn.operands.push(dec_gpr(module, reg_s(word))?);
        insn.operands.push(dec_imm(dec_s10(word)));
        return Ok(Some(insn));
    }
    if word & 0xffe0_c01c == 0x7580_c000 {
        let mut insn = make_insn(module, "cmp.gtui", raw)?;
        insn.operands.push(dec_pred(module, reg_p(word))?);
        insn.operands.push(dec_gpr(module, reg_s(word))?);
        insn.operands.push(dec_imm(i128::from((word >> 5) & 0x1ff)));
        return Ok(Some(insn));
    }
    Ok(None)
}

fn decode_iclass_8(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Option<Instruction>> {
    if word & 0xffe0_e0e0 == 0x8c00_c000
        || word & 0xffe0_e0e0 == 0x8c00_c020
        || word & 0xffe0_e0e0 == 0x8c00_c040
    {
        let mnemonic = match (word >> 5) & 7 {
            0 => "asri",
            1 => "lsri",
            _ => "asli",
        };
        let mut insn = make_insn(module, mnemonic, raw)?;
        insn.operands.push(dec_gpr(module, reg_d(word))?);
        insn.operands.push(dec_gpr(module, reg_s(word))?);
        insn.operands.push(dec_imm(i128::from((word >> 8) & 0x1f)));
        return Ok(Some(insn));
    }
    Ok(None)
}

fn decode_iclass_9(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Option<Instruction>> {
    if word == 0x901e_c01e {
        return Ok(Some(make_insn(module, "deallocframe", raw)?));
    }
    if word & 0xf900_c000 == 0x9100_c000 {
        let ty = (word >> 21) & 7;
        let (mnemonic, scale, pair) = match ty {
            0 => ("memb", 1, false),
            1 => ("memub", 1, false),
            2 => ("memh", 2, false),
            3 => ("memuh", 2, false),
            4 => ("memw", 4, false),
            6 => ("memd", 8, true),
            _ => return Ok(None),
        };
        let rd = reg_d(word);
        if pair && !rd.is_multiple_of(2) {
            return Ok(None);
        }
        let s11 = (((word >> 25) & 3) << 9) | ((word >> 5) & 0x1ff);
        let disp = sign_extend(s11, 11) * scale;
        let mut insn = make_insn(module, mnemonic, raw)?;
        insn.operands.push(dec_gpr(module, rd)?);
        insn.operands.push(dec_mem(module, reg_s(word), disp)?);
        return Ok(Some(insn));
    }
    Ok(None)
}

fn decode_iclass_a(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Option<Instruction>> {
    if word & 0xffff_f800 == 0xa09d_c000 {
        let mut insn = make_insn(module, "allocframe", raw)?;
        insn.operands.push(dec_imm(i128::from(word & 0x7ff) * 8));
        return Ok(Some(insn));
    }
    if word & 0xf900_c000 == 0xa100_c000 {
        let ty = (word >> 21) & 7;
        let (mnemonic, scale, pair) = match ty {
            0 => ("st.memb", 1, false),
            2 => ("st.memh", 2, false),
            4 => ("st.memw", 4, false),
            6 => ("st.memd", 8, true),
            _ => return Ok(None),
        };
        let rt = reg_t(word);
        if pair && !rt.is_multiple_of(2) {
            return Ok(None);
        }
        let s11 = (((word >> 25) & 3) << 9) | (((word >> 13) & 1) << 8) | (word & 0xff);
        let disp = sign_extend(s11, 11) * scale;
        let mut insn = make_insn(module, mnemonic, raw)?;
        insn.operands.push(dec_mem(module, reg_s(word), disp)?);
        insn.operands.push(dec_gpr(module, rt)?);
        return Ok(Some(insn));
    }
    Ok(None)
}

fn decode_iclass_b(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Option<Instruction>> {
    let imm = (((word >> 21) & 0x7f) << 9) | (((word >> 13) & 1) << 8) | ((word >> 5) & 0xff);
    let mut insn = make_insn(module, "addi", raw)?;
    insn.operands.push(dec_gpr(module, reg_d(word))?);
    insn.operands.push(dec_gpr(module, reg_s(word))?);
    insn.operands.push(dec_imm(sign_extend(imm, 16)));
    Ok(Some(insn))
}

fn decode_iclass_c(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Option<Instruction>> {
    let masked = word & 0xffe0_e0e0;
    let mnemonic = match masked {
        0xc600_c000 => "asr",
        0xc640_c040 => "lsr",
        0xc600_c080 => "asl",
        _ => return Ok(None),
    };
    let mut insn = make_insn(module, mnemonic, raw)?;
    insn.operands.push(dec_gpr(module, reg_d(word))?);
    insn.operands.push(dec_gpr(module, reg_s(word))?);
    insn.operands.push(dec_gpr(module, reg_t(word))?);
    Ok(Some(insn))
}

fn decode_iclass_e(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Option<Instruction>> {
    if word & 0xffe0_e0e0 == 0xed00_c000 {
        let mut insn = make_insn(module, "mpyi", raw)?;
        insn.operands.push(dec_gpr(module, reg_d(word))?);
        insn.operands.push(dec_gpr(module, reg_s(word))?);
        insn.operands.push(dec_gpr(module, reg_t(word))?);
        return Ok(Some(insn));
    }
    Ok(None)
}

fn decode_iclass_f(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Option<Instruction>> {
    match word & 0xffe0_e0e0 {
        0xf100_c000 | 0xf120_c000 | 0xf160_c000 | 0xf300_c000 => {
            let mnemonic = match word & 0xffe0_e0e0 {
                0xf100_c000 => "and",
                0xf120_c000 => "or",
                0xf160_c000 => "xor",
                _ => "add",
            };
            let mut insn = make_insn(module, mnemonic, raw)?;
            insn.operands.push(dec_gpr(module, reg_d(word))?);
            insn.operands.push(dec_gpr(module, reg_s(word))?);
            insn.operands.push(dec_gpr(module, reg_t(word))?);
            Ok(Some(insn))
        }
        0xf320_c000 => {
            let mut insn = make_insn(module, "sub", raw)?;
            insn.operands.push(dec_gpr(module, reg_d(word))?);
            insn.operands.push(dec_gpr(module, reg_t(word))?);
            insn.operands.push(dec_gpr(module, reg_s(word))?);
            Ok(Some(insn))
        }
        _ => match word & 0xffe0_e0fc {
            0xf200_c000 | 0xf240_c000 | 0xf260_c000 => {
                let mnemonic = match word & 0xffe0_e0fc {
                    0xf200_c000 => "cmp.eq",
                    0xf240_c000 => "cmp.gt",
                    _ => "cmp.gtu",
                };
                let mut insn = make_insn(module, mnemonic, raw)?;
                insn.operands.push(dec_pred(module, reg_p(word))?);
                insn.operands.push(dec_gpr(module, reg_s(word))?);
                insn.operands.push(dec_gpr(module, reg_t(word))?);
                Ok(Some(insn))
            }
            _ => Ok(None),
        },
    }
}

fn enc_addi(rd: u8, rs: u8, s16: u32) -> u32 {
    0xb000_c000
        | ((s16 >> 9) << 21)
        | (u32::from(rs) << 16)
        | (((s16 >> 8) & 1) << 13)
        | ((s16 & 0xff) << 5)
        | u32::from(rd)
}

fn enc_tfrsi(rd: u8, s16: u32) -> u32 {
    0x7800_c000
        | (((s16 >> 14) & 3) << 22)
        | (((s16 >> 9) & 0x1f) << 16)
        | ((s16 & 0x1ff) << 5)
        | u32::from(rd)
}

fn enc_s10(base: u32, rd: u8, rs: u8, s10: u32) -> u32 {
    base | ((s10 >> 9) << 21) | (u32::from(rs) << 16) | ((s10 & 0x1ff) << 5) | u32::from(rd)
}

fn dec_s10(word: u32) -> i128 {
    let raw = (((word >> 21) & 1) << 9) | ((word >> 5) & 0x1ff);
    sign_extend(raw, 10)
}

fn reg_d(word: u32) -> u8 {
    u8::try_from(word & 0x1f).unwrap_or(0)
}

fn reg_p(word: u32) -> u8 {
    u8::try_from(word & 0x3).unwrap_or(0)
}

fn reg_t(word: u32) -> u8 {
    u8::try_from((word >> 8) & 0x1f).unwrap_or(0)
}

fn reg_s(word: u32) -> u8 {
    u8::try_from((word >> 16) & 0x1f).unwrap_or(0)
}

fn make_insn(module: &mut AsmModule, mnemonic: &str, raw: [u8; 4]) -> Result<Instruction> {
    let mut insn = Instruction::new(0, module.intern(mnemonic)?);
    insn.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok(insn)
}

fn dec_gpr(module: &mut AsmModule, index: u8) -> Result<Operand> {
    Ok(Operand::Register(Register {
        name: module.intern(&format!("r{index}"))?,
        class: Some(module.intern("gpr")?),
        index: Some(u16::from(index)),
    }))
}

fn dec_pred(module: &mut AsmModule, index: u8) -> Result<Operand> {
    Ok(Operand::Register(Register {
        name: module.intern(&format!("p{index}"))?,
        class: Some(module.intern("predicate")?),
        index: Some(u16::from(index)),
    }))
}

fn dec_mem(module: &mut AsmModule, base_idx: u8, disp: i128) -> Result<Operand> {
    let base = Register {
        name: module.intern(&format!("r{base_idx}"))?,
        class: Some(module.intern("gpr")?),
        index: Some(u16::from(base_idx)),
    };
    let mut mem = MemoryOperand::new();
    mem.base = Some(base);
    mem.displacement = Some(Expr::Integer(disp));
    Ok(Operand::Memory(mem))
}

fn dec_imm(value: i128) -> Operand {
    Operand::Immediate(Expr::Integer(value))
}

fn expect_arr<'a, const N: usize>(
    operands: &'a [Operand],
    what: &'static str,
) -> Result<&'a [Operand; N]> {
    match operands.try_into() {
        Ok(arr) => Ok(arr),
        Err(_) => Err(Error::Malformed(what)),
    }
}

fn is_imm(operand: &Operand) -> bool {
    matches!(operand, Operand::Immediate(_) | Operand::Expression(_))
}

pub fn parse_gpr_name(name: &str) -> Result<u8> {
    match name.to_ascii_lowercase().as_str() {
        "sp" => Ok(29),
        "fp" => Ok(30),
        "lr" => Ok(31),
        other => {
            let num = other
                .strip_prefix('r')
                .ok_or(Error::Unsupported("hexagon register"))?;
            let idx = num
                .parse::<u8>()
                .map_err(|_| Error::Unsupported("hexagon register"))?;
            if idx < 32 {
                Ok(idx)
            } else {
                Err(Error::ValueOutOfRange("hexagon register"))
            }
        }
    }
}

fn gpr(module: &AsmModule, operand: &Operand) -> Result<u8> {
    let Operand::Register(register) = operand else {
        return Err(Error::Malformed("hexagon gpr operand"));
    };
    if let Some(class) = register.class
        && module.resolve(class)? != "gpr"
    {
        return Err(Error::Unsupported("hexagon register class"));
    }
    let idx = parse_gpr_name(module.resolve(register.name)?)?;
    if register.index.is_some_and(|i| i != u16::from(idx)) {
        return Err(Error::Unsupported("hexagon register name/index mismatch"));
    }
    Ok(idx)
}

fn pred(module: &AsmModule, operand: &Operand) -> Result<u8> {
    let Operand::Register(register) = operand else {
        return Err(Error::Malformed("hexagon predicate operand"));
    };
    if let Some(class) = register.class {
        let class_name = module.resolve(class)?;
        if class_name != "predicate" && class_name != "pred" {
            return Err(Error::Unsupported("hexagon predicate class"));
        }
    }
    let name = module.resolve(register.name)?.to_ascii_lowercase();
    let num = name
        .strip_prefix('p')
        .ok_or(Error::Unsupported("hexagon predicate"))?;
    let idx = num
        .parse::<u8>()
        .map_err(|_| Error::Unsupported("hexagon predicate"))?;
    if idx >= 4 {
        return Err(Error::ValueOutOfRange("hexagon predicate"));
    }
    if register.index.is_some_and(|i| i != u16::from(idx)) {
        return Err(Error::Unsupported("hexagon predicate mismatch"));
    }
    Ok(idx)
}

fn mem_base_offset(module: &AsmModule, mem: &MemoryOperand, scale: i128) -> Result<(u8, u32)> {
    if mem.index.is_some() || mem.scale != 1 {
        return Err(Error::Unsupported("hexagon indexed memory"));
    }
    let Some(base) = &mem.base else {
        return Err(Error::Malformed("hexagon memory base"));
    };
    let rs = gpr(module, &Operand::Register(*base))?;
    let disp = match &mem.displacement {
        Some(expr) => expr_i128(module, expr, "hexagon memory displacement")?,
        None => 0,
    };
    if disp % scale != 0 {
        return Err(Error::ValueOutOfRange("hexagon memory alignment"));
    }
    let scaled = disp / scale;
    if !(-1024..=1023).contains(&scaled) {
        return Err(Error::ValueOutOfRange("hexagon memory displacement"));
    }
    Ok((rs, u32::try_from(scaled & 0x7ff).unwrap_or(0)))
}

fn imm_i128(module: &AsmModule, operand: &Operand, what: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => expr_i128(module, expr, what),
        _ => Err(Error::Malformed(what)),
    }
}

fn expr_i128(module: &AsmModule, expr: &Expr, what: &'static str) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        Expr::Symbol(symbol) => module
            .resolve(*symbol)?
            .parse::<i128>()
            .map_err(|_| Error::Unsupported(what)),
        _ => Err(Error::Unsupported(what)),
    }
}

fn imm_signed(module: &AsmModule, operand: &Operand, bits: u8, what: &'static str) -> Result<u32> {
    let val = imm_i128(module, operand, what)?;
    let min = -(1_i128 << (bits - 1));
    let max = (1_i128 << (bits - 1)) - 1;
    if !(min..=max).contains(&val) {
        return Err(Error::ValueOutOfRange(what));
    }
    let mask = (1_i128 << bits) - 1;
    Ok(u32::try_from(val & mask).unwrap_or(0))
}

fn imm_unsigned(
    module: &AsmModule,
    operand: &Operand,
    bits: u8,
    what: &'static str,
) -> Result<u32> {
    let val = imm_i128(module, operand, what)?;
    let max = (1_i128 << bits) - 1;
    if !(0..=max).contains(&val) {
        return Err(Error::ValueOutOfRange(what));
    }
    Ok(u32::try_from(val).unwrap_or(0))
}

fn scaled_signed(
    module: &AsmModule,
    operand: &Operand,
    bits: u8,
    scale: i128,
    what: &'static str,
) -> Result<u32> {
    let val = imm_i128(module, operand, what)?;
    if val % scale != 0 {
        return Err(Error::ValueOutOfRange(what));
    }
    let scaled = val / scale;
    let min = -(1_i128 << (bits - 1));
    let max = (1_i128 << (bits - 1)) - 1;
    if !(min..=max).contains(&scaled) {
        return Err(Error::ValueOutOfRange(what));
    }
    let mask = (1_i128 << bits) - 1;
    Ok(u32::try_from(scaled & mask).unwrap_or(0))
}

fn sign_extend(value: u32, bits: u8) -> i128 {
    let shift = 32 - u32::from(bits);
    i128::from((value << shift).cast_signed() >> shift)
}
