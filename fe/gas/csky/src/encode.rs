//! C-SKY V2 instruction encoder for baseline `ck800` and `ck860f` union profiles.

use crate::parse::{
    PushPopMask, parse_branch_offset, parse_cr, parse_fpr, parse_gpr, parse_imm, parse_ldm_stm,
    parse_mem_disp, parse_mem_indexed, parse_push_pop_list, split_operands,
};
use crate::{Error, ErrorKind, Result};
use alloc::format;
use alloc::vec::Vec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Ck800,
    FullCk860f,
}

#[must_use]
fn emit16(hw: u16) -> Vec<u8> {
    hw.to_le_bytes().to_vec()
}

#[must_use]
fn emit32(word: u32) -> Vec<u8> {
    let [b2, b3, b0, b1] = word.to_le_bytes();
    Vec::from([b0, b1, b2, b3])
}

fn ensure_low8(r: u8) -> Result<u16> {
    if r >= 8 {
        return Err(Error::new(
            ErrorKind::OutOfRange,
            format!("register r{r} exceeds 16-bit r0..r7 range"),
        ));
    }
    Ok(u16::from(r))
}

fn ensure_low16(r: u8) -> Result<u16> {
    if r >= 16 {
        return Err(Error::new(
            ErrorKind::OutOfRange,
            format!("register r{r} exceeds 16-bit r0..r15 range"),
        ));
    }
    Ok(u16::from(r))
}

fn check_imm_unsigned(val: i128, min: u32, max: u32, scale: u32, bias: u32) -> Result<u32> {
    if val < i128::from(min) || val > i128::from(max) {
        return Err(Error::new(
            ErrorKind::OutOfRange,
            format!("immediate {val} out of range [{min}, {max}]"),
        ));
    }
    let adjusted = val - i128::from(bias);
    let scale_i = i128::from(scale);
    if adjusted % scale_i != 0 {
        return Err(Error::new(
            ErrorKind::OutOfRange,
            format!("immediate {val} not aligned to scale {scale}"),
        ));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "val is verified in [min, max] with 0 <= bias <= min <= max <= u32::MAX"
    )]
    Ok((adjusted / scale_i) as u32)
}

fn check_imm_u16(val: i128, min: u16, max: u16, scale: u16, bias: u16) -> Result<u16> {
    let scaled = check_imm_unsigned(
        val,
        u32::from(min),
        u32::from(max),
        u32::from(scale),
        u32::from(bias),
    )?;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "max <= u16::MAX and scale >= 1 guarantee scaled fits in u16"
    )]
    Ok(scaled as u16)
}

fn check_branch(offset: i128, min: i32, max: i32, width: u8) -> Result<u32> {
    if offset < i128::from(min) || offset > i128::from(max) {
        return Err(Error::new(
            ErrorKind::OutOfRange,
            format!("branch offset {offset} out of range [{min}, {max}]"),
        ));
    }
    if offset % 2 != 0 {
        return Err(Error::new(
            ErrorKind::OutOfRange,
            "branch offset must be halfword aligned",
        ));
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "offset is verified in [min, max] within i32 range"
    )]
    let scaled = (offset / 2) as i32;
    let mask = (1_u32 << width) - 1;
    Ok(scaled.cast_unsigned() & mask)
}

fn encode_branch16(base: u16, off: i128) -> Result<Vec<u8>> {
    let enc = check_branch(off, -1024, 1022, 10)?;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "10-bit branch offset encoding fits in u16"
    )]
    let enc16 = enc as u16;
    Ok(emit16(base | enc16))
}

fn expect_0(ops: &[&str], mnemonic: &str) -> Result<()> {
    if ops.is_empty() {
        Ok(())
    } else {
        Err(Error::new(
            ErrorKind::InvalidSyntax,
            format!("{mnemonic} takes no operands"),
        ))
    }
}

fn expect_1<'a>(ops: &'a [&'a str], mnemonic: &str) -> Result<&'a str> {
    let [a] = ops else {
        return Err(Error::new(
            ErrorKind::InvalidSyntax,
            format!("{mnemonic} expects 1 operand"),
        ));
    };
    Ok(a)
}

fn expect_2<'a>(ops: &'a [&'a str], mnemonic: &str) -> Result<(&'a str, &'a str)> {
    let [a, b] = ops else {
        return Err(Error::new(
            ErrorKind::InvalidSyntax,
            format!("{mnemonic} expects 2 operands"),
        ));
    };
    Ok((a, b))
}

fn expect_3<'a>(ops: &'a [&'a str], mnemonic: &str) -> Result<(&'a str, &'a str, &'a str)> {
    let [a, b, c] = ops else {
        return Err(Error::new(
            ErrorKind::InvalidSyntax,
            format!("{mnemonic} expects 3 operands"),
        ));
    };
    Ok((a, b, c))
}

fn expect_4<'a>(
    ops: &'a [&'a str],
    mnemonic: &str,
) -> Result<(&'a str, &'a str, &'a str, &'a str)> {
    let [a, b, c, d] = ops else {
        return Err(Error::new(
            ErrorKind::InvalidSyntax,
            format!("{mnemonic} expects 4 operands"),
        ));
    };
    Ok((a, b, c, d))
}

fn encode_alu16_2op(base: u16, rz: u8, rx: u8) -> Result<Vec<u8>> {
    let dst = ensure_low16(rz)?;
    let src = ensure_low16(rx)?;
    Ok(emit16(base | (dst << 6) | (src << 2)))
}

fn encode_cmp16_2op(base: u16, rz: u8, rx: u8) -> Result<Vec<u8>> {
    let dst = ensure_low16(rz)?;
    let src = ensure_low16(rx)?;
    Ok(emit16(base | (src << 6) | (dst << 2)))
}

fn encode_alu32_3op(base: u32, rz: u8, rx: u8, ry: u8) -> Vec<u8> {
    emit32(base | (u32::from(ry) << 21) | (u32::from(rx) << 16) | u32::from(rz))
}

fn encode_shift32_imm(base: u32, rz: u8, rx: u8, imm: i128) -> Result<Vec<u8>> {
    let uimm = check_imm_unsigned(imm, 0, 31, 1, 0)?;
    Ok(emit32(
        base | (uimm << 21) | (u32::from(rx) << 16) | u32::from(rz),
    ))
}

fn encode_imm32_12(
    base: u32,
    rz: u8,
    rx: u8,
    imm: i128,
    min: u32,
    max: u32,
    bias: u32,
) -> Result<Vec<u8>> {
    let uimm = check_imm_unsigned(imm, min, max, 1, bias)?;
    Ok(emit32(
        base | (u32::from(rz) << 21) | (u32::from(rx) << 16) | uimm,
    ))
}

fn encode_ldst16_disp(
    opcode_base: u16,
    rz: u8,
    rx: u8,
    disp: i128,
    scale: u16,
    max: u16,
) -> Result<Vec<u8>> {
    let dst = ensure_low8(rz)?;
    let base_reg = ensure_low8(rx)?;
    let disp_enc = check_imm_u16(disp, 0, max, scale, 0)?;
    Ok(emit16(
        opcode_base | (base_reg << 8) | (dst << 5) | disp_enc,
    ))
}

fn encode_ldst16_sp(base: u16, rz: u8, disp: i128) -> Result<Vec<u8>> {
    let dst = ensure_low8(rz)?;
    let disp_enc = check_imm_u16(disp, 0, 1020, 4, 0)?;
    let hi = (disp_enc >> 5) & 0x7;
    let lo = disp_enc & 0x1f;
    Ok(emit16(base | (hi << 8) | (dst << 5) | lo))
}

fn encode_ldst32_disp(
    base: u32,
    rz: u8,
    rx: u8,
    disp: i128,
    scale: u32,
    max: u32,
) -> Result<Vec<u8>> {
    let udisp = check_imm_unsigned(disp, 0, max, scale, 0)?;
    Ok(emit32(
        base | (u32::from(rz) << 21) | (u32::from(rx) << 16) | udisp,
    ))
}

fn encode_ldrstr32(base: u32, rz: u8, rx: u8, ry: u8, shift: u8) -> Vec<u8> {
    let one_hot = 1_u32 << shift;
    emit32(base | (u32::from(ry) << 21) | (u32::from(rx) << 16) | (one_hot << 5) | u32::from(rz))
}

fn encode_fpu_3op(base: u32, vrz: u8, vrx: u8, vry: u8) -> Vec<u8> {
    emit32(base | (u32::from(vry) << 21) | (u32::from(vrx) << 16) | u32::from(vrz))
}

fn encode_fpu_2op(base: u32, vrz: u8, vrx: u8) -> Vec<u8> {
    emit32(base | (u32::from(vrx) << 16) | u32::from(vrz))
}

fn encode_fpu_ldst(base: u32, vrz: u8, rx: u8, disp: i128) -> Result<Vec<u8>> {
    let udisp = check_imm_unsigned(disp, 0, 1020, 4, 0)?;
    let vz_lo = u32::from(vrz & 0xf);
    let vz_hi = u32::from((vrz >> 4) & 0x1);
    let d_lo = udisp & 0xf;
    let d_hi = (udisp >> 4) & 0xf;
    Ok(emit32(
        base | (vz_hi << 25) | (d_hi << 21) | (u32::from(rx) << 16) | (d_lo << 4) | vz_lo,
    ))
}

fn encode_fpu_ldrst(base: u32, vrz: u8, rx: u8, ry: u8, shift: u8) -> Vec<u8> {
    emit32(
        base | (u32::from(ry) << 21)
            | (u32::from(rx) << 16)
            | (u32::from(shift) << 5)
            | u32::from(vrz),
    )
}

fn encode_push_pop_16(base: u16, mask: PushPopMask) -> Result<Vec<u8>> {
    if mask.r16_count != 0 || mask.r28 {
        return Err(Error::new(
            ErrorKind::OutOfRange,
            "16-bit push/pop only supports r4..r11 and lr",
        ));
    }
    let lr_bit = u16::from(mask.lr);
    Ok(emit16(base | (lr_bit << 4) | u16::from(mask.r4_count)))
}

fn encode_push_pop_32(base: u32, mask: PushPopMask) -> Vec<u8> {
    let lr_bit = u32::from(mask.lr);
    let r28_bit = u32::from(mask.r28);
    emit32(
        base | (r28_bit << 8)
            | (u32::from(mask.r16_count) << 5)
            | (lr_bit << 4)
            | u32::from(mask.r4_count),
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "single dispatch table covers all 234 architectural forms, aliases, and pseudos cleanly"
)]
pub fn encode_with_profile(mnemonic: &str, operands: &str, profile: Profile) -> Result<Vec<u8>> {
    let mnem = mnemonic.trim().to_ascii_lowercase();
    let ops = split_operands(operands)?;
    let ops = ops.as_slice();

    // Profile gate for ck800 vs ck860f union.
    if profile == Profile::Ck800 && (mnem == "btsti16" || mnem.starts_with('f') && mnem != "ff1") {
        return Err(Error::new(
            ErrorKind::Unsupported,
            "unsupported instruction form",
        ));
    }

    match mnem.as_str() {
        // Zero-operand instructions
        "nop16" | "nop" => {
            expect_0(ops, &mnem)?;
            Ok(emit16(0x6c03))
        }
        "rts16" | "rts" => {
            expect_0(ops, &mnem)?;
            Ok(emit16(0x783c))
        }
        "bkpt16" | "bkpt" => {
            expect_0(ops, &mnem)?;
            Ok(emit16(0x0000))
        }
        "nie" => {
            expect_0(ops, &mnem)?;
            Ok(emit16(0x1460))
        }
        "nir" => {
            expect_0(ops, &mnem)?;
            Ok(emit16(0x1461))
        }
        "ipush16" | "ipush" => {
            expect_0(ops, &mnem)?;
            Ok(emit16(0x1462))
        }
        "ipop16" | "ipop" => {
            expect_0(ops, &mnem)?;
            Ok(emit16(0x1463))
        }
        "nop32" => {
            expect_0(ops, &mnem)?;
            Ok(emit32(0xc400_4820))
        }
        "rts32" => {
            expect_0(ops, &mnem)?;
            Ok(emit32(0xe8cf_0000))
        }
        "rte32" | "rte" => {
            expect_0(ops, &mnem)?;
            Ok(emit32(0xc000_4020))
        }
        "rfi32" | "rfi" => {
            expect_0(ops, &mnem)?;
            Ok(emit32(0xc000_4420))
        }
        "sync32" | "sync" => {
            expect_0(ops, &mnem)?;
            Ok(emit32(0xc000_0420))
        }
        "wait" => {
            expect_0(ops, &mnem)?;
            Ok(emit32(0xc000_4c20))
        }
        "doze" => {
            expect_0(ops, &mnem)?;
            Ok(emit32(0xc000_5020))
        }
        "stop" => {
            expect_0(ops, &mnem)?;
            Ok(emit32(0xc000_4820))
        }
        "idly4" => {
            expect_0(ops, &mnem)?;
            Ok(emit32(0xc060_1c20))
        }

        // 1-operand register instructions
        "jmp16" => {
            let rz = ensure_low16(parse_gpr(expect_1(ops, &mnem)?)?)?;
            Ok(emit16(0x7800 | (rz << 2)))
        }
        "jsr16" => {
            let rz = ensure_low16(parse_gpr(expect_1(ops, &mnem)?)?)?;
            Ok(emit16(0x7bc1 | (rz << 2)))
        }
        "tstnbz16" => {
            let rz = ensure_low16(parse_gpr(expect_1(ops, &mnem)?)?)?;
            Ok(emit16(0x6803 | (rz << 2)))
        }
        "jmp32" => {
            let rz = parse_gpr(expect_1(ops, &mnem)?)?;
            Ok(emit32(0xe8c0_0000 | (u32::from(rz) << 16)))
        }
        "jsr32" => {
            let rz = parse_gpr(expect_1(ops, &mnem)?)?;
            Ok(emit32(0xe8e0_0000 | (u32::from(rz) << 16)))
        }
        "mvc32" | "mvc" => {
            let rz = parse_gpr(expect_1(ops, &mnem)?)?;
            Ok(emit32(0xc400_0500 | u32::from(rz)))
        }
        "mvcv32" => {
            let rz = parse_gpr(expect_1(ops, &mnem)?)?;
            Ok(emit32(0xc400_0600 | u32::from(rz)))
        }
        "clrf" => {
            let rz = parse_gpr(expect_1(ops, &mnem)?)?;
            Ok(emit32(0xc400_2c20 | (u32::from(rz) << 21)))
        }
        "clrt" => {
            let rz = parse_gpr(expect_1(ops, &mnem)?)?;
            Ok(emit32(0xc400_2c40 | (u32::from(rz) << 21)))
        }
        "tstnbz32" => {
            let rz = parse_gpr(expect_1(ops, &mnem)?)?;
            Ok(emit32(0xc400_2100 | (u32::from(rz) << 16)))
        }
        "jmp" => {
            let rz = parse_gpr(expect_1(ops, &mnem)?)?;
            if rz < 16 {
                Ok(emit16(0x7800 | (u16::from(rz) << 2)))
            } else {
                Ok(emit32(0xe8c0_0000 | (u32::from(rz) << 16)))
            }
        }
        "jsr" => {
            let rz = parse_gpr(expect_1(ops, &mnem)?)?;
            if rz < 16 {
                Ok(emit16(0x7bc1 | (u16::from(rz) << 2)))
            } else {
                Ok(emit32(0xe8e0_0000 | (u32::from(rz) << 16)))
            }
        }
        "tstnbz" => {
            let rz = parse_gpr(expect_1(ops, &mnem)?)?;
            if rz < 16 {
                Ok(emit16(0x6803 | (u16::from(rz) << 2)))
            } else {
                Ok(emit32(0xc400_2100 | (u32::from(rz) << 16)))
            }
        }
        "mvcv" => {
            let rz = parse_gpr(expect_1(ops, &mnem)?)?;
            if rz < 16 {
                Ok(emit16(0x6403 | (u16::from(rz) << 6)))
            } else {
                Ok(emit32(0xc400_0600 | u32::from(rz)))
            }
        }

        // Raw data / word emission directives
        ".short" => {
            let imm = parse_imm(expect_1(ops, &mnem)?)?;
            if !(-32_768..=65_535).contains(&imm) {
                return Err(Error::new(
                    ErrorKind::OutOfRange,
                    format!(".short immediate {imm} out of range"),
                ));
            }
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "imm is verified in [-32768, 65535], preserving two's complement 16-bit representation"
            )]
            let hw = imm as u16;
            Ok(emit16(hw))
        }
        ".word" => {
            let imm = parse_imm(expect_1(ops, &mnem)?)?;
            if !(-2_147_483_648..=4_294_967_295).contains(&imm) {
                return Err(Error::new(
                    ErrorKind::OutOfRange,
                    format!(".word immediate {imm} out of range"),
                ));
            }
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "imm is verified in [-2^31, 2^32-1], preserving two's complement 32-bit representation"
            )]
            let word = imm as u32;
            Ok(emit32(word))
        }

        // trap
        "trap" | "trap32" => {
            let imm = parse_imm(expect_1(ops, &mnem)?)?;
            let uimm = check_imm_unsigned(imm, 0, 3, 1, 0)?;
            Ok(emit32(0xc000_2020 | (uimm << 10)))
        }

        // Branches
        "br16" => encode_branch16(0x0400, parse_branch_offset(expect_1(ops, &mnem)?)?),
        "bt16" => encode_branch16(0x0800, parse_branch_offset(expect_1(ops, &mnem)?)?),
        "bf16" => encode_branch16(0x0c00, parse_branch_offset(expect_1(ops, &mnem)?)?),
        "br32" => {
            let off = parse_branch_offset(expect_1(ops, &mnem)?)?;
            let enc = check_branch(off, -65536, 65534, 16)?;
            Ok(emit32(0xe800_0000 | enc))
        }
        "bt32" => {
            let off = parse_branch_offset(expect_1(ops, &mnem)?)?;
            let enc = check_branch(off, -65536, 65534, 16)?;
            Ok(emit32(0xe860_0000 | enc))
        }
        "bf32" => {
            let off = parse_branch_offset(expect_1(ops, &mnem)?)?;
            let enc = check_branch(off, -65536, 65534, 16)?;
            Ok(emit32(0xe840_0000 | enc))
        }
        "br" => {
            let off = parse_branch_offset(expect_1(ops, &mnem)?)?;
            if (-1024..=1022).contains(&off) {
                encode_branch16(0x0400, off)
            } else {
                let enc = check_branch(off, -65536, 65534, 16)?;
                Ok(emit32(0xe800_0000 | enc))
            }
        }
        "bt" => {
            let off = parse_branch_offset(expect_1(ops, &mnem)?)?;
            if (-1024..=1022).contains(&off) {
                encode_branch16(0x0800, off)
            } else {
                let enc = check_branch(off, -65536, 65534, 16)?;
                Ok(emit32(0xe860_0000 | enc))
            }
        }
        "bf" => {
            let off = parse_branch_offset(expect_1(ops, &mnem)?)?;
            if (-1024..=1022).contains(&off) {
                encode_branch16(0x0c00, off)
            } else {
                let enc = check_branch(off, -65536, 65534, 16)?;
                Ok(emit32(0xe840_0000 | enc))
            }
        }
        "bsr32" | "bsr" => {
            let off = parse_branch_offset(expect_1(ops, &mnem)?)?;
            let enc = check_branch(off, -67_108_864, 67_108_862, 26)?;
            Ok(emit32(0xe000_0000 | enc))
        }
        "bez32" | "bez" => {
            let (lhs_tok, label_tok) = expect_2(ops, &mnem)?;
            let rx = parse_gpr(lhs_tok)?;
            let off = parse_branch_offset(label_tok)?;
            let enc = check_branch(off, -65536, 65534, 16)?;
            Ok(emit32(0xe900_0000 | (u32::from(rx) << 16) | enc))
        }
        "bnez32" | "bnez" => {
            let (lhs_tok, label_tok) = expect_2(ops, &mnem)?;
            let rx = parse_gpr(lhs_tok)?;
            let off = parse_branch_offset(label_tok)?;
            let enc = check_branch(off, -65536, 65534, 16)?;
            Ok(emit32(0xe920_0000 | (u32::from(rx) << 16) | enc))
        }
        "bhz32" | "bhz" => {
            let (lhs_tok, label_tok) = expect_2(ops, &mnem)?;
            let rx = parse_gpr(lhs_tok)?;
            let off = parse_branch_offset(label_tok)?;
            let enc = check_branch(off, -65536, 65534, 16)?;
            Ok(emit32(0xe940_0000 | (u32::from(rx) << 16) | enc))
        }
        "blsz32" | "blsz" => {
            let (lhs_tok, label_tok) = expect_2(ops, &mnem)?;
            let rx = parse_gpr(lhs_tok)?;
            let off = parse_branch_offset(label_tok)?;
            let enc = check_branch(off, -65536, 65534, 16)?;
            Ok(emit32(0xe960_0000 | (u32::from(rx) << 16) | enc))
        }
        "blz32" | "blz" => {
            let (lhs_tok, label_tok) = expect_2(ops, &mnem)?;
            let rx = parse_gpr(lhs_tok)?;
            let off = parse_branch_offset(label_tok)?;
            let enc = check_branch(off, -65536, 65534, 16)?;
            Ok(emit32(0xe980_0000 | (u32::from(rx) << 16) | enc))
        }

        // 2-op 16-bit & 32-bit move/extend/unary/compare
        "mov16" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            encode_alu16_2op(0x6c03, parse_gpr(dst_tok)?, parse_gpr(lhs_tok)?)
        }
        "mov32" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            Ok(emit32(
                0xc400_4820
                    | (u32::from(parse_gpr(lhs_tok)?) << 16)
                    | u32::from(parse_gpr(dst_tok)?),
            ))
        }
        "mov" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            let rz = parse_gpr(dst_tok)?;
            let rx = parse_gpr(lhs_tok)?;
            if rz < 16 && rx < 16 {
                encode_alu16_2op(0x6c03, rz, rx)
            } else {
                Ok(emit32(0xc400_4820 | (u32::from(rx) << 16) | u32::from(rz)))
            }
        }
        "movt32" | "movt" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            Ok(emit32(
                0xc400_0c40
                    | (u32::from(parse_gpr(dst_tok)?) << 21)
                    | (u32::from(parse_gpr(lhs_tok)?) << 16),
            ))
        }
        "movf32" | "movf" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            Ok(emit32(
                0xc400_0c20
                    | (u32::from(parse_gpr(dst_tok)?) << 21)
                    | (u32::from(parse_gpr(lhs_tok)?) << 16),
            ))
        }
        "abs32" | "abs" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            Ok(emit32(
                0xc400_0200
                    | (u32::from(parse_gpr(lhs_tok)?) << 16)
                    | u32::from(parse_gpr(dst_tok)?),
            ))
        }
        "brev32" | "brev" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            Ok(emit32(
                0xc400_6200
                    | (u32::from(parse_gpr(lhs_tok)?) << 16)
                    | u32::from(parse_gpr(dst_tok)?),
            ))
        }
        "ff1" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            Ok(emit32(
                0xc400_7c40
                    | (u32::from(parse_gpr(lhs_tok)?) << 16)
                    | u32::from(parse_gpr(dst_tok)?),
            ))
        }
        "revb16" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            encode_alu16_2op(0x7802, parse_gpr(dst_tok)?, parse_gpr(lhs_tok)?)
        }
        "revh16" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            encode_alu16_2op(0x7803, parse_gpr(dst_tok)?, parse_gpr(lhs_tok)?)
        }
        "revb32" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            Ok(emit32(
                0xc400_6080
                    | (u32::from(parse_gpr(lhs_tok)?) << 16)
                    | u32::from(parse_gpr(dst_tok)?),
            ))
        }
        "revh32" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            Ok(emit32(
                0xc400_6100
                    | (u32::from(parse_gpr(lhs_tok)?) << 16)
                    | u32::from(parse_gpr(dst_tok)?),
            ))
        }
        "revb" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            let rz = parse_gpr(dst_tok)?;
            let rx = parse_gpr(lhs_tok)?;
            if rz < 16 && rx < 16 {
                encode_alu16_2op(0x7802, rz, rx)
            } else {
                Ok(emit32(0xc400_6080 | (u32::from(rx) << 16) | u32::from(rz)))
            }
        }
        "revh" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            let rz = parse_gpr(dst_tok)?;
            let rx = parse_gpr(lhs_tok)?;
            if rz < 16 && rx < 16 {
                encode_alu16_2op(0x7803, rz, rx)
            } else {
                Ok(emit32(0xc400_6100 | (u32::from(rx) << 16) | u32::from(rz)))
            }
        }
        "zextb16" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            encode_alu16_2op(0x7400, parse_gpr(dst_tok)?, parse_gpr(lhs_tok)?)
        }
        "zexth16" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            encode_alu16_2op(0x7401, parse_gpr(dst_tok)?, parse_gpr(lhs_tok)?)
        }
        "sextb16" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            encode_alu16_2op(0x7402, parse_gpr(dst_tok)?, parse_gpr(lhs_tok)?)
        }
        "sexth16" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            encode_alu16_2op(0x7403, parse_gpr(dst_tok)?, parse_gpr(lhs_tok)?)
        }
        "zextb32" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            Ok(emit32(
                0xc400_54e0
                    | (u32::from(parse_gpr(lhs_tok)?) << 16)
                    | u32::from(parse_gpr(dst_tok)?),
            ))
        }
        "zexth32" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            Ok(emit32(
                0xc400_55e0
                    | (u32::from(parse_gpr(lhs_tok)?) << 16)
                    | u32::from(parse_gpr(dst_tok)?),
            ))
        }
        "sextb32" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            Ok(emit32(
                0xc400_58e0
                    | (u32::from(parse_gpr(lhs_tok)?) << 16)
                    | u32::from(parse_gpr(dst_tok)?),
            ))
        }
        "sexth32" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            Ok(emit32(
                0xc400_59e0
                    | (u32::from(parse_gpr(lhs_tok)?) << 16)
                    | u32::from(parse_gpr(dst_tok)?),
            ))
        }
        "zextb" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            let rz = parse_gpr(dst_tok)?;
            let rx = parse_gpr(lhs_tok)?;
            if rz < 16 && rx < 16 {
                encode_alu16_2op(0x7400, rz, rx)
            } else {
                Ok(emit32(0xc400_54e0 | (u32::from(rx) << 16) | u32::from(rz)))
            }
        }
        "zexth" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            let rz = parse_gpr(dst_tok)?;
            let rx = parse_gpr(lhs_tok)?;
            if rz < 16 && rx < 16 {
                encode_alu16_2op(0x7401, rz, rx)
            } else {
                Ok(emit32(0xc400_55e0 | (u32::from(rx) << 16) | u32::from(rz)))
            }
        }
        "sextb" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            let rz = parse_gpr(dst_tok)?;
            let rx = parse_gpr(lhs_tok)?;
            if rz < 16 && rx < 16 {
                encode_alu16_2op(0x7402, rz, rx)
            } else {
                Ok(emit32(0xc400_58e0 | (u32::from(rx) << 16) | u32::from(rz)))
            }
        }
        "sexth" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            let rz = parse_gpr(dst_tok)?;
            let rx = parse_gpr(lhs_tok)?;
            if rz < 16 && rx < 16 {
                encode_alu16_2op(0x7403, rz, rx)
            } else {
                Ok(emit32(0xc400_59e0 | (u32::from(rx) << 16) | u32::from(rz)))
            }
        }
        "cmphs16" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            encode_cmp16_2op(0x6400, parse_gpr(dst_tok)?, parse_gpr(lhs_tok)?)
        }
        "cmplt16" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            encode_cmp16_2op(0x6401, parse_gpr(dst_tok)?, parse_gpr(lhs_tok)?)
        }
        "cmpne16" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            encode_cmp16_2op(0x6402, parse_gpr(dst_tok)?, parse_gpr(lhs_tok)?)
        }
        "tst16" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            encode_cmp16_2op(0x6802, parse_gpr(dst_tok)?, parse_gpr(lhs_tok)?)
        }
        "cmphs32" => {
            let (lhs_tok, rhs_tok) = expect_2(ops, &mnem)?;
            Ok(emit32(
                0xc400_0420
                    | (u32::from(parse_gpr(rhs_tok)?) << 21)
                    | (u32::from(parse_gpr(lhs_tok)?) << 16),
            ))
        }
        "cmplt32" => {
            let (lhs_tok, rhs_tok) = expect_2(ops, &mnem)?;
            Ok(emit32(
                0xc400_0440
                    | (u32::from(parse_gpr(rhs_tok)?) << 21)
                    | (u32::from(parse_gpr(lhs_tok)?) << 16),
            ))
        }
        "cmpne32" => {
            let (lhs_tok, rhs_tok) = expect_2(ops, &mnem)?;
            Ok(emit32(
                0xc400_0480
                    | (u32::from(parse_gpr(rhs_tok)?) << 21)
                    | (u32::from(parse_gpr(lhs_tok)?) << 16),
            ))
        }
        "tst32" => {
            let (lhs_tok, rhs_tok) = expect_2(ops, &mnem)?;
            Ok(emit32(
                0xc400_2080
                    | (u32::from(parse_gpr(rhs_tok)?) << 21)
                    | (u32::from(parse_gpr(lhs_tok)?) << 16),
            ))
        }
        "cmphs" => {
            let (lhs_tok, rhs_tok) = expect_2(ops, &mnem)?;
            let rx = parse_gpr(lhs_tok)?;
            let ry = parse_gpr(rhs_tok)?;
            if rx < 16 && ry < 16 {
                encode_cmp16_2op(0x6400, rx, ry)
            } else {
                Ok(emit32(
                    0xc400_0420 | (u32::from(ry) << 21) | (u32::from(rx) << 16),
                ))
            }
        }
        "cmplt" => {
            let (lhs_tok, rhs_tok) = expect_2(ops, &mnem)?;
            let rx = parse_gpr(lhs_tok)?;
            let ry = parse_gpr(rhs_tok)?;
            if rx < 16 && ry < 16 {
                encode_cmp16_2op(0x6401, rx, ry)
            } else {
                Ok(emit32(
                    0xc400_0440 | (u32::from(ry) << 21) | (u32::from(rx) << 16),
                ))
            }
        }
        "cmpne" => {
            let (lhs_tok, rhs_tok) = expect_2(ops, &mnem)?;
            let rx = parse_gpr(lhs_tok)?;
            let ry = parse_gpr(rhs_tok)?;
            if rx < 16 && ry < 16 {
                encode_cmp16_2op(0x6402, rx, ry)
            } else {
                Ok(emit32(
                    0xc400_0480 | (u32::from(ry) << 21) | (u32::from(rx) << 16),
                ))
            }
        }
        "tst" => {
            let (lhs_tok, rhs_tok) = expect_2(ops, &mnem)?;
            let rx = parse_gpr(lhs_tok)?;
            let ry = parse_gpr(rhs_tok)?;
            if rx < 16 && ry < 16 {
                encode_cmp16_2op(0x6802, rx, ry)
            } else {
                Ok(emit32(
                    0xc400_2080 | (u32::from(ry) << 21) | (u32::from(rx) << 16),
                ))
            }
        }

        // 2-op or 3-op ALU/shift 16/32
        "addu16" => match ops {
            [dst_tok, lhs_tok] => {
                encode_alu16_2op(0x6000, parse_gpr(dst_tok)?, parse_gpr(lhs_tok)?)
            }
            [dst_tok, lhs_tok, rhs_tok] => {
                let rz = ensure_low8(parse_gpr(dst_tok)?)?;
                let rx = ensure_low8(parse_gpr(lhs_tok)?)?;
                let ry = ensure_low8(parse_gpr(rhs_tok)?)?;
                Ok(emit16(0x5800 | (rx << 8) | (rz << 5) | (ry << 2)))
            }
            _ => Err(Error::new(
                ErrorKind::InvalidSyntax,
                "addu16 expects 2 or 3 operands",
            )),
        },
        "subu16" => match ops {
            [dst_tok, lhs_tok] => {
                encode_alu16_2op(0x6002, parse_gpr(dst_tok)?, parse_gpr(lhs_tok)?)
            }
            [dst_tok, lhs_tok, rhs_tok] => {
                let rz = ensure_low8(parse_gpr(dst_tok)?)?;
                let rx = ensure_low8(parse_gpr(lhs_tok)?)?;
                let ry = ensure_low8(parse_gpr(rhs_tok)?)?;
                Ok(emit16(0x5801 | (rx << 8) | (rz << 5) | (ry << 2)))
            }
            _ => Err(Error::new(
                ErrorKind::InvalidSyntax,
                "subu16 expects 2 or 3 operands",
            )),
        },
        "addc16" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            encode_alu16_2op(0x6001, parse_gpr(dst_tok)?, parse_gpr(lhs_tok)?)
        }
        "subc16" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            encode_alu16_2op(0x6003, parse_gpr(dst_tok)?, parse_gpr(lhs_tok)?)
        }
        "and16" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            encode_alu16_2op(0x6800, parse_gpr(dst_tok)?, parse_gpr(lhs_tok)?)
        }
        "or16" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            encode_alu16_2op(0x6c00, parse_gpr(dst_tok)?, parse_gpr(lhs_tok)?)
        }
        "xor16" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            encode_alu16_2op(0x6c01, parse_gpr(dst_tok)?, parse_gpr(lhs_tok)?)
        }
        "nor16" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            encode_alu16_2op(0x6c02, parse_gpr(dst_tok)?, parse_gpr(lhs_tok)?)
        }
        "andn16" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            encode_alu16_2op(0x6801, parse_gpr(dst_tok)?, parse_gpr(lhs_tok)?)
        }
        "mult16" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            encode_alu16_2op(0x7c00, parse_gpr(dst_tok)?, parse_gpr(lhs_tok)?)
        }
        "lsl16" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            encode_alu16_2op(0x7000, parse_gpr(dst_tok)?, parse_gpr(lhs_tok)?)
        }
        "lsr16" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            encode_alu16_2op(0x7001, parse_gpr(dst_tok)?, parse_gpr(lhs_tok)?)
        }
        "asr16" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            encode_alu16_2op(0x7002, parse_gpr(dst_tok)?, parse_gpr(lhs_tok)?)
        }
        "rotl16" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            encode_alu16_2op(0x7003, parse_gpr(dst_tok)?, parse_gpr(lhs_tok)?)
        }

        // 3-op 32-bit ALU
        "addu32" => {
            let (dst_tok, lhs_tok, rhs_tok) = expect_3(ops, &mnem)?;
            Ok(encode_alu32_3op(
                0xc400_0020,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_gpr(rhs_tok)?,
            ))
        }
        "subu32" => {
            let (dst_tok, lhs_tok, rhs_tok) = expect_3(ops, &mnem)?;
            Ok(encode_alu32_3op(
                0xc400_0080,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_gpr(rhs_tok)?,
            ))
        }
        "addc32" => {
            let (dst_tok, lhs_tok, rhs_tok) = expect_3(ops, &mnem)?;
            Ok(encode_alu32_3op(
                0xc400_0040,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_gpr(rhs_tok)?,
            ))
        }
        "subc32" => {
            let (dst_tok, lhs_tok, rhs_tok) = expect_3(ops, &mnem)?;
            Ok(encode_alu32_3op(
                0xc400_0100,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_gpr(rhs_tok)?,
            ))
        }
        "and32" => {
            let (dst_tok, lhs_tok, rhs_tok) = expect_3(ops, &mnem)?;
            Ok(encode_alu32_3op(
                0xc400_2020,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_gpr(rhs_tok)?,
            ))
        }
        "or32" => {
            let (dst_tok, lhs_tok, rhs_tok) = expect_3(ops, &mnem)?;
            Ok(encode_alu32_3op(
                0xc400_2420,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_gpr(rhs_tok)?,
            ))
        }
        "xor32" => {
            let (dst_tok, lhs_tok, rhs_tok) = expect_3(ops, &mnem)?;
            Ok(encode_alu32_3op(
                0xc400_2440,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_gpr(rhs_tok)?,
            ))
        }
        "nor32" => {
            let (dst_tok, lhs_tok, rhs_tok) = expect_3(ops, &mnem)?;
            Ok(encode_alu32_3op(
                0xc400_2480,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_gpr(rhs_tok)?,
            ))
        }
        "andn32" => {
            let (dst_tok, lhs_tok, rhs_tok) = expect_3(ops, &mnem)?;
            Ok(encode_alu32_3op(
                0xc400_2040,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_gpr(rhs_tok)?,
            ))
        }
        "lsl32" => {
            let (dst_tok, lhs_tok, rhs_tok) = expect_3(ops, &mnem)?;
            Ok(encode_alu32_3op(
                0xc400_4020,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_gpr(rhs_tok)?,
            ))
        }
        "lsr32" => {
            let (dst_tok, lhs_tok, rhs_tok) = expect_3(ops, &mnem)?;
            Ok(encode_alu32_3op(
                0xc400_4040,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_gpr(rhs_tok)?,
            ))
        }
        "asr32" => {
            let (dst_tok, lhs_tok, rhs_tok) = expect_3(ops, &mnem)?;
            Ok(encode_alu32_3op(
                0xc400_4080,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_gpr(rhs_tok)?,
            ))
        }
        "rotl32" => {
            let (dst_tok, lhs_tok, rhs_tok) = expect_3(ops, &mnem)?;
            Ok(encode_alu32_3op(
                0xc400_4100,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_gpr(rhs_tok)?,
            ))
        }
        "mult32" => {
            let (dst_tok, lhs_tok, rhs_tok) = expect_3(ops, &mnem)?;
            Ok(encode_alu32_3op(
                0xc400_8420,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_gpr(rhs_tok)?,
            ))
        }
        "mul.s32" | "mul.s" => {
            let (dst_tok, lhs_tok, rhs_tok) = expect_3(ops, &mnem)?;
            Ok(encode_alu32_3op(
                0xf800_8200,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_gpr(rhs_tok)?,
            ))
        }
        "mul.u32" | "mul.u" => {
            let (dst_tok, lhs_tok, rhs_tok) = expect_3(ops, &mnem)?;
            Ok(encode_alu32_3op(
                0xf800_8000,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_gpr(rhs_tok)?,
            ))
        }
        "mula.s32" | "mula.s" => {
            let (dst_tok, lhs_tok, rhs_tok) = expect_3(ops, &mnem)?;
            Ok(encode_alu32_3op(
                0xf800_8280,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_gpr(rhs_tok)?,
            ))
        }
        "mula.u32" | "mula.u" => {
            let (dst_tok, lhs_tok, rhs_tok) = expect_3(ops, &mnem)?;
            Ok(encode_alu32_3op(
                0xf800_8080,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_gpr(rhs_tok)?,
            ))
        }
        "divs32" | "divs" => {
            let (dst_tok, lhs_tok, rhs_tok) = expect_3(ops, &mnem)?;
            Ok(encode_alu32_3op(
                0xc400_8040,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_gpr(rhs_tok)?,
            ))
        }
        "divu32" | "divu" => {
            let (dst_tok, lhs_tok, rhs_tok) = expect_3(ops, &mnem)?;
            Ok(encode_alu32_3op(
                0xc400_8020,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_gpr(rhs_tok)?,
            ))
        }
        "ixh32" | "ixh" => {
            let (dst_tok, lhs_tok, rhs_tok) = expect_3(ops, &mnem)?;
            Ok(encode_alu32_3op(
                0xc400_0820,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_gpr(rhs_tok)?,
            ))
        }
        "ixw32" | "ixw" => {
            let (dst_tok, lhs_tok, rhs_tok) = expect_3(ops, &mnem)?;
            Ok(encode_alu32_3op(
                0xc400_0840,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_gpr(rhs_tok)?,
            ))
        }
        "ixd32" | "ixd" => {
            let (dst_tok, lhs_tok, rhs_tok) = expect_3(ops, &mnem)?;
            Ok(encode_alu32_3op(
                0xc400_0880,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_gpr(rhs_tok)?,
            ))
        }

        // Unsuffixed ALU/shift (auto-select 16-bit vs 32-bit)
        "addu" => match ops {
            [dst_tok, lhs_tok] => {
                let rz = parse_gpr(dst_tok)?;
                let rx = parse_gpr(lhs_tok)?;
                if rz < 16 && rx < 16 {
                    encode_alu16_2op(0x6000, rz, rx)
                } else {
                    Ok(encode_alu32_3op(0xc400_0020, rz, rz, rx))
                }
            }
            [dst_tok, lhs_tok, rhs_tok] => {
                let rz = parse_gpr(dst_tok)?;
                let rx = parse_gpr(lhs_tok)?;
                let ry = parse_gpr(rhs_tok)?;
                if rz < 8 && rx < 8 && ry < 8 {
                    Ok(emit16(
                        0x5800 | (u16::from(rx) << 8) | (u16::from(rz) << 5) | (u16::from(ry) << 2),
                    ))
                } else if rz == rx && rz < 16 && ry < 16 {
                    encode_alu16_2op(0x6000, rz, ry)
                } else {
                    Ok(encode_alu32_3op(0xc400_0020, rz, rx, ry))
                }
            }
            _ => Err(Error::new(
                ErrorKind::InvalidSyntax,
                "addu expects 2 or 3 operands",
            )),
        },
        "subu" => match ops {
            [dst_tok, lhs_tok] => {
                let rz = parse_gpr(dst_tok)?;
                let rx = parse_gpr(lhs_tok)?;
                if rz < 16 && rx < 16 {
                    encode_alu16_2op(0x6002, rz, rx)
                } else {
                    Ok(encode_alu32_3op(0xc400_0080, rz, rz, rx))
                }
            }
            [dst_tok, lhs_tok, rhs_tok] => {
                let rz = parse_gpr(dst_tok)?;
                let rx = parse_gpr(lhs_tok)?;
                let ry = parse_gpr(rhs_tok)?;
                if rz < 8 && rx < 8 && ry < 8 {
                    Ok(emit16(
                        0x5801 | (u16::from(rx) << 8) | (u16::from(rz) << 5) | (u16::from(ry) << 2),
                    ))
                } else if rz == rx && rz < 16 && ry < 16 {
                    encode_alu16_2op(0x6002, rz, ry)
                } else {
                    Ok(encode_alu32_3op(0xc400_0080, rz, rx, ry))
                }
            }
            _ => Err(Error::new(
                ErrorKind::InvalidSyntax,
                "subu expects 2 or 3 operands",
            )),
        },
        "addc" | "subc" | "and" | "or" | "xor" | "nor" | "andn" | "mult" | "lsl" | "lsr"
        | "asr" | "rotl" => {
            let (op16, op32) = match mnem.as_str() {
                "addc" => (0x6001_u16, 0xc400_0040_u32),
                "subc" => (0x6003, 0xc400_0100),
                "and" => (0x6800, 0xc400_2020),
                "or" => (0x6c00, 0xc400_2420),
                "xor" => (0x6c01, 0xc400_2440),
                "nor" => (0x6c02, 0xc400_2480),
                "andn" => (0x6801, 0xc400_2040),
                "mult" => (0x7c00, 0xc400_8420),
                "lsl" => (0x7000, 0xc400_4020),
                "lsr" => (0x7001, 0xc400_4040),
                "asr" => (0x7002, 0xc400_4080),
                _ => (0x7003, 0xc400_4100),
            };
            match ops {
                [dst_tok, lhs_tok] => {
                    let rz = parse_gpr(dst_tok)?;
                    let rx = parse_gpr(lhs_tok)?;
                    if rz < 16 && rx < 16 {
                        encode_alu16_2op(op16, rz, rx)
                    } else {
                        Ok(encode_alu32_3op(op32, rz, rz, rx))
                    }
                }
                [dst_tok, lhs_tok, rhs_tok] => {
                    let rz = parse_gpr(dst_tok)?;
                    let rx = parse_gpr(lhs_tok)?;
                    let ry = parse_gpr(rhs_tok)?;
                    if rz == rx && rz < 16 && ry < 16 {
                        encode_alu16_2op(op16, rz, ry)
                    } else {
                        Ok(encode_alu32_3op(op32, rz, rx, ry))
                    }
                }
                _ => Err(Error::new(
                    ErrorKind::InvalidSyntax,
                    format!("{mnem} expects 2 or 3 operands"),
                )),
            }
        }

        // Immediate ALU / shifts / bits
        "addi16" => match ops {
            [dst_tok, imm_tok] => {
                let rz = parse_gpr(dst_tok)?;
                let imm = parse_imm(imm_tok)?;
                if rz == 14 {
                    let val16 = check_imm_u16(imm, 0, 508, 4, 0)?;
                    Ok(emit16(0x1400 | ((val16 >> 5) << 8) | (val16 & 0x1f)))
                } else {
                    let dst = ensure_low8(rz)?;
                    let val16 = check_imm_u16(imm, 1, 256, 1, 1)?;
                    Ok(emit16(0x2000 | (dst << 8) | val16))
                }
            }
            [dst_tok, lhs_tok, imm_tok] => {
                let rz = parse_gpr(dst_tok)?;
                let rx = parse_gpr(lhs_tok)?;
                let imm = parse_imm(imm_tok)?;
                if rz == 14 && rx == 14 {
                    let val16 = check_imm_u16(imm, 0, 508, 4, 0)?;
                    Ok(emit16(0x1400 | ((val16 >> 5) << 8) | (val16 & 0x1f)))
                } else if rx == 14 && rz < 8 {
                    let dst = u16::from(rz);
                    let val16 = check_imm_u16(imm, 0, 1020, 4, 0)?;
                    Ok(emit16(
                        0x1800 | ((val16 >> 5) << 8) | (dst << 5) | (val16 & 0x1f),
                    ))
                } else {
                    let dst = ensure_low8(rz)?;
                    let base_reg = ensure_low8(rx)?;
                    let val16 = check_imm_u16(imm, 1, 8, 1, 1)?;
                    Ok(emit16(0x5802 | (base_reg << 8) | (dst << 5) | (val16 << 2)))
                }
            }
            _ => Err(Error::new(
                ErrorKind::InvalidSyntax,
                "addi16 expects 2 or 3 operands",
            )),
        },
        "subi16" => match ops {
            [dst_tok, imm_tok] => {
                let rz = parse_gpr(dst_tok)?;
                let imm = parse_imm(imm_tok)?;
                if rz == 14 {
                    let val16 = check_imm_u16(imm, 0, 508, 4, 0)?;
                    Ok(emit16(0x1420 | ((val16 >> 5) << 8) | (val16 & 0x1f)))
                } else {
                    let dst = ensure_low8(rz)?;
                    let val16 = check_imm_u16(imm, 1, 256, 1, 1)?;
                    Ok(emit16(0x2800 | (dst << 8) | val16))
                }
            }
            [dst_tok, lhs_tok, imm_tok] => {
                let rz = parse_gpr(dst_tok)?;
                let rx = parse_gpr(lhs_tok)?;
                let imm = parse_imm(imm_tok)?;
                if rz == 14 && rx == 14 {
                    let val16 = check_imm_u16(imm, 0, 508, 4, 0)?;
                    Ok(emit16(0x1420 | ((val16 >> 5) << 8) | (val16 & 0x1f)))
                } else {
                    let dst = ensure_low8(rz)?;
                    let base_reg = ensure_low8(rx)?;
                    let val16 = check_imm_u16(imm, 1, 8, 1, 1)?;
                    Ok(emit16(0x5803 | (base_reg << 8) | (dst << 5) | (val16 << 2)))
                }
            }
            _ => Err(Error::new(
                ErrorKind::InvalidSyntax,
                "subi16 expects 2 or 3 operands",
            )),
        },
        "addi32" => {
            let (dst_tok, lhs_tok, imm_tok) = expect_3(ops, &mnem)?;
            encode_imm32_12(
                0xe400_0000,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_imm(imm_tok)?,
                1,
                4096,
                1,
            )
        }
        "subi32" => {
            let (dst_tok, lhs_tok, imm_tok) = expect_3(ops, &mnem)?;
            encode_imm32_12(
                0xe400_1000,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_imm(imm_tok)?,
                1,
                4096,
                1,
            )
        }
        "addi" => match ops {
            [dst_tok, imm_tok] => {
                let rz = parse_gpr(dst_tok)?;
                let imm = parse_imm(imm_tok)?;
                if rz == 14 && (4..=508).contains(&imm) && imm % 4 == 0 {
                    let val16 = check_imm_u16(imm, 4, 508, 4, 0)?;
                    Ok(emit16(0x1400 | ((val16 >> 5) << 8) | (val16 & 0x1f)))
                } else if rz < 8 && (1..=256).contains(&imm) {
                    let val16 = check_imm_u16(imm, 1, 256, 1, 1)?;
                    Ok(emit16(0x2000 | (u16::from(rz) << 8) | val16))
                } else {
                    encode_imm32_12(0xe400_0000, rz, rz, imm, 1, 4096, 1)
                }
            }
            [dst_tok, lhs_tok, imm_tok] => {
                let rz = parse_gpr(dst_tok)?;
                let rx = parse_gpr(lhs_tok)?;
                let imm = parse_imm(imm_tok)?;
                if rz == 14 && rx == 14 && (4..=508).contains(&imm) && imm % 4 == 0 {
                    let val16 = check_imm_u16(imm, 4, 508, 4, 0)?;
                    Ok(emit16(0x1400 | ((val16 >> 5) << 8) | (val16 & 0x1f)))
                } else if rx == 14 && rz < 8 && (0..=1020).contains(&imm) && imm % 4 == 0 {
                    let val16 = check_imm_u16(imm, 0, 1020, 4, 0)?;
                    Ok(emit16(
                        0x1800 | ((val16 >> 5) << 8) | (u16::from(rz) << 5) | (val16 & 0x1f),
                    ))
                } else if rz == rx && rz < 8 && (1..=256).contains(&imm) {
                    let val16 = check_imm_u16(imm, 1, 256, 1, 1)?;
                    Ok(emit16(0x2000 | (u16::from(rz) << 8) | val16))
                } else if rz < 8 && rx < 8 && (1..=8).contains(&imm) {
                    let val16 = check_imm_u16(imm, 1, 8, 1, 1)?;
                    Ok(emit16(
                        0x5802 | (u16::from(rx) << 8) | (u16::from(rz) << 5) | (val16 << 2),
                    ))
                } else {
                    encode_imm32_12(0xe400_0000, rz, rx, imm, 1, 4096, 1)
                }
            }
            _ => Err(Error::new(
                ErrorKind::InvalidSyntax,
                "addi expects 2 or 3 operands",
            )),
        },
        "subi" => match ops {
            [dst_tok, imm_tok] => {
                let rz = parse_gpr(dst_tok)?;
                let imm = parse_imm(imm_tok)?;
                if rz == 14 && (4..=508).contains(&imm) && imm % 4 == 0 {
                    let val16 = check_imm_u16(imm, 4, 508, 4, 0)?;
                    Ok(emit16(0x1420 | ((val16 >> 5) << 8) | (val16 & 0x1f)))
                } else if rz < 8 && (1..=256).contains(&imm) {
                    let val16 = check_imm_u16(imm, 1, 256, 1, 1)?;
                    Ok(emit16(0x2800 | (u16::from(rz) << 8) | val16))
                } else {
                    encode_imm32_12(0xe400_1000, rz, rz, imm, 1, 4096, 1)
                }
            }
            [dst_tok, lhs_tok, imm_tok] => {
                let rz = parse_gpr(dst_tok)?;
                let rx = parse_gpr(lhs_tok)?;
                let imm = parse_imm(imm_tok)?;
                if rz == 14 && rx == 14 && (4..=508).contains(&imm) && imm % 4 == 0 {
                    let val16 = check_imm_u16(imm, 4, 508, 4, 0)?;
                    Ok(emit16(0x1420 | ((val16 >> 5) << 8) | (val16 & 0x1f)))
                } else if rz == rx && rz < 8 && (1..=256).contains(&imm) {
                    let val16 = check_imm_u16(imm, 1, 256, 1, 1)?;
                    Ok(emit16(0x2800 | (u16::from(rz) << 8) | val16))
                } else if rz < 8 && rx < 8 && (1..=8).contains(&imm) {
                    let val16 = check_imm_u16(imm, 1, 8, 1, 1)?;
                    Ok(emit16(
                        0x5803 | (u16::from(rx) << 8) | (u16::from(rz) << 5) | (val16 << 2),
                    ))
                } else {
                    encode_imm32_12(0xe400_1000, rz, rx, imm, 1, 4096, 1)
                }
            }
            _ => Err(Error::new(
                ErrorKind::InvalidSyntax,
                "subi expects 2 or 3 operands",
            )),
        },
        "andi32" | "andi" => {
            let (dst_tok, lhs_tok, imm_tok) = expect_3(ops, &mnem)?;
            encode_imm32_12(
                0xe400_2000,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_imm(imm_tok)?,
                0,
                4095,
                0,
            )
        }
        "andni32" | "andni" => {
            let (dst_tok, lhs_tok, imm_tok) = expect_3(ops, &mnem)?;
            encode_imm32_12(
                0xe400_3000,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_imm(imm_tok)?,
                0,
                4095,
                0,
            )
        }
        "ori32" | "ori" => {
            let (dst_tok, lhs_tok, imm_tok) = expect_3(ops, &mnem)?;
            let uimm = check_imm_unsigned(parse_imm(imm_tok)?, 0, 65535, 1, 0)?;
            Ok(emit32(
                0xec00_0000
                    | (u32::from(parse_gpr(dst_tok)?) << 21)
                    | (u32::from(parse_gpr(lhs_tok)?) << 16)
                    | uimm,
            ))
        }
        "xori32" | "xori" => {
            let (dst_tok, lhs_tok, imm_tok) = expect_3(ops, &mnem)?;
            encode_imm32_12(
                0xe400_4000,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_imm(imm_tok)?,
                0,
                4095,
                0,
            )
        }

        // Shift immediates
        "lsli16" | "lsri16" | "asri16" => {
            let op_base = match mnem.as_str() {
                "lsli16" => 0x4000_u16,
                "lsri16" => 0x4800,
                _ => 0x5000,
            };
            let (dst_tok, lhs_tok, imm_tok) = expect_3(ops, &mnem)?;
            let dst = ensure_low8(parse_gpr(dst_tok)?)?;
            let base_reg = ensure_low8(parse_gpr(lhs_tok)?)?;
            let val16 = check_imm_u16(parse_imm(imm_tok)?, 0, 31, 1, 0)?;
            Ok(emit16(op_base | (base_reg << 8) | (dst << 5) | val16))
        }
        "lsli32" => {
            let (dst_tok, lhs_tok, imm_tok) = expect_3(ops, &mnem)?;
            encode_shift32_imm(
                0xc400_4820,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_imm(imm_tok)?,
            )
        }
        "lsri32" => {
            let (dst_tok, lhs_tok, imm_tok) = expect_3(ops, &mnem)?;
            encode_shift32_imm(
                0xc400_4840,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_imm(imm_tok)?,
            )
        }
        "asri32" => {
            let (dst_tok, lhs_tok, imm_tok) = expect_3(ops, &mnem)?;
            encode_shift32_imm(
                0xc400_4880,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_imm(imm_tok)?,
            )
        }
        "rotli32" | "rotli" => {
            let (rz, rx, imm) = match ops {
                [dst_tok, imm_tok] => {
                    let r = parse_gpr(dst_tok)?;
                    (r, r, parse_imm(imm_tok)?)
                }
                [dst_tok, lhs_tok, imm_tok] => (
                    parse_gpr(dst_tok)?,
                    parse_gpr(lhs_tok)?,
                    parse_imm(imm_tok)?,
                ),
                _ => {
                    return Err(Error::new(
                        ErrorKind::InvalidSyntax,
                        "rotli expects 2 or 3 operands",
                    ));
                }
            };
            encode_shift32_imm(0xc400_4900, rz, rx, imm)
        }
        "lsli" | "lsri" | "asri" => {
            let (op16, op32) = match mnem.as_str() {
                "lsli" => (0x4000_u16, 0xc400_4820_u32),
                "lsri" => (0x4800, 0xc400_4840),
                _ => (0x5000, 0xc400_4880),
            };
            let (rz, rx, imm) = match ops {
                [dst_tok, imm_tok] => {
                    let r = parse_gpr(dst_tok)?;
                    (r, r, parse_imm(imm_tok)?)
                }
                [dst_tok, lhs_tok, imm_tok] => (
                    parse_gpr(dst_tok)?,
                    parse_gpr(lhs_tok)?,
                    parse_imm(imm_tok)?,
                ),
                _ => {
                    return Err(Error::new(
                        ErrorKind::InvalidSyntax,
                        format!("{mnem} expects 2 or 3 operands"),
                    ));
                }
            };
            if rz < 8 && rx < 8 {
                let val16 = check_imm_u16(imm, 0, 31, 1, 0)?;
                Ok(emit16(
                    op16 | (u16::from(rx) << 8) | (u16::from(rz) << 5) | val16,
                ))
            } else {
                encode_shift32_imm(op32, rz, rx, imm)
            }
        }

        // Bit ops
        "bseti16" => {
            let (lhs_tok, imm_tok) = expect_2(ops, &mnem)?;
            let base_reg = ensure_low8(parse_gpr(lhs_tok)?)?;
            let val16 = check_imm_u16(parse_imm(imm_tok)?, 0, 31, 1, 0)?;
            Ok(emit16(0x38a0 | (base_reg << 8) | val16))
        }
        "bclri16" => {
            let (lhs_tok, imm_tok) = expect_2(ops, &mnem)?;
            let base_reg = ensure_low8(parse_gpr(lhs_tok)?)?;
            let val16 = check_imm_u16(parse_imm(imm_tok)?, 0, 31, 1, 0)?;
            Ok(emit16(0x3880 | (base_reg << 8) | val16))
        }
        "btsti16" => {
            let (lhs_tok, imm_tok) = expect_2(ops, &mnem)?;
            let base_reg = ensure_low8(parse_gpr(lhs_tok)?)?;
            let val16 = check_imm_u16(parse_imm(imm_tok)?, 0, 31, 1, 0)?;
            Ok(emit16(0x38c0 | (base_reg << 8) | val16))
        }
        "cmpnei16" => {
            let (lhs_tok, imm_tok) = expect_2(ops, &mnem)?;
            let base_reg = ensure_low8(parse_gpr(lhs_tok)?)?;
            let val16 = check_imm_u16(parse_imm(imm_tok)?, 0, 31, 1, 0)?;
            Ok(emit16(0x3840 | (base_reg << 8) | val16))
        }
        "movi16" => {
            let (lhs_tok, imm_tok) = expect_2(ops, &mnem)?;
            let base_reg = ensure_low8(parse_gpr(lhs_tok)?)?;
            let val16 = check_imm_u16(parse_imm(imm_tok)?, 0, 255, 1, 0)?;
            Ok(emit16(0x3000 | (base_reg << 8) | val16))
        }
        "bseti32" => {
            let (dst_tok, lhs_tok, imm_tok) = expect_3(ops, &mnem)?;
            encode_shift32_imm(
                0xc400_2840,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_imm(imm_tok)?,
            )
        }
        "bclri32" => {
            let (dst_tok, lhs_tok, imm_tok) = expect_3(ops, &mnem)?;
            encode_shift32_imm(
                0xc400_2820,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_imm(imm_tok)?,
            )
        }
        "bseti" => match ops {
            [lhs_tok, imm_tok] => {
                let rx = parse_gpr(lhs_tok)?;
                let imm = parse_imm(imm_tok)?;
                if rx < 8 {
                    let val16 = check_imm_u16(imm, 0, 31, 1, 0)?;
                    Ok(emit16(0x38a0 | (u16::from(rx) << 8) | val16))
                } else {
                    encode_shift32_imm(0xc400_2840, rx, rx, imm)
                }
            }
            [dst_tok, lhs_tok, imm_tok] => {
                let rz = parse_gpr(dst_tok)?;
                let rx = parse_gpr(lhs_tok)?;
                let imm = parse_imm(imm_tok)?;
                if rz == rx && rz < 8 {
                    let val16 = check_imm_u16(imm, 0, 31, 1, 0)?;
                    Ok(emit16(0x38a0 | (u16::from(rz) << 8) | val16))
                } else {
                    encode_shift32_imm(0xc400_2840, rz, rx, imm)
                }
            }
            _ => Err(Error::new(
                ErrorKind::InvalidSyntax,
                "bseti expects 2 or 3 operands",
            )),
        },
        "bclri" => match ops {
            [lhs_tok, imm_tok] => {
                let rx = parse_gpr(lhs_tok)?;
                let imm = parse_imm(imm_tok)?;
                if rx < 8 {
                    let val16 = check_imm_u16(imm, 0, 31, 1, 0)?;
                    Ok(emit16(0x3880 | (u16::from(rx) << 8) | val16))
                } else {
                    encode_shift32_imm(0xc400_2820, rx, rx, imm)
                }
            }
            [dst_tok, lhs_tok, imm_tok] => {
                let rz = parse_gpr(dst_tok)?;
                let rx = parse_gpr(lhs_tok)?;
                let imm = parse_imm(imm_tok)?;
                if rz == rx && rz < 8 {
                    let val16 = check_imm_u16(imm, 0, 31, 1, 0)?;
                    Ok(emit16(0x3880 | (u16::from(rz) << 8) | val16))
                } else {
                    encode_shift32_imm(0xc400_2820, rz, rx, imm)
                }
            }
            _ => Err(Error::new(
                ErrorKind::InvalidSyntax,
                "bclri expects 2 or 3 operands",
            )),
        },
        "btsti32" => {
            let (lhs_tok, imm_tok) = expect_2(ops, &mnem)?;
            let rx = parse_gpr(lhs_tok)?;
            let uimm = check_imm_unsigned(parse_imm(imm_tok)?, 0, 31, 1, 0)?;
            Ok(emit32(0xc400_2880 | (uimm << 21) | (u32::from(rx) << 16)))
        }
        "btsti" => {
            let (lhs_tok, imm_tok) = expect_2(ops, &mnem)?;
            let rx = parse_gpr(lhs_tok)?;
            let imm = parse_imm(imm_tok)?;
            let uimm = check_imm_u16(imm, 0, 31, 1, 0)?;
            if profile == Profile::FullCk860f && rx < 8 {
                Ok(emit16(0x38c0 | (u16::from(rx) << 8) | uimm))
            } else {
                Ok(emit32(
                    0xc400_2880 | (u32::from(uimm) << 21) | (u32::from(rx) << 16),
                ))
            }
        }
        "cmpnei32" => {
            let (lhs_tok, imm_tok) = expect_2(ops, &mnem)?;
            let rx = parse_gpr(lhs_tok)?;
            let uimm = check_imm_unsigned(parse_imm(imm_tok)?, 0, 65535, 1, 0)?;
            Ok(emit32(0xeb40_0000 | (u32::from(rx) << 16) | uimm))
        }
        "cmpnei" => {
            let (lhs_tok, imm_tok) = expect_2(ops, &mnem)?;
            let rx = parse_gpr(lhs_tok)?;
            let imm = parse_imm(imm_tok)?;
            if rx < 8 && (0..=31).contains(&imm) {
                let val16 = check_imm_u16(imm, 0, 31, 1, 0)?;
                Ok(emit16(0x3840 | (u16::from(rx) << 8) | val16))
            } else {
                let uimm = check_imm_unsigned(imm, 0, 65535, 1, 0)?;
                Ok(emit32(0xeb40_0000 | (u32::from(rx) << 16) | uimm))
            }
        }
        "movi32" => {
            let (dst_tok, imm_tok) = expect_2(ops, &mnem)?;
            let rz = parse_gpr(dst_tok)?;
            let uimm = check_imm_unsigned(parse_imm(imm_tok)?, 0, 65535, 1, 0)?;
            Ok(emit32(0xea00_0000 | (u32::from(rz) << 16) | uimm))
        }
        "movi" => {
            let (dst_tok, imm_tok) = expect_2(ops, &mnem)?;
            let rz = parse_gpr(dst_tok)?;
            let imm = parse_imm(imm_tok)?;
            if rz < 8 && (0..=255).contains(&imm) {
                let val16 = check_imm_u16(imm, 0, 255, 1, 0)?;
                Ok(emit16(0x3000 | (u16::from(rz) << 8) | val16))
            } else {
                let uimm = check_imm_unsigned(imm, 0, 65535, 1, 0)?;
                Ok(emit32(0xea00_0000 | (u32::from(rz) << 16) | uimm))
            }
        }
        "movih32" | "movih" => {
            let (dst_tok, imm_tok) = expect_2(ops, &mnem)?;
            let rz = parse_gpr(dst_tok)?;
            let imm = parse_imm(imm_tok)?;
            let uimm = if (0..=65535).contains(&imm) {
                check_imm_unsigned(imm, 0, 65535, 1, 0)?
            } else if (0..=0xffff_ffff).contains(&imm) && imm.trailing_zeros() >= 16 {
                check_imm_unsigned(imm >> 16, 0, 65535, 1, 0)?
            } else {
                return Err(Error::new(
                    ErrorKind::OutOfRange,
                    format!("immediate {imm} out of range for movih"),
                ));
            };
            Ok(emit32(0xea20_0000 | (u32::from(rz) << 16) | uimm))
        }
        "decgt" => {
            let (dst_tok, lhs_tok, imm_tok) = expect_3(ops, &mnem)?;
            encode_shift32_imm(
                0xc400_1020,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_imm(imm_tok)?,
            )
        }
        "declt" => {
            let (dst_tok, lhs_tok, imm_tok) = expect_3(ops, &mnem)?;
            encode_shift32_imm(
                0xc400_1040,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_imm(imm_tok)?,
            )
        }
        "decne" => {
            let (dst_tok, lhs_tok, imm_tok) = expect_3(ops, &mnem)?;
            encode_shift32_imm(
                0xc400_1080,
                parse_gpr(dst_tok)?,
                parse_gpr(lhs_tok)?,
                parse_imm(imm_tok)?,
            )
        }
        "zext32" | "zext" => {
            let (dst_tok, lhs_tok, msb_tok, lsb_tok) = expect_4(ops, &mnem)?;
            let rz = parse_gpr(dst_tok)?;
            let rx = parse_gpr(lhs_tok)?;
            let msb = check_imm_unsigned(parse_imm(msb_tok)?, 0, 31, 1, 0)?;
            let lsb = check_imm_unsigned(parse_imm(lsb_tok)?, 0, 31, 1, 0)?;
            if msb < lsb {
                return Err(Error::new(ErrorKind::OutOfRange, "zext msb < lsb"));
            }
            Ok(emit32(
                0xc400_5400 | (lsb << 21) | (u32::from(rx) << 16) | (msb << 5) | u32::from(rz),
            ))
        }
        "sext32" | "sext" => {
            let (dst_tok, lhs_tok, msb_tok, lsb_tok) = expect_4(ops, &mnem)?;
            let rz = parse_gpr(dst_tok)?;
            let rx = parse_gpr(lhs_tok)?;
            let msb = check_imm_unsigned(parse_imm(msb_tok)?, 0, 31, 1, 0)?;
            let lsb = check_imm_unsigned(parse_imm(lsb_tok)?, 0, 31, 1, 0)?;
            if msb < lsb {
                return Err(Error::new(ErrorKind::OutOfRange, "sext msb < lsb"));
            }
            Ok(emit32(
                0xc400_5800 | (lsb << 21) | (u32::from(rx) << 16) | (msb << 5) | u32::from(rz),
            ))
        }
        "ins32" | "ins" => {
            let (dst_tok, lhs_tok, msb_tok, lsb_tok) = expect_4(ops, &mnem)?;
            let rz = parse_gpr(dst_tok)?;
            let rx = parse_gpr(lhs_tok)?;
            let msb = check_imm_unsigned(parse_imm(msb_tok)?, 0, 31, 1, 0)?;
            let lsb = check_imm_unsigned(parse_imm(lsb_tok)?, 0, 31, 1, 0)?;
            if msb < lsb {
                return Err(Error::new(ErrorKind::OutOfRange, "ins msb < lsb"));
            }
            let width_m1 = msb - lsb;
            Ok(emit32(
                0xc400_5c00 | (u32::from(rz) << 21) | (u32::from(rx) << 16) | (width_m1 << 5) | lsb,
            ))
        }

        // Control registers
        "mfcr32" | "mfcr" => {
            let (dst_tok, cr_tok) = expect_2(ops, &mnem)?;
            let rz = parse_gpr(dst_tok)?;
            let cr = parse_cr(cr_tok)?;
            Ok(emit32(0xc000_6020 | (u32::from(cr) << 16) | u32::from(rz)))
        }
        "mtcr32" | "mtcr" => {
            let (lhs_tok, cr_tok) = expect_2(ops, &mnem)?;
            let rx = parse_gpr(lhs_tok)?;
            let cr = parse_cr(cr_tok)?;
            Ok(emit32(0xc000_6420 | (u32::from(rx) << 16) | u32::from(cr)))
        }

        // Loads / stores (displacement)
        "ld16.b" => {
            let (dst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let (rx, disp) = parse_mem_disp(mem_tok)?;
            encode_ldst16_disp(0x8000, parse_gpr(dst_tok)?, rx, disp, 1, 31)
        }
        "ld16.h" => {
            let (dst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let (rx, disp) = parse_mem_disp(mem_tok)?;
            encode_ldst16_disp(0x8800, parse_gpr(dst_tok)?, rx, disp, 2, 62)
        }
        "ld16.w" => {
            let (dst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let rz = parse_gpr(dst_tok)?;
            let (rx, disp) = parse_mem_disp(mem_tok)?;
            if rx == 14 {
                encode_ldst16_sp(0x9800, rz, disp)
            } else {
                encode_ldst16_disp(0x9000, rz, rx, disp, 4, 124)
            }
        }
        "st16.b" => {
            let (dst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let (rx, disp) = parse_mem_disp(mem_tok)?;
            encode_ldst16_disp(0xa000, parse_gpr(dst_tok)?, rx, disp, 1, 31)
        }
        "st16.h" => {
            let (dst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let (rx, disp) = parse_mem_disp(mem_tok)?;
            encode_ldst16_disp(0xa800, parse_gpr(dst_tok)?, rx, disp, 2, 62)
        }
        "st16.w" => {
            let (dst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let rz = parse_gpr(dst_tok)?;
            let (rx, disp) = parse_mem_disp(mem_tok)?;
            if rx == 14 {
                encode_ldst16_sp(0xb800, rz, disp)
            } else {
                encode_ldst16_disp(0xb000, rz, rx, disp, 4, 124)
            }
        }
        "ld32.b" => {
            let (dst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let (rx, disp) = parse_mem_disp(mem_tok)?;
            encode_ldst32_disp(0xd800_0000, parse_gpr(dst_tok)?, rx, disp, 1, 4095)
        }
        "ld32.h" => {
            let (dst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let (rx, disp) = parse_mem_disp(mem_tok)?;
            encode_ldst32_disp(0xd800_1000, parse_gpr(dst_tok)?, rx, disp, 2, 8190)
        }
        "ld32.w" => {
            let (dst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let (rx, disp) = parse_mem_disp(mem_tok)?;
            encode_ldst32_disp(0xd800_2000, parse_gpr(dst_tok)?, rx, disp, 4, 16380)
        }
        "ld32.d" | "ld.d" => {
            let (dst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let (rx, disp) = parse_mem_disp(mem_tok)?;
            encode_ldst32_disp(0xd800_3000, parse_gpr(dst_tok)?, rx, disp, 4, 16380)
        }
        "ld32.bs" | "ld.bs" => {
            let (dst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let (rx, disp) = parse_mem_disp(mem_tok)?;
            encode_ldst32_disp(0xd800_4000, parse_gpr(dst_tok)?, rx, disp, 1, 4095)
        }
        "ld32.hs" | "ld.hs" => {
            let (dst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let (rx, disp) = parse_mem_disp(mem_tok)?;
            encode_ldst32_disp(0xd800_5000, parse_gpr(dst_tok)?, rx, disp, 2, 8190)
        }
        "st32.b" => {
            let (dst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let (rx, disp) = parse_mem_disp(mem_tok)?;
            encode_ldst32_disp(0xdc00_0000, parse_gpr(dst_tok)?, rx, disp, 1, 4095)
        }
        "st32.h" => {
            let (dst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let (rx, disp) = parse_mem_disp(mem_tok)?;
            encode_ldst32_disp(0xdc00_1000, parse_gpr(dst_tok)?, rx, disp, 2, 8190)
        }
        "st32.w" => {
            let (dst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let (rx, disp) = parse_mem_disp(mem_tok)?;
            encode_ldst32_disp(0xdc00_2000, parse_gpr(dst_tok)?, rx, disp, 4, 16380)
        }
        "st32.d" | "st.d" => {
            let (dst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let (rx, disp) = parse_mem_disp(mem_tok)?;
            encode_ldst32_disp(0xdc00_3000, parse_gpr(dst_tok)?, rx, disp, 4, 16380)
        }
        "ldex32.w" | "ldex.w" => {
            let (dst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let (rx, disp) = parse_mem_disp(mem_tok)?;
            encode_ldst32_disp(0xd800_7000, parse_gpr(dst_tok)?, rx, disp, 4, 16380)
        }
        "stex32.w" | "stex.w" => {
            let (dst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let (rx, disp) = parse_mem_disp(mem_tok)?;
            encode_ldst32_disp(0xdc00_7000, parse_gpr(dst_tok)?, rx, disp, 4, 16380)
        }
        "ld.b" | "st.b" => {
            let (op16, op32) = if mnem == "ld.b" {
                (0x8000_u16, 0xd800_0000_u32)
            } else {
                (0xa000, 0xdc00_0000)
            };
            let (dst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let rz = parse_gpr(dst_tok)?;
            let (rx, disp) = parse_mem_disp(mem_tok)?;
            if rz < 8 && rx < 8 && (0..=31).contains(&disp) {
                encode_ldst16_disp(op16, rz, rx, disp, 1, 31)
            } else {
                encode_ldst32_disp(op32, rz, rx, disp, 1, 4095)
            }
        }
        "ld.h" | "st.h" => {
            let (op16, op32) = if mnem == "ld.h" {
                (0x8800_u16, 0xd800_1000_u32)
            } else {
                (0xa800, 0xdc00_1000)
            };
            let (dst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let rz = parse_gpr(dst_tok)?;
            let (rx, disp) = parse_mem_disp(mem_tok)?;
            if rz < 8 && rx < 8 && (0..=62).contains(&disp) && disp % 2 == 0 {
                encode_ldst16_disp(op16, rz, rx, disp, 2, 62)
            } else {
                encode_ldst32_disp(op32, rz, rx, disp, 2, 8190)
            }
        }
        "ld.w" | "st.w" => {
            let (op_sp, op16, op32) = if mnem == "ld.w" {
                (0x9800_u16, 0x9000_u16, 0xd800_2000_u32)
            } else {
                (0xb800, 0xb000, 0xdc00_2000)
            };
            let (dst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let rz = parse_gpr(dst_tok)?;
            let (rx, disp) = parse_mem_disp(mem_tok)?;
            if rx == 14 && rz < 8 && (0..=1020).contains(&disp) && disp % 4 == 0 {
                encode_ldst16_sp(op_sp, rz, disp)
            } else if rz < 8 && rx < 8 && (0..=124).contains(&disp) && disp % 4 == 0 {
                encode_ldst16_disp(op16, rz, rx, disp, 4, 124)
            } else {
                encode_ldst32_disp(op32, rz, rx, disp, 4, 16380)
            }
        }

        // Indexed loads/stores (one-hot-shift)
        "ldr32.b" | "ldr.b" => {
            let (dst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let (rx, ry, shift) = parse_mem_indexed(mem_tok)?;
            Ok(encode_ldrstr32(
                0xd000_0000,
                parse_gpr(dst_tok)?,
                rx,
                ry,
                shift,
            ))
        }
        "ldr32.h" | "ldr.h" => {
            let (dst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let (rx, ry, shift) = parse_mem_indexed(mem_tok)?;
            Ok(encode_ldrstr32(
                0xd000_0400,
                parse_gpr(dst_tok)?,
                rx,
                ry,
                shift,
            ))
        }
        "ldr32.w" | "ldr.w" => {
            let (dst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let (rx, ry, shift) = parse_mem_indexed(mem_tok)?;
            Ok(encode_ldrstr32(
                0xd000_0800,
                parse_gpr(dst_tok)?,
                rx,
                ry,
                shift,
            ))
        }
        "ldr32.bs" | "ldr.bs" => {
            let (dst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let (rx, ry, shift) = parse_mem_indexed(mem_tok)?;
            Ok(encode_ldrstr32(
                0xd000_1000,
                parse_gpr(dst_tok)?,
                rx,
                ry,
                shift,
            ))
        }
        "ldr32.hs" | "ldr.hs" => {
            let (dst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let (rx, ry, shift) = parse_mem_indexed(mem_tok)?;
            Ok(encode_ldrstr32(
                0xd000_1400,
                parse_gpr(dst_tok)?,
                rx,
                ry,
                shift,
            ))
        }
        "str32.b" | "str.b" => {
            let (dst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let (rx, ry, shift) = parse_mem_indexed(mem_tok)?;
            Ok(encode_ldrstr32(
                0xd400_0000,
                parse_gpr(dst_tok)?,
                rx,
                ry,
                shift,
            ))
        }
        "str32.h" | "str.h" => {
            let (dst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let (rx, ry, shift) = parse_mem_indexed(mem_tok)?;
            Ok(encode_ldrstr32(
                0xd400_0400,
                parse_gpr(dst_tok)?,
                rx,
                ry,
                shift,
            ))
        }
        "str32.w" | "str.w" => {
            let (dst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let (rx, ry, shift) = parse_mem_indexed(mem_tok)?;
            Ok(encode_ldrstr32(
                0xd400_0800,
                parse_gpr(dst_tok)?,
                rx,
                ry,
                shift,
            ))
        }

        // Pseudos
        "bgeni" => {
            let (dst_tok, imm_tok) = expect_2(ops, &mnem)?;
            let rz = parse_gpr(dst_tok)?;
            let imm = parse_imm(imm_tok)?;
            if !(0..=31).contains(&imm) {
                return Err(Error::new(
                    ErrorKind::OutOfRange,
                    "bgeni bit index must be in 0..=31",
                ));
            }
            let shift = check_imm_unsigned(imm, 0, 31, 1, 0)?;
            if shift < 16 {
                Ok(emit32(
                    0xea00_0000 | (u32::from(rz) << 16) | (1_u32 << shift),
                ))
            } else {
                Ok(emit32(
                    0xea20_0000 | (u32::from(rz) << 16) | (1_u32 << (shift - 16)),
                ))
            }
        }
        "not16" => {
            let rz = parse_gpr(expect_1(ops, &mnem)?)?;
            encode_alu16_2op(0x6c02, rz, rz)
        }
        "not32" => {
            let (dst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            let rz = parse_gpr(dst_tok)?;
            let rx = parse_gpr(lhs_tok)?;
            Ok(encode_alu32_3op(0xc400_2480, rz, rx, rx))
        }
        "not" => match ops {
            [dst_tok] => {
                let rz = parse_gpr(dst_tok)?;
                if rz < 16 {
                    encode_alu16_2op(0x6c02, rz, rz)
                } else {
                    Ok(encode_alu32_3op(0xc400_2480, rz, rz, rz))
                }
            }
            [dst_tok, lhs_tok] => {
                let rz = parse_gpr(dst_tok)?;
                let rx = parse_gpr(lhs_tok)?;
                if rz == rx && rz < 16 {
                    encode_alu16_2op(0x6c02, rz, rx)
                } else {
                    Ok(encode_alu32_3op(0xc400_2480, rz, rx, rx))
                }
            }
            _ => Err(Error::new(
                ErrorKind::InvalidSyntax,
                "not expects 1 or 2 operands",
            )),
        },
        "push16" => encode_push_pop_16(0x14c0, parse_push_pop_list(ops)?),
        "pop16" => encode_push_pop_16(0x1480, parse_push_pop_list(ops)?),
        "push32" => Ok(encode_push_pop_32(0xebe0_0000, parse_push_pop_list(ops)?)),
        "pop32" => Ok(encode_push_pop_32(0xebc0_0000, parse_push_pop_list(ops)?)),
        "push" => {
            let mask = parse_push_pop_list(ops)?;
            if mask.r16_count == 0 && !mask.r28 {
                encode_push_pop_16(0x14c0, mask)
            } else {
                Ok(encode_push_pop_32(0xebe0_0000, mask))
            }
        }
        "pop" => {
            let mask = parse_push_pop_list(ops)?;
            if mask.r16_count == 0 && !mask.r28 {
                encode_push_pop_16(0x1480, mask)
            } else {
                Ok(encode_push_pop_32(0xebc0_0000, mask))
            }
        }
        "ldm32" | "ldm" => {
            let (start, base, count_m1) = parse_ldm_stm(ops)?;
            Ok(emit32(
                0xd000_1c20
                    | (u32::from(start) << 21)
                    | (u32::from(base) << 16)
                    | u32::from(count_m1),
            ))
        }
        "stm32" | "stm" => {
            let (start, base, count_m1) = parse_ldm_stm(ops)?;
            Ok(emit32(
                0xd400_1c20
                    | (u32::from(start) << 21)
                    | (u32::from(base) << 16)
                    | u32::from(count_m1),
            ))
        }
        "grs32" | "grs" => {
            let (dst_tok, label_tok) = expect_2(ops, &mnem)?;
            let rz = parse_gpr(dst_tok)?;
            let off = parse_branch_offset(label_tok)?;
            let enc = check_branch(off, -262_144, 262_142, 18)?;
            Ok(emit32(0xcc0c_0000 | (u32::from(rz) << 21) | enc))
        }

        // CK860F floating-point instructions (3-op)
        "fadds" | "fadd.32" | "faddd" | "fadd.64" | "fsubs" | "fsub.32" | "fsubd" | "fsub.64"
        | "fmuls" | "fmul.32" | "fmuld" | "fmul.64" | "fdivs" | "fdiv.32" | "fdivd" | "fdiv.64"
        | "fmacs" | "fmacd" | "fnmacs" | "fnmacd" | "fmscs" | "fmscd" | "fnmscs" | "fnmscd" => {
            let base = match mnem.as_str() {
                "fadds" | "fadd.32" => 0xf400_0000_u32,
                "faddd" | "fadd.64" => 0xf400_0800,
                "fsubs" | "fsub.32" => 0xf400_0020,
                "fsubd" | "fsub.64" => 0xf400_0820,
                "fmuls" | "fmul.32" => 0xf400_0200,
                "fmuld" | "fmul.64" => 0xf400_0a00,
                "fdivs" | "fdiv.32" => 0xf400_0300,
                "fdivd" | "fdiv.64" => 0xf400_0b00,
                "fmacs" => 0xf400_0280,
                "fmacd" => 0xf400_0a80,
                "fnmacs" => 0xf400_02c0,
                "fnmacd" => 0xf400_0ac0,
                "fmscs" => 0xf400_02a0,
                "fmscd" => 0xf400_0aa0,
                "fnmscs" => 0xf400_02e0,
                _ => 0xf400_0ae0,
            };
            let (vdst_tok, vsrc1_tok, vsrc2_tok) = expect_3(ops, &mnem)?;
            Ok(encode_fpu_3op(
                base,
                parse_fpr(vdst_tok)?,
                parse_fpr(vsrc1_tok)?,
                parse_fpr(vsrc2_tok)?,
            ))
        }

        // CK860F floating-point instructions (2-op vr, vr)
        "fnegs" | "fneg.32" | "fnegd" | "fneg.64" | "fabss" | "fabs.32" | "fabsd" | "fabs.64"
        | "fsqrts" | "fsqrt.32" | "fsqrtd" | "fsqrt.64" | "fmovs" | "fmov.32" | "fmovd"
        | "fmov.64" | "fsitod" | "fsitos" | "fuitod" | "fuitos" | "fdtos" | "fstod"
        | "fdtosi.rn" | "fdtosi.rz" | "fdtosi.rpi" | "fdtosi.rni" | "fdtoui.rn" | "fdtoui.rz"
        | "fdtoui.rpi" | "fdtoui.rni" | "fstosi.rn" | "fstosi.rz" | "fstosi.rpi" | "fstosi.rni"
        | "fstoui.rn" | "fstoui.rz" | "fstoui.rpi" | "fstoui.rni" => {
            let base = match mnem.as_str() {
                "fnegs" | "fneg.32" => 0xf400_00e0_u32,
                "fnegd" | "fneg.64" => 0xf400_08e0,
                "fabss" | "fabs.32" => 0xf400_00c0,
                "fabsd" | "fabs.64" => 0xf400_08c0,
                "fsqrts" | "fsqrt.32" => 0xf400_0340,
                "fsqrtd" | "fsqrt.64" => 0xf400_0b40,
                "fmovs" | "fmov.32" => 0xf400_0080,
                "fmovd" | "fmov.64" => 0xf400_0880,
                "fsitod" => 0xf400_4ba0,
                "fsitos" => 0xf400_4b60,
                "fuitod" => 0xf400_4b80,
                "fuitos" => 0xf400_4b40,
                "fdtos" => 0xf400_1ac0,
                "fstod" => 0xf400_1ae0,
                "fdtosi.rn" => 0xf400_1900,
                "fdtosi.rz" => 0xf400_1920,
                "fdtosi.rpi" => 0xf400_1940,
                "fdtosi.rni" => 0xf400_1960,
                "fdtoui.rn" => 0xf400_1980,
                "fdtoui.rz" => 0xf400_19a0,
                "fdtoui.rpi" => 0xf400_19c0,
                "fdtoui.rni" => 0xf400_19e0,
                "fstosi.rn" => 0xf400_1800,
                "fstosi.rz" => 0xf400_1820,
                "fstosi.rpi" => 0xf400_1840,
                "fstosi.rni" => 0xf400_1860,
                "fstoui.rn" => 0xf400_1880,
                "fstoui.rz" => 0xf400_18a0,
                "fstoui.rpi" => 0xf400_18c0,
                _ => 0xf400_18e0,
            };
            let (vdst_tok, vlhs_tok) = expect_2(ops, &mnem)?;
            Ok(encode_fpu_2op(
                base,
                parse_fpr(vdst_tok)?,
                parse_fpr(vlhs_tok)?,
            ))
        }

        // CK860F comparisons
        "fcmphss" | "fcmphsd" | "fcmplts" | "fcmpltd" | "fcmpnes" | "fcmpned" | "fcmpuos"
        | "fcmpuod" => {
            let base = match mnem.as_str() {
                "fcmphss" => 0xf400_0180_u32,
                "fcmphsd" => 0xf400_0980,
                "fcmplts" => 0xf400_01a0,
                "fcmpltd" => 0xf400_09a0,
                "fcmpnes" => 0xf400_01c0,
                "fcmpned" => 0xf400_09c0,
                "fcmpuos" => 0xf400_01e0,
                _ => 0xf400_09e0,
            };
            let (vsrc1_tok, vsrc2_tok) = expect_2(ops, &mnem)?;
            Ok(emit32(
                base | (u32::from(parse_fpr(vsrc2_tok)?) << 21)
                    | (u32::from(parse_fpr(vsrc1_tok)?) << 16),
            ))
        }
        "fcmpzhss" => {
            let vrx = parse_fpr(expect_1(ops, &mnem)?)?;
            Ok(emit32(0xf400_0100 | (u32::from(vrx) << 16)))
        }
        "fcmpzhsd" => {
            let vrx = parse_fpr(expect_1(ops, &mnem)?)?;
            Ok(emit32(0xf400_0900 | (u32::from(vrx) << 16)))
        }
        "fcmpznes" => {
            let vrx = parse_fpr(expect_1(ops, &mnem)?)?;
            Ok(emit32(0xf400_0140 | (u32::from(vrx) << 16)))
        }
        "fcmpzned" => {
            let vrx = parse_fpr(expect_1(ops, &mnem)?)?;
            Ok(emit32(0xf400_0940 | (u32::from(vrx) << 16)))
        }

        // CK860F GPR<->FPR transfers
        "fmfvrl" => {
            let (dst_tok, vlhs_tok) = expect_2(ops, &mnem)?;
            Ok(emit32(
                0xf400_1b20
                    | (u32::from(parse_fpr(vlhs_tok)?) << 16)
                    | u32::from(parse_gpr(dst_tok)?),
            ))
        }
        "fmfvrh" => {
            let (dst_tok, vlhs_tok) = expect_2(ops, &mnem)?;
            Ok(emit32(
                0xf400_1b00
                    | (u32::from(parse_fpr(vlhs_tok)?) << 16)
                    | u32::from(parse_gpr(dst_tok)?),
            ))
        }
        "fmtvrl" => {
            let (vdst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            Ok(emit32(
                0xf400_1b60
                    | (u32::from(parse_gpr(lhs_tok)?) << 16)
                    | u32::from(parse_fpr(vdst_tok)?),
            ))
        }
        "fmtvrh" => {
            let (vdst_tok, lhs_tok) = expect_2(ops, &mnem)?;
            Ok(emit32(
                0xf400_1b40
                    | (u32::from(parse_gpr(lhs_tok)?) << 16)
                    | u32::from(parse_fpr(vdst_tok)?),
            ))
        }

        // CK860F loads/stores
        "flds" | "fldd" | "fsts" | "fstd" => {
            let base = match mnem.as_str() {
                "flds" => 0xf400_2000_u32,
                "fldd" => 0xf400_2100,
                "fsts" => 0xf400_2400,
                _ => 0xf400_2500,
            };
            let (vdst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let (rx, disp) = parse_mem_disp(mem_tok)?;
            encode_fpu_ldst(base, parse_fpr(vdst_tok)?, rx, disp)
        }
        "fldrs" | "fldrd" | "fstrs" | "fstrd" => {
            let base = match mnem.as_str() {
                "fldrs" => 0xf400_2800_u32,
                "fldrd" => 0xf400_2900,
                "fstrs" => 0xf400_2c00,
                _ => 0xf400_2d00,
            };
            let (vdst_tok, mem_tok) = expect_2(ops, &mnem)?;
            let (rx, ry, shift) = parse_mem_indexed(mem_tok)?;
            Ok(encode_fpu_ldrst(base, parse_fpr(vdst_tok)?, rx, ry, shift))
        }

        _ => Err(Error::new(
            ErrorKind::Unsupported,
            "unsupported instruction form",
        )),
    }
}
