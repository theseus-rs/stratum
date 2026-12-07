//! C-SKY V2 GAS operand parser.

use crate::{Error, ErrorKind, Result};
use alloc::format;
use alloc::vec::Vec;
use stratum_asm_csky::{parse_cr_name, parse_fpr_name, parse_gpr_name};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PushPopMask {
    pub r4_count: u8,
    pub r16_count: u8,
    pub lr: bool,
    pub r28: bool,
}

const ALLOWED_PUSH_POP_MASK: u32 = 0x1003_8ff0;

pub fn split_operands(input: &str) -> Result<Vec<&str>> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut parts = Vec::new();
    let mut depth = 0_u32;
    let mut start = 0_usize;

    for (idx, ch) in trimmed.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                if depth == 0 {
                    return Err(Error::new(ErrorKind::InvalidSyntax, "unmatched ')'"));
                }
                depth -= 1;
            }
            ',' if depth == 0 => {
                #[expect(
                    clippy::string_slice,
                    reason = "start and idx are UTF-8 char boundaries from char_indices with start <= idx"
                )]
                let piece = trimmed[start..idx].trim();
                if piece.is_empty() {
                    return Err(Error::new(ErrorKind::InvalidSyntax, "empty operand"));
                }
                parts.push(piece);
                start = idx + ch.len_utf8();
            }
            _ => {}
        }
    }

    if depth != 0 {
        return Err(Error::new(ErrorKind::InvalidSyntax, "unclosed '('"));
    }

    #[expect(
        clippy::string_slice,
        reason = "start is 0 or a UTF-8 char boundary from char_indices"
    )]
    let tail = trimmed[start..].trim();
    if tail.is_empty() {
        return Err(Error::new(ErrorKind::InvalidSyntax, "trailing comma"));
    }
    parts.push(tail);
    Ok(parts)
}

pub fn parse_gpr(token: &str) -> Result<u8> {
    let t = token.trim();
    parse_gpr_name(t)
        .ok_or_else(|| Error::new(ErrorKind::InvalidRegister, format!("invalid GPR: {t}")))
}

pub fn parse_fpr(token: &str) -> Result<u8> {
    let t = token.trim();
    parse_fpr_name(t)
        .ok_or_else(|| Error::new(ErrorKind::InvalidRegister, format!("invalid FPR: {t}")))
}

pub fn parse_cr(token: &str) -> Result<u8> {
    let t = token.trim();
    parse_cr_name(t)
        .ok_or_else(|| Error::new(ErrorKind::InvalidRegister, format!("invalid CR: {t}")))
}

pub fn parse_imm(token: &str) -> Result<i128> {
    let mut s = token.trim();
    if s.is_empty() {
        return Err(Error::new(ErrorKind::InvalidImmediate, "empty immediate"));
    }
    let mut neg = false;
    if let Some(rest) = s.strip_prefix('-') {
        neg = true;
        s = rest.trim_start();
    } else if let Some(rest) = s.strip_prefix('+') {
        s = rest.trim_start();
    }
    if s.is_empty() {
        return Err(Error::new(ErrorKind::InvalidImmediate, "missing digits"));
    }

    let val = if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u128::from_str_radix(hex, 16)
    } else if let Some(bin) = s.strip_prefix("0b").or_else(|| s.strip_prefix("0B")) {
        u128::from_str_radix(bin, 2)
    } else if let Some(oct) = s.strip_prefix("0o").or_else(|| s.strip_prefix("0O")) {
        u128::from_str_radix(oct, 8)
    } else {
        s.parse::<u128>()
    }
    .map_err(|_| {
        Error::new(
            ErrorKind::InvalidImmediate,
            format!("invalid immediate: {token}"),
        )
    })?;

    let signed =
        i128::try_from(val).map_err(|_| Error::new(ErrorKind::OutOfRange, "immediate overflow"))?;
    Ok(if neg { -signed } else { signed })
}

pub fn parse_branch_offset(token: &str) -> Result<i128> {
    let s = token.trim();
    if s == "." {
        return Ok(0);
    }
    if let Some(rest) = s.strip_prefix('.') {
        let rest = rest.trim();
        if let Some(rhs) = rest.strip_prefix('+') {
            return parse_imm(rhs);
        }
        if let Some(rhs) = rest.strip_prefix('-') {
            return Ok(-parse_imm(rhs)?);
        }
        return Err(Error::new(
            ErrorKind::InvalidSyntax,
            format!("invalid branch expression: {s}"),
        ));
    }
    parse_imm(s)
}

pub fn parse_mem_disp(token: &str) -> Result<(u8, i128)> {
    let s = token.trim();
    let inner = s
        .strip_prefix('(')
        .and_then(|v| v.strip_suffix(')'))
        .ok_or_else(|| Error::new(ErrorKind::InvalidSyntax, "expected '(base[, disp])'"))?
        .trim();

    if let Some((base_str, disp_str)) = inner.split_once(',') {
        let base = parse_gpr(base_str)?;
        let disp = parse_imm(disp_str)?;
        Ok((base, disp))
    } else {
        let base = parse_gpr(inner)?;
        Ok((base, 0))
    }
}

pub fn parse_mem_indexed(token: &str) -> Result<(u8, u8, u8)> {
    let s = token.trim();
    let inner = s
        .strip_prefix('(')
        .and_then(|v| v.strip_suffix(')'))
        .ok_or_else(|| Error::new(ErrorKind::InvalidSyntax, "expected '(rx, ry << shift)'"))?
        .trim();

    let (base_str, rhs) = inner
        .split_once(',')
        .ok_or_else(|| Error::new(ErrorKind::InvalidSyntax, "expected '(rx, ry << shift)'"))?;
    let base = parse_gpr(base_str)?;
    let (idx_str, shift_str) = rhs
        .split_once("<<")
        .ok_or_else(|| Error::new(ErrorKind::InvalidSyntax, "expected '(rx, ry << shift)'"))?;
    let index = parse_gpr(idx_str)?;
    let shift_val = parse_imm(shift_str)?;
    let shift = u8::try_from(shift_val)
        .map_err(|_| Error::new(ErrorKind::OutOfRange, "shift out of range"))?;
    if shift > 3 {
        return Err(Error::new(ErrorKind::OutOfRange, "shift must be in 0..=3"));
    }
    Ok((base, index, shift))
}

pub fn parse_push_pop_list(tokens: &[&str]) -> Result<PushPopMask> {
    if tokens.is_empty() {
        return Err(Error::new(ErrorKind::InvalidSyntax, "empty register list"));
    }
    let mut reg_mask = 0_u32;
    for tok in tokens {
        let t = tok.trim();
        if let Some((start_s, end_s)) = t.split_once('-') {
            let start = parse_gpr(start_s)?;
            let end = parse_gpr(end_s)?;
            if end < start {
                return Err(Error::new(
                    ErrorKind::InvalidSyntax,
                    "descending register range",
                ));
            }
            for r in start..=end {
                reg_mask |= 1_u32 << r;
            }
        } else {
            let r = parse_gpr(t)?;
            reg_mask |= 1_u32 << r;
        }
    }

    // Reject unsupported registers in push/pop: r0..r3, r12..r14, r18..r27, r29..r31.
    if (reg_mask & !ALLOWED_PUSH_POP_MASK) != 0 {
        return Err(Error::new(
            ErrorKind::InvalidRegister,
            "register not allowed in push/pop list",
        ));
    }

    // Validate contiguous r4..r(4+k-1).
    let mut r4_count = 0_u8;
    let mut seen_gap_low = false;
    for idx in 4_u8..=11 {
        if (reg_mask & (1_u32 << idx)) != 0 {
            if seen_gap_low {
                return Err(Error::new(
                    ErrorKind::InvalidSyntax,
                    "non-contiguous r4..r11 register list",
                ));
            }
            r4_count += 1;
        } else {
            seen_gap_low = true;
        }
    }

    // Validate contiguous r16..r17.
    let r16_present = (reg_mask & (1_u32 << 16)) != 0;
    let r17_present = (reg_mask & (1_u32 << 17)) != 0;
    let r16_count = match (r16_present, r17_present) {
        (false, false) => 0,
        (true, false) => 1,
        (true, true) => 2,
        (false, true) => {
            return Err(Error::new(
                ErrorKind::InvalidSyntax,
                "r17 requires r16 in push/pop list",
            ));
        }
    };

    let lr = (reg_mask & (1_u32 << 15)) != 0;
    let r28 = (reg_mask & (1_u32 << 28)) != 0;

    Ok(PushPopMask {
        r4_count,
        r16_count,
        lr,
        r28,
    })
}

pub fn parse_ldm_stm(tokens: &[&str]) -> Result<(u8, u8, u8)> {
    let [range_tok, mem_tok] = tokens else {
        return Err(Error::new(
            ErrorKind::InvalidSyntax,
            "expected 'rx-ry, (rz)'",
        ));
    };
    let (start_s, end_s) = range_tok
        .trim()
        .split_once('-')
        .ok_or_else(|| Error::new(ErrorKind::InvalidSyntax, "expected register range rx-ry"))?;
    let start = parse_gpr(start_s)?;
    let end = parse_gpr(end_s)?;
    if end < start {
        return Err(Error::new(
            ErrorKind::InvalidSyntax,
            "descending register range",
        ));
    }
    let count_minus_one = end - start;

    let inner = mem_tok
        .trim()
        .strip_prefix('(')
        .and_then(|v| v.strip_suffix(')'))
        .ok_or_else(|| Error::new(ErrorKind::InvalidSyntax, "expected '(rx)'"))?
        .trim();
    let base = parse_gpr(inner)?;
    Ok((start, base, count_minus_one))
}
