use alloc::vec::Vec;

use crate::{Error, ErrorKind, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Size {
    Byte = 0,
    Word = 1,
    Dword = 2,
}

impl Size {
    const fn code(self) -> u16 {
        self as u16
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Operand {
    Gpr(u8),
    Special(u8),
    Imm(i128),
    Indirect(u8),
    PostInc(u8),
    Indexed {
        base: u8,
        index: u8,
        size: Size,
    },
    MemOffset {
        base: u8,
        disp: i128,
    },
    DoubleIndirect {
        base: u8,
        index: u8,
        postinc: bool,
        size: Size,
    },
}

pub(crate) fn encode_v10(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnem = mnemonic.trim().to_ascii_lowercase();
    let ops = operands.trim();

    if mnem == "nop" {
        if !ops.is_empty() {
            return Err(Error::new(ErrorKind::OperandCount));
        }
        return Ok(emit16(0x050f));
    }
    if mnem == "ret" {
        if !ops.is_empty() {
            return Err(Error::new(ErrorKind::OperandCount));
        }
        return Ok(emit16(0xb67f));
    }
    if mnem == "break" {
        let vec_num = parse_int(ops)?;
        let u4 = u16::try_from(vec_num)
            .ok()
            .filter(|&v| v <= 15)
            .ok_or_else(|| Error::new(ErrorKind::UnsupportedForm))?;
        return Ok(emit16(0xe930 | u4));
    }
    if mnem == "setf" || mnem == "clearf" {
        let flags = parse_flags(ops)?;
        let base = if mnem == "setf" { 0x05b0 } else { 0x05f0 };
        return Ok(emit16(base | ((flags & 0xf0) << 8) | (flags & 0x0f)));
    }
    if let Some(cc) = branch_cond(&mnem) {
        return encode_branch_v10(cc, ops);
    }
    if mnem == "jump" || mnem == "jsr" {
        return encode_jump_v10(mnem == "jsr", ops);
    }
    if let Some(flags) = swap_flags(&mnem) {
        let parsed = parse_operands(ops)?;
        let [Operand::Gpr(rd)] = parsed.as_slice() else {
            return Err(Error::new(ErrorKind::OperandCount));
        };
        return Ok(emit16((flags << 12) | 0x0770 | u16::from(*rd)));
    }
    if mnem == "not" {
        let parsed = parse_operands(ops)?;
        let [Operand::Gpr(rd)] = parsed.as_slice() else {
            return Err(Error::new(ErrorKind::OperandCount));
        };
        return Ok(emit16(0x8770 | u16::from(*rd)));
    }
    if let Some(bytes) = try_encode_quick(&mnem, ops)? {
        return Ok(bytes);
    }
    if let Some(bytes) = try_encode_fixed_two_reg(&mnem, ops)? {
        return Ok(bytes);
    }
    if mnem == "move" {
        return encode_special_move(ops);
    }

    let Some((base, size)) = split_sized(&mnem) else {
        return Err(Error::new(ErrorKind::UnknownMnemonic));
    };
    encode_sized_v10(base, size, ops)
}

pub(crate) fn encode_v32(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnem = mnemonic.trim().to_ascii_lowercase();
    let ops = operands.trim();
    if mnem == "nop" {
        if !ops.is_empty() {
            return Err(Error::new(ErrorKind::OperandCount));
        }
        return Ok(emit16(0x05b0));
    }
    if let Some(cc) = branch_cond(&mnem) {
        let disp = parse_branch_disp(ops)?;
        if !(-256..=254).contains(&disp) || disp & 1 != 0 {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        let encoded = disp & 0x1ff;
        let field = u16::try_from((encoded & 0xfe) | ((encoded >> 8) & 1)).unwrap_or(0);
        return Ok(emit16((cc << 12) | field));
    }
    encode_v10(&mnem, ops)
}

fn emit16(hw: u16) -> Vec<u8> {
    hw.to_le_bytes().to_vec()
}

fn emit_words(words: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(words.len() * 2);
    for &w in words {
        out.extend_from_slice(&w.to_le_bytes());
    }
    out
}

fn branch_cond(mnemonic: &str) -> Option<u16> {
    Some(match mnemonic {
        "bcc" | "bhs" => 0x0,
        "bcs" | "blo" => 0x1,
        "bne" => 0x2,
        "beq" => 0x3,
        "bvc" => 0x4,
        "bvs" => 0x5,
        "bpl" => 0x6,
        "bmi" => 0x7,
        "bls" => 0x8,
        "bhi" => 0x9,
        "bge" => 0xa,
        "blt" => 0xb,
        "bgt" => 0xc,
        "ble" => 0xd,
        "ba" => 0xe,
        "bwf" | "bext" => 0xf,
        _ => return None,
    })
}

fn encode_branch_v10(cc: u16, ops: &str) -> Result<Vec<u8>> {
    let target = parse_branch_disp(ops)?;
    if target % 2 != 0 {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let disp8 = target - 2;
    if (-256..=254).contains(&disp8) && disp8 != 0 {
        let encoded = disp8 & 0x1ff;
        let byte = u16::try_from((encoded & 0xfe) | ((encoded >> 8) & 1)).unwrap_or(0);
        return Ok(emit16((cc << 12) | byte));
    }
    let disp16 = target - 4;
    if (-32768..=32766).contains(&disp16) {
        let word = u16::try_from(disp16 & 0xffff).unwrap_or(0);
        return Ok(emit_words(&[cc << 12, word]));
    }
    Err(Error::new(ErrorKind::UnsupportedForm))
}

fn encode_jump_v10(is_jsr: bool, ops: &str) -> Result<Vec<u8>> {
    let parsed = parse_operands(ops)?;
    let [target] = parsed.as_slice() else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let srp_hi = if is_jsr { 0xb000_u16 } else { 0x0000_u16 };
    match *target {
        Operand::Gpr(r) => Ok(emit16(srp_hi | 0x09b0 | u16::from(r))),
        Operand::Indirect(r) => Ok(emit16(srp_hi | 0x09f0 | u16::from(r))),
        Operand::PostInc(r) => Ok(emit16(srp_hi | 0x0df0 | u16::from(r))),
        Operand::Imm(v) => {
            let imm = as_u32(v)?;
            let lo = u16::try_from(imm & 0xffff).unwrap_or(0);
            let hi = u16::try_from(imm >> 16).unwrap_or(0);
            Ok(emit_words(&[srp_hi | 0x0dbf, lo, hi]))
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn swap_flags(mnemonic: &str) -> Option<u16> {
    let rest = mnemonic.strip_prefix("swap")?;
    if rest.is_empty() {
        return None;
    }
    let mut flags = 0_u16;
    for ch in rest.bytes() {
        let bit = match ch {
            b'n' => 8,
            b'w' => 4,
            b'b' => 2,
            b'r' => 1,
            _ => return None,
        };
        if flags & bit != 0 {
            return None;
        }
        flags |= bit;
    }
    Some(flags)
}

fn parse_flags(text: &str) -> Result<u16> {
    let s = text.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Ok(0);
    }
    let mut mask = 0_u16;
    for ch in s.bytes() {
        let bit = match ch {
            b'c' => 1 << 0,
            b'v' => 1 << 1,
            b'z' => 1 << 2,
            b'n' => 1 << 3,
            b'x' => 1 << 4,
            b'i' => 1 << 5,
            b'u' => 1 << 6,
            b'p' => 1 << 7,
            b' ' | b'\t' => continue,
            _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
        };
        mask |= bit;
    }
    Ok(mask)
}

fn try_encode_quick(mnemonic: &str, ops: &str) -> Result<Option<Vec<u8>>> {
    let (base, kind) = match mnemonic {
        "addq" => (0x0200_u16, 0_u8),  // u6
        "moveq" => (0x0240_u16, 1_u8), // s6
        "subq" => (0x0280_u16, 0_u8),  // u6
        "cmpq" => (0x02c0_u16, 1_u8),  // s6
        "andq" => (0x0300_u16, 1_u8),  // s6
        "orq" => (0x0340_u16, 1_u8),   // s6
        "btstq" => (0x0380_u16, 2_u8), // u5
        "asrq" => (0x03a0_u16, 2_u8),  // u5
        "lslq" => (0x03c0_u16, 2_u8),  // u5
        "lsrq" => (0x03e0_u16, 2_u8),  // u5
        _ => return Ok(None),
    };
    let parsed = parse_operands(ops)?;
    let [Operand::Imm(imm), Operand::Gpr(rd)] = parsed.as_slice() else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let field = match kind {
        0 => u16::try_from(*imm)
            .ok()
            .filter(|&v| v <= 63)
            .ok_or_else(|| Error::new(ErrorKind::UnsupportedForm))?,
        1 => {
            if !(-32..=31).contains(imm) {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            u16::try_from(*imm & 0x3f).unwrap_or(0)
        }
        _ => u16::try_from(*imm)
            .ok()
            .filter(|&v| v <= 31)
            .ok_or_else(|| Error::new(ErrorKind::UnsupportedForm))?,
    };
    Ok(Some(emit16((u16::from(*rd) << 12) | base | field)))
}

fn try_encode_fixed_two_reg(mnemonic: &str, ops: &str) -> Result<Option<Vec<u8>>> {
    let base = match mnemonic {
        "abs" => 0x06b0_u16,
        "dstep" => 0x06f0_u16,
        "mstep" => 0x07f0_u16,
        "xor" => 0x07b0_u16,
        "btst" => 0x04f0_u16,
        _ => return Ok(None),
    };
    let parsed = parse_operands(ops)?;
    let [Operand::Gpr(rs), Operand::Gpr(rd)] = parsed.as_slice() else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    Ok(Some(emit16((u16::from(*rd) << 12) | base | u16::from(*rs))))
}

fn encode_special_move(ops: &str) -> Result<Vec<u8>> {
    let parsed = parse_operands(ops)?;
    match parsed.as_slice() {
        [Operand::Gpr(rs), Operand::Special(pd)] => {
            Ok(emit16((u16::from(*pd) << 12) | 0x0630 | u16::from(*rs)))
        }
        [Operand::Special(ps), Operand::Gpr(rd)] => {
            Ok(emit16((u16::from(*ps) << 12) | 0x0670 | u16::from(*rd)))
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn split_sized(mnemonic: &str) -> Option<(&str, Size)> {
    let (base, suffix) = mnemonic.rsplit_once('.')?;
    let size = match suffix {
        "b" => Size::Byte,
        "w" => Size::Word,
        "d" => Size::Dword,
        _ => return None,
    };
    Some((base, size))
}

fn encode_sized_v10(base: &str, size: Size, ops: &str) -> Result<Vec<u8>> {
    let parsed = parse_operands(ops)?;
    if base == "clear" {
        let [Operand::Gpr(rd)] = parsed.as_slice() else {
            return Err(Error::new(ErrorKind::OperandCount));
        };
        let pz = size.code() * 4;
        return Ok(emit16((pz << 12) | 0x0670 | u16::from(*rd)));
    }
    if base == "test" {
        let [Operand::Gpr(rs)] = parsed.as_slice() else {
            return Err(Error::new(ErrorKind::OperandCount));
        };
        let pz = size.code() * 4;
        return Ok(emit16((pz << 12) | 0x0630 | u16::from(*rs)));
    }
    if matches!(base, "neg" | "lsl" | "asr" | "lsr" | "mulu" | "muls") {
        let [Operand::Gpr(rs), Operand::Gpr(rd)] = parsed.as_slice() else {
            return Err(Error::new(ErrorKind::OperandCount));
        };
        let op = match base {
            "neg" => 0x0580_u16,
            "lsl" => 0x04c0_u16,
            "asr" => 0x0780_u16,
            "lsr" => 0x07c0_u16,
            "mulu" => 0x0900_u16,
            _ => 0x0d00_u16,
        };
        return Ok(emit16(
            (u16::from(*rd) << 12) | op | (size.code() << 4) | u16::from(*rs),
        ));
    }

    // Extend-sized instructions (`addu`, `adds`, `movu`, `movs`, `subu`, `subs`: `.b`/`.w` only)
    if let Some((op_bits, signed_bit)) = extend_op(base) {
        if size == Size::Dword {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        let [src, Operand::Gpr(rd)] = parsed.as_slice() else {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        };
        let z_bits = (signed_bit << 5) | (size.code() << 4);
        return encode_src_alu(op_bits, z_bits, size, *src, *rd);
    }

    // Store: `move.{b,w,d} Rs, mem`
    if base == "move"
        && let [Operand::Gpr(rs), dst] = parsed.as_slice()
        && !matches!(dst, Operand::Gpr(_))
    {
        return encode_store(size, *rs, *dst);
    }

    // General variable-size ALU/Move (`add`, `move`, `sub`, `cmp`, `and`, `or`, `bound`)
    let op_bits = match base {
        "add" => 0x0200_u16,
        "move" => 0x0240_u16,
        "sub" => 0x0280_u16,
        "cmp" => 0x02c0_u16,
        "and" => 0x0300_u16,
        "or" => 0x0340_u16,
        "bound" => 0x01c0_u16,
        _ => return Err(Error::new(ErrorKind::UnknownMnemonic)),
    };
    let [src, Operand::Gpr(rd)] = parsed.as_slice() else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    encode_src_alu(op_bits, size.code() << 4, size, *src, *rd)
}

fn extend_op(base: &str) -> Option<(u16, u16)> {
    Some(match base {
        "addu" => (0x0000, 0),
        "adds" => (0x0000, 1),
        "movu" => (0x0040, 0),
        "movs" => (0x0040, 1),
        "subu" => (0x0080, 0),
        "subs" => (0x0080, 1),
        _ => return None,
    })
}

fn encode_src_alu(
    op_bits: u16,
    size_bits: u16,
    size: Size,
    src: Operand,
    rd: u8,
) -> Result<Vec<u8>> {
    let rd_hi = u16::from(rd) << 12;
    match src {
        Operand::Gpr(rs) => Ok(emit16(rd_hi | 0x0400 | op_bits | size_bits | u16::from(rs))),
        Operand::Indirect(rs) => Ok(emit16(rd_hi | 0x0800 | op_bits | size_bits | u16::from(rs))),
        Operand::PostInc(rs) => Ok(emit16(rd_hi | 0x0c00 | op_bits | size_bits | u16::from(rs))),
        Operand::Imm(val) => {
            let main = rd_hi | 0x0c00 | op_bits | size_bits | 15;
            let mut out = emit16(main);
            append_immediate(&mut out, size, val)?;
            Ok(out)
        }
        Operand::Indexed {
            base,
            index,
            size: idx_sz,
        } => {
            let prefix = (u16::from(index) << 12) | 0x0540 | (idx_sz.code() << 4) | u16::from(base);
            let main = rd_hi | 0x0800 | op_bits | size_bits | u16::from(rd);
            Ok(emit_words(&[prefix, main]))
        }
        Operand::DoubleIndirect {
            base,
            index,
            postinc,
            size: idx_sz,
        } => {
            let mode = if postinc { 0x0d40_u16 } else { 0x0940_u16 };
            let prefix = (u16::from(base) << 12) | mode | (idx_sz.code() << 4) | u16::from(index);
            let main = rd_hi | 0x0800 | op_bits | size_bits | u16::from(rd);
            Ok(emit_words(&[prefix, main]))
        }
        Operand::MemOffset { base, disp } => {
            let mut out = encode_bdap_imm_prefix(base, disp)?;
            let main = rd_hi | 0x0800 | op_bits | size_bits | u16::from(rd);
            out.extend_from_slice(&main.to_le_bytes());
            Ok(out)
        }
        Operand::Special(_) => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_store(size: Size, rs: u8, dst: Operand) -> Result<Vec<u8>> {
    let rs_hi = u16::from(rs) << 12;
    let sz_bits = size.code() << 4;
    match dst {
        Operand::Indirect(rb) => Ok(emit16(rs_hi | 0x0bc0 | sz_bits | u16::from(rb))),
        Operand::PostInc(rb) => Ok(emit16(rs_hi | 0x0fc0 | sz_bits | u16::from(rb))),
        Operand::Indexed {
            base,
            index,
            size: idx_sz,
        } => {
            let prefix = (u16::from(index) << 12) | 0x0540 | (idx_sz.code() << 4) | u16::from(base);
            let main = rs_hi | 0x0bc0 | sz_bits | u16::from(rs);
            Ok(emit_words(&[prefix, main]))
        }
        Operand::DoubleIndirect {
            base,
            index,
            postinc,
            size: idx_sz,
        } => {
            let mode = if postinc { 0x0d40_u16 } else { 0x0940_u16 };
            let prefix = (u16::from(base) << 12) | mode | (idx_sz.code() << 4) | u16::from(index);
            let main = rs_hi | 0x0bc0 | sz_bits | u16::from(rs);
            Ok(emit_words(&[prefix, main]))
        }
        Operand::MemOffset { base, disp } => {
            let mut out = encode_bdap_imm_prefix(base, disp)?;
            let main = rs_hi | 0x0bc0 | sz_bits | u16::from(rs);
            out.extend_from_slice(&main.to_le_bytes());
            Ok(out)
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_bdap_imm_prefix(base: u8, disp: i128) -> Result<Vec<u8>> {
    let base_hi = u16::from(base) << 12;
    if (-128..=127).contains(&disp) {
        let b = u16::try_from(disp & 0xff).unwrap_or(0);
        return Ok(emit16(base_hi | 0x0100 | b));
    }
    if (-32768..=32767).contains(&disp) {
        let w = u16::try_from(disp & 0xffff).unwrap_or(0);
        return Ok(emit_words(&[base_hi | 0x0d5f, w]));
    }
    let d = as_u32(disp)?;
    let lo = u16::try_from(d & 0xffff).unwrap_or(0);
    let hi = u16::try_from(d >> 16).unwrap_or(0);
    Ok(emit_words(&[base_hi | 0x0d6f, lo, hi]))
}

fn append_immediate(out: &mut Vec<u8>, size: Size, val: i128) -> Result<()> {
    match size {
        Size::Byte => {
            if !(-128..=255).contains(&val) {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            let w = u16::try_from(val & 0xff).unwrap_or(0);
            out.extend_from_slice(&w.to_le_bytes());
        }
        Size::Word => {
            if !(-32768..=65535).contains(&val) {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            let w = u16::try_from(val & 0xffff).unwrap_or(0);
            out.extend_from_slice(&w.to_le_bytes());
        }
        Size::Dword => {
            let d = as_u32(val)?;
            out.extend_from_slice(&d.to_le_bytes());
        }
    }
    Ok(())
}

fn as_u32(val: i128) -> Result<u32> {
    if let Ok(u) = u32::try_from(val) {
        Ok(u)
    } else if let Ok(i) = i32::try_from(val) {
        Ok(i.cast_unsigned())
    } else {
        Err(Error::new(ErrorKind::UnsupportedForm))
    }
}

fn parse_operands(text: &str) -> Result<Vec<Operand>> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let mut parts = Vec::new();
    let mut depth = 0_u32;
    let mut start = 0;
    for (idx, ch) in text.char_indices() {
        match ch {
            '[' => depth = depth.saturating_add(1),
            ']' => {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| Error::new(ErrorKind::UnsupportedForm))?;
            }
            ',' if depth == 0 => {
                parts.push(text.split_at(idx).0.split_at(start).1.trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    parts.push(text.split_at(start).1.trim());
    parts.into_iter().map(parse_operand).collect()
}

fn parse_operand(text: &str) -> Result<Operand> {
    let lower = text.trim().to_ascii_lowercase();
    if let Some(inner) = lower.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return parse_memory(inner.trim());
    }
    if let Some(reg) = parse_gpr(&lower) {
        return Ok(Operand::Gpr(reg));
    }
    if let Some(spec) = parse_special(&lower) {
        return Ok(Operand::Special(spec));
    }
    Ok(Operand::Imm(parse_int(&lower)?))
}

fn parse_memory(inner: &str) -> Result<Operand> {
    if let Some(base_str) = inner.strip_suffix('+')
        && !base_str.contains(['+', '-', '['])
    {
        let base = parse_gpr(base_str).ok_or_else(|| Error::new(ErrorKind::UnsupportedForm))?;
        return Ok(Operand::PostInc(base));
    }
    if let Some(base) = parse_gpr(inner) {
        return Ok(Operand::Indirect(base));
    }
    // Check `[Rb + ...]` or `[Rb - imm]`
    let (base_str, rest, negative_offset) = if let Some((b, r)) = inner.split_once('+') {
        (b.trim(), r.trim(), false)
    } else if let Some((b, r)) = inner.split_once('-') {
        (b.trim(), r.trim(), true)
    } else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let base = parse_gpr(base_str).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    if !negative_offset {
        // Double indirect: `[Rb + [Ri].sz]` or `[Rb + [Ri+].sz]`
        if let Some(after_open) = rest.strip_prefix('[') {
            let (idx_part, suffix) = after_open
                .split_once(']')
                .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
            let (idx_str, postinc) = match idx_part.trim().strip_suffix('+') {
                Some(r) => (r.trim(), true),
                None => (idx_part.trim(), false),
            };
            let index = parse_gpr(idx_str).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
            let size = parse_size_suffix(suffix.trim())?;
            return Ok(Operand::DoubleIndirect {
                base,
                index,
                postinc,
                size,
            });
        }
        // Indexed: `[Rb + Ri.sz]`
        if let Some((idx_str, suf)) = rest.split_once('.')
            && let Some(index) = parse_gpr(idx_str.trim())
        {
            let size = match suf.trim() {
                "b" => Size::Byte,
                "w" => Size::Word,
                "d" => Size::Dword,
                _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
            };
            return Ok(Operand::Indexed { base, index, size });
        }
    }
    let raw = parse_int(rest)?;
    let disp = if negative_offset { -raw } else { raw };
    Ok(Operand::MemOffset { base, disp })
}

fn parse_size_suffix(text: &str) -> Result<Size> {
    match text {
        ".b" => Ok(Size::Byte),
        ".w" => Ok(Size::Word),
        ".d" => Ok(Size::Dword),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn parse_gpr(name: &str) -> Option<u8> {
    let s = name.trim().trim_start_matches('$');
    Some(match s {
        "sp" => 14,
        "pc" | "acr" => 15,
        _ => {
            let digits = s.strip_prefix('r')?;
            let index = digits.parse::<u8>().ok()?;
            if index <= 15 { index } else { return None }
        }
    })
}

fn parse_special(name: &str) -> Option<u8> {
    let s = name.trim().trim_start_matches('$');
    Some(match s {
        "bz" => 0,
        "vr" => 1,
        "pid" => 2,
        "srs" => 3,
        "wz" => 4,
        "ccr" => 5,
        "exs" | "sof" => 6,
        "mof" => 7,
        "dz" => 8,
        "ibr" => 9,
        "irp" => 10,
        "srp" => 11,
        "bar" => 12,
        "dccr" => 13,
        "brp" => 14,
        "usp" => 15,
        _ => {
            let digits = s.strip_prefix('p')?;
            let index = digits.parse::<u8>().ok()?;
            if index <= 15 { index } else { return None }
        }
    })
}

fn parse_branch_disp(text: &str) -> Result<i128> {
    let s = text.trim();
    let s = s.strip_prefix('.').unwrap_or(s).trim();
    if s.is_empty() {
        return Ok(0);
    }
    parse_int(s)
}

fn parse_int(text: &str) -> Result<i128> {
    let s = text.trim();
    let s = s
        .strip_prefix('#')
        .or_else(|| s.strip_prefix('$'))
        .unwrap_or(s);
    let (negative, digits) = if let Some(rest) = s.strip_prefix('-') {
        (true, rest.trim())
    } else if let Some(rest) = s.strip_prefix('+') {
        (false, rest.trim())
    } else {
        (false, s)
    };
    if digits.is_empty() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let (radix, digits) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
        .map_or((10, digits), |rest| (16, rest));
    if !digits.starts_with('+')
        && let Ok(magnitude) = u128::from_str_radix(digits, radix)
        && let Ok(value) = i128::try_from(magnitude)
    {
        return Ok(if negative { -value } else { value });
    }
    Err(Error::new(ErrorKind::UnsupportedForm))
}
