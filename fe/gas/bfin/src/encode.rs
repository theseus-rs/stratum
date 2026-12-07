use alloc::string::String;
use alloc::vec::Vec;

use crate::{Error, ErrorKind, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Reg {
    grp: u8,
    reg: u8,
}

impl Reg {
    const fn dreg(self) -> Option<u16> {
        if self.grp == 0 {
            Some(self.reg as u16)
        } else {
            None
        }
    }

    const fn preg(self) -> Option<u16> {
        if self.grp == 1 {
            Some(self.reg as u16)
        } else {
            None
        }
    }

    const fn ireg(self) -> Option<u16> {
        if self.grp == 2 && self.reg <= 3 {
            Some(self.reg as u16)
        } else {
            None
        }
    }

    const fn all_code(self) -> u16 {
        ((self.grp as u16) << 3) | (self.reg as u16)
    }
}

pub(crate) fn encode_statement(stmt: &str) -> Result<Vec<u8>> {
    let stmt = stmt.trim();
    if let Some(bytes) = try_encode_control(stmt)? {
        return Ok(bytes);
    }
    if let Some(bytes) = try_encode_assignment(stmt)? {
        return Ok(bytes);
    }
    Err(Error::new(ErrorKind::UnknownMnemonic))
}

fn emit16(hw: u16) -> Vec<u8> {
    hw.to_le_bytes().to_vec()
}

fn emit32(hw0: u16, hw1: u16) -> Vec<u8> {
    let b0 = hw0.to_le_bytes();
    let b1 = hw1.to_le_bytes();
    alloc::vec![b0[0], b0[1], b1[0], b1[1]]
}

fn parse_reg(text: &str) -> Option<Reg> {
    let s = text.trim();
    Some(match s {
        "r0" => Reg { grp: 0, reg: 0 },
        "r1" => Reg { grp: 0, reg: 1 },
        "r2" => Reg { grp: 0, reg: 2 },
        "r3" => Reg { grp: 0, reg: 3 },
        "r4" => Reg { grp: 0, reg: 4 },
        "r5" => Reg { grp: 0, reg: 5 },
        "r6" => Reg { grp: 0, reg: 6 },
        "r7" => Reg { grp: 0, reg: 7 },
        "p0" => Reg { grp: 1, reg: 0 },
        "p1" => Reg { grp: 1, reg: 1 },
        "p2" => Reg { grp: 1, reg: 2 },
        "p3" => Reg { grp: 1, reg: 3 },
        "p4" => Reg { grp: 1, reg: 4 },
        "p5" => Reg { grp: 1, reg: 5 },
        "sp" | "p6" => Reg { grp: 1, reg: 6 },
        "fp" | "p7" => Reg { grp: 1, reg: 7 },
        "i0" => Reg { grp: 2, reg: 0 },
        "i1" => Reg { grp: 2, reg: 1 },
        "i2" => Reg { grp: 2, reg: 2 },
        "i3" => Reg { grp: 2, reg: 3 },
        "m0" => Reg { grp: 2, reg: 4 },
        "m1" => Reg { grp: 2, reg: 5 },
        "m2" => Reg { grp: 2, reg: 6 },
        "m3" => Reg { grp: 2, reg: 7 },
        "b0" => Reg { grp: 3, reg: 0 },
        "b1" => Reg { grp: 3, reg: 1 },
        "b2" => Reg { grp: 3, reg: 2 },
        "b3" => Reg { grp: 3, reg: 3 },
        "l0" => Reg { grp: 3, reg: 4 },
        "l1" => Reg { grp: 3, reg: 5 },
        "l2" => Reg { grp: 3, reg: 6 },
        "l3" => Reg { grp: 3, reg: 7 },
        "a0.x" => Reg { grp: 4, reg: 0 },
        "a0.w" => Reg { grp: 4, reg: 1 },
        "a1.x" => Reg { grp: 4, reg: 2 },
        "a1.w" => Reg { grp: 4, reg: 3 },
        "astat" => Reg { grp: 4, reg: 6 },
        "rets" => Reg { grp: 4, reg: 7 },
        "lc0" => Reg { grp: 6, reg: 0 },
        "lt0" => Reg { grp: 6, reg: 1 },
        "lb0" => Reg { grp: 6, reg: 2 },
        "lc1" => Reg { grp: 6, reg: 3 },
        "lt1" => Reg { grp: 6, reg: 4 },
        "lb1" => Reg { grp: 6, reg: 5 },
        "cycles" => Reg { grp: 6, reg: 6 },
        "cycles2" => Reg { grp: 6, reg: 7 },
        "usp" => Reg { grp: 7, reg: 0 },
        "seqstat" => Reg { grp: 7, reg: 1 },
        "syscfg" => Reg { grp: 7, reg: 2 },
        "reti" => Reg { grp: 7, reg: 3 },
        "retx" => Reg { grp: 7, reg: 4 },
        "retn" => Reg { grp: 7, reg: 5 },
        "rete" => Reg { grp: 7, reg: 6 },
        "emudat" => Reg { grp: 7, reg: 7 },
        _ => return None,
    })
}

fn parse_int(text: &str) -> Result<i128> {
    let text = text.trim();
    let text = text
        .strip_prefix('#')
        .or_else(|| text.strip_prefix('$'))
        .unwrap_or(text);
    let (negative, digits) = text
        .strip_prefix('-')
        .map_or((false, text), |rest| (true, rest));
    let (radix, digits) = digits
        .strip_prefix("0x")
        .map_or((10, digits), |rest| (16, rest));
    if !digits.starts_with('+')
        && let Ok(magnitude) = u128::from_str_radix(digits, radix)
        && let Ok(value) = i128::try_from(magnitude)
    {
        return Ok(if negative { -value } else { value });
    }
    Err(Error::new(ErrorKind::UnsupportedForm))
}

fn strip_parens(text: &str) -> &str {
    let s = text.trim();
    s.strip_prefix('(')
        .and_then(|inner| inner.strip_suffix(')'))
        .map_or(s, str::trim)
}

fn try_encode_control(stmt: &str) -> Result<Option<Vec<u8>>> {
    if stmt == "unlink" {
        return Ok(Some(emit32(0xe801, 0x0000)));
    }
    if let Some(rest) = stmt.strip_prefix("link ") {
        let imm = parse_int(rest)?;
        if imm < 0 || imm % 4 != 0 || imm > 0x3_fffc {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        let u16_val = u16::try_from(imm >> 2).unwrap_or(0);
        return Ok(Some(emit32(0xe800, u16_val)));
    }
    if let Some(rest) = stmt.strip_prefix("dbg ") {
        let reg = parse_reg(rest).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        return Ok(Some(emit16(0xf800 | reg.all_code())));
    }
    if let Some(rest) = stmt.strip_prefix("if ") {
        return encode_if_stmt(rest.trim()).map(Some);
    }
    if let Some(rest) = stmt
        .strip_prefix("jump.s ")
        .or_else(|| stmt.strip_prefix("jump "))
    {
        let inner = strip_parens(rest);
        if let Ok(disp) = parse_int(inner) {
            return encode_jump_s(disp).map(Some);
        }
    }
    if let Some(rest) = stmt.strip_prefix("jump.l ") {
        let disp = parse_int(strip_parens(rest))?;
        return encode_pcrel24(0xe200, disp).map(Some);
    }
    if let Some(rest) = stmt.strip_prefix("call ") {
        let inner = strip_parens(rest);
        if let Ok(disp) = parse_int(inner) {
            return encode_pcrel24(0xe300, disp).map(Some);
        }
    }
    Ok(None)
}

fn encode_jump_s(disp: i128) -> Result<Vec<u8>> {
    if disp % 2 != 0 || !(-4096..=4094).contains(&disp) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let field = u16::try_from((disp >> 1) & 0xfff).unwrap_or(0);
    Ok(emit16(0x2000 | field))
}

fn encode_pcrel24(base: u16, disp: i128) -> Result<Vec<u8>> {
    if disp % 2 != 0 || !(-(1 << 24)..(1 << 24)).contains(&disp) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let raw = u32::try_from((disp >> 1) & 0x00ff_ffff).unwrap_or(0);
    let hi = u16::try_from((raw >> 16) & 0xff).unwrap_or(0);
    let lo = u16::try_from(raw & 0xffff).unwrap_or(0);
    Ok(emit32(base | hi, lo))
}

fn encode_if_stmt(rest: &str) -> Result<Vec<u8>> {
    let (negated, after_cc) = if let Some(tail) = rest.strip_prefix("!cc ") {
        (true, tail.trim())
    } else if let Some(tail) = rest.strip_prefix("cc ") {
        (false, tail.trim())
    } else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    if let Some(target) = after_cc.strip_prefix("jump ") {
        let (target, bp) = if let Some(t) = target.trim().strip_suffix("(bp)") {
            (t.trim(), 1_u16)
        } else {
            (target.trim(), 0_u16)
        };
        let disp = parse_int(strip_parens(target))?;
        if disp % 2 != 0 || !(-1024..=1022).contains(&disp) {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        let field = u16::try_from((disp >> 1) & 0x3ff).unwrap_or(0);
        let base = if negated { 0x1000_u16 } else { 0x1800_u16 };
        return Ok(emit16(base | (bp << 10) | field));
    }
    // Conditional move: `if cc rD = rS` / `if !cc rD = rS`
    if let Some((lhs, rhs)) = after_cc.split_once('=') {
        let dst = parse_reg(lhs).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let src = parse_reg(rhs).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let t = u16::from(!negated);
        return Ok(emit16(
            0x0600
                | (t << 11)
                | (u16::from(dst.grp) << 9)
                | (u16::from(src.grp) << 6)
                | (u16::from(dst.reg) << 3)
                | u16::from(src.reg),
        ));
    }
    Err(Error::new(ErrorKind::UnsupportedForm))
}

fn try_encode_assignment(stmt: &str) -> Result<Option<Vec<u8>>> {
    // Check compound shift/add assignments before `=`.
    if let Some(bytes) = try_encode_compound_assign(stmt)? {
        return Ok(Some(bytes));
    }
    let Some((lhs, rhs)) = split_assignment(stmt) else {
        return Ok(None);
    };
    let lhs = lhs.trim();
    let rhs = rhs.trim();

    if lhs == "cc" {
        return encode_cc_assign(rhs).map(Some);
    }
    if rhs == "cc" {
        let dst = parse_reg(lhs)
            .and_then(Reg::dreg)
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        return Ok(Some(emit16(0x0200 | dst)));
    }
    if lhs == "[--sp]" {
        return encode_push(rhs).map(Some);
    }
    if rhs == "[sp++]" && lhs.starts_with('(') {
        return encode_push_pop_multi(false, lhs).map(Some);
    }
    if lhs.contains('[') {
        return encode_store(lhs, rhs).map(Some);
    }
    if rhs.contains('[') {
        return encode_load(lhs, rhs).map(Some);
    }
    if let Some(bytes) = try_encode_half_imm(lhs, rhs)? {
        return Ok(Some(bytes));
    }
    encode_reg_alu(lhs, rhs).map(Some)
}

fn split_assignment(stmt: &str) -> Option<(&str, &str)> {
    let bytes = stmt.as_bytes();
    for (idx, &ch) in bytes.iter().enumerate() {
        if ch != b'=' {
            continue;
        }
        let prev = idx.checked_sub(1).and_then(|i| bytes.get(i).copied());
        let next = bytes.get(idx + 1).copied();
        if matches!(prev, Some(b'<' | b'>' | b'!' | b'+' | b'-' | b'*' | b'='))
            || next == Some(b'=')
        {
            continue;
        }
        let (lhs, rhs) = stmt.split_at(idx);
        return Some((lhs, rhs.split_at(1).1));
    }
    None
}

fn try_encode_compound_assign(stmt: &str) -> Result<Option<Vec<u8>>> {
    for (op, logi_opc, alu2_opc) in [
        (">>>=", 5_u16, 0_u16),
        (">>=", 6_u16, 1_u16),
        ("<<=", 7_u16, 2_u16),
    ] {
        if let Some((lhs, rhs)) = stmt.split_once(op) {
            let dst = parse_reg(lhs)
                .and_then(Reg::dreg)
                .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
            if let Some(src) = parse_reg(rhs).and_then(Reg::dreg) {
                return Ok(Some(emit16(0x4000 | (alu2_opc << 6) | (src << 3) | dst)));
            }
            let imm = parse_int(rhs)?;
            let u5 = u16::try_from(imm)
                .ok()
                .filter(|&v| v <= 31)
                .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
            return Ok(Some(emit16(0x4800 | (logi_opc << 8) | (u5 << 3) | dst)));
        }
    }
    if let Some((lhs, rhs)) = stmt.split_once("+=") {
        let dst = parse_reg(lhs).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let imm = parse_int(rhs)?;
        if !(-64..=63).contains(&imm) {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        let imm7 = u16::try_from(imm & 0x7f).unwrap_or(0);
        if let Some(d) = dst.dreg() {
            return Ok(Some(emit16(0x6400 | (imm7 << 3) | d)));
        }
        if let Some(p) = dst.preg() {
            return Ok(Some(emit16(0x6c00 | (imm7 << 3) | p)));
        }
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    if let Some((lhs, rhs)) = stmt.split_once("-=") {
        let dst = parse_reg(lhs)
            .and_then(Reg::preg)
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let src = parse_reg(rhs)
            .and_then(Reg::preg)
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        return Ok(Some(emit16(0x4400 | (src << 3) | dst)));
    }
    if let Some((lhs, rhs)) = stmt.split_once("*=") {
        let dst = parse_reg(lhs)
            .and_then(Reg::dreg)
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let src = parse_reg(rhs)
            .and_then(Reg::dreg)
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        return Ok(Some(emit16(0x40c0 | (src << 3) | dst)));
    }
    Ok(None)
}

fn encode_cc_assign(rhs: &str) -> Result<Vec<u8>> {
    if rhs == "!cc" {
        return Ok(emit16(0x0218));
    }
    if let Some(reg) = parse_reg(rhs).and_then(Reg::dreg) {
        return Ok(emit16(0x0208 | reg));
    }
    let (rhs, unsigned) = if let Some(s) = rhs.strip_suffix("(iu)") {
        (s.trim(), true)
    } else {
        (rhs, false)
    };
    let (lhs_op, cmp_op, rhs_op) = if let Some((a, b)) = rhs.split_once("==") {
        (a.trim(), 0_u16, b.trim())
    } else if let Some((a, b)) = rhs.split_once("<=") {
        (a.trim(), if unsigned { 4_u16 } else { 2_u16 }, b.trim())
    } else if let Some((a, b)) = rhs.split_once('<') {
        (a.trim(), if unsigned { 3_u16 } else { 1_u16 }, b.trim())
    } else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let lhs_reg = parse_reg(lhs_op).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let (p_bit, dst) = match (lhs_reg.dreg(), lhs_reg.preg()) {
        (Some(d), _) => (0_u16, d),
        (_, Some(p)) => (1_u16, p),
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    if let Some(rhs_reg) = parse_reg(rhs_op) {
        let src = if p_bit == 0 {
            rhs_reg.dreg()
        } else {
            rhs_reg.preg()
        }
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        return Ok(emit16(
            0x0800 | (cmp_op << 7) | (p_bit << 6) | (src << 3) | dst,
        ));
    }
    let imm = parse_int(rhs_op)?;
    let valid = if unsigned {
        (0..=7).contains(&imm)
    } else {
        (-4..=3).contains(&imm)
    };
    if !valid {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let imm3 = u16::try_from(imm & 7).unwrap_or(0);
    Ok(emit16(
        0x0c00 | (cmp_op << 7) | (p_bit << 6) | (imm3 << 3) | dst,
    ))
}

fn encode_push(rhs: &str) -> Result<Vec<u8>> {
    if rhs.starts_with('(') {
        return encode_push_pop_multi(true, rhs);
    }
    let reg = parse_reg(rhs).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    Ok(emit16(0x0140 | reg.all_code()))
}

fn encode_push_pop_multi(push: bool, list: &str) -> Result<Vec<u8>> {
    let inner = strip_parens(list);
    let mut d_en = 0_u16;
    let mut p_en = 0_u16;
    let mut d_val = 0_u16;
    let mut p_val = 0_u16;
    for part in inner.split(',').map(str::trim) {
        if let Some(low) = part.strip_prefix("r7:") {
            let v = low
                .parse::<u16>()
                .ok()
                .filter(|&x| x <= 7)
                .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
            d_en = 1;
            d_val = v;
        } else if let Some(low) = part.strip_prefix("p5:") {
            let v = low
                .parse::<u16>()
                .ok()
                .filter(|&x| x <= 5)
                .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
            p_en = 1;
            p_val = v;
        } else {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
    }
    let w = u16::from(push);
    Ok(emit16(
        0x0400 | (d_en << 8) | (p_en << 7) | (w << 6) | (d_val << 3) | p_val,
    ))
}

fn parse_mem_expr(expr: &str) -> Result<(u16, Reg, u16)> {
    let compact: String = expr.chars().filter(|c| !c.is_whitespace()).collect();
    let inner = compact
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let (aop, reg_str) = if let Some(r) = inner.strip_suffix("++") {
        (0_u16, r)
    } else if let Some(r) = inner.strip_suffix("--") {
        (1_u16, r)
    } else {
        (2_u16, inner)
    };
    let base = parse_reg(reg_str).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    Ok((aop, base, 0))
}

fn encode_load(lhs: &str, rhs: &str) -> Result<Vec<u8>> {
    let (rhs, z_ext) = if let Some(s) = rhs.strip_suffix("(z)") {
        (s.trim(), Some(0_u16))
    } else if let Some(s) = rhs.strip_suffix("(x)") {
        (s.trim(), Some(1_u16))
    } else {
        (rhs, None)
    };
    let (sz, mem_str) = if let Some(rest) = rhs.strip_prefix("w ") {
        (1_u16, rest.trim())
    } else if rhs.starts_with("w[") {
        (1_u16, rhs.get(1..).unwrap_or(""))
    } else if let Some(rest) = rhs.strip_prefix("b ") {
        (2_u16, rest.trim())
    } else if rhs.starts_with("b[") {
        (2_u16, rhs.get(1..).unwrap_or(""))
    } else {
        (0_u16, rhs)
    };
    let (aop, base, _) = parse_mem_expr(mem_str)?;
    // Check I-reg DSP halfword load `rD.l = w [iN]` / `rD.h = w [iN]`
    if let Some(ireg) = base.ireg() {
        let (reg_str, mode) = if let Some(r) = lhs.strip_suffix(".l") {
            (r, 1_u16)
        } else if let Some(r) = lhs.strip_suffix(".h") {
            (r, 2_u16)
        } else {
            (lhs, 0_u16)
        };
        let d = parse_reg(reg_str)
            .and_then(Reg::dreg)
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        return Ok(emit16(0x9c00 | (aop << 7) | (mode << 5) | (ireg << 3) | d));
    }
    let ptr = base.preg().ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let dst = parse_reg(lhs).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    if sz == 0 {
        if z_ext.is_some() {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        if let Some(d) = dst.dreg() {
            return Ok(emit16(0x9000 | (aop << 7) | (ptr << 3) | d));
        }
        if let Some(p) = dst.preg() {
            return Ok(emit16(0x9040 | (aop << 7) | (ptr << 3) | p));
        }
        if ptr == 6 && aop == 0 {
            return Ok(emit16(0x0100 | dst.all_code()));
        }
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let d = dst.dreg().ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let z = z_ext.ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    Ok(emit16(
        0x9000 | (sz << 10) | (aop << 7) | (z << 6) | (ptr << 3) | d,
    ))
}

fn encode_store(lhs: &str, rhs: &str) -> Result<Vec<u8>> {
    let (sz, mem_str) = if let Some(rest) = lhs.strip_prefix("w ") {
        (1_u16, rest.trim())
    } else if lhs.starts_with("w[") {
        (1_u16, lhs.get(1..).unwrap_or(""))
    } else if let Some(rest) = lhs.strip_prefix("b ") {
        (2_u16, rest.trim())
    } else if lhs.starts_with("b[") {
        (2_u16, lhs.get(1..).unwrap_or(""))
    } else {
        (0_u16, lhs)
    };
    let (aop, base, _) = parse_mem_expr(mem_str)?;
    if let Some(ireg) = base.ireg() {
        let (reg_str, mode) = if let Some(r) = rhs.strip_suffix(".l") {
            (r, 1_u16)
        } else if let Some(r) = rhs.strip_suffix(".h") {
            (r, 2_u16)
        } else {
            (rhs, 0_u16)
        };
        let d = parse_reg(reg_str)
            .and_then(Reg::dreg)
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        return Ok(emit16(0x9e00 | (aop << 7) | (mode << 5) | (ireg << 3) | d));
    }
    let ptr = base.preg().ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let src = parse_reg(rhs).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    if sz == 0 {
        if let Some(d) = src.dreg() {
            return Ok(emit16(0x9200 | (aop << 7) | (ptr << 3) | d));
        }
        if let Some(p) = src.preg() {
            return Ok(emit16(0x9240 | (aop << 7) | (ptr << 3) | p));
        }
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let d = src.dreg().ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    Ok(emit16(0x9200 | (sz << 10) | (aop << 7) | (ptr << 3) | d))
}

fn try_encode_half_imm(lhs: &str, rhs: &str) -> Result<Option<Vec<u8>>> {
    if let Some(base) = lhs.strip_suffix(".l") {
        let reg = parse_reg(base).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let imm = parse_imm16(rhs)?;
        return Ok(Some(emit32(0xe100 | reg.all_code(), imm)));
    }
    if let Some(base) = lhs.strip_suffix(".h") {
        let reg = parse_reg(base).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let imm = parse_imm16(rhs)?;
        return Ok(Some(emit32(0xe140 | reg.all_code(), imm)));
    }
    Ok(None)
}

fn parse_imm16(text: &str) -> Result<u16> {
    let v = parse_int(text)?;
    if let Ok(u) = u16::try_from(v) {
        Ok(u)
    } else if let Ok(i) = i16::try_from(v) {
        Ok(i.cast_unsigned())
    } else {
        Err(Error::new(ErrorKind::UnsupportedForm))
    }
}

fn encode_reg_alu(lhs: &str, rhs: &str) -> Result<Vec<u8>> {
    let dst = parse_reg(lhs).ok_or(Error::new(ErrorKind::UnsupportedForm))?;

    // Immediate load: `rD = imm (x)` / `rD = imm (z)` / `pD = imm (x)` / `pD = imm (z)`
    if let Some(imm_str) = rhs.strip_suffix("(z)") {
        let imm = parse_imm16(imm_str)?;
        return Ok(emit32(0xe180 | dst.all_code(), imm));
    }
    if let Some(imm_str) = rhs.strip_suffix("(x)") {
        let imm = parse_int(imm_str)?;
        if (-64..=63).contains(&imm) {
            let imm7 = u16::try_from(imm & 0x7f).unwrap_or(0);
            if let Some(d) = dst.dreg() {
                return Ok(emit16(0x6000 | (imm7 << 3) | d));
            }
            if let Some(p) = dst.preg() {
                return Ok(emit16(0x6800 | (imm7 << 3) | p));
            }
        }
        let imm16 = parse_imm16(imm_str)?;
        return Ok(emit32(0xe1c0 | dst.all_code(), imm16));
    }

    // Unary ALU: `rD = ~rS`, `rD = -rS`
    if let Some(src_str) = rhs.strip_prefix('~') {
        let d = dst.dreg().ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let s = parse_reg(src_str)
            .and_then(Reg::dreg)
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        return Ok(emit16(0x43c0 | (s << 3) | d));
    }
    if let Some(src_str) = rhs.strip_prefix('-')
        && let Some(s) = parse_reg(src_str).and_then(Reg::dreg)
    {
        let d = dst.dreg().ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        return Ok(emit16(0x4300 | (s << 3) | d));
    }

    // Rotate: `rD = rot rS by imm`
    if let Some(rest) = rhs.strip_prefix("rot ") {
        let (src_str, imm_str) = rest
            .split_once(" by ")
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let d = dst.dreg().ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let s = parse_reg(src_str)
            .and_then(Reg::dreg)
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let imm = parse_int(imm_str)?;
        if !(-32..=31).contains(&imm) {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        let imm6 = u16::try_from(imm & 0x3f).unwrap_or(0);
        return Ok(emit32(0xc682, 0xc000 | (d << 9) | (imm6 << 3) | s));
    }

    // Plain register move: `reg = reg`
    if let Some(src) = parse_reg(rhs) {
        return Ok(emit16(
            0x3000
                | (u16::from(dst.grp) << 9)
                | (u16::from(src.grp) << 6)
                | (u16::from(dst.reg) << 3)
                | u16::from(src.reg),
        ));
    }

    // 32-bit DSP add/sub with (ns)/(s)
    if let Some(expr) = rhs.strip_suffix("(ns)") {
        return encode_dsp32_add_sub(dst, expr.trim(), 0);
    }
    if let Some(expr) = rhs.strip_suffix("(s)") {
        return encode_dsp32_add_sub(dst, expr.trim(), 1);
    }

    // Shifts: `rD = rS <<< imm`, `rD = rS >>> imm`, `rD = rS << imm`, `rD = rS >> imm`,
    // `pD = pS << 1`, `pD = pS << 2`, `pD = pS >> 1`, `pD = pS >> 2`
    if let Some(bytes) = try_encode_shift_expr(dst, rhs)? {
        return Ok(bytes);
    }

    // 3-op ALU: `rD = rA + rB`, `rD = rA - rB`, `rD = rA & rB`, `rD = rA | rB`, `rD = rA ^ rB`, `pD = pA + pB`
    encode_comp3op(dst, rhs)
}

fn encode_dsp32_add_sub(dst: Reg, expr: &str, sat: u16) -> Result<Vec<u8>> {
    let d = dst.dreg().ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let (is_sub, a_str, b_str) = if let Some((a, b)) = expr.split_once(" + ") {
        (0_u16, a, b)
    } else if let Some((a, b)) = expr.split_once(" - ") {
        (1_u16, a, b)
    } else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let a = parse_reg(a_str)
        .and_then(Reg::dreg)
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let b = parse_reg(b_str)
        .and_then(Reg::dreg)
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let hw1 = (is_sub << 14) | (sat << 13) | (d << 9) | (a << 3) | b;
    Ok(emit32(0xc404, hw1))
}

fn try_encode_shift_expr(dst: Reg, rhs: &str) -> Result<Option<Vec<u8>>> {
    if let Some((src_str, amt_str)) = rhs.split_once(">>>") {
        let d = dst.dreg().ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let s = parse_reg(src_str)
            .and_then(Reg::dreg)
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let amt = parse_int(amt_str)?;
        if !(0..=32).contains(&amt) {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        let imm6 = u16::try_from((-amt) & 0x3f).unwrap_or(0);
        return Ok(Some(emit32(0xc682, (d << 9) | (imm6 << 3) | s)));
    }
    if let Some((src_str, amt_str)) = rhs.split_once("<<<") {
        let d = dst.dreg().ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let s = parse_reg(src_str)
            .and_then(Reg::dreg)
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let amt = parse_int(amt_str)?;
        if !(0..=31).contains(&amt) {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        let imm6 = u16::try_from(amt).unwrap_or(0);
        return Ok(Some(emit32(0xc682, (d << 9) | (imm6 << 3) | s)));
    }
    if let Some((src_str, amt_str)) = rhs.split_once("<<") {
        let amt = parse_int(amt_str)?;
        if let (Some(dp), Some(sp)) = (dst.preg(), parse_reg(src_str).and_then(Reg::preg)) {
            if amt == 1 {
                return Ok(Some(emit16(0x5a00 | (dp << 6) | (sp << 3) | sp)));
            }
            if amt == 2 {
                return Ok(Some(emit16(0x4440 | (sp << 3) | dp)));
            }
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        let d = dst.dreg().ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let s = parse_reg(src_str)
            .and_then(Reg::dreg)
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        if !(0..=31).contains(&amt) {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        let imm6 = u16::try_from(amt).unwrap_or(0);
        return Ok(Some(emit32(0xc682, 0x8000 | (d << 9) | (imm6 << 3) | s)));
    }
    if let Some((src_str, amt_str)) = rhs.split_once(">>") {
        let amt = parse_int(amt_str)?;
        if let (Some(dp), Some(sp)) = (dst.preg(), parse_reg(src_str).and_then(Reg::preg)) {
            if amt == 1 {
                return Ok(Some(emit16(0x4500 | (sp << 3) | dp)));
            }
            if amt == 2 {
                return Ok(Some(emit16(0x44c0 | (sp << 3) | dp)));
            }
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        let d = dst.dreg().ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let s = parse_reg(src_str)
            .and_then(Reg::dreg)
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        if !(0..=32).contains(&amt) {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        let imm6 = u16::try_from((-amt) & 0x3f).unwrap_or(0);
        return Ok(Some(emit32(0xc682, 0x8000 | (d << 9) | (imm6 << 3) | s)));
    }
    Ok(None)
}

fn encode_comp3op(dst: Reg, rhs: &str) -> Result<Vec<u8>> {
    let (opc, a_str, b_str) = if let Some((a, b)) = rhs.split_once(" + ") {
        (0_u16, a, b)
    } else if let Some((a, b)) = rhs.split_once(" - ") {
        (1_u16, a, b)
    } else if let Some((a, b)) = rhs.split_once(" & ") {
        (2_u16, a, b)
    } else if let Some((a, b)) = rhs.split_once(" | ") {
        (3_u16, a, b)
    } else if let Some((a, b)) = rhs.split_once(" ^ ") {
        (4_u16, a, b)
    } else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    if opc == 0
        && let (Some(dp), Some(ap), Some(bp)) = (
            dst.preg(),
            parse_reg(a_str).and_then(Reg::preg),
            parse_reg(b_str).and_then(Reg::preg),
        )
    {
        return Ok(emit16(0x5a00 | (dp << 6) | (bp << 3) | ap));
    }
    let d = dst.dreg().ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let a = parse_reg(a_str)
        .and_then(Reg::dreg)
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let b = parse_reg(b_str)
        .and_then(Reg::dreg)
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    Ok(emit16(0x5000 | (opc << 9) | (d << 6) | (b << 3) | a))
}
