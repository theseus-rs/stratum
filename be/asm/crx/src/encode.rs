use crate::tables::{
    ALU_OPS, CMPB_CCS, EXCP_VECS, EXT3008_OPS, PREG_TABLE, ZERO_OPS, encode_cst4, hw1_le, hw2_le,
    hw3_le, parse_cc, parse_size_suffix,
};
use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{AsmModule, Error, Expr, Instruction, MemoryOperand, Operand, Result};

pub(crate) fn encode(module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
    let mnem = module.resolve(instruction.mnemonic)?;
    let ops = instruction.operands.as_slice();

    if mnem.eq_ignore_ascii_case("insn8") {
        let v = single_imm(ops)?;
        let byte = u8::try_from(v).map_err(|_| Error::ValueOutOfRange("crx insn8"))?;
        return Ok(vec![byte]);
    }
    if mnem.eq_ignore_ascii_case("insn16") {
        let v = single_imm(ops)?;
        let word = u16::try_from(v).map_err(|_| Error::ValueOutOfRange("crx insn16"))?;
        return Ok(hw1_le(word));
    }

    for &(name, code) in ZERO_OPS {
        if mnem.eq_ignore_ascii_case(name) {
            if !ops.is_empty() {
                return Err(Error::Malformed("crx zero-op operand count"));
            }
            return Ok(hw1_le(code));
        }
    }
    if let Some(bytes) = encode_control_and_branch(module, mnem, ops)? {
        return Ok(bytes);
    }
    if let Some(bytes) = encode_load_stor_bit(module, mnem, ops)? {
        return Ok(bytes);
    }
    if let Some(bytes) = encode_stack_sys_cop(module, mnem, ops)? {
        return Ok(bytes);
    }
    if let Some(bytes) = encode_alu_shift_ext(module, mnem, ops)? {
        return Ok(bytes);
    }
    Err(Error::Unsupported("crx instruction"))
}

fn encode_control_and_branch(
    module: &AsmModule,
    mnem: &str,
    ops: &[Operand],
) -> Result<Option<Vec<u8>>> {
    let lower = mnem.to_ascii_lowercase();
    if lower == "excp" {
        let [o0] = ops else {
            return Err(Error::Malformed("crx excp operand count"));
        };
        let vec4 = match o0 {
            Operand::Register(reg) => parse_excp_vec(module.resolve(reg.name)?)?,
            _ => u16_range(imm_val(o0)?, 0, 15, "crx excp")?,
        };
        return Ok(Some(hw1_le(0xFFF0 | vec4)));
    }
    if lower == "br" {
        return Ok(Some(encode_bcc(0xE, ops)?));
    }
    if let Some(suf) = lower.strip_prefix('b')
        && let Some(cc) = parse_cc(suf)
    {
        return Ok(Some(encode_bcc(cc, ops)?));
    }
    if matches!(lower.as_str(), "dbnzb" | "dbnzw" | "dbnzd" | "bal") {
        let [o0, o1] = ops else {
            return Err(Error::Malformed("crx dbnz/bal operand count"));
        };
        let sub = match lower.as_str() {
            "dbnzb" => 4_u16,
            "dbnzw" => 5,
            "dbnzd" => 6,
            _ => 7,
        };
        let reg = gpr_op(module, o0)?;
        let d = halfword_disp(imm_val(o1)?)?;
        if (-32768..=32767).contains(&d) {
            #[expect(clippy::cast_sign_loss, reason = "masked to 16 bits")]
            let d16 = (d & 0xFFFF) as u16;
            return Ok(Some(hw2_le(0x3000 | (sub << 4) | reg, d16)));
        }
        let (hi, lo) = split_i32(d);
        return Ok(Some(hw3_le(0x3100 | (sub << 4) | reg, hi, lo)));
    }
    if let Some(rest) = lower.strip_prefix("cmpb")
        && let Some((cc_s, sz)) = parse_size_suffix(rest)
        && let Some(cc) = parse_cc(cc_s)
        && CMPB_CCS.contains(&cc)
    {
        return Ok(Some(encode_cmpb(module, sz, cc, ops)?));
    }
    encode_jump_set_cmov(module, &lower, ops)
}

fn encode_jump_set_cmov(
    module: &AsmModule,
    lower: &str,
    ops: &[Operand],
) -> Result<Option<Vec<u8>>> {
    if lower == "jump" {
        let [o0] = ops else {
            return Err(Error::Malformed("crx jump operand count"));
        };
        return Ok(Some(hw1_le(0xBAE0 | gpr_op(module, o0)?)));
    }
    if let Some(suf) = lower.strip_prefix('j')
        && let Some(cc) = parse_cc(suf)
    {
        let [o0] = ops else {
            return Err(Error::Malformed("crx jcc operand count"));
        };
        return Ok(Some(hw1_le(0xBA00 | (cc << 4) | gpr_op(module, o0)?)));
    }
    if let Some(suf) = lower.strip_prefix('s')
        && let Some(cc) = parse_cc(suf)
    {
        let [o0] = ops else {
            return Err(Error::Malformed("crx scc operand count"));
        };
        return Ok(Some(hw1_le(0xBB00 | (cc << 4) | gpr_op(module, o0)?)));
    }
    if let Some(rest) = lower.strip_prefix("cmov")
        && let Some(cc_s) = rest.strip_suffix('d')
        && let Some(cc) = parse_cc(cc_s)
    {
        let [o0, o1] = ops else {
            return Err(Error::Malformed("crx cmov operand count"));
        };
        let rs = gpr_op(module, o0)?;
        let rd = gpr_op(module, o1)?;
        return Ok(Some(hw2_le(0x3008, 0x7000 | (cc << 8) | (rs << 4) | rd)));
    }
    if lower == "jal" {
        return match ops {
            [o0] => Ok(Some(hw1_le(0xFF80 | gpr_op(module, o0)?))),
            [o0, o1] => {
                let rlink = gpr_op(module, o0)?;
                let rtarget = gpr_op(module, o1)?;
                Ok(Some(hw2_le(0x3008, 0x3700 | (rlink << 4) | rtarget)))
            }
            _ => Err(Error::Malformed("crx jal operand count")),
        };
    }
    if lower == "jalid" {
        let [o0, o1] = ops else {
            return Err(Error::Malformed("crx jalid operand count"));
        };
        let rlink = gpr_op(module, o0)?;
        let rtarget = gpr_op(module, o1)?;
        return Ok(Some(hw2_le(0x3008, 0x3300 | (rlink << 4) | rtarget)));
    }
    Ok(None)
}

fn encode_bcc(cc: u16, ops: &[Operand]) -> Result<Vec<u8>> {
    let d = halfword_disp(single_imm(ops)?)?;
    if (-128..=125).contains(&d) {
        #[expect(clippy::cast_sign_loss, reason = "masked to 8 bits")]
        let d8 = (d & 0xFF) as u16;
        return Ok(hw1_le(0x7000 | (cc << 8) | d8));
    }
    if (-32768..=32767).contains(&d) {
        #[expect(clippy::cast_sign_loss, reason = "masked to 16 bits")]
        let d16 = (d & 0xFFFF) as u16;
        return Ok(hw2_le(0x707E | (cc << 8), d16));
    }
    let (hi, lo) = split_i32(d);
    Ok(hw3_le(0x707F | (cc << 8), hi, lo))
}

fn encode_cmpb(module: &AsmModule, sz: u16, cc: u16, ops: &[Operand]) -> Result<Vec<u8>> {
    let [o0, o1, o2] = ops else {
        return Err(Error::Malformed("crx cmpb operand count"));
    };
    let (sz_base, op1) = if let Operand::Register(_) = o0 {
        (0x8 + sz, gpr_op(module, o0)?)
    } else {
        let raw = imm_val(o0)?;
        let val = if sz == 2 {
            wrap_i32(raw, "crx cmpb cst4")?
        } else {
            raw
        };
        let c4 = encode_cst4(val).ok_or(Error::ValueOutOfRange("crx cmpb cst4"))?;
        (0xC + sz, c4)
    };
    let r2 = gpr_op(module, o1)?;
    let d = halfword_disp(imm_val(o2)?)?;
    if (-128..=127).contains(&d) {
        #[expect(clippy::cast_sign_loss, reason = "masked to 8 bits")]
        let d8 = (d & 0xFF) as u16;
        return Ok(hw2_le(
            0x3000 | (sz_base << 4) | op1,
            (r2 << 12) | (cc << 8) | d8,
        ));
    }
    if !(-(1_i128 << 23)..=(1_i128 << 23) - 1).contains(&d) {
        return Err(Error::ValueOutOfRange("crx cmpb disp24"));
    }
    #[expect(clippy::cast_sign_loss, reason = "masked to 8 and 16 bits")]
    let hi8 = ((d >> 16) & 0xFF) as u16;
    #[expect(clippy::cast_sign_loss, reason = "masked to 16 bits")]
    let lo16 = (d & 0xFFFF) as u16;
    Ok(hw3_le(
        0x3100 | (sz_base << 4) | op1,
        (r2 << 12) | (cc << 8) | hi8,
        lo16,
    ))
}

fn encode_load_stor_bit(
    module: &AsmModule,
    name: &str,
    ops: &[Operand],
) -> Result<Option<Vec<u8>>> {
    let lower = name.to_ascii_lowercase();
    if let Some((head, sz)) = parse_size_suffix(&lower) {
        if head == "load" {
            let [Operand::Memory(addr), o1] = ops else {
                return Err(Error::Malformed("crx load operand count"));
            };
            let rd = gpr_op(module, o1)?;
            return Ok(Some(encode_load_stor_reg(module, sz, false, rd, addr)?));
        }
        if head == "stor" {
            let [o0, Operand::Memory(addr)] = ops else {
                return Err(Error::Malformed("crx stor operand count"));
            };
            if let Operand::Register(_) = o0 {
                let rs = gpr_op(module, o0)?;
                return Ok(Some(encode_load_stor_reg(module, sz, true, rs, addr)?));
            }
            let u4 = u16_range(imm_val(o0)?, 0, 15, "crx stor uimm4")?;
            return Ok(Some(encode_stor_imm4(module, sz, u4, addr)?));
        }
        if matches!(head, "cbit" | "sbit" | "tbit") {
            let kind = match head {
                "cbit" => 0_u16,
                "sbit" => 1,
                _ => 2,
            };
            return Ok(Some(encode_bit_op(module, kind, sz, ops)?));
        }
    }
    Ok(None)
}

fn encode_load_stor_reg(
    module: &AsmModule,
    sz: u16,
    is_store: bool,
    reg: u16,
    mem: &MemoryOperand,
) -> Result<Vec<u8>> {
    let base_reg_nib = if is_store { 0xC + sz } else { 0x8 + sz };
    let p_ext32 = if is_store { 0x3400_u16 } else { 0x3200 };
    let p_ext48 = if is_store { 0x3500_u16 } else { 0x3300 };

    if let Some(idx) = &mem.index {
        let rb = indexed_base(module, mem)?;
        let ri = parse_gpr(module.resolve(idx.name)?)?;
        let sc2 = encode_scale(mem.scale)?;
        let disp = mem_disp(mem)?;
        return encode_indexed(p_ext32, p_ext48, ((0xC + sz) << 4) | reg, rb, ri, sc2, disp);
    }

    let disp = mem_disp(mem)?;
    let Some(base) = &mem.base else {
        if mem.scale != 1 {
            return Err(Error::Unsupported("crx abs32 scale"));
        }
        let (hi, lo) = split_i32(disp);
        return Ok(hw3_le(p_ext48 | (sz << 4) | reg, hi, lo));
    };
    let rb = parse_gpr(module.resolve(base.name)?)?;
    if mem.scale == 2 {
        let d12 = simm12(disp)?;
        return Ok(hw2_le(p_ext32 | ((0x8 + sz) << 4) | reg, (rb << 12) | d12));
    }
    if mem.scale != 1 {
        return Err(Error::Unsupported("crx memory scale"));
    }
    let step = 1_i128 << sz;
    if disp >= 0 && disp <= 13 * step && (disp & (step - 1)) == 0 {
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "checked 0..=13"
        )]
        let u = (disp >> sz) as u16;
        return Ok(hw1_le((base_reg_nib << 12) | (reg << 8) | (u << 4) | rb));
    }
    if (-32768..=32767).contains(&disp) {
        #[expect(clippy::cast_sign_loss, reason = "masked to 16 bits")]
        let d16 = (disp & 0xFFFF) as u16;
        return Ok(hw2_le((base_reg_nib << 12) | (reg << 8) | 0xE0 | rb, d16));
    }
    let (hi, lo) = split_i32(disp);
    Ok(hw3_le(
        (base_reg_nib << 12) | (reg << 8) | 0xF0 | rb,
        hi,
        lo,
    ))
}

fn encode_stor_imm4(module: &AsmModule, sz: u16, u4: u16, mem: &MemoryOperand) -> Result<Vec<u8>> {
    let disp = mem_disp(mem)?;
    if let Some(idx) = &mem.index {
        let rb = indexed_base(module, mem)?;
        let ri = parse_gpr(module.resolve(idx.name)?)?;
        let sc2 = encode_scale(mem.scale)?;
        return encode_indexed(0x3600, 0x3700, ((0xC + sz) << 4) | u4, rb, ri, sc2, disp);
    }
    let Some(base) = &mem.base else {
        if mem.scale != 1 {
            return Err(Error::Unsupported("crx abs32 scale"));
        }
        let (hi, lo) = split_i32(disp);
        return Ok(hw3_le(0x3700 | (sz << 4) | u4, hi, lo));
    };
    let rb = parse_gpr(module.resolve(base.name)?)?;
    if mem.scale == 2 {
        let d12 = simm12(disp)?;
        return Ok(hw2_le(0x3680 | (sz << 4) | u4, (rb << 12) | d12));
    }
    if mem.scale != 1 {
        return Err(Error::Unsupported("crx stor imm4 scale"));
    }
    if (-2048..=2047).contains(&disp) {
        let d12 = simm12(disp)?;
        return Ok(hw2_le(0x3640 | (sz << 4) | u4, (rb << 12) | d12));
    }
    let (hi12, lo16) = split_simm28(disp)?;
    Ok(hw3_le(0x3740 | (sz << 4) | u4, (rb << 12) | hi12, lo16))
}

fn encode_bit_op(module: &AsmModule, kind: u16, sz: u16, ops: &[Operand]) -> Result<Vec<u8>> {
    let [o0, o1] = ops else {
        return Err(Error::Malformed("crx bit-op operand count"));
    };
    let max_pos = match sz {
        0 => 7,
        1 => 15,
        _ => 31,
    };
    if let Operand::Register(_) = o1 {
        if sz != 2 {
            return Err(Error::Unsupported("crx register bit-op requires dword"));
        }
        let rd = gpr_op(module, o1)?;
        if let Operand::Register(_) = o0 {
            let rs = gpr_op(module, o0)?;
            return Ok(hw2_le(0x3008, ((0x38 + kind) << 8) | (rs << 4) | rd));
        }
        let pos = u16_range(imm_val(o0)?, 0, 31, "crx bit pos")?;
        let base = match kind {
            0 => 0xF600_u16,
            1 => 0xF800,
            _ => 0xFA00,
        };
        return Ok(hw2_le(0x3008, base | (pos << 4) | rd));
    }

    let Operand::Memory(mem) = o1 else {
        return Err(Error::Unsupported("crx bit-op target"));
    };
    let pos = u16_range(imm_val(o0)?, 0, max_pos, "crx bit pos")?;
    let disp = mem_disp(mem)?;

    if mem.index.is_none()
        && mem.scale == 1
        && disp == 0
        && let Some(base) = &mem.base
    {
        let rb = parse_gpr(module.resolve(base.name)?)?;
        let short_base = match (sz, kind) {
            (0, 0) => 0xFE00_u16,
            (0, 1) => 0xFE80,
            (0, _) => 0xFF00,
            (1, 0) => 0xBD00,
            (1, 1) => 0xBE00,
            (1, _) => 0xBF00,
            (_, 0) => 0xF600,
            (_, 1) => 0xF800,
            (_, _) => 0xFA00,
        };
        return Ok(hw1_le(short_base | (pos << 4) | rb));
    }

    let bsel = match (sz, kind) {
        (0, 0) => pos,
        (0, 1) => 0x08 | pos,
        (0, _) => 0x10 | pos,
        (1, 0) => 0x20 | pos,
        (1, 1) => 0x30 | pos,
        (1, _) => 0x40 | pos,
        (_, 0) => 0x60 | pos,
        (_, 1) => 0x80 | pos,
        (_, _) => 0xA0 | pos,
    };
    if let Some(idx) = &mem.index {
        let rb = indexed_base(module, mem)?;
        let ri = parse_gpr(module.resolve(idx.name)?)?;
        let sc2 = encode_scale(mem.scale)?;
        return encode_indexed(0x3C00, 0x3D00, bsel, rb, ri, sc2, disp);
    }
    if mem.scale != 1 {
        return Err(Error::Unsupported("crx bit memory scale"));
    }
    let Some(base) = &mem.base else {
        let (hi, lo) = split_i32(disp);
        return Ok(hw3_le(0x3900 | bsel, hi, lo));
    };
    let rb = parse_gpr(module.resolve(base.name)?)?;
    if (-2048..=2047).contains(&disp) {
        return Ok(hw2_le(0x3A00 | bsel, (rb << 12) | simm12(disp)?));
    }
    let (hi12, lo16) = split_simm28(disp)?;
    Ok(hw3_le(0x3B00 | bsel, (rb << 12) | hi12, lo16))
}

fn encode_stack_sys_cop(
    module: &AsmModule,
    mnem: &str,
    ops: &[Operand],
) -> Result<Option<Vec<u8>>> {
    let lower = mnem.to_ascii_lowercase();
    match lower.as_str() {
        "push" => match ops {
            [o0] => return Ok(Some(hw1_le(0xFFB0 | gpr_op(module, o0)?))),
            [o0, o1] => return Ok(Some(encode_multi(module, 0x3460, o0, o1, false)?)),
            _ => return Err(Error::Malformed("crx push operand count")),
        },
        "pop" => match ops {
            [o0] => return Ok(Some(hw1_le(0xFFC0 | gpr_op(module, o0)?))),
            [o0, o1] => return Ok(Some(encode_multi(module, 0x3240, o0, o1, false)?)),
            _ => return Err(Error::Malformed("crx pop operand count")),
        },
        "popret" => match ops {
            [o0] => return Ok(Some(hw1_le(0xFFD0 | gpr_op(module, o0)?))),
            [o0, o1] => return Ok(Some(encode_multi(module, 0x3260, o0, o1, true)?)),
            _ => return Err(Error::Malformed("crx popret operand count")),
        },
        "loadm" => return Ok(Some(encode_multi_pair(module, 0x3240, ops, false)?)),
        "loadma" => return Ok(Some(encode_multi_pair(module, 0x3250, ops, false)?)),
        "storm" => return Ok(Some(encode_multi_pair(module, 0x3440, ops, false)?)),
        "storma" => return Ok(Some(encode_multi_pair(module, 0x3450, ops, false)?)),
        "pushx" => return Ok(Some(encode_multi_pair(module, 0x3470, ops, true)?)),
        "getrfid" => {
            let [o0] = ops else {
                return Err(Error::Malformed("crx getrfid operand count"));
            };
            return Ok(Some(hw1_le(0xFF90 | gpr_op(module, o0)?)));
        }
        "setrfid" => {
            let [o0] = ops else {
                return Err(Error::Malformed("crx setrfid operand count"));
            };
            return Ok(Some(hw1_le(0xFFA0 | gpr_op(module, o0)?)));
        }
        "mtpr" => {
            let [o0, o1] = ops else {
                return Err(Error::Malformed("crx mtpr operand count"));
            };
            let rs = gpr_op(module, o0)?;
            let preg = preg_op(module, o1)?;
            return Ok(Some(hw2_le(0x3009, (rs << 8) | preg)));
        }
        "mfpr" => {
            let [o0, o1] = ops else {
                return Err(Error::Malformed("crx mfpr operand count"));
            };
            let preg = preg_op(module, o0)?;
            let rd = gpr_op(module, o1)?;
            return Ok(Some(hw2_le(0x300A, (preg << 8) | rd)));
        }
        "cinv" => {
            let mask = u16_range(single_imm(ops)?, 0, 15, "crx cinv")?;
            return Ok(Some(hw2_le(0x3010, mask)));
        }
        _ => {}
    }
    encode_cop(module, &lower, ops)
}

fn encode_cop(module: &AsmModule, lower: &str, ops: &[Operand]) -> Result<Option<Vec<u8>>> {
    match lower {
        "cpi" => match ops {
            [o0, o1] => {
                let cpid = u16_range(imm_val(o0)?, 0, 15, "crx cpid")?;
                let i1 = imm16_u_or_s(imm_val(o1)?)?;
                return Ok(Some(hw2_le(0x3010 | cpid, i1)));
            }
            [o0, o1, o2] => {
                let cpid = u16_range(imm_val(o0)?, 0, 15, "crx cpid")?;
                let i1 = imm16_u_or_s(imm_val(o1)?)?;
                let i2 = imm16_u_or_s(imm_val(o2)?)?;
                return Ok(Some(hw3_le(0x3110 | cpid, i1, i2)));
            }
            _ => return Err(Error::Malformed("crx cpi operand count")),
        },
        "mtcr" | "mfcr" | "mtcsr" | "mfcsr" | "ldcr" | "stcr" | "ldcsr" | "stcsr" => {
            let [o0, o1, o2] = ops else {
                return Err(Error::Malformed("crx cop reg operand count"));
            };
            let cpid = u16_range(imm_val(o0)?, 0, 15, "crx cpid")?;
            let hw1 = match lower {
                "mtcr" => 0x3000 | (gpr_op(module, o1)? << 4) | cop_reg_op(module, o2, false)?,
                "mfcr" => 0x3100 | (cop_reg_op(module, o1, false)? << 4) | gpr_op(module, o2)?,
                "mtcsr" => 0x3200 | (gpr_op(module, o1)? << 4) | cop_reg_op(module, o2, true)?,
                "mfcsr" => 0x3300 | (cop_reg_op(module, o1, true)? << 4) | gpr_op(module, o2)?,
                "ldcr" => 0x3400 | (gpr_op(module, o1)? << 4) | cop_reg_op(module, o2, false)?,
                "stcr" => 0x3500 | (gpr_op(module, o2)? << 4) | cop_reg_op(module, o1, false)?,
                "ldcsr" => 0x3600 | (gpr_op(module, o1)? << 4) | cop_reg_op(module, o2, true)?,
                _ => 0x3700 | (gpr_op(module, o2)? << 4) | cop_reg_op(module, o1, true)?,
            };
            return Ok(Some(hw2_le(0x3010 | cpid, hw1)));
        }
        "loadmcr" | "stormcr" | "loadmcsr" | "stormcsr" => {
            let [o0, o1, o2] = ops else {
                return Err(Error::Malformed("crx cop multi operand count"));
            };
            let cpid = u16_range(imm_val(o0)?, 0, 15, "crx cpid")?;
            let rb = gpr_op(module, o1)?;
            let mask16 = u16_range(imm_val(o2)?, 0, 0xFFFF, "crx cop mask16")?;
            let sub = match lower {
                "loadmcr" => 0x3000_u16,
                "stormcr" => 0x3010,
                "loadmcsr" => 0x3020,
                _ => 0x3030,
            };
            return Ok(Some(hw3_le(0x3110 | cpid, sub | rb, mask16)));
        }
        "bcop" => {
            let [o0, o1, o2] = ops else {
                return Err(Error::Malformed("crx bcop operand count"));
            };
            let cc4 = u16_range(imm_val(o0)?, 0, 15, "crx bcop cc4")?;
            let cpid = u16_range(imm_val(o1)?, 0, 15, "crx cpid")?;
            let d = halfword_disp(imm_val(o2)?)?;
            if (-128..=127).contains(&d) {
                #[expect(clippy::cast_sign_loss, reason = "masked to 8 bits")]
                let d8 = (d & 0xFF) as u16;
                return Ok(Some(hw2_le(0x3010 | cpid, 0x7000 | (cc4 << 8) | d8)));
            }
            if !(-(1_i128 << 23)..=(1_i128 << 23) - 1).contains(&d) {
                return Err(Error::ValueOutOfRange("crx bcop disp24"));
            }
            #[expect(clippy::cast_sign_loss, reason = "masked to 8 and 16 bits")]
            let hi8 = ((d >> 16) & 0xFF) as u16;
            #[expect(clippy::cast_sign_loss, reason = "masked to 16 bits")]
            let lo16 = (d & 0xFFFF) as u16;
            return Ok(Some(hw3_le(0x3110 | cpid, 0x7000 | (cc4 << 8) | hi8, lo16)));
        }
        "cpdop" => match ops {
            [o0, o1, o2, o3] => {
                let cpid = u16_range(imm_val(o0)?, 0, 15, "crx cpid")?;
                let op4 = u16_range(imm_val(o1)?, 0, 15, "crx cpdop op4")?;
                let r1 = gpr_op(module, o2)?;
                let r2 = gpr_op(module, o3)?;
                return Ok(Some(hw2_le(
                    0x3010 | cpid,
                    0xB000 | (op4 << 8) | (r1 << 4) | r2,
                )));
            }
            [o0, o1, o2, o3, o4] => {
                let cpid = u16_range(imm_val(o0)?, 0, 15, "crx cpid")?;
                let op4 = u16_range(imm_val(o1)?, 0, 15, "crx cpdop op4")?;
                let r1 = gpr_op(module, o2)?;
                let r2 = gpr_op(module, o3)?;
                let i16 = imm16_u_or_s(imm_val(o4)?)?;
                return Ok(Some(hw3_le(
                    0x3110 | cpid,
                    0xB000 | (op4 << 8) | (r1 << 4) | r2,
                    i16,
                )));
            }
            _ => return Err(Error::Malformed("crx cpdop operand count")),
        },
        _ => {}
    }
    Ok(None)
}

fn encode_alu_shift_ext(
    module: &AsmModule,
    mnem: &str,
    ops: &[Operand],
) -> Result<Option<Vec<u8>>> {
    let lower = mnem.to_ascii_lowercase();
    if lower == "ram" || lower == "rim" {
        let [o0, o1, o2, o3, o4] = ops else {
            return Err(Error::Malformed("crx ram/rim operand count"));
        };
        let is_rim = u16::from(lower == "rim");
        let sh5 = u16_range(imm_val(o0)?, 0, 31, "crx sh5")?;
        let hi5 = u16_range(imm_val(o1)?, 0, 31, "crx hi5")?;
        let lo5 = u16_range(imm_val(o2)?, 0, 31, "crx lo5")?;
        let rs = gpr_op(module, o3)?;
        let rd = gpr_op(module, o4)?;
        let hw0 = 0x3E00 | (is_rim << 7) | (sh5 << 2) | (hi5 >> 3);
        let hw1 = ((hi5 & 7) << 13) | (lo5 << 8) | (rs << 4) | rd;
        return Ok(Some(hw2_le(hw0, hw1)));
    }
    for &(name, op8) in EXT3008_OPS {
        if lower == name {
            let [o0, o1] = ops else {
                return Err(Error::Malformed("crx ext operand count"));
            };
            let rs = gpr_op(module, o0)?;
            let rd = gpr_op(module, o1)?;
            return Ok(Some(hw2_le(0x3008, (op8 << 8) | (rs << 4) | rd)));
        }
    }
    let Some((head, sz)) = parse_size_suffix(&lower) else {
        return Ok(None);
    };
    if matches!(head, "sll" | "srl" | "sra" | "rot") {
        let [o0, o1] = ops else {
            return Err(Error::Malformed("crx shift operand count"));
        };
        let rd = gpr_op(module, o1)?;
        if let Operand::Register(_) = o0 {
            let op_nib = match head {
                "sll" => 0xD_u16,
                "srl" => 0xE,
                "sra" => 0xF,
                _ => return Err(Error::Unsupported("crx rot has no register count form")),
            };
            let rs = gpr_op(module, o0)?;
            return Ok(Some(hw1_le(
                ((4 + sz) << 12) | (op_nib << 8) | (rs << 4) | rd,
            )));
        }
        let max_cnt = match sz {
            0 => 7,
            1 => 15,
            _ => 31,
        };
        let cnt = u16_range(imm_val(o0)?, 0, max_cnt, "crx shift count")?;
        if sz == 2 && head == "rot" {
            return Ok(Some(hw2_le(0x3008, 0xF000 | (cnt << 4) | rd)));
        }
        let base = match (sz, head) {
            (0, "sll") => 0xFC00_u16,
            (0, "srl") => 0xFC80,
            (0, "sra") => 0xFD00,
            (0, _) => 0xFD80,
            (1, "sll") => 0xB600,
            (1, "srl") => 0xB700,
            (1, "sra") => 0xB800,
            (1, _) => 0xB900,
            (_, "sll") => 0xF000,
            (_, "srl") => 0xF200,
            (_, _) => 0xF400,
        };
        return Ok(Some(hw1_le(base | (cnt << 4) | rd)));
    }
    encode_binary_alu(module, head, sz, ops)
}

fn encode_binary_alu(
    module: &AsmModule,
    head: &str,
    sz: u16,
    ops: &[Operand],
) -> Result<Option<Vec<u8>>> {
    for &(name, op_nib) in ALU_OPS {
        if head == name {
            let [o0, o1] = ops else {
                return Err(Error::Malformed("crx alu operand count"));
            };
            let rd = gpr_op(module, o1)?;
            if let Operand::Register(_) = o0 {
                let rs = gpr_op(module, o0)?;
                return Ok(Some(hw1_le(
                    ((4 + sz) << 12) | (op_nib << 8) | (rs << 4) | rd,
                )));
            }
            let raw = imm_val(o0)?;
            let imm = if sz == 2 {
                wrap_i32(raw, "crx imm32")?
            } else {
                raw
            };
            if let Some(c4) = encode_cst4(imm) {
                return Ok(Some(hw1_le((sz << 12) | (op_nib << 8) | (c4 << 4) | rd)));
            }
            if sz < 2 {
                let imm16 = imm16_signed(imm)?;
                return Ok(Some(hw2_le((sz << 12) | (op_nib << 8) | 0xE0 | rd, imm16)));
            }
            if (-32768..=32767).contains(&imm) {
                #[expect(clippy::cast_sign_loss, reason = "masked to 16 bits")]
                let imm16 = (imm & 0xFFFF) as u16;
                return Ok(Some(hw2_le(0x20E0 | (op_nib << 8) | rd, imm16)));
            }
            let (hi, lo) = split_i32(imm);
            return Ok(Some(hw3_le(0x20F0 | (op_nib << 8) | rd, hi, lo)));
        }
    }
    Ok(None)
}

fn encode_multi_pair(
    module: &AsmModule,
    base: u16,
    ops: &[Operand],
    forbid_base_in_mask: bool,
) -> Result<Vec<u8>> {
    let [o0, o1] = ops else {
        return Err(Error::Malformed("crx multi-reg operand count"));
    };
    encode_multi(module, base, o0, o1, forbid_base_in_mask)
}

fn encode_multi(
    module: &AsmModule,
    base: u16,
    o0: &Operand,
    o1: &Operand,
    forbid_base_in_mask: bool,
) -> Result<Vec<u8>> {
    let rb = gpr_op(module, o0)?;
    let mask16 = u16_range(imm_val(o1)?, 0, 0xFFFF, "crx reglist mask")?;
    if forbid_base_in_mask && (mask16 & (1_u16 << rb)) != 0 {
        return Err(Error::Unsupported("crx base register in register list"));
    }
    Ok(hw2_le(base | rb, mask16))
}

fn indexed_base(module: &AsmModule, mem: &MemoryOperand) -> Result<u16> {
    let base = mem
        .base
        .as_ref()
        .ok_or(Error::Unsupported("crx indexed base"))?;
    parse_gpr(module.resolve(base.name)?)
}

fn encode_indexed(
    p32: u16,
    p48: u16,
    sel8: u16,
    rb: u16,
    ri: u16,
    sc2: u16,
    disp: i128,
) -> Result<Vec<u8>> {
    let head = (rb << 12) | (ri << 8) | (sc2 << 6);
    if (-32..=31).contains(&disp) {
        #[expect(clippy::cast_sign_loss, reason = "masked to 6 bits")]
        let d6 = (disp & 0x3F) as u16;
        return Ok(hw2_le(p32 | sel8, head | d6));
    }
    if !(-(1_i128 << 21)..=(1_i128 << 21) - 1).contains(&disp) {
        return Err(Error::ValueOutOfRange("crx disp22"));
    }
    #[expect(clippy::cast_sign_loss, reason = "masked to 6 and 16 bits")]
    let hi6 = ((disp >> 16) & 0x3F) as u16;
    #[expect(clippy::cast_sign_loss, reason = "masked to 16 bits")]
    let low16 = (disp & 0xFFFF) as u16;
    Ok(hw3_le(p48 | sel8, head | hi6, low16))
}

fn parse_gpr(name: &str) -> Result<u16> {
    if name.eq_ignore_ascii_case("ra") {
        return Ok(14);
    }
    if name.eq_ignore_ascii_case("sp") {
        return Ok(15);
    }
    let digits = name
        .strip_prefix('r')
        .or_else(|| name.strip_prefix('R'))
        .ok_or(Error::Unsupported("crx gpr"))?;
    let idx: u16 = digits.parse().map_err(|_| Error::Unsupported("crx gpr"))?;
    if idx < 16 {
        Ok(idx)
    } else {
        Err(Error::ValueOutOfRange("crx gpr"))
    }
}

fn gpr_op(module: &AsmModule, op: &Operand) -> Result<u16> {
    let Operand::Register(reg) = op else {
        return Err(Error::Unsupported("crx expected gpr"));
    };
    parse_gpr(module.resolve(reg.name)?)
}

fn cop_reg_op(module: &AsmModule, op: &Operand, special: bool) -> Result<u16> {
    let Operand::Register(reg) = op else {
        return Err(Error::Unsupported("crx expected cop reg"));
    };
    let lower = module.resolve(reg.name)?.to_ascii_lowercase();
    let digits = if special {
        lower.strip_prefix("cs")
    } else {
        lower.strip_prefix('c')
    }
    .ok_or(Error::Unsupported("crx cop reg"))?;
    let idx: u16 = digits
        .parse()
        .map_err(|_| Error::Unsupported("crx cop reg"))?;
    if idx < 16 {
        Ok(idx)
    } else {
        Err(Error::ValueOutOfRange("crx cop reg"))
    }
}

fn preg_op(module: &AsmModule, op: &Operand) -> Result<u16> {
    let Operand::Register(reg) = op else {
        return Err(Error::Unsupported("crx expected processor reg"));
    };
    let name = module.resolve(reg.name)?;
    for &(pname, id) in PREG_TABLE {
        if name.eq_ignore_ascii_case(pname) {
            return Ok(id);
        }
    }
    Err(Error::Unsupported("crx processor reg"))
}

fn parse_excp_vec(name: &str) -> Result<u16> {
    for &(vname, id) in EXCP_VECS {
        if name.eq_ignore_ascii_case(vname) {
            return Ok(id);
        }
    }
    Err(Error::Unsupported("crx excp vector"))
}

fn encode_scale(scale: u8) -> Result<u16> {
    match scale {
        1 => Ok(0),
        2 => Ok(1),
        4 => Ok(2),
        8 => Ok(3),
        _ => Err(Error::Unsupported("crx index scale")),
    }
}

fn mem_disp(mem: &MemoryOperand) -> Result<i128> {
    match &mem.displacement {
        None => Ok(0),
        Some(Expr::Integer(v)) => wrap_i32(*v, "crx disp"),
        Some(_) => Err(Error::Unsupported("crx non-constant displacement")),
    }
}

fn wrap_i32(v: i128, what: &'static str) -> Result<i128> {
    if !(i128::from(i32::MIN)..=i128::from(u32::MAX)).contains(&v) {
        return Err(Error::ValueOutOfRange(what));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "checked within i32::MIN..=u32::MAX"
    )]
    let wrapped = (v as u32).cast_signed();
    Ok(i128::from(wrapped))
}

fn halfword_disp(disp: i128) -> Result<i128> {
    let wrapped = wrap_i32(disp, "crx branch displacement")?;
    if (wrapped & 1) != 0 {
        return Err(Error::ValueOutOfRange("crx odd branch displacement"));
    }
    Ok(wrapped >> 1)
}

fn simm12(v: i128) -> Result<u16> {
    if !(-2048..=2047).contains(&v) {
        return Err(Error::ValueOutOfRange("crx disp12"));
    }
    #[expect(clippy::cast_sign_loss, reason = "masked to 12 bits")]
    Ok((v & 0xFFF) as u16)
}

fn split_simm28(v: i128) -> Result<(u16, u16)> {
    if !(-(1_i128 << 27)..=(1_i128 << 27) - 1).contains(&v) {
        return Err(Error::ValueOutOfRange("crx disp28"));
    }
    #[expect(clippy::cast_sign_loss, reason = "masked to 12 and 16 bits")]
    Ok((((v >> 16) & 0xFFF) as u16, (v & 0xFFFF) as u16))
}

fn split_i32(v: i128) -> (u16, u16) {
    #[expect(clippy::cast_sign_loss, reason = "masked to 16 bits")]
    (((v >> 16) & 0xFFFF) as u16, (v & 0xFFFF) as u16)
}

fn imm16_signed(v: i128) -> Result<u16> {
    if !(-32768..=32767).contains(&v) {
        return Err(Error::ValueOutOfRange("crx imm16"));
    }
    #[expect(clippy::cast_sign_loss, reason = "masked to 16 bits")]
    Ok((v & 0xFFFF) as u16)
}

fn imm16_u_or_s(v: i128) -> Result<u16> {
    if !(-32768..=65535).contains(&v) {
        return Err(Error::ValueOutOfRange("crx imm16"));
    }
    #[expect(clippy::cast_sign_loss, reason = "masked to 16 bits")]
    Ok((v & 0xFFFF) as u16)
}

fn single_imm(ops: &[Operand]) -> Result<i128> {
    let [op] = ops else {
        return Err(Error::Malformed("crx operand count"));
    };
    imm_val(op)
}

fn imm_val(op: &Operand) -> Result<i128> {
    match op {
        Operand::Immediate(Expr::Integer(v)) | Operand::Expression(Expr::Integer(v)) => Ok(*v),
        _ => Err(Error::Unsupported("crx expected integer immediate")),
    }
}

fn u16_range(v: i128, min: u16, max: u16, what: &'static str) -> Result<u16> {
    if v < i128::from(min) || v > i128::from(max) {
        return Err(Error::ValueOutOfRange(what));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "checked within u16 bounds"
    )]
    Ok(v as u16)
}
