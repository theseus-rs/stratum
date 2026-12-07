use crate::codec::{
    MEM_NO_UPDATE, MEM_POST_DEC, MEM_POST_UPDATE, MEM_PRE_UPDATE, MmovMode, encode_mmov_common,
};
use crate::regs::{
    UNIT_A0, UNIT_A1, UNIT_D0, UNIT_D1, UNIT_FX, UNIT_PORT, bits_u8, cond_name, decode_o2r,
    encode_o2r, format_dsp_acc, format_dsp_ctrl_reg, format_dsp_ram_ptr, format_template_reg,
    make_arch_reg, make_known_reg, make_named_reg, parse_arch_reg, parse_cond, parse_dsp_acc,
    parse_dsp_ctrl_reg, parse_dsp_ram_ptr, parse_template_reg, sign_extend,
};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{AsmModule, Error, Expr, Instruction, MemoryOperand, Operand, Result};

const DSP_L: u16 = 1 << 0;
const DSP_M: u16 = 1 << 1;
const DSP_O: u16 = 1 << 2;
const DSP_U: u16 = 1 << 3;
const DSP_P: u16 = 1 << 4;
const DSP_N: u16 = 1 << 5;
const DSP_Z: u16 = 1 << 6;
const DSP_B: u16 = 1 << 7;
const DSP_G: u16 = 1 << 8;
const DSP_R: u16 = 1 << 9;
const DSP_Q: u16 = 1 << 10;
const DSP_T: u16 = 1 << 11;
const DSP_W: u16 = 1 << 12;
const DSP_H: u16 = 1 << 13;

#[derive(Clone, Copy)]
struct DspMods(u16);

impl DspMods {
    const fn has(self, flag: u16) -> bool {
        (self.0 & flag) != 0
    }

    const fn only(self, allowed: u16) -> bool {
        (self.0 & !allowed) == 0
    }
}

const DUAL_COND_CODES: &[[u8; 2]] = &[
    *b"eq", *b"ne", *b"nz", *b"cs", *b"lo", *b"cc", *b"hs", *b"hi", *b"ls", *b"le",
];
const DUAL_COND_E_CODES: &[[u8; 2]] = &[*b"cs", *b"eq", *b"lo"];

const fn dsp_flag_bit(ch: u8) -> Option<u16> {
    match ch {
        b'l' => Some(DSP_L),
        b'm' => Some(DSP_M),
        b'o' => Some(DSP_O),
        b'u' => Some(DSP_U),
        b'p' => Some(DSP_P),
        b'n' => Some(DSP_N),
        b'z' => Some(DSP_Z),
        b'b' => Some(DSP_B),
        b'g' => Some(DSP_G),
        b'r' => Some(DSP_R),
        b'q' => Some(DSP_Q),
        b't' => Some(DSP_T),
        b'w' => Some(DSP_W),
        b'h' => Some(DSP_H),
        _ => None,
    }
}

fn parse_dsp_flags(bytes: &[u8]) -> Option<u16> {
    let mut mask = 0_u16;
    for &ch in bytes {
        mask |= dsp_flag_bit(ch)?;
    }
    Some(mask)
}

fn parse_dsp_prefix(prefix: &str) -> Option<(DspMods, bool)> {
    let rest = prefix.strip_prefix('d')?;
    let bytes = rest.as_bytes();
    if bytes.len() >= 3 {
        for i in 0..=bytes.len() - 3 {
            let (before, tail) = bytes.split_at(i);
            let (cond3, after) = tail.split_at(3);
            let is_dual = match cond3 {
                [b'h' | b'l', c1, c2] => DUAL_COND_CODES.contains(&[*c1, *c2]),
                [b'e', c1, c2] => DUAL_COND_E_CODES.contains(&[*c1, *c2]),
                _ => false,
            };
            if is_dual
                && let Some(m1) = parse_dsp_flags(before)
                && let Some(m2) = parse_dsp_flags(after)
            {
                return Some((DspMods(m1 | m2), true));
            }
        }
    }
    parse_dsp_flags(bytes).map(|mask| (DspMods(mask), false))
}

fn parse_dsp_acc_triple(
    module: &AsmModule,
    d_du: u8,
    s1: &Operand,
    s2: &Operand,
) -> Result<(u8, u32)> {
    let (Operand::Register(r1), Operand::Register(r2)) = (s1, s2) else {
        return Err(Error::Malformed("expected accumulator operands"));
    };
    let ac1 = parse_dsp_acc(module.resolve(r1.name)?)
        .ok_or(Error::Malformed("expected accumulator operand"))?;
    let ac2 = parse_dsp_acc(module.resolve(r2.name)?)
        .ok_or(Error::Malformed("expected accumulator operand"))?;
    if ac1.du != d_du || ac2.du != (d_du ^ 1) {
        return Err(Error::Malformed("mismatched accumulator units"));
    }
    Ok((d_du, u32::from(ac1.index)))
}

fn parse_s16_imm(op: &Operand) -> Result<u32> {
    let Operand::Immediate(Expr::Integer(v)) = op else {
        return Err(Error::Malformed("expected immediate"));
    };
    let s16 = i16::try_from(*v).map_err(|_| Error::ValueOutOfRange("dsp imm16"))?;
    Ok(u32::from(u16::from_le_bytes(s16.to_le_bytes())))
}

fn parse_u5_imm(op: &Operand) -> Result<u32> {
    let Operand::Immediate(Expr::Integer(v)) = op else {
        return Err(Error::Malformed("expected immediate"));
    };
    let val = u32::try_from(*v).map_err(|_| Error::ValueOutOfRange("dsp imm5"))?;
    if val > 31 {
        return Err(Error::ValueOutOfRange("dsp imm5"));
    }
    Ok(val)
}

fn parse_dsp_ram_op(
    module: &AsmModule,
    mem: &MemoryOperand,
    want_write: bool,
) -> Result<(u8, u32)> {
    if mem.displacement.is_some() {
        return Err(Error::Malformed("invalid dsp memory operand"));
    }
    let base = mem.base.ok_or(Error::Malformed("missing base"))?;
    let ptr = parse_dsp_ram_ptr(module.resolve(base.name)?)
        .ok_or(Error::Malformed("expected dsp ram pointer"))?;
    if ptr.is_write != want_write {
        return Err(Error::Malformed("wrong dsp ram pointer direction"));
    }
    let inc = if let Some(idx_r) = mem.index {
        if mem.scale != MEM_POST_UPDATE {
            return Err(Error::Unsupported("dsp pointer mode"));
        }
        let inc_reg = parse_dsp_ctrl_reg(module.resolve(idx_r.name)?)
            .ok_or(Error::Malformed("expected dsp increment register"))?;
        let same_dir = ((inc_reg.code & 2) != 0) == ptr.is_write;
        let same_bank = ((inc_reg.code >> 2) & 1) == (ptr.sel >> 1);
        if inc_reg.du != ptr.du || (inc_reg.code & 8) == 0 || !same_dir || !same_bank {
            return Err(Error::Malformed("mismatched dsp increment register"));
        }
        2_u32 + u32::from(inc_reg.code & 1)
    } else {
        match mem.scale {
            MEM_NO_UPDATE => 0_u32,
            MEM_POST_UPDATE => 1_u32,
            _ => return Err(Error::Unsupported("dsp pointer mode")),
        }
    };
    Ok((ptr.du, 0x10 | (u32::from(ptr.sel) << 2) | inc))
}

fn parse_dsp_addr_mode(module: &AsmModule, mem: &MemoryOperand) -> Result<(u32, u32, u32, u32)> {
    if mem.displacement.is_some() {
        return Err(Error::Malformed("invalid dsp address operand"));
    }
    let base = mem.base.ok_or(Error::Malformed("missing base"))?;
    let base_reg = parse_arch_reg(module.resolve(base.name)?)
        .ok_or(Error::Malformed("expected A0/A1 base"))?;
    let au = match base_reg.unit {
        UNIT_A0 => 0_u32,
        UNIT_A1 => 1_u32,
        _ => return Err(Error::Malformed("expected A0/A1 base")),
    };
    if base_reg.index > 15 {
        return Err(Error::ValueOutOfRange("dsp address base"));
    }
    if let Some(idx_r) = mem.index {
        if !matches!(mem.scale, MEM_NO_UPDATE | MEM_PRE_UPDATE | MEM_POST_UPDATE) {
            return Err(Error::Unsupported("dsp address mode"));
        }
        let idx_reg = parse_arch_reg(module.resolve(idx_r.name)?)
            .ok_or(Error::Malformed("expected A0/A1 index"))?;
        if idx_reg.unit != base_reg.unit || idx_reg.index > 15 {
            return Err(Error::Malformed("mismatched dsp address index"));
        }
        return Ok((au, u32::from(base_reg.index), 0, u32::from(idx_reg.index)));
    }
    let inc = match mem.scale {
        MEM_NO_UPDATE => 0_u32,
        MEM_POST_UPDATE => 1_u32,
        MEM_POST_DEC => 3_u32,
        _ => return Err(Error::Unsupported("dsp address mode")),
    };
    Ok((au, u32::from(base_reg.index), 1, inc))
}

fn parse_dsp_dst(module: &AsmModule, op: &Operand, acc_mode: bool) -> Result<(u8, u32)> {
    match op {
        Operand::Register(reg) => {
            let name = module.resolve(reg.name)?;
            if let Some(ar) = parse_arch_reg(name) {
                let du = match ar.unit {
                    UNIT_D0 => 0,
                    UNIT_D1 => 1,
                    _ => return Err(Error::Malformed("expected D0/D1 register")),
                };
                return Ok((du, u32::from(ar.index)));
            }
            if acc_mode && let Some(ac) = parse_dsp_acc(name) {
                return Ok((ac.du, 0x10 | u32::from(ac.index)));
            }
            Err(Error::Malformed("invalid dsp destination"))
        }
        Operand::Memory(mem) if !acc_mode => parse_dsp_ram_op(module, mem, true),
        _ => Err(Error::Malformed("invalid dsp destination")),
    }
}

fn parse_dsp_src1(module: &AsmModule, op: &Operand, allow_acc: bool) -> Result<(u8, u32, bool)> {
    match op {
        Operand::Register(reg) => {
            let name = module.resolve(reg.name)?;
            if let Some(ar) = parse_arch_reg(name) {
                let du = match ar.unit {
                    UNIT_D0 => 0,
                    UNIT_D1 => 1,
                    _ => return Err(Error::Malformed("expected D0/D1 register")),
                };
                return Ok((du, u32::from(ar.index), false));
            }
            if allow_acc && let Some(ac) = parse_dsp_acc(name) {
                return Ok((ac.du, 0x10 | u32::from(ac.index), true));
            }
            Err(Error::Malformed("invalid dsp source"))
        }
        Operand::Memory(mem) => {
            let (du, field) = parse_dsp_ram_op(module, mem, false)?;
            Ok((du, field, false))
        }
        _ => Err(Error::Malformed("invalid dsp source")),
    }
}

fn parse_dsp_src2(
    module: &AsmModule,
    op: &Operand,
    exec_du: u8,
    allow_acc: bool,
    allow_o2r: bool,
) -> Result<(u32, bool, bool)> {
    let exec_unit = if exec_du == 0 { UNIT_D0 } else { UNIT_D1 };
    match op {
        Operand::Register(reg) => {
            let name = module.resolve(reg.name)?;
            if let Some(ar) = parse_arch_reg(name) {
                if ar.unit == exec_unit {
                    return Ok((u32::from(ar.index), false, false));
                }
                if allow_o2r
                    && ar.index <= 7
                    && let Some(o2r) = encode_o2r(exec_unit, ar.unit)
                {
                    return Ok(((u32::from(o2r) << 3) | u32::from(ar.index), false, true));
                }
                return Err(Error::Malformed("mismatched dsp units"));
            }
            if allow_acc && let Some(ac) = parse_dsp_acc(name) {
                if ac.du != exec_du {
                    return Err(Error::Malformed("mismatched dsp units"));
                }
                return Ok((0x10 | u32::from(ac.index), true, false));
            }
            Err(Error::Malformed("invalid dsp source"))
        }
        Operand::Memory(mem) => {
            let (du, field) = parse_dsp_ram_op(module, mem, false)?;
            if du != exec_du {
                return Err(Error::Malformed("mismatched dsp units"));
            }
            Ok((field, false, false))
        }
        _ => Err(Error::Malformed("invalid dsp source")),
    }
}

fn parse_template_slot(module: &AsmModule, op: &Operand) -> Result<u32> {
    match op {
        Operand::Register(reg) => {
            let name = module.resolve(reg.name)?;
            if let Some(ar) = parse_arch_reg(name) {
                if matches!(ar.unit, UNIT_D0 | UNIT_D1) {
                    return Ok(u32::from(ar.index));
                }
                if ar.unit == UNIT_PORT && ar.index == 0 {
                    return Ok(0x10);
                }
            }
            if let Some(ac) = parse_dsp_acc(name) {
                return Ok(0x10 | u32::from(ac.index));
            }
            Err(Error::Malformed("invalid dsp template slot"))
        }
        Operand::Memory(mem) => parse_dsp_ram_op(module, mem, false)
            .or_else(|_| parse_dsp_ram_op(module, mem, true))
            .map(|(_, field)| field),
        _ => parse_u5_imm(op),
    }
}

fn parse_qreg(module: &AsmModule, op: &Operand, du: u8) -> Result<bool> {
    let Operand::Register(reg) = op else {
        return Err(Error::Malformed("expected QReg"));
    };
    let ar = parse_arch_reg(module.resolve(reg.name)?).ok_or(Error::Malformed("expected QReg"))?;
    let expected = if du == 0 { UNIT_A0 } else { UNIT_A1 };
    if ar.unit != expected || !matches!(ar.index, 2 | 3) {
        return Err(Error::Malformed("expected A0.2/A0.3 or A1.2/A1.3"));
    }
    Ok(ar.index == 3)
}

/// Encodes a DSP instruction (`prefix` + `op`, e.g. `("dlm", "add")`).
pub fn encode_dsp(module: &AsmModule, prefix: &str, op: &str, operands: &[Operand]) -> Result<u32> {
    let (mods, has_dual_cond) =
        parse_dsp_prefix(prefix).ok_or(Error::Unsupported("instruction"))?;
    if !has_dual_cond {
        if let Some(tid) = parse_template_reg(op) {
            return encode_template_def(module, mods, tid, operands);
        }
        if matches!(op, "getd" | "setd" | "getl" | "setl") {
            return encode_dsp_mem(module, mods, op, operands);
        }
        if matches!(op, "mmovd" | "mmovl") {
            return encode_dsp_mmov(module, mods, op, operands);
        }
        if matches!(op, "xsdb" | "xsdw" | "rtdw" | "xsdsb" | "xsdsw" | "rtdsw") {
            return encode_dsp_bitext(module, mods, op, operands);
        }
        if mods.has(DSP_T) {
            return encode_dsp_dt(module, mods, op, operands);
        }
    }
    encode_dsp_alu(module, mods, has_dual_cond, op, operands)
}

fn encode_template_def(
    module: &AsmModule,
    mods: DspMods,
    tid: u8,
    operands: &[Operand],
) -> Result<u32> {
    if !mods.only(DSP_H | DSP_L | DSP_M | DSP_O | DSP_W) {
        return Err(Error::Unsupported("dsp modifier"));
    }
    match operands {
        [a, b, c] => Ok(0x9300_0000
            | (parse_template_slot(module, a)? << 19)
            | (parse_template_slot(module, b)? << 14)
            | (parse_template_slot(module, c)? << 9)
            | u32::from(tid)),
        [a, b, c, d] => {
            let hi = if mods.has(DSP_H) {
                0x9500_0000_u32
            } else {
                0x9000_0000_u32
            };
            Ok(hi
                | (parse_template_slot(module, a)? << 19)
                | (parse_template_slot(module, b)? << 14)
                | (parse_template_slot(module, c)? << 9)
                | (parse_template_slot(module, d)? << 4)
                | u32::from(tid))
        }
        _ => Err(Error::Malformed("operand count")),
    }
}

fn parse_dsp_mem_target(module: &AsmModule, op: &Operand, is_h: bool) -> Result<(u8, u32, bool)> {
    let Operand::Register(reg) = op else {
        return Err(Error::Malformed("expected DSP register, AC, or template"));
    };
    let name = module.resolve(reg.name)?;
    if let Some(tid) = parse_template_reg(name) {
        if is_h {
            return Err(Error::Unsupported("dsp modifier"));
        }
        return Ok((0, u32::from(tid), true));
    }
    if let Some(ac) = parse_dsp_acc(name) {
        let base = if is_h { 0x18_u32 } else { 0x10_u32 };
        return Ok((ac.du, base | u32::from(ac.index), false));
    }
    if let Some(ctrl) = parse_dsp_ctrl_reg(name) {
        if is_h {
            return Err(Error::Unsupported("dsp modifier"));
        }
        return Ok((ctrl.du, u32::from(ctrl.code), false));
    }
    Err(Error::Malformed("expected DSP register, AC, or template"))
}

fn encode_dsp_mem(
    module: &AsmModule,
    mods: DspMods,
    op: &str,
    operands: &[Operand],
) -> Result<u32> {
    if !mods.only(DSP_H) {
        return Err(Error::Unsupported("dsp modifier"));
    }
    let is_get = op.starts_with("get");
    let is_l = op.ends_with('l');
    let is_h = mods.has(DSP_H);
    let (target_op, partner_op, mem_op) = match operands {
        [first, second] => {
            if is_get {
                (first, None, second)
            } else {
                (second, None, first)
            }
        }
        [a, b, c] if is_l => {
            if is_get {
                (a, Some(b), c)
            } else {
                (b, Some(c), a)
            }
        }
        _ => return Err(Error::Malformed("operand count")),
    };
    let Operand::Memory(mem) = mem_op else {
        return Err(Error::Malformed("expected memory operand"));
    };
    let (au, base_r, idx_mode, idx_val) = parse_dsp_addr_mode(module, mem)?;
    let (du, target5, is_tmpl) = parse_dsp_mem_target(module, target_op, is_h)?;
    if let Some(p_op) = partner_op {
        let (du2, target5_2, is_tmpl2) = parse_dsp_mem_target(module, p_op, is_h)?;
        if is_tmpl || is_tmpl2 || target5 != target5_2 || du2 != (du ^ 1) {
            return Err(Error::Malformed("expected DSP 64-bit partner pair"));
        }
    }
    Ok(0x9400_0000
        | (target5 << 19)
        | (au << 18)
        | (base_r << 14)
        | (idx_mode << 13)
        | (idx_val << 9)
        | (u32::from(is_get) << 8)
        | (u32::from(is_l) << 2)
        | (u32::from(is_tmpl) << 1)
        | u32::from(du))
}

fn encode_dsp_mmov(
    module: &AsmModule,
    mods: DspMods,
    op: &str,
    operands: &[Operand],
) -> Result<u32> {
    let is_l = op == "mmovl";
    let mmov_mode = if mods.0 == 0 || mods.0 == DSP_O {
        MmovMode::DspRdOnly
    } else if mods.0 == DSP_W {
        MmovMode::DspBoth
    } else if mods.has(DSP_B) && mods.only(DSP_B | DSP_H) {
        MmovMode::DspPortOnly
    } else {
        return Err(Error::Unsupported("dsp modifier"));
    };
    encode_mmov_common(module, is_l, operands, mmov_mode)
}

fn parse_dsp_bitext_op(module: &AsmModule, op: &Operand, want_write: bool) -> Result<(u8, u32)> {
    match op {
        Operand::Register(reg) => {
            let ar = parse_arch_reg(module.resolve(reg.name)?)
                .ok_or(Error::Malformed("invalid register"))?;
            let du = match ar.unit {
                UNIT_D0 => 0,
                UNIT_D1 => 1,
                _ => return Err(Error::Malformed("expected D0/D1 register")),
            };
            Ok((du, u32::from(ar.index)))
        }
        Operand::Memory(mem) => parse_dsp_ram_op(module, mem, want_write),
        _ => Err(Error::Malformed("expected register or DSP RAM pointer")),
    }
}

fn encode_dsp_bitext(
    module: &AsmModule,
    mods: DspMods,
    op: &str,
    operands: &[Operand],
) -> Result<u32> {
    if !mods.only(DSP_L) {
        return Err(Error::Unsupported("dsp modifier"));
    }
    let [d, s] = operands else {
        return Err(Error::Malformed("operand count"));
    };
    let (d_du, rd) = parse_dsp_bitext_op(module, d, true)?;
    let (s_du, rs) = parse_dsp_bitext_op(module, s, false)?;
    if d_du != s_du {
        return Err(Error::Malformed("expected same D0/D1 unit"));
    }
    let sub = match op {
        "xsdb" => 0x0_u32,
        "xsdw" => 0x2_u32,
        "rtdw" => 0x6_u32,
        "xsdsb" => 0x8_u32,
        "xsdsw" => 0xA_u32,
        _ => 0xE_u32,
    };
    let l_bit = u32::from(mods.has(DSP_L)) << 4;
    Ok(0xAA00_0100 | (rd << 19) | (rs << 14) | l_bit | sub | u32::from(d_du))
}

fn encode_dsp_dt(module: &AsmModule, mods: DspMods, op: &str, operands: &[Operand]) -> Result<u32> {
    let Some((second, rest_after_second)) = operands.split_last() else {
        return Err(Error::Malformed("operand count"));
    };
    let Some((first, data_ops)) = rest_after_second.split_last() else {
        return Err(Error::Malformed("operand count"));
    };
    let (is_load, treg, mem) = match (first, second) {
        (Operand::Register(r), Operand::Memory(m)) => (true, r, m),
        (Operand::Memory(m), Operand::Register(r)) => (false, r, m),
        _ => return Err(Error::Malformed("expected template and memory operand")),
    };
    let tid = parse_template_reg(module.resolve(treg.name)?)
        .ok_or(Error::Malformed("expected template T0..TF"))?;
    let is_ram_ptr = if let Some(base) = mem.base {
        parse_dsp_ram_ptr(module.resolve(base.name)?).is_some()
    } else {
        false
    };
    let (tmpl_bits, ram_tmpl_du) = if is_ram_ptr {
        let (ram_du, ram5) = parse_dsp_ram_op(module, mem, !is_load)?;
        (
            (ram5 << 19) | 0x0006_0000 | (u32::from(is_load) << 13) | (u32::from(tid) << 9),
            Some(ram_du),
        )
    } else {
        let (au, base_r, idx_mode, idx_val) = parse_dsp_addr_mode(module, mem)?;
        (
            (au << 23)
                | (base_r << 19)
                | (idx_mode << 18)
                | (idx_val << 14)
                | (u32::from(is_load) << 13)
                | (u32::from(tid) << 9),
            None,
        )
    };

    let (byte3, low9) = encode_dsp_dt_inner(module, mods, op, data_ops, ram_tmpl_du)?;
    Ok((byte3 << 24) | tmpl_bits | low9)
}

#[expect(
    clippy::too_many_lines,
    reason = "encodes all DT template instruction classes"
)]
fn encode_dsp_dt_inner(
    module: &AsmModule,
    mods: DspMods,
    op: &str,
    data_ops: &[Operand],
    ram_tmpl_du: Option<u8>,
) -> Result<(u32, u32)> {
    let w_bit = u32::from(mods.has(DSP_W) && ram_tmpl_du.is_none());
    let l_bit = u32::from(mods.has(DSP_L)) << 4;
    let check_ram_du = |du: u8| -> Result<u8> {
        if ram_tmpl_du.is_some_and(|rdu| rdu != du) {
            return Err(Error::Malformed("mismatched dsp units"));
        }
        Ok(du)
    };
    match op {
        "add" | "adds" | "sub" | "subs" | "mov" | "movs" | "neg" | "negs" => {
            if !mods.only(DSP_T | DSP_W | DSP_L | DSP_M | DSP_O) {
                return Err(Error::Unsupported("dsp modifier"));
            }
            let is_2op = matches!(op, "mov" | "movs" | "neg" | "negs");
            let group = u32::from(op.starts_with("sub") || op.starts_with("neg"));
            let s = u32::from(op.ends_with('s'));
            if !is_2op
                && s == 0
                && let [d, s1, s2] = data_ops
                && let Operand::Register(dr) = d
                && let Some(ac_d) = parse_dsp_acc(module.resolve(dr.name)?)
            {
                if mods.has(DSP_L) {
                    return Err(Error::Unsupported("dsp modifier"));
                }
                let (du, _) = parse_dsp_acc_triple(module, ac_d.du, s1, s2)?;
                let du = check_ram_du(du)?;
                return Ok(((group << 4) | u32::from(du), 0x142 | w_bit));
            }
            let (du, ac2) = match (is_2op, data_ops) {
                (_, []) => (ram_tmpl_du.unwrap_or(0), false),
                (true, [d, s2]) => {
                    let (du, _) = parse_dsp_dst(module, d, false)?;
                    let (_, ac2, _) = parse_dsp_src2(module, s2, du, true, true)?;
                    (check_ram_du(du)?, ac2)
                }
                (false, [d, s1, s2]) => {
                    let (du, _) = parse_dsp_dst(module, d, false)?;
                    let (u1, _, _) = parse_dsp_src1(module, s1, false)?;
                    if du != u1 {
                        return Err(Error::Malformed("mismatched dsp units"));
                    }
                    let (_, ac2, _) = parse_dsp_src2(module, s2, du, true, true)?;
                    (check_ram_du(du)?, ac2)
                }
                _ => return Err(Error::Malformed("operand count")),
            };
            let byte3 = (group << 4) | (s << 3) | u32::from(du);
            let low9 = 0x102
                | (u32::from(ac2) << 7)
                | (u32::from(mods.has(DSP_O)) << 5)
                | l_bit
                | (u32::from(mods.has(DSP_M)) << 3)
                | (u32::from(is_2op) << 2)
                | w_bit;
            Ok((byte3, low9))
        }
        "and" | "ands" | "or" | "ors" | "xor" | "xors" => {
            if !mods.only(DSP_T | DSP_W | DSP_L) {
                return Err(Error::Unsupported("dsp modifier"));
            }
            let (du, ac2) = match data_ops {
                [] => (ram_tmpl_du.unwrap_or(0), false),
                [d, s1, s2] => {
                    let (du, _) = parse_dsp_dst(module, d, false)?;
                    let (u1, _, _) = parse_dsp_src1(module, s1, false)?;
                    if du != u1 {
                        return Err(Error::Malformed("mismatched dsp units"));
                    }
                    let (_, ac2, _) = parse_dsp_src2(module, s2, du, true, true)?;
                    (check_ram_du(du)?, ac2)
                }
                _ => return Err(Error::Malformed("operand count")),
            };
            let group = logic_group(op);
            let s = u32::from(op.ends_with('s'));
            Ok((
                (group << 4) | (s << 3) | u32::from(du),
                0x102 | (u32::from(ac2) << 7) | l_bit | w_bit,
            ))
        }
        "andq" | "andsq" | "orq" | "orsq" | "xorq" | "xorsq" => {
            if !mods.only(DSP_T | DSP_W | DSP_L | DSP_Q | DSP_O) {
                return Err(Error::Unsupported("dsp modifier"));
            }
            let (du, q_is_3) = match data_ops {
                [] => (ram_tmpl_du.unwrap_or(0), false),
                [d, s1, s2, q] => {
                    let (du, _) = parse_dsp_dst(module, d, false)?;
                    let (u1, _, _) = parse_dsp_src1(module, s1, false)?;
                    if du != u1 {
                        return Err(Error::Malformed("mismatched dsp units"));
                    }
                    let _ = parse_dsp_src2(module, s2, du, false, true)?;
                    (check_ram_du(du)?, parse_qreg(module, q, du)?)
                }
                _ => return Err(Error::Malformed("operand count")),
            };
            let group = logic_group(op);
            let s = u32::from(op.contains("sq"));
            let q64 = u32::from(mods.has(DSP_Q) || mods.has(DSP_O)) << 5;
            Ok((
                (group << 4) | (s << 3) | u32::from(du),
                0x142 | (u32::from(q_is_3) << 7) | q64 | l_bit | w_bit,
            ))
        }
        "addb8" | "addb8s" | "addsb8" | "addt8" | "addt8s" | "addst8" | "subb8" | "subb8s"
        | "subsb8" | "subt8" | "subt8s" | "subst8" | "mulb8" | "mulb8s" | "mulsb8" | "mult8"
        | "mult8s" | "mulst8" => {
            if !mods.only(DSP_T | DSP_W | DSP_L | DSP_M | DSP_O) {
                return Err(Error::Unsupported("dsp modifier"));
            }
            let du = match data_ops {
                [] => ram_tmpl_du.unwrap_or(0),
                [d, s1, s2] => {
                    let (du, _) = parse_dsp_dst(module, d, false)?;
                    let (u1, _, _) = parse_dsp_src1(module, s1, false)?;
                    if du != u1 {
                        return Err(Error::Malformed("mismatched dsp units"));
                    }
                    let _ = parse_dsp_src2(module, s2, du, false, true)?;
                    check_ram_du(du)?
                }
                _ => return Err(Error::Malformed("operand count")),
            };
            let (group, s, sub) = b8_t8_fields(op);
            let low9 = 0x102
                | (u32::from(mods.has(DSP_M)) << 7)
                | (u32::from(mods.has(DSP_O)) << 5)
                | l_bit
                | sub
                | w_bit;
            Ok(((group << 4) | (s << 3) | u32::from(du), low9))
        }
        "lsl" | "lsls" | "asl" | "asls" | "lsr" | "lsrs" | "asr" | "asrs" => {
            if !mods.only(DSP_T | DSP_W | DSP_L | DSP_B | DSP_G | DSP_R)
                || (mods.0 & (DSP_B | DSP_G | DSP_R)).count_ones() > 1
            {
                return Err(Error::Unsupported("dsp modifier"));
            }
            let (du, ac1, is_imm) = match data_ops {
                [] => (ram_tmpl_du.unwrap_or(0), false, false),
                [d, s1, s2] => {
                    let (du, _) = parse_dsp_dst(module, d, false)?;
                    let (u1, _, ac1) = parse_dsp_src1(module, s1, true)?;
                    if du != u1 {
                        return Err(Error::Malformed("mismatched dsp units"));
                    }
                    let is_imm = if matches!(s2, Operand::Immediate(_)) {
                        let _ = parse_u5_imm(s2)?;
                        true
                    } else {
                        let _ = parse_dsp_src2(module, s2, du, false, false)?;
                        false
                    };
                    (check_ram_du(du)?, ac1, is_imm)
                }
                _ => return Err(Error::Malformed("operand count")),
            };
            let s = u32::from(op.ends_with('s'));
            let byte3 = 0x50 | (s << 3) | (u32::from(is_imm) << 1) | u32::from(du);
            // In shifts, W is bit 5 because bit 0 is the AC source discriminator.
            let low9 = 0x102
                | shift_type_bits(op)
                | (w_bit << 5)
                | l_bit
                | shift_bgr_bits(mods)
                | u32::from(ac1);
            Ok((byte3, low9))
        }
        "mul" | "muls" | "mulw" | "mulws" | "muld" | "mulds" => {
            if !mods.only(DSP_T | DSP_W | DSP_L | DSP_M | DSP_O | DSP_U | DSP_P | DSP_N | DSP_Z)
                || (mods.0 & (DSP_P | DSP_N | DSP_Z)).count_ones() > 1
            {
                return Err(Error::Unsupported("dsp modifier"));
            }
            let acc_mode = (mods.0 & (DSP_P | DSP_N | DSP_Z)) != 0;
            let du = match data_ops {
                [] => ram_tmpl_du.unwrap_or(0),
                [d, s1, s2] => {
                    let (du, _) = parse_dsp_dst(module, d, acc_mode)?;
                    let (u1, _, _) = parse_dsp_src1(module, s1, false)?;
                    if du != u1 {
                        return Err(Error::Malformed("mismatched dsp units"));
                    }
                    let _ = parse_dsp_src2(module, s2, du, false, true)?;
                    check_ram_du(du)?
                }
                _ => return Err(Error::Malformed("operand count")),
            };
            let s = u32::from(op.ends_with('s'));
            let byte3 = 0x60 | (s << 3) | u32::from(du);
            let low9 = 0x102
                | mul_pnz_bits(mods)
                | (u32::from(mods.has(DSP_U)) << 6)
                | (u32::from(mods.has(DSP_O)) << 5)
                | l_bit
                | (u32::from(mods.has(DSP_M)) << 3)
                | w_bit;
            Ok((byte3, low9))
        }
        "cmp" | "tst" | "min" | "max" | "nmin" | "abs" | "ffb" | "norm" => {
            if !mods.only(DSP_T | DSP_W | DSP_L) {
                return Err(Error::Unsupported("dsp modifier"));
            }
            let (s, sub) = group7_sub(op);
            let (du, ac2) = match (op, data_ops) {
                (_, []) => (ram_tmpl_du.unwrap_or(0), false),
                ("cmp" | "tst", [s1, s2]) => {
                    let (du, _, _) = parse_dsp_src1(module, s1, false)?;
                    let (_, ac2, _) = parse_dsp_src2(module, s2, du, true, true)?;
                    (check_ram_du(du)?, ac2)
                }
                ("abs" | "ffb" | "norm", [d, s1]) => {
                    let (du, _) = parse_dsp_dst(module, d, false)?;
                    let (u1, _, _) = parse_dsp_src1(module, s1, false)?;
                    if du != u1 {
                        return Err(Error::Malformed("mismatched dsp units"));
                    }
                    (check_ram_du(du)?, false)
                }
                ("min" | "max" | "nmin", [d, s1, s2]) => {
                    let (du, _) = parse_dsp_dst(module, d, false)?;
                    let (u1, _, _) = parse_dsp_src1(module, s1, false)?;
                    if du != u1 {
                        return Err(Error::Malformed("mismatched dsp units"));
                    }
                    let (_, ac2, _) = parse_dsp_src2(module, s2, du, true, false)?;
                    (check_ram_du(du)?, ac2)
                }
                _ => return Err(Error::Malformed("operand count")),
            };
            Ok((
                0x70 | (s << 3) | u32::from(du),
                0x102 | (u32::from(ac2) << 7) | l_bit | sub | w_bit,
            ))
        }
        _ => Err(Error::Unsupported("instruction")),
    }
}

fn logic_group(op: &str) -> u32 {
    if op.starts_with("and") {
        2
    } else if op.starts_with("or") {
        3
    } else {
        4
    }
}

fn b8_t8_fields(op: &str) -> (u32, u32, u32) {
    let g = if op.starts_with("add") {
        2_u32
    } else if op.starts_with("sub") {
        3_u32
    } else {
        4_u32
    };
    let s = u32::from(op.ends_with('s') || op.contains("sb8") || op.contains("st8"));
    let sub = if op.contains("t8") {
        0x0C_u32
    } else {
        0x08_u32
    };
    (g, s, sub)
}

fn shift_type_bits(op: &str) -> u32 {
    if op.starts_with("lsr") {
        0x40
    } else if op.starts_with("asl") {
        0x80
    } else if op.starts_with("asr") {
        0xC0
    } else {
        0x00
    }
}

const fn shift_bgr_bits(mods: DspMods) -> u32 {
    if mods.has(DSP_R) {
        0x04
    } else if mods.has(DSP_G) {
        0x08
    } else if mods.has(DSP_B) {
        0x0C
    } else {
        0x00
    }
}

const fn mul_pnz_bits(mods: DspMods) -> u32 {
    if mods.has(DSP_P) {
        0x80
    } else if mods.has(DSP_N) {
        0x84
    } else if mods.has(DSP_Z) {
        0x04
    } else {
        0x00
    }
}

fn group7_sub(op: &str) -> (u32, u32) {
    match op {
        "cmp" => (0, 0x00),
        "tst" => (1, 0x00),
        "ffb" => (0, 0x04),
        "norm" => (0, 0x08),
        "min" => (0, 0x20),
        "max" => (0, 0x24),
        "abs" => (0, 0x28),
        _ => (0, 0x2C),
    }
}

fn parse_dsp_add_sub_op(op: &str) -> Option<(u8, bool, Option<u8>, bool)> {
    match op {
        "add" => return Some((0, false, None, false)),
        "adds" => return Some((0, true, None, false)),
        "sub" => return Some((1, false, None, false)),
        "subs" => return Some((1, true, None, false)),
        "mov" => return Some((0, false, None, true)),
        "movs" => return Some((0, true, None, true)),
        "neg" => return Some((1, false, None, true)),
        "negs" => return Some((1, true, None, true)),
        _ => {}
    }
    for (prefix, group, s) in [
        ("adds", 0_u8, true),
        ("subs", 1_u8, true),
        ("add", 0_u8, false),
        ("sub", 1_u8, false),
    ] {
        if let Some(rem) = op.strip_prefix(prefix)
            && let Some(cc) = parse_cond(rem)
        {
            return Some((group, s, Some(cc), false));
        }
    }
    None
}

fn parse_dsp_shift_op(op: &str) -> Option<(u32, bool, Option<u8>)> {
    let (sh_bits, rem) = if let Some(r) = op.strip_prefix("lsl") {
        (0x00_u32, r)
    } else if let Some(r) = op.strip_prefix("lsr") {
        (0x40_u32, r)
    } else if let Some(r) = op.strip_prefix("asl") {
        (0x80_u32, r)
    } else {
        (0xC0_u32, op.strip_prefix("asr")?)
    };
    if rem.is_empty() {
        return Some((sh_bits, false, None));
    }
    if rem == "s" {
        return Some((sh_bits, true, None));
    }
    if let Some(cc_str) = rem.strip_prefix('s') {
        return parse_cond(cc_str).map(|cc| (sh_bits, true, Some(cc)));
    }
    parse_cond(rem).map(|cc| (sh_bits, false, Some(cc)))
}

fn parse_dsp_qlogic_op(op: &str) -> Option<(u32, bool, Option<u8>)> {
    for (prefix, group, s) in [
        ("andsq", 2_u32, true),
        ("andq", 2_u32, false),
        ("orsq", 3_u32, true),
        ("orq", 3_u32, false),
        ("xorsq", 4_u32, true),
        ("xorq", 4_u32, false),
    ] {
        if let Some(rem) = op.strip_prefix(prefix) {
            if rem.is_empty() {
                return Some((group, s, None));
            }
            return parse_cond(rem).map(|cc| (group, s, Some(cc)));
        }
    }
    None
}

fn encode_dsp_qlogic(
    module: &AsmModule,
    mods: DspMods,
    has_dual_cond: bool,
    spec: (u32, bool, Option<u8>),
    operands: &[Operand],
) -> Result<u32> {
    let (group, s_flag, cond) = spec;
    let s = u32::from(s_flag);
    if let Some(cc) = cond {
        if !mods.only(DSP_L | DSP_M | DSP_O | DSP_H | DSP_P | DSP_N | DSP_Z) {
            return Err(Error::Unsupported("dsp modifier"));
        }
        let [d, s1, s2, q] = operands else {
            return Err(Error::Malformed("operand count"));
        };
        let (du, rd) = parse_dsp_dst(module, d, false)?;
        let (u1, rs1, _) = parse_dsp_src1(module, s1, false)?;
        if du != u1 {
            return Err(Error::Malformed("mismatched dsp units"));
        }
        let (rs2, _, is_o2r) = parse_dsp_src2(module, s2, du, false, true)?;
        let q_is_3 = parse_qreg(module, q, du)?;
        return Ok((group << 28)
            | (s << 27)
            | (1_u32 << 26)
            | (u32::from(du) << 24)
            | (rd << 19)
            | (rs1 << 14)
            | (rs2 << 9)
            | 0x1C0
            | (u32::from(q_is_3) << 5)
            | (u32::from(mods.has(DSP_L)) << 4)
            | (u32::from(cc) << 1)
            | u32::from(is_o2r));
    }
    if has_dual_cond || !mods.only(DSP_L | DSP_Q | DSP_O) {
        return Err(Error::Unsupported("dsp modifier"));
    }
    let [d, s1, s2, q] = operands else {
        return Err(Error::Malformed("operand count"));
    };
    let (du, rd) = parse_dsp_dst(module, d, false)?;
    let (u1, rs1, _) = parse_dsp_src1(module, s1, false)?;
    if du != u1 {
        return Err(Error::Malformed("mismatched dsp units"));
    }
    let (rs2, _, is_o2r) = parse_dsp_src2(module, s2, du, false, true)?;
    let q_is_3 = parse_qreg(module, q, du)?;
    let q64 = u32::from(mods.has(DSP_Q) || mods.has(DSP_O)) << 5;
    Ok((group << 28)
        | (s << 27)
        | (u32::from(du) << 24)
        | (rd << 19)
        | (rs1 << 14)
        | (rs2 << 9)
        | 0x140
        | (u32::from(q_is_3) << 7)
        | q64
        | (u32::from(mods.has(DSP_L)) << 4)
        | u32::from(is_o2r))
}

fn encode_dsp_alu(
    module: &AsmModule,
    mods: DspMods,
    has_dual_cond: bool,
    op: &str,
    operands: &[Operand],
) -> Result<u32> {
    if let Some(spec) = parse_dsp_add_sub_op(op) {
        return encode_dsp_add_sub(module, mods, has_dual_cond, op, spec, operands);
    }
    if let Some(spec) = parse_dsp_shift_op(op) {
        return encode_dsp_shift(module, mods, has_dual_cond, spec, operands);
    }
    if let Some(spec) = parse_dsp_qlogic_op(op) {
        return encode_dsp_qlogic(module, mods, has_dual_cond, spec, operands);
    }
    if has_dual_cond {
        return Err(Error::Unsupported("dsp modifier"));
    }
    match op {
        "and" | "ands" | "or" | "ors" | "xor" | "xors" | "addb8" | "addb8s" | "addsb8"
        | "addt8" | "addt8s" | "addst8" | "subb8" | "subb8s" | "subsb8" | "subt8" | "subt8s"
        | "subst8" | "mulb8" | "mulb8s" | "mulsb8" | "mult8" | "mult8s" | "mulst8" => {
            encode_dsp_logic_b8(module, mods, op, operands)
        }
        "mul" | "muls" | "mulw" | "mulws" | "muld" | "mulds" => {
            encode_dsp_mul(module, mods, op, operands)
        }
        "cmp" | "tst" | "min" | "max" | "nmin" | "abs" | "ffb" | "norm" => {
            encode_dsp_group7(module, mods, op, operands)
        }
        _ => Err(Error::Unsupported("instruction")),
    }
}

fn encode_dsp_imm16(
    module: &AsmModule,
    mods: DspMods,
    group: u32,
    s_flag: bool,
    d: &Operand,
    s1_opt: Option<&Operand>,
    imm: &Operand,
) -> Result<u32> {
    let allowed = if group == 6 { DSP_L | DSP_U } else { DSP_L };
    if !mods.only(allowed) {
        return Err(Error::Unsupported("dsp modifier"));
    }
    let (du, reg5) = if let Some(s1) = s1_opt {
        match (d, s1) {
            (Operand::Register(dr), Operand::Register(sr)) => {
                let rd = parse_arch_reg(module.resolve(dr.name)?)
                    .ok_or(Error::Malformed("expected D0/D1 register"))?;
                let rs1 = parse_arch_reg(module.resolve(sr.name)?)
                    .ok_or(Error::Malformed("expected D0/D1 register"))?;
                if rd != rs1 || !matches!(rd.unit, UNIT_D0 | UNIT_D1) {
                    return Err(Error::Malformed("dsp imm16 requires Rd == Rs1 on D0/D1"));
                }
                (u8::from(rd.unit == UNIT_D1), u32::from(rd.index))
            }
            (Operand::Memory(dm), Operand::Memory(sm)) => {
                let (d_du, d_ram5) = parse_dsp_ram_op(module, dm, true)?;
                let (s_du, s_ram5) = parse_dsp_ram_op(module, sm, false)?;
                if d_du != s_du || d_ram5 != s_ram5 {
                    return Err(Error::Malformed("dsp imm16 requires matching DSP RAM pair"));
                }
                (d_du, d_ram5)
            }
            _ => {
                return Err(Error::Malformed(
                    "dsp imm16 requires matching D0/D1 or DSP RAM",
                ));
            }
        }
    } else {
        let (du, reg5, _) = parse_dsp_src1(module, d, false)?;
        (du, reg5)
    };
    let raw16 = parse_s16_imm(imm)?;
    let u_bit = u32::from(group == 6 && mods.has(DSP_U)) << 6;
    let byte3 = (group << 4) | (u32::from(s_flag) << 3) | 0x02 | u32::from(du);
    Ok((byte3 << 24)
        | (reg5 << 19)
        | (raw16 << 3)
        | u_bit
        | (u32::from(mods.has(DSP_L)) << 2)
        | 0x03)
}

fn try_encode_dsp_reg_mov(
    module: &AsmModule,
    mods: DspMods,
    d: &Operand,
    s2: &Operand,
) -> Result<Option<u32>> {
    if let Operand::Register(dr) = d {
        let dname = module.resolve(dr.name)?;
        let dst_dsp = if let Some(ctrl) = parse_dsp_ctrl_reg(dname) {
            Some((ctrl.du, u32::from(ctrl.code)))
        } else {
            parse_dsp_acc(dname).map(|ac| (ac.du, 0x10 | u32::from(ac.index)))
        };
        if let Some((du, dsp_reg)) = dst_dsp {
            if !mods.only(DSP_L) {
                return Err(Error::Unsupported("dsp modifier"));
            }
            let l_bit = u32::from(mods.has(DSP_L)) << 2;
            if matches!(s2, Operand::Immediate(_)) {
                let raw16 = parse_s16_imm(s2)?;
                return Ok(Some(
                    0x9100_0002 | (dsp_reg << 19) | (raw16 << 3) | l_bit | u32::from(du),
                ));
            }
            let (u2, src_f, _) = parse_dsp_src1(module, s2, true)?;
            if u2 != du {
                return Err(Error::Malformed("mismatched dsp units"));
            }
            return Ok(Some(
                0x9100_0000 | (dsp_reg << 19) | (src_f << 14) | l_bit | u32::from(du),
            ));
        }
    }
    if let Operand::Register(sr) = s2
        && let Some(ctrl) = parse_dsp_ctrl_reg(module.resolve(sr.name)?)
    {
        if !mods.only(DSP_L) {
            return Err(Error::Unsupported("dsp modifier"));
        }
        let (du, dst_f) = parse_dsp_dst(module, d, false)?;
        if du != ctrl.du {
            return Err(Error::Malformed("mismatched dsp units"));
        }
        let l_bit = u32::from(mods.has(DSP_L)) << 2;
        return Ok(Some(
            0x9200_0000 | (dst_f << 19) | (u32::from(ctrl.code) << 14) | l_bit | u32::from(du),
        ));
    }
    Ok(None)
}

fn encode_dsp_add_sub(
    module: &AsmModule,
    mods: DspMods,
    has_dual_cond: bool,
    op: &str,
    spec: (u8, bool, Option<u8>, bool),
    operands: &[Operand],
) -> Result<u32> {
    let (group, s_flag, cond, is_2op) = spec;
    if let Some(cc) = cond {
        if !mods.only(DSP_L | DSP_M | DSP_O | DSP_H | DSP_P | DSP_N | DSP_Z) {
            return Err(Error::Unsupported("dsp modifier"));
        }
        let [d, s1, s2] = operands else {
            return Err(Error::Malformed("operand count"));
        };
        let (du, rd) = parse_dsp_dst(module, d, false)?;
        let (u1, rs1, _) = parse_dsp_src1(module, s1, false)?;
        if du != u1 {
            return Err(Error::Malformed("mismatched dsp units"));
        }
        let (rs2, _, is_o2r) = parse_dsp_src2(module, s2, du, false, true)?;
        let byte3 = (u32::from(group) << 4) | (u32::from(s_flag) << 3) | 0x04 | u32::from(du);
        return Ok((byte3 << 24)
            | (rd << 19)
            | (rs1 << 14)
            | (rs2 << 9)
            | 0x1E0
            | (u32::from(mods.has(DSP_L)) << 4)
            | (u32::from(cc) << 1)
            | u32::from(is_o2r));
    }
    if has_dual_cond {
        return Err(Error::Unsupported("dsp modifier"));
    }
    if op == "mov"
        && let [d, s2] = operands
        && let Some(word) = try_encode_dsp_reg_mov(module, mods, d, s2)?
    {
        return Ok(word);
    }
    if matches!(op, "add" | "adds" | "sub" | "subs") {
        let g = u32::from(group);
        if let [d, imm] = operands
            && matches!(imm, Operand::Immediate(_))
        {
            return encode_dsp_imm16(module, mods, g, s_flag, d, Some(d), imm);
        }
        if let [d, s1, imm] = operands
            && matches!(imm, Operand::Immediate(_))
        {
            return encode_dsp_imm16(module, mods, g, s_flag, d, Some(s1), imm);
        }
    }
    if !mods.only(DSP_L | DSP_M | DSP_O) {
        return Err(Error::Unsupported("dsp modifier"));
    }
    if !is_2op
        && !s_flag
        && let [d, s1, s2] = operands
        && let Operand::Register(dr) = d
        && let Some(ac_d) = parse_dsp_acc(module.resolve(dr.name)?)
    {
        if mods.has(DSP_L) {
            return Err(Error::Unsupported("dsp modifier"));
        }
        let (du, s_idx) = parse_dsp_acc_triple(module, ac_d.du, s1, s2)?;
        return Ok(((u32::from(group) << 4 | u32::from(du)) << 24) | 0x0080_0140 | (s_idx << 19));
    }
    let s = u32::from(s_flag);
    let lmo = (u32::from(mods.has(DSP_O)) << 5)
        | (u32::from(mods.has(DSP_L)) << 4)
        | (u32::from(mods.has(DSP_M)) << 3);
    if is_2op {
        let [d, s2] = operands else {
            return Err(Error::Malformed("operand count"));
        };
        let (du, rd) = parse_dsp_dst(module, d, false)?;
        let (rs2, ac2, is_o2r) = parse_dsp_src2(module, s2, du, true, true)?;
        return Ok((u32::from(group) << 28)
            | (s << 27)
            | (u32::from(du) << 24)
            | (rd << 19)
            | (rs2 << 9)
            | 0x104
            | (u32::from(ac2) << 7)
            | lmo
            | u32::from(is_o2r));
    }
    let [d, s1, s2] = operands else {
        return Err(Error::Malformed("operand count"));
    };
    let (du, rd) = parse_dsp_dst(module, d, false)?;
    let (u1, rs1, _) = parse_dsp_src1(module, s1, false)?;
    if du != u1 {
        return Err(Error::Malformed("mismatched dsp units"));
    }
    let (rs2, ac2, is_o2r) = parse_dsp_src2(module, s2, du, true, true)?;
    Ok((u32::from(group) << 28)
        | (s << 27)
        | (u32::from(du) << 24)
        | (rd << 19)
        | (rs1 << 14)
        | (rs2 << 9)
        | 0x100
        | (u32::from(ac2) << 7)
        | lmo
        | u32::from(is_o2r))
}

fn encode_dsp_logic_b8(
    module: &AsmModule,
    mods: DspMods,
    op: &str,
    operands: &[Operand],
) -> Result<u32> {
    let is_logic = matches!(op, "and" | "ands" | "or" | "ors" | "xor" | "xors");
    if is_logic {
        let g = logic_group(op);
        let s_flag = op.ends_with('s');
        if let [d, imm] = operands
            && matches!(imm, Operand::Immediate(_))
        {
            return encode_dsp_imm16(module, mods, g, s_flag, d, Some(d), imm);
        }
        if let [d, s1, imm] = operands
            && matches!(imm, Operand::Immediate(_))
        {
            return encode_dsp_imm16(module, mods, g, s_flag, d, Some(s1), imm);
        }
    }
    let allowed = if is_logic {
        DSP_L
    } else {
        DSP_L | DSP_M | DSP_O
    };
    if !mods.only(allowed) {
        return Err(Error::Unsupported("dsp modifier"));
    }
    let [d, s1, s2] = operands else {
        return Err(Error::Malformed("operand count"));
    };
    let (du, rd) = parse_dsp_dst(module, d, false)?;
    let (u1, rs1, _) = parse_dsp_src1(module, s1, false)?;
    if du != u1 {
        return Err(Error::Malformed("mismatched dsp units"));
    }
    let (rs2, ac2, is_o2r) = parse_dsp_src2(module, s2, du, is_logic, true)?;
    if is_logic {
        let group = logic_group(op);
        let s = u32::from(op.ends_with('s'));
        return Ok((group << 28)
            | (s << 27)
            | (u32::from(du) << 24)
            | (rd << 19)
            | (rs1 << 14)
            | (rs2 << 9)
            | 0x100
            | (u32::from(ac2) << 7)
            | (u32::from(mods.has(DSP_L)) << 4)
            | u32::from(is_o2r));
    }
    let (group, s, sub) = b8_t8_fields(op);
    Ok((group << 28)
        | (s << 27)
        | (u32::from(du) << 24)
        | (rd << 19)
        | (rs1 << 14)
        | (rs2 << 9)
        | 0x100
        | (u32::from(mods.has(DSP_M)) << 7)
        | (u32::from(mods.has(DSP_O)) << 5)
        | (u32::from(mods.has(DSP_L)) << 4)
        | sub
        | u32::from(is_o2r))
}

fn encode_dsp_shift(
    module: &AsmModule,
    mods: DspMods,
    has_dual_cond: bool,
    spec: (u32, bool, Option<u8>),
    operands: &[Operand],
) -> Result<u32> {
    let (sh_bits, s_flag, cond) = spec;
    if has_dual_cond && cond.is_none() {
        return Err(Error::Unsupported("dsp modifier"));
    }
    if !mods.only(DSP_L | DSP_B | DSP_G | DSP_R)
        || (mods.0 & (DSP_B | DSP_G | DSP_R)).count_ones() > 1
    {
        return Err(Error::Unsupported("dsp modifier"));
    }
    let [d, s1, s2] = operands else {
        return Err(Error::Malformed("operand count"));
    };
    let (du, rs1, ac1) = parse_dsp_src1(module, s1, true)?;
    let (is_imm, rs2) = if matches!(s2, Operand::Immediate(_)) {
        (true, parse_u5_imm(s2)?)
    } else {
        let (f, _, _) = parse_dsp_src2(module, s2, du, false, false)?;
        (false, f)
    };
    let s = u32::from(s_flag);
    let exec_unit = if du == 0 { UNIT_D0 } else { UNIT_D1 };
    if let Operand::Register(dr) = d
        && let Some(ar) = parse_arch_reg(module.resolve(dr.name)?)
        && ar.unit != exec_unit
    {
        if matches!(ar.unit, UNIT_A0 | UNIT_A1) && ar.index == 16 {
            return Err(Error::Malformed("CPC cannot be destination"));
        }
        let ud = u32::from(ar.unit);
        let c_bits = (ud << 1)
            | (u32::from(mods.has(DSP_L)) << 4)
            | shift_bgr_bits(mods)
            | cond.map_or(0, |cc| u32::from(cc) << 1);
        return Ok((5_u32 << 28)
            | (s << 27)
            | (1_u32 << 26)
            | (u32::from(is_imm) << 25)
            | (u32::from(du) << 24)
            | (u32::from(ar.index) << 19)
            | (rs1 << 14)
            | (rs2 << 9)
            | 0x100
            | sh_bits
            | 0x20
            | c_bits
            | u32::from(ac1));
    }
    let (d_du, rd) = parse_dsp_dst(module, d, false)?;
    if d_du != du {
        return Err(Error::Malformed("mismatched dsp units"));
    }
    if let Some(cc) = cond {
        if !mods.only(DSP_L) {
            return Err(Error::Unsupported("dsp modifier"));
        }
        return Ok((5_u32 << 28)
            | (s << 27)
            | (1_u32 << 26)
            | (u32::from(is_imm) << 25)
            | (u32::from(du) << 24)
            | (rd << 19)
            | (rs1 << 14)
            | (rs2 << 9)
            | 0x100
            | sh_bits
            | (u32::from(mods.has(DSP_L)) << 4)
            | (u32::from(cc) << 1)
            | u32::from(ac1));
    }
    Ok((5_u32 << 28)
        | (s << 27)
        | (u32::from(is_imm) << 25)
        | (u32::from(du) << 24)
        | (rd << 19)
        | (rs1 << 14)
        | (rs2 << 9)
        | 0x100
        | sh_bits
        | (u32::from(mods.has(DSP_L)) << 4)
        | shift_bgr_bits(mods)
        | u32::from(ac1))
}

fn encode_dsp_mul(
    module: &AsmModule,
    mods: DspMods,
    op: &str,
    operands: &[Operand],
) -> Result<u32> {
    if op == "mul" {
        if let [d, imm] = operands
            && matches!(imm, Operand::Immediate(_))
        {
            return encode_dsp_imm16(module, mods, 6, false, d, Some(d), imm);
        }
        if let [d, s1, imm] = operands
            && matches!(imm, Operand::Immediate(_))
        {
            return encode_dsp_imm16(module, mods, 6, false, d, Some(s1), imm);
        }
    }
    if !mods.only(DSP_L | DSP_M | DSP_O | DSP_U | DSP_P | DSP_N | DSP_Z)
        || (mods.0 & (DSP_P | DSP_N | DSP_Z)).count_ones() > 1
    {
        return Err(Error::Unsupported("dsp modifier"));
    }
    let [d, s1, s2] = operands else {
        return Err(Error::Malformed("operand count"));
    };
    let acc_mode = (mods.0 & (DSP_P | DSP_N | DSP_Z)) != 0;
    let (du, rd) = parse_dsp_dst(module, d, acc_mode)?;
    let (u1, rs1, _) = parse_dsp_src1(module, s1, false)?;
    if du != u1 {
        return Err(Error::Malformed("mismatched dsp units"));
    }
    let (rs2, _, is_o2r) = parse_dsp_src2(module, s2, du, false, true)?;
    let mb = mul_pnz_bits(mods)
        | (u32::from(mods.has(DSP_U)) << 6)
        | (u32::from(mods.has(DSP_O)) << 5)
        | (u32::from(mods.has(DSP_L)) << 4)
        | (u32::from(mods.has(DSP_M)) << 3)
        | u32::from(is_o2r);
    let s = u32::from(op.ends_with('s'));
    Ok((6_u32 << 28)
        | (s << 27)
        | (u32::from(du) << 24)
        | (rd << 19)
        | (rs1 << 14)
        | (rs2 << 9)
        | 0x100
        | mb)
}

fn encode_dsp_group7(
    module: &AsmModule,
    mods: DspMods,
    op: &str,
    operands: &[Operand],
) -> Result<u32> {
    if !mods.only(DSP_L) {
        return Err(Error::Unsupported("dsp modifier"));
    }
    let l_bit = u32::from(mods.has(DSP_L)) << 4;
    if matches!(op, "cmp" | "tst") {
        let [s1, s2] = operands else {
            return Err(Error::Malformed("operand count"));
        };
        if matches!(s2, Operand::Immediate(_)) {
            return encode_dsp_imm16(module, mods, 7, op == "tst", s1, None, s2);
        }
        let (du, rs1, _) = parse_dsp_src1(module, s1, false)?;
        let (rs2, ac2, is_o2r) = parse_dsp_src2(module, s2, du, true, true)?;
        let s = u32::from(op == "tst");
        return Ok((7_u32 << 28)
            | (s << 27)
            | (u32::from(du) << 24)
            | (rs1 << 14)
            | (rs2 << 9)
            | 0x100
            | (u32::from(ac2) << 7)
            | l_bit
            | u32::from(is_o2r));
    }
    if matches!(op, "abs" | "ffb" | "norm") {
        let [d, s1] = operands else {
            return Err(Error::Malformed("operand count"));
        };
        let (du, rd) = parse_dsp_dst(module, d, false)?;
        let (u1, rs1, _) = parse_dsp_src1(module, s1, false)?;
        if du != u1 {
            return Err(Error::Malformed("mismatched dsp units"));
        }
        let (_, sub) = group7_sub(op);
        return Ok((7_u32 << 28)
            | (u32::from(du) << 24)
            | (rd << 19)
            | (rs1 << 14)
            | 0x100
            | sub
            | l_bit);
    }
    let [d, s1, s2] = operands else {
        return Err(Error::Malformed("operand count"));
    };
    let (du, rd) = parse_dsp_dst(module, d, false)?;
    let (u1, rs1, _) = parse_dsp_src1(module, s1, false)?;
    if du != u1 {
        return Err(Error::Malformed("mismatched dsp units"));
    }
    let (rs2, ac2, _) = parse_dsp_src2(module, s2, du, true, false)?;
    let (_, sub) = group7_sub(op);
    Ok((7_u32 << 28)
        | (u32::from(du) << 24)
        | (rd << 19)
        | (rs1 << 14)
        | (rs2 << 9)
        | 0x100
        | (u32::from(ac2) << 7)
        | l_bit
        | sub)
}

fn finish(module: &mut AsmModule, mnem: &str, ops: Vec<Operand>) -> Result<Option<Instruction>> {
    let mut insn = Instruction::new(0, module.intern(mnem)?);
    insn.operands = ops;
    Ok(Some(insn))
}

fn decode_dsp_ram_op(module: &mut AsmModule, du: u8, is_write: bool, field: u8) -> Result<Operand> {
    let sel = (field >> 2) & 3;
    let inc = field & 3;
    let base = make_named_reg(module, &format_dsp_ram_ptr(du, is_write, sel), sel)?;
    let (index, scale) = match inc {
        0 => (None, MEM_NO_UPDATE),
        1 => (None, MEM_POST_UPDATE),
        _ => {
            let inc_code = 0x08 | ((sel & 2) << 1) | (u8::from(is_write) << 1) | (inc - 2);
            let idx = make_named_reg(module, &format_dsp_ctrl_reg(du, inc_code), inc_code)?;
            (Some(idx), MEM_POST_UPDATE)
        }
    };
    Ok(Operand::Memory(MemoryOperand {
        base: Some(base),
        index,
        scale,
        displacement: None,
    }))
}

fn decode_dsp_addr_mode(
    module: &mut AsmModule,
    au: u8,
    base_r: u8,
    idx_mode: u8,
    idx_val: u8,
) -> Result<Option<Operand>> {
    let unit = if au == 0 { UNIT_A0 } else { UNIT_A1 };
    let base = make_known_reg(module, unit, base_r)?;
    if idx_mode == 0 {
        let idx = make_known_reg(module, unit, idx_val)?;
        return Ok(Some(Operand::Memory(MemoryOperand {
            base: Some(base),
            index: Some(idx),
            scale: MEM_POST_UPDATE,
            displacement: None,
        })));
    }
    let scale = match idx_val {
        0 => MEM_NO_UPDATE,
        1 => MEM_POST_UPDATE,
        3 => MEM_POST_DEC,
        _ => return Ok(None),
    };
    Ok(Some(Operand::Memory(MemoryOperand {
        base: Some(base),
        index: None,
        scale,
        displacement: None,
    })))
}

fn decode_dsp_dst_reg_or_ram(module: &mut AsmModule, du: u8, field: u8) -> Result<Operand> {
    let unit = if du == 0 { UNIT_D0 } else { UNIT_D1 };
    if (field & 0x10) == 0 {
        return Ok(Operand::Register(make_known_reg(module, unit, field)?));
    }
    decode_dsp_ram_op(module, du, true, field)
}

fn decode_dsp_dst_mul(
    module: &mut AsmModule,
    du: u8,
    field: u8,
    acc_mode: bool,
) -> Result<Option<Operand>> {
    if !acc_mode {
        return Ok(Some(decode_dsp_dst_reg_or_ram(module, du, field)?));
    }
    let unit = if du == 0 { UNIT_D0 } else { UNIT_D1 };
    if (field & 0x10) == 0 {
        let reg = make_known_reg(module, unit, field)?;
        return Ok(Some(Operand::Register(reg)));
    }
    let idx = field & 0x0F;
    if idx > 3 {
        return Ok(None);
    }
    let name = format_dsp_acc(du, idx);
    Ok(Some(Operand::Register(make_named_reg(module, &name, idx)?)))
}

fn decode_dsp_src1_reg_or_ram(module: &mut AsmModule, du: u8, field: u8) -> Result<Operand> {
    let unit = if du == 0 { UNIT_D0 } else { UNIT_D1 };
    if (field & 0x10) == 0 {
        return Ok(Operand::Register(make_known_reg(module, unit, field)?));
    }
    decode_dsp_ram_op(module, du, false, field)
}

fn decode_dsp_acc_field(module: &mut AsmModule, du: u8, field: u8) -> Result<Option<Operand>> {
    if (field & 0x10) == 0 || (field & 0x0F) > 3 {
        return Ok(None);
    }
    let idx = field & 3;
    let name = format_dsp_acc(du, idx);
    Ok(Some(Operand::Register(make_named_reg(module, &name, idx)?)))
}

fn decode_dsp_src2(
    module: &mut AsmModule,
    du: u8,
    field: u8,
    ac2: bool,
    is_o2r: bool,
) -> Result<Option<Operand>> {
    if is_o2r {
        if ac2 {
            return Ok(None);
        }
        let exec_unit = if du == 0 { UNIT_D0 } else { UNIT_D1 };
        let o2r = (field >> 3) & 3;
        let idx = field & 7;
        let unit = decode_o2r(exec_unit, o2r);
        return Ok(make_arch_reg(module, unit, idx)?.map(Operand::Register));
    }
    if ac2 {
        return decode_dsp_acc_field(module, du, field);
    }
    Ok(Some(decode_dsp_src1_reg_or_ram(module, du, field)?))
}

/// Decodes `0x90..=0x95` DSP instructions.
pub fn decode_dsp_9x(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    let byte3 = bits_u8(word, 24, 0xFF);
    let a = i128::from((word >> 19) & 0x1F);
    let b = i128::from((word >> 14) & 0x1F);
    let c = i128::from((word >> 9) & 0x1F);
    let d = i128::from((word >> 4) & 0x1F);
    match byte3 {
        0x90 | 0x95 => {
            let tid = bits_u8(word, 0, 0xF);
            let pfx = if byte3 == 0x95 { "dh" } else { "d" };
            let op = format!("{pfx} {}", format_template_reg(tid));
            finish(
                module,
                &op,
                vec![
                    Operand::Immediate(Expr::Integer(a)),
                    Operand::Immediate(Expr::Integer(b)),
                    Operand::Immediate(Expr::Integer(c)),
                    Operand::Immediate(Expr::Integer(d)),
                ],
            )
        }
        0x91 => decode_dsp_91(module, word),
        0x92 => decode_dsp_92(module, word),
        0x93 => {
            if (word & 0x1F0) != 0 {
                return Ok(None);
            }
            let tid = bits_u8(word, 0, 0xF);
            let op = format!("d {}", format_template_reg(tid));
            finish(
                module,
                &op,
                vec![
                    Operand::Immediate(Expr::Integer(a)),
                    Operand::Immediate(Expr::Integer(b)),
                    Operand::Immediate(Expr::Integer(c)),
                ],
            )
        }
        _ => decode_dsp_mem(module, word),
    }
}

fn decode_dsp_91(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    let is_imm = (word & 2) != 0;
    let l = (word & 4) != 0;
    let du = bits_u8(word, 0, 1);
    let dsp_reg = bits_u8(word, 19, 0x1F);
    let dst = if dsp_reg <= 0x0F {
        let name = format_dsp_ctrl_reg(du, dsp_reg);
        Operand::Register(make_named_reg(module, &name, dsp_reg)?)
    } else if dsp_reg <= 0x13 {
        let idx = dsp_reg & 3;
        let name = format_dsp_acc(du, idx);
        Operand::Register(make_named_reg(module, &name, idx)?)
    } else {
        return Ok(None);
    };
    let mnem = if l { "dl mov" } else { "d mov" };
    if is_imm {
        let s16 = i128::from(sign_extend((word >> 3) & 0xFFFF, 16));
        return finish(
            module,
            mnem,
            vec![dst, Operand::Immediate(Expr::Integer(s16))],
        );
    }
    if (word & 0x3FF8) != 0 {
        return Ok(None);
    }
    let src_f = bits_u8(word, 14, 0x1F);
    let src = decode_dsp_src1_reg_or_ram(module, du, src_f)?;
    finish(module, mnem, vec![dst, src])
}

fn decode_dsp_92(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    if (word & 0x3FFA) != 0 {
        return Ok(None);
    }
    let l = (word & 4) != 0;
    let du = bits_u8(word, 0, 1);
    let dsp_reg = bits_u8(word, 14, 0x1F);
    if dsp_reg > 0x0F {
        return Ok(None);
    }
    let dst = decode_dsp_dst_reg_or_ram(module, du, bits_u8(word, 19, 0x1F))?;
    let name = format_dsp_ctrl_reg(du, dsp_reg);
    let src = Operand::Register(make_named_reg(module, &name, dsp_reg)?);
    let mnem = if l { "dl mov" } else { "d mov" };
    finish(module, mnem, vec![dst, src])
}

fn decode_dsp_mem(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    if (word & 0xF8) != 0 {
        return Ok(None);
    }
    let target5 = bits_u8(word, 19, 0x1F);
    let au = bits_u8(word, 18, 1);
    let base_r = bits_u8(word, 14, 0xF);
    let idx_mode = bits_u8(word, 13, 1);
    let idx_val = bits_u8(word, 9, 0xF);
    let is_get = (word & 0x100) != 0;
    let is_l = (word & 4) != 0;
    let is_tmpl = (word & 2) != 0;
    let du = bits_u8(word, 0, 1);

    let Some(mem) = decode_dsp_addr_mode(module, au, base_r, idx_mode, idx_val)? else {
        return Ok(None);
    };
    let (is_h, target_ops) = if is_tmpl {
        if target5 > 15 || du != 0 {
            return Ok(None);
        }
        let name = format_template_reg(target5);
        (
            false,
            vec![Operand::Register(make_named_reg(module, &name, target5)?)],
        )
    } else if target5 <= 15 {
        let name0 = format_dsp_ctrl_reg(du, target5);
        let mut ts = vec![Operand::Register(make_named_reg(module, &name0, target5)?)];
        if is_l {
            let name1 = format_dsp_ctrl_reg(du ^ 1, target5);
            ts.push(Operand::Register(make_named_reg(module, &name1, target5)?));
        }
        (false, ts)
    } else if (16..=19).contains(&target5) || (24..=27).contains(&target5) {
        let is_h = target5 >= 24;
        let idx = target5 & 3;
        let name0 = format_dsp_acc(du, idx);
        let mut ts = vec![Operand::Register(make_named_reg(module, &name0, idx)?)];
        if is_l {
            let name1 = format_dsp_acc(du ^ 1, idx);
            ts.push(Operand::Register(make_named_reg(module, &name1, idx)?));
        }
        (is_h, ts)
    } else {
        return Ok(None);
    };

    let pfx = if is_h { "dh" } else { "d" };
    let op = match (is_get, is_l) {
        (true, false) => "getd",
        (true, true) => "getl",
        (false, false) => "setd",
        (false, true) => "setl",
    };
    let mut ops = Vec::with_capacity(target_ops.len() + 1);
    if is_get {
        ops.extend(target_ops);
        ops.push(mem);
    } else {
        ops.push(mem);
        ops.extend(target_ops);
    }
    finish(module, &format!("{pfx} {op}"), ops)
}

/// Decodes DSP extended bit ops (`0xAA`, `bit 8 = 1`): `D[L]` `XSDB`/`XSDW`/`RTDW`/`XSDSB`/`XSDSW`/`RTDSW`.
pub fn decode_dsp_bitext(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    if (word & 0x3EE0) != 0 {
        return Ok(None);
    }
    let op = match word & 0x0E {
        0x0 => "xsdb",
        0x2 => "xsdw",
        0x6 => "rtdw",
        0x8 => "xsdsb",
        0xA => "xsdsw",
        0xE => "rtdsw",
        _ => return Ok(None),
    };
    let pfx = if (word & 0x10) != 0 { "dl" } else { "d" };
    let du = bits_u8(word, 0, 1);
    let rd = decode_dsp_dst_reg_or_ram(module, du, bits_u8(word, 19, 0x1F))?;
    let rs = decode_dsp_src1_reg_or_ram(module, du, bits_u8(word, 14, 0x1F))?;
    finish(module, &format!("{pfx} {op}"), vec![rd, rs])
}

/// Decodes conditional DSP `ADD<cc>`/`ADDS<cc>`/`SUB<cc>`/`SUBS<cc>` (`C=1, I=0, bits 8:5 = 0b1111`).
pub fn decode_dsp_cond_add_sub(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    let byte3 = bits_u8(word, 24, 0xFF);
    let group = byte3 >> 4;
    let s = (byte3 & 8) != 0;
    let du = byte3 & 1;
    let rd_f = bits_u8(word, 19, 0x1F);
    let rs1_f = bits_u8(word, 14, 0x1F);
    let rs2_f = bits_u8(word, 9, 0x1F);
    let cc = bits_u8(word, 1, 0xF);
    let is_o2r = (word & 1) != 0;
    let rd = decode_dsp_dst_reg_or_ram(module, du, rd_f)?;
    let rs1 = decode_dsp_src1_reg_or_ram(module, du, rs1_f)?;
    let Some(rs2) = decode_dsp_src2(module, du, rs2_f, false, is_o2r)? else {
        return Ok(None);
    };
    let base = if group == 0 { "add" } else { "sub" };
    let sfx = if s { "s" } else { "" };
    finish(
        module,
        &format!("d {base}{sfx}{}", cond_name(cc)),
        vec![rd, rs1, rs2],
    )
}

/// Decodes `C=1` DSP shifts (`0x54..=0x5F`, `bit 8 = 1`): cross-unit (`bit 5 = 1`) and conditional (`bit 5 = 0`).
pub fn decode_dsp_shift_c1(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    let byte3 = bits_u8(word, 24, 0xFF);
    let s = (byte3 & 8) != 0;
    let is_imm = (byte3 & 2) != 0;
    let du = byte3 & 1;
    let rd_f = bits_u8(word, 19, 0x1F);
    let rs1_f = bits_u8(word, 14, 0x1F);
    let rs2_f = bits_u8(word, 9, 0x1F);
    let sh = match word & 0xC0 {
        0x00 => "lsl",
        0x40 => "lsr",
        0x80 => "asl",
        _ => "asr",
    };
    let sfx = if s { "s" } else { "" };
    let ac1 = (word & 1) != 0;
    let rs1 = if ac1 {
        let Some(op) = decode_dsp_acc_field(module, du, rs1_f)? else {
            return Ok(None);
        };
        op
    } else {
        decode_dsp_src1_reg_or_ram(module, du, rs1_f)?
    };
    let rs2 = if is_imm {
        Operand::Immediate(Expr::Integer(i128::from(rs2_f)))
    } else {
        decode_dsp_src1_reg_or_ram(module, du, rs2_f)?
    };
    if (word & 0x20) != 0 {
        let ud = bits_u8(word, 1, 0xF);
        let exec_unit = if du == 0 { UNIT_D0 } else { UNIT_D1 };
        if ud == exec_unit || (matches!(ud, UNIT_A0 | UNIT_A1) && rd_f == 16) {
            return Ok(None);
        }
        let Some(rd_reg) = make_arch_reg(module, ud, rd_f)? else {
            return Ok(None);
        };
        return finish(
            module,
            &format!("d {sh}{sfx}"),
            vec![Operand::Register(rd_reg), rs1, rs2],
        );
    }
    let cc = bits_u8(word, 1, 0xF);
    let rd = decode_dsp_dst_reg_or_ram(module, du, rd_f)?;
    finish(
        module,
        &format!("d {sh}{sfx}{}", cond_name(cc)),
        vec![rd, rs1, rs2],
    )
}

/// Decodes conditional DSP `QUICKRoT` (`C=1, I=0, group in 2..=4, bits 8:6 = 0b111`).
pub fn decode_dsp_cond_qlogic(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    let byte3 = bits_u8(word, 24, 0xFF);
    let group = byte3 >> 4;
    let s = (byte3 & 8) != 0;
    let du = byte3 & 1;
    let rd_f = bits_u8(word, 19, 0x1F);
    let rs1_f = bits_u8(word, 14, 0x1F);
    let rs2_f = bits_u8(word, 9, 0x1F);
    let q_is_3 = (word & 0x20) != 0;
    let cc = bits_u8(word, 1, 0xF);
    let is_o2r = (word & 1) != 0;
    let rd = decode_dsp_dst_reg_or_ram(module, du, rd_f)?;
    let rs1 = decode_dsp_src1_reg_or_ram(module, du, rs1_f)?;
    let Some(rs2) = decode_dsp_src2(module, du, rs2_f, false, is_o2r)? else {
        return Ok(None);
    };
    let au = if du == 0 { UNIT_A0 } else { UNIT_A1 };
    let q_idx = if q_is_3 { 3 } else { 2 };
    let qreg = Operand::Register(make_known_reg(module, au, q_idx)?);
    let base = match group {
        2 => "and",
        3 => "or",
        _ => "xor",
    };
    let sfx = if s { "s" } else { "" };
    finish(
        module,
        &format!("d {base}{sfx}q{}", cond_name(cc)),
        vec![rd, rs1, rs2, qreg],
    )
}

/// Decodes DSP 16-bit signed immediate across all groups (`0..4, 6, 7`, `bits 1:0 = 11`).
pub fn decode_dsp_imm16(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    let byte3 = bits_u8(word, 24, 0xFF);
    let group = byte3 >> 4;
    let s = (byte3 & 8) != 0;
    let du = byte3 & 1;
    if group == 6 && s {
        return Ok(None);
    }
    let reg5 = bits_u8(word, 19, 0x1F);
    let s16 = i128::from(sign_extend((word >> 3) & 0xFFFF, 16));
    let imm = Operand::Immediate(Expr::Integer(s16));
    let pfx = if (word & 4) != 0 { "dl" } else { "d" };
    if group == 7 {
        let src = decode_dsp_src1_reg_or_ram(module, du, reg5)?;
        let op = if s { "tst" } else { "cmp" };
        return finish(module, &format!("{pfx} {op}"), vec![src, imm]);
    }
    let dst = decode_dsp_dst_reg_or_ram(module, du, reg5)?;
    let src = decode_dsp_src1_reg_or_ram(module, du, reg5)?;
    let sfx = if s { "s" } else { "" };
    let base = match group {
        0 => "add",
        1 => "sub",
        2 => "and",
        3 => "or",
        4 => "xor",
        _ => "mul",
    };
    finish(module, &format!("{pfx} {base}{sfx}"), vec![dst, src, imm])
}

/// Decodes DSP immediate shift (`0x52`/`0x53`/`0x5A`/`0x5B`, `bit 8 = 1`), including `DT` mode.
pub fn decode_dsp_shift_imm(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    if (word & 2) != 0 {
        return decode_dsp_dt(module, word);
    }
    let byte3 = bits_u8(word, 24, 0xFF);
    let s = (byte3 & 8) != 0;
    let du = byte3 & 1;
    decode_dsp_shift(
        module,
        word,
        s,
        du,
        bits_u8(word, 19, 0x1F),
        bits_u8(word, 14, 0x1F),
        bits_u8(word, 9, 0x1F),
        true,
    )
}

/// Decodes DSP ALU/template instruction (`0x00..0x7F`, `C=0, I=0`, `bit 8 = 1`).
pub fn decode_dsp_alu(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    if (word & 2) != 0 {
        return decode_dsp_dt(module, word);
    }
    let byte3 = bits_u8(word, 24, 0xFF);
    let group = byte3 >> 4;
    let s = (byte3 & 8) != 0;
    let du = byte3 & 1;
    let rd_f = bits_u8(word, 19, 0x1F);
    let rs1_f = bits_u8(word, 14, 0x1F);
    let rs2_f = bits_u8(word, 9, 0x1F);

    match group {
        0 | 1 => decode_dsp_add_sub(module, word, group, s, du, rd_f, rs1_f, rs2_f),
        2..=4 => decode_dsp_logic_b8(module, word, group, s, du, rd_f, rs1_f, rs2_f),
        5 => decode_dsp_shift(module, word, s, du, rd_f, rs1_f, rs2_f, false),
        6 => decode_dsp_mul(module, word, s, du, rd_f, rs1_f, rs2_f),
        _ => decode_dsp_group7(module, word, s, du, rd_f, rs1_f, rs2_f),
    }
}

#[expect(clippy::too_many_arguments, reason = "unpacked instruction bitfields")]
fn decode_dsp_add_sub(
    module: &mut AsmModule,
    word: u32,
    group: u8,
    s: bool,
    du: u8,
    rd_f: u8,
    rs1_f: u8,
    rs2_f: u8,
) -> Result<Option<Instruction>> {
    if (word & 0x40) != 0 {
        if !s && (word & 0x00E7_FFFF) == 0x0080_0140 {
            let ac_idx = bits_u8(word, 19, 3);
            let d_op = Operand::Register(make_named_reg(module, &format_dsp_acc(du, 0), 0)?);
            let s1_op =
                Operand::Register(make_named_reg(module, &format_dsp_acc(du, ac_idx), ac_idx)?);
            let s2_op = Operand::Register(make_named_reg(module, &format_dsp_acc(du ^ 1, 0), 0)?);
            let base = if group == 0 { "add" } else { "sub" };
            return finish(module, &format!("d {base}"), vec![d_op, s1_op, s2_op]);
        }
        if group == 0 && s && (word & 0x0007_C16F) == 0x0000_0144 {
            let to_fx = (word & 0x80) != 0;
            let is_l = (word & 0x10) != 0;
            let d_unit = if du == 0 { UNIT_D0 } else { UNIT_D1 };
            let (dst_unit, src_unit) = if to_fx {
                (UNIT_FX, d_unit)
            } else {
                (d_unit, UNIT_FX)
            };
            let (Some(rd), Some(rs)) = (
                make_arch_reg(module, dst_unit, rd_f)?.map(Operand::Register),
                make_arch_reg(module, src_unit, rs2_f)?.map(Operand::Register),
            ) else {
                return Ok(None);
            };
            let mnem = if is_l { "f movl" } else { "f movd" };
            return finish(module, mnem, vec![rd, rs]);
        }
        return Ok(None);
    }
    let ac2 = (word & 0x80) != 0;
    let is_rd = (word & 1) != 0;
    let mut pfx = String::from("d");
    if (word & 0x10) != 0 {
        pfx.push('l');
    }
    if (word & 0x08) != 0 {
        pfx.push('m');
    }
    if (word & 0x20) != 0 {
        pfx.push('o');
    }
    let rd = decode_dsp_dst_reg_or_ram(module, du, rd_f)?;
    let Some(rs2) = decode_dsp_src2(module, du, rs2_f, ac2, is_rd)? else {
        return Ok(None);
    };
    let sfx = if s { "s" } else { "" };
    if (word & 0x04) != 0 {
        if rs1_f != 0 {
            return Ok(None);
        }
        let base = if group == 0 { "mov" } else { "neg" };
        return finish(module, &format!("{pfx} {base}{sfx}"), vec![rd, rs2]);
    }
    let rs1 = decode_dsp_src1_reg_or_ram(module, du, rs1_f)?;
    let base = if group == 0 { "add" } else { "sub" };
    finish(module, &format!("{pfx} {base}{sfx}"), vec![rd, rs1, rs2])
}

#[expect(clippy::too_many_arguments, reason = "unpacked instruction bitfields")]
fn decode_dsp_logic_b8(
    module: &mut AsmModule,
    word: u32,
    group: u8,
    s: bool,
    du: u8,
    rd_f: u8,
    rs1_f: u8,
    rs2_f: u8,
) -> Result<Option<Instruction>> {
    let is_q = (word & 0x40) != 0;
    let l = (word & 0x10) != 0;
    let is_rd = (word & 1) != 0;
    let sub = word & 0x0C;
    let sfx = if s { "s" } else { "" };
    let rd = decode_dsp_dst_reg_or_ram(module, du, rd_f)?;
    let rs1 = decode_dsp_src1_reg_or_ram(module, du, rs1_f)?;
    if is_q {
        if sub != 0 {
            return Ok(None);
        }
        let Some(rs2) = decode_dsp_src2(module, du, rs2_f, false, is_rd)? else {
            return Ok(None);
        };
        let mut pfx = String::from("d");
        if l {
            pfx.push('l');
        }
        if (word & 0x20) != 0 {
            pfx.push('q');
        }
        let base = match group {
            2 => "and",
            3 => "or",
            _ => "xor",
        };
        let au = if du == 0 { UNIT_A0 } else { UNIT_A1 };
        let q_idx = if (word & 0x80) != 0 { 3 } else { 2 };
        let qreg = Operand::Register(make_known_reg(module, au, q_idx)?);
        return finish(
            module,
            &format!("{pfx} {base}{sfx}q"),
            vec![rd, rs1, rs2, qreg],
        );
    }
    if sub == 0 {
        if (word & 0x20) != 0 {
            return Ok(None);
        }
        let ac2 = (word & 0x80) != 0;
        let Some(rs2) = decode_dsp_src2(module, du, rs2_f, ac2, is_rd)? else {
            return Ok(None);
        };
        let pfx = if l { "dl" } else { "d" };
        let base = match group {
            2 => "and",
            3 => "or",
            _ => "xor",
        };
        return finish(module, &format!("{pfx} {base}{sfx}"), vec![rd, rs1, rs2]);
    }
    if sub != 0x08 && sub != 0x0C {
        return Ok(None);
    }
    let Some(rs2) = decode_dsp_src2(module, du, rs2_f, false, is_rd)? else {
        return Ok(None);
    };
    let mut pfx = String::from("d");
    if l {
        pfx.push('l');
    }
    if (word & 0x80) != 0 {
        pfx.push('m');
    }
    if (word & 0x20) != 0 {
        pfx.push('o');
    }
    let base = match (group, sub) {
        (2, 0x08) => "addb8",
        (2, _) => "addt8",
        (3, 0x08) => "subb8",
        (3, _) => "subt8",
        (4, 0x08) => "mulb8",
        _ => "mult8",
    };
    finish(module, &format!("{pfx} {base}{sfx}"), vec![rd, rs1, rs2])
}

#[expect(clippy::too_many_arguments, reason = "unpacked instruction bitfields")]
fn decode_dsp_shift(
    module: &mut AsmModule,
    word: u32,
    s: bool,
    du: u8,
    rd_f: u8,
    rs1_f: u8,
    rs2_f: u8,
    is_imm: bool,
) -> Result<Option<Instruction>> {
    if (word & 0x20) != 0 {
        return Ok(None);
    }
    let sh = match word & 0xC0 {
        0x00 => "lsl",
        0x40 => "lsr",
        0x80 => "asl",
        _ => "asr",
    };
    let mut pfx = String::from("d");
    if (word & 0x10) != 0 {
        pfx.push('l');
    }
    match word & 0x0C {
        0x00 => {}
        0x04 => pfx.push('r'),
        0x08 => pfx.push('g'),
        _ => pfx.push('b'),
    }
    let ac1 = (word & 1) != 0;
    let rd = decode_dsp_dst_reg_or_ram(module, du, rd_f)?;
    let rs1 = if ac1 {
        let Some(op) = decode_dsp_acc_field(module, du, rs1_f)? else {
            return Ok(None);
        };
        op
    } else {
        decode_dsp_src1_reg_or_ram(module, du, rs1_f)?
    };
    let rs2 = if is_imm {
        Operand::Immediate(Expr::Integer(i128::from(rs2_f)))
    } else {
        decode_dsp_src1_reg_or_ram(module, du, rs2_f)?
    };
    let sfx = if s { "s" } else { "" };
    finish(module, &format!("{pfx} {sh}{sfx}"), vec![rd, rs1, rs2])
}

fn decode_dsp_mul(
    module: &mut AsmModule,
    word: u32,
    s: bool,
    du: u8,
    rd_f: u8,
    rs1_f: u8,
    rs2_f: u8,
) -> Result<Option<Instruction>> {
    let pnz = word & 0x84;
    let acc_mode = pnz != 0;
    let is_rd = (word & 1) != 0;
    let mut pfx = String::from("d");
    if (word & 0x10) != 0 {
        pfx.push('l');
    }
    if (word & 0x08) != 0 {
        pfx.push('m');
    }
    if (word & 0x20) != 0 {
        pfx.push('o');
    }
    if (word & 0x40) != 0 {
        pfx.push('u');
    }
    match pnz {
        0x80 => pfx.push('p'),
        0x84 => pfx.push('n'),
        0x04 => pfx.push('z'),
        _ => {}
    }
    let (Some(rd), Some(rs2)) = (
        decode_dsp_dst_mul(module, du, rd_f, acc_mode)?,
        decode_dsp_src2(module, du, rs2_f, false, is_rd)?,
    ) else {
        return Ok(None);
    };
    let rs1 = decode_dsp_src1_reg_or_ram(module, du, rs1_f)?;
    let op = if s { "muls" } else { "mul" };
    finish(module, &format!("{pfx} {op}"), vec![rd, rs1, rs2])
}

fn decode_dsp_group7(
    module: &mut AsmModule,
    word: u32,
    s: bool,
    du: u8,
    rd_f: u8,
    rs1_f: u8,
    rs2_f: u8,
) -> Result<Option<Instruction>> {
    if (word & 0x40) != 0 {
        return Ok(None);
    }
    let ac2 = (word & 0x80) != 0;
    let is_rd = (word & 1) != 0;
    let sub = word & 0x2C;
    let pfx = if (word & 0x10) != 0 { "dl" } else { "d" };
    let rs1 = decode_dsp_src1_reg_or_ram(module, du, rs1_f)?;
    if sub == 0 {
        if rd_f != 0 {
            return Ok(None);
        }
        let Some(rs2) = decode_dsp_src2(module, du, rs2_f, ac2, is_rd)? else {
            return Ok(None);
        };
        let op = if s { "tst" } else { "cmp" };
        return finish(module, &format!("{pfx} {op}"), vec![rs1, rs2]);
    }
    if s || is_rd {
        return Ok(None);
    }
    let rd = decode_dsp_dst_reg_or_ram(module, du, rd_f)?;
    if matches!(sub, 0x04 | 0x08 | 0x28) {
        if rs2_f != 0 || ac2 {
            return Ok(None);
        }
        let op = match sub {
            0x04 => "ffb",
            0x08 => "norm",
            _ => "abs",
        };
        return finish(module, &format!("{pfx} {op}"), vec![rd, rs1]);
    }
    let op = match sub {
        0x20 => "min",
        0x24 => "max",
        0x2C => "nmin",
        _ => return Ok(None),
    };
    let Some(rs2) = decode_dsp_src2(module, du, rs2_f, ac2, false)? else {
        return Ok(None);
    };
    finish(module, &format!("{pfx} {op}"), vec![rd, rs1, rs2])
}

#[expect(
    clippy::too_many_lines,
    reason = "decodes all DT template instruction classes"
)]
fn decode_dsp_dt(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    let byte3 = bits_u8(word, 24, 0xFF);
    let group = byte3 >> 4;
    let s = (byte3 & 8) != 0;
    let is_imm = (byte3 & 2) != 0;
    let du = byte3 & 1;
    let is_load = (word & (1 << 13)) != 0;
    let tid = bits_u8(word, 9, 0xF);

    let is_ram_tmpl = (word & 0x0087_C000) == 0x0086_0000;
    let mem = if is_ram_tmpl {
        if (group == 5 && (word & 0x20) != 0) || (group != 5 && (word & 1) != 0) {
            return Ok(None);
        }
        decode_dsp_ram_op(module, du, !is_load, bits_u8(word, 19, 0x1F))?
    } else {
        let au = bits_u8(word, 23, 1);
        let base_r = bits_u8(word, 19, 0xF);
        let idx_mode = bits_u8(word, 18, 1);
        let idx_val = bits_u8(word, 14, 0xF);
        let Some(m) = decode_dsp_addr_mode(module, au, base_r, idx_mode, idx_val)? else {
            return Ok(None);
        };
        m
    };
    let treg = Operand::Register(make_named_reg(module, &format_template_reg(tid), tid)?);
    let dunit = if du == 0 { UNIT_D0 } else { UNIT_D1 };
    let dreg = Operand::Register(make_known_reg(module, dunit, 0)?);
    let acc0 = Operand::Register(make_named_reg(module, &format_dsp_acc(du, 0), 0)?);
    let sfx = if s { "s" } else { "" };
    let mut pfx = String::from("d");
    let mut data_ops: Vec<Operand>;
    let op_name: String;

    match group {
        0 | 1 => {
            if (word & 0x40) != 0 {
                if s || (word & 0xBC) != 0 {
                    return Ok(None);
                }
                if (word & 1) != 0 {
                    pfx.push('w');
                }
                pfx.push('t');
                let acc_other =
                    Operand::Register(make_named_reg(module, &format_dsp_acc(du ^ 1, 0), 0)?);
                op_name = String::from(if group == 0 { "add" } else { "sub" });
                data_ops = vec![acc0.clone(), acc0, acc_other];
            } else {
                if (word & 0x10) != 0 {
                    pfx.push('l');
                }
                if (word & 0x08) != 0 {
                    pfx.push('m');
                }
                if (word & 0x20) != 0 {
                    pfx.push('o');
                }
                if (word & 1) != 0 {
                    pfx.push('w');
                }
                pfx.push('t');
                let ac2 = (word & 0x80) != 0;
                let s2 = if ac2 { acc0 } else { dreg.clone() };
                if (word & 4) != 0 {
                    let base = if group == 0 { "mov" } else { "neg" };
                    op_name = format!("{base}{sfx}");
                    data_ops = vec![dreg, s2];
                } else {
                    let base = if group == 0 { "add" } else { "sub" };
                    op_name = format!("{base}{sfx}");
                    data_ops = vec![dreg.clone(), dreg, s2];
                }
            }
        }
        2..=4 => {
            let is_q = (word & 0x40) != 0;
            let sub = word & 0x0C;
            if is_q {
                if sub != 0 {
                    return Ok(None);
                }
                if (word & 0x10) != 0 {
                    pfx.push('l');
                }
                if (word & 0x20) != 0 {
                    pfx.push('q');
                }
                if (word & 1) != 0 {
                    pfx.push('w');
                }
                pfx.push('t');
                let base = match group {
                    2 => "and",
                    3 => "or",
                    _ => "xor",
                };
                let q_au = if du == 0 { UNIT_A0 } else { UNIT_A1 };
                let q_idx = if (word & 0x80) != 0 { 3 } else { 2 };
                let qreg = Operand::Register(make_known_reg(module, q_au, q_idx)?);
                op_name = format!("{base}{sfx}q");
                data_ops = vec![dreg.clone(), dreg.clone(), dreg, qreg];
            } else if sub == 0 {
                if (word & 0x20) != 0 {
                    return Ok(None);
                }
                if (word & 0x10) != 0 {
                    pfx.push('l');
                }
                if (word & 1) != 0 {
                    pfx.push('w');
                }
                pfx.push('t');
                let base = match group {
                    2 => "and",
                    3 => "or",
                    _ => "xor",
                };
                let s2 = if (word & 0x80) != 0 {
                    acc0
                } else {
                    dreg.clone()
                };
                op_name = format!("{base}{sfx}");
                data_ops = vec![dreg.clone(), dreg, s2];
            } else if sub == 0x08 || sub == 0x0C {
                if (word & 0x10) != 0 {
                    pfx.push('l');
                }
                if (word & 0x80) != 0 {
                    pfx.push('m');
                }
                if (word & 0x20) != 0 {
                    pfx.push('o');
                }
                if (word & 1) != 0 {
                    pfx.push('w');
                }
                pfx.push('t');
                let base = match (group, sub) {
                    (2, 0x08) => "addb8",
                    (2, _) => "addt8",
                    (3, 0x08) => "subb8",
                    (3, _) => "subt8",
                    (4, 0x08) => "mulb8",
                    _ => "mult8",
                };
                op_name = format!("{base}{sfx}");
                data_ops = vec![dreg.clone(), dreg.clone(), dreg];
            } else {
                return Ok(None);
            }
        }
        5 => {
            if (word & 0x10) != 0 {
                pfx.push('l');
            }
            match word & 0x0C {
                0x00 => {}
                0x04 => pfx.push('r'),
                0x08 => pfx.push('g'),
                _ => pfx.push('b'),
            }
            if (word & 0x20) != 0 {
                pfx.push('w');
            }
            pfx.push('t');
            let sh = match word & 0xC0 {
                0x00 => "lsl",
                0x40 => "lsr",
                0x80 => "asl",
                _ => "asr",
            };
            op_name = format!("{sh}{sfx}");
            let s1 = if (word & 1) != 0 { acc0 } else { dreg.clone() };
            let s2 = if is_imm {
                Operand::Immediate(Expr::Integer(0))
            } else {
                dreg.clone()
            };
            data_ops = vec![dreg, s1, s2];
        }
        6 => {
            let pnz = word & 0x84;
            if (word & 0x10) != 0 {
                pfx.push('l');
            }
            if (word & 0x08) != 0 {
                pfx.push('m');
            }
            if (word & 0x20) != 0 {
                pfx.push('o');
            }
            if (word & 0x40) != 0 {
                pfx.push('u');
            }
            match pnz {
                0x80 => pfx.push('p'),
                0x84 => pfx.push('n'),
                0x04 => pfx.push('z'),
                _ => {}
            }
            if (word & 1) != 0 {
                pfx.push('w');
            }
            pfx.push('t');
            op_name = format!("mul{sfx}");
            let dst = if pnz != 0 { acc0 } else { dreg.clone() };
            data_ops = vec![dst, dreg.clone(), dreg];
        }
        _ => {
            if (word & 0x40) != 0 {
                return Ok(None);
            }
            let sub = word & 0x2C;
            let ac2 = (word & 0x80) != 0;
            if (word & 0x10) != 0 {
                pfx.push('l');
            }
            if (word & 1) != 0 {
                pfx.push('w');
            }
            pfx.push('t');
            if sub == 0 {
                op_name = String::from(if s { "tst" } else { "cmp" });
                let s2 = if ac2 { acc0 } else { dreg.clone() };
                data_ops = vec![dreg, s2];
            } else if s {
                return Ok(None);
            } else if matches!(sub, 0x04 | 0x08 | 0x28) {
                if ac2 {
                    return Ok(None);
                }
                op_name = String::from(match sub {
                    0x04 => "ffb",
                    0x08 => "norm",
                    _ => "abs",
                });
                data_ops = vec![dreg.clone(), dreg];
            } else {
                op_name = String::from(match sub {
                    0x20 => "min",
                    0x24 => "max",
                    0x2C => "nmin",
                    _ => return Ok(None),
                });
                let s2 = if ac2 { acc0 } else { dreg.clone() };
                data_ops = vec![dreg.clone(), dreg, s2];
            }
        }
    }

    if is_load {
        data_ops.push(treg);
        data_ops.push(mem);
    } else {
        data_ops.push(mem);
        data_ops.push(treg);
    }
    finish(module, &format!("{pfx} {op_name}"), data_ops)
}
