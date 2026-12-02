use crate::dsp::{
    decode_dsp_9x, decode_dsp_alu, decode_dsp_bitext, decode_dsp_cond_add_sub,
    decode_dsp_cond_qlogic, decode_dsp_imm16, decode_dsp_shift_c1, decode_dsp_shift_imm,
    encode_dsp,
};
use crate::fpu::{decode_fpu, encode_fpu, is_native_fpu_only_op};
use crate::regs::{
    ArchReg, UNIT_A0, UNIT_A1, UNIT_CT, UNIT_D0, UNIT_D1, UNIT_FX, UNIT_PORT, UNIT_TR, UNIT_TT,
    bits_u8, bu2_to_unit, cond_name, decode_o2r, encode_o2r, is_partner_pair, make_arch_reg,
    make_known_reg, make_named_reg, mask_signed, parse_arch_reg, parse_cond, partner_unit,
    sign_extend, unit_to_bu2,
};
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, Error, Expr, Instruction, InstructionEncoding, MemoryOperand, Operand, Result,
};

/// Memory operand `scale` tags shared between core codec, DSP codec, and frontend.
pub const MEM_NO_UPDATE: u8 = 1;
pub const MEM_POST_UPDATE: u8 = 2;
pub const MEM_PRE_UPDATE: u8 = 3;
pub const MEM_POST_DEC: u8 = 4;
pub const MEM_PRE_DEC: u8 = 5;

#[derive(Clone, Copy)]
enum ImmKind {
    Plain,
    Top,
    MaskBottom,
    MaskTop,
    Quad,
}

#[derive(Clone, Copy)]
struct AluSpec {
    group: u8,
    s: bool,
    cond: Option<u8>,
    kind: ImmKind,
    sub: u8, // 0=normal, 1=mov/neg, 2=lsr, 3=asr, 4=muld
}

fn finish_insn(
    module: &mut AsmModule,
    mnem: &str,
    ops: Vec<Operand>,
) -> Result<Option<Instruction>> {
    let mut insn = Instruction::new(0, module.intern(mnem)?);
    insn.operands = ops;
    Ok(Some(insn))
}

fn parse_reg_op(module: &AsmModule, op: &Operand) -> Result<ArchReg> {
    let Operand::Register(reg) = op else {
        return Err(Error::Malformed("expected register"));
    };
    let name = module.resolve(reg.name)?;
    parse_arch_reg(name).ok_or(Error::Malformed("unknown register"))
}

fn parse_mem_reg(module: &AsmModule, reg: Option<stratum_asm::Register>) -> Result<ArchReg> {
    let r = reg.ok_or(Error::Malformed("missing base"))?;
    let name = module.resolve(r.name)?;
    parse_arch_reg(name).ok_or(Error::Malformed("unknown register"))
}

fn parse_imm_op(op: &Operand) -> Result<i128> {
    let Operand::Immediate(Expr::Integer(v)) = op else {
        return Err(Error::Malformed("expected immediate"));
    };
    Ok(*v)
}

const fn is_gp_unit(unit: u8) -> bool {
    matches!(unit, UNIT_D0 | UNIT_D1 | UNIT_A0 | UNIT_A1)
}

const fn is_data_unit(unit: u8) -> bool {
    matches!(unit, UNIT_D0 | UNIT_D1)
}

const fn is_cpc(reg: ArchReg) -> bool {
    matches!(reg.unit, UNIT_A0 | UNIT_A1) && reg.index == 16
}

fn alu_byte3(exec_unit: u8, group: u8, s: bool, c: bool, i: bool) -> Result<u32> {
    let flags = (u32::from(c) << 2) | (u32::from(i) << 1);
    match exec_unit {
        UNIT_D0 => Ok((u32::from(group) << 4) | (u32::from(s) << 3) | flags),
        UNIT_D1 => Ok((u32::from(group) << 4) | (u32::from(s) << 3) | flags | 1),
        UNIT_A0 | UNIT_A1 if !s && group <= 1 => {
            let base = if group == 0 { 0x80_u32 } else { 0x88_u32 };
            Ok(base | flags | u32::from(exec_unit == UNIT_A1))
        }
        _ => Err(Error::Malformed("invalid execution unit")),
    }
}

fn encode_rs2_field(exec_unit: u8, rs2: ArchReg) -> Result<(u32, u32)> {
    if rs2.unit == exec_unit {
        return Ok((u32::from(rs2.index) << 9, 0));
    }
    let o2r = encode_o2r(exec_unit, rs2.unit).ok_or(Error::Malformed("invalid cross-unit Rs2"))?;
    if rs2.index > 7 {
        return Err(Error::ValueOutOfRange("cross-unit Rs2 index"));
    }
    Ok((((u32::from(o2r) << 3) | u32::from(rs2.index)) << 9, 1))
}

fn encode_imm16_fields(val: i128, is_top: bool, allow_se: bool) -> Result<(u32, u32)> {
    if !is_top && allow_se && (-32768..0).contains(&val) {
        let s16 = i16::try_from(val)
            .ok()
            .ok_or(Error::ValueOutOfRange("imm16"))?;
        let raw = u32::from(u16::from_le_bytes(s16.to_le_bytes()));
        return Ok((raw << 3, 2));
    }
    let u16v = u16::try_from(val).map_err(|_| Error::ValueOutOfRange("imm16"))?;
    Ok((u32::from(u16v) << 3, u32::from(is_top)))
}

fn encode_scaled_signed(val: i128, shift: u32, bits: u32) -> Result<u32> {
    let step = 1_i128 << shift;
    if val % step != 0 {
        return Err(Error::ValueOutOfRange("unaligned offset"));
    }
    let scaled = val / step;
    let min = -(1_i128 << (bits - 1));
    let max = (1_i128 << (bits - 1)) - 1;
    if scaled < min || scaled > max {
        return Err(Error::ValueOutOfRange("offset out of range"));
    }
    let s32 = i32::try_from(scaled)
        .ok()
        .ok_or(Error::ValueOutOfRange("offset out of range"))?;
    Ok(mask_signed(s32, bits))
}

fn encode_scaled_unsigned(val: i128, shift: u32, bits: u32) -> Result<u32> {
    let step = 1_i128 << shift;
    if val < 0 || val % step != 0 {
        return Err(Error::ValueOutOfRange("invalid unsigned offset"));
    }
    let scaled = val / step;
    let max = (1_i128 << bits) - 1;
    if scaled > max {
        return Err(Error::ValueOutOfRange("offset out of range"));
    }
    u32::try_from(scaled)
        .ok()
        .ok_or(Error::ValueOutOfRange("offset out of range"))
}

const fn size_char(code: u8) -> char {
    match code & 3 {
        0 => 'b',
        1 => 'w',
        2 => 'd',
        _ => 'l',
    }
}

fn is_fx_operand(module: &AsmModule, op: &Operand) -> bool {
    let Operand::Register(reg) = op else {
        return false;
    };
    module
        .resolve(reg.name)
        .ok()
        .and_then(parse_arch_reg)
        .is_some_and(|r| r.unit == UNIT_FX)
}

fn encode_fpu_mov_d_fx(module: &AsmModule, is_l: bool, d: &Operand, s: &Operand) -> Result<u32> {
    let rd = parse_reg_op(module, d)?;
    let rs = parse_reg_op(module, s)?;
    let (to_fx, du) = match (rd.unit, rs.unit) {
        (UNIT_FX, UNIT_D0) => (1_u32, 0_u32),
        (UNIT_FX, UNIT_D1) => (1_u32, 1_u32),
        (UNIT_D0, UNIT_FX) => (0_u32, 0_u32),
        (UNIT_D1, UNIT_FX) => (0_u32, 1_u32),
        _ => return Err(Error::Malformed("F MOVD/MOVL requires D0/D1 and FX")),
    };
    Ok(((0x08 | du) << 24)
        | (u32::from(rd.index) << 19)
        | (u32::from(rs.index) << 9)
        | 0x144
        | (to_fx << 7)
        | (u32::from(is_l) << 4))
}

fn encode_fpu_mmov_d_fx(module: &AsmModule, is_l: bool, ops: &[Operand]) -> Result<u32> {
    if ops.len() < 2 || (ops.len() & 1) != 0 {
        return Err(Error::Malformed("operand count"));
    }
    let half = ops.len() / 2;
    let (first_half, second_half) = ops.split_at(half);
    let first_is_fx = is_fx_operand(module, first_half.first().ok_or(Error::Malformed("empty"))?);
    let (fx_slice, d_slice) = if first_is_fx {
        (first_half, second_half)
    } else {
        (second_half, first_half)
    };
    let (d_unit, first_d, rmask7) = encode_reg_list_mask7(module, d_slice, false)?;
    let du = match d_unit {
        UNIT_D0 => 0_u32,
        UNIT_D1 => 1_u32,
        _ => return Err(Error::Malformed("F MMOVD/MMOVL requires D0/D1 list")),
    };
    let fx_step = if is_l { 2_u8 } else { 1_u8 };
    let first_fx_op = fx_slice.first().ok_or(Error::Malformed("operand count"))?;
    let first_fx_reg = parse_reg_op(module, first_fx_op)?;
    if first_fx_reg.unit != UNIT_FX || (is_l && (first_fx_reg.index & 1) != 0) {
        return Err(Error::Malformed("expected FX register list"));
    }
    for (i, op) in fx_slice.iter().enumerate() {
        let r = parse_reg_op(module, op)?;
        let expected = first_fx_reg.index.saturating_add(
            u8::try_from(i)
                .ok()
                .ok_or(Error::ValueOutOfRange("FX list"))?
                .saturating_mul(fx_step),
        );
        if r.unit != UNIT_FX || r.index != expected {
            return Err(Error::Malformed("expected consecutive FX registers"));
        }
    }
    let byte3 = match (first_is_fx, is_l) {
        (false, false) => 0xBE_u32,
        (false, true) => 0xBF_u32,
        (true, false) => 0xCE_u32,
        (true, true) => 0xCF_u32,
    };
    Ok((byte3 << 24)
        | (u32::from(first_d) << 19)
        | (u32::from(first_fx_reg.index) << 14)
        | (rmask7 << 7)
        | 0x02
        | du)
}

fn encode_fpu_or_core(module: &AsmModule, prefix: &str, op: &str, ops: &[Operand]) -> Result<u32> {
    if is_native_fpu_only_op(op) || !matches!(prefix, "f" | "fd" | "fl") {
        return encode_fpu(module, prefix, op, ops);
    }
    if op == "swap" && !ops.is_empty() && ops.iter().all(|o| is_fx_operand(module, o)) {
        return encode_fpu(module, prefix, op, ops);
    }
    if prefix == "f"
        && matches!(op, "movd" | "movl")
        && let [d, s] = ops
        && (is_fx_operand(module, d) ^ is_fx_operand(module, s))
        && !matches!(
            parse_reg_op(module, s),
            Ok(ArchReg {
                unit: UNIT_PORT,
                index: 0
            })
        )
    {
        return encode_fpu_mov_d_fx(module, op == "movl", d, s);
    }
    if prefix == "f" && matches!(op, "mmovd" | "mmovl") {
        let last_is_rd = ops.last().is_some_and(|o| {
            matches!(
                parse_reg_op(module, o),
                Ok(ArchReg {
                    unit: UNIT_PORT,
                    index: 0
                })
            )
        });
        if !last_is_rd {
            return encode_fpu_mmov_d_fx(module, op == "mmovl", ops);
        }
    }
    if matches!(op, "getl" | "setl") {
        let is_set = op == "setl";
        let [a, b, c] = ops else {
            return Err(Error::Malformed("F GETL/SETL requires adjacent FX pair"));
        };
        let (r1, r2) = if is_set { (b, c) } else { (a, b) };
        if !is_fx_operand(module, r1) || !is_fx_operand(module, r2) {
            return Err(Error::Malformed("F GETL/SETL requires adjacent FX pair"));
        }
        return encode_mem_op(module, 3, ops, is_set, false);
    }
    if op == "mov" {
        if let [d, s] = ops
            && is_fx_operand(module, d)
            && (is_fx_operand(module, s) || matches!(s, Operand::Immediate(_)))
        {
            return encode_fpu(module, prefix, op, ops);
        }
        return encode_core_word(module, op, ops);
    }
    if matches!(
        op,
        "add" | "sub" | "mul" | "min" | "max" | "cmp" | "abs" | "neg"
    ) {
        let srcs = if op == "cmp" {
            ops
        } else {
            ops.get(1..).unwrap_or(&[])
        };
        if srcs.iter().any(|o| is_fx_operand(module, o)) {
            return encode_fpu(module, prefix, op, ops);
        }
    }
    encode_core_word(module, op, ops)
}

/// Encodes a single `MetaG` instruction into little-endian machine bytes.
pub fn encode(module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
    let raw_mnem = module.resolve(instruction.mnemonic)?;
    let lower = raw_mnem.trim().to_ascii_lowercase();
    let ops = &instruction.operands;

    if let Some((prefix, rest)) = lower.split_once(char::is_whitespace) {
        let op = rest.trim();
        let word = if prefix.starts_with('d') {
            encode_dsp(module, prefix, op, ops)?
        } else if prefix.starts_with('f') {
            encode_fpu_or_core(module, prefix, op, ops)?
        } else {
            return Err(Error::Unsupported("instruction"));
        };
        return Ok(word.to_le_bytes().to_vec());
    }

    match lower.as_str() {
        "insn8" | ".byte" | ".inst" => {
            let [imm] = ops.as_slice() else {
                return Err(Error::Malformed("operand count"));
            };
            let b = u8::try_from(parse_imm_op(imm)?)
                .map_err(|_| Error::ValueOutOfRange("insn8 value"))?;
            return Ok(vec![b]);
        }
        "insn32" | "insn" | ".long" | ".4byte" => {
            let [imm] = ops.as_slice() else {
                return Err(Error::Malformed("operand count"));
            };
            let w = u32::try_from(parse_imm_op(imm)?)
                .map_err(|_| Error::ValueOutOfRange("insn32 value"))?;
            return Ok(w.to_le_bytes().to_vec());
        }
        _ => {}
    }

    let word = encode_core_word(module, &lower, ops)?;
    Ok(word.to_le_bytes().to_vec())
}

fn encode_core_word(module: &AsmModule, mnem: &str, ops: &[Operand]) -> Result<u32> {
    match mnem {
        "nop" => expect_empty(ops, 0xA0FF_FFFE),
        "rti" => expect_empty(ops, 0xA3FF_FFFF),
        "rth" => expect_empty(ops, 0xA37F_FFFF),
        "lock0" => expect_empty(ops, 0xA800_0000),
        "lock1" => expect_empty(ops, 0xA800_0001),
        "lock2" => expect_empty(ops, 0xA800_0003),
        "br" => encode_branch(ops, 0, true),
        "b" => encode_branch(ops, 0, false),
        "kick" => encode_kick(module, ops),
        "ttmov" => encode_ttmov(module, ops, 0),
        "callr" => encode_callr(module, ops),
        "jump" => encode_jump_call(module, ops, false),
        "call" => encode_jump_call(module, ops, true),
        "dcache" | "cachewd" | "cachewl" | "cacherd" | "cacherl" | "lnkgetb" | "lnkgetw"
        | "lnkgetd" | "lnkgetl" => encode_dcache(module, mnem, ops),
        "icache" => encode_icache(ops),
        "switch" => encode_switch(ops),
        "xsdb" | "bexd" | "rtdw" | "xsdsb" | "xsdsw" | "bexsd" | "bexl" => {
            encode_bitext(module, mnem, ops)
        }
        "msetd" | "msetl" | "mgetd" | "mgetl" => encode_multi_mem(module, mnem, ops),
        "mmovd" | "mmovl" => encode_mmov(module, mnem, ops),
        "mdrd" => encode_mdrd(ops),
        "xfrd" | "xfrl" => encode_xfr(module, mnem == "xfrl", ops),
        "ffb" | "norm" | "min" | "max" | "abs" | "nmin" => encode_group7_special(module, mnem, ops),
        "setb" => encode_mem_op(module, 0, ops, true, false),
        "setw" => encode_mem_op(module, 1, ops, true, false),
        "setd" => encode_mem_op(module, 2, ops, true, false),
        "setl" => encode_mem_op(module, 3, ops, true, false),
        "getb" => encode_mem_op(module, 0, ops, false, false),
        "getw" => encode_mem_op(module, 1, ops, false, false),
        "getd" => encode_mem_op(module, 2, ops, false, false),
        "getl" => encode_mem_op(module, 3, ops, false, false),
        "movb" => encode_mov_sized(module, 0, ops, 0),
        "movw" => encode_mov_sized(module, 1, ops, 0),
        "movd" => encode_mov_sized(module, 2, ops, 0),
        "movl" => encode_mov_sized(module, 3, ops, 0),
        _ => encode_suffixed(module, mnem, ops),
    }
}

fn expect_empty(ops: &[Operand], word: u32) -> Result<u32> {
    if !ops.is_empty() {
        return Err(Error::Malformed("operand count"));
    }
    Ok(word)
}

fn split_size_prefix(rest: &str) -> Option<(u32, &str)> {
    let mut chars = rest.chars();
    let sz_code = match chars.next()? {
        'b' => 0,
        'w' => 1,
        'd' => 2,
        'l' => 3,
        _ => return None,
    };
    Some((sz_code, chars.as_str()))
}

fn encode_suffixed(module: &AsmModule, mnem: &str, ops: &[Operand]) -> Result<u32> {
    if let Some(rest) = mnem.strip_prefix('b')
        && let Some(cc) = parse_cond(rest)
    {
        return encode_branch(ops, cc, false);
    }
    if let Some(rest) = mnem.strip_prefix("swap") {
        let cc = if rest.is_empty() {
            0
        } else {
            parse_cond(rest).ok_or(Error::Unsupported("instruction"))?
        };
        return encode_a3_mov_swap(module, ops, cc, true);
    }
    if let Some(rest) = mnem.strip_prefix("ttmov") {
        let cc = parse_cond(rest).ok_or(Error::Unsupported("instruction"))?;
        return encode_ttmov(module, ops, cc);
    }
    if let Some(rest) = mnem.strip_prefix("mov")
        && let Some((sz_code, cond_str)) = split_size_prefix(rest)
        && let Some(cc) = parse_cond(cond_str)
    {
        return encode_mov_sized_reg(module, sz_code, ops, cc);
    }
    if let Some(rest) = mnem.strip_prefix("lnkset")
        && let Some((sz_code, cond_str)) = split_size_prefix(rest)
    {
        let cc = if cond_str.is_empty() {
            0
        } else {
            parse_cond(cond_str).ok_or(Error::Unsupported("instruction"))?
        };
        return encode_set_cond(module, ops, sz_code, cc, true);
    }
    if let Some(rest) = mnem.strip_prefix("set")
        && let Some((sz_code, cond_str)) = split_size_prefix(rest)
        && let Some(cc) = parse_cond(cond_str)
    {
        return encode_set_cond(module, ops, sz_code, cc, false);
    }
    let spec = parse_alu_mnem(mnem).ok_or(Error::Unsupported("instruction"))?;
    encode_alu(module, spec, ops)
}

fn parse_alu_mnem(mnem: &str) -> Option<AluSpec> {
    const BASES: &[(&str, u8, u8, bool)] = &[
        ("mulw", 6, 0, true),
        ("muld", 6, 4, true),
        ("mul", 6, 4, true),
        ("add", 0, 0, true),
        ("mov", 0, 1, true),
        ("sub", 1, 0, true),
        ("neg", 1, 1, true),
        ("and", 2, 0, true),
        ("xor", 4, 0, true),
        ("lsl", 5, 0, true),
        ("asl", 5, 0, true),
        ("lsr", 5, 2, true),
        ("asr", 5, 3, true),
        ("cmp", 7, 0, false),
        ("tst", 7, 1, false),
        ("or", 3, 0, true),
    ];
    for &(base, group, sub, allow_s) in BASES {
        let Some(rest) = mnem.strip_prefix(base) else {
            continue;
        };
        let (s, tail) = if allow_s {
            if let Some(after_s) = rest.strip_prefix('s') {
                (true, after_s)
            } else {
                (false, rest)
            }
        } else {
            (sub == 1, rest)
        };
        let (kind, cond) = match tail {
            "" => (ImmKind::Plain, None),
            "t" => (ImmKind::Top, None),
            "mb" => (ImmKind::MaskBottom, None),
            "mt" => (ImmKind::MaskTop, None),
            "q" => (ImmKind::Quad, None),
            _ => (ImmKind::Plain, Some(parse_cond(tail)?)),
        };
        return Some(AluSpec {
            group,
            s,
            cond,
            kind,
            sub,
        });
    }
    None
}

fn encode_alu(module: &AsmModule, spec: AluSpec, ops: &[Operand]) -> Result<u32> {
    if spec.group == 5 {
        return encode_shift(module, spec, ops);
    }
    if spec.group == 6 {
        return encode_mul(module, spec, ops);
    }
    if spec.group == 7 {
        return encode_cmp_tst(module, spec, ops);
    }
    if matches!(spec.kind, ImmKind::Quad) {
        return encode_quad_logic(module, spec, ops);
    }
    if spec.sub == 1 {
        return encode_mov_neg(module, spec, ops);
    }
    encode_alu_binary(module, spec, ops)
}

fn encode_mov_neg(module: &AsmModule, spec: AluSpec, ops: &[Operand]) -> Result<u32> {
    if matches!(spec.kind, ImmKind::MaskBottom | ImmKind::MaskTop) {
        return Err(Error::Unsupported("instruction"));
    }
    let [d, s] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    if let Some(cc) = spec.cond {
        if spec.group != 0 || spec.s {
            return Err(Error::Unsupported("instruction"));
        }
        return encode_a3_mov_swap(module, ops, cc, false);
    }
    if matches!(s, Operand::Immediate(_)) {
        let rd = parse_reg_op(module, d)?;
        if is_cpc(rd) {
            return Err(Error::Malformed("CPC not writable"));
        }
        let val = parse_imm_op(s)?;
        let (imm_bits, low) = encode_imm16_fields(val, matches!(spec.kind, ImmKind::Top), true)?;
        if spec.group == 0 && !spec.s && matches!(rd.unit, UNIT_CT | UNIT_TT) {
            let is_tt = u32::from(rd.unit == UNIT_TT);
            return Ok(0xA900_0000 | (u32::from(rd.index) << 19) | imm_bits | (is_tt << 2) | low);
        }
        let b3 = alu_byte3(rd.unit, spec.group, spec.s, false, true)?;
        return Ok((b3 << 24) | (u32::from(rd.index) << 19) | imm_bits | 4 | low);
    }
    if matches!(spec.kind, ImmKind::Top) {
        return Err(Error::Malformed("expected immediate"));
    }
    let rd = parse_reg_op(module, d)?;
    let rs = parse_reg_op(module, s)?;
    if is_cpc(rd) {
        return Err(Error::Malformed("CPC not writable"));
    }
    if spec.group == 0
        && !spec.s
        && (!is_gp_unit(rd.unit)
            || (rd.unit != rs.unit && !(rs.unit == UNIT_PORT && rs.index == 0)))
    {
        return encode_a3_mov_swap(module, ops, 0, false);
    }
    let b3 = alu_byte3(rd.unit, spec.group, spec.s, false, false)?;
    let (rs2_bits, cross) = encode_rs2_field(rd.unit, rs)?;
    Ok((b3 << 24) | (u32::from(rd.index) << 19) | rs2_bits | 4 | cross)
}

fn encode_alu_binary(module: &AsmModule, spec: AluSpec, ops: &[Operand]) -> Result<u32> {
    if let [d, imm] = ops
        && matches!(imm, Operand::Immediate(_))
    {
        return encode_alu_imm16(module, spec, d, false, imm);
    }
    let [d, s1, s2] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    if matches!(s2, Operand::Immediate(_)) {
        if spec.cond.is_none() {
            let rd = parse_reg_op(module, d)?;
            let rs1 = parse_reg_op(module, s1)?;
            let cpc_src = spec.group <= 1
                && matches!(rd.unit, UNIT_A0 | UNIT_A1)
                && rs1.unit == rd.unit
                && is_cpc(rs1)
                && !is_cpc(rd);
            if (rd == rs1 && is_gp_unit(rd.unit)) || cpc_src {
                return encode_alu_imm16(module, spec, d, cpc_src, s2);
            }
        }
        if !matches!(spec.kind, ImmKind::Plain) {
            return Err(Error::Unsupported("instruction"));
        }
        return encode_alu_imm8(module, spec, d, s1, s2);
    }
    if !matches!(spec.kind, ImmKind::Plain) {
        return Err(Error::Malformed("expected immediate"));
    }
    let rd = parse_reg_op(module, d)?;
    let rs1 = parse_reg_op(module, s1)?;
    let rs2 = parse_reg_op(module, s2)?;
    if is_cpc(rd) {
        return Err(Error::Malformed("CPC not writable"));
    }
    let (rs2_bits, cross) = encode_rs2_field(rs1.unit, rs2)?;
    if let Some(cc) = spec.cond {
        let b3 = alu_byte3(rs1.unit, spec.group, spec.s, true, false)?;
        return Ok((b3 << 24)
            | (u32::from(rd.index) << 19)
            | (u32::from(rs1.index) << 14)
            | rs2_bits
            | (u32::from(rd.unit) << 5)
            | (u32::from(cc) << 1)
            | cross);
    }
    if rd.unit != rs1.unit {
        let b3 = alu_byte3(rs1.unit, spec.group, spec.s, true, false)?;
        return Ok((b3 << 24)
            | (u32::from(rd.index) << 19)
            | (u32::from(rs1.index) << 14)
            | rs2_bits
            | (u32::from(rd.unit) << 5)
            | cross);
    }
    let b3 = alu_byte3(rs1.unit, spec.group, spec.s, false, false)?;
    Ok((b3 << 24) | (u32::from(rd.index) << 19) | (u32::from(rs1.index) << 14) | rs2_bits | cross)
}

fn encode_alu_imm16(
    module: &AsmModule,
    spec: AluSpec,
    d: &Operand,
    cpc_src: bool,
    imm: &Operand,
) -> Result<u32> {
    if spec.cond.is_some() {
        return Err(Error::Unsupported("conditional imm16"));
    }
    let rd = parse_reg_op(module, d)?;
    if is_cpc(rd) {
        return Err(Error::Malformed("imm16 requires Rd == Rs1"));
    }
    if matches!(spec.kind, ImmKind::MaskBottom | ImmKind::MaskTop) && spec.group < 2 {
        return Err(Error::Unsupported("instruction"));
    }
    let b3 = alu_byte3(rd.unit, spec.group, spec.s, false, true)?;
    let is_top = matches!(spec.kind, ImmKind::Top | ImmKind::MaskTop);
    let mask_bit = u32::from(matches!(spec.kind, ImmKind::MaskBottom | ImmKind::MaskTop)) << 2;
    let (imm_bits, low) = encode_imm16_fields(parse_imm_op(imm)?, is_top, mask_bit == 0)?;
    let rd_field = if cpc_src {
        0x10 | u32::from(rd.index)
    } else {
        u32::from(rd.index)
    };
    Ok((b3 << 24) | (rd_field << 19) | imm_bits | mask_bit | low)
}

fn encode_alu_imm8(
    module: &AsmModule,
    spec: AluSpec,
    d: &Operand,
    s1: &Operand,
    imm: &Operand,
) -> Result<u32> {
    let rd = parse_reg_op(module, d)?;
    let rs1 = parse_reg_op(module, s1)?;
    if is_cpc(rd) {
        return Err(Error::Malformed("CPC not writable"));
    }
    let u8v = u8::try_from(parse_imm_op(imm)?).map_err(|_| Error::ValueOutOfRange("imm8"))?;
    let b3 = alu_byte3(rs1.unit, spec.group, spec.s, true, true)?;
    let tail = if let Some(cc) = spec.cond {
        if rd.unit != rs1.unit {
            return Err(Error::Malformed("conditional imm8 requires same unit"));
        }
        u32::from(cc) << 1
    } else {
        0x20 | (u32::from(rd.unit) << 1)
    };
    Ok((b3 << 24)
        | (u32::from(rd.index) << 19)
        | (u32::from(rs1.index) << 14)
        | (u32::from(u8v) << 6)
        | tail)
}

fn encode_quad_logic(module: &AsmModule, spec: AluSpec, ops: &[Operand]) -> Result<u32> {
    if !(2..=4).contains(&spec.group) {
        return Err(Error::Unsupported("instruction"));
    }
    let [d, s1, s2, q_op] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let rd = parse_reg_op(module, d)?;
    if is_cpc(rd) {
        return Err(Error::Malformed("CPC not writable"));
    }
    let rs1 = parse_reg_op(module, s1)?;
    if !is_data_unit(rs1.unit) {
        return Err(Error::Malformed("expected D0/D1 register"));
    }
    let expected_au = if rs1.unit == UNIT_D0 {
        UNIT_A0
    } else {
        UNIT_A1
    };
    let qreg = parse_reg_op(module, q_op)?;
    if matches!(s2, Operand::Immediate(_)) {
        if qreg.unit != expected_au || qreg.index != 2 {
            return Err(Error::Malformed("immediate QUICKRoT requires A0.2 or A1.2"));
        }
        let u8v = u8::try_from(parse_imm_op(s2)?).map_err(|_| Error::ValueOutOfRange("imm8"))?;
        let b3 = alu_byte3(rs1.unit, spec.group, spec.s, true, true)?;
        return Ok((b3 << 24)
            | (u32::from(rd.index) << 19)
            | (u32::from(rs1.index) << 14)
            | (u32::from(u8v) << 6)
            | 0x20
            | (u32::from(rd.unit) << 1)
            | 1);
    }
    if rd.unit != rs1.unit {
        return Err(Error::Malformed("expected matching D0/D1 units"));
    }
    if qreg.unit != expected_au || !matches!(qreg.index, 2 | 3) {
        return Err(Error::Malformed("expected A0.2/A0.3 or A1.2/A1.3"));
    }
    let rs2 = parse_reg_op(module, s2)?;
    let b3 = alu_byte3(rd.unit, spec.group, spec.s, false, false)?;
    let (rs2_bits, cross) = encode_rs2_field(rd.unit, rs2)?;
    let q_bit = u32::from(qreg.index == 3) << 7;
    Ok((b3 << 24)
        | (u32::from(rd.index) << 19)
        | (u32::from(rs1.index) << 14)
        | rs2_bits
        | q_bit
        | 0x40
        | cross)
}

fn encode_shift(module: &AsmModule, spec: AluSpec, ops: &[Operand]) -> Result<u32> {
    if !matches!(spec.kind, ImmKind::Plain) {
        return Err(Error::Unsupported("instruction"));
    }
    let [d, s1, s2] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let rd = parse_reg_op(module, d)?;
    let rs1 = parse_reg_op(module, s1)?;
    if is_cpc(rd) || !is_data_unit(rs1.unit) {
        return Err(Error::Malformed("expected D0/D1 shift source"));
    }
    let sh_bits = match spec.sub {
        0 => 0x00_u32,
        2 => 0x40_u32,
        _ => 0xC0_u32,
    };
    let cross_dst = rd.unit != rs1.unit;
    if cross_dst && spec.cond.is_some() {
        return Err(Error::Unsupported("conditional cross-unit shift"));
    }
    let is_c = cross_dst || spec.cond.is_some();
    let tail = if cross_dst {
        0x20 | (u32::from(rd.unit) << 1)
    } else {
        spec.cond.map_or(0_u32, |c| u32::from(c) << 1)
    };
    if matches!(s2, Operand::Immediate(_)) {
        let v = parse_imm_op(s2)?;
        let u5 = u32::try_from(v).map_err(|_| Error::ValueOutOfRange("shift u5"))?;
        if u5 > 31 {
            return Err(Error::ValueOutOfRange("shift u5"));
        }
        let b3 = alu_byte3(rs1.unit, 5, spec.s, is_c, true)?;
        return Ok((b3 << 24)
            | (u32::from(rd.index) << 19)
            | (u32::from(rs1.index) << 14)
            | (u5 << 9)
            | sh_bits
            | tail);
    }
    let rs2 = parse_reg_op(module, s2)?;
    if rs2.unit == UNIT_PORT {
        return Err(Error::Malformed("RD not valid in shifts"));
    }
    if cross_dst && rs2.unit != rs1.unit {
        return Err(Error::Malformed("cross-unit shift requires same-unit Rs2"));
    }
    let (rs2_bits, cross) = encode_rs2_field(rs1.unit, rs2)?;
    let b3 = alu_byte3(rs1.unit, 5, spec.s, is_c, false)?;
    Ok((b3 << 24)
        | (u32::from(rd.index) << 19)
        | (u32::from(rs1.index) << 14)
        | rs2_bits
        | sh_bits
        | tail
        | cross)
}

fn encode_mul(module: &AsmModule, spec: AluSpec, ops: &[Operand]) -> Result<u32> {
    if matches!(
        spec.kind,
        ImmKind::MaskBottom | ImmKind::MaskTop | ImmKind::Quad
    ) {
        return Err(Error::Unsupported("instruction"));
    }
    let is_muld = spec.sub == 4;
    if let [d, imm] = ops
        && matches!(imm, Operand::Immediate(_))
    {
        return encode_mul_imm16(module, spec, is_muld, d, imm);
    }
    let [d, s1, s2] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    if matches!(s2, Operand::Immediate(_)) {
        let rd = parse_reg_op(module, d)?;
        let rs1 = parse_reg_op(module, s1)?;
        if spec.cond.is_none() && rd == rs1 && is_data_unit(rd.unit) {
            return encode_mul_imm16(module, spec, is_muld, d, s2);
        }
        if !matches!(spec.kind, ImmKind::Plain) {
            return Err(Error::Unsupported("instruction"));
        }
        if is_cpc(rd) || !is_data_unit(rs1.unit) {
            return Err(Error::Malformed("invalid mul immediate operands"));
        }
        let u8v = u8::try_from(parse_imm_op(s2)?).map_err(|_| Error::ValueOutOfRange("imm8"))?;
        let b3 = alu_byte3(rs1.unit, 6, spec.s, true, true)?;
        let tail = if let Some(cc) = spec.cond {
            if rd.unit != rs1.unit {
                return Err(Error::Unsupported("conditional cross-unit mul imm8"));
            }
            u32::from(cc) << 1
        } else {
            0x20 | (u32::from(rd.unit) << 1)
        };
        return Ok((b3 << 24)
            | (u32::from(rd.index) << 19)
            | (u32::from(rs1.index) << 14)
            | (u32::from(u8v) << 6)
            | tail
            | u32::from(is_muld));
    }
    if matches!(spec.kind, ImmKind::Top) {
        return Err(Error::Malformed("expected immediate"));
    }
    let rd = parse_reg_op(module, d)?;
    let rs1 = parse_reg_op(module, s1)?;
    let rs2 = parse_reg_op(module, s2)?;
    if is_cpc(rd) || !is_data_unit(rs1.unit) {
        return Err(Error::Malformed("expected D0/D1 mul source"));
    }
    let cross_dst = rd.unit != rs1.unit;
    if cross_dst && spec.cond.is_some() {
        return Err(Error::Unsupported("conditional cross-unit mul"));
    }
    let (rs2_bits, cross) = encode_rs2_field(rs1.unit, rs2)?;
    let b3 = alu_byte3(rs1.unit, 6, spec.s, cross_dst || spec.cond.is_some(), false)?;
    let tail = if cross_dst {
        0x20 | (u32::from(rd.unit) << 1)
    } else {
        spec.cond.map_or(0_u32, |c| u32::from(c) << 1)
    };
    let muld_bit = u32::from(is_muld) << 6;
    Ok((b3 << 24)
        | (u32::from(rd.index) << 19)
        | (u32::from(rs1.index) << 14)
        | rs2_bits
        | muld_bit
        | tail
        | cross)
}

fn encode_mul_imm16(
    module: &AsmModule,
    spec: AluSpec,
    is_muld: bool,
    d: &Operand,
    imm: &Operand,
) -> Result<u32> {
    if spec.cond.is_some() {
        return Err(Error::Unsupported("conditional mul imm16"));
    }
    let rd = parse_reg_op(module, d)?;
    if !is_data_unit(rd.unit) {
        return Err(Error::Malformed("mul imm16 requires Rd == Rs1 on D0/D1"));
    }
    let b3 = alu_byte3(rd.unit, 6, spec.s, false, true)?;
    let val = parse_imm_op(imm)?;
    let (imm_bits, low) = encode_imm16_fields(val, matches!(spec.kind, ImmKind::Top), true)?;
    Ok((b3 << 24) | (u32::from(rd.index) << 19) | imm_bits | (u32::from(is_muld) << 2) | low)
}

fn encode_cmp_tst(module: &AsmModule, spec: AluSpec, ops: &[Operand]) -> Result<u32> {
    if matches!(spec.kind, ImmKind::Quad) {
        return Err(Error::Unsupported("instruction"));
    }
    let [s1, s2] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let rs1 = parse_reg_op(module, s1)?;
    if !is_data_unit(rs1.unit) {
        return Err(Error::Malformed("expected D0/D1 register"));
    }
    if matches!(s2, Operand::Immediate(_)) {
        if let Some(cc) = spec.cond {
            let u8v =
                u8::try_from(parse_imm_op(s2)?).map_err(|_| Error::ValueOutOfRange("imm8"))?;
            let b3 = alu_byte3(rs1.unit, 7, spec.s, true, true)?;
            return Ok((b3 << 24)
                | (u32::from(rs1.index) << 14)
                | (u32::from(u8v) << 6)
                | (u32::from(cc) << 1));
        }
        let b3 = alu_byte3(rs1.unit, 7, spec.s, false, true)?;
        let is_top = matches!(spec.kind, ImmKind::Top | ImmKind::MaskTop);
        let mask_bit = u32::from(matches!(spec.kind, ImmKind::MaskBottom | ImmKind::MaskTop)) << 2;
        let (imm_bits, low) = encode_imm16_fields(parse_imm_op(s2)?, is_top, mask_bit == 0)?;
        return Ok((b3 << 24) | (u32::from(rs1.index) << 19) | imm_bits | mask_bit | low);
    }
    if !matches!(spec.kind, ImmKind::Plain) {
        return Err(Error::Malformed("expected immediate"));
    }
    let rs2 = parse_reg_op(module, s2)?;
    let (rs2_bits, cross) = encode_rs2_field(rs1.unit, rs2)?;
    let b3 = alu_byte3(rs1.unit, 7, spec.s, spec.cond.is_some(), false)?;
    let cc_bits = spec.cond.map_or(0_u32, |c| u32::from(c) << 1);
    Ok((b3 << 24) | (u32::from(rs1.index) << 14) | rs2_bits | cc_bits | cross)
}

fn encode_group7_special(module: &AsmModule, mnem: &str, ops: &[Operand]) -> Result<u32> {
    if matches!(mnem, "ffb" | "norm" | "abs") {
        let [d, s1] = ops else {
            return Err(Error::Malformed("operand count"));
        };
        let rd = parse_reg_op(module, d)?;
        let rs1 = parse_reg_op(module, s1)?;
        if !is_data_unit(rd.unit) || rd.unit != rs1.unit {
            return Err(Error::Malformed("expected matching D0/D1 units"));
        }
        let sub = match mnem {
            "ffb" => 0x04_u32,
            "norm" => 0x08_u32,
            _ => 0x28_u32,
        };
        let b3 = 0x70_u32 | u32::from(rd.unit == UNIT_D1);
        return Ok((b3 << 24) | (u32::from(rd.index) << 19) | (u32::from(rs1.index) << 14) | sub);
    }
    let [d, s1, s2] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let rd = parse_reg_op(module, d)?;
    let rs1 = parse_reg_op(module, s1)?;
    let rs2 = parse_reg_op(module, s2)?;
    if !is_data_unit(rd.unit) || rd.unit != rs1.unit {
        return Err(Error::Malformed("expected matching D0/D1 units"));
    }
    if rs2.unit == UNIT_PORT {
        return Err(Error::Malformed("RD not valid in MIN/MAX/NMIN"));
    }
    let (rs2_bits, cross) = encode_rs2_field(rd.unit, rs2)?;
    let sub = match mnem {
        "min" => 0x20_u32,
        "max" => 0x24_u32,
        _ => 0x2C_u32,
    };
    let b3 = 0x70_u32 | u32::from(rd.unit == UNIT_D1);
    Ok((b3 << 24)
        | (u32::from(rd.index) << 19)
        | (u32::from(rs1.index) << 14)
        | rs2_bits
        | sub
        | cross)
}

fn encode_branch(ops: &[Operand], cc: u8, rpt: bool) -> Result<u32> {
    let [disp_op] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let disp = encode_scaled_signed(parse_imm_op(disp_op)?, 0, 19)?;
    Ok(0xA000_0000 | (disp << 5) | (u32::from(cc) << 1) | u32::from(rpt))
}

fn encode_mov_sized(module: &AsmModule, sz_code: u32, ops: &[Operand], cc: u8) -> Result<u32> {
    if let [_, Operand::Memory(_)] = ops {
        return encode_mem_op(module, sz_code, ops, false, true);
    }
    encode_mov_sized_reg(module, sz_code, ops, cc)
}

fn encode_mov_sized_reg(module: &AsmModule, sz_code: u32, ops: &[Operand], cc: u8) -> Result<u32> {
    match ops {
        [d, s] => {
            let rd = parse_reg_op(module, d)?;
            let rs = parse_reg_op(module, s)?;
            if is_cpc(rd) || rs.unit != UNIT_PORT || rs.index != 0 {
                return Err(Error::Malformed("expected MOV<size> Rd, RD"));
            }
            Ok(0xA180_0000
                | (u32::from(rd.index) << 14)
                | ((sz_code >> 1) << 9)
                | (u32::from(rd.unit) << 5)
                | (u32::from(cc) << 1)
                | (sz_code & 1))
        }
        [a, b, c] if sz_code == 3 => {
            let ra = parse_reg_op(module, a)?;
            let rb = parse_reg_op(module, b)?;
            let rc = parse_reg_op(module, c)?;
            if ra.unit == UNIT_TT && ra.index == 3 {
                let bu2 = unit_to_bu2(rb.unit).ok_or(Error::Malformed("invalid TTREC source"))?;
                if partner_unit(rb.unit) != Some(rc.unit) {
                    return Err(Error::Malformed("TTREC expects partner register pair"));
                }
                return Ok(0xA200_2001
                    | (u32::from(rb.index) << 19)
                    | (u32::from(rc.index) << 14)
                    | (u32::from(bu2) << 7)
                    | (u32::from(cc) << 1));
            }
            if rc.unit != UNIT_PORT || rc.index != 0 {
                return Err(Error::Malformed("expected MOVL Rd1, Rd2, RD"));
            }
            let bu2 = unit_to_bu2(ra.unit)
                .ok_or(Error::Malformed("MOVL Rd1, Rd2, RD expects GP unit"))?;
            #[expect(
                clippy::suspicious_operation_groupings,
                reason = "checks that rb's unit is the architectural partner of ra's unit"
            )]
            if is_cpc(ra) || is_cpc(rb) || partner_unit(ra.unit) != Some(rb.unit) {
                return Err(Error::Malformed("MOVL Rd1, Rd2, RD expects partner units"));
            }
            Ok(0xA280_0000
                | (u32::from(ra.index) << 14)
                | (u32::from(rb.index) << 9)
                | (u32::from(bu2) << 5)
                | (u32::from(cc) << 1))
        }
        _ => Err(Error::Malformed("operand count")),
    }
}

fn encode_a3_mov_swap(module: &AsmModule, ops: &[Operand], cc: u8, is_swap: bool) -> Result<u32> {
    let [d, s] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let rd = parse_reg_op(module, d)?;
    let rs = parse_reg_op(module, s)?;
    if is_cpc(rd) || (is_swap && (rd.unit == rs.unit || is_cpc(rs))) {
        return Err(Error::Malformed("invalid MOV/SWAP registers"));
    }
    Ok(0xA300_0000
        | (u32::from(rs.index) << 19)
        | (u32::from(rd.index) << 14)
        | (u32::from(rs.unit) << 10)
        | (u32::from(is_swap) << 9)
        | (u32::from(rd.unit) << 5)
        | (u32::from(cc) << 1))
}

fn encode_kick(module: &AsmModule, ops: &[Operand]) -> Result<u32> {
    let [d, s] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let rd = parse_reg_op(module, d)?;
    let tr = parse_reg_op(module, s)?;
    if is_cpc(rd) || tr.unit != UNIT_TR {
        return Err(Error::Malformed("invalid KICK operands"));
    }
    Ok(0xA300_0001
        | (u32::from(rd.index) << 19)
        | (u32::from(tr.index) << 14)
        | (u32::from(rd.unit) << 5))
}

fn encode_ttmov(module: &AsmModule, ops: &[Operand], cc: u8) -> Result<u32> {
    let [d, s] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let dst = parse_reg_op(module, d)?;
    let src = parse_reg_op(module, s)?;
    if is_cpc(dst) {
        return Err(Error::Malformed("CPC not writable"));
    }
    Ok(0xA300_0201
        | (u32::from(src.index) << 19)
        | (u32::from(dst.index) << 14)
        | (u32::from(src.unit) << 10)
        | (u32::from(dst.unit) << 5)
        | (u32::from(cc) << 1))
}

fn encode_set_cond(
    module: &AsmModule,
    ops: &[Operand],
    sz_code: u32,
    cc: u8,
    is_lnk: bool,
) -> Result<u32> {
    let (mem_op, src) = match ops {
        [m, s] => (m, parse_reg_op(module, s)?),
        [m, s1, s2] if sz_code == 3 => {
            let r1 = parse_reg_op(module, s1)?;
            let r2 = parse_reg_op(module, s2)?;
            if !is_partner_pair(r1, r2) {
                return Err(Error::Malformed("expected 64-bit partner register pair"));
            }
            (m, r1)
        }
        _ => return Err(Error::Malformed("operand count")),
    };
    let Operand::Memory(mem) = mem_op else {
        return Err(Error::Malformed("expected memory operand"));
    };
    let zero_disp = matches!(mem.displacement, None | Some(Expr::Integer(0)));
    if mem.scale != MEM_NO_UPDATE || mem.index.is_some() || !zero_disp {
        return Err(Error::Malformed("conditional/linked SET expects [Base]"));
    }
    let base = parse_mem_reg(module, mem.base)?;
    let bu2 = unit_to_bu2(base.unit).ok_or(Error::Malformed("invalid base unit"))?;
    let src_enc = if src.unit == UNIT_PORT {
        if src.index != 0 {
            return Err(Error::Malformed("only RD port valid in SET"));
        }
        16_u32
    } else {
        u32::from(src.index)
    };
    Ok(0xA400_0000
        | (src_enc << 19)
        | (u32::from(base.index) << 14)
        | (u32::from(src.unit) << 10)
        | ((sz_code >> 1) << 9)
        | (u32::from(is_lnk) << 7)
        | (u32::from(bu2) << 5)
        | (u32::from(cc) << 1)
        | (sz_code & 1))
}

#[expect(
    clippy::too_many_lines,
    reason = "handles all short/indexed/imm memory forms"
)]
fn encode_mem_op(
    module: &AsmModule,
    sz_code: u32,
    ops: &[Operand],
    is_set: bool,
    is_port_mov: bool,
) -> Result<u32> {
    let sz_shift = sz_code;
    let (reg, mem_op) = match ops {
        [first, second] => {
            let (reg_op, mem_op) = if is_set {
                (second, first)
            } else {
                (first, second)
            };
            (parse_reg_op(module, reg_op)?, mem_op)
        }
        [a, b, c] if sz_code == 3 => {
            let (r1_op, r2_op, mem_op) = if is_set { (b, c, a) } else { (a, b, c) };
            let r1 = parse_reg_op(module, r1_op)?;
            let r2 = parse_reg_op(module, r2_op)?;
            if !is_partner_pair(r1, r2) {
                return Err(Error::Malformed("expected 64-bit partner register pair"));
            }
            (r1, mem_op)
        }
        _ => return Err(Error::Malformed("operand count")),
    };
    if is_port_mov {
        if reg.unit != UNIT_PORT || reg.index == 0 {
            return Err(Error::Malformed("MOV<size> requires write port target"));
        }
    } else if !is_set && reg.unit == UNIT_PORT {
        return Err(Error::Malformed("GET<size> cannot target port"));
    }
    if !is_set && is_cpc(reg) {
        return Err(Error::Malformed("CPC not writable"));
    }
    let reg_enc = if is_set && reg.unit == UNIT_PORT {
        if reg.index != 0 {
            return Err(Error::Malformed("only RD port valid in SET"));
        }
        16_u32
    } else {
        u32::from(reg.index)
    };
    let Operand::Memory(addr) = mem_op else {
        return Err(Error::Malformed("expected memory operand"));
    };
    let base = parse_mem_reg(module, addr.base)?;
    let bu2 = unit_to_bu2(base.unit).ok_or(Error::Malformed("invalid base unit"))?;
    let base_hi = if is_set { 0xB0_u32 } else { 0xC0_u32 };

    if let Some(idx_r) = addr.index {
        if addr.displacement.is_some() {
            return Err(Error::Malformed("cannot combine index and displacement"));
        }
        let idx = parse_reg_op(module, &Operand::Register(idx_r))?;
        if idx.unit != base.unit || is_cpc(idx) {
            return Err(Error::Malformed("index must match base unit"));
        }
        let (u_bit, p_bit) = match addr.scale {
            MEM_NO_UPDATE => (0_u32, 0_u32),
            MEM_PRE_UPDATE => (1_u32, 0_u32),
            MEM_POST_UPDATE => (1_u32, 1_u32),
            _ => return Err(Error::Unsupported("addressing mode")),
        };
        let sz_imm = ((sz_code & 2) << 1) | (sz_code & 1);
        return Ok(((base_hi | sz_imm) << 24)
            | (reg_enc << 19)
            | (u32::from(base.index) << 14)
            | (u32::from(idx.index) << 9)
            | (u_bit << 7)
            | (u32::from(bu2) << 5)
            | (u32::from(reg.unit) << 1)
            | p_bit);
    }

    let step = 1_i128 << sz_shift;
    let (disp, u_bit, p_bit) = match (addr.scale, &addr.displacement) {
        (MEM_NO_UPDATE, None) => (0_i128, 0_u32, 0_u32),
        (MEM_NO_UPDATE, Some(Expr::Integer(d))) => (*d, 0_u32, 0_u32),
        (MEM_POST_UPDATE, None) => (step, 1_u32, 1_u32),
        (MEM_PRE_UPDATE, None) => (step, 1_u32, 0_u32),
        (MEM_POST_DEC, None) => (-step, 1_u32, 1_u32),
        (MEM_PRE_DEC, None) => (-step, 1_u32, 0_u32),
        (MEM_POST_UPDATE, Some(Expr::Integer(d))) => (*d, 1_u32, 1_u32),
        (MEM_PRE_UPDATE, Some(Expr::Integer(d))) => (*d, 1_u32, 0_u32),
        _ => return Err(Error::Unsupported("addressing mode")),
    };

    if u_bit == 0 && base.index <= 1 {
        if is_port_mov {
            let s12 = encode_scaled_signed(disp, sz_shift, 12)?;
            return Ok(0xA600_0000
                | (reg_enc << 19)
                | (s12 << 7)
                | (u32::from(bu2) << 5)
                | (sz_code << 1)
                | u32::from(base.index));
        }
        if let Some(du2) = unit_to_bu2(reg.unit) {
            let s12 = encode_scaled_signed(disp, sz_shift, 12)?;
            let b3 = if is_set { 0xA5_u32 } else { 0xA7_u32 };
            return Ok((b3 << 24)
                | (reg_enc << 19)
                | (s12 << 7)
                | (u32::from(bu2) << 5)
                | (u32::from(du2) << 3)
                | (sz_code << 1)
                | u32::from(base.index));
        }
    }

    let s6 = encode_scaled_signed(disp, sz_shift, 6)?;
    let sz_imm = ((sz_code & 2) << 1) | 2 | (sz_code & 1);
    Ok(((base_hi | sz_imm) << 24)
        | (reg_enc << 19)
        | (u32::from(base.index) << 14)
        | (s6 << 8)
        | (u_bit << 7)
        | (u32::from(bu2) << 5)
        | (u32::from(reg.unit) << 1)
        | p_bit)
}

fn encode_bitext(module: &AsmModule, mnem: &str, ops: &[Operand]) -> Result<u32> {
    let [d, s] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let rd = parse_reg_op(module, d)?;
    let rs = parse_reg_op(module, s)?;
    if mnem == "bexl" {
        if !is_data_unit(rd.unit) || !is_data_unit(rs.unit) || rd.unit == rs.unit {
            return Err(Error::Malformed("BEXL requires opposite D0/D1 units"));
        }
        let bit0 = u32::from(rd.unit == UNIT_D0);
        return Ok(0xAA00_0014 | (u32::from(rd.index) << 19) | (u32::from(rs.index) << 14) | bit0);
    }
    if !is_data_unit(rd.unit) || rd.unit != rs.unit {
        return Err(Error::Malformed("expected matching D0/D1 units"));
    }
    let du = u32::from(rd.unit == UNIT_D1);
    let sub = match mnem {
        "xsdb" => du,
        "bexd" => 0x04_u32 | du,
        "rtdw" => 0x06_u32 | du,
        "xsdsb" => 0x08_u32 | du,
        "xsdsw" => 0x0A_u32 | du,
        _ => 0x0C_u32 | du,
    };
    Ok(0xAA00_0000 | (u32::from(rd.index) << 19) | (u32::from(rs.index) << 14) | sub)
}

fn encode_callr(module: &AsmModule, ops: &[Operand]) -> Result<u32> {
    let [link_op, disp_op] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let link = parse_reg_op(module, link_op)?;
    let bu2 = unit_to_bu2(link.unit).ok_or(Error::Malformed("invalid link unit"))?;
    if link.index > 7 {
        return Err(Error::ValueOutOfRange("CALLR link register index"));
    }
    let disp = encode_scaled_signed(parse_imm_op(disp_op)?, 0, 19)?;
    Ok(0xAB00_0000 | (disp << 5) | (u32::from(bu2) << 3) | u32::from(link.index))
}

fn encode_jump_call(module: &AsmModule, ops: &[Operand], is_call: bool) -> Result<u32> {
    let [base_op, imm_op] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let base = parse_reg_op(module, base_op)?;
    let bu2 = unit_to_bu2(base.unit).ok_or(Error::Malformed("invalid base unit"))?;
    let val = parse_imm_op(imm_op)?;
    let raw16 = if (-32768..0).contains(&val) {
        let s16 = i16::try_from(val)
            .ok()
            .ok_or(Error::ValueOutOfRange("s16"))?;
        u32::from(u16::from_le_bytes(s16.to_le_bytes()))
    } else {
        u32::from(u16::try_from(val).map_err(|_| Error::ValueOutOfRange("s16"))?)
    };
    Ok(0xAC00_0000
        | (u32::from(base.index) << 19)
        | (raw16 << 3)
        | (u32::from(is_call) << 2)
        | u32::from(bu2))
}

fn encode_dcache(module: &AsmModule, mnem: &str, ops: &[Operand]) -> Result<u32> {
    let (is_read, is_pair, is_unsigned, shift, sub) = match mnem {
        "dcache" => (false, false, false, 6_u32, 0x00_u32),
        "cachewd" => (false, false, false, 6_u32, 0x01_u32),
        "cachewl" => (false, true, false, 6_u32, 0x03_u32),
        "cacherd" => (true, false, false, 2_u32, 0x81_u32),
        "cacherl" => (true, true, false, 3_u32, 0x83_u32),
        "lnkgetb" => (true, false, true, 0_u32, 0x80_u32),
        "lnkgetw" => (true, false, true, 1_u32, 0x82_u32),
        "lnkgetd" => (true, false, true, 2_u32, 0x84_u32),
        _ => (true, true, true, 3_u32, 0x86_u32),
    };
    let (reg, mem_op) = if is_pair {
        let [a, b, c] = ops else {
            return Err(Error::Malformed("operand count"));
        };
        let (r1_op, r2_op, m_op) = if is_read { (a, b, c) } else { (b, c, a) };
        let r1 = parse_reg_op(module, r1_op)?;
        let r2 = parse_reg_op(module, r2_op)?;
        if !is_gp_unit(r1.unit) || !is_partner_pair(r1, r2) {
            return Err(Error::Malformed("expected 64-bit GP partner register pair"));
        }
        (r1, m_op)
    } else {
        let [first, second] = ops else {
            return Err(Error::Malformed("operand count"));
        };
        let (r_op, m_op) = if is_read {
            (first, second)
        } else {
            (second, first)
        };
        let r = parse_reg_op(module, r_op)?;
        if is_read && is_cpc(r) {
            return Err(Error::Malformed("CPC not writable"));
        }
        (r, m_op)
    };
    let du2 = unit_to_bu2(reg.unit).ok_or(Error::Malformed("invalid cache register unit"))?;
    let Operand::Memory(addr) = mem_op else {
        return Err(Error::Malformed("expected memory operand"));
    };
    if addr.scale != MEM_NO_UPDATE || addr.index.is_some() {
        return Err(Error::Malformed("invalid cache memory operand"));
    }
    let base = parse_mem_reg(module, addr.base)?;
    let bu2 = unit_to_bu2(base.unit).ok_or(Error::Malformed("invalid base unit"))?;
    let disp = match &addr.displacement {
        None => 0_i128,
        Some(Expr::Integer(v)) => *v,
        Some(_) => return Err(Error::Malformed("expected integer offset")),
    };
    let off = if is_unsigned {
        encode_scaled_unsigned(disp, shift, 5)?
    } else {
        encode_scaled_signed(disp, shift, 6)?
    };
    Ok(0xAD00_0000
        | (u32::from(reg.index) << 19)
        | (u32::from(base.index) << 14)
        | (off << 8)
        | (u32::from(bu2) << 5)
        | (u32::from(du2) << 3)
        | sub)
}

fn encode_icache(ops: &[Operand]) -> Result<u32> {
    let [off_op, way_op] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let s15 = encode_scaled_signed(parse_imm_op(off_op)?, 0, 15)?;
    let u4 =
        u32::try_from(parse_imm_op(way_op)?).map_err(|_| Error::ValueOutOfRange("icache u4"))?;
    if u4 > 15 {
        return Err(Error::ValueOutOfRange("icache u4"));
    }
    Ok(0xAE00_0000 | (s15 << 9) | (u4 << 1))
}

fn encode_switch(ops: &[Operand]) -> Result<u32> {
    let [imm_op] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let v =
        u32::try_from(parse_imm_op(imm_op)?).map_err(|_| Error::ValueOutOfRange("switch u24"))?;
    if v > 0xFF_FFFF {
        return Err(Error::ValueOutOfRange("switch u24"));
    }
    Ok(0xAF00_0000 | v)
}

fn encode_reg_list_mask7(
    module: &AsmModule,
    reg_ops: &[Operand],
    is_l: bool,
) -> Result<(u8, u8, u32)> {
    let (first_op, rest_ops) = reg_ops
        .split_first()
        .ok_or(Error::Malformed("operand count"))?;
    let first = parse_reg_op(module, first_op)?;
    if is_cpc(first) {
        return Err(Error::Malformed("CPC not valid in multi-register list"));
    }
    if first.unit == UNIT_FX {
        let step = if is_l { 2_u8 } else { 1_u8 };
        if is_l && (first.index & 1) != 0 {
            return Err(Error::Malformed("64-bit FX list requires even registers"));
        }
        let mut rmask = 0_u32;
        let mut prev_idx = first.index;
        for op in rest_ops {
            let r = parse_reg_op(module, op)?;
            if r.unit != UNIT_FX || r.index <= prev_idx {
                return Err(Error::Malformed("multi-reg list must ascend in same unit"));
            }
            let diff = r.index - first.index;
            if diff % step != 0 {
                return Err(Error::Malformed("64-bit FX list requires even registers"));
            }
            let bit = (diff / step) - 1;
            if bit > 6 {
                return Err(Error::ValueOutOfRange("multi-reg mask offset"));
            }
            rmask |= 1_u32 << bit;
            prev_idx = r.index;
        }
        return Ok((UNIT_FX, first.index, rmask));
    }

    let mut parsed = Vec::with_capacity(reg_ops.len());
    parsed.push(first);
    for op in rest_ops {
        let r = parse_reg_op(module, op)?;
        if is_cpc(r) {
            return Err(Error::Malformed("CPC not valid in multi-register list"));
        }
        parsed.push(r);
    }

    let primary: Vec<ArchReg> = if is_l
        && parsed.len() >= 2
        && parsed.len().is_multiple_of(2)
        && parsed
            .get(1)
            .is_some_and(|&second| is_partner_pair(first, second))
    {
        let mut out = Vec::with_capacity(parsed.len() / 2);
        for &[r1, r2] in parsed.as_chunks::<2>().0 {
            if !is_partner_pair(r1, r2) {
                return Err(Error::Malformed("expected 64-bit partner register pairs"));
            }
            out.push(r1);
        }
        out
    } else {
        parsed
    };

    let mut rmask = 0_u32;
    let mut prev_idx = first.index;
    for &r in primary.iter().skip(1) {
        if r.unit != first.unit || r.index <= prev_idx {
            return Err(Error::Malformed("multi-reg list must ascend in same unit"));
        }
        let bit = r.index - first.index - 1;
        if bit > 6 {
            return Err(Error::ValueOutOfRange("multi-reg mask offset"));
        }
        rmask |= 1_u32 << bit;
        prev_idx = r.index;
    }
    Ok((first.unit, first.index, rmask))
}

fn encode_multi_mem(module: &AsmModule, mnem: &str, ops: &[Operand]) -> Result<u32> {
    let is_set = mnem.starts_with("mset");
    let is_l = mnem.ends_with('l');
    if ops.len() < 2 {
        return Err(Error::Malformed("operand count"));
    }
    let (mem_op, reg_ops) = if is_set {
        ops.split_first().ok_or(Error::Malformed("operand count"))?
    } else {
        ops.split_last().ok_or(Error::Malformed("operand count"))?
    };
    let Operand::Memory(addr) = mem_op else {
        return Err(Error::Malformed("expected memory operand"));
    };
    if addr.scale != MEM_POST_UPDATE || addr.index.is_some() || addr.displacement.is_some() {
        return Err(Error::Malformed("expected [Base++]"));
    }
    let base = parse_mem_reg(module, addr.base)?;
    let bu2 = unit_to_bu2(base.unit).ok_or(Error::Malformed("invalid base unit"))?;
    let (unit, first_idx, rmask7) = encode_reg_list_mask7(module, reg_ops, is_l)?;
    if unit == UNIT_FX && !is_set {
        let b3 = if is_l { 0xCF_u32 } else { 0xCE_u32 };
        return Ok((b3 << 24)
            | (u32::from(first_idx) << 19)
            | (u32::from(base.index) << 14)
            | (rmask7 << 7)
            | (u32::from(bu2) << 5));
    }
    let du2 = unit_to_bu2(unit).ok_or(Error::Malformed("invalid register unit"))?;
    let b3 = match (is_set, is_l) {
        (true, false) => 0xB8_u32,
        (true, true) => 0xB9_u32,
        (false, false) => 0xC8_u32,
        (false, true) => 0xC9_u32,
    };
    Ok((b3 << 24)
        | (u32::from(first_idx) << 19)
        | (u32::from(base.index) << 14)
        | (rmask7 << 7)
        | (u32::from(bu2) << 5)
        | (u32::from(du2) << 3))
}

/// Allowed `MMOVD`/`MMOVL` transfer forms for core vs DSP-prefixed instructions.
#[derive(Clone, Copy)]
pub enum MmovMode {
    Core,
    DspRdOnly,
    DspPortOnly,
    DspBoth,
}

/// Shared encoder for core (`0xCA..0xCF`) and DSP-prefixed (`bit 0 = 1`) `MMOVD`/`MMOVL`.
pub fn encode_mmov_common(
    module: &AsmModule,
    is_l: bool,
    ops: &[Operand],
    mode: MmovMode,
) -> Result<u32> {
    let (allow_rd, allow_port_mem, dsp_bit) = match mode {
        MmovMode::Core => (true, true, false),
        MmovMode::DspRdOnly => (true, false, true),
        MmovMode::DspPortOnly => (false, true, true),
        MmovMode::DspBoth => (true, true, true),
    };
    let (last, rest) = ops.split_last().ok_or(Error::Malformed("operand count"))?;
    if rest.is_empty() {
        return Err(Error::Malformed("operand count"));
    }
    if let Operand::Register(reg) = last {
        let port = parse_arch_reg(module.resolve(reg.name)?)
            .ok_or(Error::Malformed("expected RD or memory operand"))?;
        if port.unit != UNIT_PORT || port.index != 0 {
            return Err(Error::Malformed("expected RD read port"));
        }
        if !allow_rd {
            return Err(Error::Unsupported("dsp modifier"));
        }
        let (unit, first_idx, rmask7) = encode_reg_list_mask7(module, rest, is_l)?;
        if unit == UNIT_FX {
            if dsp_bit {
                return Err(Error::Unsupported("dsp modifier"));
            }
            let b3 = if is_l { 0xCF_u32 } else { 0xCE_u32 };
            return Ok((b3 << 24) | (u32::from(first_idx) << 19) | (rmask7 << 7) | 0x06);
        }
        let du2 = unit_to_bu2(unit).ok_or(Error::Malformed("invalid register unit"))?;
        let b3 = if is_l { 0xCD_u32 } else { 0xCC_u32 };
        return Ok((b3 << 24)
            | (u32::from(first_idx) << 19)
            | (rmask7 << 7)
            | (u32::from(du2) << 3)
            | u32::from(dsp_bit));
    }
    let Operand::Memory(addr) = last else {
        return Err(Error::Malformed("expected RD or memory operand"));
    };
    if !allow_port_mem {
        return Err(Error::Unsupported("dsp modifier"));
    }
    if addr.scale != MEM_POST_UPDATE || addr.index.is_some() || addr.displacement.is_some() {
        return Err(Error::Malformed("expected [Base++]"));
    }
    let base = parse_mem_reg(module, addr.base)?;
    let bu2 = unit_to_bu2(base.unit).ok_or(Error::Malformed("invalid base unit"))?;
    let n = rest.len();
    if !(2..=8).contains(&n) {
        return Err(Error::ValueOutOfRange("mmov port count"));
    }
    let (first_port_op, more_ports) = rest
        .split_first()
        .ok_or(Error::Malformed("operand count"))?;
    let port = parse_reg_op(module, first_port_op)?;
    if port.unit != UNIT_PORT || port.index == 0 {
        return Err(Error::Malformed("expected write port register"));
    }
    for op in more_ports {
        if parse_reg_op(module, op)? != port {
            return Err(Error::Malformed("mismatched write port registers"));
        }
    }
    let sh = u32::try_from(n - 1)
        .ok()
        .ok_or(Error::ValueOutOfRange("mmov port count"))?;
    let mask7 = (1_u32 << sh) - 1;
    let b3 = if is_l { 0xCB_u32 } else { 0xCA_u32 };
    Ok((b3 << 24)
        | (u32::from(port.index) << 19)
        | (u32::from(base.index) << 14)
        | (mask7 << 7)
        | (u32::from(bu2) << 5)
        | u32::from(dsp_bit))
}

fn encode_mmov(module: &AsmModule, mnem: &str, ops: &[Operand]) -> Result<u32> {
    encode_mmov_common(module, mnem == "mmovl", ops, MmovMode::Core)
}

fn encode_mdrd(ops: &[Operand]) -> Result<u32> {
    let [n_op] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let n = parse_imm_op(n_op)?;
    if !(1..=8).contains(&n) {
        return Err(Error::ValueOutOfRange("mdrd count"));
    }
    let sh = u32::try_from(n - 1)
        .ok()
        .ok_or(Error::ValueOutOfRange("mdrd count"))?;
    Ok(0xCC00_0002 | (((1_u32 << sh) - 1) << 7))
}

fn parse_xfr_mem(module: &AsmModule, op: &Operand) -> Result<(u8, u8, u8, bool, Option<bool>)> {
    let Operand::Memory(mem) = op else {
        return Err(Error::Malformed("expected memory operand"));
    };
    if mem.displacement.is_some() {
        return Err(Error::Malformed("XFR does not accept displacement"));
    }
    let base = parse_mem_reg(module, mem.base)?;
    let idx = parse_mem_reg(module, mem.index)?;
    let bu2 = unit_to_bu2(base.unit).ok_or(Error::Malformed("invalid base unit"))?;
    if idx.unit != base.unit || is_cpc(base) || is_cpc(idx) {
        return Err(Error::Malformed("XFR index must match base unit"));
    }
    let (upd, post) = match mem.scale {
        MEM_NO_UPDATE => (false, None),
        MEM_PRE_UPDATE => (true, Some(false)),
        MEM_POST_UPDATE => (true, Some(true)),
        _ => return Err(Error::Unsupported("XFR addressing mode")),
    };
    Ok((bu2, base.index, idx.index, upd, post))
}

fn encode_xfr(module: &AsmModule, is_l: bool, ops: &[Operand]) -> Result<u32> {
    let [dst_op, src_op] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let (dst_bu2, dst_base, dst_idx, dst_u, dst_post) = parse_xfr_mem(module, dst_op)?;
    let (src_bu2, src_base, src_idx, src_u, src_post) = parse_xfr_mem(module, src_op)?;
    let post = match (dst_post, src_post) {
        (None, None) => false,
        (Some(p), None) | (None, Some(p)) => p,
        (Some(dp), Some(sp)) if dp == sp => dp,
        _ => return Err(Error::Malformed("conflicting XFR pre/post update")),
    };
    let b3 = 0xD0_u32
        | (u32::from(src_u) << 3)
        | (u32::from(dst_u) << 2)
        | (u32::from(is_l) << 1)
        | u32::from(post);
    Ok((b3 << 24)
        | (u32::from(src_base) << 19)
        | (u32::from(src_idx) << 14)
        | (u32::from(dst_base) << 9)
        | (u32::from(dst_idx) << 4)
        | (u32::from(src_bu2) << 2)
        | u32::from(dst_bu2))
}

/// Decodes a single `MetaG` instruction from `bytes`, falling back to `insn32`/`insn8`.
pub fn decode(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let Some(&first) = bytes.first() else {
        return Ok(None);
    };
    let [b0, b1, b2, b3, ..] = *bytes else {
        let mut insn = Instruction::new(0, module.intern("insn8")?);
        insn.operands = vec![Operand::Immediate(Expr::Integer(i128::from(first)))];
        insn.encoding = Some(InstructionEncoding {
            bytes: vec![first],
            canonical: false,
        });
        return Ok(Some((insn, 1)));
    };
    let word = u32::from_le_bytes([b0, b1, b2, b3]);
    let raw_bytes = vec![b0, b1, b2, b3];
    if let Some(mut insn) = decode_word(module, word)? {
        insn.encoding = Some(InstructionEncoding {
            bytes: raw_bytes,
            canonical: true,
        });
        return Ok(Some((insn, 4)));
    }
    let mut insn = Instruction::new(0, module.intern("insn32")?);
    insn.operands = vec![Operand::Immediate(Expr::Integer(i128::from(word)))];
    insn.encoding = Some(InstructionEncoding {
        bytes: raw_bytes,
        canonical: false,
    });
    Ok(Some((insn, 4)))
}

fn decode_word(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    let byte3 = bits_u8(word, 24, 0xFF);
    match byte3 {
        0x00..=0x7F => decode_data_alu(module, word),
        0x80..=0x8F => decode_addr_alu(module, word),
        0x90..=0x95 => decode_dsp_9x(module, word),
        0xA0 => decode_a0(module, word),
        0xA1 => decode_a1(module, word),
        0xA2 => decode_a2(module, word),
        0xA3 => decode_a3(module, word),
        0xA4 => decode_a4(module, word),
        0xA5..=0xA7 => decode_a5_a7(module, word),
        0xA8 => decode_a8(module, word),
        0xA9 => decode_a9(module, word),
        0xAA => decode_aa(module, word),
        0xAB => decode_ab(module, word),
        0xAC => decode_ac(module, word),
        0xAD => decode_ad(module, word),
        0xAE => decode_ae(module, word),
        0xAF => finish_insn(
            module,
            "switch",
            vec![Operand::Immediate(Expr::Integer(i128::from(
                word & 0xFF_FFFF,
            )))],
        ),
        0xB0..=0xB7 | 0xC0..=0xC7 => decode_full_mem(module, word),
        0xB8 | 0xB9 | 0xBE | 0xBF | 0xC8 | 0xC9 | 0xCE | 0xCF => decode_multi_mem(module, word),
        0xCA | 0xCB => decode_mmov_port(module, word),
        0xCC | 0xCD => decode_mmov_rd_or_mdrd(module, word),
        0xD0..=0xDF => decode_xfr(module, word),
        0xF0..=0xF7 => decode_fpu(module, word),
        _ => Ok(None),
    }
}

fn decode_rs2(module: &mut AsmModule, exec_unit: u8, word: u32) -> Result<Option<Operand>> {
    let field = bits_u8(word, 9, 0x1F);
    if (word & 1) == 0 {
        return Ok(make_arch_reg(module, exec_unit, field)?.map(Operand::Register));
    }
    let o2r = (field >> 3) & 3;
    let idx = field & 7;
    let unit = decode_o2r(exec_unit, o2r);
    Ok(make_arch_reg(module, unit, idx)?.map(Operand::Register))
}

fn decode_data_alu(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    let byte3 = bits_u8(word, 24, 0xFF);
    let group = byte3 >> 4;
    let s = (byte3 & 8) != 0;
    let c = (byte3 & 4) != 0;
    let i = (byte3 & 2) != 0;
    let unit = if (byte3 & 1) == 0 { UNIT_D0 } else { UNIT_D1 };

    if !c && !i && (word & 0x100) != 0 {
        return decode_dsp_alu(module, word);
    }
    if c && !i && group <= 1 && (word & 0x1E0) == 0x1E0 {
        return decode_dsp_cond_add_sub(module, word);
    }
    if c && !i && (2..=4).contains(&group) && (word & 0x1C0) == 0x1C0 {
        return decode_dsp_cond_qlogic(module, word);
    }
    if group == 5 && c && (word & 0x100) != 0 {
        return decode_dsp_shift_c1(module, word);
    }
    if group == 5 && !c && i && (word & 0x100) != 0 {
        return decode_dsp_shift_imm(module, word);
    }
    if group != 5 && !c && i && (word & 3) == 3 {
        return decode_dsp_imm16(module, word);
    }
    match group {
        0..=4 => decode_alu_g0_4(module, word, unit, group, s, c, i),
        5 => decode_shift(module, word, unit, s, c, i),
        6 => decode_mul(module, word, unit, s, c, i),
        _ => decode_group7(module, word, unit, s, c, i),
    }
}

fn decode_addr_alu(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    let byte3 = bits_u8(word, 24, 0xFF);
    let group = u8::from((byte3 & 8) != 0);
    let c = (byte3 & 4) != 0;
    let i = (byte3 & 2) != 0;
    let unit = if (byte3 & 1) == 0 { UNIT_A0 } else { UNIT_A1 };
    decode_alu_g0_4(module, word, unit, group, false, c, i)
}

fn decode_alu_g0_4(
    module: &mut AsmModule,
    word: u32,
    exec_unit: u8,
    group: u8,
    s: bool,
    c: bool,
    i: bool,
) -> Result<Option<Instruction>> {
    let sfx = if s { "s" } else { "" };
    let base_name = match group {
        0 => "add",
        1 => "sub",
        2 => "and",
        3 => "or",
        _ => "xor",
    };
    match (c, i) {
        (false, false) => decode_alu_reg3(module, word, exec_unit, group, s, base_name, sfx),
        (false, true) => decode_alu_imm16(module, word, exec_unit, group, base_name, sfx),
        (true, false) => decode_alu_cond_reg3(module, word, exec_unit, base_name, sfx),
        (true, true) => decode_alu_imm8(module, word, exec_unit, group, base_name, sfx),
    }
}

fn decode_alu_reg3(
    module: &mut AsmModule,
    word: u32,
    exec_unit: u8,
    group: u8,
    s: bool,
    base_name: &str,
    sfx: &str,
) -> Result<Option<Instruction>> {
    let rd_idx = bits_u8(word, 19, 0x1F);
    let rs1_idx = bits_u8(word, 14, 0x1F);
    if matches!(exec_unit, UNIT_A0 | UNIT_A1) && rd_idx > 15 {
        return Ok(None);
    }
    let rd = Operand::Register(make_known_reg(module, exec_unit, rd_idx)?);
    let Some(rs2) = decode_rs2(module, exec_unit, word)? else {
        return Ok(None);
    };
    let ctrl = word & 0x1FE;
    if group <= 1 && ctrl == 4 {
        let is_rd_port = bits_u8(word, 9, 0x1F) == 0x10;
        if rs1_idx != 0 || (group == 0 && !s && (word & 1) != 0 && !is_rd_port) {
            return Ok(None);
        }
        let op = if group == 0 { "mov" } else { "neg" };
        return finish_insn(module, &format!("{op}{sfx}"), vec![rd, rs2]);
    }
    let Some(rs1) = make_arch_reg(module, exec_unit, rs1_idx)?.map(Operand::Register) else {
        return Ok(None);
    };
    if group >= 2 && (ctrl == 0x40 || ctrl == 0xC0) {
        let mask_u = if exec_unit == UNIT_D0 {
            UNIT_A0
        } else {
            UNIT_A1
        };
        let mask_idx = if (ctrl & 0x80) == 0 { 2 } else { 3 };
        let mr = Operand::Register(make_known_reg(module, mask_u, mask_idx)?);
        return finish_insn(
            module,
            &format!("{base_name}{sfx}q"),
            vec![rd, rs1, rs2, mr],
        );
    }
    if ctrl != 0 {
        return Ok(None);
    }
    finish_insn(module, &format!("{base_name}{sfx}"), vec![rd, rs1, rs2])
}

fn decode_alu_imm16(
    module: &mut AsmModule,
    word: u32,
    exec_unit: u8,
    group: u8,
    base_name: &str,
    sfx: &str,
) -> Result<Option<Instruction>> {
    let rd_idx = bits_u8(word, 19, 0x1F);
    let raw16 = (word >> 3) & 0xFFFF;
    let is_top = (word & 1) != 0;
    let is_se = (word & 2) != 0;
    let bit2 = (word & 4) != 0;
    if is_se && (is_top || (raw16 & 0x8000) == 0 || (group >= 2 && bit2)) {
        return Ok(None);
    }
    let cpc_src = matches!(exec_unit, UNIT_A0 | UNIT_A1) && rd_idx >= 16;
    if cpc_src && bit2 {
        return Ok(None);
    }
    let rd_reg = if cpc_src { rd_idx & 0xF } else { rd_idx };
    let rd = Operand::Register(make_known_reg(module, exec_unit, rd_reg)?);
    let imm_val = if is_se {
        i128::from(sign_extend(raw16, 16))
    } else {
        i128::from(raw16)
    };
    let imm = Operand::Immediate(Expr::Integer(imm_val));
    if group <= 1 && bit2 {
        let op = if group == 0 { "mov" } else { "neg" };
        let tsfx = if is_top { "t" } else { "" };
        return finish_insn(module, &format!("{op}{sfx}{tsfx}"), vec![rd, imm]);
    }
    let rs1 = if cpc_src {
        let name = if exec_unit == UNIT_A0 { "cpc0" } else { "cpc1" };
        Operand::Register(make_named_reg(module, name, 16)?)
    } else {
        rd.clone()
    };
    let tsfx = match (group >= 2 && bit2, is_top) {
        (true, false) => "mb",
        (true, true) => "mt",
        (false, true) => "t",
        (false, false) => "",
    };
    finish_insn(
        module,
        &format!("{base_name}{sfx}{tsfx}"),
        vec![rd, rs1, imm],
    )
}

fn decode_alu_cond_reg3(
    module: &mut AsmModule,
    word: u32,
    exec_unit: u8,
    base_name: &str,
    sfx: &str,
) -> Result<Option<Instruction>> {
    let rd_idx = bits_u8(word, 19, 0x1F);
    let rs1_idx = bits_u8(word, 14, 0x1F);
    let ud = bits_u8(word, 5, 0xF);
    let cc = bits_u8(word, 1, 0xF);
    if matches!(ud, UNIT_A0 | UNIT_A1) && rd_idx > 15 {
        return Ok(None);
    }
    let (Some(rd), Some(rs1), Some(rs2)) = (
        make_arch_reg(module, ud, rd_idx)?.map(Operand::Register),
        make_arch_reg(module, exec_unit, rs1_idx)?.map(Operand::Register),
        decode_rs2(module, exec_unit, word)?,
    ) else {
        return Ok(None);
    };
    let cond = cond_name(cc);
    finish_insn(
        module,
        &format!("{base_name}{sfx}{cond}"),
        vec![rd, rs1, rs2],
    )
}

fn decode_alu_imm8(
    module: &mut AsmModule,
    word: u32,
    exec_unit: u8,
    group: u8,
    base_name: &str,
    sfx: &str,
) -> Result<Option<Instruction>> {
    let rd_idx = bits_u8(word, 19, 0x1F);
    let rs1_idx = bits_u8(word, 14, 0x1F);
    let u8v = i128::from((word >> 6) & 0xFF);
    let Some(rs1) = make_arch_reg(module, exec_unit, rs1_idx)?.map(Operand::Register) else {
        return Ok(None);
    };
    if (word & 1) != 0 {
        if !(2..=4).contains(&group) || (word & 0x20) == 0 {
            return Ok(None);
        }
        let ud = bits_u8(word, 1, 0xF);
        if matches!(ud, UNIT_A0 | UNIT_A1) && rd_idx > 15 {
            return Ok(None);
        }
        let Some(rd) = make_arch_reg(module, ud, rd_idx)?.map(Operand::Register) else {
            return Ok(None);
        };
        let mask_u = if exec_unit == UNIT_D0 {
            UNIT_A0
        } else {
            UNIT_A1
        };
        let qreg = Operand::Register(make_known_reg(module, mask_u, 2)?);
        return finish_insn(
            module,
            &format!("{base_name}{sfx}q"),
            vec![rd, rs1, Operand::Immediate(Expr::Integer(u8v)), qreg],
        );
    }
    if (word & 0x20) == 0 {
        if matches!(exec_unit, UNIT_A0 | UNIT_A1) && rd_idx > 15 {
            return Ok(None);
        }
        let rd = Operand::Register(make_known_reg(module, exec_unit, rd_idx)?);
        let cond = cond_name(bits_u8(word, 1, 0xF));
        return finish_insn(
            module,
            &format!("{base_name}{sfx}{cond}"),
            vec![rd, rs1, Operand::Immediate(Expr::Integer(u8v))],
        );
    }
    let ud = bits_u8(word, 1, 0xF);
    let cpc_same =
        group <= 1 && matches!(exec_unit, UNIT_A0 | UNIT_A1) && ud == exec_unit && rs1_idx == 16;
    if (ud == exec_unit && rd_idx == rs1_idx)
        || (matches!(ud, UNIT_A0 | UNIT_A1) && rd_idx > 15)
        || cpc_same
    {
        return Ok(None);
    }
    let Some(rd) = make_arch_reg(module, ud, rd_idx)?.map(Operand::Register) else {
        return Ok(None);
    };
    finish_insn(
        module,
        &format!("{base_name}{sfx}"),
        vec![rd, rs1, Operand::Immediate(Expr::Integer(u8v))],
    )
}

fn decode_rs2_no_port(module: &mut AsmModule, exec_unit: u8, word: u32) -> Result<Option<Operand>> {
    let field = bits_u8(word, 9, 0x1F);
    if (word & 1) == 0 {
        let reg = make_known_reg(module, exec_unit, field)?;
        return Ok(Some(Operand::Register(reg)));
    }
    let o2r = (field >> 3) & 3;
    if o2r == 2 {
        return Ok(None);
    }
    let idx = field & 7;
    let unit = decode_o2r(exec_unit, o2r);
    Ok(Some(Operand::Register(make_known_reg(module, unit, idx)?)))
}

fn decode_shift(
    module: &mut AsmModule,
    word: u32,
    unit: u8,
    s: bool,
    c: bool,
    i: bool,
) -> Result<Option<Instruction>> {
    if (i && (word & 1) != 0) || (!c && (word & 0x3E) != 0) {
        return Ok(None);
    }
    let base = match word & 0xC0 {
        0x00 => "lsl",
        0x40 => "lsr",
        0xC0 => "asr",
        _ => return Ok(None),
    };
    let rd_idx = bits_u8(word, 19, 0x1F);
    let rs1 = Operand::Register(make_known_reg(module, unit, bits_u8(word, 14, 0x1F))?);
    let sfx = if s { "s" } else { "" };
    if c && (word & 0x20) != 0 {
        if (word & 1) != 0 {
            return Ok(None);
        }
        let ud = bits_u8(word, 1, 0xF);
        if ud == unit || (matches!(ud, UNIT_A0 | UNIT_A1) && rd_idx > 15) {
            return Ok(None);
        }
        let Some(rd) = make_arch_reg(module, ud, rd_idx)?.map(Operand::Register) else {
            return Ok(None);
        };
        let s2 = if i {
            Operand::Immediate(Expr::Integer(i128::from((word >> 9) & 0x1F)))
        } else {
            Operand::Register(make_known_reg(module, unit, bits_u8(word, 9, 0x1F))?)
        };
        return finish_insn(module, &format!("{base}{sfx}"), vec![rd, rs1, s2]);
    }
    let rd = Operand::Register(make_known_reg(module, unit, rd_idx)?);
    let s2 = if i {
        Operand::Immediate(Expr::Integer(i128::from((word >> 9) & 0x1F)))
    } else {
        let Some(r) = decode_rs2_no_port(module, unit, word)? else {
            return Ok(None);
        };
        r
    };
    let cond = if c {
        cond_name(bits_u8(word, 1, 0xF))
    } else {
        ""
    };
    finish_insn(module, &format!("{base}{sfx}{cond}"), vec![rd, rs1, s2])
}

fn decode_mul(
    module: &mut AsmModule,
    word: u32,
    unit: u8,
    s: bool,
    c: bool,
    i: bool,
) -> Result<Option<Instruction>> {
    let rd_idx = bits_u8(word, 19, 0x1F);
    let sfx = if s { "s" } else { "" };
    if i {
        if c {
            let rs1_idx = bits_u8(word, 14, 0x1F);
            let rs1 = Operand::Register(make_known_reg(module, unit, rs1_idx)?);
            let u8v = i128::from((word >> 6) & 0xFF);
            let base = if (word & 1) == 0 { "mulw" } else { "muld" };
            if (word & 0x20) == 0 {
                let rd = Operand::Register(make_known_reg(module, unit, rd_idx)?);
                let cc = bits_u8(word, 1, 0xF);
                return finish_insn(
                    module,
                    &format!("{base}{sfx}{}", cond_name(cc)),
                    vec![rd, rs1, Operand::Immediate(Expr::Integer(u8v))],
                );
            }
            let ud = bits_u8(word, 1, 0xF);
            if (ud == unit && rd_idx == rs1_idx) || (matches!(ud, UNIT_A0 | UNIT_A1) && rd_idx > 15)
            {
                return Ok(None);
            }
            let Some(rd) = make_arch_reg(module, ud, rd_idx)?.map(Operand::Register) else {
                return Ok(None);
            };
            return finish_insn(
                module,
                &format!("{base}{sfx}"),
                vec![rd, rs1, Operand::Immediate(Expr::Integer(u8v))],
            );
        }
        let raw16 = (word >> 3) & 0xFFFF;
        let is_top = (word & 1) != 0;
        let is_se = (word & 2) != 0;
        let is_muld = (word & 4) != 0;
        if is_se && (raw16 & 0x8000) == 0 {
            return Ok(None);
        }
        let rd = Operand::Register(make_known_reg(module, unit, rd_idx)?);
        let imm_val = if is_se {
            i128::from(sign_extend(raw16, 16))
        } else {
            i128::from(raw16)
        };
        let base = if is_muld { "muld" } else { "mulw" };
        let tsfx = if is_top { "t" } else { "" };
        return finish_insn(
            module,
            &format!("{base}{sfx}{tsfx}"),
            vec![rd.clone(), rd, Operand::Immediate(Expr::Integer(imm_val))],
        );
    }
    if (word & 0x180) != 0 || (!c && (word & 0x3E) != 0) {
        return Ok(None);
    }
    let base = if (word & 0x40) == 0 { "mulw" } else { "muld" };
    let rs1_idx = bits_u8(word, 14, 0x1F);
    let Some(rs2) = decode_rs2(module, unit, word)? else {
        return Ok(None);
    };
    let rs1 = Operand::Register(make_known_reg(module, unit, rs1_idx)?);
    if c && (word & 0x20) != 0 {
        let ud = bits_u8(word, 1, 0xF);
        if ud == unit || (matches!(ud, UNIT_A0 | UNIT_A1) && rd_idx > 15) {
            return Ok(None);
        }
        let Some(rd) = make_arch_reg(module, ud, rd_idx)?.map(Operand::Register) else {
            return Ok(None);
        };
        return finish_insn(module, &format!("{base}{sfx}"), vec![rd, rs1, rs2]);
    }
    let rd = Operand::Register(make_known_reg(module, unit, rd_idx)?);
    let cond = if c {
        cond_name(bits_u8(word, 1, 0xF))
    } else {
        ""
    };
    finish_insn(module, &format!("{base}{sfx}{cond}"), vec![rd, rs1, rs2])
}

fn decode_group7(
    module: &mut AsmModule,
    word: u32,
    unit: u8,
    s: bool,
    c: bool,
    i: bool,
) -> Result<Option<Instruction>> {
    let base = if s { "tst" } else { "cmp" };
    if i {
        return decode_group7_imm(module, word, unit, c, base);
    }
    let rd_idx = bits_u8(word, 19, 0x1F);
    let rs1_idx = bits_u8(word, 14, 0x1F);
    if c {
        if rd_idx != 0 || (word & 0x1E0) != 0 {
            return Ok(None);
        }
        let Some(rs2) = decode_rs2(module, unit, word)? else {
            return Ok(None);
        };
        let rs1 = Operand::Register(make_known_reg(module, unit, rs1_idx)?);
        return finish_insn(
            module,
            &format!("{base}{}", cond_name(bits_u8(word, 1, 0xF))),
            vec![rs1, rs2],
        );
    }
    let ctrl = word & 0x1FE;
    if ctrl == 0 {
        if rd_idx != 0 {
            return Ok(None);
        }
        let Some(rs2) = decode_rs2(module, unit, word)? else {
            return Ok(None);
        };
        let rs1 = Operand::Register(make_known_reg(module, unit, rs1_idx)?);
        return finish_insn(module, base, vec![rs1, rs2]);
    }
    if s {
        return Ok(None);
    }
    let rd = Operand::Register(make_known_reg(module, unit, rd_idx)?);
    let rs1 = Operand::Register(make_known_reg(module, unit, rs1_idx)?);
    if matches!(ctrl, 0x04 | 0x08 | 0x28) {
        if (word & 0x3E01) != 0 {
            return Ok(None);
        }
        let mnem = match ctrl {
            0x04 => "ffb",
            0x08 => "norm",
            _ => "abs",
        };
        return finish_insn(module, mnem, vec![rd, rs1]);
    }
    let mnem = match ctrl {
        0x20 => "min",
        0x24 => "max",
        0x2C => "nmin",
        _ => return Ok(None),
    };
    let Some(rs2) = decode_rs2_no_port(module, unit, word)? else {
        return Ok(None);
    };
    finish_insn(module, mnem, vec![rd, rs1, rs2])
}

fn decode_group7_imm(
    module: &mut AsmModule,
    word: u32,
    unit: u8,
    c: bool,
    base: &str,
) -> Result<Option<Instruction>> {
    let rd_idx = bits_u8(word, 19, 0x1F);
    let rs1_idx = bits_u8(word, 14, 0x1F);
    if !c {
        let rs1 = Operand::Register(make_known_reg(module, unit, rd_idx)?);
        let raw16 = (word >> 3) & 0xFFFF;
        let is_top = (word & 1) != 0;
        let is_se = (word & 2) != 0;
        let is_mask = (word & 4) != 0;
        if is_se && (is_mask || (raw16 & 0x8000) == 0) {
            return Ok(None);
        }
        let imm_val = if is_se {
            i128::from(sign_extend(raw16, 16))
        } else {
            i128::from(raw16)
        };
        let tsfx = match (is_mask, is_top) {
            (true, false) => "mb",
            (true, true) => "mt",
            (false, true) => "t",
            (false, false) => "",
        };
        return finish_insn(
            module,
            &format!("{base}{tsfx}"),
            vec![rs1, Operand::Immediate(Expr::Integer(imm_val))],
        );
    }
    if rd_idx != 0 || (word & 0x21) != 0 {
        return Ok(None);
    }
    let rs1 = Operand::Register(make_known_reg(module, unit, rs1_idx)?);
    let u8v = i128::from((word >> 6) & 0xFF);
    finish_insn(
        module,
        &format!("{base}{}", cond_name(bits_u8(word, 1, 0xF))),
        vec![rs1, Operand::Immediate(Expr::Integer(u8v))],
    )
}

fn decode_a0(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    if word == 0xA0FF_FFFE {
        return finish_insn(module, "nop", vec![]);
    }
    let cc = bits_u8(word, 1, 0xF);
    let rpt = (word & 1) != 0;
    if rpt && cc != 0 {
        return Ok(None);
    }
    let disp = i128::from(sign_extend((word >> 5) & 0x7_FFFF, 19));
    let mnem = if rpt {
        alloc::string::String::from("br")
    } else {
        format!("b{}", cond_name(cc))
    };
    finish_insn(module, &mnem, vec![Operand::Immediate(Expr::Integer(disp))])
}

fn decode_a1(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    if (word & 0x00F8_3C00) != 0x0080_0000 {
        return Ok(None);
    }
    let rd_idx = bits_u8(word, 14, 0x1F);
    let ud = bits_u8(word, 5, 0xF);
    if matches!(ud, UNIT_A0 | UNIT_A1) && rd_idx > 15 {
        return Ok(None);
    }
    let Some(rd) = make_arch_reg(module, ud, rd_idx)?.map(Operand::Register) else {
        return Ok(None);
    };
    let rd_port = Operand::Register(make_named_reg(module, "rd", 0)?);
    let sz_code = (bits_u8(word, 9, 1) << 1) | bits_u8(word, 0, 1);
    let cc = bits_u8(word, 1, 0xF);
    let sz = size_char(sz_code);
    let mnem = if cc == 0 {
        format!("mov{sz}")
    } else {
        format!("mov{sz}{}", cond_name(cc))
    };
    finish_insn(module, &mnem, vec![rd, rd_port])
}

fn decode_a2(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    let cc = bits_u8(word, 1, 0xF);
    let mnem = if cc == 0 {
        alloc::string::String::from("movl")
    } else {
        format!("movl{}", cond_name(cc))
    };
    if (word & 1) != 0 {
        if (word & 0x3E60) != 0x2000 {
            return Ok(None);
        }
        let rs1_idx = bits_u8(word, 19, 0x1F);
        let rs2_idx = bits_u8(word, 14, 0x1F);
        let u1 = bu2_to_unit(bits_u8(word, 7, 3));
        let u2 = match u1 {
            UNIT_D0 => UNIT_D1,
            UNIT_D1 => UNIT_D0,
            UNIT_A0 => UNIT_A1,
            _ => UNIT_A0,
        };
        let (Some(rs1), Some(rs2)) = (
            make_arch_reg(module, u1, rs1_idx)?.map(Operand::Register),
            make_arch_reg(module, u2, rs2_idx)?.map(Operand::Register),
        ) else {
            return Ok(None);
        };
        let ttrec = Operand::Register(make_named_reg(module, "ttrec", 3)?);
        return finish_insn(module, &mnem, vec![ttrec, rs1, rs2]);
    }
    if (word & 0x00F8_0180) != 0x0080_0000 {
        return Ok(None);
    }
    let rd1_idx = bits_u8(word, 14, 0x1F);
    let rd2_idx = bits_u8(word, 9, 0x1F);
    let ud1 = bu2_to_unit(bits_u8(word, 5, 3));
    let ud2 = match ud1 {
        UNIT_D0 => UNIT_D1,
        UNIT_D1 => UNIT_D0,
        UNIT_A0 => UNIT_A1,
        _ => UNIT_A0,
    };
    if matches!(ud1, UNIT_A0 | UNIT_A1) && (rd1_idx > 15 || rd2_idx > 15) {
        return Ok(None);
    }
    let rd1 = Operand::Register(make_known_reg(module, ud1, rd1_idx)?);
    let rd2 = Operand::Register(make_known_reg(module, ud2, rd2_idx)?);
    let rd_port = Operand::Register(make_named_reg(module, "rd", 0)?);
    finish_insn(module, &mnem, vec![rd1, rd2, rd_port])
}

fn decode_a3(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    if word == 0xA3FF_FFFF {
        return finish_insn(module, "rti", vec![]);
    }
    if word == 0xA37F_FFFF {
        return finish_insn(module, "rth", vec![]);
    }
    if (word & 1) != 0 {
        if (word & 0x200) != 0 {
            let src_idx = bits_u8(word, 19, 0x1F);
            let dst_idx = bits_u8(word, 14, 0x1F);
            let us = bits_u8(word, 10, 0xF);
            let ud = bits_u8(word, 5, 0xF);
            let cc = bits_u8(word, 1, 0xF);
            if matches!(ud, UNIT_A0 | UNIT_A1) && dst_idx > 15 {
                return Ok(None);
            }
            let (Some(rd), Some(rs)) = (
                make_arch_reg(module, ud, dst_idx)?.map(Operand::Register),
                make_arch_reg(module, us, src_idx)?.map(Operand::Register),
            ) else {
                return Ok(None);
            };
            let mnem = if cc == 0 {
                alloc::string::String::from("ttmov")
            } else {
                format!("ttmov{}", cond_name(cc))
            };
            return finish_insn(module, &mnem, vec![rd, rs]);
        }
        if (word & 0x0000_3E1F) != 1 {
            return Ok(None);
        }
        let ud = bits_u8(word, 5, 0xF);
        let rd_idx = bits_u8(word, 19, 0x1F);
        let tr_idx = bits_u8(word, 14, 0x1F);
        if matches!(ud, UNIT_A0 | UNIT_A1) && rd_idx > 15 {
            return Ok(None);
        }
        let (Some(rd), Some(tr)) = (
            make_arch_reg(module, ud, rd_idx)?.map(Operand::Register),
            make_arch_reg(module, UNIT_TR, tr_idx)?.map(Operand::Register),
        ) else {
            return Ok(None);
        };
        return finish_insn(module, "kick", vec![rd, tr]);
    }
    let src_idx = bits_u8(word, 19, 0x1F);
    let dst_idx = bits_u8(word, 14, 0x1F);
    let us = bits_u8(word, 10, 0xF);
    let is_swap = (word & 0x200) != 0;
    let ud = bits_u8(word, 5, 0xF);
    let cc = bits_u8(word, 1, 0xF);
    if (matches!(ud, UNIT_A0 | UNIT_A1) && dst_idx > 15)
        || (is_swap && (ud == us || (matches!(us, UNIT_A0 | UNIT_A1) && src_idx > 15)))
    {
        return Ok(None);
    }
    let (Some(rd), Some(rs)) = (
        make_arch_reg(module, ud, dst_idx)?.map(Operand::Register),
        make_arch_reg(module, us, src_idx)?.map(Operand::Register),
    ) else {
        return Ok(None);
    };
    let mnem = if is_swap {
        if cc == 0 {
            alloc::string::String::from("swap")
        } else {
            format!("swap{}", cond_name(cc))
        }
    } else if cc == 0
        && ((us != ud && !(us == UNIT_PORT && src_idx == 0 && is_gp_unit(ud))) || !is_gp_unit(ud))
    {
        alloc::string::String::from("mov")
    } else {
        format!("mov{}", cond_name(cc))
    };
    finish_insn(module, &mnem, vec![rd, rs])
}

fn decode_a4(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    if (word & 0x0100) != 0 {
        return Ok(None);
    }
    let src_idx = bits_u8(word, 19, 0x1F);
    let base_idx = bits_u8(word, 14, 0x1F);
    let usrc = bits_u8(word, 10, 0xF);
    let sz_code = (bits_u8(word, 9, 1) << 1) | bits_u8(word, 0, 1);
    let is_lnk = (word & 0x80) != 0;
    let bu2 = bits_u8(word, 5, 3);
    let cc = bits_u8(word, 1, 0xF);
    let src_reg_idx = if usrc == UNIT_PORT {
        if src_idx != 16 {
            return Ok(None);
        }
        0
    } else {
        src_idx
    };
    let (Some(base), Some(src)) = (
        make_arch_reg(module, bu2_to_unit(bu2), base_idx)?,
        make_arch_reg(module, usrc, src_reg_idx)?.map(Operand::Register),
    ) else {
        return Ok(None);
    };
    let mem = Operand::Memory(MemoryOperand {
        base: Some(base),
        index: None,
        scale: MEM_NO_UPDATE,
        displacement: None,
    });
    let mut ops = vec![mem, src];
    if sz_code == 3
        && let Some(pu) = partner_unit(usrc)
        && !(matches!(usrc, UNIT_A0 | UNIT_A1) && src_reg_idx > 15)
    {
        ops.push(Operand::Register(make_known_reg(module, pu, src_reg_idx)?));
    }
    let sz = size_char(sz_code);
    let op_name = if is_lnk {
        if cc == 0 {
            format!("lnkset{sz}")
        } else {
            format!("lnkset{sz}{}", cond_name(cc))
        }
    } else {
        format!("set{sz}{}", cond_name(cc))
    };
    finish_insn(module, &op_name, ops)
}

fn decode_a5_a7(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    let byte3 = bits_u8(word, 24, 0xFF);
    let reg_idx = bits_u8(word, 19, 0x1F);
    let s12 = sign_extend((word >> 7) & 0xFFF, 12);
    let bu2 = bits_u8(word, 5, 3);
    let du2 = bits_u8(word, 3, 3);
    let sz_code = bits_u8(word, 1, 3);
    let base_idx = bits_u8(word, 0, 1);
    if byte3 == 0xA6 && (du2 != 0 || reg_idx == 0) {
        return Ok(None);
    }
    let reg_unit = if byte3 == 0xA6 {
        UNIT_PORT
    } else {
        bu2_to_unit(du2)
    };
    if byte3 != 0xA5 && matches!(reg_unit, UNIT_A0 | UNIT_A1) && reg_idx > 15 {
        return Ok(None);
    }
    let (Some(reg), Some(base)) = (
        make_arch_reg(module, reg_unit, reg_idx)?.map(Operand::Register),
        make_arch_reg(module, bu2_to_unit(bu2), base_idx)?,
    ) else {
        return Ok(None);
    };
    let disp = i128::from(s12) << u32::from(sz_code);
    let addr = Operand::Memory(MemoryOperand {
        base: Some(base),
        index: None,
        scale: MEM_NO_UPDATE,
        displacement: (disp != 0).then_some(Expr::Integer(disp)),
    });
    let sz = size_char(sz_code);
    let (mnem, ops) = match byte3 {
        0xA5 => (format!("set{sz}"), vec![addr, reg]),
        0xA6 => (format!("mov{sz}"), vec![reg, addr]),
        _ => (format!("get{sz}"), vec![reg, addr]),
    };
    finish_insn(module, &mnem, ops)
}

fn decode_a8(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    let mnem = match word {
        0xA800_0000 => "lock0",
        0xA800_0001 => "lock1",
        0xA800_0003 => "lock2",
        _ => return Ok(None),
    };
    finish_insn(module, mnem, vec![])
}

fn decode_a9(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    let rd_idx = bits_u8(word, 19, 0x1F);
    let raw16 = (word >> 3) & 0xFFFF;
    let is_tt = (word & 4) != 0;
    let is_se = (word & 2) != 0;
    let is_top = (word & 1) != 0;
    if is_se && (is_top || (raw16 & 0x8000) == 0) {
        return Ok(None);
    }
    let unit = if is_tt { UNIT_TT } else { UNIT_CT };
    let Some(rd) = make_arch_reg(module, unit, rd_idx)?.map(Operand::Register) else {
        return Ok(None);
    };
    let imm_val = if is_se {
        i128::from(sign_extend(raw16, 16))
    } else {
        i128::from(raw16)
    };
    let mnem = if is_top { "movt" } else { "mov" };
    finish_insn(
        module,
        mnem,
        vec![rd, Operand::Immediate(Expr::Integer(imm_val))],
    )
}

fn decode_aa(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    if (word & 0x100) != 0 {
        return decode_dsp_bitext(module, word);
    }
    if (word & 0x3EE0) != 0 {
        return Ok(None);
    }
    let sub = word & 0x1F;
    if sub == 0x14 || sub == 0x15 {
        let (dst_u, src_u) = if sub == 0x15 {
            (UNIT_D0, UNIT_D1)
        } else {
            (UNIT_D1, UNIT_D0)
        };
        let rd = Operand::Register(make_known_reg(module, dst_u, bits_u8(word, 19, 0x1F))?);
        let rs = Operand::Register(make_known_reg(module, src_u, bits_u8(word, 14, 0x1F))?);
        return finish_insn(module, "bexl", vec![rd, rs]);
    }
    let unit = if (sub & 1) == 0 { UNIT_D0 } else { UNIT_D1 };
    let mnem = match sub & !1 {
        0x00 => "xsdb",
        0x04 => "bexd",
        0x06 => "rtdw",
        0x08 => "xsdsb",
        0x0A => "xsdsw",
        0x0C => "bexsd",
        _ => return Ok(None),
    };
    let rd = Operand::Register(make_known_reg(module, unit, bits_u8(word, 19, 0x1F))?);
    let rs = Operand::Register(make_known_reg(module, unit, bits_u8(word, 14, 0x1F))?);
    finish_insn(module, mnem, vec![rd, rs])
}

fn decode_ab(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    let disp = i128::from(sign_extend((word >> 5) & 0x7_FFFF, 19));
    let bu2 = bits_u8(word, 3, 3);
    let link_idx = bits_u8(word, 0, 7);
    let link = Operand::Register(make_known_reg(module, bu2_to_unit(bu2), link_idx)?);
    finish_insn(
        module,
        "callr",
        vec![link, Operand::Immediate(Expr::Integer(disp))],
    )
}

fn decode_ac(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    let base_idx = bits_u8(word, 19, 0x1F);
    let s16 = i128::from(sign_extend((word >> 3) & 0xFFFF, 16));
    let is_call = (word & 4) != 0;
    let bu2 = bits_u8(word, 0, 3);
    let Some(base) = make_arch_reg(module, bu2_to_unit(bu2), base_idx)?.map(Operand::Register)
    else {
        return Ok(None);
    };
    finish_insn(
        module,
        if is_call { "call" } else { "jump" },
        vec![base, Operand::Immediate(Expr::Integer(s16))],
    )
}

fn decode_ad(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    let (mnem, shift, is_read, is_pair, is_unsigned) = match word & 0x87 {
        0x00 => ("dcache", 6_u32, false, false, false),
        0x01 => ("cachewd", 6_u32, false, false, false),
        0x03 => ("cachewl", 6_u32, false, true, false),
        0x81 => ("cacherd", 2_u32, true, false, false),
        0x83 => ("cacherl", 3_u32, true, true, false),
        0x80 => ("lnkgetb", 0_u32, true, false, true),
        0x82 => ("lnkgetw", 1_u32, true, false, true),
        0x84 => ("lnkgetd", 2_u32, true, false, true),
        0x86 => ("lnkgetl", 3_u32, true, true, true),
        _ => return Ok(None),
    };
    if is_unsigned && (word & 0x2000) != 0 {
        return Ok(None);
    }
    let reg_idx = bits_u8(word, 19, 0x1F);
    let base_idx = bits_u8(word, 14, 0x1F);
    let bu2 = bits_u8(word, 5, 3);
    let du2 = bits_u8(word, 3, 3);
    let reg_unit = bu2_to_unit(du2);
    if (is_read || is_pair) && matches!(reg_unit, UNIT_A0 | UNIT_A1) && reg_idx > 15 {
        return Ok(None);
    }
    let (Some(reg), Some(base)) = (
        make_arch_reg(module, reg_unit, reg_idx)?.map(Operand::Register),
        make_arch_reg(module, bu2_to_unit(bu2), base_idx)?,
    ) else {
        return Ok(None);
    };
    let disp = if is_unsigned {
        i128::from((word >> 8) & 0x1F) << shift
    } else {
        i128::from(sign_extend((word >> 8) & 0x3F, 6)) << shift
    };
    let addr = Operand::Memory(MemoryOperand {
        base: Some(base),
        index: None,
        scale: MEM_NO_UPDATE,
        displacement: (disp != 0).then_some(Expr::Integer(disp)),
    });
    let ops = if is_pair {
        let pu = match reg_unit {
            UNIT_D0 => UNIT_D1,
            UNIT_D1 => UNIT_D0,
            UNIT_A0 => UNIT_A1,
            _ => UNIT_A0,
        };
        let partner = Operand::Register(make_known_reg(module, pu, reg_idx)?);
        if is_read {
            vec![reg, partner, addr]
        } else {
            vec![addr, reg, partner]
        }
    } else if is_read {
        vec![reg, addr]
    } else {
        vec![addr, reg]
    };
    finish_insn(module, mnem, ops)
}

fn decode_ae(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    if (word & 0x01E1) != 0 {
        return Ok(None);
    }
    let s15 = i128::from(sign_extend((word >> 9) & 0x7FFF, 15));
    let u4 = i128::from((word >> 1) & 0xF);
    finish_insn(
        module,
        "icache",
        vec![
            Operand::Immediate(Expr::Integer(s15)),
            Operand::Immediate(Expr::Integer(u4)),
        ],
    )
}

fn decode_full_mem(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    let byte3 = bits_u8(word, 24, 0xFF);
    let is_set = (byte3 & 0xF0) == 0xB0;
    let is_imm = (byte3 & 2) != 0;
    let sz_code = ((byte3 & 4) >> 1) | (byte3 & 1);
    let reg_idx = bits_u8(word, 19, 0x1F);
    let base_idx = bits_u8(word, 14, 0x1F);
    let update = (word & 0x80) != 0;
    let bu2 = bits_u8(word, 5, 3);
    let ud = bits_u8(word, 1, 0xF);
    let post = (word & 1) != 0;

    if (!update && post)
        || (!is_set && matches!(ud, UNIT_A0 | UNIT_A1) && reg_idx > 15)
        || (!is_set && ud == UNIT_PORT && reg_idx == 0)
        || (is_imm
            && !update
            && base_idx <= 1
            && (unit_to_bu2(ud).is_some() || (!is_set && ud == UNIT_PORT)))
    {
        return Ok(None);
    }
    let decoded_reg_idx = if is_set && ud == UNIT_PORT {
        if reg_idx != 16 {
            return Ok(None);
        }
        0
    } else {
        reg_idx
    };
    let base_unit = bu2_to_unit(bu2);
    let (Some(reg), Some(base)) = (
        make_arch_reg(module, ud, decoded_reg_idx)?.map(Operand::Register),
        make_arch_reg(module, base_unit, base_idx)?,
    ) else {
        return Ok(None);
    };
    let scale = if !update {
        MEM_NO_UPDATE
    } else if post {
        MEM_POST_UPDATE
    } else {
        MEM_PRE_UPDATE
    };
    let addr = if is_imm {
        let disp = i128::from(sign_extend((word >> 8) & 0x3F, 6)) << u32::from(sz_code);
        Operand::Memory(MemoryOperand {
            base: Some(base),
            index: None,
            scale,
            displacement: (update || disp != 0).then_some(Expr::Integer(disp)),
        })
    } else {
        if (word & 0x100) != 0 {
            return Ok(None);
        }
        let idx_i = bits_u8(word, 9, 0x1F);
        if matches!(base_unit, UNIT_A0 | UNIT_A1) && idx_i > 15 {
            return Ok(None);
        }
        let idx = make_known_reg(module, base_unit, idx_i)?;
        Operand::Memory(MemoryOperand {
            base: Some(base),
            index: Some(idx),
            scale,
            displacement: None,
        })
    };
    let sz = size_char(sz_code);
    let (mnem, ops) = if is_set {
        (format!("set{sz}"), vec![addr, reg])
    } else if ud == UNIT_PORT {
        (format!("mov{sz}"), vec![reg, addr])
    } else {
        (format!("get{sz}"), vec![reg, addr])
    };
    finish_insn(module, &mnem, ops)
}

fn decode_reg_list_mask7(
    module: &mut AsmModule,
    reg_unit: u8,
    first_idx: u8,
    rmask7: u8,
    step: u8,
) -> Result<Option<Vec<Operand>>> {
    let max_idx = if matches!(reg_unit, UNIT_D0 | UNIT_D1) {
        31_u8
    } else {
        15_u8
    };
    if first_idx > max_idx || (step == 2 && (first_idx & 1) != 0) {
        return Ok(None);
    }
    let first = Operand::Register(make_known_reg(module, reg_unit, first_idx)?);
    let mut regs = vec![first];
    for bit in 0_u8..7 {
        if (rmask7 & (1 << bit)) != 0 {
            let idx = first_idx + step * (bit + 1);
            if idx > max_idx {
                return Ok(None);
            }
            regs.push(Operand::Register(make_known_reg(module, reg_unit, idx)?));
        }
    }
    Ok(Some(regs))
}

fn decode_multi_mem(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    let byte3 = bits_u8(word, 24, 0xFF);
    let is_fpu = matches!(byte3, 0xCE | 0xCF);
    let is_l = matches!(byte3, 0xB9 | 0xBF | 0xC9 | 0xCF);
    let first_idx = bits_u8(word, 19, 0x1F);
    let rmask7 = bits_u8(word, 7, 0x7F);

    if matches!(byte3, 0xBE | 0xBF) || (is_fpu && (word & 0x7E) == 0x02) {
        if (word & 0x7E) != 0x02 {
            return Ok(None);
        }
        let d_unit = if (word & 1) == 0 { UNIT_D0 } else { UNIT_D1 };
        let first_fx = bits_u8(word, 14, 0x1F);
        let fx_step = if is_l { 2_u8 } else { 1_u8 };
        let Some(d_regs) = decode_reg_list_mask7(module, d_unit, first_idx, rmask7, 1)? else {
            return Ok(None);
        };
        if (is_l && (first_fx & 1) != 0) || first_fx > 15 {
            return Ok(None);
        }
        let mut fx_regs = Vec::with_capacity(d_regs.len());
        for i in 0..d_regs.len() {
            let idx = first_fx.saturating_add(
                u8::try_from(i)
                    .ok()
                    .ok_or(Error::ValueOutOfRange("FX list"))?
                    .saturating_mul(fx_step),
            );
            if idx > 15 {
                return Ok(None);
            }
            fx_regs.push(Operand::Register(make_known_reg(module, UNIT_FX, idx)?));
        }
        let mut ops = Vec::with_capacity(d_regs.len() * 2);
        if is_fpu {
            ops.extend(fx_regs);
            ops.extend(d_regs);
        } else {
            ops.extend(d_regs);
            ops.extend(fx_regs);
        }
        return finish_insn(module, if is_l { "f mmovl" } else { "f mmovd" }, ops);
    }

    if is_fpu && (word & 0x7F) == 0x06 {
        if (word & 0x0007_C000) != 0 {
            return Ok(None);
        }
        let step = if is_l { 2_u8 } else { 1_u8 };
        let Some(mut ops) = decode_reg_list_mask7(module, UNIT_FX, first_idx, rmask7, step)? else {
            return Ok(None);
        };
        ops.push(Operand::Register(make_named_reg(module, "rd", 0)?));
        return finish_insn(module, if is_l { "mmovl" } else { "mmovd" }, ops);
    }

    let req_zero = if is_fpu { 0x1F_u32 } else { 0x07_u32 };
    if (word & req_zero) != 0 {
        return Ok(None);
    }
    let base_idx = bits_u8(word, 14, 0x1F);
    let bu2 = bits_u8(word, 5, 3);
    let reg_unit = if is_fpu {
        UNIT_FX
    } else {
        bu2_to_unit(bits_u8(word, 3, 3))
    };
    let Some(base) = make_arch_reg(module, bu2_to_unit(bu2), base_idx)? else {
        return Ok(None);
    };
    let addr = Operand::Memory(MemoryOperand {
        base: Some(base),
        index: None,
        scale: MEM_POST_UPDATE,
        displacement: None,
    });
    let step = if is_fpu && is_l { 2_u8 } else { 1_u8 };
    let Some(regs) = decode_reg_list_mask7(module, reg_unit, first_idx, rmask7, step)? else {
        return Ok(None);
    };
    let (mnem, is_set) = match byte3 {
        0xB8 => ("msetd", true),
        0xB9 => ("msetl", true),
        0xC8 | 0xCE => ("mgetd", false),
        _ => ("mgetl", false),
    };
    let mut ops = Vec::with_capacity(regs.len() + 1);
    if is_set {
        ops.push(addr);
        ops.extend(regs);
    } else {
        ops.extend(regs);
        ops.push(addr);
    }
    finish_insn(module, mnem, ops)
}

fn decode_mmov_port(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    if (word & 0x1E) != 0 {
        return Ok(None);
    }
    let is_l = bits_u8(word, 24, 0xFF) == 0xCB;
    let dsp_bit = (word & 1) != 0;
    let rmask7 = bits_u8(word, 7, 0x7F);
    let n = match rmask7 {
        0x01 => 2_usize,
        0x03 => 3,
        0x07 => 4,
        0x0F => 5,
        0x1F => 6,
        0x3F => 7,
        0x7F => 8,
        _ => return Ok(None),
    };
    let port_idx = bits_u8(word, 19, 0x1F);
    if port_idx == 0 {
        return Ok(None);
    }
    let base_idx = bits_u8(word, 14, 0x1F);
    let bu2 = bits_u8(word, 5, 3);
    let (Some(port), Some(base)) = (
        make_arch_reg(module, UNIT_PORT, port_idx)?.map(Operand::Register),
        make_arch_reg(module, bu2_to_unit(bu2), base_idx)?,
    ) else {
        return Ok(None);
    };
    let mut ops = Vec::with_capacity(n + 1);
    for _ in 0..n {
        ops.push(port.clone());
    }
    ops.push(Operand::Memory(MemoryOperand {
        base: Some(base),
        index: None,
        scale: MEM_POST_UPDATE,
        displacement: None,
    }));
    let mnem = match (dsp_bit, is_l) {
        (false, false) => "mmovd",
        (false, true) => "mmovl",
        (true, false) => "db mmovd",
        (true, true) => "db mmovl",
    };
    finish_insn(module, mnem, ops)
}

fn decode_mmov_rd_or_mdrd(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    let byte3 = bits_u8(word, 24, 0xFF);
    if byte3 == 0xCC && (word & 2) != 0 {
        return decode_mdrd(module, word);
    }
    if (word & 0x0007_C066) != 0 {
        return Ok(None);
    }
    let is_l = byte3 == 0xCD;
    let dsp_bit = (word & 1) != 0;
    let first_idx = bits_u8(word, 19, 0x1F);
    let rmask7 = bits_u8(word, 7, 0x7F);
    let reg_unit = bu2_to_unit(bits_u8(word, 3, 3));
    let Some(mut ops) = decode_reg_list_mask7(module, reg_unit, first_idx, rmask7, 1)? else {
        return Ok(None);
    };
    ops.push(Operand::Register(make_named_reg(module, "rd", 0)?));
    let mnem = match (dsp_bit, is_l) {
        (false, false) => "mmovd",
        (false, true) => "mmovl",
        (true, false) => "dw mmovd",
        (true, true) => "dw mmovl",
    };
    finish_insn(module, mnem, ops)
}

fn decode_mdrd(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    for n in 1_u32..=8 {
        if word == (0xCC00_0002 | (((1_u32 << (n - 1)) - 1) << 7)) {
            return finish_insn(
                module,
                "mdrd",
                vec![Operand::Immediate(Expr::Integer(i128::from(n)))],
            );
        }
    }
    Ok(None)
}

fn decode_xfr(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    let byte3 = bits_u8(word, 24, 0xFF);
    let src_u = (byte3 & 8) != 0;
    let dst_u = (byte3 & 4) != 0;
    let is_l = (byte3 & 2) != 0;
    let post = (byte3 & 1) != 0;
    if !src_u && !dst_u && post {
        return Ok(None);
    }
    let src_base_i = bits_u8(word, 19, 0x1F);
    let src_idx_i = bits_u8(word, 14, 0x1F);
    let dst_base_i = bits_u8(word, 9, 0x1F);
    let dst_idx_i = bits_u8(word, 4, 0x1F);
    let src_unit = bu2_to_unit(bits_u8(word, 2, 3));
    let dst_unit = bu2_to_unit(bits_u8(word, 0, 3));
    if (matches!(src_unit, UNIT_A0 | UNIT_A1) && (src_base_i > 15 || src_idx_i > 15))
        || (matches!(dst_unit, UNIT_A0 | UNIT_A1) && (dst_base_i > 15 || dst_idx_i > 15))
    {
        return Ok(None);
    }
    let sb = make_known_reg(module, src_unit, src_base_i)?;
    let si = make_known_reg(module, src_unit, src_idx_i)?;
    let db = make_known_reg(module, dst_unit, dst_base_i)?;
    let di = make_known_reg(module, dst_unit, dst_idx_i)?;
    let upd_scale = if post {
        MEM_POST_UPDATE
    } else {
        MEM_PRE_UPDATE
    };
    let dst = Operand::Memory(MemoryOperand {
        base: Some(db),
        index: Some(di),
        scale: if dst_u { upd_scale } else { MEM_NO_UPDATE },
        displacement: None,
    });
    let src = Operand::Memory(MemoryOperand {
        base: Some(sb),
        index: Some(si),
        scale: if src_u { upd_scale } else { MEM_NO_UPDATE },
        displacement: None,
    });
    finish_insn(module, if is_l { "xfrl" } else { "xfrd" }, vec![dst, src])
}
