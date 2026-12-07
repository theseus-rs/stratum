use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, Error, Expr, Instruction, InstructionEncoding, MemoryOperand, Operand, Register,
    Result,
};

pub(crate) const REG_NAMES: [&str; 16] = [
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
    "r15",
];

pub(crate) const CR_NAMES: [&str; 16] = [
    "cr0", "cr1", "cr2", "cr3", "cr4", "cr5", "cr6", "cr7", "cr8", "cr9", "cr10", "cr11", "cr12",
    "cr13", "cr14", "cr15",
];

pub(crate) const DED_NAMES: [&str; 6] = ["tbr", "rp", "ssp", "usp", "mdh", "mdl"];

const BRANCH_CC: [&str; 16] = [
    "bra", "bno", "beq", "bne", "bc", "bnc", "bn", "bp", "bv", "bnv", "blt", "bge", "ble", "bgt",
    "bls", "bhi",
];

const RR_OPS: &[(&str, u16)] = &[
    ("add", 0xA600),
    ("addc", 0xA700),
    ("addn", 0xA200),
    ("sub", 0xAC00),
    ("subc", 0xAD00),
    ("subn", 0xAE00),
    ("cmp", 0xAA00),
    ("and", 0x8200),
    ("or", 0x9200),
    ("eor", 0x9A00),
    ("mul", 0xAF00),
    ("mulu", 0xAB00),
    ("mulh", 0xBF00),
    ("muluh", 0xBB00),
    ("lsl", 0xB600),
    ("lsr", 0xB200),
    ("asr", 0xBA00),
];

const U4_REG_OPS: &[(&str, u16)] = &[
    ("add", 0xA400),
    ("addn", 0xA000),
    ("cmp", 0xA800),
    ("lsl", 0xB400),
    ("lsr", 0xB000),
    ("asr", 0xB800),
    ("lsl2", 0xB500),
    ("lsr2", 0xB100),
    ("asr2", 0xB900),
];

const M4_REG_OPS: &[(&str, u16)] = &[("add2", 0xA500), ("addn2", 0xA100), ("cmp2", 0xA900)];

const REG_MEM_OPS: &[(&str, u16)] = &[
    ("and", 0x8400),
    ("andh", 0x8500),
    ("andb", 0x8600),
    ("or", 0x9400),
    ("orh", 0x9500),
    ("orb", 0x9600),
    ("eor", 0x9C00),
    ("eorh", 0x9D00),
    ("eorb", 0x9E00),
];

const U4_MEM_OPS: &[(&str, u16)] = &[
    ("bandl", 0x8000),
    ("bandh", 0x8100),
    ("borl", 0x9000),
    ("borh", 0x9100),
    ("beorl", 0x9800),
    ("beorh", 0x9900),
    ("btstl", 0x8800),
    ("btsth", 0x8900),
];

const ONE_REG_OPS: &[(&str, u16)] = &[
    ("div0s", 0x9740),
    ("div0u", 0x9750),
    ("div1", 0x9760),
    ("div2", 0x9770),
    ("extsb", 0x9780),
    ("extub", 0x9790),
    ("extsh", 0x97A0),
    ("extuh", 0x97B0),
];

const FIXED_OPS: &[(&str, u16)] = &[
    ("div3", 0x9F60),
    ("div4s", 0x9F70),
    ("ret", 0x9720),
    ("ret:d", 0x9F20),
    ("reti", 0x9730),
    ("inte", 0x9F30),
    ("nop", 0x9FA0),
    ("leave", 0x9F90),
];

const U8_IMM_OPS: &[(&str, u16)] = &[
    ("int", 0x1F00),
    ("andccr", 0x8300),
    ("stilm", 0x8700),
    ("orccr", 0x9300),
    ("ldm0", 0x8C00),
    ("ldm1", 0x8D00),
    ("stm0", 0x8E00),
    ("stm1", 0x8F00),
];

pub(crate) fn encode(module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
    let mnemonic = module.resolve(instruction.mnemonic)?;
    let ops = &instruction.operands;

    if mnemonic.eq_ignore_ascii_case("insn8") {
        let value = single_imm(ops)?;
        let byte = u8::try_from(value).map_err(|_| Error::ValueOutOfRange("fr30 insn8"))?;
        return Ok(vec![byte]);
    }
    if mnemonic.eq_ignore_ascii_case("insn16") {
        let value = single_imm(ops)?;
        let word = u16::try_from(value).map_err(|_| Error::ValueOutOfRange("fr30 insn16"))?;
        return Ok(word.to_be_bytes().to_vec());
    }

    if let Some(bytes) = encode_wide(module, mnemonic, ops)? {
        return Ok(bytes);
    }

    let word = encode_hw16(module, mnemonic, ops)?;
    Ok(word.to_be_bytes().to_vec())
}

fn encode_wide(module: &AsmModule, mnemonic: &str, ops: &[Operand]) -> Result<Option<Vec<u8>>> {
    if mnemonic.eq_ignore_ascii_case("ldi:20") || mnemonic.eq_ignore_ascii_case("ldi20") {
        let [o0, o1] = ops else {
            return Err(Error::Malformed("fr30 ldi:20 operand count"));
        };
        let imm = imm_val(o0)?;
        if !(0..=0x000F_FFFF).contains(&imm) {
            return Err(Error::ValueOutOfRange("fr30 ldi:20"));
        }
        let ri = gpr_op(module, o1)?;
        #[expect(clippy::cast_sign_loss, reason = "checked 0..=0xFFFFF")]
        let hi = ((imm >> 16) & 0xF) as u16;
        #[expect(clippy::cast_sign_loss, reason = "masked to 16 bits")]
        let lo = (imm & 0xFFFF) as u16;
        let hw0 = 0x9B00 | (hi << 4) | ri;
        return Ok(Some(pair_be(hw0, lo)));
    }

    if mnemonic.eq_ignore_ascii_case("ldi:32") || mnemonic.eq_ignore_ascii_case("ldi32") {
        let [o0, o1] = ops else {
            return Err(Error::Malformed("fr30 ldi:32 operand count"));
        };
        let imm = imm_val(o0)?;
        if !(i128::from(i32::MIN)..=i128::from(u32::MAX)).contains(&imm) {
            return Err(Error::ValueOutOfRange("fr30 ldi:32"));
        }
        let ri = gpr_op(module, o1)?;
        #[expect(clippy::cast_sign_loss, reason = "masked to 32 bits")]
        let u32_val = (imm & 0xFFFF_FFFF) as u32;
        let hw0 = 0x9F80 | ri;
        let hw1 = (u32_val >> 16) as u16;
        let hw2 = (u32_val & 0xFFFF) as u16;
        let mut out = Vec::with_capacity(6);
        out.extend_from_slice(&hw0.to_be_bytes());
        out.extend_from_slice(&hw1.to_be_bytes());
        out.extend_from_slice(&hw2.to_be_bytes());
        return Ok(Some(out));
    }

    if let Some((base, src_cr, dst_cr)) = match_cop(mnemonic) {
        let [o0, o1, o2, o3] = ops else {
            return Err(Error::Malformed("fr30 cop operand count"));
        };
        let u4c = u16_range(imm_val(o0)?, 0, 15, "fr30 cop u4c")?;
        let cc8 = u16_range(imm_val(o1)?, 0, 255, "fr30 cop cc8")?;
        let rj = if src_cr {
            cr_op(module, o2)?
        } else {
            gpr_op(module, o2)?
        };
        let ri = if dst_cr {
            cr_op(module, o3)?
        } else {
            gpr_op(module, o3)?
        };
        return Ok(Some(pair_be(base | u4c, (cc8 << 8) | (rj << 4) | ri)));
    }

    Ok(None)
}

fn match_cop(mnemonic: &str) -> Option<(u16, bool, bool)> {
    if mnemonic.eq_ignore_ascii_case("copop") {
        Some((0x9FC0, true, true))
    } else if mnemonic.eq_ignore_ascii_case("copld") {
        Some((0x9FD0, false, true))
    } else if mnemonic.eq_ignore_ascii_case("copst") {
        Some((0x9FE0, true, false))
    } else if mnemonic.eq_ignore_ascii_case("copsv") {
        Some((0x9FF0, true, false))
    } else {
        None
    }
}

fn encode_hw16(module: &AsmModule, mnemonic: &str, ops: &[Operand]) -> Result<u16> {
    for &(name, code) in FIXED_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            if !ops.is_empty() {
                return Err(Error::Malformed("fr30 fixed-op operand count"));
            }
            return Ok(code);
        }
    }
    for &(name, base) in ONE_REG_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            let [o0] = ops else {
                return Err(Error::Malformed("fr30 single-reg operand count"));
            };
            return Ok(base | gpr_op(module, o0)?);
        }
    }
    for &(name, base) in U8_IMM_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            let u8_val = u16_range(single_imm(ops)?, 0, 255, "fr30 u8")?;
            return Ok(base | u8_val);
        }
    }
    if let Some(word) = encode_control_and_misc(module, mnemonic, ops)? {
        return Ok(word);
    }
    if let Some(word) = encode_mem_and_mov(module, mnemonic, ops)? {
        return Ok(word);
    }
    encode_alu(module, mnemonic, ops)
}

fn encode_control_and_misc(
    module: &AsmModule,
    mnemonic: &str,
    ops: &[Operand],
) -> Result<Option<u16>> {
    if let Some(word) = encode_branch_mnemonic(mnemonic, ops)? {
        return Ok(Some(word));
    }
    if mnemonic.eq_ignore_ascii_case("call") || mnemonic.eq_ignore_ascii_case("call:d") {
        let delay: u16 = u16::from(mnemonic.ends_with(":d") || mnemonic.ends_with(":D"));
        let [o0] = ops else {
            return Err(Error::Malformed("fr30 call operand count"));
        };
        if let Operand::Memory(mem) = o0 {
            let ri = indirect_reg_only(module, mem)?;
            return Ok(Some(0x9710 | (delay << 11) | ri));
        }
        let target = imm_val(o0)?;
        let disp = target - 2;
        if (disp & 1) != 0 || !(-2048..=2046).contains(&disp) {
            return Err(Error::ValueOutOfRange("fr30 call target"));
        }
        #[expect(clippy::cast_sign_loss, reason = "masked to 11 bits")]
        let s11 = ((disp >> 1) & 0x7FF) as u16;
        return Ok(Some(0xD000 | (delay << 11) | s11));
    }
    if mnemonic.eq_ignore_ascii_case("jmp") || mnemonic.eq_ignore_ascii_case("jmp:d") {
        let delay: u16 = u16::from(mnemonic.ends_with(":d") || mnemonic.ends_with(":D"));
        let [Operand::Memory(mem)] = ops else {
            return Err(Error::Malformed("fr30 jmp operand count"));
        };
        let ri = indirect_reg_only(module, mem)?;
        return Ok(Some(0x9700 | (delay << 11) | ri));
    }
    if mnemonic.eq_ignore_ascii_case("ldi:8") || mnemonic.eq_ignore_ascii_case("ldi8") {
        let [o0, o1] = ops else {
            return Err(Error::Malformed("fr30 ldi:8 operand count"));
        };
        let u8_val = u16_range(imm_val(o0)?, 0, 255, "fr30 ldi:8")?;
        let ri = gpr_op(module, o1)?;
        return Ok(Some(0xC000 | (u8_val << 4) | ri));
    }
    if mnemonic.eq_ignore_ascii_case("enter") {
        let val = single_imm(ops)?;
        if !(0..=1020).contains(&val) || (val & 3) != 0 {
            return Err(Error::ValueOutOfRange("fr30 enter"));
        }
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "checked 0..=1020"
        )]
        return Ok(Some(0x0F00 | ((val >> 2) as u16)));
    }
    if mnemonic.eq_ignore_ascii_case("addsp") {
        let val = single_imm(ops)?;
        if !(-512..=508).contains(&val) || (val & 3) != 0 {
            return Err(Error::ValueOutOfRange("fr30 addsp"));
        }
        #[expect(clippy::cast_sign_loss, reason = "masked to 8 bits")]
        return Ok(Some(0xA300 | (((val >> 2) & 0xFF) as u16)));
    }
    if mnemonic.eq_ignore_ascii_case("ldres") {
        let [Operand::Memory(mem), o1] = ops else {
            return Err(Error::Malformed("fr30 ldres operand count"));
        };
        let ri = postinc_reg(module, mem)?;
        let u4 = u16_range(imm_val(o1)?, 0, 15, "fr30 ldres")?;
        return Ok(Some(0xBC00 | (u4 << 4) | ri));
    }
    if mnemonic.eq_ignore_ascii_case("stres") {
        let [o0, Operand::Memory(mem)] = ops else {
            return Err(Error::Malformed("fr30 stres operand count"));
        };
        let u4 = u16_range(imm_val(o0)?, 0, 15, "fr30 stres")?;
        let ri = postinc_reg(module, mem)?;
        return Ok(Some(0xBD00 | (u4 << 4) | ri));
    }
    if mnemonic.eq_ignore_ascii_case("xchb") {
        let [Operand::Memory(mem), o1] = ops else {
            return Err(Error::Malformed("fr30 xchb operand count"));
        };
        let rj = indirect_reg_only(module, mem)?;
        let ri = gpr_op(module, o1)?;
        return Ok(Some(0x8A00 | (rj << 4) | ri));
    }
    Ok(None)
}

fn encode_branch_mnemonic(mnemonic: &str, ops: &[Operand]) -> Result<Option<u16>> {
    let lower = mnemonic.to_ascii_lowercase();
    let (base_name, delay) = if let Some(prefix) = lower.strip_suffix(":d") {
        (prefix, 1_u16)
    } else {
        (lower.as_str(), 0_u16)
    };
    for (idx, &cc_name) in BRANCH_CC.iter().enumerate() {
        if base_name == cc_name {
            let target = single_imm(ops)?;
            let disp = target - 2;
            if (disp & 1) != 0 || !(-256..=254).contains(&disp) {
                return Err(Error::ValueOutOfRange("fr30 branch target"));
            }
            #[expect(clippy::cast_sign_loss, reason = "masked to 8 bits")]
            let s8 = ((disp >> 1) & 0xFF) as u16;
            #[expect(clippy::cast_possible_truncation, reason = "BRANCH_CC has 16 entries")]
            let cc = idx as u16;
            return Ok(Some(0xE000 | (delay << 12) | (cc << 8) | s8));
        }
    }
    Ok(None)
}

fn encode_mem_and_mov(module: &AsmModule, mnemonic: &str, ops: &[Operand]) -> Result<Option<u16>> {
    if mnemonic.eq_ignore_ascii_case("mov") {
        let [o0, o1] = ops else {
            return Err(Error::Malformed("fr30 mov operand count"));
        };
        return Ok(Some(encode_mov(module, o0, o1)?));
    }
    if mnemonic.eq_ignore_ascii_case("ld") {
        return Ok(Some(encode_ld(module, ops, 0)?));
    }
    if mnemonic.eq_ignore_ascii_case("lduh") {
        return Ok(Some(encode_ld(module, ops, 1)?));
    }
    if mnemonic.eq_ignore_ascii_case("ldub") {
        return Ok(Some(encode_ld(module, ops, 2)?));
    }
    if mnemonic.eq_ignore_ascii_case("st") {
        return Ok(Some(encode_st(module, ops, 0)?));
    }
    if mnemonic.eq_ignore_ascii_case("sth") {
        return Ok(Some(encode_st(module, ops, 1)?));
    }
    if mnemonic.eq_ignore_ascii_case("stb") {
        return Ok(Some(encode_st(module, ops, 2)?));
    }
    if mnemonic.eq_ignore_ascii_case("dmov") {
        return Ok(Some(encode_dmov(module, ops, 0)?));
    }
    if mnemonic.eq_ignore_ascii_case("dmovh") {
        return Ok(Some(encode_dmov(module, ops, 1)?));
    }
    if mnemonic.eq_ignore_ascii_case("dmovb") {
        return Ok(Some(encode_dmov(module, ops, 2)?));
    }
    Ok(None)
}

fn encode_mov(module: &AsmModule, o0: &Operand, o1: &Operand) -> Result<u16> {
    let (Operand::Register(r0), Operand::Register(r1)) = (o0, o1) else {
        return Err(Error::Unsupported("fr30 mov requires registers"));
    };
    let n0 = module.resolve(r0.name)?;
    let n1 = module.resolve(r1.name)?;
    if n0.eq_ignore_ascii_case("ps") {
        return Ok(0x1710 | parse_gpr(n1)?);
    }
    if n1.eq_ignore_ascii_case("ps") {
        return Ok(0x0710 | parse_gpr(n0)?);
    }
    if let Some(d0) = parse_ded(n0) {
        return Ok(0xB700 | (d0 << 4) | parse_gpr(n1)?);
    }
    if let Some(d1) = parse_ded(n1) {
        return Ok(0xB300 | (d1 << 4) | parse_gpr(n0)?);
    }
    Ok(0x8B00 | (parse_gpr(n0)? << 4) | parse_gpr(n1)?)
}

fn encode_ld(module: &AsmModule, ops: &[Operand], width: u16) -> Result<u16> {
    let [Operand::Memory(mem), Operand::Register(dst)] = ops else {
        return Err(Error::Malformed("fr30 ld operand count"));
    };
    let dst_name = module.resolve(dst.name)?;
    if width == 0 && mem.scale == 2 && mem.index.is_none() && mem.displacement.is_none() {
        let base = mem
            .base
            .as_ref()
            .ok_or(Error::Unsupported("fr30 ld base"))?;
        if parse_gpr(module.resolve(base.name)?)? != 15 {
            return Err(Error::Unsupported("fr30 ld post-inc requires r15"));
        }
        if dst_name.eq_ignore_ascii_case("ps") {
            return Ok(0x0790);
        }
        if let Some(dreg) = parse_ded(dst_name) {
            return Ok(0x0780 | dreg);
        }
        return Ok(0x0700 | parse_gpr(dst_name)?);
    }
    let ri = parse_gpr(dst_name)?;
    encode_ld_st_mem(module, mem, ri, width, false)
}

fn encode_st(module: &AsmModule, ops: &[Operand], width: u16) -> Result<u16> {
    let [Operand::Register(src), Operand::Memory(mem)] = ops else {
        return Err(Error::Malformed("fr30 st operand count"));
    };
    let src_name = module.resolve(src.name)?;
    if width == 0 && mem.scale == 3 && mem.index.is_none() && mem.displacement.is_none() {
        let base = mem
            .base
            .as_ref()
            .ok_or(Error::Unsupported("fr30 st base"))?;
        if parse_gpr(module.resolve(base.name)?)? != 15 {
            return Err(Error::Unsupported("fr30 st pre-dec requires r15"));
        }
        if src_name.eq_ignore_ascii_case("ps") {
            return Ok(0x1790);
        }
        if let Some(dreg) = parse_ded(src_name) {
            return Ok(0x1780 | dreg);
        }
        return Ok(0x1700 | parse_gpr(src_name)?);
    }
    let ri = parse_gpr(src_name)?;
    encode_ld_st_mem(module, mem, ri, width, true)
}

fn encode_ld_st_mem(
    module: &AsmModule,
    mem: &MemoryOperand,
    ri: u16,
    width: u16,
    is_store: bool,
) -> Result<u16> {
    if mem.scale != 1 {
        return Err(Error::Unsupported("fr30 memory addressing mode"));
    }
    let base = mem
        .base
        .as_ref()
        .ok_or(Error::Unsupported("fr30 missing base register"))?;
    let base_reg = parse_gpr(module.resolve(base.name)?)?;
    let st_bit = if is_store { 0x1000 } else { 0x0000 };

    if let Some(idx) = &mem.index {
        if base_reg != 13 || mem.displacement.is_some() {
            return Err(Error::Unsupported("fr30 indexed addressing requires r13"));
        }
        let rj = parse_gpr(module.resolve(idx.name)?)?;
        return Ok(st_bit | (width << 8) | (rj << 4) | ri);
    }

    if let Some(disp_expr) = &mem.displacement {
        let Expr::Integer(disp) = disp_expr else {
            return Err(Error::Unsupported("fr30 non-constant displacement"));
        };
        if base_reg == 14 {
            let shift = 2 - width;
            let step = 1_i128 << shift;
            let min = -128 * step;
            let max = 127 * step;
            if *disp < min || *disp > max || (*disp & (step - 1)) != 0 {
                return Err(Error::ValueOutOfRange("fr30 r14 displacement"));
            }
            #[expect(clippy::cast_sign_loss, reason = "masked to 8 bits")]
            let s8 = ((*disp >> shift) & 0xFF) as u16;
            let base_op = match (width, is_store) {
                (0, false) => 0x2000,
                (0, true) => 0x3000,
                (1, false) => 0x4000,
                (1, true) => 0x5000,
                (_, false) => 0x6000,
                (_, true) => 0x7000,
            };
            return Ok(base_op | (s8 << 4) | ri);
        }
        if base_reg == 15 && width == 0 {
            if !(0..=60).contains(disp) || (*disp & 3) != 0 {
                return Err(Error::ValueOutOfRange("fr30 r15 displacement"));
            }
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "checked 0..=60"
            )]
            let u4 = (*disp >> 2) as u16;
            return Ok(st_bit | 0x0300 | (u4 << 4) | ri);
        }
        return Err(Error::Unsupported("fr30 base register for displacement"));
    }

    Ok(st_bit | ((4 + width) << 8) | (base_reg << 4) | ri)
}

fn encode_dmov(module: &AsmModule, ops: &[Operand], width: u16) -> Result<u16> {
    let [o0, o1] = ops else {
        return Err(Error::Malformed("fr30 dmov operand count"));
    };
    let shift = 2 - width;
    if let Operand::Memory(mem0) = o0
        && mem0.base.is_none()
    {
        let dir = direct_addr(mem0, shift)?;
        return match o1 {
            Operand::Register(reg) if module.resolve(reg.name)?.eq_ignore_ascii_case("r13") => {
                Ok(((0x08 + width) << 8) | dir)
            }
            Operand::Memory(mem1) if mem1.scale == 3 && width == 0 => {
                if !dmov_mem_reg(module, mem1)?.eq_ignore_ascii_case("r15") {
                    return Err(Error::Unsupported("fr30 dmov @-r15 required"));
                }
                Ok(0x0B00 | dir)
            }
            Operand::Memory(mem1) if mem1.scale == 2 => {
                if !dmov_mem_reg(module, mem1)?.eq_ignore_ascii_case("r13") {
                    return Err(Error::Unsupported("fr30 dmov @r13+ required"));
                }
                Ok(((0x0C + width) << 8) | dir)
            }
            _ => Err(Error::Unsupported("fr30 dmov destination")),
        };
    }
    if let Operand::Memory(mem1) = o1
        && mem1.base.is_none()
    {
        let dir = direct_addr(mem1, shift)?;
        return match o0 {
            Operand::Register(reg) if module.resolve(reg.name)?.eq_ignore_ascii_case("r13") => {
                Ok(((0x18 + width) << 8) | dir)
            }
            Operand::Memory(mem0) if mem0.scale == 2 => {
                let reg = dmov_mem_reg(module, mem0)?;
                if reg.eq_ignore_ascii_case("r15") && width == 0 {
                    Ok(0x1B00 | dir)
                } else if reg.eq_ignore_ascii_case("r13") {
                    Ok(((0x1C + width) << 8) | dir)
                } else {
                    Err(Error::Unsupported("fr30 dmov source post-inc"))
                }
            }
            _ => Err(Error::Unsupported("fr30 dmov source")),
        };
    }
    Err(Error::Unsupported("fr30 dmov direct operand required"))
}

fn direct_addr(mem: &MemoryOperand, shift: u16) -> Result<u16> {
    if mem.index.is_some() || mem.scale != 1 {
        return Err(Error::Unsupported("fr30 dmov direct addressing"));
    }
    let Some(Expr::Integer(addr)) = &mem.displacement else {
        return Err(Error::Unsupported("fr30 dmov constant address required"));
    };
    let max = (1_i128 << (8 + shift)) - 1;
    if *addr < 0 || *addr > max {
        return Err(Error::ValueOutOfRange("fr30 dmov address"));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "checked 0..=(256<<shift)-1"
    )]
    Ok((*addr >> shift) as u16)
}

fn encode_alu(module: &AsmModule, mnemonic: &str, ops: &[Operand]) -> Result<u16> {
    let mut matched = false;
    for &(name, base) in RR_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            matched = true;
            if let [o0 @ Operand::Register(_), o1 @ Operand::Register(_)] = ops {
                return Ok(base | (gpr_op(module, o0)? << 4) | gpr_op(module, o1)?);
            }
        }
    }
    for &(name, base) in U4_REG_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            matched = true;
            if let [
                o0 @ (Operand::Immediate(_) | Operand::Expression(_)),
                o1 @ Operand::Register(_),
            ] = ops
            {
                let u4 = u16_range(imm_val(o0)?, 0, 15, "fr30 u4")?;
                return Ok(base | (u4 << 4) | gpr_op(module, o1)?);
            }
        }
    }
    for &(name, base) in M4_REG_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            matched = true;
            if let [
                o0 @ (Operand::Immediate(_) | Operand::Expression(_)),
                o1 @ Operand::Register(_),
            ] = ops
            {
                let v = imm_val(o0)?;
                if !(-16..=-1).contains(&v) {
                    return Err(Error::ValueOutOfRange("fr30 m4"));
                }
                #[expect(clippy::cast_sign_loss, reason = "checked -16..=-1")]
                let field = ((v + 16) & 0xF) as u16;
                return Ok(base | (field << 4) | gpr_op(module, o1)?);
            }
        }
    }
    for &(name, base) in REG_MEM_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            matched = true;
            if let [o0 @ Operand::Register(_), Operand::Memory(mem)] = ops {
                return Ok(base | (gpr_op(module, o0)? << 4) | indirect_reg_only(module, mem)?);
            }
        }
    }
    for &(name, base) in U4_MEM_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            matched = true;
            if let [
                o0 @ (Operand::Immediate(_) | Operand::Expression(_)),
                Operand::Memory(mem),
            ] = ops
            {
                let u4 = u16_range(imm_val(o0)?, 0, 15, "fr30 bit-mem u4")?;
                return Ok(base | (u4 << 4) | indirect_reg_only(module, mem)?);
            }
        }
    }
    if matched {
        Err(Error::Unsupported("fr30 operand form"))
    } else {
        Err(Error::Unsupported("fr30 instruction"))
    }
}

pub(crate) fn decode(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let Some((&b0, rest)) = bytes.split_first() else {
        return Ok(None);
    };
    let Some(&b1) = rest.first() else {
        let ops = vec![Operand::Immediate(Expr::Integer(i128::from(b0)))];
        let insn = make_insn(module, u32::from(b0), "insn8", ops, vec![b0], false)?;
        return Ok(Some((insn, 1)));
    };
    let hw0 = u16::from_be_bytes([b0, b1]);

    if let Some(decoded) = decode_wide(module, hw0, bytes)? {
        return Ok(Some(decoded));
    }

    let raw = vec![b0, b1];
    let insn = decode_hw16(module, hw0, raw)?;
    Ok(Some((insn, 2)))
}

fn decode_wide(
    module: &mut AsmModule,
    hw0: u16,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    if (hw0 & 0xFF00) == 0x9B00 {
        let Some(&[b0, b1, b2, b3, ..]) = bytes.get(..) else {
            return Ok(None);
        };
        let hw1 = u16::from_be_bytes([b2, b3]);
        let u20 = (i128::from((hw0 >> 4) & 0xF) << 16) | i128::from(hw1);
        let ops = vec![
            Operand::Immediate(Expr::Integer(u20)),
            make_gpr_op(module, hw0 & 0xF)?,
        ];
        let raw = vec![b0, b1, b2, b3];
        let insn = make_insn(module, u32::from(hw0), "ldi:20", ops, raw, true)?;
        return Ok(Some((insn, 4)));
    }
    if (hw0 & 0xFFF0) == 0x9F80 {
        let Some(&[b0, b1, b2, b3, b4, b5, ..]) = bytes.get(..) else {
            return Ok(None);
        };
        let imm32 = u32::from_be_bytes([b2, b3, b4, b5]);
        let ops = vec![
            Operand::Immediate(Expr::Integer(i128::from(imm32))),
            make_gpr_op(module, hw0 & 0xF)?,
        ];
        let raw = vec![b0, b1, b2, b3, b4, b5];
        let insn = make_insn(module, u32::from(hw0), "ldi:32", ops, raw, true)?;
        return Ok(Some((insn, 6)));
    }
    if hw0 >= 0x9FC0 {
        let Some(&[b0, b1, b2, b3, ..]) = bytes.get(..) else {
            return Ok(None);
        };
        let hw1 = u16::from_be_bytes([b2, b3]);
        let (name, src_cr, dst_cr) = match hw0 & 0xFFF0 {
            0x9FC0 => ("copop", true, true),
            0x9FD0 => ("copld", false, true),
            0x9FE0 => ("copst", true, false),
            _ => ("copsv", true, false),
        };
        let rj = (hw1 >> 4) & 0xF;
        let ri = hw1 & 0xF;
        let ops = vec![
            Operand::Immediate(Expr::Integer(i128::from(hw0 & 0xF))),
            Operand::Immediate(Expr::Integer(i128::from(hw1 >> 8))),
            if src_cr {
                make_cr_op(module, rj)?
            } else {
                make_gpr_op(module, rj)?
            },
            if dst_cr {
                make_cr_op(module, ri)?
            } else {
                make_gpr_op(module, ri)?
            },
        ];
        let raw = vec![b0, b1, b2, b3];
        let insn = make_insn(module, u32::from(hw0), name, ops, raw, true)?;
        return Ok(Some((insn, 4)));
    }
    Ok(None)
}

fn decode_hw16(module: &mut AsmModule, word: u16, raw: Vec<u8>) -> Result<Instruction> {
    let opcode = u32::from(word);
    if word >= 0xE000 {
        let delay = (word >> 12) & 1;
        let cc = (word >> 8) & 0xF;
        let s8 = i128::from(((word & 0xFF) as u8).cast_signed());
        let target = (s8 << 1) + 2;
        let base = branch_cc_name(cc);
        let name = if delay == 1 {
            alloc::format!("{base}:d")
        } else {
            alloc::string::String::from(base)
        };
        let ops = vec![Operand::Immediate(Expr::Integer(target))];
        return make_insn(module, opcode, &name, ops, raw, true);
    }
    if (0xD000..=0xDFFF).contains(&word) {
        let name = if (word & 0x0800) != 0 {
            "call:d"
        } else {
            "call"
        };
        let raw11 = i128::from(word & 0x7FF);
        let s11 = if raw11 >= 1024 { raw11 - 2048 } else { raw11 };
        let ops = vec![Operand::Immediate(Expr::Integer((s11 << 1) + 2))];
        return make_insn(module, opcode, name, ops, raw, true);
    }
    if (0xC000..=0xCFFF).contains(&word) {
        let ops = vec![
            Operand::Immediate(Expr::Integer(i128::from((word >> 4) & 0xFF))),
            make_gpr_op(module, word & 0xF)?,
        ];
        return make_insn(module, opcode, "ldi:8", ops, raw, true);
    }
    if (0x2000..=0x7FFF).contains(&word) {
        return decode_r14_disp(module, word, raw);
    }
    if let Some(insn) = decode_load_store_dmov(module, word, &raw)? {
        return Ok(insn);
    }
    decode_alu_and_misc(module, word, raw)
}

const fn branch_cc_name(cc: u16) -> &'static str {
    match cc {
        0x0 => "bra",
        0x1 => "bno",
        0x2 => "beq",
        0x3 => "bne",
        0x4 => "bc",
        0x5 => "bnc",
        0x6 => "bn",
        0x7 => "bp",
        0x8 => "bv",
        0x9 => "bnv",
        0xA => "blt",
        0xB => "bge",
        0xC => "ble",
        0xD => "bgt",
        0xE => "bls",
        _ => "bhi",
    }
}

const fn ld_st_name(width: u16, is_store: bool) -> &'static str {
    match (width, is_store) {
        (0, false) => "ld",
        (1, false) => "lduh",
        (_, false) => "ldub",
        (0, true) => "st",
        (1, true) => "sth",
        (_, true) => "stb",
    }
}

const fn dmov_name(width: u16) -> &'static str {
    match width {
        0 => "dmov",
        1 => "dmovh",
        _ => "dmovb",
    }
}

fn decode_r14_disp(module: &mut AsmModule, word: u16, raw: Vec<u8>) -> Result<Instruction> {
    let (name, is_store, shift) = match word >> 12 {
        0x2 => ("ld", false, 2),
        0x3 => ("st", true, 2),
        0x4 => ("lduh", false, 1),
        0x5 => ("sth", true, 1),
        0x6 => ("ldub", false, 0),
        _ => ("stb", true, 0),
    };
    let s8 = i128::from((((word >> 4) & 0xFF) as u8).cast_signed());
    let mem = Operand::Memory(MemoryOperand {
        base: Some(make_gpr(module, 14)?),
        index: None,
        scale: 1,
        displacement: Some(Expr::Integer(s8 << shift)),
    });
    let reg = make_gpr_op(module, word & 0xF)?;
    let ops = if is_store {
        vec![reg, mem]
    } else {
        vec![mem, reg]
    };
    make_insn(module, u32::from(word), name, ops, raw, true)
}

fn decode_load_store_dmov(
    module: &mut AsmModule,
    word: u16,
    raw: &[u8],
) -> Result<Option<Instruction>> {
    let hi = word >> 8;
    let rj = (word >> 4) & 0xF;
    let ri = word & 0xF;
    let opcode = u32::from(word);

    if matches!(hi, 0x00..=0x06 | 0x10..=0x16) {
        let is_store = hi >= 0x10;
        let sub = hi & 0xF;
        let (name, mem) = match sub {
            0x0..=0x2 => {
                let m = Operand::Memory(MemoryOperand {
                    base: Some(make_gpr(module, 13)?),
                    index: Some(make_gpr(module, rj)?),
                    scale: 1,
                    displacement: None,
                });
                (ld_st_name(sub, is_store), m)
            }
            0x3 => {
                let m = Operand::Memory(MemoryOperand {
                    base: Some(make_gpr(module, 15)?),
                    index: None,
                    scale: 1,
                    displacement: Some(Expr::Integer(i128::from(rj) << 2)),
                });
                (ld_st_name(0, is_store), m)
            }
            _ => {
                let m = Operand::Memory(MemoryOperand {
                    base: Some(make_gpr(module, rj)?),
                    index: None,
                    scale: 1,
                    displacement: None,
                });
                (ld_st_name(sub - 4, is_store), m)
            }
        };
        let reg = make_gpr_op(module, ri)?;
        let ops = if is_store {
            vec![reg, mem]
        } else {
            vec![mem, reg]
        };
        let insn = make_insn(module, opcode, name, ops, raw.to_vec(), true)?;
        return Ok(Some(insn));
    }

    if hi == 0x07 || hi == 0x17 {
        return decode_07_17(module, word, raw);
    }
    if matches!(hi, 0x08..=0x0E | 0x18..=0x1E) {
        return decode_dmov(module, word, raw);
    }
    Ok(None)
}

fn decode_07_17(module: &mut AsmModule, word: u16, raw: &[u8]) -> Result<Option<Instruction>> {
    let opcode = u32::from(word);
    let ri = word & 0xF;
    let insn = match word & 0xFFF0 {
        0x0700 => {
            let ops = vec![make_stack_mem(module, 15, 2)?, make_gpr_op(module, ri)?];
            make_insn(module, opcode, "ld", ops, raw.to_vec(), true)?
        }
        0x0710 => {
            let ops = vec![make_gpr_op(module, ri)?, make_named_op(module, "ps")?];
            make_insn(module, opcode, "mov", ops, raw.to_vec(), true)?
        }
        0x0780 if ri < 6 => {
            let ops = vec![make_stack_mem(module, 15, 2)?, make_ded_op(module, ri)?];
            make_insn(module, opcode, "ld", ops, raw.to_vec(), true)?
        }
        0x0790 if ri == 0 => {
            let ops = vec![make_stack_mem(module, 15, 2)?, make_named_op(module, "ps")?];
            make_insn(module, opcode, "ld", ops, raw.to_vec(), true)?
        }
        0x1700 => {
            let ops = vec![make_gpr_op(module, ri)?, make_stack_mem(module, 15, 3)?];
            make_insn(module, opcode, "st", ops, raw.to_vec(), true)?
        }
        0x1710 => {
            let ops = vec![make_named_op(module, "ps")?, make_gpr_op(module, ri)?];
            make_insn(module, opcode, "mov", ops, raw.to_vec(), true)?
        }
        0x1780 if ri < 6 => {
            let ops = vec![make_ded_op(module, ri)?, make_stack_mem(module, 15, 3)?];
            make_insn(module, opcode, "st", ops, raw.to_vec(), true)?
        }
        0x1790 if ri == 0 => {
            let ops = vec![make_named_op(module, "ps")?, make_stack_mem(module, 15, 3)?];
            make_insn(module, opcode, "st", ops, raw.to_vec(), true)?
        }
        _ => return Ok(None),
    };
    Ok(Some(insn))
}

fn decode_dmov(module: &mut AsmModule, word: u16, raw: &[u8]) -> Result<Option<Instruction>> {
    let hi = word >> 8;
    let d = i128::from(word & 0xFF);
    let opcode = u32::from(word);
    let (name, ops) = match hi {
        0x08..=0x0A => {
            let w = hi - 0x08;
            let s = 2 - w;
            (
                dmov_name(w),
                vec![make_dir_mem(d << s), make_gpr_op(module, 13)?],
            )
        }
        0x0B => (
            "dmov",
            vec![make_dir_mem(d << 2), make_stack_mem(module, 15, 3)?],
        ),
        0x0C..=0x0E => {
            let w = hi - 0x0C;
            let s = 2 - w;
            (
                dmov_name(w),
                vec![make_dir_mem(d << s), make_stack_mem(module, 13, 2)?],
            )
        }
        0x18..=0x1A => {
            let w = hi - 0x18;
            let s = 2 - w;
            (
                dmov_name(w),
                vec![make_gpr_op(module, 13)?, make_dir_mem(d << s)],
            )
        }
        0x1B => (
            "dmov",
            vec![make_stack_mem(module, 15, 2)?, make_dir_mem(d << 2)],
        ),
        _ => {
            let w = hi - 0x1C;
            let s = 2 - w;
            (
                dmov_name(w),
                vec![make_stack_mem(module, 13, 2)?, make_dir_mem(d << s)],
            )
        }
    };
    let insn = make_insn(module, opcode, name, ops, raw.to_vec(), true)?;
    Ok(Some(insn))
}

fn decode_alu_and_misc(module: &mut AsmModule, word: u16, raw: Vec<u8>) -> Result<Instruction> {
    let opcode = u32::from(word);
    let hi = word & 0xFF00;
    let rj = (word >> 4) & 0xF;
    let ri = word & 0xF;

    for &(name, code) in FIXED_OPS {
        if word == code {
            return make_insn(module, opcode, name, Vec::new(), raw, true);
        }
    }
    for &(name, base) in ONE_REG_OPS {
        if (word & 0xFFF0) == base {
            let ops = vec![make_gpr_op(module, ri)?];
            return make_insn(module, opcode, name, ops, raw, true);
        }
    }
    if matches!(word & 0xFFF0, 0x9700 | 0x9F00 | 0x9710 | 0x9F10) {
        let name = match word & 0xFFF0 {
            0x9700 => "jmp",
            0x9F00 => "jmp:d",
            0x9710 => "call",
            _ => "call:d",
        };
        let ops = vec![make_ind_mem(module, ri)?];
        return make_insn(module, opcode, name, ops, raw, true);
    }
    for &(name, base) in U8_IMM_OPS {
        if hi == base {
            let ops = vec![Operand::Immediate(Expr::Integer(i128::from(word & 0xFF)))];
            return make_insn(module, opcode, name, ops, raw, true);
        }
    }
    if hi == 0x0F00 {
        let ops = vec![Operand::Immediate(Expr::Integer(
            i128::from(word & 0xFF) << 2,
        ))];
        return make_insn(module, opcode, "enter", ops, raw, true);
    }
    if hi == 0xA300 {
        let s8 = i128::from(((word & 0xFF) as u8).cast_signed());
        let ops = vec![Operand::Immediate(Expr::Integer(s8 << 2))];
        return make_insn(module, opcode, "addsp", ops, raw, true);
    }
    if hi == 0x8B00 {
        let ops = vec![make_gpr_op(module, rj)?, make_gpr_op(module, ri)?];
        return make_insn(module, opcode, "mov", ops, raw, true);
    }
    if hi == 0xB700 && rj < 6 {
        let ops = vec![make_ded_op(module, rj)?, make_gpr_op(module, ri)?];
        return make_insn(module, opcode, "mov", ops, raw, true);
    }
    if hi == 0xB300 && rj < 6 {
        let ops = vec![make_gpr_op(module, ri)?, make_ded_op(module, rj)?];
        return make_insn(module, opcode, "mov", ops, raw, true);
    }
    if hi == 0x8A00 {
        let ops = vec![make_ind_mem(module, rj)?, make_gpr_op(module, ri)?];
        return make_insn(module, opcode, "xchb", ops, raw, true);
    }
    if hi == 0xBC00 {
        let ops = vec![
            make_stack_mem(module, ri, 2)?,
            Operand::Immediate(Expr::Integer(i128::from(rj))),
        ];
        return make_insn(module, opcode, "ldres", ops, raw, true);
    }
    if hi == 0xBD00 {
        let ops = vec![
            Operand::Immediate(Expr::Integer(i128::from(rj))),
            make_stack_mem(module, ri, 2)?,
        ];
        return make_insn(module, opcode, "stres", ops, raw, true);
    }
    decode_alu_tables(module, word, raw)
}

fn decode_alu_tables(module: &mut AsmModule, word: u16, raw: Vec<u8>) -> Result<Instruction> {
    let opcode = u32::from(word);
    let hi = word & 0xFF00;
    let rj = (word >> 4) & 0xF;
    let ri = word & 0xF;

    for &(name, base) in RR_OPS {
        if hi == base {
            let ops = vec![make_gpr_op(module, rj)?, make_gpr_op(module, ri)?];
            return make_insn(module, opcode, name, ops, raw, true);
        }
    }
    for &(name, base) in U4_REG_OPS {
        if hi == base {
            let ops = vec![
                Operand::Immediate(Expr::Integer(i128::from(rj))),
                make_gpr_op(module, ri)?,
            ];
            return make_insn(module, opcode, name, ops, raw, true);
        }
    }
    for &(name, base) in M4_REG_OPS {
        if hi == base {
            let m4 = i128::from(rj) - 16;
            let ops = vec![
                Operand::Immediate(Expr::Integer(m4)),
                make_gpr_op(module, ri)?,
            ];
            return make_insn(module, opcode, name, ops, raw, true);
        }
    }
    for &(name, base) in REG_MEM_OPS {
        if hi == base {
            let ops = vec![make_gpr_op(module, rj)?, make_ind_mem(module, ri)?];
            return make_insn(module, opcode, name, ops, raw, true);
        }
    }
    for &(name, base) in U4_MEM_OPS {
        if hi == base {
            let ops = vec![
                Operand::Immediate(Expr::Integer(i128::from(rj))),
                make_ind_mem(module, ri)?,
            ];
            return make_insn(module, opcode, name, ops, raw, true);
        }
    }

    let ops = vec![Operand::Immediate(Expr::Integer(i128::from(word)))];
    make_insn(module, opcode, "insn16", ops, raw, false)
}

fn pair_be(hw0: u16, hw1: u16) -> Vec<u8> {
    let a = hw0.to_be_bytes();
    let b = hw1.to_be_bytes();
    vec![a[0], a[1], b[0], b[1]]
}

fn parse_gpr(name: &str) -> Result<u16> {
    if name.eq_ignore_ascii_case("ac") {
        return Ok(13);
    }
    if name.eq_ignore_ascii_case("fp") {
        return Ok(14);
    }
    if name.eq_ignore_ascii_case("sp") {
        return Ok(15);
    }
    let digits = name
        .strip_prefix('r')
        .or_else(|| name.strip_prefix('R'))
        .ok_or(Error::Unsupported("fr30 gpr"))?;
    let idx: u16 = digits.parse().map_err(|_| Error::Unsupported("fr30 gpr"))?;
    if idx < 16 {
        Ok(idx)
    } else {
        Err(Error::ValueOutOfRange("fr30 gpr"))
    }
}

fn parse_cr(name: &str) -> Result<u16> {
    let lower = name.to_ascii_lowercase();
    let digits = lower
        .strip_prefix("cr")
        .ok_or(Error::Unsupported("fr30 cr"))?;
    let idx: u16 = digits.parse().map_err(|_| Error::Unsupported("fr30 cr"))?;
    if idx < 16 {
        Ok(idx)
    } else {
        Err(Error::ValueOutOfRange("fr30 cr"))
    }
}

fn parse_ded(name: &str) -> Option<u16> {
    for (idx, &ded) in DED_NAMES.iter().enumerate() {
        if name.eq_ignore_ascii_case(ded) {
            #[expect(clippy::cast_possible_truncation, reason = "DED_NAMES has 6 entries")]
            return Some(idx as u16);
        }
    }
    None
}

fn gpr_op(module: &AsmModule, op: &Operand) -> Result<u16> {
    let Operand::Register(reg) = op else {
        return Err(Error::Unsupported("fr30 expected gpr"));
    };
    parse_gpr(module.resolve(reg.name)?)
}

fn cr_op(module: &AsmModule, op: &Operand) -> Result<u16> {
    let Operand::Register(reg) = op else {
        return Err(Error::Unsupported("fr30 expected cr"));
    };
    parse_cr(module.resolve(reg.name)?)
}

fn indirect_reg_only(module: &AsmModule, mem: &MemoryOperand) -> Result<u16> {
    if mem.scale != 1 || mem.index.is_some() || mem.displacement.is_some() {
        return Err(Error::Unsupported("fr30 expected @reg"));
    }
    let base = mem.base.as_ref().ok_or(Error::Unsupported("fr30 @reg"))?;
    parse_gpr(module.resolve(base.name)?)
}

fn postinc_reg(module: &AsmModule, mem: &MemoryOperand) -> Result<u16> {
    if mem.scale != 2 || mem.index.is_some() || mem.displacement.is_some() {
        return Err(Error::Unsupported("fr30 expected @reg+"));
    }
    let base = mem.base.as_ref().ok_or(Error::Unsupported("fr30 @reg+"))?;
    parse_gpr(module.resolve(base.name)?)
}

fn dmov_mem_reg<'a>(module: &'a AsmModule, mem: &MemoryOperand) -> Result<&'a str> {
    if mem.index.is_some() || mem.displacement.is_some() {
        return Err(Error::Unsupported("fr30 dmov memory mode"));
    }
    let base = mem
        .base
        .as_ref()
        .ok_or(Error::Unsupported("fr30 dmov base"))?;
    module.resolve(base.name)
}

fn single_imm(ops: &[Operand]) -> Result<i128> {
    let [op] = ops else {
        return Err(Error::Malformed("fr30 operand count"));
    };
    imm_val(op)
}

fn imm_val(op: &Operand) -> Result<i128> {
    match op {
        Operand::Immediate(Expr::Integer(v)) | Operand::Expression(Expr::Integer(v)) => Ok(*v),
        _ => Err(Error::Unsupported("fr30 expected integer immediate")),
    }
}

fn u16_range(value: i128, min: u16, max: u16, what: &'static str) -> Result<u16> {
    if value < i128::from(min) || value > i128::from(max) {
        return Err(Error::ValueOutOfRange(what));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "checked within u16 bounds"
    )]
    Ok(value as u16)
}

fn make_gpr(module: &mut AsmModule, idx: u16) -> Result<Register> {
    let name = *REG_NAMES
        .get(usize::from(idx))
        .ok_or(Error::ValueOutOfRange("fr30 gpr"))?;
    Ok(Register {
        name: module.intern(name)?,
        class: None,
        index: Some(idx),
    })
}

fn make_gpr_op(module: &mut AsmModule, idx: u16) -> Result<Operand> {
    Ok(Operand::Register(make_gpr(module, idx)?))
}

fn make_cr_op(module: &mut AsmModule, idx: u16) -> Result<Operand> {
    let name = *CR_NAMES
        .get(usize::from(idx))
        .ok_or(Error::ValueOutOfRange("fr30 cr"))?;
    Ok(Operand::Register(Register {
        name: module.intern(name)?,
        class: None,
        index: Some(idx),
    }))
}

fn make_ded_op(module: &mut AsmModule, idx: u16) -> Result<Operand> {
    let name = *DED_NAMES
        .get(usize::from(idx))
        .ok_or(Error::ValueOutOfRange("fr30 ded"))?;
    Ok(Operand::Register(Register {
        name: module.intern(name)?,
        class: None,
        index: Some(idx),
    }))
}

fn make_named_op(module: &mut AsmModule, name: &str) -> Result<Operand> {
    Ok(Operand::Register(Register {
        name: module.intern(name)?,
        class: None,
        index: None,
    }))
}

fn make_ind_mem(module: &mut AsmModule, reg: u16) -> Result<Operand> {
    Ok(Operand::Memory(MemoryOperand {
        base: Some(make_gpr(module, reg)?),
        index: None,
        scale: 1,
        displacement: None,
    }))
}

fn make_stack_mem(module: &mut AsmModule, reg: u16, scale: u8) -> Result<Operand> {
    Ok(Operand::Memory(MemoryOperand {
        base: Some(make_gpr(module, reg)?),
        index: None,
        scale,
        displacement: None,
    }))
}

const fn make_dir_mem(addr: i128) -> Operand {
    Operand::Memory(MemoryOperand {
        base: None,
        index: None,
        scale: 1,
        displacement: Some(Expr::Integer(addr)),
    })
}

fn make_insn(
    module: &mut AsmModule,
    opcode: u32,
    mnemonic: &str,
    operands: Vec<Operand>,
    raw: Vec<u8>,
    canonical: bool,
) -> Result<Instruction> {
    let mnemonic = module.intern(mnemonic)?;
    let mut insn = Instruction::new(opcode, mnemonic);
    insn.operands = operands;
    insn.encoding = Some(InstructionEncoding {
        bytes: raw,
        canonical,
    });
    Ok(insn)
}
