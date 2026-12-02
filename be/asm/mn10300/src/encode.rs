//! Structured MN10300 / AM30 / AM33 / `AM33_2` instruction encoder.

use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{AsmModule, Error, Instruction, Operand, Result};

use crate::regs::{
    Hint, MemKind, Reg, fits_i32, fits_s4, fits_s8, fits_s16, fits_s24, fits_u4, fits_u8, fits_u16,
    fits_u24, fits_u32, imm_val, parse_mem, reg_val,
};
use crate::tables::{
    CC_EXT, CC_SHORT, FPU_BIN_OPS, FPU_CC, FPU_FMA_OPS, FPU_UNARY_OPS, ImmKind, MultiReg,
    PairOpInfo, find_am33_op, find_pair_op,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoadStoreWidth {
    Word,
    Byte,
    Half,
}

pub fn encode(module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
    let mnemonic = module.resolve(instruction.mnemonic)?;
    let hint = Hint::from_opcode(instruction.opcode)?;
    let ops = instruction.operands.as_slice();

    // Raw preservation fallback (`insn8` and aliases).
    if matches!(mnemonic, "insn8" | "insn" | ".byte" | ".inst") {
        let [op] = ops else {
            return Err(Error::Malformed("operand count"));
        };
        let b = fits_u8(imm_val(op)?).ok_or(Error::ValueOutOfRange("insn8"))?;
        return Ok(vec![b]);
    }

    // Paired `0xF7` dual-issue instructions (`op1_op2`, `l<cc>_mov`, `mov_l<cc>`).
    if let Some((lhs, rhs)) = mnemonic.split_once('_') {
        return encode_paired(module, lhs, rhs, ops);
    }

    // Zero-operand fixed instructions and loops.
    if let Some(bytes) = try_encode_zero_op(mnemonic, ops)? {
        return Ok(bytes);
    }

    // Branches (`b<cc>`, `bvc..bns`, `fb<cc>`).
    if let Some(bytes) = try_encode_branch(mnemonic, ops)? {
        return Ok(bytes);
    }

    // AM30 DSP/UDF instructions.
    if let Some(bytes) = try_encode_am30_udf(module, mnemonic, ops, hint)? {
        return Ok(bytes);
    }

    // AM33_2 FPU instructions.
    if let Some(bytes) = try_encode_fpu(module, mnemonic, ops, hint)? {
        return Ok(bytes);
    }

    match mnemonic {
        "syscall" => encode_syscall(ops),
        "jmp" => encode_jmp(module, ops, hint),
        "calls" => encode_calls(module, ops, hint),
        "call" => encode_call(ops, hint),
        "ret" => encode_ret(0xDF, ops),
        "retf" => encode_ret(0xDE, ops),
        "movm" => encode_movm(module, ops),
        "dcpf" => encode_dcpf(module, ops, hint),
        "bset" => encode_bit_op(module, 0, ops, hint),
        "bclr" => encode_bit_op(module, 1, ops, hint),
        "btst" => encode_btst(module, ops, hint),
        "mov" => encode_mov(module, ops, hint),
        "movbu" => encode_load_store_only(module, LoadStoreWidth::Byte, ops, hint),
        "movhu" => encode_load_store_only(module, LoadStoreWidth::Half, ops, hint),
        "mcst9" => encode_f6_unary_d(module, 0x30, ops),
        "mcst48" => encode_f6_unary_d(module, 0x60, ops),
        "getchx" => encode_f6_unary_d(module, 0xC0, ops),
        "getclx" => encode_f6_unary_d(module, 0xD0, ops),
        "sat24" => encode_sat24(module, ops, hint),
        _ => encode_alu_or_mac(module, mnemonic, ops, hint),
    }
}

fn try_encode_zero_op(mnemonic: &str, ops: &[Operand]) -> Result<Option<Vec<u8>>> {
    let fixed: Option<&[u8]> = match mnemonic {
        "nop" => Some(&[0xCB]),
        "setlb" => Some(&[0xDB]),
        "break" => Some(&[0xFF]),
        "rets" => Some(&[0xF0, 0xFC]),
        "rti" => Some(&[0xF0, 0xFD]),
        "trap" => Some(&[0xF0, 0xFE]),
        "rtm" => Some(&[0xF0, 0xFF]),
        _ => None,
    };
    if let Some(bytes) = fixed {
        if !ops.is_empty() {
            return Err(Error::Malformed("operand count"));
        }
        return Ok(Some(bytes.to_vec()));
    }
    if let Some(cc) = mnemonic.strip_prefix("fl")
        && let Some(idx) = find_index(&FPU_CC, cc)
    {
        if !ops.is_empty() {
            return Err(Error::Malformed("operand count"));
        }
        return Ok(Some(vec![0xF0, 0xD0 + idx]));
    }
    if let Some(cc) = mnemonic.strip_prefix('l')
        && let Some(idx) = find_index(&CC_SHORT, cc)
    {
        if !ops.is_empty() {
            return Err(Error::Malformed("operand count"));
        }
        return Ok(Some(vec![0xD0 + idx]));
    }
    Ok(None)
}

fn try_encode_branch(mnemonic: &str, ops: &[Operand]) -> Result<Option<Vec<u8>>> {
    if let Some(cc) = mnemonic.strip_prefix("fb")
        && let Some(idx) = find_index(&FPU_CC, cc)
    {
        let [op] = ops else {
            return Err(Error::Malformed("operand count"));
        };
        let rel = fits_s8(imm_val(op)?).ok_or(Error::ValueOutOfRange("rel8"))?;
        return Ok(Some(vec![0xF8, 0xD0 + idx, rel]));
    }
    if let Some(idx) = find_index(&CC_EXT, mnemonic) {
        let [op] = ops else {
            return Err(Error::Malformed("operand count"));
        };
        let rel = fits_s8(imm_val(op)?).ok_or(Error::ValueOutOfRange("rel8"))?;
        return Ok(Some(vec![0xF8, 0xE8 + idx, rel]));
    }
    if let Some(cc) = mnemonic.strip_prefix('b')
        && let Some(idx) = find_index(&CC_SHORT, cc)
    {
        let [op] = ops else {
            return Err(Error::Malformed("operand count"));
        };
        let rel = fits_s8(imm_val(op)?).ok_or(Error::ValueOutOfRange("rel8"))?;
        return Ok(Some(vec![0xC0 + idx, rel]));
    }
    Ok(None)
}

fn encode_syscall(ops: &[Operand]) -> Result<Vec<u8>> {
    match ops {
        [] => Ok(vec![0xF0, 0xC0]),
        [op] => {
            let u4 = fits_u4(imm_val(op)?).ok_or(Error::ValueOutOfRange("syscall u4"))?;
            Ok(vec![0xF0, 0xE0 | u4])
        }
        _ => Err(Error::Malformed("operand count")),
    }
}

fn encode_jmp(module: &AsmModule, ops: &[Operand], hint: Hint) -> Result<Vec<u8>> {
    let [op] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    if let Operand::Memory(mem) = op {
        if let MemKind::Indirect(reg) = parse_mem(module, mem)?
            && let Some(an) = reg.a_idx()
            && hint.allows(Hint::PrefixF0)
        {
            return Ok(vec![0xF0, 0xF4 | an]);
        }
        return Err(Error::Unsupported("jmp memory form"));
    }
    let rel = imm_val(op)?;
    if hint.allows(Hint::Wide16)
        && let Some([lo, hi]) = fits_s16(rel)
    {
        return Ok(vec![0xCC, lo, hi]);
    }
    if hint.allows(Hint::Wide32)
        && let Some([b0, b1, b2, b3]) = fits_i32(rel)
    {
        return Ok(vec![0xDC, b0, b1, b2, b3]);
    }
    Err(Error::ValueOutOfRange("jmp displacement"))
}

fn encode_calls(module: &AsmModule, ops: &[Operand], hint: Hint) -> Result<Vec<u8>> {
    let [op] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    if let Operand::Memory(mem) = op {
        if let MemKind::Indirect(reg) = parse_mem(module, mem)?
            && let Some(an) = reg.a_idx()
            && hint.allows(Hint::PrefixF0)
        {
            return Ok(vec![0xF0, 0xF0 | an]);
        }
        return Err(Error::Unsupported("calls memory form"));
    }
    let rel = imm_val(op)?;
    if hint.allows(Hint::PrefixFA)
        && let Some([lo, hi]) = fits_s16(rel)
    {
        return Ok(vec![0xFA, 0xFF, lo, hi]);
    }
    if hint.allows(Hint::PrefixFC)
        && let Some([b0, b1, b2, b3]) = fits_i32(rel)
    {
        return Ok(vec![0xFC, 0xFF, b0, b1, b2, b3]);
    }
    Err(Error::ValueOutOfRange("calls displacement"))
}

fn encode_call(ops: &[Operand], hint: Hint) -> Result<Vec<u8>> {
    let [target, regs, adj] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let rel = imm_val(target)?;
    let mask = fits_u8(imm_val(regs)?).ok_or(Error::ValueOutOfRange("reglist"))?;
    let stack = fits_u8(imm_val(adj)?).ok_or(Error::ValueOutOfRange("stack adjust"))?;
    if hint.allows(Hint::Wide16)
        && let Some([lo, hi]) = fits_s16(rel)
    {
        return Ok(vec![0xCD, lo, hi, mask, stack]);
    }
    if hint.allows(Hint::Wide32)
        && let Some([b0, b1, b2, b3]) = fits_i32(rel)
    {
        return Ok(vec![0xDD, b0, b1, b2, b3, mask, stack]);
    }
    Err(Error::ValueOutOfRange("call displacement"))
}

fn encode_ret(opcode: u8, ops: &[Operand]) -> Result<Vec<u8>> {
    let [regs, adj] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let mask = fits_u8(imm_val(regs)?).ok_or(Error::ValueOutOfRange("reglist"))?;
    let stack = fits_u8(imm_val(adj)?).ok_or(Error::ValueOutOfRange("stack adjust"))?;
    Ok(vec![opcode, mask, stack])
}

fn encode_movm(module: &AsmModule, ops: &[Operand]) -> Result<Vec<u8>> {
    let [src, dst] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    match (src, dst) {
        (Operand::Memory(mem), regs) => {
            let mask = fits_u8(imm_val(regs)?).ok_or(Error::ValueOutOfRange("reglist"))?;
            match parse_mem(module, mem)? {
                MemKind::Indirect(Reg::Sp) => Ok(vec![0xCE, mask]),
                MemKind::Indirect(Reg::Usp) => Ok(vec![0xF8, 0xCE, mask]),
                _ => Err(Error::Unsupported("movm memory form")),
            }
        }
        (regs, Operand::Memory(mem)) => {
            let mask = fits_u8(imm_val(regs)?).ok_or(Error::ValueOutOfRange("reglist"))?;
            match parse_mem(module, mem)? {
                MemKind::Indirect(Reg::Sp) => Ok(vec![0xCF, mask]),
                MemKind::Indirect(Reg::Usp) => Ok(vec![0xF8, 0xCF, mask]),
                _ => Err(Error::Unsupported("movm memory form")),
            }
        }
        _ => Err(Error::Unsupported("movm operands")),
    }
}

fn encode_dcpf(module: &AsmModule, ops: &[Operand], hint: Hint) -> Result<Vec<u8>> {
    let [Operand::Memory(mem)] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    match parse_mem(module, mem)? {
        MemKind::Indirect(Reg::Sp) => Ok(vec![0xF9, 0xA7, 0x00]),
        MemKind::Indirect(r) => {
            let rm = r.gpr_idx().ok_or(Error::Unsupported("dcpf base"))?;
            Ok(vec![0xF9, 0xA6, rm << 4])
        }
        MemKind::Indexed { index, base } => {
            let ri = index.gpr_idx().ok_or(Error::Unsupported("dcpf index"))?;
            let rm = base.gpr_idx().ok_or(Error::Unsupported("dcpf base"))?;
            Ok(vec![0xFB, 0xA6, (ri << 4) | rm, 0x00])
        }
        MemKind::Disp(base, disp) => {
            let rm = base.gpr_idx().ok_or(Error::Unsupported("dcpf base"))?;
            if hint.allows(Hint::PrefixFB)
                && let Some(d8) = fits_s8(disp)
            {
                return Ok(vec![0xFB, 0xA7, rm << 4, d8]);
            }
            if hint.allows(Hint::PrefixFD)
                && let Some([b0, b1, b2]) = fits_s24(disp)
            {
                return Ok(vec![0xFD, 0xA7, rm << 4, b0, b1, b2]);
            }
            if hint.allows(Hint::PrefixFE)
                && let Some([b0, b1, b2, b3]) = fits_i32(disp)
            {
                return Ok(vec![0xFE, 0x46, rm << 4, b0, b1, b2, b3]);
            }
            Err(Error::ValueOutOfRange("dcpf displacement"))
        }
        _ => Err(Error::Unsupported("dcpf addressing mode")),
    }
}

fn encode_bit_op(module: &AsmModule, kind: u8, ops: &[Operand], hint: Hint) -> Result<Vec<u8>> {
    let [src, dst] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let Operand::Memory(mem) = dst else {
        return Err(Error::Unsupported("bit op destination"));
    };
    let mk = parse_mem(module, mem)?;
    if kind < 2
        && let Operand::Register(r) = src
    {
        let dn = crate::regs::parse_reg(module, r)?
            .d_idx()
            .ok_or(Error::Unsupported("bit op register"))?;
        if let MemKind::Indirect(base) = mk
            && let Some(am) = base.a_idx()
        {
            let base_op = if kind == 0 { 0x80 } else { 0x90 };
            return Ok(vec![0xF0, base_op | (dn << 2) | am]);
        }
        return Err(Error::Unsupported("bit op memory form"));
    }
    let mask = fits_u8(imm_val(src)?).ok_or(Error::ValueOutOfRange("bit mask"))?;
    match mk {
        MemKind::Disp(base, disp) => {
            let an = base.a_idx().ok_or(Error::Unsupported("bit op base"))?;
            #[expect(
                clippy::cast_sign_loss,
                reason = "MN10300 truncates bit-op displacement to low 8 bits"
            )]
            let d8 = (disp & 0xFF) as u8;
            Ok(vec![0xFA, (0xF0 + (kind << 2)) | an, d8, mask])
        }
        MemKind::Indirect(base) => {
            let an = base.a_idx().ok_or(Error::Unsupported("bit op base"))?;
            Ok(vec![0xFA, (0xF0 + (kind << 2)) | an, 0x00, mask])
        }
        MemKind::Abs(addr) => {
            if hint.allows(Hint::Wide16)
                && let Some([lo, hi]) = fits_u16(addr)
            {
                return Ok(vec![0xFE, 0x80 + kind, lo, hi, mask]);
            }
            if hint.allows(Hint::Wide32)
                && let Some([b0, b1, b2, b3]) = fits_u32(addr)
            {
                return Ok(vec![0xFE, kind, b0, b1, b2, b3, mask]);
            }
            Err(Error::ValueOutOfRange("bit op address"))
        }
        _ => Err(Error::Unsupported("bit op addressing mode")),
    }
}

fn encode_btst(module: &AsmModule, ops: &[Operand], hint: Hint) -> Result<Vec<u8>> {
    let [src, dst] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    if matches!(dst, Operand::Memory(_)) {
        return encode_bit_op(module, 2, ops, hint);
    }
    let imm = imm_val(src)?;
    let reg = reg_val(module, dst)?;
    if let Some(dn) = reg.d_idx() {
        if hint.allows(Hint::PrefixF8)
            && let Some(u8v) = fits_u8(imm)
        {
            return Ok(vec![0xF8, 0xEC | dn, u8v]);
        }
        if hint.allows(Hint::PrefixFA)
            && let Some([lo, hi]) = fits_u16(imm)
        {
            return Ok(vec![0xFA, 0xEC | dn, lo, hi]);
        }
        if hint.allows(Hint::PrefixFC)
            && let Some([b0, b1, b2, b3]) = fits_i32(imm)
        {
            return Ok(vec![0xFC, 0xEC | dn, b0, b1, b2, b3]);
        }
    }
    let rn = reg.gpr_idx().ok_or(Error::Unsupported("btst target"))?;
    encode_am33_imm(0xE9, rn, imm, ImmKind::Unsigned8_24_32, hint)
}

fn encode_mov(module: &AsmModule, ops: &[Operand], hint: Hint) -> Result<Vec<u8>> {
    let [src, dst] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    match (src, dst) {
        (Operand::Memory(mem), Operand::Register(r)) => {
            let mk = parse_mem(module, mem)?;
            let reg = crate::regs::parse_reg(module, r)?;
            encode_load(LoadStoreWidth::Word, mk, reg, hint)
        }
        (Operand::Register(r), Operand::Memory(mem)) => {
            let reg = crate::regs::parse_reg(module, r)?;
            let mk = parse_mem(module, mem)?;
            encode_store(LoadStoreWidth::Word, reg, mk, hint)
        }
        (Operand::Register(sr), Operand::Register(dr)) => {
            let s = crate::regs::parse_reg(module, sr)?;
            let d = crate::regs::parse_reg(module, dr)?;
            encode_mov_reg_reg(s, d, hint)
        }
        (_, Operand::Register(dr)) => {
            let imm = imm_val(src)?;
            let d = crate::regs::parse_reg(module, dr)?;
            encode_mov_imm_reg(imm, d, hint)
        }
        _ => Err(Error::Unsupported("mov operands")),
    }
}

fn encode_mov_reg_reg(src: Reg, dst: Reg, hint: Hint) -> Result<Vec<u8>> {
    if let Some(bytes) = try_encode_special_mov_reg_reg(src, dst, hint) {
        return Ok(bytes);
    }

    // Classic AM30 GPR moves.
    if let (Some(dn), Some(dm)) = (src.d_idx(), dst.d_idx())
        && dn != dm
        && hint.allows(Hint::Base)
    {
        return Ok(vec![0x80 | (dn << 2) | dm]);
    }
    if let (Some(an), Some(am)) = (src.a_idx(), dst.a_idx())
        && an != am
        && hint.allows(Hint::Base)
    {
        return Ok(vec![0x90 | (an << 2) | am]);
    }
    if let (Some(an), Some(dm)) = (src.a_idx(), dst.d_idx())
        && hint.allows(Hint::PrefixF1)
    {
        return Ok(vec![0xF1, 0xD0 | (an << 2) | dm]);
    }
    if let (Some(dn), Some(am)) = (src.d_idx(), dst.a_idx())
        && hint.allows(Hint::PrefixF1)
    {
        return Ok(vec![0xF1, 0xE0 | (dn << 2) | am]);
    }

    // AM33 short `0xF5` moves between `eR` and `aR`/`dR`.
    if hint.allows(Hint::PrefixF5) {
        if let (Some(an), Some(em)) = (src.a_idx(), dst.e_idx()) {
            return Ok(vec![0xF5, (an << 4) | em]);
        }
        if let (Some(dn), Some(em)) = (src.d_idx(), dst.e_idx()) {
            return Ok(vec![0xF5, 0x40 | (dn << 4) | em]);
        }
        if let (Some(en), Some(am)) = (src.e_idx(), dst.a_idx()) {
            return Ok(vec![0xF5, 0x80 | (en << 2) | am]);
        }
        if let (Some(en), Some(dm)) = (src.e_idx(), dst.d_idx()) {
            return Ok(vec![0xF5, 0xC0 | (en << 2) | dm]);
        }
    }

    // AM33 unified `0xF9 0x08 (rm<<4)|rn`.
    if let (Some(rm), Some(rn)) = (src.gpr_idx(), dst.gpr_idx())
        && hint.allows(Hint::PrefixF9)
    {
        return Ok(vec![0xF9, 0x08, (rm << 4) | rn]);
    }
    Err(Error::Unsupported("mov register form"))
}

fn try_encode_special_mov_reg_reg(src: Reg, dst: Reg, hint: Hint) -> Option<Vec<u8>> {
    // Special stack & PC moves (`usp`, `ssp`, `msp`, `pc` with `a0`..`a3`, prefix `0xF0`).
    if let Some(an) = dst.a_idx()
        && hint.allows(Hint::PrefixF0)
    {
        match src {
            Reg::Usp => return Some(vec![0xF0, 0x20 | an]),
            Reg::Ssp => return Some(vec![0xF0, 0x24 | an]),
            Reg::Msp => return Some(vec![0xF0, 0x28 | an]),
            Reg::Pc => return Some(vec![0xF0, 0x2C | an]),
            _ => {}
        }
    }
    if let Some(an) = src.a_idx()
        && hint.allows(Hint::PrefixF0)
    {
        match dst {
            Reg::Usp => return Some(vec![0xF0, 0x30 | (an << 2)]),
            Reg::Ssp => return Some(vec![0xF0, 0x31 | (an << 2)]),
            Reg::Msp => return Some(vec![0xF0, 0x32 | (an << 2)]),
            _ => {}
        }
    }

    // Classic AM30 special-register moves.
    if src == Reg::Sp
        && let Some(an) = dst.a_idx()
        && hint.allows(Hint::Base)
    {
        return Some(vec![0x3C | an]);
    }
    if dst == Reg::Sp
        && let Some(an) = src.a_idx()
        && hint.allows(Hint::PrefixF2)
    {
        return Some(vec![0xF2, 0xF0 | (an << 2)]);
    }
    if let Some(dn) = dst.d_idx() {
        match src {
            Reg::Mdr => return Some(vec![0xF2, 0xE0 | dn]),
            Reg::Psw => return Some(vec![0xF2, 0xE4 | dn]),
            Reg::Epsw => return Some(vec![0xF2, 0xEC | dn]),
            _ => {}
        }
    }
    if let Some(dn) = src.d_idx() {
        match dst {
            Reg::Epsw => return Some(vec![0xF2, 0xF1 | (dn << 2)]),
            Reg::Mdr => return Some(vec![0xF2, 0xF2 | (dn << 2)]),
            Reg::Psw => return Some(vec![0xF2, 0xF3 | (dn << 2)]),
            _ => {}
        }
    }

    // AM33 `xr <-> rn` moves (`0xF9 0xE8` / `0xF8`).
    if let (Some(xr), Some(rn)) = (src.xr_idx(), dst.gpr_idx())
        && hint.allows(Hint::PrefixF9)
    {
        return Some(vec![0xF9, 0xE8, (xr << 4) | rn]);
    }
    if let (Some(rn), Some(xr)) = (src.gpr_idx(), dst.xr_idx())
        && hint.allows(Hint::PrefixF9)
    {
        return Some(vec![0xF9, 0xF8, (rn << 4) | xr]);
    }
    None
}

fn encode_mov_imm_reg(imm: i128, dst: Reg, hint: Hint) -> Result<Vec<u8>> {
    if let Some(dn) = dst.d_idx() {
        if hint.allows(Hint::Base)
            && let Some(s8) = fits_s8(imm)
        {
            return Ok(vec![0x80 | (dn << 2) | dn, s8]);
        }
        if hint.allows(Hint::Wide16)
            && let Some([lo, hi]) = fits_s16(imm)
        {
            return Ok(vec![0x2C | dn, lo, hi]);
        }
        if hint.allows(Hint::PrefixFC)
            && let Some([b0, b1, b2, b3]) = fits_i32(imm)
        {
            return Ok(vec![0xFC, 0xCC | dn, b0, b1, b2, b3]);
        }
    }
    if let Some(an) = dst.a_idx() {
        if hint.allows(Hint::Base)
            && let Some(u8v) = fits_u8(imm)
        {
            return Ok(vec![0x90 | (an << 2) | an, u8v]);
        }
        if hint.allows(Hint::Wide16)
            && let Some([lo, hi]) = fits_u16(imm)
        {
            return Ok(vec![0x24 | an, lo, hi]);
        }
        if hint.allows(Hint::PrefixFC)
            && let Some([b0, b1, b2, b3]) = fits_i32(imm)
        {
            return Ok(vec![0xFC, 0xDC | an, b0, b1, b2, b3]);
        }
    }
    if let Some(xr) = dst.xr_idx() {
        return encode_am33_imm(0xF8, xr, imm, ImmKind::Unsigned8_24_32, hint);
    }
    let rn = dst.gpr_idx().ok_or(Error::Unsupported("mov imm target"))?;
    encode_am33_imm(0x08, rn, imm, ImmKind::Signed8_24_32, hint)
}

fn encode_load_store_only(
    module: &AsmModule,
    width: LoadStoreWidth,
    ops: &[Operand],
    hint: Hint,
) -> Result<Vec<u8>> {
    let [src, dst] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    match (src, dst) {
        (Operand::Memory(mem), Operand::Register(r)) => encode_load(
            width,
            parse_mem(module, mem)?,
            crate::regs::parse_reg(module, r)?,
            hint,
        ),
        (Operand::Register(r), Operand::Memory(mem)) => encode_store(
            width,
            crate::regs::parse_reg(module, r)?,
            parse_mem(module, mem)?,
            hint,
        ),
        _ => Err(Error::Unsupported("load/store operands")),
    }
}

fn encode_load(width: LoadStoreWidth, mk: MemKind, dst: Reg, hint: Hint) -> Result<Vec<u8>> {
    if width == LoadStoreWidth::Word && dst == Reg::Sp {
        if let MemKind::Disp(base, disp) = mk
            && let Some(an) = base.a_idx()
        {
            let d8 = fits_s8(disp).ok_or(Error::ValueOutOfRange("sp disp8"))?;
            return Ok(vec![0xF8, 0xF0 | an, d8]);
        }
        return Err(Error::Unsupported("load sp addressing mode"));
    }
    let rn = dst
        .gpr_idx()
        .ok_or(Error::Unsupported("load destination"))?;
    match mk {
        MemKind::Indirect(Reg::Sp) => Ok(encode_load_sp_indirect(width, dst, rn, hint)),
        MemKind::Disp(Reg::Sp, disp) => encode_sp_load(width, disp, dst, rn, hint),
        MemKind::Indirect(base) => encode_load_base_indirect(width, base, dst, rn, hint),
        MemKind::Disp(base, disp) => {
            if let Some(am) = base.a_idx() {
                let classic_op = match (width, dst.d_idx(), dst.a_idx()) {
                    (LoadStoreWidth::Word, Some(dn), _) => Some((dn << 2) | am),
                    (LoadStoreWidth::Word, _, Some(an)) => Some(0x20 | (an << 2) | am),
                    (LoadStoreWidth::Byte, Some(dn), _) => Some(0x40 | (dn << 2) | am),
                    (LoadStoreWidth::Half, Some(dn), _) => Some(0x60 | (dn << 2) | am),
                    _ => None,
                };
                if let Some(op) = classic_op
                    && let Some(bytes) = try_classic_disp_8_16_32(op, disp, hint)
                {
                    return Ok(bytes);
                }
            }
            let rm = base.gpr_idx().ok_or(Error::Unsupported("load base"))?;
            let op = match width {
                LoadStoreWidth::Word => 0x0A,
                LoadStoreWidth::Byte => 0x2A,
                LoadStoreWidth::Half => 0x4A,
            };
            encode_am33_disp_s(op, (rn << 4) | rm, disp, hint)
        }
        MemKind::Indexed { index, base } => {
            if let (Some(di), Some(am)) = (index.d_idx(), base.a_idx()) {
                match (width, dst.d_idx(), dst.a_idx()) {
                    (LoadStoreWidth::Word, Some(dn), _) if hint.allows(Hint::PrefixF3) => {
                        return Ok(vec![0xF3, (dn << 4) | (di << 2) | am]);
                    }
                    (LoadStoreWidth::Word, _, Some(an)) if hint.allows(Hint::PrefixF3) => {
                        return Ok(vec![0xF3, 0x80 | (an << 4) | (di << 2) | am]);
                    }
                    (LoadStoreWidth::Byte, Some(dn), _) if hint.allows(Hint::PrefixF4) => {
                        return Ok(vec![0xF4, (dn << 4) | (di << 2) | am]);
                    }
                    (LoadStoreWidth::Half, Some(dn), _) if hint.allows(Hint::PrefixF4) => {
                        return Ok(vec![0xF4, 0x80 | (dn << 4) | (di << 2) | am]);
                    }
                    _ => {}
                }
            }
            let ri = index.gpr_idx().ok_or(Error::Unsupported("load index"))?;
            let rm = base.gpr_idx().ok_or(Error::Unsupported("load base"))?;
            let op = match width {
                LoadStoreWidth::Word => 0x8E,
                LoadStoreWidth::Byte => 0xAE,
                LoadStoreWidth::Half => 0xCE,
            };
            Ok(vec![0xFB, op, (ri << 4) | rm, rn << 4])
        }
        MemKind::Abs(addr) => encode_abs_load(width, addr, dst, rn, hint),
        MemKind::PostInc { base, disp } => {
            let rm = base.gpr_idx().ok_or(Error::Unsupported("postinc base"))?;
            let op = match width {
                LoadStoreWidth::Word => 0x6A,
                LoadStoreWidth::Half => 0xEA,
                LoadStoreWidth::Byte => return Err(Error::Unsupported("movbu post-increment")),
            };
            match disp {
                None => Ok(vec![0xF9, op, (rn << 4) | rm]),
                Some(d) => encode_am33_disp_s(op, (rn << 4) | rm, d, hint),
            }
        }
    }
}

fn encode_load_sp_indirect(width: LoadStoreWidth, dst: Reg, rn: u8, hint: Hint) -> Vec<u8> {
    if let Some(dn) = dst.d_idx() {
        match width {
            LoadStoreWidth::Word if hint.allows(Hint::Base) => return vec![0x58 | dn, 0x00],
            LoadStoreWidth::Byte if hint.allows(Hint::PrefixF8) => {
                return vec![0xF8, 0xB8 | dn, 0x00];
            }
            LoadStoreWidth::Half if hint.allows(Hint::PrefixF8) => {
                return vec![0xF8, 0xBC | dn, 0x00];
            }
            _ => {}
        }
    }
    if width == LoadStoreWidth::Word
        && let Some(an) = dst.a_idx()
        && hint.allows(Hint::Base)
    {
        return vec![0x5C | an, 0x00];
    }
    let op = match width {
        LoadStoreWidth::Word => 0x8A,
        LoadStoreWidth::Byte => 0xAA,
        LoadStoreWidth::Half => 0xCA,
    };
    vec![0xF9, op, rn << 4]
}

fn encode_load_base_indirect(
    width: LoadStoreWidth,
    base: Reg,
    dst: Reg,
    rn: u8,
    hint: Hint,
) -> Result<Vec<u8>> {
    if let Some(am) = base.a_idx() {
        if let Some(dn) = dst.d_idx() {
            match width {
                LoadStoreWidth::Word if hint.allows(Hint::Base) => {
                    return Ok(vec![0x70 | (dn << 2) | am]);
                }
                LoadStoreWidth::Byte if hint.allows(Hint::PrefixF0) => {
                    return Ok(vec![0xF0, 0x40 | (dn << 2) | am]);
                }
                LoadStoreWidth::Half if hint.allows(Hint::PrefixF0) => {
                    return Ok(vec![0xF0, 0x60 | (dn << 2) | am]);
                }
                _ => {}
            }
        }
        if width == LoadStoreWidth::Word
            && let Some(an) = dst.a_idx()
            && hint.allows(Hint::PrefixF0)
        {
            return Ok(vec![0xF0, (an << 2) | am]);
        }
    }
    let rm = base.gpr_idx().ok_or(Error::Unsupported("load base"))?;
    let op = match width {
        LoadStoreWidth::Word => 0x0A,
        LoadStoreWidth::Byte => 0x2A,
        LoadStoreWidth::Half => 0x4A,
    };
    Ok(vec![0xF9, op, (rn << 4) | rm])
}

fn encode_sp_load(
    width: LoadStoreWidth,
    disp: i128,
    dst: Reg,
    rn: u8,
    hint: Hint,
) -> Result<Vec<u8>> {
    if let Some(dn) = dst.d_idx() {
        match width {
            LoadStoreWidth::Word => {
                if hint.allows(Hint::Base)
                    && let Some(u8v) = fits_u8(disp)
                {
                    return Ok(vec![0x58 | dn, u8v]);
                }
                if hint.allows(Hint::PrefixFA)
                    && let Some([lo, hi]) = fits_u16(disp)
                {
                    return Ok(vec![0xFA, 0xB4 | dn, lo, hi]);
                }
                if hint.allows(Hint::PrefixFC)
                    && let Some([b0, b1, b2, b3]) = fits_u32(disp)
                {
                    return Ok(vec![0xFC, 0xB4 | dn, b0, b1, b2, b3]);
                }
            }
            LoadStoreWidth::Byte | LoadStoreWidth::Half => {
                let op = if width == LoadStoreWidth::Byte {
                    0xB8 | dn
                } else {
                    0xBC | dn
                };
                if let Some(bytes) = try_classic_u8_u16_u32(op, disp, hint) {
                    return Ok(bytes);
                }
            }
        }
    }
    if width == LoadStoreWidth::Word
        && let Some(an) = dst.a_idx()
    {
        if hint.allows(Hint::Base)
            && let Some(u8v) = fits_u8(disp)
        {
            return Ok(vec![0x5C | an, u8v]);
        }
        if hint.allows(Hint::PrefixFA)
            && let Some([lo, hi]) = fits_u16(disp)
        {
            return Ok(vec![0xFA, 0xB0 | an, lo, hi]);
        }
        if hint.allows(Hint::PrefixFC)
            && let Some([b0, b1, b2, b3]) = fits_u32(disp)
        {
            return Ok(vec![0xFC, 0xB0 | an, b0, b1, b2, b3]);
        }
    }
    let op = match width {
        LoadStoreWidth::Word => 0x8A,
        LoadStoreWidth::Byte => 0xAA,
        LoadStoreWidth::Half => 0xCA,
    };
    encode_am33_disp_u(op, rn << 4, disp, hint)
}

fn encode_abs_load(
    width: LoadStoreWidth,
    addr: i128,
    dst: Reg,
    rn: u8,
    hint: Hint,
) -> Result<Vec<u8>> {
    let am33_op = match width {
        LoadStoreWidth::Word => 0x0E,
        LoadStoreWidth::Byte => 0x2E,
        LoadStoreWidth::Half => 0x4E,
    };
    if let Some(dn) = dst.d_idx() {
        let (base_u16, fc_op) = match width {
            LoadStoreWidth::Word => (0x30 | dn, 0xA4 | dn),
            LoadStoreWidth::Byte => (0x34 | dn, 0xA8 | dn),
            LoadStoreWidth::Half => (0x38 | dn, 0xAC | dn),
        };
        if hint.allows(Hint::Base)
            && let Some([lo, hi]) = fits_u16(addr)
        {
            return Ok(vec![base_u16, lo, hi]);
        }
        if hint.allows(Hint::PrefixFD)
            && let Some([b0, b1, b2]) = fits_u24(addr)
        {
            return Ok(vec![0xFD, am33_op, rn << 4, b0, b1, b2]);
        }
        if hint.allows(Hint::PrefixFC)
            && let Some([b0, b1, b2, b3]) = fits_u32(addr)
        {
            return Ok(vec![0xFC, fc_op, b0, b1, b2, b3]);
        }
    }
    if width == LoadStoreWidth::Word
        && let Some(an) = dst.a_idx()
    {
        if hint.allows(Hint::PrefixFA)
            && let Some([lo, hi]) = fits_u16(addr)
        {
            return Ok(vec![0xFA, 0xA0 | an, lo, hi]);
        }
        if hint.allows(Hint::PrefixFD)
            && let Some([b0, b1, b2]) = fits_u24(addr)
        {
            return Ok(vec![0xFD, am33_op, rn << 4, b0, b1, b2]);
        }
        if hint.allows(Hint::PrefixFC)
            && let Some([b0, b1, b2, b3]) = fits_u32(addr)
        {
            return Ok(vec![0xFC, 0xA0 | an, b0, b1, b2, b3]);
        }
    }
    encode_am33_abs(am33_op, rn << 4, addr, hint)
}

fn encode_store(width: LoadStoreWidth, src: Reg, mk: MemKind, hint: Hint) -> Result<Vec<u8>> {
    if width == LoadStoreWidth::Word && src == Reg::Sp {
        if let MemKind::Disp(base, disp) = mk
            && let Some(an) = base.a_idx()
        {
            let d8 = fits_s8(disp).ok_or(Error::ValueOutOfRange("sp disp8"))?;
            return Ok(vec![0xF8, 0xF4 | an, d8]);
        }
        return Err(Error::Unsupported("store sp addressing mode"));
    }
    let rn = src.gpr_idx().ok_or(Error::Unsupported("store source"))?;
    match mk {
        MemKind::Indirect(Reg::Sp) => Ok(encode_store_sp_indirect(width, src, rn, hint)),
        MemKind::Disp(Reg::Sp, disp) => encode_sp_store(width, disp, src, rn, hint),
        MemKind::Indirect(base) => encode_store_base_indirect(width, src, base, rn, hint),
        MemKind::Disp(base, disp) => {
            if let Some(am) = base.a_idx() {
                let classic_op = match (width, src.d_idx(), src.a_idx()) {
                    (LoadStoreWidth::Word, Some(dn), _) => Some(0x10 | (dn << 2) | am),
                    (LoadStoreWidth::Word, _, Some(an)) => Some(0x30 | (an << 2) | am),
                    (LoadStoreWidth::Byte, Some(dn), _) => Some(0x50 | (dn << 2) | am),
                    (LoadStoreWidth::Half, Some(dn), _) => Some(0x70 | (dn << 2) | am),
                    _ => None,
                };
                if let Some(op) = classic_op
                    && let Some(bytes) = try_classic_disp_8_16_32(op, disp, hint)
                {
                    return Ok(bytes);
                }
            }
            let rm = base.gpr_idx().ok_or(Error::Unsupported("store base"))?;
            let op = match width {
                LoadStoreWidth::Word => 0x1A,
                LoadStoreWidth::Byte => 0x3A,
                LoadStoreWidth::Half => 0x5A,
            };
            encode_am33_disp_s(op, (rn << 4) | rm, disp, hint)
        }
        MemKind::Indexed { index, base } => {
            if let (Some(di), Some(am)) = (index.d_idx(), base.a_idx()) {
                match (width, src.d_idx(), src.a_idx()) {
                    (LoadStoreWidth::Word, Some(dn), _) if hint.allows(Hint::PrefixF3) => {
                        return Ok(vec![0xF3, 0x40 | (dn << 4) | (di << 2) | am]);
                    }
                    (LoadStoreWidth::Word, _, Some(an)) if hint.allows(Hint::PrefixF3) => {
                        return Ok(vec![0xF3, 0xC0 | (an << 4) | (di << 2) | am]);
                    }
                    (LoadStoreWidth::Byte, Some(dn), _) if hint.allows(Hint::PrefixF4) => {
                        return Ok(vec![0xF4, 0x40 | (dn << 4) | (di << 2) | am]);
                    }
                    (LoadStoreWidth::Half, Some(dn), _) if hint.allows(Hint::PrefixF4) => {
                        return Ok(vec![0xF4, 0xC0 | (dn << 4) | (di << 2) | am]);
                    }
                    _ => {}
                }
            }
            let ri = index.gpr_idx().ok_or(Error::Unsupported("store index"))?;
            let rm = base.gpr_idx().ok_or(Error::Unsupported("store base"))?;
            let op = match width {
                LoadStoreWidth::Word => 0x9E,
                LoadStoreWidth::Byte => 0xBE,
                LoadStoreWidth::Half => 0xDE,
            };
            Ok(vec![0xFB, op, (ri << 4) | rm, rn << 4])
        }
        MemKind::Abs(addr) => encode_abs_store(width, addr, src, rn, hint),
        MemKind::PostInc { base, disp } => {
            let rm = base.gpr_idx().ok_or(Error::Unsupported("postinc base"))?;
            let op = match width {
                LoadStoreWidth::Word => 0x7A,
                LoadStoreWidth::Half => 0xFA,
                LoadStoreWidth::Byte => return Err(Error::Unsupported("movbu post-increment")),
            };
            match disp {
                None => Ok(vec![0xF9, op, (rn << 4) | rm]),
                Some(d) => encode_am33_disp_s(op, (rn << 4) | rm, d, hint),
            }
        }
    }
}

fn encode_store_sp_indirect(width: LoadStoreWidth, src: Reg, rn: u8, hint: Hint) -> Vec<u8> {
    if let Some(dn) = src.d_idx() {
        match width {
            LoadStoreWidth::Word if hint.allows(Hint::Base) => {
                return vec![0x42 | (dn << 2), 0x00];
            }
            LoadStoreWidth::Byte if hint.allows(Hint::PrefixF8) => {
                return vec![0xF8, 0x92 | (dn << 2), 0x00];
            }
            LoadStoreWidth::Half if hint.allows(Hint::PrefixF8) => {
                return vec![0xF8, 0x93 | (dn << 2), 0x00];
            }
            _ => {}
        }
    }
    if width == LoadStoreWidth::Word
        && let Some(an) = src.a_idx()
        && hint.allows(Hint::Base)
    {
        return vec![0x43 | (an << 2), 0x00];
    }
    let op = match width {
        LoadStoreWidth::Word => 0x9A,
        LoadStoreWidth::Byte => 0xBA,
        LoadStoreWidth::Half => 0xDA,
    };
    vec![0xF9, op, rn << 4]
}

fn encode_store_base_indirect(
    width: LoadStoreWidth,
    src: Reg,
    base: Reg,
    rn: u8,
    hint: Hint,
) -> Result<Vec<u8>> {
    if let Some(am) = base.a_idx() {
        if let Some(dn) = src.d_idx() {
            match width {
                LoadStoreWidth::Word if hint.allows(Hint::Base) => {
                    return Ok(vec![0x60 | (dn << 2) | am]);
                }
                LoadStoreWidth::Byte if hint.allows(Hint::PrefixF0) => {
                    return Ok(vec![0xF0, 0x50 | (dn << 2) | am]);
                }
                LoadStoreWidth::Half if hint.allows(Hint::PrefixF0) => {
                    return Ok(vec![0xF0, 0x70 | (dn << 2) | am]);
                }
                _ => {}
            }
        }
        if width == LoadStoreWidth::Word
            && let Some(an) = src.a_idx()
            && hint.allows(Hint::PrefixF0)
        {
            return Ok(vec![0xF0, 0x10 | (an << 2) | am]);
        }
    }
    let rm = base.gpr_idx().ok_or(Error::Unsupported("store base"))?;
    let op = match width {
        LoadStoreWidth::Word => 0x1A,
        LoadStoreWidth::Byte => 0x3A,
        LoadStoreWidth::Half => 0x5A,
    };
    Ok(vec![0xF9, op, (rn << 4) | rm])
}

fn encode_sp_store(
    width: LoadStoreWidth,
    disp: i128,
    src: Reg,
    rn: u8,
    hint: Hint,
) -> Result<Vec<u8>> {
    if let Some(dn) = src.d_idx() {
        match width {
            LoadStoreWidth::Word => {
                if hint.allows(Hint::Base)
                    && let Some(u8v) = fits_u8(disp)
                {
                    return Ok(vec![0x42 | (dn << 2), u8v]);
                }
                if hint.allows(Hint::PrefixFA)
                    && let Some([lo, hi]) = fits_u16(disp)
                {
                    return Ok(vec![0xFA, 0x91 | (dn << 2), lo, hi]);
                }
                if hint.allows(Hint::PrefixFC)
                    && let Some([b0, b1, b2, b3]) = fits_u32(disp)
                {
                    return Ok(vec![0xFC, 0x91 | (dn << 2), b0, b1, b2, b3]);
                }
            }
            LoadStoreWidth::Byte | LoadStoreWidth::Half => {
                let op = if width == LoadStoreWidth::Byte {
                    0x92 | (dn << 2)
                } else {
                    0x93 | (dn << 2)
                };
                if let Some(bytes) = try_classic_u8_u16_u32(op, disp, hint) {
                    return Ok(bytes);
                }
            }
        }
    }
    if width == LoadStoreWidth::Word
        && let Some(an) = src.a_idx()
    {
        if hint.allows(Hint::Base)
            && let Some(u8v) = fits_u8(disp)
        {
            return Ok(vec![0x43 | (an << 2), u8v]);
        }
        if hint.allows(Hint::PrefixFA)
            && let Some([lo, hi]) = fits_u16(disp)
        {
            return Ok(vec![0xFA, 0x90 | (an << 2), lo, hi]);
        }
        if hint.allows(Hint::PrefixFC)
            && let Some([b0, b1, b2, b3]) = fits_u32(disp)
        {
            return Ok(vec![0xFC, 0x90 | (an << 2), b0, b1, b2, b3]);
        }
    }
    let op = match width {
        LoadStoreWidth::Word => 0x9A,
        LoadStoreWidth::Byte => 0xBA,
        LoadStoreWidth::Half => 0xDA,
    };
    encode_am33_disp_u(op, rn << 4, disp, hint)
}

fn encode_abs_store(
    width: LoadStoreWidth,
    addr: i128,
    src: Reg,
    rn: u8,
    hint: Hint,
) -> Result<Vec<u8>> {
    let am33_op = match width {
        LoadStoreWidth::Word => 0x1E,
        LoadStoreWidth::Byte => 0x3E,
        LoadStoreWidth::Half => 0x5E,
    };
    if let Some(dn) = src.d_idx() {
        let (base_u16, fc_op) = match width {
            LoadStoreWidth::Word => (0x01 | (dn << 2), 0x81 | (dn << 2)),
            LoadStoreWidth::Byte => (0x02 | (dn << 2), 0x82 | (dn << 2)),
            LoadStoreWidth::Half => (0x03 | (dn << 2), 0x83 | (dn << 2)),
        };
        if hint.allows(Hint::Base)
            && let Some([lo, hi]) = fits_u16(addr)
        {
            return Ok(vec![base_u16, lo, hi]);
        }
        if hint.allows(Hint::PrefixFD)
            && let Some([b0, b1, b2]) = fits_u24(addr)
        {
            return Ok(vec![0xFD, am33_op, rn << 4, b0, b1, b2]);
        }
        if hint.allows(Hint::PrefixFC)
            && let Some([b0, b1, b2, b3]) = fits_u32(addr)
        {
            return Ok(vec![0xFC, fc_op, b0, b1, b2, b3]);
        }
    }
    if width == LoadStoreWidth::Word
        && let Some(an) = src.a_idx()
    {
        if hint.allows(Hint::PrefixFA)
            && let Some([lo, hi]) = fits_u16(addr)
        {
            return Ok(vec![0xFA, 0x80 | (an << 2), lo, hi]);
        }
        if hint.allows(Hint::PrefixFD)
            && let Some([b0, b1, b2]) = fits_u24(addr)
        {
            return Ok(vec![0xFD, am33_op, rn << 4, b0, b1, b2]);
        }
        if hint.allows(Hint::PrefixFC)
            && let Some([b0, b1, b2, b3]) = fits_u32(addr)
        {
            return Ok(vec![0xFC, 0x80 | (an << 2), b0, b1, b2, b3]);
        }
    }
    encode_am33_abs(am33_op, rn << 4, addr, hint)
}

fn try_classic_disp_8_16_32(op: u8, disp: i128, hint: Hint) -> Option<Vec<u8>> {
    if hint.allows(Hint::PrefixF8)
        && let Some(d8) = fits_s8(disp)
    {
        return Some(vec![0xF8, op, d8]);
    }
    if hint.allows(Hint::PrefixFA)
        && let Some([lo, hi]) = fits_s16(disp)
    {
        return Some(vec![0xFA, op, lo, hi]);
    }
    if hint.allows(Hint::PrefixFC)
        && let Some([b0, b1, b2, b3]) = fits_i32(disp)
    {
        return Some(vec![0xFC, op, b0, b1, b2, b3]);
    }
    None
}

fn try_classic_u8_u16_u32(op: u8, disp: i128, hint: Hint) -> Option<Vec<u8>> {
    if hint.allows(Hint::PrefixF8)
        && let Some(d8) = fits_u8(disp)
    {
        return Some(vec![0xF8, op, d8]);
    }
    if hint.allows(Hint::PrefixFA)
        && let Some([lo, hi]) = fits_u16(disp)
    {
        return Some(vec![0xFA, op, lo, hi]);
    }
    if hint.allows(Hint::PrefixFC)
        && let Some([b0, b1, b2, b3]) = fits_u32(disp)
    {
        return Some(vec![0xFC, op, b0, b1, b2, b3]);
    }
    None
}

fn encode_am33_disp_s(op: u8, byte2: u8, disp: i128, hint: Hint) -> Result<Vec<u8>> {
    if hint.allows(Hint::PrefixFB)
        && let Some(d8) = fits_s8(disp)
    {
        return Ok(vec![0xFB, op, byte2, d8]);
    }
    if hint.allows(Hint::PrefixFD)
        && let Some([b0, b1, b2]) = fits_s24(disp)
    {
        return Ok(vec![0xFD, op, byte2, b0, b1, b2]);
    }
    if hint.allows(Hint::PrefixFE)
        && let Some([b0, b1, b2, b3]) = fits_i32(disp)
    {
        return Ok(vec![0xFE, op, byte2, b0, b1, b2, b3]);
    }
    Err(Error::ValueOutOfRange("signed displacement"))
}

fn encode_am33_disp_u(op: u8, byte2: u8, disp: i128, hint: Hint) -> Result<Vec<u8>> {
    if hint.allows(Hint::PrefixFB)
        && let Some(d8) = fits_u8(disp)
    {
        return Ok(vec![0xFB, op, byte2, d8]);
    }
    if hint.allows(Hint::PrefixFD)
        && let Some([b0, b1, b2]) = fits_u24(disp)
    {
        return Ok(vec![0xFD, op, byte2, b0, b1, b2]);
    }
    if hint.allows(Hint::PrefixFE)
        && let Some([b0, b1, b2, b3]) = fits_u32(disp)
    {
        return Ok(vec![0xFE, op, byte2, b0, b1, b2, b3]);
    }
    Err(Error::ValueOutOfRange("unsigned displacement"))
}

fn encode_am33_abs(op: u8, byte2: u8, addr: i128, hint: Hint) -> Result<Vec<u8>> {
    if hint.allows(Hint::PrefixFB)
        && let Some(u8v) = fits_u8(addr)
    {
        return Ok(vec![0xFB, op, byte2, u8v]);
    }
    if hint.allows(Hint::PrefixFD)
        && let Some([b0, b1, b2]) = fits_u24(addr)
    {
        return Ok(vec![0xFD, op, byte2, b0, b1, b2]);
    }
    if hint.allows(Hint::PrefixFE)
        && let Some([b0, b1, b2, b3]) = fits_i32(addr)
    {
        return Ok(vec![0xFE, op, byte2, b0, b1, b2, b3]);
    }
    Err(Error::ValueOutOfRange("absolute address"))
}

fn encode_f6_unary_d(module: &AsmModule, base: u8, ops: &[Operand]) -> Result<Vec<u8>> {
    let [op] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let dn = reg_val(module, op)?
        .d_idx()
        .ok_or(Error::Unsupported("expected data register"))?;
    Ok(vec![0xF6, base | (dn << 2) | dn])
}

fn encode_sat24(module: &AsmModule, ops: &[Operand], hint: Hint) -> Result<Vec<u8>> {
    let [s, d] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let sr = reg_val(module, s)?;
    let dr = reg_val(module, d)?;
    if let (Some(dm), Some(dn)) = (sr.d_idx(), dr.d_idx())
        && hint.allows(Hint::PrefixF6)
    {
        return Ok(vec![0xF6, 0x50 | (dm << 2) | dn]);
    }
    let rm = sr.gpr_idx().ok_or(Error::Unsupported("sat24 source"))?;
    let rn = dr.gpr_idx().ok_or(Error::Unsupported("sat24 dest"))?;
    Ok(vec![0xFB, 0xAF, (rm << 4) | rn, 0x00])
}

fn try_encode_am30_udf(
    module: &AsmModule,
    mnemonic: &str,
    ops: &[Operand],
    hint: Hint,
) -> Result<Option<Vec<u8>>> {
    if mnemonic == "putx" {
        let [op] = ops else {
            return Err(Error::Malformed("operand count"));
        };
        let dn = reg_val(module, op)?
            .d_idx()
            .ok_or(Error::Unsupported("putx register"))?;
        return Ok(Some(vec![0xF5, (dn << 2) | dn]));
    }
    if mnemonic == "getx" {
        let [op] = ops else {
            return Err(Error::Malformed("operand count"));
        };
        let dn = reg_val(module, op)?
            .d_idx()
            .ok_or(Error::Unsupported("getx register"))?;
        return Ok(Some(vec![0xF6, 0xF0 | (dn << 2) | dn]));
    }
    if mnemonic == "mulq" {
        return encode_udf_low(module, 0, false, ops, hint).map(Some);
    }
    if mnemonic == "mulqu" {
        return encode_udf_low(module, 1, true, ops, hint).map(Some);
    }
    if let Some(rest) = mnemonic.strip_prefix("udfu")
        && let Some(k) = parse_2digit(rest)
        && k < 16
    {
        return encode_udf_imm(module, k, true, ops, hint).map(Some);
    }
    if let Some(rest) = mnemonic.strip_prefix("udf")
        && let Some(k) = parse_2digit(rest)
    {
        if k < 16 {
            return encode_udf_low(module, k, false, ops, hint).map(Some);
        }
        if (20..=35).contains(&k) {
            let [s, d] = ops else {
                return Err(Error::Malformed("operand count"));
            };
            let dn = reg_val(module, s)?
                .d_idx()
                .ok_or(Error::Unsupported("udf register"))?;
            let dm = reg_val(module, d)?
                .d_idx()
                .ok_or(Error::Unsupported("udf register"))?;
            return Ok(Some(vec![0xF5, ((k - 20) << 4) | (dn << 2) | dm]));
        }
    }
    Ok(None)
}

fn encode_udf_low(
    module: &AsmModule,
    k: u8,
    unsigned_imm: bool,
    ops: &[Operand],
    hint: Hint,
) -> Result<Vec<u8>> {
    let [s, d] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    if let Operand::Register(sr) = s {
        let dn = crate::regs::parse_reg(module, sr)?
            .d_idx()
            .ok_or(Error::Unsupported("udf register"))?;
        let dm = reg_val(module, d)?
            .d_idx()
            .ok_or(Error::Unsupported("udf register"))?;
        return Ok(vec![0xF6, (k << 4) | (dn << 2) | dm]);
    }
    encode_udf_imm(module, k, unsigned_imm, ops, hint)
}

fn encode_udf_imm(
    module: &AsmModule,
    k: u8,
    unsigned: bool,
    ops: &[Operand],
    hint: Hint,
) -> Result<Vec<u8>> {
    let [s, d] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let imm = imm_val(s)?;
    let dn = reg_val(module, d)?
        .d_idx()
        .ok_or(Error::Unsupported("udf register"))?;
    let b1 = (k << 4) | if unsigned { 0x04 } else { 0x00 } | dn;
    if hint.allows(Hint::PrefixF9) {
        let v8 = if unsigned { fits_u8(imm) } else { fits_s8(imm) };
        if let Some(b) = v8 {
            return Ok(vec![0xF9, b1, b]);
        }
    }
    if hint.allows(Hint::PrefixFB) {
        let v16 = if unsigned {
            fits_u16(imm)
        } else {
            fits_s16(imm)
        };
        if let Some([lo, hi]) = v16 {
            return Ok(vec![0xFB, b1, lo, hi]);
        }
    }
    if hint.allows(Hint::PrefixFD)
        && let Some([b0, b1b, b2, b3]) = fits_i32(imm)
    {
        return Ok(vec![0xFD, b1, b0, b1b, b2, b3]);
    }
    Err(Error::ValueOutOfRange("udf immediate"))
}

fn parse_2digit(text: &str) -> Option<u8> {
    let [a, b] = text.as_bytes() else {
        return None;
    };
    if a.is_ascii_digit() && b.is_ascii_digit() {
        Some((a - b'0') * 10 + (b - b'0'))
    } else {
        None
    }
}

fn encode_alu_or_mac(
    module: &AsmModule,
    mnemonic: &str,
    ops: &[Operand],
    hint: Hint,
) -> Result<Vec<u8>> {
    let Some(entry) = find_am33_op(mnemonic) else {
        return Err(Error::Unsupported("instruction mnemonic"));
    };

    match ops {
        [op] => encode_alu_unary(module, mnemonic, entry.op2, entry.allows_unary, op, hint),
        [src, dst] => {
            if entry.unary_only {
                return Err(Error::Malformed("operand count"));
            }
            if let Operand::Register(sr) = src {
                let s = crate::regs::parse_reg(module, sr)?;
                let d = reg_val(module, dst)?;
                encode_alu_reg_reg(mnemonic, entry.op2, s, d, hint)
            } else {
                let imm = imm_val(src)?;
                let d = reg_val(module, dst)?;
                encode_alu_imm_reg(mnemonic, entry.op_imm, imm, d, hint)
            }
        }
        [a, b, c] => {
            let MultiReg::Three(op3) = entry.multi else {
                return Err(Error::Malformed("operand count"));
            };
            let rm = reg_val(module, a)?
                .gpr_idx()
                .ok_or(Error::Unsupported("3-reg operand"))?;
            let rn = reg_val(module, b)?
                .gpr_idx()
                .ok_or(Error::Unsupported("3-reg operand"))?;
            let rd = reg_val(module, c)?
                .gpr_idx()
                .ok_or(Error::Unsupported("3-reg operand"))?;
            Ok(vec![0xFB, op3, (rm << 4) | rn, rd << 4])
        }
        [a, b, c, d] => {
            let MultiReg::Four(op4) = entry.multi else {
                return Err(Error::Malformed("operand count"));
            };
            let rm = reg_val(module, a)?
                .gpr_idx()
                .ok_or(Error::Unsupported("4-reg operand"))?;
            let rn = reg_val(module, b)?
                .gpr_idx()
                .ok_or(Error::Unsupported("4-reg operand"))?;
            let lo = reg_val(module, c)?
                .gpr_idx()
                .ok_or(Error::Unsupported("4-reg operand"))?;
            let hi = reg_val(module, d)?
                .gpr_idx()
                .ok_or(Error::Unsupported("4-reg operand"))?;
            Ok(vec![0xFB, op4, (rm << 4) | rn, (lo << 4) | hi])
        }
        _ => Err(Error::Malformed("operand count")),
    }
}

fn encode_alu_unary(
    module: &AsmModule,
    mnemonic: &str,
    am33_op: Option<u8>,
    allows_unary: bool,
    op: &Operand,
    hint: Hint,
) -> Result<Vec<u8>> {
    let reg = reg_val(module, op)?;
    // 1-operand shift shorthand: `asl/lsr/asr rn` == shift by 1.
    if matches!(mnemonic, "asl" | "lsr" | "asr") {
        let base_f8 = match mnemonic {
            "asl" => 0xC0,
            "lsr" => 0xC4,
            _ => 0xC8,
        };
        let am33_shift = match mnemonic {
            "asl" => 0x69,
            "lsr" => 0x59,
            _ => 0x49,
        };
        if let Some(dn) = reg.d_idx()
            && hint.allows(Hint::PrefixF8)
        {
            return Ok(vec![0xF8, base_f8 | dn, 0x01]);
        }
        let rn = reg.gpr_idx().ok_or(Error::Unsupported("shift register"))?;
        return Ok(vec![0xFB, am33_shift, (rn << 4) | rn, 0x01]);
    }

    if !allows_unary {
        return Err(Error::Malformed("operand count"));
    }

    // Classic AM30 1-operand forms.
    if let Some(dn) = reg.d_idx() {
        let classic = match mnemonic {
            "clr" if hint.allows(Hint::Base) => Some(vec![dn << 2]),
            "extb" if hint.allows(Hint::Base) => Some(vec![0x10 | dn]),
            "extbu" if hint.allows(Hint::Base) => Some(vec![0x14 | dn]),
            "exth" if hint.allows(Hint::Base) => Some(vec![0x18 | dn]),
            "exthu" if hint.allows(Hint::Base) => Some(vec![0x1C | dn]),
            "inc" if hint.allows(Hint::Base) => Some(vec![0x40 | (dn << 2)]),
            "asl2" if hint.allows(Hint::Base) => Some(vec![0x54 | dn]),
            "not" if hint.allows(Hint::PrefixF2) => Some(vec![0xF2, 0x30 | dn]),
            "rol" if hint.allows(Hint::PrefixF2) => Some(vec![0xF2, 0x80 | dn]),
            "ror" if hint.allows(Hint::PrefixF2) => Some(vec![0xF2, 0x84 | dn]),
            "ext" if hint.allows(Hint::PrefixF2) => Some(vec![0xF2, 0xD0 | dn]),
            _ => None,
        };
        if let Some(bytes) = classic {
            return Ok(bytes);
        }
    }
    if let Some(an) = reg.a_idx() {
        let classic = match mnemonic {
            "inc" if hint.allows(Hint::Base) => Some(vec![0x41 | (an << 2)]),
            "inc4" if hint.allows(Hint::Base) => Some(vec![0x50 | an]),
            _ => None,
        };
        if let Some(bytes) = classic {
            return Ok(bytes);
        }
    }

    let op2 = am33_op.ok_or(Error::Unsupported("unary operation"))?;
    let rn = reg.gpr_idx().ok_or(Error::Unsupported("unary register"))?;
    Ok(vec![0xF9, op2, (rn << 4) | rn])
}

fn encode_alu_reg_reg(
    mnemonic: &str,
    am33_op: Option<u8>,
    src: Reg,
    dst: Reg,
    hint: Hint,
) -> Result<Vec<u8>> {
    // Classic AM30 / AM33-0xF6 short 2-reg forms.
    if let Some(bytes) = try_classic_alu_reg_reg(mnemonic, src, dst, hint) {
        return Ok(bytes);
    }
    let op2 = am33_op.ok_or(Error::Unsupported("register-register form"))?;
    let rm = src.gpr_idx().ok_or(Error::Unsupported("source register"))?;
    let rn = dst.gpr_idx().ok_or(Error::Unsupported("dest register"))?;
    Ok(vec![0xF9, op2, (rm << 4) | rn])
}

fn try_classic_alu_reg_reg(mnemonic: &str, src: Reg, dst: Reg, hint: Hint) -> Option<Vec<u8>> {
    if let (Some(dn), Some(dm)) = (src.d_idx(), dst.d_idx()) {
        return match mnemonic {
            "add" if hint.allows(Hint::Base) => Some(vec![0xE0 | (dn << 2) | dm]),
            "cmp" if dn != dm && hint.allows(Hint::Base) => Some(vec![0xA0 | (dn << 2) | dm]),
            "sub" if hint.allows(Hint::PrefixF1) => Some(vec![0xF1, (dn << 2) | dm]),
            "addc" if hint.allows(Hint::PrefixF1) => Some(vec![0xF1, 0x40 | (dn << 2) | dm]),
            "subc" if hint.allows(Hint::PrefixF1) => Some(vec![0xF1, 0x80 | (dn << 2) | dm]),
            "and" if hint.allows(Hint::PrefixF2) => Some(vec![0xF2, (dn << 2) | dm]),
            "or" if hint.allows(Hint::PrefixF2) => Some(vec![0xF2, 0x10 | (dn << 2) | dm]),
            "xor" if hint.allows(Hint::PrefixF2) => Some(vec![0xF2, 0x20 | (dn << 2) | dm]),
            "mul" if hint.allows(Hint::PrefixF2) => Some(vec![0xF2, 0x40 | (dn << 2) | dm]),
            "mulu" if hint.allows(Hint::PrefixF2) => Some(vec![0xF2, 0x50 | (dn << 2) | dm]),
            "div" if hint.allows(Hint::PrefixF2) => Some(vec![0xF2, 0x60 | (dn << 2) | dm]),
            "divu" if hint.allows(Hint::PrefixF2) => Some(vec![0xF2, 0x70 | (dn << 2) | dm]),
            "asl" if hint.allows(Hint::PrefixF2) => Some(vec![0xF2, 0x90 | (dn << 2) | dm]),
            "lsr" if hint.allows(Hint::PrefixF2) => Some(vec![0xF2, 0xA0 | (dn << 2) | dm]),
            "asr" if hint.allows(Hint::PrefixF2) => Some(vec![0xF2, 0xB0 | (dn << 2) | dm]),
            "sat16" if hint.allows(Hint::PrefixF6) => Some(vec![0xF6, 0x40 | (dn << 2) | dm]),
            "bsch" if hint.allows(Hint::PrefixF6) => Some(vec![0xF6, 0x70 | (dn << 2) | dm]),
            "swap" if hint.allows(Hint::PrefixF6) => Some(vec![0xF6, 0x80 | (dn << 2) | dm]),
            "swaph" if hint.allows(Hint::PrefixF6) => Some(vec![0xF6, 0x90 | (dn << 2) | dm]),
            _ => None,
        };
    }
    if let (Some(an), Some(dm)) = (src.a_idx(), dst.d_idx())
        && hint.allows(Hint::PrefixF1)
    {
        return match mnemonic {
            "sub" => Some(vec![0xF1, 0x10 | (an << 2) | dm]),
            "add" => Some(vec![0xF1, 0x50 | (an << 2) | dm]),
            "cmp" => Some(vec![0xF1, 0x90 | (an << 2) | dm]),
            _ => None,
        };
    }
    if let (Some(dn), Some(am)) = (src.d_idx(), dst.a_idx())
        && hint.allows(Hint::PrefixF1)
    {
        return match mnemonic {
            "sub" => Some(vec![0xF1, 0x20 | (dn << 2) | am]),
            "add" => Some(vec![0xF1, 0x60 | (dn << 2) | am]),
            "cmp" => Some(vec![0xF1, 0xA0 | (dn << 2) | am]),
            _ => None,
        };
    }
    if let (Some(an), Some(am)) = (src.a_idx(), dst.a_idx()) {
        return match mnemonic {
            "cmp" if an != am && hint.allows(Hint::Base) => Some(vec![0xB0 | (an << 2) | am]),
            "sub" if hint.allows(Hint::PrefixF1) => Some(vec![0xF1, 0x30 | (an << 2) | am]),
            "add" if hint.allows(Hint::PrefixF1) => Some(vec![0xF1, 0x70 | (an << 2) | am]),
            _ => None,
        };
    }
    None
}

fn encode_alu_imm_reg(
    mnemonic: &str,
    am33_op: Option<(u8, ImmKind)>,
    imm: i128,
    dst: Reg,
    hint: Hint,
) -> Result<Vec<u8>> {
    // Special AM30 targets: `sp`, `psw`, `epsw`.
    match (mnemonic, dst) {
        ("add", Reg::Sp) => {
            if hint.allows(Hint::PrefixF8)
                && let Some(s8) = fits_s8(imm)
            {
                return Ok(vec![0xF8, 0xFE, s8]);
            }
            if hint.allows(Hint::PrefixFA)
                && let Some([lo, hi]) = fits_s16(imm)
            {
                return Ok(vec![0xFA, 0xFE, lo, hi]);
            }
            if hint.allows(Hint::PrefixFC)
                && let Some([b0, b1, b2, b3]) = fits_i32(imm)
            {
                return Ok(vec![0xFC, 0xFE, b0, b1, b2, b3]);
            }
            return Err(Error::ValueOutOfRange("add sp immediate"));
        }
        ("and" | "or", Reg::Psw) => {
            let op = if mnemonic == "and" { 0xFC } else { 0xFD };
            let [lo, hi] = fits_u16(imm).ok_or(Error::ValueOutOfRange("psw immediate"))?;
            return Ok(vec![0xFA, op, lo, hi]);
        }
        ("and" | "or", Reg::Epsw) => {
            let op = if mnemonic == "and" { 0xFC } else { 0xFD };
            let [b0, b1, b2, b3] = fits_u32(imm).ok_or(Error::ValueOutOfRange("epsw immediate"))?;
            return Ok(vec![0xFC, op, b0, b1, b2, b3]);
        }
        _ => {}
    }

    // Classic AM30 immediate forms on `dn`/`an`.
    if let Some(bytes) = try_classic_alu_imm(mnemonic, imm, dst, hint) {
        return Ok(bytes);
    }

    let (op_imm, imm_kind) = am33_op.ok_or(Error::Unsupported("immediate form"))?;
    let rn = dst
        .gpr_idx()
        .ok_or(Error::Unsupported("immediate target"))?;
    encode_am33_imm(op_imm, rn, imm, imm_kind, hint)
}

fn try_classic_alu_imm(mnemonic: &str, imm: i128, dst: Reg, hint: Hint) -> Option<Vec<u8>> {
    if let Some(dn) = dst.d_idx() {
        return try_classic_alu_imm_d(mnemonic, imm, dn, hint);
    }
    if let Some(an) = dst.a_idx() {
        return try_classic_alu_imm_a(mnemonic, imm, an, hint);
    }
    None
}

fn try_classic_alu_imm_d(mnemonic: &str, imm: i128, dn: u8, hint: Hint) -> Option<Vec<u8>> {
    match mnemonic {
        "add" => {
            if hint.allows(Hint::Base)
                && let Some(s8) = fits_s8(imm)
            {
                return Some(vec![0x28 | dn, s8]);
            }
            if hint.allows(Hint::PrefixFA)
                && let Some([lo, hi]) = fits_s16(imm)
            {
                return Some(vec![0xFA, 0xC0 | dn, lo, hi]);
            }
            if hint.allows(Hint::PrefixFC)
                && let Some([b0, b1, b2, b3]) = fits_i32(imm)
            {
                return Some(vec![0xFC, 0xC0 | dn, b0, b1, b2, b3]);
            }
        }
        "sub" => {
            if hint.allows(Hint::PrefixFC)
                && let Some([b0, b1, b2, b3]) = fits_i32(imm)
            {
                return Some(vec![0xFC, 0xC4 | dn, b0, b1, b2, b3]);
            }
        }
        "cmp" => {
            if hint.allows(Hint::Base)
                && let Some(s8) = fits_s8(imm)
            {
                return Some(vec![0xA0 | (dn << 2) | dn, s8]);
            }
            if hint.allows(Hint::PrefixFA)
                && let Some([lo, hi]) = fits_s16(imm)
            {
                return Some(vec![0xFA, 0xC8 | dn, lo, hi]);
            }
            if hint.allows(Hint::PrefixFC)
                && let Some([b0, b1, b2, b3]) = fits_i32(imm)
            {
                return Some(vec![0xFC, 0xC8 | dn, b0, b1, b2, b3]);
            }
        }
        "and" | "or" => {
            let op = (if mnemonic == "and" { 0xE0 } else { 0xE4 }) | dn;
            if hint.allows(Hint::PrefixF8)
                && let Some(u8v) = fits_u8(imm)
            {
                return Some(vec![0xF8, op, u8v]);
            }
            if hint.allows(Hint::PrefixFA)
                && let Some([lo, hi]) = fits_u16(imm)
            {
                return Some(vec![0xFA, op, lo, hi]);
            }
            if hint.allows(Hint::PrefixFC)
                && let Some([b0, b1, b2, b3]) = fits_i32(imm)
            {
                return Some(vec![0xFC, op, b0, b1, b2, b3]);
            }
        }
        "xor" => {
            if hint.allows(Hint::PrefixFA)
                && let Some([lo, hi]) = fits_u16(imm)
            {
                return Some(vec![0xFA, 0xE8 | dn, lo, hi]);
            }
            if hint.allows(Hint::PrefixFC)
                && let Some([b0, b1, b2, b3]) = fits_i32(imm)
            {
                return Some(vec![0xFC, 0xE8 | dn, b0, b1, b2, b3]);
            }
        }
        "asl" | "lsr" | "asr" => {
            if hint.allows(Hint::PrefixF8)
                && let Some(u8v) = fits_u8(imm)
            {
                let base = match mnemonic {
                    "asl" => 0xC0,
                    "lsr" => 0xC4,
                    _ => 0xC8,
                };
                return Some(vec![0xF8, base | dn, u8v]);
            }
        }
        _ => {}
    }
    None
}

fn try_classic_alu_imm_a(mnemonic: &str, imm: i128, an: u8, hint: Hint) -> Option<Vec<u8>> {
    match mnemonic {
        "add" => {
            if hint.allows(Hint::Base)
                && let Some(s8) = fits_s8(imm)
            {
                return Some(vec![0x20 | an, s8]);
            }
            if hint.allows(Hint::PrefixFA)
                && let Some([lo, hi]) = fits_s16(imm)
            {
                return Some(vec![0xFA, 0xD0 | an, lo, hi]);
            }
            if hint.allows(Hint::PrefixFC)
                && let Some([b0, b1, b2, b3]) = fits_i32(imm)
            {
                return Some(vec![0xFC, 0xD0 | an, b0, b1, b2, b3]);
            }
        }
        "sub" => {
            if hint.allows(Hint::PrefixFC)
                && let Some([b0, b1, b2, b3]) = fits_i32(imm)
            {
                return Some(vec![0xFC, 0xD4 | an, b0, b1, b2, b3]);
            }
        }
        "cmp" => {
            if hint.allows(Hint::Base)
                && let Some(u8v) = fits_u8(imm)
            {
                return Some(vec![0xB0 | (an << 2) | an, u8v]);
            }
            if hint.allows(Hint::PrefixFA)
                && let Some([lo, hi]) = fits_u16(imm)
            {
                return Some(vec![0xFA, 0xD8 | an, lo, hi]);
            }
            if hint.allows(Hint::PrefixFC)
                && let Some([b0, b1, b2, b3]) = fits_i32(imm)
            {
                return Some(vec![0xFC, 0xD8 | an, b0, b1, b2, b3]);
            }
        }
        _ => {}
    }
    None
}

fn encode_am33_imm(op: u8, rn: u8, imm: i128, kind: ImmKind, hint: Hint) -> Result<Vec<u8>> {
    let byte2 = (rn << 4) | rn;
    match kind {
        ImmKind::Signed8_24_32 => encode_am33_disp_s(op, byte2, imm, hint),
        ImmKind::Unsigned8_24_32 => {
            if hint.allows(Hint::PrefixFB)
                && let Some(u8v) = fits_u8(imm)
            {
                return Ok(vec![0xFB, op, byte2, u8v]);
            }
            if hint.allows(Hint::PrefixFD)
                && let Some([b0, b1, b2]) = fits_u24(imm)
            {
                return Ok(vec![0xFD, op, byte2, b0, b1, b2]);
            }
            if hint.allows(Hint::PrefixFE)
                && let Some([b0, b1, b2, b3]) = fits_i32(imm)
            {
                return Ok(vec![0xFE, op, byte2, b0, b1, b2, b3]);
            }
            Err(Error::ValueOutOfRange("am33 unsigned immediate"))
        }
        ImmKind::Unsigned8Only => {
            let u8v = fits_u8(imm).ok_or(Error::ValueOutOfRange("am33 u8 immediate"))?;
            Ok(vec![0xFB, op, byte2, u8v])
        }
        ImmKind::Imm32Only => {
            let [b0, b1, b2, b3] = fits_i32(imm).ok_or(Error::ValueOutOfRange("am33 imm32"))?;
            Ok(vec![0xFE, op, byte2, b0, b1, b2, b3])
        }
    }
}

fn encode_paired(module: &AsmModule, lhs: &str, rhs: &str, ops: &[Operand]) -> Result<Vec<u8>> {
    // Check parallel loop + post-increment load: `l<cc>_mov` or `mov_l<cc>`.
    let loop_cc = if rhs == "mov" {
        lhs.strip_prefix('l')
            .and_then(|cc| find_index(&CC_SHORT, cc))
    } else if lhs == "mov" {
        rhs.strip_prefix('l')
            .and_then(|cc| find_index(&CC_SHORT, cc))
    } else {
        None
    };
    if let Some(cc) = loop_cc {
        let [Operand::Memory(mem), dst] = ops else {
            return Err(Error::Malformed("operand count"));
        };
        let MemKind::PostInc { base, disp } = parse_mem(module, mem)? else {
            return Err(Error::Unsupported(
                "loop-mov requires post-increment memory",
            ));
        };
        let rm = base.gpr_idx().ok_or(Error::Unsupported("loop-mov base"))?;
        let rn = reg_val(module, dst)?
            .gpr_idx()
            .ok_or(Error::Unsupported("loop-mov dest"))?;
        let s4 = fits_s4(disp.unwrap_or(4)).ok_or(Error::ValueOutOfRange("loop-mov s4"))?;
        return Ok(vec![0xF7, 0xE0, (rn << 4) | rm, (s4 << 4) | cc]);
    }

    let op1 = find_pair_op(lhs).ok_or(Error::Unsupported("instruction mnemonic"))?;
    let op2 = find_pair_op(rhs).ok_or(Error::Unsupported("instruction mnemonic"))?;
    let [s1, d1, s2, d2] = ops else {
        return Err(Error::Malformed("operand count"));
    };

    let (e_info, e_s, e_d, m_info, m_s, m_d) = if op1.e_reg.is_some() && op2.m_reg.is_some() {
        (op1, s1, d1, op2, s2, d2)
    } else if op2.e_reg.is_some() && op1.m_reg.is_some() {
        (op2, s2, d2, op1, s1, d1)
    } else {
        return Err(Error::Unsupported("dual-issue unit conflict"));
    };

    let (e_code, e_src, e_dst) = encode_pair_half(module, e_info, true, e_s, e_d)?;
    let (m_code, m_src, m_dst) = encode_pair_half(module, m_info, false, m_s, m_d)?;
    if e_info.writes_dst && m_info.writes_dst && e_dst == m_dst {
        return Err(Error::Malformed("dual-issue destination register conflict"));
    }
    Ok(vec![
        0xF7,
        (m_code << 4) | e_code,
        (e_src << 4) | e_dst,
        (m_src << 4) | m_dst,
    ])
}

fn encode_pair_half(
    module: &AsmModule,
    info: &PairOpInfo,
    is_e_unit: bool,
    src: &Operand,
    dst: &Operand,
) -> Result<(u8, u8, u8)> {
    let dst_idx = reg_val(module, dst)?
        .gpr_idx()
        .ok_or(Error::Unsupported("dual-issue dest register"))?;
    if let Operand::Register(sr) = src {
        let src_idx = crate::regs::parse_reg(module, sr)?
            .gpr_idx()
            .ok_or(Error::Unsupported("dual-issue source register"))?;
        let code = if is_e_unit { info.e_reg } else { info.m_reg }
            .ok_or(Error::Unsupported("dual-issue register op"))?;
        return Ok((code, src_idx, dst_idx));
    }
    let imm = imm_val(src)?;
    let code = if is_e_unit { info.e_imm } else { info.m_imm }
        .ok_or(Error::Unsupported("dual-issue immediate op"))?;
    let nibble = if info.imm_unsigned {
        fits_u4(imm)
    } else {
        fits_s4(imm)
    }
    .ok_or(Error::ValueOutOfRange("dual-issue imm4"))?;
    Ok((code, nibble, dst_idx))
}

fn try_encode_fpu(
    module: &AsmModule,
    mnemonic: &str,
    ops: &[Operand],
    hint: Hint,
) -> Result<Option<Vec<u8>>> {
    if mnemonic == "fmov" {
        return encode_fmov(module, ops, hint).map(Some);
    }
    if mnemonic == "fcmp" {
        return encode_fcmp(module, ops).map(Some);
    }
    if let Some((_, base)) = FPU_BIN_OPS.iter().find(|(m, _)| *m == mnemonic) {
        return encode_fpu_bin(module, *base, ops).map(Some);
    }
    if let Some((_, base)) = FPU_FMA_OPS.iter().find(|(m, _)| *m == mnemonic) {
        return encode_fpu_fma(module, *base, ops).map(Some);
    }
    if let Some((_, f9_base, fb_base)) = FPU_UNARY_OPS.iter().find(|(m, _, _)| *m == mnemonic) {
        return encode_fpu_unary(module, *f9_base, *fb_base, ops).map(Some);
    }
    if matches!(mnemonic, "ftoi" | "itof" | "ftod" | "dtof") {
        return encode_fpu_conv(module, mnemonic, ops).map(Some);
    }
    Ok(None)
}

fn encode_fmov(module: &AsmModule, ops: &[Operand], hint: Hint) -> Result<Vec<u8>> {
    let [src, dst] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    match (src, dst) {
        (Operand::Memory(mem), Operand::Register(dr)) => {
            let mk = parse_mem(module, mem)?;
            match crate::regs::parse_reg(module, dr)? {
                Reg::Fs(fs) => encode_fmov_load(mk, fs, false, hint),
                Reg::Fd(fd) => encode_fmov_load(mk, fd, true, hint),
                _ => Err(Error::Unsupported("fmov load destination")),
            }
        }
        (Operand::Register(sr), Operand::Memory(mem)) => {
            let mk = parse_mem(module, mem)?;
            match crate::regs::parse_reg(module, sr)? {
                Reg::Fs(fs) => encode_fmov_store(fs, mk, false, hint),
                Reg::Fd(fd) => encode_fmov_store(fd, mk, true, hint),
                _ => Err(Error::Unsupported("fmov store source")),
            }
        }
        (Operand::Register(sr), Operand::Register(dr)) => {
            let s = crate::regs::parse_reg(module, sr)?;
            let d = crate::regs::parse_reg(module, dr)?;
            match (s, d) {
                (Reg::Gpr(rm), Reg::Fs(fs)) => {
                    Ok(vec![0xF9, 0x26 | ((fs >> 4) & 1), (rm << 4) | (fs & 0xF)])
                }
                (Reg::Fs(fs), Reg::Gpr(rn)) => Ok(vec![
                    0xF9,
                    0x35 | (((fs >> 4) & 1) << 1),
                    ((fs & 0xF) << 4) | rn,
                ]),
                (Reg::Gpr(rm), Reg::Fpcr) => Ok(vec![0xF9, 0xB5, rm << 4]),
                (Reg::Fpcr, Reg::Gpr(rn)) => Ok(vec![0xF9, 0xB7, rn]),
                (Reg::Fs(f1), Reg::Fs(f2)) => Ok(vec![
                    0xF9,
                    0x40 | (((f1 >> 4) & 1) << 1) | ((f2 >> 4) & 1),
                    ((f1 & 0xF) << 4) | (f2 & 0xF),
                ]),
                (Reg::Fd(f1), Reg::Fd(f2)) => Ok(vec![
                    0xF9,
                    0xC0 | (((f1 >> 4) & 1) << 1) | ((f2 >> 4) & 1),
                    ((f1 & 0xF) << 4) | (f2 & 0xF),
                ]),
                _ => Err(Error::Unsupported("fmov register form")),
            }
        }
        (_, Operand::Register(dr)) => {
            let [b0, b1, b2, b3] =
                fits_i32(imm_val(src)?).ok_or(Error::ValueOutOfRange("fmov imm32"))?;
            match crate::regs::parse_reg(module, dr)? {
                Reg::Fs(fs) => Ok(vec![0xFE, 0x26 | ((fs >> 4) & 1), fs & 0xF, b0, b1, b2, b3]),
                Reg::Fpcr => Ok(vec![0xFD, 0xB5, b0, b1, b2, b3]),
                _ => Err(Error::Unsupported("fmov immediate target")),
            }
        }
        _ => Err(Error::Unsupported("fmov operands")),
    }
}

fn encode_fmov_load(mk: MemKind, f: u8, double: bool, hint: Hint) -> Result<Vec<u8>> {
    let hi = (f >> 4) & 1;
    let lo = f & 0xF;
    let base_reg = if double { 0xA0 } else { 0x20 };
    let fe_reg = if double { 0x40 } else { 0x20 };
    match mk {
        MemKind::Indirect(Reg::Sp) => Ok(vec![0xF9, (base_reg + 4) | hi, lo]),
        MemKind::Disp(Reg::Sp, disp) => {
            encode_fmov_disp_u((base_reg + 4) | hi, (fe_reg + 4) | hi, lo, disp, hint)
        }
        MemKind::Indirect(base) => {
            let rm = base.gpr_idx().ok_or(Error::Unsupported("fmov base"))?;
            Ok(vec![0xF9, base_reg | hi, (rm << 4) | lo])
        }
        MemKind::Disp(base, disp) => {
            let rm = base.gpr_idx().ok_or(Error::Unsupported("fmov base"))?;
            encode_fmov_disp_s(base_reg | hi, fe_reg | hi, (rm << 4) | lo, disp, hint)
        }
        MemKind::PostInc { base, disp } => {
            let rm = base.gpr_idx().ok_or(Error::Unsupported("fmov base"))?;
            match disp {
                None => Ok(vec![0xF9, (base_reg + 2) | hi, (rm << 4) | lo]),
                Some(d) => encode_fmov_disp_s(
                    (base_reg + 2) | hi,
                    (fe_reg + 2) | hi,
                    (rm << 4) | lo,
                    d,
                    hint,
                ),
            }
        }
        MemKind::Indexed { index, base } => {
            let ri = index.gpr_idx().ok_or(Error::Unsupported("fmov index"))?;
            let rm = base.gpr_idx().ok_or(Error::Unsupported("fmov base"))?;
            let op = if double { 0x47 } else { 0x27 };
            Ok(vec![0xFB, op, (ri << 4) | rm, (lo << 4) | (hi << 1)])
        }
        MemKind::Abs(_) => Err(Error::Unsupported("fmov absolute address")),
    }
}

fn encode_fmov_store(f: u8, mk: MemKind, double: bool, hint: Hint) -> Result<Vec<u8>> {
    let hi = (f >> 4) & 1;
    let lo = f & 0xF;
    let base_reg = if double { 0xB0 } else { 0x30 };
    let fe_reg = if double { 0x50 } else { 0x30 };
    match mk {
        MemKind::Indirect(Reg::Sp) => Ok(vec![0xF9, (base_reg + 4) | (hi << 1), lo << 4]),
        MemKind::Disp(Reg::Sp, disp) => encode_fmov_disp_u(
            (base_reg + 4) | (hi << 1),
            (fe_reg + 4) | (hi << 1),
            lo << 4,
            disp,
            hint,
        ),
        MemKind::Indirect(base) => {
            let rm = base.gpr_idx().ok_or(Error::Unsupported("fmov base"))?;
            Ok(vec![0xF9, base_reg | (hi << 1), (lo << 4) | rm])
        }
        MemKind::Disp(base, disp) => {
            let rm = base.gpr_idx().ok_or(Error::Unsupported("fmov base"))?;
            encode_fmov_disp_s(
                base_reg | (hi << 1),
                fe_reg | (hi << 1),
                (lo << 4) | rm,
                disp,
                hint,
            )
        }
        MemKind::PostInc { base, disp } => {
            let rm = base.gpr_idx().ok_or(Error::Unsupported("fmov base"))?;
            let op_short = (base_reg + 1) | (hi << 1);
            let op_fe = (fe_reg + 1) | (hi << 1);
            match disp {
                None => Ok(vec![0xF9, op_short, (lo << 4) | rm]),
                Some(d) => encode_fmov_disp_s(op_short, op_fe, (lo << 4) | rm, d, hint),
            }
        }
        MemKind::Indexed { index, base } => {
            let ri = index.gpr_idx().ok_or(Error::Unsupported("fmov index"))?;
            let rm = base.gpr_idx().ok_or(Error::Unsupported("fmov base"))?;
            let op = if double { 0x57 } else { 0x37 };
            Ok(vec![0xFB, op, (ri << 4) | rm, (lo << 4) | (hi << 1)])
        }
        MemKind::Abs(_) => Err(Error::Unsupported("fmov absolute address")),
    }
}

fn encode_fmov_disp_s(
    op_short: u8,
    op_fe: u8,
    byte2: u8,
    disp: i128,
    hint: Hint,
) -> Result<Vec<u8>> {
    if hint.allows(Hint::PrefixFB)
        && let Some(d8) = fits_s8(disp)
    {
        return Ok(vec![0xFB, op_short, byte2, d8]);
    }
    if hint.allows(Hint::PrefixFD)
        && let Some([b0, b1, b2]) = fits_s24(disp)
    {
        return Ok(vec![0xFD, op_short, byte2, b0, b1, b2]);
    }
    if hint.allows(Hint::PrefixFE)
        && let Some([b0, b1, b2, b3]) = fits_i32(disp)
    {
        return Ok(vec![0xFE, op_fe, byte2, b0, b1, b2, b3]);
    }
    Err(Error::ValueOutOfRange("fmov displacement"))
}

fn encode_fmov_disp_u(
    op_short: u8,
    op_fe: u8,
    byte2: u8,
    disp: i128,
    hint: Hint,
) -> Result<Vec<u8>> {
    if hint.allows(Hint::PrefixFB)
        && let Some(d8) = fits_u8(disp)
    {
        return Ok(vec![0xFB, op_short, byte2, d8]);
    }
    if hint.allows(Hint::PrefixFD)
        && let Some([b0, b1, b2]) = fits_u24(disp)
    {
        return Ok(vec![0xFD, op_short, byte2, b0, b1, b2]);
    }
    if hint.allows(Hint::PrefixFE)
        && let Some([b0, b1, b2, b3]) = fits_u32(disp)
    {
        return Ok(vec![0xFE, op_fe, byte2, b0, b1, b2, b3]);
    }
    Err(Error::ValueOutOfRange("fmov sp displacement"))
}

fn encode_fpu_bin(module: &AsmModule, base: u8, ops: &[Operand]) -> Result<Vec<u8>> {
    match ops {
        [a, b] => {
            if let Operand::Register(ra) = a {
                let r1 = crate::regs::parse_reg(module, ra)?;
                let r2 = reg_val(module, b)?;
                match (r1, r2) {
                    (Reg::Fs(f1), Reg::Fs(f2)) => Ok(vec![
                        0xF9,
                        base | (((f1 >> 4) & 1) << 1) | ((f2 >> 4) & 1),
                        ((f1 & 0xF) << 4) | (f2 & 0xF),
                    ]),
                    (Reg::Fd(f1), Reg::Fd(f2)) => Ok(vec![
                        0xF9,
                        (base | 0x80) | (((f1 >> 4) & 1) << 1) | ((f2 >> 4) & 1),
                        ((f1 & 0xF) << 4) | (f2 & 0xF),
                    ]),
                    _ => Err(Error::Unsupported("fpu 2-reg operands")),
                }
            } else {
                let [b0, b1, b2, b3] =
                    fits_i32(imm_val(a)?).ok_or(Error::ValueOutOfRange("fpu imm32"))?;
                let Reg::Fs(f) = reg_val(module, b)? else {
                    return Err(Error::Unsupported("fpu imm target"));
                };
                let hi = (f >> 4) & 1;
                let lo = f & 0xF;
                Ok(vec![
                    0xFE,
                    base | (hi << 1) | hi,
                    (lo << 4) | lo,
                    b0,
                    b1,
                    b2,
                    b3,
                ])
            }
        }
        [op1, op2, op3] => {
            if let Operand::Register(ra) = op1 {
                let r1 = crate::regs::parse_reg(module, ra)?;
                let r2 = reg_val(module, op2)?;
                let r3 = reg_val(module, op3)?;
                let (dbl, f1, f2, f3) = match (r1, r2, r3) {
                    (Reg::Fs(x), Reg::Fs(y), Reg::Fs(z)) => (0x00, x, y, z),
                    (Reg::Fd(x), Reg::Fd(y), Reg::Fd(z)) => (0x80, x, y, z),
                    _ => return Err(Error::Unsupported("fpu 3-reg operands")),
                };
                Ok(vec![
                    0xFB,
                    base | dbl,
                    ((f1 & 0xF) << 4) | (f2 & 0xF),
                    ((f3 & 0xF) << 4)
                        | (((f1 >> 4) & 1) << 3)
                        | (((f2 >> 4) & 1) << 2)
                        | (((f3 >> 4) & 1) << 1),
                ])
            } else {
                let [b0, b1, b2, b3] =
                    fits_i32(imm_val(op1)?).ok_or(Error::ValueOutOfRange("fpu imm32"))?;
                let (Reg::Fs(f1), Reg::Fs(f2)) = (reg_val(module, op2)?, reg_val(module, op3)?)
                else {
                    return Err(Error::Unsupported("fpu imm32 registers"));
                };
                Ok(vec![
                    0xFE,
                    base | (((f1 >> 4) & 1) << 1) | ((f2 >> 4) & 1),
                    ((f1 & 0xF) << 4) | (f2 & 0xF),
                    b0,
                    b1,
                    b2,
                    b3,
                ])
            }
        }
        _ => Err(Error::Malformed("operand count")),
    }
}

fn encode_fpu_fma(module: &AsmModule, base: u8, ops: &[Operand]) -> Result<Vec<u8>> {
    let [a, b, c, d] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let (Reg::Fs(f1), Reg::Fs(f2), Reg::Fs(f3), Reg::Fs(fa)) = (
        reg_val(module, a)?,
        reg_val(module, b)?,
        reg_val(module, c)?,
        reg_val(module, d)?,
    ) else {
        return Err(Error::Unsupported("fma operands"));
    };
    if fa >= 8 {
        return Err(Error::ValueOutOfRange("fma accumulator must be fs0..fs7"));
    }
    Ok(vec![
        0xFB,
        base | (fa & 3),
        ((f1 & 0xF) << 4) | (f2 & 0xF),
        ((f3 & 0xF) << 4)
            | (((f1 >> 4) & 1) << 3)
            | (((f2 >> 4) & 1) << 2)
            | (((f3 >> 4) & 1) << 1)
            | ((fa >> 2) & 1),
    ])
}

fn encode_fcmp(module: &AsmModule, ops: &[Operand]) -> Result<Vec<u8>> {
    let [a, b] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    if let Operand::Register(ra) = a {
        let r1 = crate::regs::parse_reg(module, ra)?;
        let r2 = reg_val(module, b)?;
        match (r1, r2) {
            (Reg::Fs(f1), Reg::Fs(f2)) => Ok(vec![
                0xF9,
                0x54 | (((f1 >> 4) & 1) << 1) | ((f2 >> 4) & 1),
                ((f1 & 0xF) << 4) | (f2 & 0xF),
            ]),
            (Reg::Fd(f1), Reg::Fd(f2)) => Ok(vec![
                0xF9,
                0xD4 | (((f1 >> 4) & 1) << 1) | ((f2 >> 4) & 1),
                ((f1 & 0xF) << 4) | (f2 & 0xF),
            ]),
            _ => Err(Error::Unsupported("fcmp register operands")),
        }
    } else {
        let [b0, b1, b2, b3] = fits_i32(imm_val(a)?).ok_or(Error::ValueOutOfRange("fcmp imm32"))?;
        let Reg::Fs(fs) = reg_val(module, b)? else {
            return Err(Error::Unsupported("fcmp imm target"));
        };
        Ok(vec![
            0xFE,
            0x35 | (((fs >> 4) & 1) << 1),
            (fs & 0xF) << 4,
            b0,
            b1,
            b2,
            b3,
        ])
    }
}

fn encode_fpu_unary(
    module: &AsmModule,
    unary_base: u8,
    binary_base: u8,
    ops: &[Operand],
) -> Result<Vec<u8>> {
    match ops {
        [a] => match reg_val(module, a)? {
            Reg::Fs(f) => Ok(vec![0xF9, unary_base | ((f >> 4) & 1), f & 0xF]),
            Reg::Fd(f) => Ok(vec![0xF9, (unary_base | 0x80) | ((f >> 4) & 1), f & 0xF]),
            _ => Err(Error::Unsupported("fpu unary operand")),
        },
        [a, b] => {
            let (dbl, f1, f2) = match (reg_val(module, a)?, reg_val(module, b)?) {
                (Reg::Fs(x), Reg::Fs(y)) => (0x00, x, y),
                (Reg::Fd(x), Reg::Fd(y)) => (0x80, x, y),
                _ => return Err(Error::Unsupported("fpu unary operands")),
            };
            Ok(vec![
                0xFB,
                binary_base | dbl,
                (f1 & 0xF) << 4,
                ((f2 & 0xF) << 4) | (((f1 >> 4) & 1) << 3) | (((f2 >> 4) & 1) << 1),
            ])
        }
        _ => Err(Error::Malformed("operand count")),
    }
}

fn encode_fpu_conv(module: &AsmModule, mnemonic: &str, ops: &[Operand]) -> Result<Vec<u8>> {
    let [a, b] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let r1 = reg_val(module, a)?;
    let r2 = reg_val(module, b)?;
    let (base, f1, f2) = match (mnemonic, r1, r2) {
        ("ftoi", Reg::Fs(x), Reg::Fs(y)) => (0x40, x, y),
        ("itof", Reg::Fs(x), Reg::Fs(y)) => (0x42, x, y),
        ("ftod", Reg::Fs(x), Reg::Fd(y)) => (0x52, x, y),
        ("dtof", Reg::Fd(x), Reg::Fs(y)) => (0x56, x, y),
        _ => return Err(Error::Unsupported("fpu conversion operands")),
    };
    Ok(vec![
        0xFB,
        base,
        (f1 & 0xF) << 4,
        ((f2 & 0xF) << 4) | (((f1 >> 4) & 1) << 3) | (((f2 >> 4) & 1) << 1),
    ])
}

fn find_index(table: &[&str], target: &str) -> Option<u8> {
    table
        .iter()
        .position(|item| *item == target)
        .and_then(|idx| u8::try_from(idx).ok())
}
