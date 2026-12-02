//! Clean-room SPARC V8/V9 GAS instruction encoder.

use alloc::vec::Vec;

use crate::error::{Error, ErrorKind, Result};
use crate::operand::{AddrIndex, AsiSpec, Mem, Operand, SymExpr, parse};
use crate::reg::{RegClass, Register};
use crate::reloc::{Encoded, RelocKind, RelocReq};

const NOP_WORD: u32 = 0x0100_0000;
const RETL_WORD: u32 = 0x81c3_e008;
const RET_WORD: u32 = 0x81c7_e008;
const RESTORE_WORD: u32 = 0x81e8_0000;
const SAVE_WORD: u32 = 0x81e0_0000;
const DONE_WORD: u32 = 0x81f0_0000;
const RETRY_WORD: u32 = 0x83f0_0000;
const FLUSHW_WORD: u32 = 0x8158_0000;
const SAVED_WORD: u32 = 0x8188_0000;
const RESTORED_WORD: u32 = 0x8388_0000;
const STBAR_WORD: u32 = 0x8143_c000;

/// Encodes a single SPARC V8/V9 instruction (or synthetic sequence) into big-endian bytes.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand text is malformed, an operand
/// names an invalid register, an immediate is out of range, or the instruction requires a
/// symbolic relocation.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let encoded = encode_inner(mnemonic, operands, false)?;
    Ok(encoded.bytes)
}

/// Encodes a SPARC V8/V9 instruction or synthetic sequence with ELF relocation requests.
///
/// Supports symbolic operands including `%hi`, `%lo`, `%hh`, `%hm`, `%lm`, `%h44`, `%m44`,
/// `%l44`, `%pc22`, `%pc10`, `%got22`, `%got10`, `%got13`, branch targets, and `call` targets.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, operands are malformed, or an immediate is
/// out of range.
pub fn encode_with_relocs(mnemonic: &str, operands: &str) -> Result<Encoded> {
    encode_inner(mnemonic, operands, true)
}

fn encode_inner(mnemonic: &str, operands: &str, allow_relocs: bool) -> Result<Encoded> {
    let lower = mnemonic.trim().to_ascii_lowercase();
    let ops = parse(operands)?;
    let mut words = Vec::with_capacity(2);
    let mut relocations = Vec::new();
    encode_mnemonic(&lower, &ops, allow_relocs, &mut words, &mut relocations)?;
    let mut bytes = Vec::with_capacity(words.len() * 4);
    for word in words {
        bytes.extend_from_slice(&word.to_be_bytes());
    }
    Ok(Encoded { bytes, relocations })
}

#[derive(Clone, Copy)]
struct BranchMods {
    annul: bool,
    predict: Option<bool>,
}

fn split_branch_mods(mnemonic: &str) -> (&str, BranchMods) {
    let mut parts = mnemonic.split(',');
    let base = parts.next().unwrap_or(mnemonic);
    let mut mods = BranchMods {
        annul: false,
        predict: None,
    };
    for suffix in parts {
        match suffix {
            "a" => mods.annul = true,
            "pt" => mods.predict = Some(true),
            "pn" => mods.predict = Some(false),
            _ => {
                return (
                    mnemonic,
                    BranchMods {
                        annul: false,
                        predict: None,
                    },
                );
            }
        }
    }
    (base, mods)
}

#[expect(
    clippy::too_many_lines,
    reason = "central SPARC V8/V9 mnemonic dispatcher mirrors the ISA opcode groups"
)]
fn encode_mnemonic(
    mnemonic: &str,
    ops: &[Operand],
    allow_relocs: bool,
    words: &mut Vec<u32>,
    relocs: &mut Vec<RelocReq>,
) -> Result<()> {
    match mnemonic {
        "insn" | ".word" | ".inst" => {
            expect_len(ops, 1)?;
            let val = imm_operand(ops, 0)?;
            let word =
                u32::try_from(val).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?;
            words.push(word);
            return Ok(());
        }
        "nop" => return emit_fixed(ops, NOP_WORD, words),
        "retl" => return emit_fixed(ops, RETL_WORD, words),
        "ret" => return emit_fixed(ops, RET_WORD, words),
        "done" => return emit_fixed(ops, DONE_WORD, words),
        "retry" => return emit_fixed(ops, RETRY_WORD, words),
        "flushw" => return emit_fixed(ops, FLUSHW_WORD, words),
        "saved" => return emit_fixed(ops, SAVED_WORD, words),
        "restored" => return emit_fixed(ops, RESTORED_WORD, words),
        "stbar" => return emit_fixed(ops, STBAR_WORD, words),
        "save" if ops.is_empty() => {
            words.push(SAVE_WORD);
            return Ok(());
        }
        "restore" if ops.is_empty() => {
            words.push(RESTORE_WORD);
            return Ok(());
        }
        "sethi" => return encode_sethi(ops, allow_relocs, words, relocs),
        "set" | "setuw" | "setsw" => return encode_set(ops, allow_relocs, words, relocs),
        "call" => return encode_call(ops, allow_relocs, words, relocs),
        "jmpl" => return encode_jmpl(ops, allow_relocs, words, relocs),
        "jmp" => return encode_jmp(ops, allow_relocs, words, relocs),
        "return" => return encode_return(ops, allow_relocs, words, relocs),
        "flush" => return encode_flush(ops, allow_relocs, words, relocs),
        "membar" => return encode_membar(ops, words),
        "sir" => return encode_sir(ops, words),
        "rd" => return encode_rd(ops, words),
        "wr" => return encode_wr(ops, allow_relocs, words, relocs),
        "rdpr" => return encode_rdpr(ops, words),
        "wrpr" => return encode_wrpr(ops, allow_relocs, words, relocs),
        "mov" => return encode_mov(ops, allow_relocs, words, relocs),
        "cmp" => return encode_cmp(ops, allow_relocs, words, relocs),
        "tst" => return encode_tst(ops, words),
        "clr" => return encode_clr(ops, allow_relocs, words, relocs),
        "clrb" => return encode_clr_mem(0x05, ops, allow_relocs, words, relocs),
        "clrh" => return encode_clr_mem(0x06, ops, allow_relocs, words, relocs),
        "clrx" => return encode_clr_mem(0x0e, ops, allow_relocs, words, relocs),
        "clruw" => return encode_shift_unary(0x26, ops, words),
        "signx" => return encode_shift_unary(0x27, ops, words),
        "neg" => return encode_neg(ops, words),
        "not" => return encode_not(ops, words),
        "inc" => return encode_inc_dec(0x00, ops, allow_relocs, words, relocs),
        "inccc" => return encode_inc_dec(0x10, ops, allow_relocs, words, relocs),
        "dec" => return encode_inc_dec(0x04, ops, allow_relocs, words, relocs),
        "deccc" => return encode_inc_dec(0x14, ops, allow_relocs, words, relocs),
        "bset" => return encode_bit_synth(0x02, ops, allow_relocs, words, relocs),
        "bclr" => return encode_bit_synth(0x05, ops, allow_relocs, words, relocs),
        "btog" => return encode_bit_synth(0x03, ops, allow_relocs, words, relocs),
        "btst" => return encode_btst(ops, allow_relocs, words, relocs),
        "popc" => return encode_popc(ops, allow_relocs, words, relocs),
        "cas" => return encode_cas(0x3c, Some(0x80), ops, words),
        "casx" => return encode_cas(0x3e, Some(0x80), ops, words),
        "casl" => return encode_cas(0x3c, Some(0x88), ops, words),
        "casxl" => return encode_cas(0x3e, Some(0x88), ops, words),
        "casa" => return encode_cas(0x3c, None, ops, words),
        "casxa" => return encode_cas(0x3e, None, ops, words),
        "prefetch" => return encode_prefetch(ops, allow_relocs, words, relocs),
        _ => {}
    }

    if let Some((op3, kind)) = lookup_int_op(mnemonic) {
        return encode_int(op3, kind, ops, allow_relocs, words, relocs);
    }

    if let Some(cond) = lookup_trap_cond(mnemonic) {
        return encode_trap(cond, ops, words);
    }

    if let Some(word) = try_encode_load_store(mnemonic, ops, allow_relocs, relocs)? {
        words.push(word);
        return Ok(());
    }

    if let Some(word) = try_encode_fp(mnemonic, ops)? {
        words.push(word);
        return Ok(());
    }

    if let Some(word) = try_encode_movcc_or_movr(mnemonic, ops)? {
        words.push(word);
        return Ok(());
    }

    if let Some(word) = try_encode_fmovcc(mnemonic, ops)? {
        words.push(word);
        return Ok(());
    }

    let (base, mods) = split_branch_mods(mnemonic);
    if let Some(rcond) = lookup_rcond(base) {
        return encode_bpr(rcond, mods, ops, allow_relocs, words, relocs);
    }
    if let Some(cond) = lookup_int_branch_cond(base) {
        return encode_int_branch(cond, mods, ops, allow_relocs, words, relocs);
    }
    if let Some(cond) = lookup_fp_branch_cond(base) {
        return encode_fp_branch(cond, mods, ops, allow_relocs, words, relocs);
    }

    Err(Error::new(ErrorKind::UnknownMnemonic))
}

fn emit_fixed(ops: &[Operand], word: u32, words: &mut Vec<u32>) -> Result<()> {
    expect_len(ops, 0)?;
    words.push(word);
    Ok(())
}

fn expect_len(ops: &[Operand], expected: usize) -> Result<()> {
    if ops.len() == expected {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::OperandCount))
    }
}

fn gpr_at(ops: &[Operand], index: usize) -> Result<u8> {
    match ops.get(index) {
        Some(Operand::Reg(reg)) if matches!(reg.class, RegClass::Gpr) => Ok(reg.index),
        _ => Err(Error::new(ErrorKind::InvalidOperand)),
    }
}

fn fpr_at(ops: &[Operand], index: usize) -> Result<Register> {
    match ops.get(index) {
        Some(Operand::Reg(reg)) if matches!(reg.class, RegClass::Fpr) => Ok(*reg),
        _ => Err(Error::new(ErrorKind::InvalidOperand)),
    }
}

fn imm_operand(ops: &[Operand], index: usize) -> Result<i128> {
    match ops.get(index) {
        Some(Operand::Imm(val)) => Ok(*val),
        _ => Err(Error::new(ErrorKind::InvalidOperand)),
    }
}

fn mem_at(ops: &[Operand], index: usize) -> Result<&Mem> {
    match ops.get(index) {
        Some(Operand::Mem(mem)) => Ok(mem),
        _ => Err(Error::new(ErrorKind::InvalidOperand)),
    }
}

fn format3_reg(op: u32, rd: u8, op3: u8, rs1: u8, rs2: u8) -> u32 {
    (op << 30)
        | (u32::from(rd) << 25)
        | (u32::from(op3) << 19)
        | (u32::from(rs1) << 14)
        | u32::from(rs2)
}

fn format3_simm13(op: u32, rd: u8, op3: u8, rs1: u8, simm13: i128) -> Result<u32> {
    if !(-4096..=4095).contains(&simm13) {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "range-checked above to signed 13-bit integer"
    )]
    let bits = (simm13 as i32 as u32) & 0x1fff;
    Ok((op << 30)
        | (u32::from(rd) << 25)
        | (u32::from(op3) << 19)
        | (u32::from(rs1) << 14)
        | (1 << 13)
        | bits)
}

fn push_reloc(
    allow_relocs: bool,
    offset: usize,
    kind: RelocKind,
    sym: &SymExpr,
    relocs: &mut Vec<RelocReq>,
) -> Result<()> {
    if !allow_relocs {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    relocs.push(RelocReq {
        offset,
        kind,
        symbol: sym.symbol.clone(),
        addend: sym.addend,
    });
    Ok(())
}

fn emit_op2_format3(
    rd: u8,
    op3: u8,
    rs1: u8,
    operand: &Operand,
    allow_relocs: bool,
    words: &mut Vec<u32>,
    relocs: &mut Vec<RelocReq>,
) -> Result<()> {
    let word = match operand {
        Operand::Reg(reg) if matches!(reg.class, RegClass::Gpr) => {
            format3_reg(0x2, rd, op3, rs1, reg.index)
        }
        Operand::Imm(val) => format3_simm13(0x2, rd, op3, rs1, *val)?,
        Operand::Sym(sym) => {
            let kind = sym
                .reloc
                .filter(|k| {
                    matches!(
                        k,
                        RelocKind::Lo10
                            | RelocKind::Hm10
                            | RelocKind::L44
                            | RelocKind::Pc10
                            | RelocKind::Got10
                            | RelocKind::Got13
                            | RelocKind::GdopLox10
                    )
                })
                .ok_or_else(|| Error::new(ErrorKind::InvalidOperand))?;
            push_reloc(allow_relocs, words.len() * 4, kind, sym, relocs)?;
            format3_simm13(0x2, rd, op3, rs1, 0)?
        }
        _ => return Err(Error::new(ErrorKind::InvalidOperand)),
    };
    words.push(word);
    Ok(())
}

fn encode_mem_format3(
    op: u32,
    rd: u8,
    op3: u8,
    mem: &Mem,
    allow_relocs: bool,
    offset: usize,
    relocs: &mut Vec<RelocReq>,
) -> Result<u32> {
    if mem.asi.is_some() {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    match &mem.index {
        AddrIndex::Reg(rs2) => Ok(format3_reg(op, rd, op3, mem.base, *rs2)),
        AddrIndex::Imm(disp) => format3_simm13(op, rd, op3, mem.base, *disp),
        AddrIndex::Sym(sym) => {
            let kind = sym
                .reloc
                .filter(|k| {
                    matches!(
                        k,
                        RelocKind::Lo10
                            | RelocKind::Hm10
                            | RelocKind::L44
                            | RelocKind::Pc10
                            | RelocKind::Got10
                            | RelocKind::Got13
                            | RelocKind::GdopLox10
                            | RelocKind::Gdop
                    )
                })
                .ok_or_else(|| Error::new(ErrorKind::InvalidOperand))?;
            push_reloc(allow_relocs, offset, kind, sym, relocs)?;
            format3_simm13(op, rd, op3, mem.base, 0)
        }
    }
}

fn encode_sethi(
    ops: &[Operand],
    allow_relocs: bool,
    words: &mut Vec<u32>,
    relocs: &mut Vec<RelocReq>,
) -> Result<()> {
    let [first, _] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd = gpr_at(ops, 1)?;
    let imm22 = match first {
        Operand::Imm(val) => {
            if !(0..=0x3f_ffff).contains(val) {
                return Err(Error::new(ErrorKind::ImmediateOutOfRange));
            }
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "range-checked above to 22-bit unsigned integer"
            )]
            {
                *val as u32
            }
        }
        Operand::Sym(sym) => {
            let kind = sym
                .reloc
                .filter(|k| {
                    matches!(
                        k,
                        RelocKind::Hi22
                            | RelocKind::Hh22
                            | RelocKind::Lm22
                            | RelocKind::H44
                            | RelocKind::M44
                            | RelocKind::Pc22
                            | RelocKind::Got22
                            | RelocKind::GdopHix22
                    )
                })
                .ok_or_else(|| Error::new(ErrorKind::InvalidOperand))?;
            push_reloc(allow_relocs, words.len() * 4, kind, sym, relocs)?;
            0
        }
        _ => return Err(Error::new(ErrorKind::InvalidOperand)),
    };
    words.push((u32::from(rd) << 25) | (0x4 << 22) | imm22);
    Ok(())
}

fn encode_set(
    ops: &[Operand],
    allow_relocs: bool,
    words: &mut Vec<u32>,
    relocs: &mut Vec<RelocReq>,
) -> Result<()> {
    let [first, _] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd = gpr_at(ops, 1)?;
    match first {
        Operand::Imm(val) => {
            if (-4096..=4095).contains(val) {
                words.push(format3_simm13(0x2, rd, 0x02, 0, *val)?);
                return Ok(());
            }
            if !(-0x8000_0000_i128..=0xffff_ffff_i128).contains(val) {
                return Err(Error::new(ErrorKind::ImmediateOutOfRange));
            }
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "range-checked above to 32-bit signed or unsigned integer"
            )]
            let raw = *val as u32;
            let hi = raw >> 10;
            let lo = raw & 0x3ff;
            words.push((u32::from(rd) << 25) | (0x4 << 22) | hi);
            if lo != 0 {
                words.push(format3_simm13(0x2, rd, 0x02, rd, i128::from(lo))?);
            }
            Ok(())
        }
        Operand::Sym(sym) if sym.reloc.is_none() => {
            push_reloc(allow_relocs, words.len() * 4, RelocKind::Hi22, sym, relocs)?;
            words.push((u32::from(rd) << 25) | (0x4 << 22));
            push_reloc(allow_relocs, words.len() * 4, RelocKind::Lo10, sym, relocs)?;
            words.push(format3_simm13(0x2, rd, 0x02, rd, 0)?);
            Ok(())
        }
        _ => Err(Error::new(ErrorKind::InvalidOperand)),
    }
}

fn encode_call(
    ops: &[Operand],
    allow_relocs: bool,
    words: &mut Vec<u32>,
    relocs: &mut Vec<RelocReq>,
) -> Result<()> {
    if ops.len() != 1 && ops.len() != 2 {
        return Err(Error::new(ErrorKind::OperandCount));
    }
    match ops.first() {
        Some(Operand::Imm(disp)) => {
            let field = signed_word_disp(*disp, 30)?;
            words.push((0x1 << 30) | field);
            Ok(())
        }
        Some(Operand::Sym(sym)) => {
            let kind = match sym.reloc {
                None => RelocKind::WDisp30,
                Some(RelocKind::WPlt30) => RelocKind::WPlt30,
                Some(_) => return Err(Error::new(ErrorKind::InvalidOperand)),
            };
            push_reloc(allow_relocs, words.len() * 4, kind, sym, relocs)?;
            words.push(0x1 << 30);
            Ok(())
        }
        Some(Operand::Reg(reg)) if matches!(reg.class, RegClass::Gpr) => {
            words.push(format3_reg(0x2, 15, 0x38, reg.index, 0));
            Ok(())
        }
        Some(Operand::Mem(mem)) => {
            let word =
                encode_mem_format3(0x2, 15, 0x38, mem, allow_relocs, words.len() * 4, relocs)?;
            words.push(word);
            Ok(())
        }
        _ => Err(Error::new(ErrorKind::InvalidOperand)),
    }
}

fn encode_jmpl(
    ops: &[Operand],
    allow_relocs: bool,
    words: &mut Vec<u32>,
    relocs: &mut Vec<RelocReq>,
) -> Result<()> {
    expect_len(ops, 2)?;
    let rd = gpr_at(ops, 1)?;
    let word = encode_addr_operand(
        0x2,
        rd,
        0x38,
        ops.first(),
        allow_relocs,
        words.len() * 4,
        relocs,
    )?;
    words.push(word);
    Ok(())
}

fn encode_jmp(
    ops: &[Operand],
    allow_relocs: bool,
    words: &mut Vec<u32>,
    relocs: &mut Vec<RelocReq>,
) -> Result<()> {
    expect_len(ops, 1)?;
    let word = encode_addr_operand(
        0x2,
        0,
        0x38,
        ops.first(),
        allow_relocs,
        words.len() * 4,
        relocs,
    )?;
    words.push(word);
    Ok(())
}

fn encode_return(
    ops: &[Operand],
    allow_relocs: bool,
    words: &mut Vec<u32>,
    relocs: &mut Vec<RelocReq>,
) -> Result<()> {
    expect_len(ops, 1)?;
    let word = encode_addr_operand(
        0x2,
        0,
        0x39,
        ops.first(),
        allow_relocs,
        words.len() * 4,
        relocs,
    )?;
    words.push(word);
    Ok(())
}

fn encode_flush(
    ops: &[Operand],
    allow_relocs: bool,
    words: &mut Vec<u32>,
    relocs: &mut Vec<RelocReq>,
) -> Result<()> {
    expect_len(ops, 1)?;
    let word = encode_addr_operand(
        0x2,
        0,
        0x3b,
        ops.first(),
        allow_relocs,
        words.len() * 4,
        relocs,
    )?;
    words.push(word);
    Ok(())
}

fn encode_addr_operand(
    op: u32,
    rd: u8,
    op3: u8,
    operand: Option<&Operand>,
    allow_relocs: bool,
    offset: usize,
    relocs: &mut Vec<RelocReq>,
) -> Result<u32> {
    match operand {
        Some(Operand::Mem(mem)) => {
            encode_mem_format3(op, rd, op3, mem, allow_relocs, offset, relocs)
        }
        Some(Operand::Reg(reg)) if matches!(reg.class, RegClass::Gpr) => {
            Ok(format3_reg(op, rd, op3, reg.index, 0))
        }
        Some(Operand::Imm(disp)) => format3_simm13(op, rd, op3, 0, *disp),
        _ => Err(Error::new(ErrorKind::InvalidOperand)),
    }
}

fn encode_membar(ops: &[Operand], words: &mut Vec<u32>) -> Result<()> {
    expect_len(ops, 1)?;
    let mask = imm_operand(ops, 0)?;
    if !(0..=0x7f).contains(&mask) {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "range-checked above to 7-bit unsigned mask"
    )]
    let bits = mask as u32;
    words.push((0x2 << 30) | (0x28 << 19) | (15 << 14) | (1 << 13) | bits);
    Ok(())
}

fn encode_sir(ops: &[Operand], words: &mut Vec<u32>) -> Result<()> {
    expect_len(ops, 1)?;
    let val = imm_operand(ops, 0)?;
    words.push(format3_simm13(0x2, 15, 0x30, 0, val)?);
    Ok(())
}

fn encode_rd(ops: &[Operand], words: &mut Vec<u32>) -> Result<()> {
    expect_len(ops, 2)?;
    let asr = match ops.first() {
        Some(Operand::Reg(reg)) if matches!(reg.class, RegClass::Asr) => reg.index,
        _ => return Err(Error::new(ErrorKind::InvalidOperand)),
    };
    let rd = gpr_at(ops, 1)?;
    words.push(format3_reg(0x2, rd, 0x28, asr, 0));
    Ok(())
}

fn encode_wr(
    ops: &[Operand],
    allow_relocs: bool,
    words: &mut Vec<u32>,
    relocs: &mut Vec<RelocReq>,
) -> Result<()> {
    let [_, op2, dst] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rs1 = gpr_at(ops, 0)?;
    let asr = match dst {
        Operand::Reg(reg) if matches!(reg.class, RegClass::Asr) => reg.index,
        _ => return Err(Error::new(ErrorKind::InvalidOperand)),
    };
    emit_op2_format3(asr, 0x30, rs1, op2, allow_relocs, words, relocs)
}

fn encode_rdpr(ops: &[Operand], words: &mut Vec<u32>) -> Result<()> {
    expect_len(ops, 2)?;
    let pr = match ops.first() {
        Some(Operand::Reg(reg)) if matches!(reg.class, RegClass::Pr) => reg.index,
        _ => return Err(Error::new(ErrorKind::InvalidOperand)),
    };
    let rd = gpr_at(ops, 1)?;
    words.push(format3_reg(0x2, rd, 0x2a, pr, 0));
    Ok(())
}

fn encode_wrpr(
    ops: &[Operand],
    allow_relocs: bool,
    words: &mut Vec<u32>,
    relocs: &mut Vec<RelocReq>,
) -> Result<()> {
    let [_, op2, dst] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rs1 = gpr_at(ops, 0)?;
    let pr = match dst {
        Operand::Reg(reg) if matches!(reg.class, RegClass::Pr) => reg.index,
        _ => return Err(Error::new(ErrorKind::InvalidOperand)),
    };
    emit_op2_format3(pr, 0x32, rs1, op2, allow_relocs, words, relocs)
}

fn encode_mov(
    ops: &[Operand],
    allow_relocs: bool,
    words: &mut Vec<u32>,
    relocs: &mut Vec<RelocReq>,
) -> Result<()> {
    let [src, dst] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    if let Operand::Reg(reg) = src
        && matches!(reg.class, RegClass::Asr)
    {
        let rd = gpr_at(ops, 1)?;
        words.push(format3_reg(0x2, rd, 0x28, reg.index, 0));
        return Ok(());
    }
    if let Operand::Reg(reg) = dst
        && matches!(reg.class, RegClass::Asr)
    {
        return emit_op2_format3(reg.index, 0x30, 0, src, allow_relocs, words, relocs);
    }
    let rd = gpr_at(ops, 1)?;
    emit_op2_format3(rd, 0x02, 0, src, allow_relocs, words, relocs)
}

fn encode_cmp(
    ops: &[Operand],
    allow_relocs: bool,
    words: &mut Vec<u32>,
    relocs: &mut Vec<RelocReq>,
) -> Result<()> {
    let [_, op2] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rs1 = gpr_at(ops, 0)?;
    emit_op2_format3(0, 0x14, rs1, op2, allow_relocs, words, relocs)
}

fn encode_tst(ops: &[Operand], words: &mut Vec<u32>) -> Result<()> {
    expect_len(ops, 1)?;
    let rs = gpr_at(ops, 0)?;
    words.push(format3_reg(0x2, 0, 0x12, 0, rs));
    Ok(())
}

fn encode_clr(
    ops: &[Operand],
    allow_relocs: bool,
    words: &mut Vec<u32>,
    relocs: &mut Vec<RelocReq>,
) -> Result<()> {
    expect_len(ops, 1)?;
    match ops.first() {
        Some(Operand::Reg(reg)) if matches!(reg.class, RegClass::Gpr) => {
            words.push(format3_reg(0x2, reg.index, 0x02, 0, 0));
            Ok(())
        }
        Some(Operand::Mem(mem)) => {
            let word =
                encode_mem_format3(0x3, 0, 0x04, mem, allow_relocs, words.len() * 4, relocs)?;
            words.push(word);
            Ok(())
        }
        _ => Err(Error::new(ErrorKind::InvalidOperand)),
    }
}

fn encode_clr_mem(
    op3: u8,
    ops: &[Operand],
    allow_relocs: bool,
    words: &mut Vec<u32>,
    relocs: &mut Vec<RelocReq>,
) -> Result<()> {
    expect_len(ops, 1)?;
    let mem = mem_at(ops, 0)?;
    let word = encode_mem_format3(0x3, 0, op3, mem, allow_relocs, words.len() * 4, relocs)?;
    words.push(word);
    Ok(())
}

fn encode_shift_unary(op3: u8, ops: &[Operand], words: &mut Vec<u32>) -> Result<()> {
    let (rs, rd) = match ops.len() {
        1 => {
            let r = gpr_at(ops, 0)?;
            (r, r)
        }
        2 => (gpr_at(ops, 0)?, gpr_at(ops, 1)?),
        _ => return Err(Error::new(ErrorKind::OperandCount)),
    };
    words
        .push((0x2 << 30) | (u32::from(rd) << 25) | (u32::from(op3) << 19) | (u32::from(rs) << 14));
    Ok(())
}

fn encode_neg(ops: &[Operand], words: &mut Vec<u32>) -> Result<()> {
    let (rs, rd) = match ops.len() {
        1 => {
            let r = gpr_at(ops, 0)?;
            (r, r)
        }
        2 => (gpr_at(ops, 0)?, gpr_at(ops, 1)?),
        _ => return Err(Error::new(ErrorKind::OperandCount)),
    };
    words.push(format3_reg(0x2, rd, 0x04, 0, rs));
    Ok(())
}

fn encode_not(ops: &[Operand], words: &mut Vec<u32>) -> Result<()> {
    let (rs, rd) = match ops.len() {
        1 => {
            let r = gpr_at(ops, 0)?;
            (r, r)
        }
        2 => (gpr_at(ops, 0)?, gpr_at(ops, 1)?),
        _ => return Err(Error::new(ErrorKind::OperandCount)),
    };
    words.push(format3_reg(0x2, rd, 0x07, rs, 0));
    Ok(())
}

fn encode_inc_dec(
    op3: u8,
    ops: &[Operand],
    allow_relocs: bool,
    words: &mut Vec<u32>,
    relocs: &mut Vec<RelocReq>,
) -> Result<()> {
    match ops {
        [Operand::Reg(reg)] if matches!(reg.class, RegClass::Gpr) => {
            words.push(format3_simm13(0x2, reg.index, op3, reg.index, 1)?);
            Ok(())
        }
        [val, Operand::Reg(reg)] if matches!(reg.class, RegClass::Gpr) => {
            emit_op2_format3(reg.index, op3, reg.index, val, allow_relocs, words, relocs)
        }
        [_] | [_, _] => Err(Error::new(ErrorKind::InvalidOperand)),
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn encode_bit_synth(
    op3: u8,
    ops: &[Operand],
    allow_relocs: bool,
    words: &mut Vec<u32>,
    relocs: &mut Vec<RelocReq>,
) -> Result<()> {
    let [mask, _] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd = gpr_at(ops, 1)?;
    emit_op2_format3(rd, op3, rd, mask, allow_relocs, words, relocs)
}

fn encode_btst(
    ops: &[Operand],
    allow_relocs: bool,
    words: &mut Vec<u32>,
    relocs: &mut Vec<RelocReq>,
) -> Result<()> {
    let [mask, _] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rs1 = gpr_at(ops, 1)?;
    emit_op2_format3(0, 0x11, rs1, mask, allow_relocs, words, relocs)
}

fn encode_popc(
    ops: &[Operand],
    allow_relocs: bool,
    words: &mut Vec<u32>,
    relocs: &mut Vec<RelocReq>,
) -> Result<()> {
    let [src, _] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd = gpr_at(ops, 1)?;
    emit_op2_format3(rd, 0x2e, 0, src, allow_relocs, words, relocs)
}

fn encode_cas(op3: u8, fixed_asi: Option<u8>, ops: &[Operand], words: &mut Vec<u32>) -> Result<()> {
    expect_len(ops, 3)?;
    let mem = mem_at(ops, 0)?;
    if !matches!(mem.index, AddrIndex::Imm(0)) {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    let rs2 = gpr_at(ops, 1)?;
    let rd = gpr_at(ops, 2)?;
    let asi = match (fixed_asi, mem.asi) {
        (Some(val), None) => AsiSpec::Imm(val),
        (None, Some(spec)) => spec,
        _ => return Err(Error::new(ErrorKind::InvalidOperand)),
    };
    let word = match asi {
        AsiSpec::Imm(val) => {
            (0x3 << 30)
                | (u32::from(rd) << 25)
                | (u32::from(op3) << 19)
                | (u32::from(mem.base) << 14)
                | (u32::from(val) << 5)
                | u32::from(rs2)
        }
        AsiSpec::Reg => {
            (0x3 << 30)
                | (u32::from(rd) << 25)
                | (u32::from(op3) << 19)
                | (u32::from(mem.base) << 14)
                | (1 << 13)
                | u32::from(rs2)
        }
    };
    words.push(word);
    Ok(())
}

fn encode_prefetch(
    ops: &[Operand],
    allow_relocs: bool,
    words: &mut Vec<u32>,
    relocs: &mut Vec<RelocReq>,
) -> Result<()> {
    expect_len(ops, 2)?;
    let mem = mem_at(ops, 0)?;
    let fcn = imm_operand(ops, 1)?;
    if !(0..=31).contains(&fcn) {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "range-checked above to 5-bit unsigned prefetch function code"
    )]
    let rd = fcn as u8;
    let word = encode_mem_format3(0x3, rd, 0x2d, mem, allow_relocs, words.len() * 4, relocs)?;
    words.push(word);
    Ok(())
}

#[derive(Clone, Copy)]
enum IntKind {
    Alu,
    Shift32,
    Shift64,
}

fn lookup_int_op(mnemonic: &str) -> Option<(u8, IntKind)> {
    Some(match mnemonic {
        "add" => (0x00, IntKind::Alu),
        "and" => (0x01, IntKind::Alu),
        "or" => (0x02, IntKind::Alu),
        "xor" => (0x03, IntKind::Alu),
        "sub" => (0x04, IntKind::Alu),
        "andn" => (0x05, IntKind::Alu),
        "orn" => (0x06, IntKind::Alu),
        "xnor" => (0x07, IntKind::Alu),
        "addx" | "addc" => (0x08, IntKind::Alu),
        "mulx" => (0x09, IntKind::Alu),
        "umul" => (0x0a, IntKind::Alu),
        "smul" => (0x0b, IntKind::Alu),
        "subx" | "subc" => (0x0c, IntKind::Alu),
        "udivx" => (0x0d, IntKind::Alu),
        "udiv" => (0x0e, IntKind::Alu),
        "sdiv" => (0x0f, IntKind::Alu),
        "addcc" => (0x10, IntKind::Alu),
        "andcc" => (0x11, IntKind::Alu),
        "orcc" => (0x12, IntKind::Alu),
        "xorcc" => (0x13, IntKind::Alu),
        "subcc" => (0x14, IntKind::Alu),
        "andncc" => (0x15, IntKind::Alu),
        "orncc" => (0x16, IntKind::Alu),
        "xnorcc" => (0x17, IntKind::Alu),
        "addxcc" | "addccc" => (0x18, IntKind::Alu),
        "umulcc" => (0x1a, IntKind::Alu),
        "smulcc" => (0x1b, IntKind::Alu),
        "subxcc" | "subccc" => (0x1c, IntKind::Alu),
        "udivcc" => (0x1e, IntKind::Alu),
        "sdivcc" => (0x1f, IntKind::Alu),
        "taddcc" => (0x20, IntKind::Alu),
        "tsubcc" => (0x21, IntKind::Alu),
        "taddcctv" => (0x22, IntKind::Alu),
        "tsubcctv" => (0x23, IntKind::Alu),
        "mulscc" => (0x24, IntKind::Alu),
        "sll" => (0x25, IntKind::Shift32),
        "srl" => (0x26, IntKind::Shift32),
        "sra" => (0x27, IntKind::Shift32),
        "sllx" => (0x25, IntKind::Shift64),
        "srlx" => (0x26, IntKind::Shift64),
        "srax" => (0x27, IntKind::Shift64),
        "sdivx" => (0x2d, IntKind::Alu),
        "save" => (0x3c, IntKind::Alu),
        "restore" => (0x3d, IntKind::Alu),
        _ => return None,
    })
}

fn encode_int(
    op3: u8,
    kind: IntKind,
    ops: &[Operand],
    allow_relocs: bool,
    words: &mut Vec<u32>,
    relocs: &mut Vec<RelocReq>,
) -> Result<()> {
    let [_, op2, _] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rs1 = gpr_at(ops, 0)?;
    let rd = gpr_at(ops, 2)?;
    match kind {
        IntKind::Alu => emit_op2_format3(rd, op3, rs1, op2, allow_relocs, words, relocs),
        IntKind::Shift32 | IntKind::Shift64 => {
            let shift64 = matches!(kind, IntKind::Shift64);
            let x_bit = if shift64 { 1 << 12 } else { 0 };
            let base = (0x2 << 30)
                | (u32::from(rd) << 25)
                | (u32::from(op3) << 19)
                | (u32::from(rs1) << 14)
                | x_bit;
            let word = match op2 {
                Operand::Reg(reg) if matches!(reg.class, RegClass::Gpr) => {
                    base | u32::from(reg.index)
                }
                Operand::Imm(val) => {
                    let max = if shift64 { 63 } else { 31 };
                    if !(0..=max).contains(val) {
                        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
                    }
                    #[expect(
                        clippy::cast_possible_truncation,
                        clippy::cast_sign_loss,
                        reason = "range-checked above to 5- or 6-bit shift count"
                    )]
                    let amt = *val as u32;
                    base | (1 << 13) | amt
                }
                _ => return Err(Error::new(ErrorKind::InvalidOperand)),
            };
            words.push(word);
            Ok(())
        }
    }
}

fn lookup_int_cond(suffix: &str) -> Option<u8> {
    Some(match suffix {
        "n" => 0x0,
        "e" | "z" => 0x1,
        "le" => 0x2,
        "l" => 0x3,
        "leu" => 0x4,
        "cs" | "lu" => 0x5,
        "neg" => 0x6,
        "vs" => 0x7,
        "a" | "" => 0x8,
        "ne" | "nz" => 0x9,
        "g" => 0xa,
        "ge" => 0xb,
        "gu" => 0xc,
        "cc" | "geu" => 0xd,
        "pos" => 0xe,
        "vc" => 0xf,
        _ => return None,
    })
}

fn lookup_fp_cond(suffix: &str) -> Option<u8> {
    Some(match suffix {
        "n" => 0x0,
        "ne" | "nz" => 0x1,
        "lg" => 0x2,
        "ul" => 0x3,
        "l" => 0x4,
        "ug" => 0x5,
        "g" => 0x6,
        "u" => 0x7,
        "a" => 0x8,
        "e" | "z" => 0x9,
        "ue" => 0xa,
        "ge" => 0xb,
        "uge" => 0xc,
        "le" => 0xd,
        "ule" => 0xe,
        "o" => 0xf,
        _ => return None,
    })
}

fn lookup_rcond(mnemonic: &str) -> Option<u8> {
    Some(match mnemonic {
        "brz" | "bre" => 0x1,
        "brlez" => 0x2,
        "brlz" => 0x3,
        "brnz" | "brne" => 0x5,
        "brgz" => 0x6,
        "brgez" => 0x7,
        _ => return None,
    })
}

fn lookup_int_branch_cond(mnemonic: &str) -> Option<u8> {
    let suffix = mnemonic.strip_prefix('b')?;
    lookup_int_cond(suffix)
}

fn lookup_fp_branch_cond(mnemonic: &str) -> Option<u8> {
    let suffix = mnemonic.strip_prefix("fb")?;
    lookup_fp_cond(suffix)
}

fn lookup_trap_cond(mnemonic: &str) -> Option<u8> {
    let suffix = mnemonic.strip_prefix('t')?;
    lookup_int_cond(suffix)
}

fn signed_word_disp(bytes: i128, bits: u32) -> Result<u32> {
    if bytes % 4 != 0 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let words = bytes / 4;
    let min = -(1_i128 << (bits - 1));
    let max = (1_i128 << (bits - 1)) - 1;
    if !(min..=max).contains(&words) {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let mask = (1_i128 << bits) - 1;
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "range-checked above and masked to bits <= 30"
    )]
    Ok((words & mask) as u32)
}

fn encode_int_branch(
    cond: u8,
    mods: BranchMods,
    ops: &[Operand],
    allow_relocs: bool,
    words: &mut Vec<u32>,
    relocs: &mut Vec<RelocReq>,
) -> Result<()> {
    let a = u32::from(mods.annul) << 29;
    match ops {
        [target] if mods.predict.is_none() => {
            let disp = match target {
                Operand::Imm(val) => signed_word_disp(*val, 22)?,
                Operand::Sym(sym) if sym.reloc.is_none() => {
                    push_reloc(
                        allow_relocs,
                        words.len() * 4,
                        RelocKind::WDisp22,
                        sym,
                        relocs,
                    )?;
                    0
                }
                _ => return Err(Error::new(ErrorKind::InvalidOperand)),
            };
            words.push(a | (u32::from(cond) << 25) | (0x2 << 22) | disp);
            Ok(())
        }
        [Operand::Reg(cc), target] if matches!(cc.class, RegClass::Icc) => {
            let p = u32::from(mods.predict.unwrap_or(true)) << 19;
            let disp = match target {
                Operand::Imm(val) => signed_word_disp(*val, 19)?,
                Operand::Sym(sym) if sym.reloc.is_none() => {
                    push_reloc(
                        allow_relocs,
                        words.len() * 4,
                        RelocKind::WDisp19,
                        sym,
                        relocs,
                    )?;
                    0
                }
                _ => return Err(Error::new(ErrorKind::InvalidOperand)),
            };
            words.push(
                a | (u32::from(cond) << 25) | (0x1 << 22) | (u32::from(cc.index) << 20) | p | disp,
            );
            Ok(())
        }
        [_] | [_, _] => Err(Error::new(ErrorKind::InvalidOperand)),
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn encode_fp_branch(
    cond: u8,
    mods: BranchMods,
    ops: &[Operand],
    allow_relocs: bool,
    words: &mut Vec<u32>,
    relocs: &mut Vec<RelocReq>,
) -> Result<()> {
    let a = u32::from(mods.annul) << 29;
    match ops {
        [target] if mods.predict.is_none() => {
            let disp = match target {
                Operand::Imm(val) => signed_word_disp(*val, 22)?,
                Operand::Sym(sym) if sym.reloc.is_none() => {
                    push_reloc(
                        allow_relocs,
                        words.len() * 4,
                        RelocKind::WDisp22,
                        sym,
                        relocs,
                    )?;
                    0
                }
                _ => return Err(Error::new(ErrorKind::InvalidOperand)),
            };
            words.push(a | (u32::from(cond) << 25) | (0x6 << 22) | disp);
            Ok(())
        }
        [Operand::Reg(cc), target] if matches!(cc.class, RegClass::Fcc) => {
            let p = u32::from(mods.predict.unwrap_or(true)) << 19;
            let disp = match target {
                Operand::Imm(val) => signed_word_disp(*val, 19)?,
                Operand::Sym(sym) if sym.reloc.is_none() => {
                    push_reloc(
                        allow_relocs,
                        words.len() * 4,
                        RelocKind::WDisp19,
                        sym,
                        relocs,
                    )?;
                    0
                }
                _ => return Err(Error::new(ErrorKind::InvalidOperand)),
            };
            words.push(
                a | (u32::from(cond) << 25) | (0x5 << 22) | (u32::from(cc.index) << 20) | p | disp,
            );
            Ok(())
        }
        [_] | [_, _] => Err(Error::new(ErrorKind::InvalidOperand)),
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn encode_bpr(
    rcond: u8,
    mods: BranchMods,
    ops: &[Operand],
    allow_relocs: bool,
    words: &mut Vec<u32>,
    relocs: &mut Vec<RelocReq>,
) -> Result<()> {
    expect_len(ops, 2)?;
    let rs1 = gpr_at(ops, 0)?;
    let disp = match ops.get(1) {
        Some(Operand::Imm(val)) => signed_word_disp(*val, 16)?,
        Some(Operand::Sym(sym)) if sym.reloc.is_none() => {
            push_reloc(
                allow_relocs,
                words.len() * 4,
                RelocKind::WDisp16,
                sym,
                relocs,
            )?;
            0
        }
        _ => return Err(Error::new(ErrorKind::InvalidOperand)),
    };
    let a = u32::from(mods.annul) << 29;
    let p = u32::from(mods.predict.unwrap_or(true)) << 19;
    let d16hi = (disp >> 14) & 0x3;
    let d16lo = disp & 0x3fff;
    words.push(
        a | (u32::from(rcond) << 25)
            | (0x3 << 22)
            | (d16hi << 20)
            | p
            | (u32::from(rs1) << 14)
            | d16lo,
    );
    Ok(())
}

fn encode_trap(cond: u8, ops: &[Operand], words: &mut Vec<u32>) -> Result<()> {
    let (cc_bits, rest) = match ops.split_first() {
        Some((Operand::Reg(reg), tail)) if matches!(reg.class, RegClass::Icc) => (reg.index, tail),
        _ => (0_u8, ops),
    };
    let (rs1, op2) = match rest {
        [single] => (0_u8, single),
        [Operand::Reg(reg), second] if matches!(reg.class, RegClass::Gpr) => (reg.index, second),
        [_, _] => return Err(Error::new(ErrorKind::InvalidOperand)),
        _ => return Err(Error::new(ErrorKind::OperandCount)),
    };
    let base = (0x2 << 30)
        | (u32::from(cond) << 25)
        | (0x3a << 19)
        | (u32::from(rs1) << 14)
        | (u32::from(cc_bits) << 11);
    let word = match op2 {
        Operand::Reg(reg) if matches!(reg.class, RegClass::Gpr) => base | u32::from(reg.index),
        Operand::Imm(val) => {
            if !(0..=127).contains(val) {
                return Err(Error::new(ErrorKind::ImmediateOutOfRange));
            }
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "range-checked above to 7-bit software trap number"
            )]
            let imm7 = *val as u32;
            base | (1 << 13) | imm7
        }
        _ => return Err(Error::new(ErrorKind::InvalidOperand)),
    };
    words.push(word);
    Ok(())
}

fn try_encode_load_store(
    mnemonic: &str,
    ops: &[Operand],
    allow_relocs: bool,
    relocs: &mut Vec<RelocReq>,
) -> Result<Option<u32>> {
    match mnemonic {
        "ldfsr" | "ldxfsr" => {
            expect_len(ops, 2)?;
            let mem = mem_at(ops, 0)?;
            if !matches!(ops.get(1), Some(Operand::Reg(r)) if matches!(r.class, RegClass::Fsr)) {
                return Err(Error::new(ErrorKind::InvalidOperand));
            }
            let rd = u8::from(mnemonic == "ldxfsr");
            let word = encode_mem_format3(0x3, rd, 0x21, mem, allow_relocs, 0, relocs)?;
            return Ok(Some(word));
        }
        "stfsr" | "stxfsr" => {
            expect_len(ops, 2)?;
            if !matches!(ops.first(), Some(Operand::Reg(r)) if matches!(r.class, RegClass::Fsr)) {
                return Err(Error::new(ErrorKind::InvalidOperand));
            }
            let mem = mem_at(ops, 1)?;
            let rd = u8::from(mnemonic == "stxfsr");
            let word = encode_mem_format3(0x3, rd, 0x25, mem, allow_relocs, 0, relocs)?;
            return Ok(Some(word));
        }
        _ => {}
    }

    if let Some((op3, is_store, is_fp, align)) = lookup_mem_op(mnemonic, ops) {
        expect_len(ops, 2)?;
        let (mem, reg_idx) = if is_store {
            (mem_at(ops, 1)?, 0)
        } else {
            (mem_at(ops, 0)?, 1)
        };
        let rd = if is_fp {
            let fpr = fpr_at(ops, reg_idx)?;
            encode_fp_reg_with_align(fpr, align)?
        } else {
            let gpr = gpr_at(ops, reg_idx)?;
            if align == 2 && !gpr.is_multiple_of(2) {
                return Err(Error::new(ErrorKind::InvalidOperand));
            }
            gpr
        };
        return Ok(Some(encode_mem_format3(
            0x3,
            rd,
            op3,
            mem,
            allow_relocs,
            0,
            relocs,
        )?));
    }

    if let Some((op3, is_store)) = lookup_asi_mem_op(mnemonic) {
        expect_len(ops, 2)?;
        let (mem, reg_idx) = if is_store {
            (mem_at(ops, 1)?, 0)
        } else {
            (mem_at(ops, 0)?, 1)
        };
        let rd = gpr_at(ops, reg_idx)?;
        let word = match (&mem.index, mem.asi) {
            (AddrIndex::Reg(rs2), Some(AsiSpec::Imm(asi))) => {
                (0x3 << 30)
                    | (u32::from(rd) << 25)
                    | (u32::from(op3) << 19)
                    | (u32::from(mem.base) << 14)
                    | (u32::from(asi) << 5)
                    | u32::from(*rs2)
            }
            (AddrIndex::Imm(disp), Some(AsiSpec::Reg)) => {
                format3_simm13(0x3, rd, op3, mem.base, *disp)?
            }
            _ => return Err(Error::new(ErrorKind::InvalidOperand)),
        };
        return Ok(Some(word));
    }

    Ok(None)
}

fn lookup_mem_op(mnemonic: &str, ops: &[Operand]) -> Option<(u8, bool, bool, u8)> {
    let second_is_fp =
        matches!(ops.get(1), Some(Operand::Reg(r)) if matches!(r.class, RegClass::Fpr));
    let first_is_fp =
        matches!(ops.first(), Some(Operand::Reg(r)) if matches!(r.class, RegClass::Fpr));
    Some(match mnemonic {
        "ld" if second_is_fp => (0x20, false, true, 1),
        "ld" | "lduw" => (0x00, false, false, 1),
        "ldub" => (0x01, false, false, 1),
        "lduh" => (0x02, false, false, 1),
        "ldd" if second_is_fp => (0x23, false, true, 2),
        "ldd" => (0x03, false, false, 2),
        "st" if first_is_fp => (0x24, true, true, 1),
        "st" | "stw" => (0x04, true, false, 1),
        "stb" => (0x05, true, false, 1),
        "sth" => (0x06, true, false, 1),
        "std" if first_is_fp => (0x27, true, true, 2),
        "std" => (0x07, true, false, 2),
        "ldsw" => (0x08, false, false, 1),
        "ldsb" => (0x09, false, false, 1),
        "ldsh" => (0x0a, false, false, 1),
        "ldx" => (0x0b, false, false, 1),
        "ldstub" => (0x0d, false, false, 1),
        "stx" => (0x0e, true, false, 1),
        "swap" => (0x0f, false, false, 1),
        "ldf" => (0x20, false, true, 1),
        "ldqf" => (0x22, false, true, 4),
        "lddf" => (0x23, false, true, 2),
        "stf" => (0x24, true, true, 1),
        "stqf" => (0x26, true, true, 4),
        "stdf" => (0x27, true, true, 2),
        _ => return None,
    })
}

fn lookup_asi_mem_op(mnemonic: &str) -> Option<(u8, bool)> {
    Some(match mnemonic {
        "lda" | "lduwa" => (0x10, false),
        "lduba" => (0x11, false),
        "lduha" => (0x12, false),
        "ldda" => (0x13, false),
        "sta" | "stwa" => (0x14, true),
        "stba" => (0x15, true),
        "stha" => (0x16, true),
        "stda" => (0x17, true),
        "ldswa" => (0x18, false),
        "ldsba" => (0x19, false),
        "ldsha" => (0x1a, false),
        "ldxa" => (0x1b, false),
        "stxa" => (0x1e, true),
        _ => return None,
    })
}

fn encode_fp_reg_with_align(reg: Register, align: u8) -> Result<u8> {
    match align {
        1 => {
            if reg.index < 32 {
                Ok(reg.index)
            } else {
                Err(Error::new(ErrorKind::InvalidOperand))
            }
        }
        2 => reg
            .fp_double_bits()
            .ok_or_else(|| Error::new(ErrorKind::InvalidOperand)),
        _ => reg
            .fp_quad_bits()
            .ok_or_else(|| Error::new(ErrorKind::InvalidOperand)),
    }
}

#[derive(Clone, Copy)]
enum FpForm {
    Unary { src_align: u8, dst_align: u8 },
    Binary { src_align: u8, dst_align: u8 },
    Compare { align: u8 },
}

#[expect(
    clippy::too_many_lines,
    reason = "single SPARC V8/V9 floating-point opcode table maps every opf selector"
)]
fn lookup_fp_op(mnemonic: &str) -> Option<(u8, u16, FpForm)> {
    use FpForm::{Binary, Compare, Unary};
    Some(match mnemonic {
        "fmovs" => (
            0x34,
            0x001,
            Unary {
                src_align: 1,
                dst_align: 1,
            },
        ),
        "fmovd" => (
            0x34,
            0x002,
            Unary {
                src_align: 2,
                dst_align: 2,
            },
        ),
        "fmovq" => (
            0x34,
            0x003,
            Unary {
                src_align: 4,
                dst_align: 4,
            },
        ),
        "fnegs" => (
            0x34,
            0x005,
            Unary {
                src_align: 1,
                dst_align: 1,
            },
        ),
        "fnegd" => (
            0x34,
            0x006,
            Unary {
                src_align: 2,
                dst_align: 2,
            },
        ),
        "fnegq" => (
            0x34,
            0x007,
            Unary {
                src_align: 4,
                dst_align: 4,
            },
        ),
        "fabss" => (
            0x34,
            0x009,
            Unary {
                src_align: 1,
                dst_align: 1,
            },
        ),
        "fabsd" => (
            0x34,
            0x00a,
            Unary {
                src_align: 2,
                dst_align: 2,
            },
        ),
        "fabsq" => (
            0x34,
            0x00b,
            Unary {
                src_align: 4,
                dst_align: 4,
            },
        ),
        "fsqrts" => (
            0x34,
            0x029,
            Unary {
                src_align: 1,
                dst_align: 1,
            },
        ),
        "fsqrtd" => (
            0x34,
            0x02a,
            Unary {
                src_align: 2,
                dst_align: 2,
            },
        ),
        "fsqrtq" => (
            0x34,
            0x02b,
            Unary {
                src_align: 4,
                dst_align: 4,
            },
        ),
        "fadds" => (
            0x34,
            0x041,
            Binary {
                src_align: 1,
                dst_align: 1,
            },
        ),
        "faddd" => (
            0x34,
            0x042,
            Binary {
                src_align: 2,
                dst_align: 2,
            },
        ),
        "faddq" => (
            0x34,
            0x043,
            Binary {
                src_align: 4,
                dst_align: 4,
            },
        ),
        "fsubs" => (
            0x34,
            0x045,
            Binary {
                src_align: 1,
                dst_align: 1,
            },
        ),
        "fsubd" => (
            0x34,
            0x046,
            Binary {
                src_align: 2,
                dst_align: 2,
            },
        ),
        "fsubq" => (
            0x34,
            0x047,
            Binary {
                src_align: 4,
                dst_align: 4,
            },
        ),
        "fmuls" => (
            0x34,
            0x049,
            Binary {
                src_align: 1,
                dst_align: 1,
            },
        ),
        "fmuld" => (
            0x34,
            0x04a,
            Binary {
                src_align: 2,
                dst_align: 2,
            },
        ),
        "fmulq" => (
            0x34,
            0x04b,
            Binary {
                src_align: 4,
                dst_align: 4,
            },
        ),
        "fdivs" => (
            0x34,
            0x04d,
            Binary {
                src_align: 1,
                dst_align: 1,
            },
        ),
        "fdivd" => (
            0x34,
            0x04e,
            Binary {
                src_align: 2,
                dst_align: 2,
            },
        ),
        "fdivq" => (
            0x34,
            0x04f,
            Binary {
                src_align: 4,
                dst_align: 4,
            },
        ),
        "fsmuld" => (
            0x34,
            0x069,
            Binary {
                src_align: 1,
                dst_align: 2,
            },
        ),
        "fdmulq" => (
            0x34,
            0x06e,
            Binary {
                src_align: 2,
                dst_align: 4,
            },
        ),
        "fstox" => (
            0x34,
            0x081,
            Unary {
                src_align: 1,
                dst_align: 2,
            },
        ),
        "fdtox" => (
            0x34,
            0x082,
            Unary {
                src_align: 2,
                dst_align: 2,
            },
        ),
        "fqtox" => (
            0x34,
            0x083,
            Unary {
                src_align: 4,
                dst_align: 2,
            },
        ),
        "fxtos" => (
            0x34,
            0x084,
            Unary {
                src_align: 2,
                dst_align: 1,
            },
        ),
        "fxtod" => (
            0x34,
            0x088,
            Unary {
                src_align: 2,
                dst_align: 2,
            },
        ),
        "fxtoq" => (
            0x34,
            0x08c,
            Unary {
                src_align: 2,
                dst_align: 4,
            },
        ),
        "fitos" => (
            0x34,
            0x0c4,
            Unary {
                src_align: 1,
                dst_align: 1,
            },
        ),
        "fdtos" => (
            0x34,
            0x0c6,
            Unary {
                src_align: 2,
                dst_align: 1,
            },
        ),
        "fqtos" => (
            0x34,
            0x0c7,
            Unary {
                src_align: 4,
                dst_align: 1,
            },
        ),
        "fitod" => (
            0x34,
            0x0c8,
            Unary {
                src_align: 1,
                dst_align: 2,
            },
        ),
        "fstod" => (
            0x34,
            0x0c9,
            Unary {
                src_align: 1,
                dst_align: 2,
            },
        ),
        "fqtod" => (
            0x34,
            0x0cb,
            Unary {
                src_align: 4,
                dst_align: 2,
            },
        ),
        "fitoq" => (
            0x34,
            0x0cc,
            Unary {
                src_align: 1,
                dst_align: 4,
            },
        ),
        "fstoq" => (
            0x34,
            0x0cd,
            Unary {
                src_align: 1,
                dst_align: 4,
            },
        ),
        "fdtoq" => (
            0x34,
            0x0ce,
            Unary {
                src_align: 2,
                dst_align: 4,
            },
        ),
        "fstoi" => (
            0x34,
            0x0d1,
            Unary {
                src_align: 1,
                dst_align: 1,
            },
        ),
        "fdtoi" => (
            0x34,
            0x0d2,
            Unary {
                src_align: 2,
                dst_align: 1,
            },
        ),
        "fqtoi" => (
            0x34,
            0x0d3,
            Unary {
                src_align: 4,
                dst_align: 1,
            },
        ),
        "fcmps" => (0x35, 0x051, Compare { align: 1 }),
        "fcmpd" => (0x35, 0x052, Compare { align: 2 }),
        "fcmpq" => (0x35, 0x053, Compare { align: 4 }),
        "fcmpes" => (0x35, 0x055, Compare { align: 1 }),
        "fcmped" => (0x35, 0x056, Compare { align: 2 }),
        "fcmpeq" => (0x35, 0x057, Compare { align: 4 }),
        _ => return None,
    })
}

fn try_encode_fp(mnemonic: &str, ops: &[Operand]) -> Result<Option<u32>> {
    let Some((op3, opf, form)) = lookup_fp_op(mnemonic) else {
        return Ok(None);
    };
    let word = match form {
        FpForm::Unary {
            src_align,
            dst_align,
        } => {
            expect_len(ops, 2)?;
            let rs2 = encode_fp_reg_with_align(fpr_at(ops, 0)?, src_align)?;
            let rd = encode_fp_reg_with_align(fpr_at(ops, 1)?, dst_align)?;
            fp_word(op3, opf, 0, rs2, rd)
        }
        FpForm::Binary {
            src_align,
            dst_align,
        } => {
            expect_len(ops, 3)?;
            let rs1 = encode_fp_reg_with_align(fpr_at(ops, 0)?, src_align)?;
            let rs2 = encode_fp_reg_with_align(fpr_at(ops, 1)?, src_align)?;
            let rd = encode_fp_reg_with_align(fpr_at(ops, 2)?, dst_align)?;
            fp_word(op3, opf, rs1, rs2, rd)
        }
        FpForm::Compare { align } => {
            let (fcc, offset) = match ops.len() {
                2 => (0_u8, 0),
                3 => {
                    let cc = match ops.first() {
                        Some(Operand::Reg(reg)) if matches!(reg.class, RegClass::Fcc) => reg.index,
                        _ => return Err(Error::new(ErrorKind::InvalidOperand)),
                    };
                    (cc, 1)
                }
                _ => return Err(Error::new(ErrorKind::OperandCount)),
            };
            let rs1 = encode_fp_reg_with_align(fpr_at(ops, offset)?, align)?;
            let rs2 = encode_fp_reg_with_align(fpr_at(ops, offset + 1)?, align)?;
            fp_word(op3, opf, rs1, rs2, fcc)
        }
    };
    Ok(Some(word))
}

fn fp_word(op3: u8, opf: u16, rs1: u8, rs2: u8, rd: u8) -> u32 {
    (0x2 << 30)
        | (u32::from(rd) << 25)
        | (u32::from(op3) << 19)
        | (u32::from(rs1) << 14)
        | (u32::from(opf) << 5)
        | u32::from(rs2)
}

fn try_encode_movcc_or_movr(mnemonic: &str, ops: &[Operand]) -> Result<Option<u32>> {
    if let Some(rest) = mnemonic.strip_prefix("movr") {
        let rcond = match rest {
            "z" | "e" => 0x1_u8,
            "lez" => 0x2,
            "lz" => 0x3,
            "nz" | "ne" => 0x5,
            "gz" => 0x6,
            "gez" => 0x7,
            _ => return Ok(None),
        };
        expect_len(ops, 3)?;
        let rs1 = gpr_at(ops, 0)?;
        let rd = gpr_at(ops, 2)?;
        let base = (0x2 << 30)
            | (u32::from(rd) << 25)
            | (0x2f << 19)
            | (u32::from(rs1) << 14)
            | (u32::from(rcond) << 10);
        let word = match ops.get(1) {
            Some(Operand::Reg(reg)) if matches!(reg.class, RegClass::Gpr) => {
                base | u32::from(reg.index)
            }
            Some(Operand::Imm(val)) => {
                if !(-512..=511).contains(val) {
                    return Err(Error::new(ErrorKind::ImmediateOutOfRange));
                }
                #[expect(
                    clippy::cast_possible_truncation,
                    clippy::cast_sign_loss,
                    reason = "range-checked above to signed 10-bit integer"
                )]
                let imm10 = (*val as i32 as u32) & 0x3ff;
                base | (1 << 13) | imm10
            }
            _ => return Err(Error::new(ErrorKind::InvalidOperand)),
        };
        return Ok(Some(word));
    }

    let Some(suffix) = mnemonic.strip_prefix("mov") else {
        return Ok(None);
    };
    let (cc2, cc10, cond) = match ops.first() {
        Some(Operand::Reg(reg)) if matches!(reg.class, RegClass::Icc) => {
            let Some(c) = lookup_int_cond(suffix) else {
                return Ok(None);
            };
            (1_u32, u32::from(reg.index), c)
        }
        Some(Operand::Reg(reg)) if matches!(reg.class, RegClass::Fcc) => {
            let Some(c) = lookup_fp_cond(suffix) else {
                return Ok(None);
            };
            (0_u32, u32::from(reg.index), c)
        }
        _ => return Ok(None),
    };
    expect_len(ops, 3)?;
    let rd = gpr_at(ops, 2)?;
    let base = (0x2 << 30)
        | (u32::from(rd) << 25)
        | (0x2c << 19)
        | (cc2 << 18)
        | (u32::from(cond) << 14)
        | (cc10 << 11);
    let word = match ops.get(1) {
        Some(Operand::Reg(reg)) if matches!(reg.class, RegClass::Gpr) => {
            base | u32::from(reg.index)
        }
        Some(Operand::Imm(val)) => {
            if !(-1024..=1023).contains(val) {
                return Err(Error::new(ErrorKind::ImmediateOutOfRange));
            }
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "range-checked above to signed 11-bit integer"
            )]
            let imm11 = (*val as i32 as u32) & 0x7ff;
            base | (1 << 13) | imm11
        }
        _ => return Err(Error::new(ErrorKind::InvalidOperand)),
    };
    Ok(Some(word))
}

fn try_encode_fmovcc(mnemonic: &str, ops: &[Operand]) -> Result<Option<u32>> {
    let (opf_low, align, suffix) = if let Some(s) = mnemonic.strip_prefix("fmovs") {
        (1_u32, 1_u8, s)
    } else if let Some(s) = mnemonic.strip_prefix("fmovd") {
        (2_u32, 2_u8, s)
    } else {
        return Ok(None);
    };
    let (opf_cc, cond) = match ops.first() {
        Some(Operand::Reg(reg)) if matches!(reg.class, RegClass::Icc) => {
            let Some(c) = lookup_int_cond(suffix) else {
                return Ok(None);
            };
            (0x4 | u32::from(reg.index), c)
        }
        Some(Operand::Reg(reg)) if matches!(reg.class, RegClass::Fcc) => {
            let Some(c) = lookup_fp_cond(suffix) else {
                return Ok(None);
            };
            (u32::from(reg.index), c)
        }
        _ => return Ok(None),
    };
    expect_len(ops, 3)?;
    let rs2 = encode_fp_reg_with_align(fpr_at(ops, 1)?, align)?;
    let rd = encode_fp_reg_with_align(fpr_at(ops, 2)?, align)?;
    Ok(Some(
        (0x2 << 30)
            | (u32::from(rd) << 25)
            | (0x35 << 19)
            | (u32::from(cond) << 14)
            | (opf_cc << 11)
            | (opf_low << 5)
            | u32::from(rs2),
    ))
}

#[cfg(test)]
mod tests {
    use super::{encode, encode_with_relocs};
    use crate::alloc_prelude::*;
    use crate::error::ErrorKind;
    use crate::reloc::{RelocKind, RelocReq};

    fn hex(bytes: &[u8]) -> String {
        use core::fmt::Write as _;
        let mut out = String::new();
        for byte in bytes {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "fmt::Write for String is infallible"
            )]
            let _ = write!(out, "{byte:02x}");
        }
        out
    }

    fn enc(mnemonic: &str, operands: &str) -> String {
        hex(&encode(mnemonic, operands).unwrap_or_default())
    }

    fn err(mnemonic: &str, operands: &str) -> ErrorKind {
        encode(mnemonic, operands)
            .err()
            .map_or(ErrorKind::Backend, |e| e.kind())
    }

    #[test]
    fn core_v8_and_v9_integer_forms_encode() {
        assert_eq!(enc("nop", ""), "01000000");
        assert_eq!(enc("retl", ""), "81c3e008");
        assert_eq!(enc("ret", ""), "81c7e008");
        assert_eq!(enc("save", ""), "81e00000");
        assert_eq!(enc("restore", ""), "81e80000");
        assert_eq!(enc("done", ""), "81f00000");
        assert_eq!(enc("retry", ""), "83f00000");
        assert_eq!(enc("flushw", ""), "81580000");
        assert_eq!(enc("saved", ""), "81880000");
        assert_eq!(enc("restored", ""), "83880000");
        assert_eq!(enc("stbar", ""), "8143c000");
        assert_eq!(enc(".word", "0x01000000"), "01000000");
        assert_eq!(enc("add", "%g1,%g2,%g3"), "86004002");
        assert_eq!(enc("add", "%g1,5,%g3"), "86006005");
        assert_eq!(enc("add", "$R1,%o0,%l0"), "a0004008");
        assert_eq!(enc("save", "%sp,-96,%sp"), "9de3bfa0");
        assert_eq!(enc("restore", "%g0,%g0,%g0"), "81e80000");
        assert_eq!(enc("mulx", "%o0,%o1,%o2"), "944a0009");
        assert_eq!(enc("sdivx", "%o0,%o1,%o2"), "956a0009");
        assert_eq!(enc("udivx", "%o0,%o1,%o2"), "946a0009");
        assert_eq!(enc("sll", "%g1,31,%g2"), "8528601f");
        assert_eq!(enc("sllx", "%g1,63,%g2"), "8528703f");
        assert_eq!(enc("srlx", "%g1,%g2,%g3"), "87305002");
        assert_eq!(enc("srax", "%g1,4,%g2"), "85387004");
        assert_eq!(enc("popc", "%o0,%o1"), "93700008");

        for m in [
            "and", "or", "xor", "sub", "andn", "orn", "xnor", "addx", "addc", "umul", "smul",
            "subx", "subc", "udiv", "sdiv", "addcc", "andcc", "orcc", "xorcc", "subcc", "andncc",
            "orncc", "xnorcc", "addxcc", "addccc", "umulcc", "smulcc", "subxcc", "subccc",
            "udivcc", "sdivcc", "taddcc", "tsubcc", "taddcctv", "tsubcctv", "mulscc", "srl", "sra",
        ] {
            assert_eq!(encode(m, "%g1,%g2,%g3").map(|b| b.len()), Ok(4), "{m}");
        }
    }

    #[test]
    fn synthetics_and_control_instructions_encode() {
        assert_eq!(enc("mov", "%g1,%g2"), "84100001");
        assert_eq!(enc("mov", "7,%g2"), "84102007");
        assert_eq!(enc("mov", "%y,%g1"), "83400000");
        assert_eq!(enc("mov", "%g1,%y"), "81800001");
        assert_eq!(enc("cmp", "%g1,%g2"), "80a04002");
        assert_eq!(enc("tst", "%g1"), "80900001");
        assert_eq!(enc("clr", "%g1"), "82100000");
        assert_eq!(enc("clr", "[%sp + 4]"), "c023a004");
        assert_eq!(enc("clrb", "[%sp]"), "c02ba000");
        assert_eq!(enc("clrh", "[%sp]"), "c033a000");
        assert_eq!(enc("clrx", "[%sp]"), "c073a000");
        assert_eq!(enc("clruw", "%o0"), "91320000");
        assert_eq!(enc("clruw", "%o0,%o1"), "93320000");
        assert_eq!(enc("signx", "%o0"), "913a0000");
        assert_eq!(enc("signx", "%o0,%o1"), "933a0000");
        assert_eq!(enc("neg", "%g1"), "82200001");
        assert_eq!(enc("neg", "%g1,%g2"), "84200001");
        assert_eq!(enc("not", "%g1"), "82384000");
        assert_eq!(enc("not", "%g1,%g2"), "84384000");
        assert_eq!(enc("inc", "%g1"), "82006001");
        assert_eq!(enc("inc", "4,%g1"), "82006004");
        assert_eq!(enc("inccc", "%g1"), "82806001");
        assert_eq!(enc("dec", "%g1"), "82206001");
        assert_eq!(enc("deccc", "2,%g1"), "82a06002");
        assert_eq!(enc("bset", "4,%g1"), "82106004");
        assert_eq!(enc("bclr", "4,%g1"), "82286004");
        assert_eq!(enc("btog", "4,%g1"), "82186004");
        assert_eq!(enc("btst", "4,%g1"), "80886004");
        assert_eq!(enc("sethi", "0x12345,%g1"), "03012345");
        assert_eq!(enc("set", "42,%g1"), "8210202a");
        assert_eq!(enc("set", "0x10000,%g1"), "03000040");
        assert_eq!(enc("set", "0x12345678,%g1"), "03048d1582106278");
        assert_eq!(enc("jmp", "[%o7 + 8]"), "81c3e008");
        assert_eq!(enc("jmp", "%g1"), "81c04000");
        assert_eq!(enc("jmp", "8"), "81c02008");
        assert_eq!(enc("jmpl", "[%o7 + 8],%g0"), "81c3e008");
        assert_eq!(enc("return", "[%i7 + 8]"), "81cfe008");
        assert_eq!(enc("flush", "[%o0 + 4]"), "81da2004");
        assert_eq!(enc("call", "16"), "40000004");
        assert_eq!(enc("call", "%o0"), "9fc20000");
        assert_eq!(enc("call", "[%o0 + 4]"), "9fc22004");
        assert_eq!(enc("membar", "#LoadLoad | #StoreStore"), "8143e009");
        assert_eq!(enc("membar", "15"), "8143e00f");
        assert_eq!(enc("sir", "1"), "9f802001");
        assert_eq!(enc("rd", "%tick,%g1"), "83410000");
        assert_eq!(enc("rd", "%pc,%o7"), "9f414000");
        assert_eq!(enc("wr", "%g1,1,%asi"), "87806001");
        assert_eq!(enc("rdpr", "%tpc,%g1"), "83500000");
        assert_eq!(enc("wrpr", "%g1,0,%pstate"), "8d906000");
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "table-driven test exercises every SPARC branch, trap, load/store, atomic, and FP form"
    )]
    fn branches_traps_loads_stores_atomics_and_fp_encode() {
        assert_eq!(enc("ba", "8"), "10800002");
        assert_eq!(enc("ba,a", "8"), "30800002");
        assert_eq!(enc("be", "-4"), "02bfffff");
        assert_eq!(enc("bne,a,pt", "%xcc, 16"), "32680004");
        assert_eq!(enc("bl,pn", "%icc, 8"), "06400002");
        assert_eq!(enc("fbne", "8"), "03800002");
        assert_eq!(enc("fbe,a,pt", "%fcc1, 8"), "33580002");
        assert_eq!(enc("brz,pt", "%g1, 8"), "02c84002");
        assert_eq!(enc("brnz,a,pn", "%g1, -4"), "2af07fff");
        for m in ["brlez", "brlz", "brgz", "brgez"] {
            assert_eq!(encode(m, "%g1, 8").map(|b| b.len()), Ok(4), "{m}");
        }
        for m in [
            "bn", "ble", "bl", "bleu", "blu", "bneg", "bvs", "b", "bg", "bge", "bgu", "bgeu",
            "bpos", "bvc", "fbn", "fblg", "fbul", "fbl", "fbug", "fbg", "fbu", "fba", "fbue",
            "fbge", "fbuge", "fble", "fbule", "fbo",
        ] {
            assert_eq!(encode(m, "4").map(|b| b.len()), Ok(4), "{m}");
        }

        assert_eq!(enc("ta", "0x6d"), "91d0206d");
        assert_eq!(enc("ta", "%xcc, 0x6d"), "91d0306d");
        assert_eq!(enc("te", "%g1, %g2"), "83d04002");

        assert_eq!(enc("ld", "[%sp + 8], %g1"), "c203a008");
        assert_eq!(enc("lduw", "[%sp + %g2], %g1"), "c2038002");
        assert_eq!(enc("ldx", "[%fp - 8], %o0"), "d05fbff8");
        assert_eq!(enc("stx", "%o0, [%fp - 8]"), "d077bff8");
        assert_eq!(enc("ldd", "[%sp], %g2"), "c41ba000");
        assert_eq!(enc("ld", "[%sp], %f0"), "c103a000");
        assert_eq!(enc("ldd", "[%sp], %f32"), "c31ba000");
        assert_eq!(enc("st", "%f0, [%sp]"), "c123a000");
        assert_eq!(enc("std", "%f32, [%sp]"), "c33ba000");
        assert_eq!(enc("ldfsr", "[%sp], %fsr"), "c10ba000");
        assert_eq!(enc("ldxfsr", "[%sp], %fsr"), "c30ba000");
        assert_eq!(enc("stfsr", "%fsr, [%sp]"), "c12ba000");
        assert_eq!(enc("stxfsr", "%fsr, [%sp]"), "c32ba000");
        assert_eq!(enc("cas", "[%o0], %o1, %o2"), "d5e21009");
        assert_eq!(enc("casx", "[%o0], %o1, %o2"), "d5f21009");
        assert_eq!(enc("casl", "[%o0], %o1, %o2"), "d5e21109");
        assert_eq!(enc("casxl", "[%o0], %o1, %o2"), "d5f21109");
        assert_eq!(enc("casa", "[%o0] 0x80, %o1, %o2"), "d5e21009");
        assert_eq!(enc("casxa", "[%o0] %asi, %o1, %o2"), "d5f22009");
        assert_eq!(enc("lda", "[%o0 + %o1] 0x80, %o2"), "d4821009");
        assert_eq!(enc("stxa", "%o2, [%o0 + 4] %asi"), "d4f22004");
        assert_eq!(enc("prefetch", "[%o0 + 8], 0"), "c16a2008");

        for m in [
            "ldub", "lduh", "ldsw", "ldsb", "ldsh", "ldstub", "swap", "ldf", "lddf", "ldqf",
        ] {
            let dst = if m.ends_with('f') { "%f0" } else { "%g2" };
            assert_eq!(
                encode(m, &format!("[%sp], {dst}")).map(|b| b.len()),
                Ok(4),
                "{m}"
            );
        }
        for m in ["st", "stb", "sth", "std", "stf", "stdf", "stqf"] {
            let src = if m.ends_with('f') { "%f0" } else { "%g2" };
            assert_eq!(
                encode(m, &format!("{src}, [%sp]")).map(|b| b.len()),
                Ok(4),
                "{m}"
            );
        }
        for m in ["lduba", "lduha", "ldda", "ldswa", "ldsba", "ldsha", "ldxa"] {
            assert_eq!(
                encode(m, "[%o0 + %o1] 0x80, %g2").map(|b| b.len()),
                Ok(4),
                "{m}"
            );
        }
        for m in ["sta", "stba", "stha", "stda"] {
            assert_eq!(
                encode(m, "%g2, [%o0 + %o1] 0x80").map(|b| b.len()),
                Ok(4),
                "{m}"
            );
        }

        assert_eq!(enc("fadds", "%f0,%f1,%f2"), "85a00821");
        assert_eq!(enc("faddd", "%f0,%f32,%f34"), "87a00841");
        assert_eq!(enc("fcmps", "%f0,%f1"), "81a80a21");
        assert_eq!(enc("fcmpd", "%fcc2,%f0,%f2"), "85a80a42");
        assert_eq!(enc("movne", "%xcc, 1, %g1"), "83667001");
        assert_eq!(enc("move", "%fcc0, %g2, %g1"), "83624002");
        assert_eq!(enc("movrz", "%g1, 5, %g2"), "85786405");
        assert_eq!(enc("movrnz", "%g1, %g2, %g3"), "87785402");
        assert_eq!(enc("fmovse", "%icc, %f0, %f2"), "85a86020");
        assert_eq!(enc("fmovdne", "%fcc1, %f0, %f2"), "85a84840");
        for m in [
            "fmovs", "fmovd", "fmovq", "fnegs", "fnegd", "fnegq", "fabss", "fabsd", "fabsq",
            "fsqrts", "fsqrtd", "fsqrtq", "fitos", "fdtos", "fqtos", "fitod", "fstod", "fqtod",
            "fitoq", "fstoq", "fdtoq", "fstoi", "fdtoi", "fqtoi", "fstox", "fdtox", "fqtox",
            "fxtos", "fxtod", "fxtoq",
        ] {
            assert_eq!(encode(m, "%f0,%f4").map(|b| b.len()), Ok(4), "{m}");
        }
        for m in [
            "faddq", "fsubs", "fsubd", "fsubq", "fmuls", "fmuld", "fmulq", "fdivs", "fdivd",
            "fdivq", "fsmuld", "fdmulq",
        ] {
            assert_eq!(encode(m, "%f0,%f4,%f8").map(|b| b.len()), Ok(4), "{m}");
        }
        for m in ["fcmpq", "fcmpes", "fcmped", "fcmpeq"] {
            assert_eq!(encode(m, "%f0,%f4").map(|b| b.len()), Ok(4), "{m}");
        }
        for m in ["movrlez", "movrlz", "movrgz", "movrgez"] {
            assert_eq!(encode(m, "%g1,%g2,%g3").map(|b| b.len()), Ok(4), "{m}");
        }
    }

    #[test]
    fn symbolic_relocations_are_reported() {
        assert_eq!(
            encode_with_relocs("sethi", "%hi(foo+4), %g1"),
            Ok(crate::reloc::Encoded {
                bytes: vec![0x03, 0x00, 0x00, 0x00],
                relocations: vec![RelocReq {
                    offset: 0,
                    kind: RelocKind::Hi22,
                    symbol: String::from("foo"),
                    addend: 4,
                }],
            })
        );

        let check_reloc =
            |mnemonic: &str, operands: &str, expected_hex: &str, expected: &[RelocKind]| {
                let actual = encode_with_relocs(mnemonic, operands).map(|encoded| {
                    (
                        hex(&encoded.bytes),
                        encoded
                            .relocations
                            .into_iter()
                            .map(|r| r.kind)
                            .collect::<Vec<_>>(),
                    )
                });
                assert_eq!(
                    actual,
                    Ok((String::from(expected_hex), expected.to_vec())),
                    "{mnemonic} {operands}"
                );
            };

        check_reloc("or", "%g1, %lo(foo+4), %g1", "82106000", &[RelocKind::Lo10]);
        check_reloc(
            "set",
            "bar, %o0",
            "1100000090122000",
            &[RelocKind::Hi22, RelocKind::Lo10],
        );
        check_reloc("call", "printf@plt", "40000000", &[RelocKind::WPlt30]);
        check_reloc("call", "helper", "40000000", &[RelocKind::WDisp30]);
        check_reloc("bne", "loop", "12800000", &[RelocKind::WDisp22]);
        check_reloc("be,pt", "%xcc, done", "02680000", &[RelocKind::WDisp19]);
        check_reloc("fbe", "done", "13800000", &[RelocKind::WDisp22]);
        check_reloc("fbne,pt", "%fcc0, done", "03480000", &[RelocKind::WDisp19]);
        check_reloc("brz", "%g1, zero", "02c84000", &[RelocKind::WDisp16]);
        check_reloc(
            "ldx",
            "[%g1 + %lo(var)], %o0",
            "d0586000",
            &[RelocKind::Lo10],
        );
        check_reloc("sethi", "%hh(sym), %g1", "03000000", &[RelocKind::Hh22]);
        check_reloc("or", "%g1, %hm(sym), %g1", "82106000", &[RelocKind::Hm10]);
        check_reloc("sethi", "%lm(sym), %g1", "03000000", &[RelocKind::Lm22]);
    }

    #[test]
    fn parity_with_sparc_backend_is_exact() {
        use stratum_asm::{
            AsmModule, Expr, Instruction, Operand as AsmOp, Register as AsmReg, TargetBackend,
        };
        use stratum_oir::TargetSpec;

        let mut module = AsmModule::from_target_spec(TargetSpec::sparc());
        let mut insn = Instruction::new(0, module.intern("add").ok().unwrap_or_default());
        let gpr = module.intern("gpr").ok();
        for (name, idx) in [("%g1", 1_u16), ("%g2", 2_u16), ("%g3", 3_u16)] {
            insn.operands.push(AsmOp::Register(AsmReg {
                name: module.intern(name).ok().unwrap_or_default(),
                class: gpr,
                index: Some(idx),
            }));
        }
        let backend_bytes = stratum_asm_sparc::backend()
            .encode_instruction(&module, &insn)
            .ok();
        assert_eq!(encode("add", "%g1,%g2,%g3").ok(), backend_bytes);

        let mut sethi = Instruction::new(0, module.intern("sethi").ok().unwrap_or_default());
        sethi
            .operands
            .push(AsmOp::Immediate(Expr::Integer(0x12345)));
        sethi.operands.push(AsmOp::Register(AsmReg {
            name: module.intern("%g1").ok().unwrap_or_default(),
            class: gpr,
            index: Some(1),
        }));
        let sethi_bytes = stratum_asm_sparc::backend()
            .encode_instruction(&module, &sethi)
            .ok();
        assert_eq!(encode("sethi", "0x12345,%g1").ok(), sethi_bytes);
    }

    #[test]
    fn fibonacci_10_sparc64_program_assembles() {
        let program = [
            ("mov", "0, %l0"),
            ("mov", "1, %l1"),
            ("mov", "10, %l2"),
            ("add", "%l0, %l1, %l3"),
            ("mov", "%l1, %l0"),
            ("mov", "%l3, %l1"),
            ("deccc", "%l2"),
            ("bne", "-16"),
            ("nop", ""),
            ("mov", "%l0, %o0"),
            ("mov", "188, %g1"),
            ("ta", "0x6d"),
        ];
        let mut code = Vec::new();
        for (m, ops) in program {
            let bytes = encode(m, ops).ok().unwrap_or_default();
            assert_eq!(bytes.len(), 4, "{m} {ops}");
            code.extend_from_slice(&bytes);
        }
        assert_eq!(
            hex(&code),
            "a0102000a2102001a410200aa6040011a0100011a2100013a4a4a00112bffffc0100000090100010821020bc91d0206d"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "error classification test covers every SPARC encoding rejection path"
    )]
    fn errors_are_classified_across_every_form() {
        assert_eq!(err("bogus", ""), ErrorKind::UnknownMnemonic);
        assert_eq!(err("ba,bad", "4"), ErrorKind::UnknownMnemonic);
        assert_eq!(err("add", "%g1,%g2"), ErrorKind::OperandCount);
        assert_eq!(err("sethi", "%g1"), ErrorKind::OperandCount);
        assert_eq!(err("set", "%g1"), ErrorKind::OperandCount);
        assert_eq!(err("wr", "%g1,%y"), ErrorKind::OperandCount);
        assert_eq!(err("wrpr", "%g1,%pstate"), ErrorKind::OperandCount);
        assert_eq!(err("mov", "%g1"), ErrorKind::OperandCount);
        assert_eq!(err("cmp", "%g1"), ErrorKind::OperandCount);
        assert_eq!(err("bset", "%g1"), ErrorKind::OperandCount);
        assert_eq!(err("btst", "%g1"), ErrorKind::OperandCount);
        assert_eq!(err("popc", "%g1"), ErrorKind::OperandCount);
        assert_eq!(err("ldfsr", "[%sp]"), ErrorKind::OperandCount);
        assert_eq!(err("stfsr", "%fsr"), ErrorKind::OperandCount);
        assert_eq!(err("ld", "[%sp], %g1, %g2"), ErrorKind::OperandCount);
        assert_eq!(err("fmovse", "%icc, %f0"), ErrorKind::OperandCount);
        assert_eq!(err("add", "%f0,%g1,%g2"), ErrorKind::InvalidOperand);
        assert_eq!(err("add", "%g1,%g32,%g3"), ErrorKind::InvalidOperand);
        assert_eq!(
            encode_with_relocs("add", "%g1,%hi(x),%g2")
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::InvalidOperand)
        );
        assert_eq!(
            encode_with_relocs("sethi", "%lo(x),%g1")
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::InvalidOperand)
        );
        assert_eq!(err("movne", "%g1, 1, %g2"), ErrorKind::UnknownMnemonic);
        assert_eq!(err("add", "%g1,bad,%g3"), ErrorKind::InvalidOperand);
        assert_eq!(err("add", "%g1,4096,%g3"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("add", "%g1,%f0,%g3"), ErrorKind::InvalidOperand);
        assert_eq!(err("add", "%g1,%lo(sym),%g3"), ErrorKind::InvalidOperand);
        assert_eq!(err("sll", "%g1,32,%g2"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("sllx", "%g1,64,%g2"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("sll", "%g1,%f0,%g2"), ErrorKind::InvalidOperand);
        assert_eq!(err("nop", "%g1"), ErrorKind::OperandCount);
        assert_eq!(err(".word", "0x100000000"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err(".word", "%g1"), ErrorKind::InvalidOperand);
        assert_eq!(err("sethi", "0x400000,%g1"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("sethi", "%g2,%g1"), ErrorKind::InvalidOperand);
        assert_eq!(
            err("set", "0x100000000,%g1"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(err("set", "%g2,%g1"), ErrorKind::InvalidOperand);
        assert_eq!(err("call", ""), ErrorKind::OperandCount);
        assert_eq!(err("call", "3"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("call", "%f0"), ErrorKind::InvalidOperand);
        assert_eq!(
            encode_with_relocs("call", "%hi(foo)")
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::InvalidOperand)
        );
        assert_eq!(err("jmp", "%f0"), ErrorKind::InvalidOperand);
        assert_eq!(err("jmpl", "%f0, %g0"), ErrorKind::InvalidOperand);
        assert_eq!(err("return", "%f0"), ErrorKind::InvalidOperand);
        assert_eq!(err("flush", "%f0"), ErrorKind::InvalidOperand);
        assert_eq!(err("ba", "target"), ErrorKind::InvalidOperand);
        assert_eq!(err("ba,pt", "%xcc, target"), ErrorKind::InvalidOperand);
        assert_eq!(err("fba", "target"), ErrorKind::InvalidOperand);
        assert_eq!(err("fba,pt", "%fcc0, target"), ErrorKind::InvalidOperand);
        assert_eq!(err("brz", "%g1, target"), ErrorKind::InvalidOperand);
        assert_eq!(err("membar", "128"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("rd", "%g1,%g2"), ErrorKind::InvalidOperand);
        assert_eq!(err("wr", "%g1,0,%g2"), ErrorKind::InvalidOperand);
        assert_eq!(err("rdpr", "%g1,%g2"), ErrorKind::InvalidOperand);
        assert_eq!(err("wrpr", "%g1,0,%g2"), ErrorKind::InvalidOperand);
        assert_eq!(err("clr", "5"), ErrorKind::InvalidOperand);
        assert_eq!(err("clrb", "%g1"), ErrorKind::InvalidOperand);
        assert_eq!(err("neg", ""), ErrorKind::OperandCount);
        assert_eq!(err("not", ""), ErrorKind::OperandCount);
        assert_eq!(err("signx", ""), ErrorKind::OperandCount);
        assert_eq!(err("inc", ""), ErrorKind::OperandCount);
        assert_eq!(err("inc", "5"), ErrorKind::InvalidOperand);
        assert_eq!(err("cas", "[%o0 + 4], %o1, %o2"), ErrorKind::InvalidOperand);
        assert_eq!(
            err("cas", "[%o0] 0x80, %o1, %o2"),
            ErrorKind::InvalidOperand
        );
        assert_eq!(err("casa", "[%o0], %o1, %o2"), ErrorKind::InvalidOperand);
        assert_eq!(err("prefetch", "[%o0], 32"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("ba", "0x2000000"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("ba", "%g1"), ErrorKind::InvalidOperand);
        assert_eq!(err("ba", ""), ErrorKind::OperandCount);
        assert_eq!(err("ba,pt", "8"), ErrorKind::InvalidOperand);
        assert_eq!(err("ba,pt", "%xcc, %g1"), ErrorKind::InvalidOperand);
        assert_eq!(err("fba", "%g1"), ErrorKind::InvalidOperand);
        assert_eq!(err("fba", ""), ErrorKind::OperandCount);
        assert_eq!(err("fba,pt", "8"), ErrorKind::InvalidOperand);
        assert_eq!(err("fba,pt", "%fcc0, %g1"), ErrorKind::InvalidOperand);
        assert_eq!(err("brz", "%g1, %g2"), ErrorKind::InvalidOperand);
        assert_eq!(err("ta", "128"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("ta", "%f0"), ErrorKind::InvalidOperand);
        assert_eq!(err("ta", "%f0, %g1"), ErrorKind::InvalidOperand);
        assert_eq!(err("ta", ""), ErrorKind::OperandCount);
        assert_eq!(err("ldfsr", "[%sp], %g1"), ErrorKind::InvalidOperand);
        assert_eq!(err("stfsr", "%g1, [%sp]"), ErrorKind::InvalidOperand);
        assert_eq!(err("ldd", "[%sp], %g1"), ErrorKind::InvalidOperand);
        assert_eq!(err("ld", "[%sp] 0x80, %g1"), ErrorKind::InvalidOperand);
        assert_eq!(err("lda", "[%sp], %g1"), ErrorKind::InvalidOperand);
        assert_eq!(err("ld", "[%sp + %hi(x)], %g1"), ErrorKind::InvalidOperand);
        assert_eq!(err("fadds", "%f32,%f0,%f0"), ErrorKind::InvalidOperand);
        assert_eq!(err("faddd", "%f1,%f0,%f0"), ErrorKind::InvalidOperand);
        assert_eq!(err("faddq", "%f2,%f0,%f0"), ErrorKind::InvalidOperand);
        assert_eq!(err("fadds", "%g0,%f0,%f0"), ErrorKind::InvalidOperand);
        assert_eq!(err("fcmps", "%g0,%f0,%f0"), ErrorKind::InvalidOperand);
        assert_eq!(err("fcmps", "%f0"), ErrorKind::OperandCount);
        assert_eq!(
            err("movrz", "%g1, 512, %g2"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(err("movrz", "%g1, %f0, %g2"), ErrorKind::InvalidOperand);
        assert_eq!(err("movrbogus", "%g1,%g2,%g3"), ErrorKind::UnknownMnemonic);
        assert_eq!(
            err("movne", "%xcc, 1024, %g1"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(err("movne", "%xcc, %f0, %g1"), ErrorKind::InvalidOperand);
        assert_eq!(err("movbogus", "%xcc, 1, %g1"), ErrorKind::UnknownMnemonic);
        assert_eq!(err("movbogus", "%fcc0, 1, %g1"), ErrorKind::UnknownMnemonic);
        assert_eq!(
            err("fmovsbogus", "%icc, %f0, %f2"),
            ErrorKind::UnknownMnemonic
        );
        assert_eq!(
            err("fmovsbogus", "%fcc0, %f0, %f2"),
            ErrorKind::UnknownMnemonic
        );
        assert_eq!(err("fmovse", "%g0, %f0, %f2"), ErrorKind::UnknownMnemonic);
    }

    #[test]
    fn handles_two_operand_call_and_rejects_misplaced_reloc_and_nonreg_mov_dst() {
        assert_eq!(enc("call", "0, 2"), "40000000");
        assert_eq!(err("mov", "%g1, 0"), ErrorKind::InvalidOperand);
        for (mn, ops) in [
            ("set", "%hi(foo), %g1"),
            ("be", "%hi(foo)"),
            ("be", "%xcc, %hi(foo)"),
            ("fbe", "%hi(foo)"),
            ("fbe", "%fcc0, %hi(foo)"),
            ("brz", "%g1, %hi(foo)"),
        ] {
            assert_eq!(
                encode_with_relocs(mn, ops).err().map(|e| e.kind()),
                Some(ErrorKind::InvalidOperand),
                "{mn} {ops}"
            );
        }
    }
}
