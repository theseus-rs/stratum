//! Clean-room IBM z/Architecture (s390 / s390x) GAS instruction encoder.

use alloc::vec;
use alloc::vec::Vec;

use crate::error::{Error, ErrorKind, Result};
use crate::operand::{Disp, Mem, Operand, SymExpr, SymMod, parse};
use crate::reg::{RegClass, Register};
use crate::reloc::{Encoded, RelocKind, RelocReq};

/// Encodes a single IBM z/Architecture instruction into big-endian bytes (2, 4, or 6 bytes).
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

/// Encodes a single IBM z/Architecture instruction, reporting any ELF relocations required by
/// symbolic operands (`sym`, `sym@PLT`, `sym@GOT`, `sym@GOTENT`, `sym@PCDBL`, `sym@GOTOFF`).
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
    let mut relocations = Vec::new();
    let bytes = encode_mnemonic(&lower, &ops, allow_relocs, &mut relocations)?;
    Ok(Encoded { bytes, relocations })
}

#[expect(
    clippy::too_many_lines,
    reason = "central z/Architecture mnemonic dispatcher mirrors SA22-7832-13 instruction formats"
)]
fn encode_mnemonic(
    mnemonic: &str,
    ops: &[Operand],
    allow_relocs: bool,
    relocs: &mut Vec<RelocReq>,
) -> Result<Vec<u8>> {
    match mnemonic {
        "insn" | ".insn" | ".inst" => return encode_raw(ops),
        "nop" => {
            expect_len(ops, 0)?;
            return Ok(vec![0x47, 0x00, 0x00, 0x00]);
        }
        "nopr" => return encode_nopr(ops),
        "br" => {
            expect_len(ops, 1)?;
            return Ok(vec![0x07, 0xf0 | gpr_at(ops, 0)?]);
        }
        "brc" => return encode_brc(ops, allow_relocs, relocs),
        "brcl" => return encode_brcl(ops, allow_relocs, relocs),
        "bc" => return encode_bc(ops, allow_relocs, relocs),
        "bcr" => {
            expect_len(ops, 2)?;
            let mask = u4_at(ops, 0)?;
            let r2 = gpr_at(ops, 1)?;
            return Ok(vec![0x07, pair(mask, r2)]);
        }
        "svc" => {
            expect_len(ops, 1)?;
            let imm = u8_at(ops, 0)?;
            return Ok(vec![0x0a, imm]);
        }
        "spm" => {
            expect_len(ops, 1)?;
            return Ok(vec![0x04, pair(gpr_at(ops, 0)?, 0)]);
        }
        "ear" => {
            expect_len(ops, 2)?;
            return Ok(vec![
                0xb2,
                0x4f,
                0x00,
                pair(gpr_at(ops, 0)?, ar_at(ops, 1)?),
            ]);
        }
        "sar" => {
            expect_len(ops, 2)?;
            return Ok(vec![
                0xb2,
                0x4e,
                0x00,
                pair(ar_at(ops, 0)?, gpr_at(ops, 1)?),
            ]);
        }
        "msr" => {
            expect_len(ops, 2)?;
            return Ok(vec![
                0xb2,
                0x52,
                0x00,
                pair(gpr_at(ops, 0)?, gpr_at(ops, 1)?),
            ]);
        }
        _ => {}
    }

    if let Some(mask) = lookup_short_j_alias(mnemonic) {
        expect_len(ops, 1)?;
        let field = encode_rel16(ops, 0, allow_relocs, relocs)?;
        return Ok(vec![0xa7, pair(mask, 0x4), field[0], field[1]]);
    }
    if let Some(mask) = lookup_long_jg_alias(mnemonic) {
        expect_len(ops, 1)?;
        let field = encode_rel32(ops, 0, allow_relocs, relocs)?;
        return Ok(vec![
            0xc0,
            pair(mask, 0x4),
            field[0],
            field[1],
            field[2],
            field[3],
        ]);
    }
    if let Some(mask) = lookup_br_alias(mnemonic) {
        expect_len(ops, 1)?;
        return Ok(vec![0x07, pair(mask, gpr_at(ops, 0)?)]);
    }
    if let Some(mask) = lookup_bc_alias(mnemonic) {
        expect_len(ops, 1)?;
        let (x2, b2, d2) = encode_mem12(mem_at(ops, 0)?, allow_relocs, relocs)?;
        return Ok(vec![0x47, pair(mask, x2), pair(b2, d2.0), d2.1]);
    }
    if let Some(bytes) = try_encode_rr(mnemonic, ops)? {
        return Ok(bytes);
    }
    if let Some(bytes) = try_encode_rre(mnemonic, ops)? {
        return Ok(bytes);
    }
    if let Some(bytes) = try_encode_rrf(mnemonic, ops)? {
        return Ok(bytes);
    }
    if let Some(bytes) = try_encode_ri(mnemonic, ops, allow_relocs, relocs)? {
        return Ok(bytes);
    }
    if let Some(bytes) = try_encode_ril(mnemonic, ops, allow_relocs, relocs)? {
        return Ok(bytes);
    }
    if let Some(bytes) = try_encode_rie(mnemonic, ops, allow_relocs, relocs)? {
        return Ok(bytes);
    }
    if let Some(bytes) = try_encode_rx(mnemonic, ops, allow_relocs, relocs)? {
        return Ok(bytes);
    }
    if let Some(bytes) = try_encode_rxy(mnemonic, ops, allow_relocs, relocs)? {
        return Ok(bytes);
    }
    if let Some(bytes) = try_encode_rs(mnemonic, ops, allow_relocs, relocs)? {
        return Ok(bytes);
    }
    if let Some(bytes) = try_encode_rsy(mnemonic, ops, allow_relocs, relocs)? {
        return Ok(bytes);
    }
    if let Some(bytes) = try_encode_si(mnemonic, ops, allow_relocs, relocs)? {
        return Ok(bytes);
    }
    if let Some(bytes) = try_encode_siy(mnemonic, ops, allow_relocs, relocs)? {
        return Ok(bytes);
    }
    if let Some(bytes) = try_encode_sil(mnemonic, ops, allow_relocs, relocs)? {
        return Ok(bytes);
    }
    if let Some(bytes) = try_encode_ss(mnemonic, ops)? {
        return Ok(bytes);
    }
    if let Some(bytes) = try_encode_bfp(mnemonic, ops, allow_relocs, relocs)? {
        return Ok(bytes);
    }
    if let Some(bytes) = try_encode_vector(mnemonic, ops)? {
        return Ok(bytes);
    }

    Err(Error::new(ErrorKind::UnknownMnemonic))
}

const fn pair(hi: u8, lo: u8) -> u8 {
    (hi << 4) | (lo & 0x0f)
}

fn expect_len(ops: &[Operand], expected: usize) -> Result<()> {
    if ops.len() == expected {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::OperandCount))
    }
}

fn reg_class_at(ops: &[Operand], index: usize, class: RegClass) -> Result<u8> {
    match ops.get(index) {
        Some(Operand::Reg(Register { class: c, index: i })) if *c == class => Ok(*i),
        _ => Err(Error::new(ErrorKind::InvalidOperand)),
    }
}

fn gpr_at(ops: &[Operand], index: usize) -> Result<u8> {
    reg_class_at(ops, index, RegClass::Gpr)
}

fn fpr_at(ops: &[Operand], index: usize) -> Result<u8> {
    reg_class_at(ops, index, RegClass::Fpr)
}

fn vr_at(ops: &[Operand], index: usize) -> Result<u8> {
    reg_class_at(ops, index, RegClass::Vr)
}

fn ar_at(ops: &[Operand], index: usize) -> Result<u8> {
    reg_class_at(ops, index, RegClass::Ar)
}

fn imm_at(ops: &[Operand], index: usize) -> Result<i128> {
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

fn u4_at(ops: &[Operand], index: usize) -> Result<u8> {
    let val = u8::try_from(imm_at(ops, index)?)
        .map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?;
    if val <= 15 {
        Ok(val)
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn u8_at(ops: &[Operand], index: usize) -> Result<u8> {
    u8::try_from(imm_at(ops, index)?).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))
}

fn i8_at(ops: &[Operand], index: usize) -> Result<u8> {
    let val = i8::try_from(imm_at(ops, index)?)
        .map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?;
    Ok(val.to_be_bytes()[0])
}

fn i16_at(ops: &[Operand], index: usize) -> Result<[u8; 2]> {
    let val = i16::try_from(imm_at(ops, index)?)
        .map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?;
    Ok(val.to_be_bytes())
}

fn u16_at(ops: &[Operand], index: usize) -> Result<[u8; 2]> {
    let val = u16::try_from(imm_at(ops, index)?)
        .map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?;
    Ok(val.to_be_bytes())
}

fn i32_at(ops: &[Operand], index: usize) -> Result<[u8; 4]> {
    let val = i32::try_from(imm_at(ops, index)?)
        .map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?;
    Ok(val.to_be_bytes())
}

fn u32_at(ops: &[Operand], index: usize) -> Result<[u8; 4]> {
    let val = u32::try_from(imm_at(ops, index)?)
        .map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?;
    Ok(val.to_be_bytes())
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

fn encode_rel16(
    ops: &[Operand],
    index: usize,
    allow_relocs: bool,
    relocs: &mut Vec<RelocReq>,
) -> Result<[u8; 2]> {
    match ops.get(index) {
        Some(Operand::Imm(bytes)) => {
            if bytes % 2 != 0 {
                return Err(Error::new(ErrorKind::ImmediateOutOfRange));
            }
            let halfwords =
                i16::try_from(bytes / 2).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?;
            Ok(halfwords.to_be_bytes())
        }
        Some(Operand::Sym(sym)) => {
            let kind = match sym.modifier {
                SymMod::None | SymMod::PcDbl => RelocKind::Pc16Dbl,
                SymMod::Plt => RelocKind::Plt16Dbl,
                _ => return Err(Error::new(ErrorKind::InvalidOperand)),
            };
            push_reloc(allow_relocs, 2, kind, sym, relocs)?;
            Ok([0, 0])
        }
        _ => Err(Error::new(ErrorKind::InvalidOperand)),
    }
}

fn encode_rel32(
    ops: &[Operand],
    index: usize,
    allow_relocs: bool,
    relocs: &mut Vec<RelocReq>,
) -> Result<[u8; 4]> {
    match ops.get(index) {
        Some(Operand::Imm(bytes)) => {
            if bytes % 2 != 0 {
                return Err(Error::new(ErrorKind::ImmediateOutOfRange));
            }
            let halfwords =
                i32::try_from(bytes / 2).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?;
            Ok(halfwords.to_be_bytes())
        }
        Some(Operand::Sym(sym)) => {
            let kind = match sym.modifier {
                SymMod::None | SymMod::PcDbl => {
                    if sym.symbol == "_GLOBAL_OFFSET_TABLE_" {
                        RelocKind::GotPcDbl
                    } else {
                        RelocKind::Pc32Dbl
                    }
                }
                SymMod::Plt => RelocKind::Plt32Dbl,
                SymMod::GotEnt => RelocKind::GotEnt,
                _ => return Err(Error::new(ErrorKind::InvalidOperand)),
            };
            push_reloc(allow_relocs, 2, kind, sym, relocs)?;
            Ok([0, 0, 0, 0])
        }
        _ => Err(Error::new(ErrorKind::InvalidOperand)),
    }
}

fn encode_disp12_val(val: i128) -> Result<(u8, u8)> {
    let raw = u16::try_from(val).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?;
    if raw > 0x0fff {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    Ok(raw.to_be_bytes().into())
}

fn encode_disp20_val(val: i128) -> Result<(u8, u8, u8)> {
    if !(-0x8_0000..=0x7_ffff).contains(&val) {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "range-checked above to fit signed 20-bit two's complement"
    )]
    let raw = (val as i32 as u32) & 0xf_ffff;
    let [_, dh, dl_hi, dl_lo] = raw.to_be_bytes();
    let dh_byte = (dh << 4) | (dl_hi >> 4);
    Ok((dl_hi & 0x0f, dl_lo, dh_byte))
}

fn encode_mem12(
    mem: &Mem,
    allow_relocs: bool,
    relocs: &mut Vec<RelocReq>,
) -> Result<(u8, u8, (u8, u8))> {
    if mem.length.is_some() {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    let disp = match &mem.disp {
        Disp::Imm(val) => encode_disp12_val(*val)?,
        Disp::Sym(sym) => {
            let kind = match sym.modifier {
                SymMod::None => RelocKind::Disp12,
                SymMod::Got => RelocKind::Got12,
                _ => return Err(Error::new(ErrorKind::InvalidOperand)),
            };
            push_reloc(allow_relocs, 2, kind, sym, relocs)?;
            (0, 0)
        }
    };
    Ok((mem.index.unwrap_or(0), mem.base, disp))
}

fn encode_mem12_no_index(
    mem: &Mem,
    allow_relocs: bool,
    relocs: &mut Vec<RelocReq>,
) -> Result<(u8, (u8, u8))> {
    let (x2, b2, d2) = encode_mem12(mem, allow_relocs, relocs)?;
    if x2 != 0 {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    Ok((b2, d2))
}

fn encode_mem20(
    mem: &Mem,
    allow_relocs: bool,
    relocs: &mut Vec<RelocReq>,
) -> Result<(u8, u8, (u8, u8, u8))> {
    if mem.length.is_some() {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    let disp = match &mem.disp {
        Disp::Imm(val) => encode_disp20_val(*val)?,
        Disp::Sym(sym) => {
            let kind = match sym.modifier {
                SymMod::None => RelocKind::Disp20,
                SymMod::Got => RelocKind::Got20,
                _ => return Err(Error::new(ErrorKind::InvalidOperand)),
            };
            push_reloc(allow_relocs, 2, kind, sym, relocs)?;
            (0, 0, 0)
        }
    };
    Ok((mem.index.unwrap_or(0), mem.base, disp))
}

fn encode_mem20_no_index(
    mem: &Mem,
    allow_relocs: bool,
    relocs: &mut Vec<RelocReq>,
) -> Result<(u8, (u8, u8, u8))> {
    let (x2, b2, d2) = encode_mem20(mem, allow_relocs, relocs)?;
    if x2 != 0 {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    Ok((b2, d2))
}

fn encode_nopr(ops: &[Operand]) -> Result<Vec<u8>> {
    match ops.len() {
        0 => Ok(vec![0x07, 0x00]),
        1 => Ok(vec![0x07, gpr_at(ops, 0)?]),
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn encode_brc(ops: &[Operand], allow_relocs: bool, relocs: &mut Vec<RelocReq>) -> Result<Vec<u8>> {
    expect_len(ops, 2)?;
    let mask = u4_at(ops, 0)?;
    let field = encode_rel16(ops, 1, allow_relocs, relocs)?;
    Ok(vec![0xa7, pair(mask, 0x4), field[0], field[1]])
}

fn encode_brcl(ops: &[Operand], allow_relocs: bool, relocs: &mut Vec<RelocReq>) -> Result<Vec<u8>> {
    expect_len(ops, 2)?;
    let mask = u4_at(ops, 0)?;
    let field = encode_rel32(ops, 1, allow_relocs, relocs)?;
    Ok(vec![
        0xc0,
        pair(mask, 0x4),
        field[0],
        field[1],
        field[2],
        field[3],
    ])
}

fn encode_bc(ops: &[Operand], allow_relocs: bool, relocs: &mut Vec<RelocReq>) -> Result<Vec<u8>> {
    expect_len(ops, 2)?;
    let mask = u4_at(ops, 0)?;
    let (x2, b2, d2) = encode_mem12(mem_at(ops, 1)?, allow_relocs, relocs)?;
    Ok(vec![0x47, pair(mask, x2), pair(b2, d2.0), d2.1])
}

fn lookup_cond_mask(suffix: &str) -> Option<u8> {
    Some(match suffix {
        "o" => 0x1,
        "h" | "p" => 0x2,
        "nle" => 0x3,
        "l" | "m" => 0x4,
        "nhe" => 0x5,
        "lh" => 0x6,
        "ne" | "nz" => 0x7,
        "e" | "z" => 0x8,
        "he" | "nl" | "nm" => 0xa,
        "le" | "nh" | "np" => 0xc,
        "no" => 0xe,
        "" => 0xf,
        _ => return None,
    })
}

fn lookup_branch_cond_mask(suffix: &str) -> Option<u8> {
    match suffix {
        "nl" => Some(0xb),
        "nh" => Some(0xd),
        _ => lookup_cond_mask(suffix),
    }
}

fn lookup_short_j_alias(mnemonic: &str) -> Option<u8> {
    let suffix = mnemonic.strip_prefix('j')?;
    if suffix.starts_with('g') {
        return None;
    }
    lookup_branch_cond_mask(suffix)
}

fn lookup_long_jg_alias(mnemonic: &str) -> Option<u8> {
    let suffix = mnemonic.strip_prefix("jg")?;
    lookup_branch_cond_mask(suffix)
}

fn lookup_br_alias(mnemonic: &str) -> Option<u8> {
    let inner = mnemonic.strip_prefix('b')?.strip_suffix('r')?;
    lookup_branch_cond_mask(inner)
}

fn lookup_bc_alias(mnemonic: &str) -> Option<u8> {
    let suffix = mnemonic.strip_prefix('b')?;
    if suffix.is_empty() {
        return Some(0xf);
    }
    lookup_branch_cond_mask(suffix)
}

fn try_encode_rr(mnemonic: &str, ops: &[Operand]) -> Result<Option<Vec<u8>>> {
    let op: u8 = match mnemonic {
        "balr" => 0x05,
        "bctr" => 0x06,
        "bassm" => 0x0c,
        "basr" => 0x0d,
        "lpr" => 0x10,
        "lnr" => 0x11,
        "ltr" => 0x12,
        "lcr" => 0x13,
        "nr" => 0x14,
        "clr" => 0x15,
        "or" => 0x16,
        "xr" => 0x17,
        "lr" => 0x18,
        "cr" => 0x19,
        "ar" => 0x1a,
        "sr" => 0x1b,
        "mr" => 0x1c,
        "dr" => 0x1d,
        "alr" => 0x1e,
        "slr" => 0x1f,
        _ => return Ok(None),
    };
    expect_len(ops, 2)?;
    Ok(Some(vec![op, pair(gpr_at(ops, 0)?, gpr_at(ops, 1)?)]))
}

fn try_encode_rre(mnemonic: &str, ops: &[Operand]) -> Result<Option<Vec<u8>>> {
    let op2: u8 = match mnemonic {
        "lpgr" => 0x00,
        "lngr" => 0x01,
        "ltgr" => 0x02,
        "lcgr" => 0x03,
        "lgr" => 0x04,
        "lurag" => 0x05,
        "lgbr" => 0x06,
        "lghr" => 0x07,
        "agr" => 0x08,
        "sgr" => 0x09,
        "algr" => 0x0a,
        "slgr" => 0x0b,
        "msgr" => 0x0c,
        "dsgr" => 0x0d,
        "eregg" => 0x0e,
        "lrvgr" => 0x0f,
        "lpgfr" => 0x10,
        "lngfr" => 0x11,
        "ltgfr" => 0x12,
        "lcgfr" => 0x13,
        "lgfr" => 0x14,
        "llgfr" => 0x16,
        "llgtr" => 0x17,
        "agfr" => 0x18,
        "sgfr" => 0x19,
        "algfr" => 0x1a,
        "slgfr" => 0x1b,
        "msgfr" => 0x1c,
        "dsgfr" => 0x1d,
        "lrvr" => 0x1f,
        "cgr" => 0x20,
        "clgr" => 0x21,
        "sturg" => 0x25,
        "lbr" => 0x26,
        "lhr" => 0x27,
        "cgfr" => 0x30,
        "clgfr" => 0x31,
        "ngr" => 0x80,
        "ogr" => 0x81,
        "xgr" => 0x82,
        "flogr" => 0x83,
        "llgcr" => 0x84,
        "llghr" => 0x85,
        "mlgr" => 0x86,
        "dlgr" => 0x87,
        "alcgr" => 0x88,
        "slbgr" => 0x89,
        "llcr" => 0x94,
        "llhr" => 0x95,
        "mlr" => 0x96,
        "dlr" => 0x97,
        "alcr" => 0x98,
        "slbr" => 0x99,
        "popcnt" => 0xe1,
        _ => return Ok(None),
    };
    expect_len(ops, 2)?;
    Ok(Some(vec![
        0xb9,
        op2,
        0x00,
        pair(gpr_at(ops, 0)?, gpr_at(ops, 1)?),
    ]))
}

fn try_encode_rrf(mnemonic: &str, ops: &[Operand]) -> Result<Option<Vec<u8>>> {
    let op2_3op: Option<u8> = match mnemonic {
        "ngrk" => Some(0xe4),
        "ogrk" => Some(0xe6),
        "xgrk" => Some(0xe7),
        "agrk" => Some(0xe8),
        "sgrk" => Some(0xe9),
        "algrk" => Some(0xea),
        "slgrk" => Some(0xeb),
        "nrk" => Some(0xf4),
        "ork" => Some(0xf6),
        "xrk" => Some(0xf7),
        "ark" => Some(0xf8),
        "srk" => Some(0xf9),
        "alrk" => Some(0xfa),
        "slrk" => Some(0xfb),
        _ => None,
    };
    if let Some(op2) = op2_3op {
        expect_len(ops, 3)?;
        let r1 = gpr_at(ops, 0)?;
        let r2 = gpr_at(ops, 1)?;
        let r3 = gpr_at(ops, 2)?;
        return Ok(Some(vec![0xb9, op2, pair(r3, 0), pair(r1, r2)]));
    }

    if let Some((op2, fixed_mask)) = match mnemonic {
        "locr" => Some((0xf2_u8, None)),
        "locgr" => Some((0xe2_u8, None)),
        _ => mnemonic
            .strip_prefix("locgr")
            .and_then(lookup_branch_cond_mask)
            .map(|m| (0xe2_u8, Some(m)))
            .or_else(|| {
                mnemonic
                    .strip_prefix("locr")
                    .and_then(lookup_branch_cond_mask)
                    .map(|m| (0xf2_u8, Some(m)))
            }),
    } {
        let (r1, r2, m3) = if let Some(m) = fixed_mask {
            expect_len(ops, 2)?;
            (gpr_at(ops, 0)?, gpr_at(ops, 1)?, m)
        } else {
            expect_len(ops, 3)?;
            (gpr_at(ops, 0)?, gpr_at(ops, 1)?, u4_at(ops, 2)?)
        };
        return Ok(Some(vec![0xb9, op2, pair(m3, 0), pair(r1, r2)]));
    }
    Ok(None)
}

#[derive(Clone, Copy)]
enum RiKind {
    SImm16,
    UImm16,
    Rel16,
}

fn try_encode_ri(
    mnemonic: &str,
    ops: &[Operand],
    allow_relocs: bool,
    relocs: &mut Vec<RelocReq>,
) -> Result<Option<Vec<u8>>> {
    let (op0, op2, kind) = match mnemonic {
        "iihh" => (0xa5_u8, 0x0_u8, RiKind::UImm16),
        "iihl" => (0xa5, 0x1, RiKind::UImm16),
        "iilh" => (0xa5, 0x2, RiKind::UImm16),
        "iill" => (0xa5, 0x3, RiKind::UImm16),
        "nihh" => (0xa5, 0x4, RiKind::UImm16),
        "nihl" => (0xa5, 0x5, RiKind::UImm16),
        "nilh" => (0xa5, 0x6, RiKind::UImm16),
        "nill" => (0xa5, 0x7, RiKind::UImm16),
        "oihh" => (0xa5, 0x8, RiKind::UImm16),
        "oihl" => (0xa5, 0x9, RiKind::UImm16),
        "oilh" => (0xa5, 0xa, RiKind::UImm16),
        "oill" => (0xa5, 0xb, RiKind::UImm16),
        "llihh" => (0xa5, 0xc, RiKind::UImm16),
        "llihl" => (0xa5, 0xd, RiKind::UImm16),
        "llilh" => (0xa5, 0xe, RiKind::UImm16),
        "llill" => (0xa5, 0xf, RiKind::UImm16),
        "tmlh" => (0xa7, 0x0, RiKind::UImm16),
        "tmll" => (0xa7, 0x1, RiKind::UImm16),
        "tmhh" => (0xa7, 0x2, RiKind::UImm16),
        "tmhl" => (0xa7, 0x3, RiKind::UImm16),
        "bras" => (0xa7, 0x5, RiKind::Rel16),
        "brct" => (0xa7, 0x6, RiKind::Rel16),
        "brctg" => (0xa7, 0x7, RiKind::Rel16),
        "lhi" => (0xa7, 0x8, RiKind::SImm16),
        "lghi" => (0xa7, 0x9, RiKind::SImm16),
        "ahi" => (0xa7, 0xa, RiKind::SImm16),
        "aghi" => (0xa7, 0xb, RiKind::SImm16),
        "mhi" => (0xa7, 0xc, RiKind::SImm16),
        "mghi" => (0xa7, 0xd, RiKind::SImm16),
        "chi" => (0xa7, 0xe, RiKind::SImm16),
        "cghi" => (0xa7, 0xf, RiKind::SImm16),
        _ => return Ok(None),
    };
    expect_len(ops, 2)?;
    let r1 = gpr_at(ops, 0)?;
    let field = match kind {
        RiKind::SImm16 => i16_at(ops, 1)?,
        RiKind::UImm16 => u16_at(ops, 1)?,
        RiKind::Rel16 => encode_rel16(ops, 1, allow_relocs, relocs)?,
    };
    Ok(Some(vec![op0, pair(r1, op2), field[0], field[1]]))
}

#[derive(Clone, Copy)]
enum RilKind {
    SImm32,
    UImm32,
    Rel32,
}

fn try_encode_ril(
    mnemonic: &str,
    ops: &[Operand],
    allow_relocs: bool,
    relocs: &mut Vec<RelocReq>,
) -> Result<Option<Vec<u8>>> {
    let (op0, op2, kind) = match mnemonic {
        "larl" => (0xc0_u8, 0x0_u8, RilKind::Rel32),
        "lgfi" => (0xc0, 0x1, RilKind::SImm32),
        "brasl" => (0xc0, 0x5, RilKind::Rel32),
        "xihf" => (0xc0, 0x6, RilKind::UImm32),
        "xilf" => (0xc0, 0x7, RilKind::UImm32),
        "iihf" => (0xc0, 0x8, RilKind::UImm32),
        "iilf" => (0xc0, 0x9, RilKind::UImm32),
        "nihf" => (0xc0, 0xa, RilKind::UImm32),
        "nilf" => (0xc0, 0xb, RilKind::UImm32),
        "oihf" => (0xc0, 0xc, RilKind::UImm32),
        "oilf" => (0xc0, 0xd, RilKind::UImm32),
        "llihf" => (0xc0, 0xe, RilKind::UImm32),
        "llilf" => (0xc0, 0xf, RilKind::UImm32),
        "msgfi" => (0xc2, 0x0, RilKind::SImm32),
        "msfi" => (0xc2, 0x1, RilKind::SImm32),
        "slgfi" => (0xc2, 0x4, RilKind::UImm32),
        "slfi" => (0xc2, 0x5, RilKind::UImm32),
        "agfi" => (0xc2, 0x8, RilKind::SImm32),
        "afi" => (0xc2, 0x9, RilKind::SImm32),
        "algfi" => (0xc2, 0xa, RilKind::UImm32),
        "alfi" => (0xc2, 0xb, RilKind::UImm32),
        "cgfi" => (0xc2, 0xc, RilKind::SImm32),
        "cfi" => (0xc2, 0xd, RilKind::SImm32),
        "clgfi" => (0xc2, 0xe, RilKind::UImm32),
        "clfi" => (0xc2, 0xf, RilKind::UImm32),
        "llhrl" => (0xc4, 0x2, RilKind::Rel32),
        "lghrl" => (0xc4, 0x4, RilKind::Rel32),
        "lhrl" => (0xc4, 0x5, RilKind::Rel32),
        "llghrl" => (0xc4, 0x6, RilKind::Rel32),
        "sthrl" => (0xc4, 0x7, RilKind::Rel32),
        "lgrl" => (0xc4, 0x8, RilKind::Rel32),
        "stgrl" => (0xc4, 0xb, RilKind::Rel32),
        "lgfrl" => (0xc4, 0xc, RilKind::Rel32),
        "lrl" => (0xc4, 0xd, RilKind::Rel32),
        "llgfrl" => (0xc4, 0xe, RilKind::Rel32),
        "strl" => (0xc4, 0xf, RilKind::Rel32),
        "exrl" => (0xc6, 0x0, RilKind::Rel32),
        "cghrl" => (0xc6, 0x4, RilKind::Rel32),
        "chrl" => (0xc6, 0x5, RilKind::Rel32),
        "clghrl" => (0xc6, 0x6, RilKind::Rel32),
        "clhrl" => (0xc6, 0x7, RilKind::Rel32),
        "cgrl" => (0xc6, 0x8, RilKind::Rel32),
        "clgrl" => (0xc6, 0xa, RilKind::Rel32),
        "cgfrl" => (0xc6, 0xc, RilKind::Rel32),
        "crl" => (0xc6, 0xd, RilKind::Rel32),
        "clgfrl" => (0xc6, 0xe, RilKind::Rel32),
        "clrl" => (0xc6, 0xf, RilKind::Rel32),
        _ => return Ok(None),
    };
    expect_len(ops, 2)?;
    let r1 = gpr_at(ops, 0)?;
    let field = match kind {
        RilKind::SImm32 => i32_at(ops, 1)?,
        RilKind::UImm32 => u32_at(ops, 1)?,
        RilKind::Rel32 => encode_rel32(ops, 1, allow_relocs, relocs)?,
    };
    Ok(Some(vec![
        op0,
        pair(r1, op2),
        field[0],
        field[1],
        field[2],
        field[3],
    ]))
}

fn try_encode_rie(
    mnemonic: &str,
    ops: &[Operand],
    allow_relocs: bool,
    relocs: &mut Vec<RelocReq>,
) -> Result<Option<Vec<u8>>> {
    if let Some(op2) = match mnemonic {
        "ahik" => Some(0xd8_u8),
        "aghik" => Some(0xd9),
        "alhsik" => Some(0xda),
        "alghsik" => Some(0xdb),
        _ => None,
    } {
        expect_len(ops, 3)?;
        let r1 = gpr_at(ops, 0)?;
        let r3 = gpr_at(ops, 1)?;
        let imm = i16_at(ops, 2)?;
        return Ok(Some(vec![0xec, pair(r1, r3), imm[0], imm[1], 0x00, op2]));
    }

    if let Some(op2) = match mnemonic {
        "rnsbg" => Some(0x54_u8),
        "risbg" => Some(0x55),
        "rosbg" => Some(0x56),
        "rxsbg" => Some(0x57),
        "risbgn" => Some(0x59),
        _ => None,
    } {
        expect_len(ops, 5)?;
        let r1 = gpr_at(ops, 0)?;
        let r2 = gpr_at(ops, 1)?;
        let i3 = u8_at(ops, 2)?;
        let i4 = u8_at(ops, 3)?;
        let i5 = u8_at(ops, 4)?;
        return Ok(Some(vec![0xec, pair(r1, r2), i3, i4, i5, op2]));
    }

    if let Some((op2, fixed_mask)) = lookup_rie_reg_branch(mnemonic) {
        let (r1, r2, m3, target_idx) = if let Some(m) = fixed_mask {
            expect_len(ops, 3)?;
            (gpr_at(ops, 0)?, gpr_at(ops, 1)?, m, 2)
        } else {
            expect_len(ops, 4)?;
            (gpr_at(ops, 0)?, gpr_at(ops, 1)?, u4_at(ops, 2)?, 3)
        };
        let disp = encode_rel16(ops, target_idx, allow_relocs, relocs)?;
        return Ok(Some(vec![
            0xec,
            pair(r1, r2),
            disp[0],
            disp[1],
            pair(m3, 0),
            op2,
        ]));
    }

    if let Some((op2, unsigned_imm, fixed_mask)) = lookup_rie_imm_branch(mnemonic) {
        let (r1, imm_byte, m3, target_idx) = if let Some(m) = fixed_mask {
            expect_len(ops, 3)?;
            let imm = if unsigned_imm {
                u8_at(ops, 1)?
            } else {
                i8_at(ops, 1)?
            };
            (gpr_at(ops, 0)?, imm, m, 2)
        } else {
            expect_len(ops, 4)?;
            let imm = if unsigned_imm {
                u8_at(ops, 1)?
            } else {
                i8_at(ops, 1)?
            };
            (gpr_at(ops, 0)?, imm, u4_at(ops, 2)?, 3)
        };
        let disp = encode_rel16(ops, target_idx, allow_relocs, relocs)?;
        return Ok(Some(vec![
            0xec,
            pair(r1, m3),
            disp[0],
            disp[1],
            imm_byte,
            op2,
        ]));
    }

    Ok(None)
}

fn lookup_rie_reg_branch(mnemonic: &str) -> Option<(u8, Option<u8>)> {
    for (prefix, op2) in [
        ("clgrj", 0x65_u8),
        ("cgrj", 0x64),
        ("clrj", 0x77),
        ("crj", 0x76),
    ] {
        if let Some(suffix) = mnemonic.strip_prefix(prefix) {
            if suffix.is_empty() {
                return Some((op2, None));
            }
            return lookup_branch_cond_mask(suffix).map(|m| (op2, Some(m)));
        }
    }
    None
}

fn lookup_rie_imm_branch(mnemonic: &str) -> Option<(u8, bool, Option<u8>)> {
    for (prefix, op2, unsigned) in [
        ("clgij", 0x7d_u8, true),
        ("cgij", 0x7c, false),
        ("clij", 0x7f, true),
        ("cij", 0x7e, false),
    ] {
        if let Some(suffix) = mnemonic.strip_prefix(prefix) {
            if suffix.is_empty() {
                return Some((op2, unsigned, None));
            }
            return lookup_branch_cond_mask(suffix).map(|m| (op2, unsigned, Some(m)));
        }
    }
    None
}

fn try_encode_rx(
    mnemonic: &str,
    ops: &[Operand],
    allow_relocs: bool,
    relocs: &mut Vec<RelocReq>,
) -> Result<Option<Vec<u8>>> {
    let op: u8 = match mnemonic {
        "sth" => 0x40,
        "la" => 0x41,
        "stc" => 0x42,
        "ic" => 0x43,
        "ex" => 0x44,
        "bal" => 0x45,
        "bct" => 0x46,
        "lh" => 0x48,
        "ch" => 0x49,
        "ah" => 0x4a,
        "sh" => 0x4b,
        "mh" => 0x4c,
        "bas" => 0x4d,
        "st" => 0x50,
        "n" => 0x54,
        "cl" => 0x55,
        "o" => 0x56,
        "x" => 0x57,
        "l" => 0x58,
        "c" => 0x59,
        "a" => 0x5a,
        "s" => 0x5b,
        "m" => 0x5c,
        "d" => 0x5d,
        "al" => 0x5e,
        "sl" => 0x5f,
        "ms" => 0x71,
        _ => return Ok(None),
    };
    expect_len(ops, 2)?;
    let r1 = gpr_at(ops, 0)?;
    let (x2, b2, d2) = encode_mem12(mem_at(ops, 1)?, allow_relocs, relocs)?;
    Ok(Some(vec![op, pair(r1, x2), pair(b2, d2.0), d2.1]))
}

fn try_encode_rxy(
    mnemonic: &str,
    ops: &[Operand],
    allow_relocs: bool,
    relocs: &mut Vec<RelocReq>,
) -> Result<Option<Vec<u8>>> {
    let op2: u8 = match mnemonic {
        "ltg" => 0x02,
        "lg" => 0x04,
        "ag" => 0x08,
        "sg" => 0x09,
        "alg" => 0x0a,
        "slg" => 0x0b,
        "msg" => 0x0c,
        "dsg" => 0x0d,
        "lrvg" => 0x0f,
        "lt" => 0x12,
        "lgf" => 0x14,
        "lgh" => 0x15,
        "llgf" => 0x16,
        "llgt" => 0x17,
        "agf" => 0x18,
        "sgf" => 0x19,
        "algf" => 0x1a,
        "slgf" => 0x1b,
        "msgf" => 0x1c,
        "dsgf" => 0x1d,
        "lrv" => 0x1e,
        "lrvh" => 0x1f,
        "cg" => 0x20,
        "clg" => 0x21,
        "stg" => 0x24,
        "strvg" => 0x2f,
        "cgf" => 0x30,
        "clgf" => 0x31,
        "ltgf" => 0x32,
        "strv" => 0x3e,
        "strvh" => 0x3f,
        "bctg" => 0x46,
        "sty" => 0x50,
        "ny" => 0x54,
        "cly" => 0x55,
        "oy" => 0x56,
        "xy" => 0x57,
        "ly" => 0x58,
        "cy" => 0x59,
        "ay" => 0x5a,
        "sy" => 0x5b,
        "sthy" => 0x70,
        "lay" => 0x71,
        "stcy" => 0x72,
        "icy" => 0x73,
        "lb" => 0x76,
        "lgb" => 0x77,
        "lhy" => 0x78,
        "chy" => 0x79,
        "ahy" => 0x7a,
        "shy" => 0x7b,
        "mhy" => 0x7c,
        "ng" => 0x80,
        "og" => 0x81,
        "xg" => 0x82,
        "mlg" => 0x86,
        "dlg" => 0x87,
        "llgc" => 0x90,
        "llgh" => 0x91,
        _ => return Ok(None),
    };
    expect_len(ops, 2)?;
    let r1 = gpr_at(ops, 0)?;
    let (x2, b2, d2) = encode_mem20(mem_at(ops, 1)?, allow_relocs, relocs)?;
    Ok(Some(vec![
        0xe3,
        pair(r1, x2),
        pair(b2, d2.0),
        d2.1,
        d2.2,
        op2,
    ]))
}

fn try_encode_rs(
    mnemonic: &str,
    ops: &[Operand],
    allow_relocs: bool,
    relocs: &mut Vec<RelocReq>,
) -> Result<Option<Vec<u8>>> {
    if let Some(op) = match mnemonic {
        "srl" => Some(0x88_u8),
        "sll" => Some(0x89),
        "sra" => Some(0x8a),
        "sla" => Some(0x8b),
        "srdl" => Some(0x8c),
        "sldl" => Some(0x8d),
        "srda" => Some(0x8e),
        "slda" => Some(0x8f),
        _ => None,
    } {
        expect_len(ops, 2)?;
        let r1 = gpr_at(ops, 0)?;
        let (b2, d2) = match ops.get(1) {
            Some(Operand::Imm(amt)) => (0_u8, encode_disp12_val(*amt)?),
            Some(Operand::Mem(mem)) => encode_mem12_no_index(mem, allow_relocs, relocs)?,
            _ => return Err(Error::new(ErrorKind::InvalidOperand)),
        };
        return Ok(Some(vec![op, pair(r1, 0), pair(b2, d2.0), d2.1]));
    }

    let (op, second_is_mask) = match mnemonic {
        "bxh" => (0x86_u8, false),
        "bxle" => (0x87, false),
        "stm" => (0x90, false),
        "lm" => (0x98, false),
        "cs" => (0xba, false),
        "cds" => (0xbb, false),
        "stcm" => (0xbe, true),
        "icm" => (0xbf, true),
        _ => return Ok(None),
    };
    expect_len(ops, 3)?;
    let r1 = gpr_at(ops, 0)?;
    let r3 = if second_is_mask {
        u4_at(ops, 1)?
    } else {
        gpr_at(ops, 1)?
    };
    let (b2, d2) = encode_mem12_no_index(mem_at(ops, 2)?, allow_relocs, relocs)?;
    Ok(Some(vec![op, pair(r1, r3), pair(b2, d2.0), d2.1]))
}

fn try_encode_rsy(
    mnemonic: &str,
    ops: &[Operand],
    allow_relocs: bool,
    relocs: &mut Vec<RelocReq>,
) -> Result<Option<Vec<u8>>> {
    if let Some(op2) = match mnemonic {
        "srag" => Some(0x0a_u8),
        "slag" => Some(0x0b),
        "srlg" => Some(0x0c),
        "sllg" => Some(0x0d),
        "rllg" => Some(0x1c),
        "rll" => Some(0x1d),
        "srak" => Some(0xdc),
        "slak" => Some(0xdd),
        "srlk" => Some(0xde),
        "sllk" => Some(0xdf),
        _ => None,
    } {
        expect_len(ops, 3)?;
        let r1 = gpr_at(ops, 0)?;
        let r3 = gpr_at(ops, 1)?;
        let (b2, d2) = match ops.get(2) {
            Some(Operand::Imm(amt)) => (0_u8, encode_disp20_val(*amt)?),
            Some(Operand::Mem(mem)) => encode_mem20_no_index(mem, allow_relocs, relocs)?,
            _ => return Err(Error::new(ErrorKind::InvalidOperand)),
        };
        return Ok(Some(vec![
            0xeb,
            pair(r1, r3),
            pair(b2, d2.0),
            d2.1,
            d2.2,
            op2,
        ]));
    }

    if let Some(op2) = match mnemonic {
        "locg" => Some(0xe2_u8),
        "stocg" => Some(0xe3),
        "loc" => Some(0xf2),
        "stoc" => Some(0xf3),
        _ => None,
    } {
        expect_len(ops, 3)?;
        let r1 = gpr_at(ops, 0)?;
        let (b2, d2) = encode_mem20_no_index(mem_at(ops, 1)?, allow_relocs, relocs)?;
        let m3 = u4_at(ops, 2)?;
        return Ok(Some(vec![
            0xeb,
            pair(r1, m3),
            pair(b2, d2.0),
            d2.1,
            d2.2,
            op2,
        ]));
    }

    let op2: u8 = match mnemonic {
        "lmg" => 0x04,
        "csy" => 0x14,
        "stmg" => 0x24,
        "csg" => 0x30,
        "cdsg" => 0x3e,
        "stmy" => 0x90,
        "lmy" => 0x98,
        _ => return Ok(None),
    };
    expect_len(ops, 3)?;
    let r1 = gpr_at(ops, 0)?;
    let r3 = gpr_at(ops, 1)?;
    let (b2, d2) = encode_mem20_no_index(mem_at(ops, 2)?, allow_relocs, relocs)?;
    Ok(Some(vec![
        0xeb,
        pair(r1, r3),
        pair(b2, d2.0),
        d2.1,
        d2.2,
        op2,
    ]))
}

fn try_encode_si(
    mnemonic: &str,
    ops: &[Operand],
    allow_relocs: bool,
    relocs: &mut Vec<RelocReq>,
) -> Result<Option<Vec<u8>>> {
    let op: u8 = match mnemonic {
        "tm" => 0x91,
        "mvi" => 0x92,
        "ni" => 0x94,
        "cli" => 0x95,
        "oi" => 0x96,
        "xi" => 0x97,
        _ => return Ok(None),
    };
    expect_len(ops, 2)?;
    let (b1, d1) = encode_mem12_no_index(mem_at(ops, 0)?, allow_relocs, relocs)?;
    let imm = u8_at(ops, 1)?;
    Ok(Some(vec![op, imm, pair(b1, d1.0), d1.1]))
}

fn try_encode_siy(
    mnemonic: &str,
    ops: &[Operand],
    allow_relocs: bool,
    relocs: &mut Vec<RelocReq>,
) -> Result<Option<Vec<u8>>> {
    let (op2, signed) = match mnemonic {
        "tmy" => (0x51_u8, false),
        "mviy" => (0x52, false),
        "niy" => (0x54, false),
        "cliy" => (0x55, false),
        "oiy" => (0x56, false),
        "xiy" => (0x57, false),
        "asi" => (0x6a, true),
        "alsi" => (0x6e, true),
        "agsi" => (0x7a, true),
        "algsi" => (0x7e, true),
        _ => return Ok(None),
    };
    expect_len(ops, 2)?;
    let (b1, d1) = encode_mem20_no_index(mem_at(ops, 0)?, allow_relocs, relocs)?;
    let imm = if signed {
        i8_at(ops, 1)?
    } else {
        u8_at(ops, 1)?
    };
    Ok(Some(vec![0xeb, imm, pair(b1, d1.0), d1.1, d1.2, op2]))
}

fn try_encode_sil(
    mnemonic: &str,
    ops: &[Operand],
    allow_relocs: bool,
    relocs: &mut Vec<RelocReq>,
) -> Result<Option<Vec<u8>>> {
    let (op2, unsigned) = match mnemonic {
        "mvhhi" => (0x44_u8, false),
        "mvghi" => (0x48, false),
        "mvhi" => (0x4c, false),
        "chhsi" => (0x54, false),
        "clhhsi" => (0x55, true),
        "cghsi" => (0x58, false),
        "clghsi" => (0x59, true),
        "chsi" => (0x5c, false),
        "clfhsi" => (0x5d, true),
        _ => return Ok(None),
    };
    expect_len(ops, 2)?;
    let (b1, d1) = encode_mem12_no_index(mem_at(ops, 0)?, allow_relocs, relocs)?;
    let imm = if unsigned {
        u16_at(ops, 1)?
    } else {
        i16_at(ops, 1)?
    };
    Ok(Some(vec![0xe5, op2, pair(b1, d1.0), d1.1, imm[0], imm[1]]))
}

fn try_encode_ss(mnemonic: &str, ops: &[Operand]) -> Result<Option<Vec<u8>>> {
    let op: u8 = match mnemonic {
        "mvc" => 0xd2,
        "nc" => 0xd4,
        "clc" => 0xd5,
        "oc" => 0xd6,
        "xc" => 0xd7,
        "tr" => 0xdc,
        "trt" => 0xdd,
        _ => return Ok(None),
    };
    expect_len(ops, 2)?;
    let m1 = mem_at(ops, 0)?;
    let m2 = mem_at(ops, 1)?;
    let Some(length) = m1.length else {
        return Err(Error::new(ErrorKind::InvalidOperand));
    };
    if m2.length.is_some() || m2.index.is_some() {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    let Disp::Imm(v1) = m1.disp else {
        return Err(Error::new(ErrorKind::InvalidOperand));
    };
    let Disp::Imm(v2) = m2.disp else {
        return Err(Error::new(ErrorKind::InvalidOperand));
    };
    let d1 = encode_disp12_val(v1)?;
    let d2 = encode_disp12_val(v2)?;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "operand parser guarantees length is in 1..=256 so length - 1 fits in u8"
    )]
    let len_byte = (length - 1) as u8;
    Ok(Some(vec![
        op,
        len_byte,
        pair(m1.base, d1.0),
        d1.1,
        pair(m2.base, d2.0),
        d2.1,
    ]))
}

#[expect(
    clippy::too_many_lines,
    reason = "BFP floating-point table covers RR, RRE, RRF-e, RRD, RX, RXE, and RXY forms"
)]
fn try_encode_bfp(
    mnemonic: &str,
    ops: &[Operand],
    allow_relocs: bool,
    relocs: &mut Vec<RelocReq>,
) -> Result<Option<Vec<u8>>> {
    if let Some(op) = match mnemonic {
        "ldr" => Some(0x28_u8),
        "ler" => Some(0x38),
        _ => None,
    } {
        expect_len(ops, 2)?;
        return Ok(Some(vec![op, pair(fpr_at(ops, 0)?, fpr_at(ops, 1)?)]));
    }
    if let Some(op) = match mnemonic {
        "std" => Some(0x60_u8),
        "ld" => Some(0x68),
        "ste" => Some(0x70),
        "le" => Some(0x78),
        _ => None,
    } {
        expect_len(ops, 2)?;
        let f1 = fpr_at(ops, 0)?;
        let (x2, b2, d2) = encode_mem12(mem_at(ops, 1)?, allow_relocs, relocs)?;
        return Ok(Some(vec![op, pair(f1, x2), pair(b2, d2.0), d2.1]));
    }
    if let Some(op2) = match mnemonic {
        "ley" => Some(0x64_u8),
        "ldy" => Some(0x65),
        "stey" => Some(0x66),
        "stdy" => Some(0x67),
        _ => None,
    } {
        expect_len(ops, 2)?;
        let f1 = fpr_at(ops, 0)?;
        let (x2, b2, d2) = encode_mem20(mem_at(ops, 1)?, allow_relocs, relocs)?;
        return Ok(Some(vec![
            0xed,
            pair(f1, x2),
            pair(b2, d2.0),
            d2.1,
            d2.2,
            op2,
        ]));
    }
    if let Some(op2) = match mnemonic {
        "ceb" => Some(0x09_u8),
        "aeb" => Some(0x0a),
        "seb" => Some(0x0b),
        "mdeb" => Some(0x0c),
        "deb" => Some(0x0d),
        "meb" => Some(0x17),
        "cdb" => Some(0x19),
        "adb" => Some(0x1a),
        "sdb" => Some(0x1b),
        "mdb" => Some(0x1c),
        "ddb" => Some(0x1d),
        _ => None,
    } {
        expect_len(ops, 2)?;
        let f1 = fpr_at(ops, 0)?;
        let (x2, b2, d2) = encode_mem12(mem_at(ops, 1)?, allow_relocs, relocs)?;
        return Ok(Some(vec![
            0xed,
            pair(f1, x2),
            pair(b2, d2.0),
            d2.1,
            0x00,
            op2,
        ]));
    }
    if let Some(op2) = match mnemonic {
        "lzer" => Some(0x74_u8),
        "lzdr" => Some(0x75),
        "lzxr" => Some(0x76),
        _ => None,
    } {
        expect_len(ops, 1)?;
        return Ok(Some(vec![0xb3, op2, 0x00, pair(fpr_at(ops, 0)?, 0)]));
    }
    if let Some(op2) = match mnemonic {
        "lpebr" => Some(0x00_u8),
        "lnebr" => Some(0x01),
        "ltebr" => Some(0x02),
        "lcebr" => Some(0x03),
        "ldebr" => Some(0x04),
        "lxdbr" => Some(0x05),
        "lxebr" => Some(0x06),
        "kebr" => Some(0x08),
        "cebr" => Some(0x09),
        "aebr" => Some(0x0a),
        "sebr" => Some(0x0b),
        "mdebr" => Some(0x0c),
        "debr" => Some(0x0d),
        "lpdbr" => Some(0x10),
        "lndbr" => Some(0x11),
        "ltdbr" => Some(0x12),
        "lcdbr" => Some(0x13),
        "sqebr" => Some(0x14),
        "sqdbr" => Some(0x15),
        "mebr" => Some(0x17),
        "kdbr" => Some(0x18),
        "cdbr" => Some(0x19),
        "adbr" => Some(0x1a),
        "sdbr" => Some(0x1b),
        "mdbr" => Some(0x1c),
        "ddbr" => Some(0x1d),
        "ledbr" => Some(0x44),
        _ => None,
    } {
        expect_len(ops, 2)?;
        return Ok(Some(vec![
            0xb3,
            op2,
            0x00,
            pair(fpr_at(ops, 0)?, fpr_at(ops, 1)?),
        ]));
    }
    if let Some((op2, f_first)) = match mnemonic {
        "cefbr" => Some((0x94_u8, true)),
        "cdfbr" => Some((0x95, true)),
        "cegbr" => Some((0xa4, true)),
        "cdgbr" => Some((0xa5, true)),
        "ldgr" => Some((0xc1, true)),
        "lgdr" => Some((0xcd, false)),
        _ => None,
    } {
        expect_len(ops, 2)?;
        let (r1, r2) = if f_first {
            (fpr_at(ops, 0)?, gpr_at(ops, 1)?)
        } else {
            (gpr_at(ops, 0)?, fpr_at(ops, 1)?)
        };
        return Ok(Some(vec![0xb3, op2, 0x00, pair(r1, r2)]));
    }
    if let Some(op2) = match mnemonic {
        "cfebr" => Some(0x98_u8),
        "cfdbr" => Some(0x99),
        "cgebr" => Some(0xa8),
        "cgdbr" => Some(0xa9),
        _ => None,
    } {
        expect_len(ops, 3)?;
        let r1 = gpr_at(ops, 0)?;
        let m3 = u4_at(ops, 1)?;
        let f2 = fpr_at(ops, 2)?;
        return Ok(Some(vec![0xb3, op2, pair(m3, 0), pair(r1, f2)]));
    }
    if let Some(op2) = match mnemonic {
        "maebr" => Some(0x0e_u8),
        "msebr" => Some(0x0f),
        "madbr" => Some(0x1e),
        "msdbr" => Some(0x1f),
        _ => None,
    } {
        expect_len(ops, 3)?;
        let f1 = fpr_at(ops, 0)?;
        let f3 = fpr_at(ops, 1)?;
        let f2 = fpr_at(ops, 2)?;
        return Ok(Some(vec![0xb3, op2, pair(f1, 0), pair(f3, f2)]));
    }
    Ok(None)
}

const fn rxb(v1: u8, v2: u8, v3: u8) -> u8 {
    ((v1 >> 4) << 3) | ((v2 >> 4) << 2) | ((v3 >> 4) << 1)
}

#[expect(
    clippy::too_many_lines,
    reason = "z13 vector encoder groups VRX, VRI, and VRR formats together"
)]
fn try_encode_vector(mnemonic: &str, ops: &[Operand]) -> Result<Option<Vec<u8>>> {
    if let Some(op2) = match mnemonic {
        "vl" => Some(0x06_u8),
        "vst" => Some(0x0e),
        _ => None,
    } {
        let m3 = match ops.len() {
            2 => 0_u8,
            3 => u4_at(ops, 2)?,
            _ => return Err(Error::new(ErrorKind::OperandCount)),
        };
        let v1 = vr_at(ops, 0)?;
        let mut dummy = Vec::new();
        let (x2, b2, d2) = encode_mem12(mem_at(ops, 1)?, false, &mut dummy)?;
        return Ok(Some(vec![
            0xe7,
            pair(v1 & 0xf, x2),
            pair(b2, d2.0),
            d2.1,
            pair(m3, rxb(v1, 0, 0)),
            op2,
        ]));
    }
    if mnemonic == "vlr" {
        expect_len(ops, 2)?;
        let v1 = vr_at(ops, 0)?;
        let v2 = vr_at(ops, 1)?;
        return Ok(Some(vec![
            0xe7,
            pair(v1 & 0xf, v2 & 0xf),
            0x00,
            0x00,
            rxb(v1, v2, 0),
            0x56,
        ]));
    }
    if let Some(imm) = match mnemonic {
        "vzero" => Some([0x00_u8, 0x00]),
        "vone" => Some([0xff, 0xff]),
        _ => None,
    } {
        expect_len(ops, 1)?;
        let v1 = vr_at(ops, 0)?;
        return Ok(Some(vec![
            0xe7,
            pair(v1 & 0xf, 0),
            imm[0],
            imm[1],
            rxb(v1, 0, 0),
            0x44,
        ]));
    }
    if let Some(fixed_m3) = match mnemonic {
        "vrepi" => Some(None),
        "vrepib" => Some(Some(0_u8)),
        "vrepih" => Some(Some(1)),
        "vrepif" => Some(Some(2)),
        "vrepig" => Some(Some(3)),
        _ => None,
    } {
        let (v1, imm, m3) = if let Some(m) = fixed_m3 {
            expect_len(ops, 2)?;
            (vr_at(ops, 0)?, i16_at(ops, 1)?, m)
        } else {
            expect_len(ops, 3)?;
            (vr_at(ops, 0)?, i16_at(ops, 1)?, u4_at(ops, 2)?)
        };
        return Ok(Some(vec![
            0xe7,
            pair(v1 & 0xf, 0),
            imm[0],
            imm[1],
            pair(m3, rxb(v1, 0, 0)),
            0x45,
        ]));
    }
    if let Some(fixed_m4) = match mnemonic {
        "vgm" => Some(None),
        "vgmb" => Some(Some(0_u8)),
        "vgmh" => Some(Some(1)),
        "vgmf" => Some(Some(2)),
        "vgmg" => Some(Some(3)),
        _ => None,
    } {
        let (v1, i2, i3, m4) = if let Some(m) = fixed_m4 {
            expect_len(ops, 3)?;
            (vr_at(ops, 0)?, u8_at(ops, 1)?, u8_at(ops, 2)?, m)
        } else {
            expect_len(ops, 4)?;
            (
                vr_at(ops, 0)?,
                u8_at(ops, 1)?,
                u8_at(ops, 2)?,
                u4_at(ops, 3)?,
            )
        };
        return Ok(Some(vec![
            0xe7,
            pair(v1 & 0xf, 0),
            i2,
            i3,
            pair(m4, rxb(v1, 0, 0)),
            0x46,
        ]));
    }
    if let Some((op2, fixed_m4)) = match mnemonic {
        "va" => Some((0xf3_u8, None)),
        "vab" => Some((0xf3, Some(0_u8))),
        "vah" => Some((0xf3, Some(1))),
        "vaf" => Some((0xf3, Some(2))),
        "vag" => Some((0xf3, Some(3))),
        "vs" => Some((0xf7, None)),
        "vsb" => Some((0xf7, Some(0))),
        "vsh" => Some((0xf7, Some(1))),
        "vsf" => Some((0xf7, Some(2))),
        "vsg" => Some((0xf7, Some(3))),
        "vn" => Some((0x68, Some(0))),
        "vo" => Some((0x6a, Some(0))),
        "vx" => Some((0x6d, Some(0))),
        _ => None,
    } {
        let (v1, v2, v3, m4) = if let Some(m) = fixed_m4 {
            expect_len(ops, 3)?;
            (vr_at(ops, 0)?, vr_at(ops, 1)?, vr_at(ops, 2)?, m)
        } else {
            expect_len(ops, 4)?;
            (
                vr_at(ops, 0)?,
                vr_at(ops, 1)?,
                vr_at(ops, 2)?,
                u4_at(ops, 3)?,
            )
        };
        return Ok(Some(vec![
            0xe7,
            pair(v1 & 0xf, v2 & 0xf),
            pair(v3 & 0xf, 0),
            pair(m4, 0),
            rxb(v1, v2, v3),
            op2,
        ]));
    }
    Ok(None)
}

const fn insn_len_from_first(first: u8) -> usize {
    match first >> 6 {
        0 => 2,
        1 | 2 => 4,
        _ => 6,
    }
}

fn encode_raw(ops: &[Operand]) -> Result<Vec<u8>> {
    if ops.len() != 1 && ops.len() != 2 {
        return Err(Error::new(ErrorKind::OperandCount));
    }
    let val =
        u64::try_from(imm_at(ops, 0)?).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?;
    let width = if ops.len() == 2 {
        match imm_at(ops, 1)? {
            2 => Some(2_usize),
            4 => Some(4_usize),
            6 => Some(6_usize),
            _ => return Err(Error::new(ErrorKind::ImmediateOutOfRange)),
        }
    } else {
        None
    };
    let bytes = match width {
        Some(2) => u16::try_from(val)
            .map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?
            .to_be_bytes()
            .to_vec(),
        Some(4) => u32::try_from(val)
            .map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?
            .to_be_bytes()
            .to_vec(),
        Some(_) => {
            if val > 0xffff_ffff_ffff {
                return Err(Error::new(ErrorKind::ImmediateOutOfRange));
            }
            let [_, _, b0, b1, b2, b3, b4, b5] = val.to_be_bytes();
            vec![b0, b1, b2, b3, b4, b5]
        }
        None => {
            if let Ok(v16) = u16::try_from(val) {
                let b = v16.to_be_bytes();
                if insn_len_from_first(b[0]) == 2 {
                    return Ok(b.to_vec());
                }
            }
            if let Ok(v32) = u32::try_from(val) {
                let b = v32.to_be_bytes();
                if insn_len_from_first(b[0]) == 4 {
                    return Ok(b.to_vec());
                }
            }
            if val <= 0xffff_ffff_ffff {
                let [_, _, b0, b1, b2, b3, b4, b5] = val.to_be_bytes();
                if insn_len_from_first(b0) == 6 {
                    return Ok(vec![b0, b1, b2, b3, b4, b5]);
                }
            }
            return Err(Error::new(ErrorKind::ImmediateOutOfRange));
        }
    };
    if bytes.first().copied().map(insn_len_from_first) == width {
        Ok(bytes)
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

#[cfg(test)]
mod tests {
    use super::{encode, encode_with_relocs};
    use crate::alloc_prelude::*;
    use crate::error::ErrorKind;
    use crate::reloc::RelocKind;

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
    fn rr_rre_rrf_ri_ril_rie_forms_encode() {
        assert_eq!(enc("nop", ""), "47000000");
        assert_eq!(enc("nopr", ""), "0700");
        assert_eq!(enc("nopr", "%r7"), "0707");
        assert_eq!(enc("br", "%r14"), "07fe");
        assert_eq!(enc("ber", "%r14"), "078e");
        assert_eq!(enc("bcr", "8,%r14"), "078e");
        assert_eq!(enc("svc", "0"), "0a00");
        assert_eq!(enc("spm", "%r1"), "0410");
        assert_eq!(enc("ear", "%r1,%a2"), "b24f0012");
        assert_eq!(enc("sar", "%a2,%r1"), "b24e0021");
        assert_eq!(enc("msr", "%r1,%r2"), "b2520012");
        assert_eq!(enc("lr", "%r1,%r2"), "1812");
        assert_eq!(enc("ar", "%r1,%r2"), "1a12");
        assert_eq!(enc("sr", "%r1,%r2"), "1b12");
        assert_eq!(enc("mr", "%r2,%r3"), "1c23");
        assert_eq!(enc("lgr", "%r1,%r2"), "b9040012");
        assert_eq!(enc("agr", "%r3,%r4"), "b9080034");
        assert_eq!(enc("msgr", "%r1,%r2"), "b90c0012");
        assert_eq!(enc("dsgr", "%r2,%r4"), "b90d0024");
        assert_eq!(enc("ark", "%r1,%r2,%r3"), "b9f83012");
        assert_eq!(enc("agrk", "%r1,%r2,%r3"), "b9e83012");
        assert_eq!(enc("locr", "%r1,%r2,8"), "b9f28012");
        assert_eq!(enc("locgrne", "%r1,%r2"), "b9e27012");
        assert_eq!(enc("locre", "%r1,%r2"), "b9f28012");
        assert_eq!(enc("lhi", "%r1,-1"), "a718ffff");
        assert_eq!(enc("lghi", "%r1,42"), "a719002a");
        assert_eq!(enc("aghi", "%r4,-6"), "a74bfffa");
        assert_eq!(enc("llihf", "%r1,0x12345678"), "c01e12345678");
        assert_eq!(enc("llilf", "%r1,0x12345678"), "c01f12345678");
        assert_eq!(enc("iilf", "%r1,0xdeadbeef"), "c019deadbeef");
        assert_eq!(enc("lgfi", "%r1,-1"), "c011ffffffff");
        assert_eq!(enc("larl", "%r1,16"), "c01000000008");
        assert_eq!(enc("bras", "%r14,8"), "a7e50004");
        assert_eq!(enc("brasl", "%r14,16"), "c0e500000008");
        assert_eq!(enc("brc", "8,8"), "a7840004");
        assert_eq!(enc("brcl", "8,16"), "c08400000008");
        assert_eq!(enc("je", "8"), "a7840004");
        assert_eq!(enc("j", "-4"), "a7f4fffe");
        assert_eq!(enc("jg", "16"), "c0f400000008");
        assert_eq!(enc("jgne", "16"), "c07400000008");
        assert_eq!(enc("jgnl", "16"), "c0b400000008");
        assert_eq!(enc("jgnh", "16"), "c0d400000008");
        assert_eq!(enc("aghik", "%r1,%r2,16"), "ec12001000d9");
        assert_eq!(enc("risbg", "%r1,%r2,0,63,1"), "ec12003f0155");
        assert_eq!(enc("cgrj", "%r1,%r2,8,8"), "ec1200048064");
        assert_eq!(enc("cgrjne", "%r1,%r2,8"), "ec1200047064");
        assert_eq!(enc("cgij", "%r1,-1,8,8"), "ec180004ff7c");
        assert_eq!(enc("clgije", "%r1,5,8"), "ec180004057d");
        assert_eq!(enc("clij", "%r1,5,7,8"), "ec170004057f");
        assert_eq!(enc("cije", "%r1,-2,8"), "ec180004fe7e");

        for m in [
            "balr", "bctr", "bassm", "basr", "lpr", "lnr", "ltr", "lcr", "nr", "clr", "or", "xr",
            "cr", "dr", "alr", "slr",
        ] {
            assert_eq!(encode(m, "%r1,%r2").map(|b| b.len()), Ok(2), "{m}");
        }
        for m in [
            "lpgr", "lngr", "ltgr", "lcgr", "lurag", "lgbr", "lghr", "sgr", "algr", "slgr",
            "eregg", "lrvgr", "lpgfr", "lngfr", "ltgfr", "lcgfr", "lgfr", "llgfr", "llgtr", "agfr",
            "sgfr", "algfr", "slgfr", "msgfr", "dsgfr", "lrvr", "cgr", "clgr", "sturg", "lbr",
            "lhr", "cgfr", "clgfr", "ngr", "ogr", "xgr", "flogr", "llgcr", "llghr", "mlgr", "dlgr",
            "alcgr", "slbgr", "llcr", "llhr", "mlr", "dlr", "alcr", "slbr", "popcnt",
        ] {
            assert_eq!(encode(m, "%r1,%r2").map(|b| b.len()), Ok(4), "{m}");
        }
        for m in [
            "ngrk", "ogrk", "xgrk", "sgrk", "algrk", "slgrk", "nrk", "ork", "xrk", "srk", "alrk",
            "slrk",
        ] {
            assert_eq!(encode(m, "%r1,%r2,%r3").map(|b| b.len()), Ok(4), "{m}");
        }
        for m in [
            "iihh", "iihl", "iilh", "iill", "nihh", "nihl", "nilh", "nill", "oihh", "oihl", "oilh",
            "oill", "llihh", "llihl", "llilh", "llill", "tmlh", "tmll", "tmhh", "tmhl", "brct",
            "brctg", "ahi", "mhi", "mghi", "chi", "cghi",
        ] {
            assert_eq!(encode(m, "%r1,4").map(|b| b.len()), Ok(4), "{m}");
        }
        for m in [
            "xihf", "xilf", "iihf", "nihf", "nilf", "oihf", "oilf", "msgfi", "msfi", "slgfi",
            "slfi", "agfi", "afi", "algfi", "alfi", "cgfi", "cfi", "clgfi", "clfi", "llhrl",
            "lghrl", "lhrl", "llghrl", "sthrl", "lgrl", "stgrl", "lgfrl", "lrl", "llgfrl", "strl",
            "exrl", "cghrl", "chrl", "clghrl", "clhrl", "cgrl", "clgrl", "cgfrl", "crl", "clgfrl",
            "clrl",
        ] {
            assert_eq!(encode(m, "%r1,4").map(|b| b.len()), Ok(6), "{m}");
        }
        for m in ["ahik", "alhsik", "alghsik"] {
            assert_eq!(encode(m, "%r1,%r2,4").map(|b| b.len()), Ok(6), "{m}");
        }
        for m in ["rnsbg", "rosbg", "rxsbg", "risbgn"] {
            assert_eq!(encode(m, "%r1,%r2,0,63,0").map(|b| b.len()), Ok(6), "{m}");
        }
        for m in [
            "jo", "jh", "jnle", "jl", "jnhe", "jlh", "jne", "jhe", "jle", "jno", "jz", "jnz", "jm",
            "jp", "jnm", "jnp",
        ] {
            assert_eq!(encode(m, "4").map(|b| b.len()), Ok(4), "{m}");
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "table-driven test exercises every memory, BFP, vector, and raw form"
    )]
    fn memory_bfp_vector_and_raw_forms_encode() {
        assert_eq!(enc("la", "%r1,16(%r2,%r15)"), "4112f010");
        assert_eq!(enc("l", "%r1,8(%r15)"), "5810f008");
        assert_eq!(enc("st", "%r1,8(%r15)"), "5010f008");
        assert_eq!(enc("bc", "15,0(%r1)"), "47f01000");
        assert_eq!(enc("b", "0(%r1)"), "47f01000");
        assert_eq!(enc("be", "0(%r1)"), "47801000");
        assert_eq!(enc("lg", "%r1,-8(%r15)"), "e310fff8ff04");
        assert_eq!(enc("stg", "%r1,16(%r2,%r15)"), "e312f0100024");
        assert_eq!(enc("sll", "%r1,4"), "89100004");
        assert_eq!(enc("srl", "%r1,0(%r2)"), "88102000");
        assert_eq!(enc("sllg", "%r1,%r2,8"), "eb120008000d");
        assert_eq!(enc("srag", "%r1,%r2,0(%r3)"), "eb123000000a");
        assert_eq!(enc("stm", "%r6,%r15,48(%r15)"), "906ff030");
        assert_eq!(enc("stmg", "%r6,%r15,48(%r15)"), "eb6ff0300024");
        assert_eq!(enc("lmg", "%r6,%r15,48(%r15)"), "eb6ff0300004");
        assert_eq!(enc("icm", "%r1,15,0(%r2)"), "bf1f2000");
        assert_eq!(enc("locg", "%r1,0(%r2),8"), "eb18200000e2");
        assert_eq!(enc("mvi", "0(%r1),0x41"), "92411000");
        assert_eq!(enc("mviy", "-4(%r1),0x41"), "eb411ffcff52");
        assert_eq!(enc("agsi", "0(%r1),-1"), "ebff1000007a");
        assert_eq!(enc("mvghi", "0(%r15),-1"), "e548f000ffff");
        assert_eq!(enc("clghsi", "0(%r15),10"), "e559f000000a");
        assert_eq!(enc("mvc", "0(16,%r1),0(%r2)"), "d20f10002000");
        assert_eq!(enc("adbr", "%f0,%f2"), "b31a0002");
        assert_eq!(enc("aebr", "%f1,%f3"), "b30a0013");
        assert_eq!(enc("ld", "%f0,0(%r1)"), "68001000");
        assert_eq!(enc("std", "%f0,8(%r1)"), "60001008");
        assert_eq!(enc("ldr", "%f0,%f2"), "2802");
        assert_eq!(enc("ldy", "%f0,-8(%r1)"), "ed001ff8ff65");
        assert_eq!(enc("adb", "%f0,0(%r1)"), "ed001000001a");
        assert_eq!(enc("lzdr", "%f0"), "b3750000");
        assert_eq!(enc("cdgbr", "%f0,%r1"), "b3a50001");
        assert_eq!(enc("lgdr", "%r1,%f0"), "b3cd0010");
        assert_eq!(enc("cgdbr", "%r1,5,%f0"), "b3a95010");
        assert_eq!(enc("madbr", "%f0,%f2,%f4"), "b31e0024");
        assert_eq!(enc("vl", "%v16,0(%r1)"), "e70010000806");
        assert_eq!(enc("vst", "%v16,0(%r1),3"), "e7001000380e");
        assert_eq!(enc("vlr", "%v16,%v1"), "e70100000856");
        assert_eq!(enc("vzero", "%v1"), "e71000000044");
        assert_eq!(enc("vone", "%v16"), "e700ffff0844");
        assert_eq!(enc("vrepi", "%v1,5,2"), "e71000052045");
        assert_eq!(enc("vrepig", "%v1,-1"), "e710ffff3045");
        assert_eq!(enc("vgm", "%v1,0,7,0"), "e71000070046");
        assert_eq!(enc("vgmg", "%v1,0,63"), "e710003f3046");
        assert_eq!(enc("va", "%v1,%v2,%v3,3"), "e712303000f3");
        assert_eq!(enc("vag", "%v16,%v17,%v18"), "e70120300ef3");
        assert_eq!(enc("vn", "%v1,%v2,%v3"), "e71230000068");
        assert_eq!(enc("insn", "0x0700"), "0700");
        assert_eq!(enc("insn", "0x47000000"), "47000000");
        assert_eq!(enc("insn", "0xc0f400000000"), "c0f400000000");
        assert_eq!(enc("insn", "0x0700,2"), "0700");
        assert_eq!(enc("insn", "0x47000000,4"), "47000000");
        assert_eq!(enc("insn", "0xc0f400000000,6"), "c0f400000000");

        for m in [
            "sth", "stc", "ic", "ex", "bal", "bct", "lh", "ch", "ah", "sh", "mh", "bas", "n", "cl",
            "o", "x", "c", "a", "s", "m", "d", "al", "sl", "ms",
        ] {
            assert_eq!(encode(m, "%r1,0(%r2)").map(|b| b.len()), Ok(4), "{m}");
        }
        for m in [
            "ltg", "ag", "sg", "alg", "slg", "msg", "dsg", "lrvg", "lt", "lgf", "lgh", "llgf",
            "llgt", "agf", "sgf", "algf", "slgf", "msgf", "dsgf", "lrv", "lrvh", "cg", "clg",
            "strvg", "cgf", "clgf", "ltgf", "strv", "strvh", "bctg", "sty", "ny", "cly", "oy",
            "xy", "ly", "cy", "ay", "sy", "sthy", "lay", "stcy", "icy", "lb", "lgb", "lhy", "chy",
            "ahy", "shy", "mhy", "ng", "og", "xg", "mlg", "dlg", "llgc", "llgh",
        ] {
            assert_eq!(encode(m, "%r1,0(%r2)").map(|b| b.len()), Ok(6), "{m}");
        }
        for m in ["sra", "sla", "srdl", "sldl", "srda", "slda"] {
            assert_eq!(encode(m, "%r1,1").map(|b| b.len()), Ok(4), "{m}");
        }
        for m in ["bxh", "bxle", "lm", "cs", "cds"] {
            assert_eq!(encode(m, "%r1,%r2,0(%r3)").map(|b| b.len()), Ok(4), "{m}");
        }
        assert_eq!(encode("stcm", "%r1,15,0(%r2)").map(|b| b.len()), Ok(4));
        for m in [
            "slag", "srlg", "rllg", "rll", "srak", "slak", "srlk", "sllk",
        ] {
            assert_eq!(encode(m, "%r1,%r2,1").map(|b| b.len()), Ok(6), "{m}");
        }
        for m in ["stocg", "loc", "stoc"] {
            assert_eq!(encode(m, "%r1,0(%r2),8").map(|b| b.len()), Ok(6), "{m}");
        }
        for m in ["csy", "csg", "cdsg", "stmy", "lmy"] {
            assert_eq!(encode(m, "%r1,%r2,0(%r3)").map(|b| b.len()), Ok(6), "{m}");
        }
        for m in ["tm", "ni", "cli", "oi", "xi"] {
            assert_eq!(encode(m, "0(%r1),1").map(|b| b.len()), Ok(4), "{m}");
        }
        for m in ["tmy", "niy", "cliy", "oiy", "xiy", "asi", "alsi", "algsi"] {
            assert_eq!(encode(m, "0(%r1),1").map(|b| b.len()), Ok(6), "{m}");
        }
        for m in [
            "mvhhi", "mvhi", "chhsi", "clhhsi", "cghsi", "chsi", "clfhsi",
        ] {
            assert_eq!(encode(m, "0(%r1),1").map(|b| b.len()), Ok(6), "{m}");
        }
        for m in ["nc", "clc", "oc", "xc", "tr", "trt"] {
            assert_eq!(encode(m, "0(4,%r1),0(%r2)").map(|b| b.len()), Ok(6), "{m}");
        }
        for m in [
            "ler", "lpebr", "lnebr", "ltebr", "lcebr", "ldebr", "lxdbr", "lxebr", "kebr", "cebr",
            "sebr", "mdebr", "debr", "lpdbr", "lndbr", "ltdbr", "lcdbr", "sqebr", "sqdbr", "mebr",
            "kdbr", "cdbr", "sdbr", "mdbr", "ddbr", "ledbr",
        ] {
            assert!(encode(m, "%f0,%f2").is_ok(), "{m}");
        }
        for m in [
            "ste", "le", "ley", "stey", "stdy", "ceb", "aeb", "seb", "mdeb", "deb", "meb", "cdb",
            "sdb", "mdb", "ddb",
        ] {
            assert!(encode(m, "%f0,0(%r1)").is_ok(), "{m}");
        }
        for m in ["lzer", "lzxr"] {
            assert!(encode(m, "%f0").is_ok(), "{m}");
        }
        for m in ["cefbr", "cdfbr", "cegbr", "ldgr"] {
            assert!(encode(m, "%f0,%r1").is_ok(), "{m}");
        }
        for m in ["cfebr", "cfdbr", "cgebr"] {
            assert!(encode(m, "%r1,0,%f0").is_ok(), "{m}");
        }
        for m in ["maebr", "msebr", "msdbr"] {
            assert!(encode(m, "%f0,%f2,%f4").is_ok(), "{m}");
        }
        for m in ["vrepib", "vrepih", "vrepif"] {
            assert!(encode(m, "%v1,1").is_ok(), "{m}");
        }
        for m in ["vgmb", "vgmh", "vgmf"] {
            assert!(encode(m, "%v1,0,7").is_ok(), "{m}");
        }
        for m in ["vab", "vah", "vaf", "vsb", "vsh", "vsf", "vsg", "vo", "vx"] {
            assert!(encode(m, "%v1,%v2,%v3").is_ok(), "{m}");
        }
        assert!(encode("vs", "%v1,%v2,%v3,3").is_ok());
    }

    #[test]
    fn symbolic_relocations_and_backend_parity_work() {
        use stratum_asm::{
            AsmModule, Expr, Instruction, Operand as AsmOp, Register as AsmReg, TargetBackend,
        };
        use stratum_oir::TargetSpec;

        let check = |m: &str, ops: &str, expected: RelocKind| {
            let kinds = encode_with_relocs(m, ops).map(|e| {
                e.relocations
                    .into_iter()
                    .map(|r| r.kind)
                    .collect::<Vec<_>>()
            });
            assert_eq!(kinds, Ok(vec![expected]), "{m} {ops}");
        };
        check("j", "loop", RelocKind::Pc16Dbl);
        check("bras", "%r14,func@PLT", RelocKind::Plt16Dbl);
        check("jg", "target", RelocKind::Pc32Dbl);
        check("brasl", "%r14,puts@PLT", RelocKind::Plt32Dbl);
        check("larl", "%r1,sym@GOTENT", RelocKind::GotEnt);
        check("larl", "%r12,_GLOBAL_OFFSET_TABLE_", RelocKind::GotPcDbl);
        check("l", "%r1,sym(%r12)", RelocKind::Disp12);
        check("l", "%r1,sym@GOT(%r12)", RelocKind::Got12);
        check("lg", "%r1,sym(%r12)", RelocKind::Disp20);
        check("lg", "%r1,sym@GOT(%r12)", RelocKind::Got20);
        check("cgrje", "%r1,%r2,done", RelocKind::Pc16Dbl);
        check("cgijne", "%r1,0,done", RelocKind::Pc16Dbl);

        let mut module = AsmModule::from_target_spec(TargetSpec::s390x());
        let mut insn = Instruction::new(0, module.intern("lhi").ok().unwrap_or_default());
        insn.operands.push(AsmOp::Register(AsmReg {
            name: module.intern("%r1").ok().unwrap_or_default(),
            class: module.intern("gpr").ok(),
            index: Some(1),
        }));
        insn.operands.push(AsmOp::Immediate(Expr::Integer(-1)));
        let backend_bytes = stratum_asm_systemz::backend()
            .encode_instruction(&module, &insn)
            .ok();
        assert_eq!(encode("lhi", "%r1,-1").ok(), backend_bytes);
    }

    #[test]
    fn fibonacci_10_s390x_program_assembles() {
        let program = [
            ("lghi", "%r2, 0"),
            ("lghi", "%r3, 1"),
            ("lghi", "%r4, 10"),
            ("agrk", "%r5, %r2, %r3"),
            ("lgr", "%r2, %r3"),
            ("lgr", "%r3, %r5"),
            ("aghi", "%r4, -1"),
            ("cghi", "%r4, 0"),
            ("jne", "-20"),
            ("lghi", "%r1, 248"),
            ("svc", "0"),
        ];
        let mut code = Vec::new();
        for (m, ops) in program {
            let bytes = encode(m, ops).ok().unwrap_or_default();
            assert!(!bytes.is_empty(), "{m} {ops}");
            code.extend_from_slice(&bytes);
        }
        assert_eq!(
            hex(&code),
            "a7290000a7390001a749000ab9e83052b9040023b9040035a74bffffa74f0000a774fff6a71900f80a00"
        );
    }

    #[test]
    fn errors_are_classified_across_every_form() {
        assert_eq!(err("bogus", ""), ErrorKind::UnknownMnemonic);
        assert_eq!(err("lgr", "%r1"), ErrorKind::OperandCount);
        assert_eq!(err("lgr", "%r16,%r1"), ErrorKind::InvalidOperand);
        assert_eq!(err("lgr", "%f0,%r1"), ErrorKind::InvalidOperand);
        assert_eq!(err("lgr", "%r1,bad"), ErrorKind::InvalidOperand);
        assert_eq!(err("lhi", "%r1,32768"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("lhi", "%r1,%r2"), ErrorKind::InvalidOperand);
        assert_eq!(err("l", "%r1,%r2"), ErrorKind::InvalidOperand);
        assert_eq!(err("bcr", "-1,%r1"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("bcr", "16,%r1"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("svc", "256"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("agsi", "0(%r1),128"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("llill", "%r1,-1"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(
            err("lgfi", "%r1,0x80000000"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(err("llilf", "%r1,-1"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("j", "0x20000"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("jg", "0x200000000"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("l", "%r1,-1(%r2)"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("insn", "-1"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("insn", "0x100000000,4"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("insn", "0x4700"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("insn", "0xc0000000"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(
            err("insn", "0x070000000000"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(err("nopr", "%r1,%r2"), ErrorKind::OperandCount);
        assert_eq!(err("j", "3"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("j", "loop"), ErrorKind::InvalidOperand);
        assert_eq!(
            encode_with_relocs("j", "sym@GOT").err().map(|e| e.kind()),
            Some(ErrorKind::InvalidOperand)
        );
        assert_eq!(err("j", "%r1"), ErrorKind::InvalidOperand);
        assert_eq!(err("jg", "3"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(
            encode_with_relocs("jg", "sym@GOT").err().map(|e| e.kind()),
            Some(ErrorKind::InvalidOperand)
        );
        assert_eq!(err("jg", "%r1"), ErrorKind::InvalidOperand);
        assert_eq!(err("l", "%r1,4096(%r2)"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("l", "%r1,0(4,%r2)"), ErrorKind::InvalidOperand);
        assert_eq!(
            encode_with_relocs("l", "%r1,sym@PLT(%r2)")
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::InvalidOperand)
        );
        assert_eq!(err("lg", "%r1,524288(%r2)"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("lg", "%r1,0(4,%r2)"), ErrorKind::InvalidOperand);
        assert_eq!(
            encode_with_relocs("lg", "%r1,sym@PLT(%r2)")
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::InvalidOperand)
        );
        assert_eq!(err("stm", "%r1,%r2,0(%r3,%r4)"), ErrorKind::InvalidOperand);
        assert_eq!(err("stmg", "%r1,%r2,0(%r3,%r4)"), ErrorKind::InvalidOperand);
        assert_eq!(err("sll", "%r1,%r2"), ErrorKind::InvalidOperand);
        assert_eq!(err("sllg", "%r1,%r2,%r3"), ErrorKind::InvalidOperand);
        assert_eq!(err("mvc", "0(%r1),0(%r2)"), ErrorKind::InvalidOperand);
        assert_eq!(err("mvc", "0(4,%r1),0(4,%r2)"), ErrorKind::InvalidOperand);
        assert_eq!(err("mvc", "0(4,%r1),0(%r2,%r3)"), ErrorKind::InvalidOperand);
        assert_eq!(err("mvc", "sym(4,%r1),0(%r2)"), ErrorKind::InvalidOperand);
        assert_eq!(err("mvc", "0(4,%r1),sym(%r2)"), ErrorKind::InvalidOperand);
        assert_eq!(err("vl", "%v1"), ErrorKind::OperandCount);
        assert_eq!(err("insn", ""), ErrorKind::OperandCount);
        assert_eq!(err("insn", "0x0700,8"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("insn", "0x47000000,2"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(
            err("insn", "0x1000000000000,6"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(err("insn", "0x4700,2"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(
            err("insn", "0x1000000000000"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(err("cgrjbogus", "%r1,%r2,4"), ErrorKind::UnknownMnemonic);
        assert_eq!(err("cgijbogus", "%r1,0,4"), ErrorKind::UnknownMnemonic);
        assert_eq!(err("jgbogus", "4"), ErrorKind::UnknownMnemonic);
        assert_eq!(err("jbogus", "4"), ErrorKind::UnknownMnemonic);
        assert_eq!(err("bbogusr", "%r1"), ErrorKind::UnknownMnemonic);
        assert_eq!(err("bbogus", "0(%r1)"), ErrorKind::UnknownMnemonic);
        assert_eq!(enc("locgr", "%r1,%r2,8"), "b9e28012");
    }
}
