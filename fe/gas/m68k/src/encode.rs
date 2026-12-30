//! The byte-identical M68K (68000/68010/68020/68040/68881) instruction encoder.

use crate::error::{Error, ErrorKind, Result};
use crate::operand::{
    AbsSize, IndexSize, Mem, MemIndex, MemMode, Operand, parse, parse_operand, parse_register,
    split_operands,
};
use crate::reg::{RegClass, Register, SPECIAL_CCR, SPECIAL_SR, SPECIAL_USP};
use crate::reloc::{ElfEncoded, ElfRelocKind, ElfRelocReq, Encoded, RelocReq};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use stratum_gas_expr::{
    BinaryOp as GasBinaryOp, Expr, contains_location as contains_dot, eval, eval_dot_relative,
};

/// Encodes a single M68K instruction into big-endian machine-code bytes.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, operands are malformed, an immediate is out
/// of range, or the operand combination is unsupported.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    Ok(encode_elf_relocs(mnemonic, operands)?.bytes)
}

/// Encodes a single M68K instruction, reporting core (`R_68K_32`, `R_68K_PC16`) relocations.
///
/// # Errors
///
/// Returns an [`Error`] if encoding fails or if a symbolic operand requires a relocation kind
/// outside [`crate::RelocKind`].
pub fn encode_with_relocs(mnemonic: &str, operands: &str) -> Result<Encoded> {
    let full = encode_elf_relocs(mnemonic, operands)?;
    let mut relocations = Vec::with_capacity(full.relocations.len());
    for req in full.relocations {
        let kind = req
            .kind
            .to_core()
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        relocations.push(RelocReq {
            offset: req.offset,
            kind,
            symbol: req.symbol,
            addend: req.addend,
        });
    }
    Ok(Encoded {
        bytes: full.bytes,
        relocations,
    })
}

/// Encodes a single M68K instruction, reporting full M68K ELF ABI relocations.
///
/// # Errors
///
/// Returns an [`Error`] under the same conditions as [`encode`].
pub fn encode_elf_relocs(mnemonic: &str, operands: &str) -> Result<ElfEncoded> {
    let name = mnemonic.to_ascii_lowercase();
    let (base, size) = split_size(&name)?;

    if let Some(encoded) = try_encode_special_syntax(base, size, operands)? {
        return Ok(encoded);
    }

    let ops = parse(operands)?;
    let mut relocations = Vec::new();
    let words = encode_words(base, size, &ops, &mut relocations)?;
    let bytes = words_to_bytes(&words);
    Ok(ElfEncoded { bytes, relocations })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Size {
    Byte,
    Word,
    Long,
    Short,
    Extended,
}

impl Size {
    const fn standard_bits(self) -> Result<u16> {
        match self {
            Self::Byte => Ok(0),
            Self::Word => Ok(1),
            Self::Long => Ok(2),
            Self::Short | Self::Extended => Err(Error::new(ErrorKind::InvalidSize)),
        }
    }

    const fn move_group(self) -> Result<u16> {
        match self {
            Self::Byte => Ok(1),
            Self::Long => Ok(2),
            Self::Word => Ok(3),
            Self::Short | Self::Extended => Err(Error::new(ErrorKind::InvalidSize)),
        }
    }

    const fn bits(self) -> u32 {
        match self {
            Self::Byte | Self::Short => 8,
            Self::Word => 16,
            Self::Long | Self::Extended => 32,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Ea {
    mode: u8,
    reg: u8,
}

impl Ea {
    const fn field(self) -> u16 {
        (self.mode as u16) << 3 | self.reg as u16
    }

    const fn move_dst_field(self) -> u16 {
        (self.reg as u16) << 9 | (self.mode as u16) << 6
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct EncodedEa {
    ea: Ea,
    ext: Vec<u16>,
    reloc: Option<ElfRelocReq>,
}

fn split_size(name: &str) -> Result<(&str, Option<Size>)> {
    if let Some(base) = name.strip_suffix(".b") {
        Ok((base, Some(Size::Byte)))
    } else if let Some(base) = name.strip_suffix(".w") {
        Ok((base, Some(Size::Word)))
    } else if let Some(base) = name.strip_suffix(".l") {
        Ok((base, Some(Size::Long)))
    } else if let Some(base) = name.strip_suffix(".s") {
        Ok((base, Some(Size::Short)))
    } else if let Some(base) = name.strip_suffix(".x")
        && base.starts_with('f')
    {
        Ok((base, Some(Size::Extended)))
    } else if name.contains('.') {
        Err(Error::new(ErrorKind::InvalidSize))
    } else {
        Ok((name, None))
    }
}

fn try_encode_special_syntax(
    base: &str,
    size: Option<Size>,
    operands: &str,
) -> Result<Option<ElfEncoded>> {
    match base {
        "movem" => encode_movem(size, operands).map(Some),
        "mulu" | "muls" | "divu" | "divs" | "divul" | "divsl" => {
            if size == Some(Size::Long) {
                encode_mul_div_long(base, operands).map(Some)
            } else {
                Ok(None)
            }
        }
        "cinvl" | "cinvp" | "cinva" | "cpushl" | "cpushp" | "cpusha" => {
            encode_cache_op(base, operands).map(Some)
        }
        _ => Ok(None),
    }
}

fn encode_words(
    base: &str,
    size: Option<Size>,
    operands: &[Operand],
    relocs: &mut Vec<ElfRelocReq>,
) -> Result<Vec<u16>> {
    if operands.is_empty()
        && size.is_none()
        && let Some(words) = fixed_words(base)
    {
        return Ok(words);
    }
    if let Some(words) = encode_control_and_misc(base, size, operands, relocs)? {
        return Ok(words);
    }
    if let Some(words) = encode_alu_and_bit(base, size, operands, relocs)? {
        return Ok(words);
    }
    Err(Error::new(ErrorKind::UnknownMnemonic))
}

fn encode_control_and_misc(
    base: &str,
    size: Option<Size>,
    operands: &[Operand],
    relocs: &mut Vec<ElfRelocReq>,
) -> Result<Option<Vec<u16>>> {
    let words = match base {
        "trap" => encode_trap(operands)?,
        "stop" => encode_stop(operands)?,
        "rtd" => encode_rtd(operands)?,
        "link" => encode_link(size, operands)?,
        "unlk" => encode_one_address_reg(operands, 0x4e58)?,
        "swap" => encode_one_data_reg(operands, 0x4840)?,
        "ext" => encode_ext(size, operands)?,
        "extb" => encode_extb(size, operands)?,
        "exg" => encode_exg(operands)?,
        "moveq" => encode_moveq(operands)?,
        "move" | "movea" => encode_move(base, size, operands, relocs)?,
        "movep" => encode_movep(size, operands, relocs)?,
        "moves" => encode_moves(size, operands, relocs)?,
        "cas" => encode_cas(size, operands, relocs)?,
        "lea" => encode_lea(operands, relocs)?,
        "pea" => encode_single_ea(0x4840, EaClass::Control, operands, relocs)?,
        "nbcd" => encode_single_ea(0x4800, EaClass::DataAlterable, operands, relocs)?,
        "tas" => encode_single_ea(0x4ac0, EaClass::DataAlterable, operands, relocs)?,
        "jsr" => encode_single_ea(0x4e80, EaClass::Control, operands, relocs)?,
        "jmp" => encode_single_ea(0x4ec0, EaClass::Control, operands, relocs)?,
        "chk" => encode_chk(size, operands, relocs)?,
        "bra" | "bsr" => encode_branch(base, size, operands, relocs)?,
        _ if branch_condition(base).is_some() => encode_branch(base, size, operands, relocs)?,
        _ if dbcc_condition(base).is_some() => encode_dbcc(base, operands, relocs)?,
        _ if scc_condition(base).is_some() => encode_scc(base, operands, relocs)?,
        _ if fpu_opmode(base).is_some() => encode_fpu_reg(base, size, operands)?,
        _ => return Ok(None),
    };
    Ok(Some(words))
}

fn encode_alu_and_bit(
    base: &str,
    size: Option<Size>,
    operands: &[Operand],
    relocs: &mut Vec<ElfRelocReq>,
) -> Result<Option<Vec<u16>>> {
    let words = match base {
        "addq" | "subq" => encode_addq_subq(base, size, operands, relocs)?,
        "negx" => encode_sized_ea(0x4000, size, operands, relocs)?,
        "clr" => encode_sized_ea(0x4200, size, operands, relocs)?,
        "neg" => encode_sized_ea(0x4400, size, operands, relocs)?,
        "not" => encode_sized_ea(0x4600, size, operands, relocs)?,
        "tst" => encode_sized_ea(0x4a00, size, operands, relocs)?,
        "ori" => encode_imm_ea(0x0000, size, operands, relocs)?,
        "andi" => encode_imm_ea(0x0200, size, operands, relocs)?,
        "subi" => encode_imm_ea(0x0400, size, operands, relocs)?,
        "addi" => encode_imm_ea(0x0600, size, operands, relocs)?,
        "eori" => encode_imm_ea(0x0a00, size, operands, relocs)?,
        "cmpi" => encode_imm_ea(0x0c00, size, operands, relocs)?,
        "adda" | "suba" | "cmpa" => encode_addr_binary(base, size, operands, relocs)?,
        "cmpm" => encode_cmpm(size, operands)?,
        "addx" => encode_addx_subx(0xd100, size, operands)?,
        "subx" => encode_addx_subx(0x9100, size, operands)?,
        "abcd" => encode_bcd(0xc100, operands)?,
        "sbcd" => encode_bcd(0x8100, operands)?,
        "mulu" => encode_mul_div_word(0xc0c0, size, operands, relocs)?,
        "muls" => encode_mul_div_word(0xc1c0, size, operands, relocs)?,
        "divu" => encode_mul_div_word(0x80c0, size, operands, relocs)?,
        "divs" => encode_mul_div_word(0x81c0, size, operands, relocs)?,
        "btst" | "bchg" | "bclr" | "bset" => encode_bit_op(base, operands, relocs)?,
        "or" | "sub" | "cmp" | "eor" | "and" | "add" => {
            encode_binary(base, size, operands, relocs)?
        }
        "asl" | "asr" | "lsl" | "lsr" | "roxl" | "roxr" | "rol" | "ror" => {
            encode_shift(base, size, operands, relocs)?
        }
        _ => return Ok(None),
    };
    Ok(Some(words))
}

#[derive(Clone, Copy)]
enum EaClass {
    Control,
    DataAlterable,
}

fn fixed_words(base: &str) -> Option<Vec<u16>> {
    match base {
        "reset" => Some(vec![0x4e70]),
        "nop" => Some(vec![0x4e71]),
        "rte" => Some(vec![0x4e73]),
        "rts" => Some(vec![0x4e75]),
        "trapv" => Some(vec![0x4e76]),
        "rtr" => Some(vec![0x4e77]),
        "illegal" => Some(vec![0x4afc]),
        "fnop" => Some(vec![0xf280, 0x0000]),
        _ => None,
    }
}

fn encode_trap(operands: &[Operand]) -> Result<Vec<u16>> {
    expect_operands(operands, 1)?;
    let vector = unsigned_bits(value(operand(operands, 0)?)?, 4)?;
    Ok(vec![0x4e40 | vector])
}

fn encode_stop(operands: &[Operand]) -> Result<Vec<u16>> {
    expect_operands(operands, 1)?;
    Ok(vec![0x4e72, word_bits(value(operand(operands, 0)?)?, 16)?])
}

fn encode_rtd(operands: &[Operand]) -> Result<Vec<u16>> {
    expect_operands(operands, 1)?;
    Ok(vec![0x4e74, word_bits(value(operand(operands, 0)?)?, 16)?])
}

fn encode_link(size: Option<Size>, operands: &[Operand]) -> Result<Vec<u16>> {
    expect_operands(operands, 2)?;
    let reg = register(operand(operands, 0)?, RegClass::Address)?;
    let disp = value(operand(operands, 1)?)?;
    match size.unwrap_or(Size::Word) {
        Size::Word => Ok(vec![0x4e50 | u16::from(reg.number()), word_bits(disp, 16)?]),
        Size::Long => {
            let masked = masked_bits(disp, 32)?;
            Ok(vec![
                0x4808 | u16::from(reg.number()),
                u16::try_from(masked >> 16).unwrap_or(0),
                u16::try_from(masked & 0xffff).unwrap_or(0),
            ])
        }
        _ => Err(Error::new(ErrorKind::InvalidSize)),
    }
}

fn encode_one_address_reg(operands: &[Operand], base: u16) -> Result<Vec<u16>> {
    expect_operands(operands, 1)?;
    let reg = register(operand(operands, 0)?, RegClass::Address)?;
    Ok(vec![base | u16::from(reg.number())])
}

fn encode_one_data_reg(operands: &[Operand], base: u16) -> Result<Vec<u16>> {
    expect_operands(operands, 1)?;
    let reg = register(operand(operands, 0)?, RegClass::Data)?;
    Ok(vec![base | u16::from(reg.number())])
}

fn encode_ext(size: Option<Size>, operands: &[Operand]) -> Result<Vec<u16>> {
    expect_operands(operands, 1)?;
    let reg = register(operand(operands, 0)?, RegClass::Data)?;
    let base = match size.unwrap_or(Size::Word) {
        Size::Word => 0x4880,
        Size::Long => 0x48c0,
        _ => return Err(Error::new(ErrorKind::InvalidSize)),
    };
    Ok(vec![base | u16::from(reg.number())])
}

fn encode_extb(size: Option<Size>, operands: &[Operand]) -> Result<Vec<u16>> {
    expect_operands(operands, 1)?;
    if !matches!(size, None | Some(Size::Long)) {
        return Err(Error::new(ErrorKind::InvalidSize));
    }
    let reg = register(operand(operands, 0)?, RegClass::Data)?;
    Ok(vec![0x49c0 | u16::from(reg.number())])
}

fn encode_exg(operands: &[Operand]) -> Result<Vec<u16>> {
    expect_operands(operands, 2)?;
    let Operand::Register(lhs) = operand(operands, 0)? else {
        return Err(Error::new(ErrorKind::InvalidOperand));
    };
    let Operand::Register(rhs) = operand(operands, 1)? else {
        return Err(Error::new(ErrorKind::InvalidOperand));
    };
    let word = match (lhs.class(), rhs.class()) {
        (RegClass::Data, RegClass::Data) => {
            0xc140 | (u16::from(lhs.number()) << 9) | u16::from(rhs.number())
        }
        (RegClass::Address, RegClass::Address) => {
            0xc148 | (u16::from(lhs.number()) << 9) | u16::from(rhs.number())
        }
        (RegClass::Data, RegClass::Address) => {
            0xc188 | (u16::from(lhs.number()) << 9) | u16::from(rhs.number())
        }
        (RegClass::Address, RegClass::Data) => {
            0xc188 | (u16::from(rhs.number()) << 9) | u16::from(lhs.number())
        }
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    Ok(vec![word])
}

fn encode_moveq(operands: &[Operand]) -> Result<Vec<u16>> {
    expect_operands(operands, 2)?;
    let immediate = signed_bits(value(operand(operands, 0)?)?, 8)?;
    let reg = register(operand(operands, 1)?, RegClass::Data)?;
    Ok(vec![0x7000 | (u16::from(reg.number()) << 9) | immediate])
}

fn encode_move(
    base: &str,
    size: Option<Size>,
    operands: &[Operand],
    relocs: &mut Vec<ElfRelocReq>,
) -> Result<Vec<u16>> {
    expect_operands(operands, 2)?;
    if base == "move"
        && let Some(words) = try_encode_special_move(size, operands, relocs)?
    {
        return Ok(words);
    }
    let size = size.unwrap_or(Size::Word);
    let group = size.move_group()?;
    if base == "movea" && size == Size::Byte {
        return Err(Error::new(ErrorKind::InvalidSize));
    }
    if base == "move"
        && size == Size::Long
        && let Operand::Immediate(expr) = operand(operands, 0)?
        && let Operand::Register(reg) = operand(operands, 1)?
        && reg.class() == RegClass::Data
        && let Some(imm) = expr_value(expr)
        && (-128..=127).contains(&imm)
    {
        return encode_moveq(operands);
    }
    let src = ea(operand(operands, 0)?, size, 2)?;
    let dst_offset = 2 + src.ext.len() * 2;
    let dst = ea(operand(operands, 1)?, size, dst_offset)?;
    if base == "movea" {
        let _ = register(operand(operands, 1)?, RegClass::Address)?;
    } else if !is_alterable(dst.ea) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let mut words = vec![(group << 12) | dst.ea.move_dst_field() | src.ea.field()];
    push_ea(&mut words, relocs, src);
    push_ea(&mut words, relocs, dst);
    Ok(words)
}

fn try_encode_special_move(
    size: Option<Size>,
    operands: &[Operand],
    relocs: &mut Vec<ElfRelocReq>,
) -> Result<Option<Vec<u16>>> {
    let first = operand(operands, 0)?;
    let second = operand(operands, 1)?;
    if let Operand::Register(reg) = first
        && reg.class() == RegClass::Special
    {
        match reg.number() {
            SPECIAL_SR | SPECIAL_CCR => {
                if !matches!(size, None | Some(Size::Word)) {
                    return Err(Error::new(ErrorKind::InvalidSize));
                }
                let dst = ea(second, Size::Word, 2)?;
                if !is_data_alterable(dst.ea) {
                    return Err(Error::new(ErrorKind::UnsupportedForm));
                }
                let op = if reg.number() == SPECIAL_SR {
                    0x40c0
                } else {
                    0x42c0
                };
                let mut words = vec![op | dst.ea.field()];
                push_ea(&mut words, relocs, dst);
                return Ok(Some(words));
            }
            SPECIAL_USP => {
                if !matches!(size, None | Some(Size::Long)) {
                    return Err(Error::new(ErrorKind::InvalidSize));
                }
                let an = register(second, RegClass::Address)?;
                return Ok(Some(vec![0x4e68 | u16::from(an.number())]));
            }
            _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
        }
    }
    if let Operand::Register(reg) = second
        && reg.class() == RegClass::Special
    {
        match reg.number() {
            SPECIAL_CCR | SPECIAL_SR => {
                if !matches!(size, None | Some(Size::Word)) {
                    return Err(Error::new(ErrorKind::InvalidSize));
                }
                let src = ea(first, Size::Word, 2)?;
                if !is_data(src.ea) {
                    return Err(Error::new(ErrorKind::UnsupportedForm));
                }
                let op = if reg.number() == SPECIAL_CCR {
                    0x44c0
                } else {
                    0x46c0
                };
                let mut words = vec![op | src.ea.field()];
                push_ea(&mut words, relocs, src);
                return Ok(Some(words));
            }
            SPECIAL_USP => {
                if !matches!(size, None | Some(Size::Long)) {
                    return Err(Error::new(ErrorKind::InvalidSize));
                }
                let an = register(first, RegClass::Address)?;
                return Ok(Some(vec![0x4e60 | u16::from(an.number())]));
            }
            _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
        }
    }
    Ok(None)
}

fn encode_movem(size: Option<Size>, operands: &str) -> Result<ElfEncoded> {
    let sz_bit: u16 = match size.unwrap_or(Size::Word) {
        Size::Word => 0,
        Size::Long => 0x0040,
        _ => return Err(Error::new(ErrorKind::InvalidSize)),
    };
    let parts = split_operands(operands)?;
    let [first_raw, second_raw] = parts.as_slice() else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let first = first_raw.trim();
    let second = second_raw.trim();

    let mut relocations = Vec::new();
    if let Some(mask) = try_parse_reglist(first) {
        let dst_op = parse_operand(second)?;
        let dst = ea(&dst_op, Size::Long, 4)?;
        let is_predec = matches!(
            &dst_op,
            Operand::Memory(mem) if mem.mode() == MemMode::PreDec
        );
        if !is_control_alterable(dst.ea) && !is_predec {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        let encoded_mask = if is_predec { mask.reverse_bits() } else { mask };
        let mut words = vec![0x4880 | sz_bit | dst.ea.field(), encoded_mask];
        push_ea(&mut words, &mut relocations, dst);
        return Ok(ElfEncoded {
            bytes: words_to_bytes(&words),
            relocations,
        });
    }
    if let Some(mask) = try_parse_reglist(second) {
        let src_op = parse_operand(first)?;
        let src = ea(&src_op, Size::Long, 4)?;
        let is_postinc = matches!(
            &src_op,
            Operand::Memory(mem) if mem.mode() == MemMode::PostInc
        );
        if !is_control(src.ea) && !is_postinc {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        let mut words = vec![0x4c80 | sz_bit | src.ea.field(), mask];
        push_ea(&mut words, &mut relocations, src);
        return Ok(ElfEncoded {
            bytes: words_to_bytes(&words),
            relocations,
        });
    }
    Err(Error::new(ErrorKind::InvalidOperand))
}

fn try_parse_reglist(text: &str) -> Option<u16> {
    if let Some(imm) = text.strip_prefix('#') {
        let expr = crate::operand::parse_expr(imm).ok()?;
        let val = expr_value(&expr)?;
        return u16::try_from(val).ok();
    }
    if !text.starts_with('%') || text.contains('@') {
        return None;
    }
    let mut mask = 0_u16;
    for chunk in text.split('/') {
        let chunk = chunk.trim();
        if let Some((start_s, end_s)) = chunk.split_once('-') {
            let start = reglist_bit(parse_register(start_s.trim()).ok()?)?;
            let end = reglist_bit(parse_register(end_s.trim()).ok()?)?;
            let (lo, hi) = if start <= end {
                (start, end)
            } else {
                (end, start)
            };
            for bit in lo..=hi {
                mask |= 1_u16 << bit;
            }
        } else {
            let bit = reglist_bit(parse_register(chunk).ok()?)?;
            mask |= 1_u16 << bit;
        }
    }
    Some(mask)
}

const fn reglist_bit(reg: Register) -> Option<u8> {
    match reg.class() {
        RegClass::Data => Some(reg.number()),
        RegClass::Address => Some(8 + reg.number()),
        RegClass::Special | RegClass::Fp => None,
    }
}

fn encode_movep(
    size: Option<Size>,
    operands: &[Operand],
    relocs: &mut Vec<ElfRelocReq>,
) -> Result<Vec<u16>> {
    expect_operands(operands, 2)?;
    let is_long = match size.unwrap_or(Size::Word) {
        Size::Word => false,
        Size::Long => true,
        _ => return Err(Error::new(ErrorKind::InvalidSize)),
    };
    let (dn, mem, reg_to_mem) = match (operand(operands, 0)?, operand(operands, 1)?) {
        (Operand::Memory(mem), Operand::Register(dn)) if dn.class() == RegClass::Data => {
            (*dn, mem, false)
        }
        (Operand::Register(dn), Operand::Memory(mem)) if dn.class() == RegClass::Data => {
            (*dn, mem, true)
        }
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    if !matches!(mem.mode(), MemMode::Indirect | MemMode::Disp) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let opmode: u16 = match (reg_to_mem, is_long) {
        (false, false) => 4,
        (false, true) => 5,
        (true, false) => 6,
        (true, true) => 7,
    };
    let disp = match mem.displacement() {
        None => 0_u16,
        Some(expr) => {
            if let Some(rel) = symbolic_reloc(expr, ElfRelocKind::Abs16, 2)? {
                relocs.push(rel);
                0
            } else {
                word_bits(expr_value(expr).unwrap_or(0), 16)?
            }
        }
    };
    Ok(vec![
        0x0108 | (u16::from(dn.number()) << 9) | (opmode << 6) | u16::from(mem.base().number()),
        disp,
    ])
}

fn encode_moves(
    size: Option<Size>,
    operands: &[Operand],
    relocs: &mut Vec<ElfRelocReq>,
) -> Result<Vec<u16>> {
    expect_operands(operands, 2)?;
    let size = size.unwrap_or(Size::Word);
    let sz_bits = size.standard_bits()?;
    let (reg, mem_op, to_mem) = match (operand(operands, 0)?, operand(operands, 1)?) {
        (Operand::Register(r), other)
            if matches!(r.class(), RegClass::Data | RegClass::Address) =>
        {
            (*r, other, true)
        }
        (other, Operand::Register(r))
            if matches!(r.class(), RegClass::Data | RegClass::Address) =>
        {
            (*r, other, false)
        }
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    let target = ea(mem_op, size, 4)?;
    if !is_memory_alterable(target.ea) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let ext = (u16::from(reg.class() == RegClass::Address) << 15)
        | (u16::from(reg.number()) << 12)
        | (u16::from(to_mem) << 11);
    let mut words = vec![0x0e00 | (sz_bits << 6) | target.ea.field(), ext];
    push_ea(&mut words, relocs, target);
    Ok(words)
}

fn encode_cas(
    size: Option<Size>,
    operands: &[Operand],
    relocs: &mut Vec<ElfRelocReq>,
) -> Result<Vec<u16>> {
    expect_operands(operands, 3)?;
    let size = size.unwrap_or(Size::Word);
    let size_field: u16 = match size {
        Size::Byte => 1,
        Size::Word => 2,
        Size::Long => 3,
        _ => return Err(Error::new(ErrorKind::InvalidSize)),
    };
    let dc = register(operand(operands, 0)?, RegClass::Data)?;
    let du = register(operand(operands, 1)?, RegClass::Data)?;
    let target = ea(operand(operands, 2)?, size, 4)?;
    if !is_memory_alterable(target.ea) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let mut words = vec![
        0x08c0 | (size_field << 9) | target.ea.field(),
        (u16::from(du.number()) << 6) | u16::from(dc.number()),
    ];
    push_ea(&mut words, relocs, target);
    Ok(words)
}

fn encode_cache_op(base: &str, operands: &str) -> Result<ElfEncoded> {
    let parts = split_operands(operands)?;
    let (op_bit, scope_bits) = match base {
        "cinvl" => (0_u16, 1_u16),
        "cinvp" => (0, 2),
        "cinva" => (0, 3),
        "cpushl" => (1, 1),
        "cpushp" => (1, 2),
        "cpusha" => (1, 3),
        _ => return Err(Error::new(ErrorKind::UnknownMnemonic)),
    };
    let (cache_tok, an_opt) = match parts.as_slice() {
        [cache] if scope_bits == 3 => (cache.trim(), None),
        [cache, addr] if scope_bits != 3 => (cache.trim(), Some(addr.trim())),
        _ => return Err(Error::new(ErrorKind::OperandCount)),
    };
    let cache_bits: u16 = match cache_tok.to_ascii_lowercase().as_str() {
        "nc" => 0,
        "dc" => 1,
        "ic" => 2,
        "bc" => 3,
        _ => return Err(Error::new(ErrorKind::InvalidOperand)),
    };
    let reg_num: u16 = match an_opt {
        None => 0,
        Some(addr) => {
            let op = parse_operand(addr)?;
            let Operand::Memory(mem) = op else {
                return Err(Error::new(ErrorKind::InvalidOperand));
            };
            if mem.mode() != MemMode::Indirect {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            u16::from(mem.base().number())
        }
    };
    let word = 0xf400 | (cache_bits << 6) | (op_bit << 5) | (scope_bits << 3) | reg_num;
    Ok(ElfEncoded {
        bytes: words_to_bytes(&[word]),
        relocations: Vec::new(),
    })
}

fn encode_lea(operands: &[Operand], relocs: &mut Vec<ElfRelocReq>) -> Result<Vec<u16>> {
    expect_operands(operands, 2)?;
    let source = ea(operand(operands, 0)?, Size::Long, 2)?;
    if !is_control(source.ea) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let reg = register(operand(operands, 1)?, RegClass::Address)?;
    let mut words = vec![0x41c0 | (u16::from(reg.number()) << 9) | source.ea.field()];
    push_ea(&mut words, relocs, source);
    Ok(words)
}

fn encode_single_ea(
    opcode: u16,
    class: EaClass,
    operands: &[Operand],
    relocs: &mut Vec<ElfRelocReq>,
) -> Result<Vec<u16>> {
    expect_operands(operands, 1)?;
    let target = ea(operand(operands, 0)?, Size::Long, 2)?;
    let ok = match class {
        EaClass::Control => is_control(target.ea),
        EaClass::DataAlterable => is_data_alterable(target.ea),
    };
    if !ok {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let mut words = vec![opcode | target.ea.field()];
    push_ea(&mut words, relocs, target);
    Ok(words)
}

fn encode_chk(
    size: Option<Size>,
    operands: &[Operand],
    relocs: &mut Vec<ElfRelocReq>,
) -> Result<Vec<u16>> {
    expect_operands(operands, 2)?;
    let size = size.unwrap_or(Size::Word);
    let size_bits: u16 = match size {
        Size::Word => 0x0180,
        Size::Long => 0x0100,
        _ => return Err(Error::new(ErrorKind::InvalidSize)),
    };
    let src = ea(operand(operands, 0)?, size, 2)?;
    if !is_data(src.ea) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let dn = register(operand(operands, 1)?, RegClass::Data)?;
    let mut words = vec![0x4000 | (u16::from(dn.number()) << 9) | size_bits | src.ea.field()];
    push_ea(&mut words, relocs, src);
    Ok(words)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BranchSize {
    Short,
    Word,
    Long,
}

fn encode_branch(
    base: &str,
    size: Option<Size>,
    operands: &[Operand],
    relocs: &mut Vec<ElfRelocReq>,
) -> Result<Vec<u16>> {
    expect_operands(operands, 1)?;
    let op = branch_condition(base).ok_or(Error::new(ErrorKind::UnknownMnemonic))?;
    let expr = match operand(operands, 0)? {
        Operand::Target(expr) | Operand::Absolute(expr, _) => expr,
        Operand::Immediate(_) | Operand::Register(_) | Operand::Memory(_) => {
            return Err(Error::new(ErrorKind::InvalidOperand));
        }
    };
    let branch_size = match size {
        None | Some(Size::Word) => BranchSize::Word,
        Some(Size::Short | Size::Byte) => BranchSize::Short,
        Some(Size::Long) => BranchSize::Long,
        Some(Size::Extended) => return Err(Error::new(ErrorKind::InvalidSize)),
    };

    if contains_dot(expr) {
        let raw = dot_relative_offset(expr).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let disp = raw
            .checked_sub(2)
            .ok_or(Error::new(ErrorKind::ImmediateOutOfRange))?;
        return encode_branch_displacement(op, branch_size, disp);
    }
    if let Some(constant) = expr_value(expr) {
        return encode_branch_displacement(op, branch_size, constant - 2);
    }

    let (symbol, addend, modifier) =
        symbolic_parts(expr).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let is_plt = matches!(modifier, Some("PLTPC" | "pltpc" | "PLT" | "plt"));
    if modifier.is_some() && !is_plt {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    match branch_size {
        BranchSize::Short => {
            relocs.push(ElfRelocReq {
                offset: 1,
                kind: if is_plt {
                    ElfRelocKind::Plt8
                } else {
                    ElfRelocKind::Pc8
                },
                symbol,
                addend: addend - 1,
            });
            Ok(vec![u16::from(op) << 8])
        }
        BranchSize::Word => {
            relocs.push(ElfRelocReq {
                offset: 2,
                kind: if is_plt {
                    ElfRelocKind::Plt16
                } else {
                    ElfRelocKind::Pc16
                },
                symbol,
                addend,
            });
            Ok(vec![u16::from(op) << 8, 0])
        }
        BranchSize::Long => {
            relocs.push(ElfRelocReq {
                offset: 2,
                kind: if is_plt {
                    ElfRelocKind::Plt32
                } else {
                    ElfRelocKind::Pc32
                },
                symbol,
                addend,
            });
            Ok(vec![(u16::from(op) << 8) | 0x00ff, 0, 0])
        }
    }
}

fn encode_branch_displacement(op: u8, branch_size: BranchSize, disp: i128) -> Result<Vec<u16>> {
    match branch_size {
        BranchSize::Short => {
            if disp == 0 || disp == -1 {
                return Err(Error::new(ErrorKind::ImmediateOutOfRange));
            }
            let d8 = signed_bits(disp, 8)?;
            Ok(vec![(u16::from(op) << 8) | d8])
        }
        BranchSize::Word => Ok(vec![u16::from(op) << 8, word_bits(disp, 16)?]),
        BranchSize::Long => {
            let masked = masked_bits(disp, 32)?;
            Ok(vec![
                (u16::from(op) << 8) | 0x00ff,
                u16::try_from(masked >> 16).unwrap_or(0),
                u16::try_from(masked & 0xffff).unwrap_or(0),
            ])
        }
    }
}

fn branch_condition(base: &str) -> Option<u8> {
    match base {
        "bra" => Some(0x60),
        "bsr" => Some(0x61),
        "bhi" => Some(0x62),
        "bls" => Some(0x63),
        "bcc" | "bhs" => Some(0x64),
        "bcs" | "blo" => Some(0x65),
        "bne" => Some(0x66),
        "beq" => Some(0x67),
        "bvc" => Some(0x68),
        "bvs" => Some(0x69),
        "bpl" => Some(0x6a),
        "bmi" => Some(0x6b),
        "bge" => Some(0x6c),
        "blt" => Some(0x6d),
        "bgt" => Some(0x6e),
        "ble" => Some(0x6f),
        _ => None,
    }
}

fn condition_code(suffix: &str) -> Option<u8> {
    match suffix {
        "t" => Some(0),
        "f" | "ra" => Some(1),
        "hi" => Some(2),
        "ls" => Some(3),
        "cc" | "hs" => Some(4),
        "cs" | "lo" => Some(5),
        "ne" => Some(6),
        "eq" => Some(7),
        "vc" => Some(8),
        "vs" => Some(9),
        "pl" => Some(10),
        "mi" => Some(11),
        "ge" => Some(12),
        "lt" => Some(13),
        "gt" => Some(14),
        "le" => Some(15),
        _ => None,
    }
}

fn dbcc_condition(base: &str) -> Option<u8> {
    condition_code(base.strip_prefix("db")?)
}

fn scc_condition(base: &str) -> Option<u8> {
    let suffix = base.strip_prefix('s')?;
    if suffix == "ra" {
        return None;
    }
    condition_code(suffix)
}

fn encode_dbcc(
    base: &str,
    operands: &[Operand],
    relocs: &mut Vec<ElfRelocReq>,
) -> Result<Vec<u16>> {
    expect_operands(operands, 2)?;
    let cc = dbcc_condition(base).ok_or(Error::new(ErrorKind::UnknownMnemonic))?;
    let dn = register(operand(operands, 0)?, RegClass::Data)?;
    let (Operand::Target(expr) | Operand::Absolute(expr, _)) = operand(operands, 1)? else {
        return Err(Error::new(ErrorKind::InvalidOperand));
    };
    let disp = if contains_dot(expr) {
        let raw = dot_relative_offset(expr).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        word_bits(raw - 2, 16)?
    } else if let Some(val) = expr_value(expr) {
        word_bits(val - 2, 16)?
    } else {
        let (symbol, addend, modifier) =
            symbolic_parts(expr).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        if modifier.is_some() {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        relocs.push(ElfRelocReq {
            offset: 2,
            kind: ElfRelocKind::Pc16,
            symbol,
            addend,
        });
        0
    };
    Ok(vec![
        0x50c8 | (u16::from(cc) << 8) | u16::from(dn.number()),
        disp,
    ])
}

fn encode_scc(base: &str, operands: &[Operand], relocs: &mut Vec<ElfRelocReq>) -> Result<Vec<u16>> {
    expect_operands(operands, 1)?;
    let cc = scc_condition(base).ok_or(Error::new(ErrorKind::UnknownMnemonic))?;
    let dst = ea(operand(operands, 0)?, Size::Byte, 2)?;
    if !is_data_alterable(dst.ea) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let mut words = vec![0x50c0 | (u16::from(cc) << 8) | dst.ea.field()];
    push_ea(&mut words, relocs, dst);
    Ok(words)
}

fn fpu_opmode(base: &str) -> Option<u16> {
    match base {
        "fmove" => Some(0x00),
        "fsqrt" => Some(0x04),
        "fabs" => Some(0x18),
        "fneg" => Some(0x1a),
        "fdiv" => Some(0x20),
        "fadd" => Some(0x22),
        "fmul" => Some(0x23),
        "fsub" => Some(0x28),
        "fcmp" => Some(0x38),
        "ftst" => Some(0x3a),
        _ => None,
    }
}

fn encode_fpu_reg(base: &str, size: Option<Size>, operands: &[Operand]) -> Result<Vec<u16>> {
    if !matches!(size, None | Some(Size::Extended)) {
        return Err(Error::new(ErrorKind::InvalidSize));
    }
    let opmode = fpu_opmode(base).ok_or(Error::new(ErrorKind::UnknownMnemonic))?;
    if base == "ftst" {
        expect_operands(operands, 1)?;
        let src = register(operand(operands, 0)?, RegClass::Fp)?;
        return Ok(vec![0xf200, (u16::from(src.number()) << 10) | opmode]);
    }
    expect_operands(operands, 2)?;
    let src = register(operand(operands, 0)?, RegClass::Fp)?;
    let dst = register(operand(operands, 1)?, RegClass::Fp)?;
    Ok(vec![
        0xf200,
        (u16::from(src.number()) << 10) | (u16::from(dst.number()) << 7) | opmode,
    ])
}

fn encode_addq_subq(
    base: &str,
    size: Option<Size>,
    operands: &[Operand],
    relocs: &mut Vec<ElfRelocReq>,
) -> Result<Vec<u16>> {
    expect_operands(operands, 2)?;
    let size = size.unwrap_or(Size::Word);
    let sz_bits = size.standard_bits()?;
    let data = quick_count(value(operand(operands, 0)?)?)?;
    let destination = ea(operand(operands, 1)?, size, 2)?;
    if !is_alterable(destination.ea) || (destination.ea.mode == 1 && size == Size::Byte) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let mut words = vec![
        0x5000
            | (data << 9)
            | (u16::from(base == "subq") << 8)
            | (sz_bits << 6)
            | destination.ea.field(),
    ];
    push_ea(&mut words, relocs, destination);
    Ok(words)
}

fn encode_sized_ea(
    base: u16,
    size: Option<Size>,
    operands: &[Operand],
    relocs: &mut Vec<ElfRelocReq>,
) -> Result<Vec<u16>> {
    expect_operands(operands, 1)?;
    let size = size.unwrap_or(Size::Word);
    let sz_bits = size.standard_bits()?;
    let destination = ea(operand(operands, 0)?, size, 2)?;
    if !is_data_alterable(destination.ea) && base != 0x4a00 {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let mut words = vec![base | (sz_bits << 6) | destination.ea.field()];
    push_ea(&mut words, relocs, destination);
    Ok(words)
}

fn encode_imm_ea(
    base: u16,
    size: Option<Size>,
    operands: &[Operand],
    relocs: &mut Vec<ElfRelocReq>,
) -> Result<Vec<u16>> {
    expect_operands(operands, 2)?;
    if let Operand::Register(reg) = operand(operands, 1)?
        && reg.class() == RegClass::Special
        && matches!(base, 0x0000 | 0x0200 | 0x0a00)
    {
        return encode_imm_special(base, size, operand(operands, 0)?, *reg);
    }
    let size = size.unwrap_or(Size::Word);
    let sz_bits = size.standard_bits()?;
    let Operand::Immediate(expr) = operand(operands, 0)? else {
        return Err(Error::new(ErrorKind::InvalidOperand));
    };
    let immediate = if let Some(rel) = symbolic_immediate_reloc(expr, size, 2)? {
        relocs.push(rel);
        0
    } else {
        expr_value(expr).ok_or(Error::new(ErrorKind::UnsupportedForm))?
    };
    let dst_offset = 2 + immediate_extension_bytes(size);
    let destination = ea(operand(operands, 1)?, size, dst_offset)?;
    if !is_data_alterable(destination.ea) && base != 0x0c00 {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let mut words = vec![base | (sz_bits << 6) | destination.ea.field()];
    append_immediate(&mut words, immediate, size)?;
    push_ea(&mut words, relocs, destination);
    Ok(words)
}

fn encode_imm_special(
    base: u16,
    size: Option<Size>,
    imm_op: &Operand,
    reg: Register,
) -> Result<Vec<u16>> {
    let imm = value(imm_op)?;
    match reg.number() {
        SPECIAL_CCR => {
            if !matches!(size, None | Some(Size::Byte)) {
                return Err(Error::new(ErrorKind::InvalidSize));
            }
            Ok(vec![base | 0x003c, word_bits(imm, 8)?])
        }
        SPECIAL_SR => {
            if !matches!(size, None | Some(Size::Word)) {
                return Err(Error::new(ErrorKind::InvalidSize));
            }
            Ok(vec![base | 0x007c, word_bits(imm, 16)?])
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_addr_binary(
    base: &str,
    size: Option<Size>,
    operands: &[Operand],
    relocs: &mut Vec<ElfRelocReq>,
) -> Result<Vec<u16>> {
    expect_operands(operands, 2)?;
    let size = size.unwrap_or(Size::Word);
    let opmode: u16 = match size {
        Size::Word => 3,
        Size::Long => 7,
        _ => return Err(Error::new(ErrorKind::InvalidSize)),
    };
    let group: u16 = match base {
        "suba" => 0x9000,
        "cmpa" => 0xb000,
        _ => 0xd000,
    };
    let src = ea(operand(operands, 0)?, size, 2)?;
    let an = register(operand(operands, 1)?, RegClass::Address)?;
    let mut words = vec![group | (u16::from(an.number()) << 9) | (opmode << 6) | src.ea.field()];
    push_ea(&mut words, relocs, src);
    Ok(words)
}

fn encode_cmpm(size: Option<Size>, operands: &[Operand]) -> Result<Vec<u16>> {
    expect_operands(operands, 2)?;
    let size = size.unwrap_or(Size::Word);
    let sz_bits = size.standard_bits()?;
    let (Operand::Memory(src), Operand::Memory(dst)) =
        (operand(operands, 0)?, operand(operands, 1)?)
    else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    if src.mode() != MemMode::PostInc || dst.mode() != MemMode::PostInc {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    Ok(vec![
        0xb108
            | (u16::from(dst.base().number()) << 9)
            | (sz_bits << 6)
            | u16::from(src.base().number()),
    ])
}

fn encode_addx_subx(base: u16, size: Option<Size>, operands: &[Operand]) -> Result<Vec<u16>> {
    expect_operands(operands, 2)?;
    let size = size.unwrap_or(Size::Word);
    let sz_bits = size.standard_bits()?;
    match (operand(operands, 0)?, operand(operands, 1)?) {
        (Operand::Register(src), Operand::Register(dst))
            if src.class() == RegClass::Data && dst.class() == RegClass::Data =>
        {
            Ok(vec![
                base | (u16::from(dst.number()) << 9) | (sz_bits << 6) | u16::from(src.number()),
            ])
        }
        (Operand::Memory(src), Operand::Memory(dst))
            if src.mode() == MemMode::PreDec && dst.mode() == MemMode::PreDec =>
        {
            Ok(vec![
                base | (u16::from(dst.base().number()) << 9)
                    | (sz_bits << 6)
                    | 0x0008
                    | u16::from(src.base().number()),
            ])
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_bcd(base: u16, operands: &[Operand]) -> Result<Vec<u16>> {
    expect_operands(operands, 2)?;
    match (operand(operands, 0)?, operand(operands, 1)?) {
        (Operand::Register(src), Operand::Register(dst))
            if src.class() == RegClass::Data && dst.class() == RegClass::Data =>
        {
            Ok(vec![
                base | (u16::from(dst.number()) << 9) | u16::from(src.number()),
            ])
        }
        (Operand::Memory(src), Operand::Memory(dst))
            if src.mode() == MemMode::PreDec && dst.mode() == MemMode::PreDec =>
        {
            Ok(vec![
                base | (u16::from(dst.base().number()) << 9)
                    | 0x0008
                    | u16::from(src.base().number()),
            ])
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_mul_div_word(
    base: u16,
    size: Option<Size>,
    operands: &[Operand],
    relocs: &mut Vec<ElfRelocReq>,
) -> Result<Vec<u16>> {
    expect_operands(operands, 2)?;
    if !matches!(size, None | Some(Size::Word)) {
        return Err(Error::new(ErrorKind::InvalidSize));
    }
    let src = ea(operand(operands, 0)?, Size::Word, 2)?;
    if !is_data(src.ea) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let dn = register(operand(operands, 1)?, RegClass::Data)?;
    let mut words = vec![base | (u16::from(dn.number()) << 9) | src.ea.field()];
    push_ea(&mut words, relocs, src);
    Ok(words)
}

fn encode_mul_div_long(base: &str, operands: &str) -> Result<ElfEncoded> {
    let parts = split_operands(operands)?;
    let [src_raw, dst_raw] = parts.as_slice() else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let src_op = parse_operand(src_raw.trim())?;
    let mut relocations = Vec::new();
    let src = ea(&src_op, Size::Long, 4)?;
    if !is_data(src.ea) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let is_div = base.starts_with("div");
    let is_signed = matches!(base, "muls" | "divs" | "divsl");
    let is_32_rem = matches!(base, "divul" | "divsl");

    let (ext_hi, ext_lo, is_64) = if let Some((hi_s, lo_s)) = dst_raw.trim().split_once(':') {
        let hi = parse_register(hi_s.trim())?;
        let lo = parse_register(lo_s.trim())?;
        if hi.class() != RegClass::Data || lo.class() != RegClass::Data {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        (hi.number(), lo.number(), !is_32_rem)
    } else {
        let dl = parse_register(dst_raw.trim())?;
        if dl.class() != RegClass::Data {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        let rem = if is_div { dl.number() } else { 0 };
        (rem, dl.number(), false)
    };

    let op = if is_div { 0x4c40 } else { 0x4c00 } | src.ea.field();
    let ext = (u16::from(ext_lo) << 12)
        | (u16::from(is_signed) << 11)
        | (u16::from(is_64) << 10)
        | u16::from(ext_hi);
    let mut words = vec![op, ext];
    push_ea(&mut words, &mut relocations, src);
    Ok(ElfEncoded {
        bytes: words_to_bytes(&words),
        relocations,
    })
}

fn encode_bit_op(
    base: &str,
    operands: &[Operand],
    relocs: &mut Vec<ElfRelocReq>,
) -> Result<Vec<u16>> {
    expect_operands(operands, 2)?;
    let op_bits: u16 = match base {
        "btst" => 0,
        "bchg" => 1,
        "bclr" => 2,
        _ => 3,
    };
    let is_btst = base == "btst";
    match operand(operands, 0)? {
        Operand::Register(dn) if dn.class() == RegClass::Data => {
            let dst = ea(operand(operands, 1)?, Size::Byte, 2)?;
            let valid = if is_btst {
                is_data(dst.ea)
            } else {
                is_data_alterable(dst.ea)
            };
            if !valid {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            let mut words =
                vec![0x0100 | (u16::from(dn.number()) << 9) | (op_bits << 6) | dst.ea.field()];
            push_ea(&mut words, relocs, dst);
            Ok(words)
        }
        Operand::Immediate(_) => {
            let bit = unsigned_bits(value(operand(operands, 0)?)?, 8)?;
            let dst = ea(operand(operands, 1)?, Size::Byte, 4)?;
            let valid = if is_btst {
                is_data(dst.ea) && !(dst.ea.mode == 7 && dst.ea.reg == 4)
            } else {
                is_data_alterable(dst.ea)
            };
            if !valid {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            let mut words = vec![0x0800 | (op_bits << 6) | dst.ea.field(), bit];
            push_ea(&mut words, relocs, dst);
            Ok(words)
        }
        _ => Err(Error::new(ErrorKind::InvalidOperand)),
    }
}

fn encode_binary(
    base: &str,
    size: Option<Size>,
    operands: &[Operand],
    relocs: &mut Vec<ElfRelocReq>,
) -> Result<Vec<u16>> {
    expect_operands(operands, 2)?;
    let size = size.unwrap_or(Size::Word);
    let sz_bits = size.standard_bits()?;
    let first = operand(operands, 0)?;
    let second = operand(operands, 1)?;
    if let Operand::Immediate(expr) = first {
        return encode_immediate_binary(base, size, expr, operands, relocs);
    }
    match base {
        "cmp" => {
            let source = ea(first, size, 2)?;
            let reg = register(second, RegClass::Data)?;
            let mut words =
                vec![0xb000 | (u16::from(reg.number()) << 9) | (sz_bits << 6) | source.ea.field()];
            push_ea(&mut words, relocs, source);
            Ok(words)
        }
        "eor" => {
            let reg = register(first, RegClass::Data)?;
            let destination = ea(second, size, 2)?;
            if !is_data_alterable(destination.ea) {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            let mut words = vec![
                0xb000
                    | (u16::from(reg.number()) << 9)
                    | ((sz_bits + 4) << 6)
                    | destination.ea.field(),
            ];
            push_ea(&mut words, relocs, destination);
            Ok(words)
        }
        _ => encode_two_way_binary(base, size, first, second, relocs),
    }
}

fn encode_immediate_binary(
    base: &str,
    size: Size,
    expr: &Expr,
    operands: &[Operand],
    relocs: &mut Vec<ElfRelocReq>,
) -> Result<Vec<u16>> {
    if matches!(base, "add" | "sub") {
        let count = expr_value(expr);
        if count.is_some_and(|count| (1..=8).contains(&count)) {
            return encode_addq_subq(
                if base == "add" { "addq" } else { "subq" },
                Some(size),
                operands,
                relocs,
            );
        }
    }
    let opcode = match base {
        "or" => 0x0000,
        "and" => 0x0200,
        "sub" => 0x0400,
        "add" => 0x0600,
        "eor" => 0x0a00,
        "cmp" => 0x0c00,
        _ => return Err(Error::new(ErrorKind::UnknownMnemonic)),
    };
    encode_imm_ea(opcode, Some(size), operands, relocs)
}

fn encode_two_way_binary(
    base: &str,
    size: Size,
    first: &Operand,
    second: &Operand,
    relocs: &mut Vec<ElfRelocReq>,
) -> Result<Vec<u16>> {
    let sz_bits = size.standard_bits()?;
    let group = match base {
        "or" => 0x8000,
        "sub" => 0x9000,
        "and" => 0xc000,
        "add" => 0xd000,
        _ => return Err(Error::new(ErrorKind::UnknownMnemonic)),
    };
    if let Ok(reg) = register(second, RegClass::Data) {
        let source = ea(first, size, 2)?;
        let mut words =
            vec![group | (u16::from(reg.number()) << 9) | (sz_bits << 6) | source.ea.field()];
        push_ea(&mut words, relocs, source);
        return Ok(words);
    }
    let reg = register(first, RegClass::Data)?;
    let destination = ea(second, size, 2)?;
    if !is_data_alterable(destination.ea) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let mut words = vec![
        group | (u16::from(reg.number()) << 9) | ((sz_bits + 4) << 6) | destination.ea.field(),
    ];
    push_ea(&mut words, relocs, destination);
    Ok(words)
}

fn encode_shift(
    base: &str,
    size: Option<Size>,
    operands: &[Operand],
    relocs: &mut Vec<ElfRelocReq>,
) -> Result<Vec<u16>> {
    let (kind, left) = shift_kind(base)?;
    if operands.len() == 1 {
        if let Ok(reg) = register(operand(operands, 0)?, RegClass::Data) {
            let sz_bits = size.unwrap_or(Size::Word).standard_bits()?;
            return Ok(vec![
                0xe000
                    | (1 << 9)
                    | (u16::from(left) << 8)
                    | (sz_bits << 6)
                    | (u16::from(kind) << 3)
                    | u16::from(reg.number()),
            ]);
        }
        if !matches!(size, None | Some(Size::Word)) {
            return Err(Error::new(ErrorKind::InvalidSize));
        }
        let target = ea(operand(operands, 0)?, Size::Word, 2)?;
        if !is_memory_alterable(target.ea) {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        let mut words =
            vec![0xe0c0 | (u16::from(kind) << 9) | (u16::from(left) << 8) | target.ea.field()];
        push_ea(&mut words, relocs, target);
        return Ok(words);
    }
    expect_operands(operands, 2)?;
    let sz_bits = size.unwrap_or(Size::Word).standard_bits()?;
    let dest = register(operand(operands, 1)?, RegClass::Data)?;
    let (ir, count) = if let Ok(reg) = register(operand(operands, 0)?, RegClass::Data) {
        (true, u16::from(reg.number()))
    } else {
        (false, quick_count(value(operand(operands, 0)?)?)?)
    };
    Ok(vec![
        0xe000
            | (count << 9)
            | (u16::from(left) << 8)
            | (sz_bits << 6)
            | (u16::from(ir) << 5)
            | (u16::from(kind) << 3)
            | u16::from(dest.number()),
    ])
}

fn shift_kind(base: &str) -> Result<(u8, bool)> {
    match base {
        "asr" => Ok((0, false)),
        "asl" => Ok((0, true)),
        "lsr" => Ok((1, false)),
        "lsl" => Ok((1, true)),
        "roxr" => Ok((2, false)),
        "roxl" => Ok((2, true)),
        "ror" => Ok((3, false)),
        "rol" => Ok((3, true)),
        _ => Err(Error::new(ErrorKind::UnknownMnemonic)),
    }
}

fn quick_count(value: i128) -> Result<u16> {
    match value {
        1..=7 => Ok(u16::try_from(value).unwrap_or(0)),
        8 => Ok(0),
        _ => Err(Error::new(ErrorKind::ImmediateOutOfRange)),
    }
}

fn append_immediate(words: &mut Vec<u16>, value: i128, size: Size) -> Result<()> {
    let masked = masked_bits(value, size.bits())?;
    if size == Size::Long {
        words.push(u16::try_from(masked >> 16).unwrap_or(0));
        words.push(u16::try_from(masked & 0xffff).unwrap_or(0));
    } else {
        words.push(u16::try_from(masked).unwrap_or(0));
    }
    Ok(())
}

fn push_ea(words: &mut Vec<u16>, relocs: &mut Vec<ElfRelocReq>, encoded: EncodedEa) {
    words.extend_from_slice(&encoded.ext);
    if let Some(reloc) = encoded.reloc {
        relocs.push(reloc);
    }
}

fn ea(operand: &Operand, size: Size, ext_offset: usize) -> Result<EncodedEa> {
    match operand {
        Operand::Register(reg) => match reg.class() {
            RegClass::Data => Ok(EncodedEa {
                ea: Ea {
                    mode: 0,
                    reg: reg.number(),
                },
                ext: Vec::new(),
                reloc: None,
            }),
            RegClass::Address => Ok(EncodedEa {
                ea: Ea {
                    mode: 1,
                    reg: reg.number(),
                },
                ext: Vec::new(),
                reloc: None,
            }),
            RegClass::Special | RegClass::Fp => Err(Error::new(ErrorKind::UnsupportedForm)),
        },
        Operand::Memory(mem) => memory_ea(mem, ext_offset),
        Operand::Target(expr) => absolute_ea(expr, AbsSize::Auto, ext_offset),
        Operand::Absolute(expr, abs_size) => absolute_ea(expr, *abs_size, ext_offset),
        Operand::Immediate(expr) => immediate_ea(expr, size, ext_offset),
    }
}

fn memory_ea(mem: &Mem, ext_offset: usize) -> Result<EncodedEa> {
    match mem.mode() {
        MemMode::Indirect => Ok(EncodedEa {
            ea: Ea {
                mode: 2,
                reg: mem.base().number(),
            },
            ext: Vec::new(),
            reloc: None,
        }),
        MemMode::PostInc => Ok(EncodedEa {
            ea: Ea {
                mode: 3,
                reg: mem.base().number(),
            },
            ext: Vec::new(),
            reloc: None,
        }),
        MemMode::PreDec => Ok(EncodedEa {
            ea: Ea {
                mode: 4,
                reg: mem.base().number(),
            },
            ext: Vec::new(),
            reloc: None,
        }),
        MemMode::Disp => memory_disp_ea(mem, ext_offset),
        MemMode::Indexed => memory_indexed_ea(mem, false),
        MemMode::PcDisp => memory_pc_disp_ea(mem, ext_offset),
        MemMode::PcIndexed => memory_indexed_ea(mem, true),
    }
}

fn memory_disp_ea(mem: &Mem, ext_offset: usize) -> Result<EncodedEa> {
    let expr = mem
        .displacement()
        .ok_or(Error::new(ErrorKind::InvalidMemory))?;
    if let Some(val) = expr_value(expr) {
        return Ok(EncodedEa {
            ea: Ea {
                mode: 5,
                reg: mem.base().number(),
            },
            ext: vec![word_bits(val, 16)?],
            reloc: None,
        });
    }
    let (symbol, addend, modifier) =
        symbolic_parts(expr).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    match modifier {
        Some("GOT" | "got" | "GOTOFF" | "gotoff") => Ok(EncodedEa {
            ea: Ea {
                mode: 6,
                reg: mem.base().number(),
            },
            ext: vec![0x0170, 0, 0],
            reloc: Some(ElfRelocReq {
                offset: ext_offset + 2,
                kind: ElfRelocKind::Got32O,
                symbol,
                addend,
            }),
        }),
        Some("PLT" | "plt" | "PLTOFF" | "pltoff") => Ok(EncodedEa {
            ea: Ea {
                mode: 6,
                reg: mem.base().number(),
            },
            ext: vec![0x0170, 0, 0],
            reloc: Some(ElfRelocReq {
                offset: ext_offset + 2,
                kind: ElfRelocKind::Plt32O,
                symbol,
                addend,
            }),
        }),
        None => Ok(EncodedEa {
            ea: Ea {
                mode: 5,
                reg: mem.base().number(),
            },
            ext: vec![0],
            reloc: Some(ElfRelocReq {
                offset: ext_offset,
                kind: ElfRelocKind::Abs16,
                symbol,
                addend,
            }),
        }),
        Some(_) => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn memory_pc_disp_ea(mem: &Mem, ext_offset: usize) -> Result<EncodedEa> {
    let Some(expr) = mem.displacement() else {
        return Ok(EncodedEa {
            ea: Ea { mode: 7, reg: 2 },
            ext: vec![0],
            reloc: None,
        });
    };
    if let Some(val) = expr_value(expr) {
        return Ok(EncodedEa {
            ea: Ea { mode: 7, reg: 2 },
            ext: vec![word_bits(val, 16)?],
            reloc: None,
        });
    }
    let (symbol, addend, modifier) =
        symbolic_parts(expr).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    match modifier {
        Some("GOTPC" | "gotpc") => Ok(EncodedEa {
            ea: Ea { mode: 7, reg: 3 },
            ext: vec![0x0170, 0, 0],
            reloc: Some(ElfRelocReq {
                offset: ext_offset + 2,
                kind: ElfRelocKind::Got32,
                symbol,
                addend: addend + 2,
            }),
        }),
        Some("PLTPC" | "pltpc") => Ok(EncodedEa {
            ea: Ea { mode: 7, reg: 3 },
            ext: vec![0x0170, 0, 0],
            reloc: Some(ElfRelocReq {
                offset: ext_offset + 2,
                kind: ElfRelocKind::Plt32,
                symbol,
                addend: addend + 2,
            }),
        }),
        None => Ok(EncodedEa {
            ea: Ea { mode: 7, reg: 2 },
            ext: vec![0],
            reloc: Some(ElfRelocReq {
                offset: ext_offset,
                kind: ElfRelocKind::Pc16,
                symbol,
                addend,
            }),
        }),
        Some(_) => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn memory_indexed_ea(mem: &Mem, is_pc: bool) -> Result<EncodedEa> {
    let index = mem.index().ok_or(Error::new(ErrorKind::InvalidMemory))?;
    let disp = match mem.displacement() {
        None => 0_i128,
        Some(expr) => expr_value(expr).ok_or(Error::new(ErrorKind::UnsupportedForm))?,
    };
    let ext_word = brief_extension_word(index, disp)?;
    let ea_val = if is_pc {
        Ea { mode: 7, reg: 3 }
    } else {
        Ea {
            mode: 6,
            reg: mem.base().number(),
        }
    };
    Ok(EncodedEa {
        ea: ea_val,
        ext: vec![ext_word],
        reloc: None,
    })
}

fn brief_extension_word(index: MemIndex, disp: i128) -> Result<u16> {
    let d8 = signed_bits(disp, 8)?;
    let da_bit = u16::from(index.reg.class() == RegClass::Address);
    let wl_bit = u16::from(index.size == IndexSize::Long);
    let scale_bits: u16 = match index.scale {
        1 => 0,
        2 => 1,
        4 => 2,
        _ => 3,
    };
    Ok((da_bit << 15)
        | (u16::from(index.reg.number()) << 12)
        | (wl_bit << 11)
        | (scale_bits << 9)
        | d8)
}

fn absolute_ea(expr: &Expr, abs_size: AbsSize, ext_offset: usize) -> Result<EncodedEa> {
    let val = expr_value(expr);
    let use_word = match abs_size {
        AbsSize::Word => true,
        AbsSize::Long => false,
        AbsSize::Auto => val.is_some_and(|v| (0..=0xffff).contains(&v)),
    };
    if use_word {
        if let Some(constant) = val {
            return Ok(EncodedEa {
                ea: Ea { mode: 7, reg: 0 },
                ext: vec![word_bits(constant, 16)?],
                reloc: None,
            });
        }
        let reloc = symbolic_reloc(expr, ElfRelocKind::Abs16, ext_offset)?
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        return Ok(EncodedEa {
            ea: Ea { mode: 7, reg: 0 },
            ext: vec![0],
            reloc: Some(reloc),
        });
    }
    if let Some(constant) = val {
        let masked = masked_bits(constant, 32)?;
        return Ok(EncodedEa {
            ea: Ea { mode: 7, reg: 1 },
            ext: vec![
                u16::try_from(masked >> 16).unwrap_or(0),
                u16::try_from(masked & 0xffff).unwrap_or(0),
            ],
            reloc: None,
        });
    }
    let reloc = symbolic_reloc(expr, ElfRelocKind::Abs32, ext_offset)?
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    Ok(EncodedEa {
        ea: Ea { mode: 7, reg: 1 },
        ext: vec![0, 0],
        reloc: Some(reloc),
    })
}

fn immediate_ea(expr: &Expr, size: Size, ext_offset: usize) -> Result<EncodedEa> {
    let mut ext = Vec::new();
    let reloc = if let Some(val) = expr_value(expr) {
        append_immediate(&mut ext, val, size)?;
        None
    } else {
        append_immediate(&mut ext, 0, size)?;
        symbolic_immediate_reloc(expr, size, ext_offset)?
    };
    Ok(EncodedEa {
        ea: Ea { mode: 7, reg: 4 },
        ext,
        reloc,
    })
}

fn symbolic_immediate_reloc(
    expr: &Expr,
    size: Size,
    ext_offset: usize,
) -> Result<Option<ElfRelocReq>> {
    if expr_value(expr).is_some() {
        return Ok(None);
    }
    let (symbol, addend, modifier) =
        symbolic_parts(expr).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let (kind, offset) = match (size, modifier) {
        (Size::Long, None) => (ElfRelocKind::Abs32, ext_offset),
        (Size::Word, None) => (ElfRelocKind::Abs16, ext_offset),
        (Size::Byte, None) => (ElfRelocKind::Abs8, ext_offset + 1),
        (Size::Long, Some("GOT" | "got" | "GOTOFF" | "gotoff")) => {
            (ElfRelocKind::Got32O, ext_offset)
        }
        (Size::Word, Some("GOT" | "got" | "GOTOFF" | "gotoff")) => {
            (ElfRelocKind::Got16O, ext_offset)
        }
        (Size::Byte, Some("GOT" | "got" | "GOTOFF" | "gotoff")) => {
            (ElfRelocKind::Got8O, ext_offset + 1)
        }
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    Ok(Some(ElfRelocReq {
        offset,
        kind,
        symbol,
        addend,
    }))
}

fn symbolic_reloc(
    expr: &Expr,
    default_kind: ElfRelocKind,
    offset: usize,
) -> Result<Option<ElfRelocReq>> {
    if expr_value(expr).is_some() {
        return Ok(None);
    }
    let (symbol, addend, modifier) =
        symbolic_parts(expr).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    if modifier.is_some() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    Ok(Some(ElfRelocReq {
        offset,
        kind: default_kind,
        symbol,
        addend,
    }))
}

const fn is_alterable(ea: Ea) -> bool {
    matches!((ea.mode, ea.reg), (0..=6, _) | (7, 0 | 1))
}

const fn is_data(ea: Ea) -> bool {
    ea.mode != 1
}

const fn is_data_alterable(ea: Ea) -> bool {
    matches!(ea.mode, 0 | 2..=6) || (ea.mode == 7 && matches!(ea.reg, 0 | 1))
}

const fn is_memory_alterable(ea: Ea) -> bool {
    matches!(ea.mode, 2..=6) || (ea.mode == 7 && matches!(ea.reg, 0 | 1))
}

const fn is_control(ea: Ea) -> bool {
    matches!(ea.mode, 2 | 5 | 6) || (ea.mode == 7 && matches!(ea.reg, 0..=3))
}

const fn is_control_alterable(ea: Ea) -> bool {
    matches!(ea.mode, 2 | 5 | 6) || (ea.mode == 7 && matches!(ea.reg, 0 | 1))
}

fn register(operand: &Operand, class: RegClass) -> Result<Register> {
    match operand {
        Operand::Register(reg) if reg.class() == class => Ok(*reg),
        Operand::Register(_) => Err(Error::new(ErrorKind::UnsupportedForm)),
        Operand::Immediate(_)
        | Operand::Memory(_)
        | Operand::Absolute(_, _)
        | Operand::Target(_) => Err(Error::new(ErrorKind::InvalidOperand)),
    }
}

fn operand(operands: &[Operand], index: usize) -> Result<&Operand> {
    operands
        .get(index)
        .ok_or(Error::new(ErrorKind::OperandCount))
}

fn expect_operands(operands: &[Operand], count: usize) -> Result<()> {
    if operands.len() == count {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::OperandCount))
    }
}

fn value(operand: &Operand) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Target(expr) | Operand::Absolute(expr, _) => {
            expr_value(expr).ok_or(Error::new(ErrorKind::Expr))
        }
        Operand::Register(_) | Operand::Memory(_) => Err(Error::new(ErrorKind::InvalidOperand)),
    }
}

fn expr_value(expr: &Expr) -> Option<i128> {
    eval(expr, &|_| None)
}

fn dot_relative_offset(expr: &Expr) -> Option<i128> {
    eval_dot_relative(expr, &|_| None)
}

fn signed_bits(value: i128, bits: u32) -> Result<u16> {
    let min = -(1_i128 << (bits - 1));
    let max = (1_i128 << (bits - 1)) - 1;
    if (min..=max).contains(&value) {
        Ok(u16::try_from(value & ((1_i128 << bits) - 1)).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn unsigned_bits(value: i128, bits: u32) -> Result<u16> {
    let max = (1_i128 << bits) - 1;
    if (0..=max).contains(&value) {
        Ok(u16::try_from(value).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn word_bits(value: i128, bits: u32) -> Result<u16> {
    Ok(u16::try_from(masked_bits(value, bits)?).unwrap_or(0))
}

fn masked_bits(value: i128, bits: u32) -> Result<u32> {
    let signed_min = -(1_i128 << (bits - 1));
    let unsigned_max = (1_i128 << bits) - 1;
    if (signed_min..=unsigned_max).contains(&value) {
        Ok(u32::try_from(value & unsigned_max).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

const fn immediate_extension_bytes(size: Size) -> usize {
    match size {
        Size::Long => 4,
        Size::Byte | Size::Word | Size::Short | Size::Extended => 2,
    }
}

fn words_to_bytes(words: &[u16]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(words.len() * 2);
    for word in words {
        bytes.extend_from_slice(&word.to_be_bytes());
    }
    bytes
}

fn symbolic_parts(expr: &Expr) -> Option<(String, i64, Option<&str>)> {
    if let Expr::Reloc { modifier, expr, .. } = expr {
        let (name, addend) = symbol_ref(expr)?;
        Some((name, addend, Some(modifier.as_str())))
    } else {
        let (name, addend) = symbol_ref(expr)?;
        Some((name, addend, None))
    }
}

fn symbol_ref(expr: &Expr) -> Option<(String, i64)> {
    match expr {
        Expr::Symbol { name, .. } => Some((name.clone(), 0)),
        Expr::Binary {
            op: GasBinaryOp::Add,
            lhs,
            rhs,
        } => {
            if let Some(reference) = symbol_plus_const(lhs, rhs, 1) {
                Some(reference)
            } else {
                symbol_plus_const(rhs, lhs, 1)
            }
        }
        Expr::Binary {
            op: GasBinaryOp::Sub,
            lhs,
            rhs,
        } => symbol_plus_const(lhs, rhs, -1),
        _ => None,
    }
}

fn symbol_plus_const(symbol: &Expr, constant: &Expr, sign: i64) -> Option<(String, i64)> {
    let (name, base) = symbol_ref(symbol)?;
    let value = eval(constant, &|_| None)?;
    let narrowed = i64::try_from(value).ok()?;
    let addend = sign.checked_mul(narrowed)?;
    Some((name, base.checked_add(addend)?))
}

#[cfg(test)]
mod tests {
    use super::{Size, encode, encode_elf_relocs, encode_with_relocs, split_size};
    use crate::alloc_prelude::*;
    use crate::error::ErrorKind;
    use crate::parse_operands;
    use crate::reloc::{ElfRelocKind, RelocKind};

    fn hex(bytes: &[u8]) -> String {
        let mut out = String::new();
        for byte in bytes {
            out.push(nibble(byte >> 4));
            out.push(nibble(byte & 0x0f));
        }
        out
    }

    fn nibble(value: u8) -> char {
        match value {
            0..=9 => char::from(b'0' + value),
            10..=15 => char::from(b'a' + (value - 10)),
            _ => '?',
        }
    }

    fn enc(mnemonic: &str, operands: &str) -> String {
        hex(&encode(mnemonic, operands).unwrap())
    }

    fn err(mnemonic: &str, operands: &str) -> ErrorKind {
        encode(mnemonic, operands).unwrap_err().kind()
    }

    #[test]
    fn checked_in_gnu_as_fixtures_match() {
        let fixtures = include_str!("../../../../fixtures/gas/m68k/insn/core.txt");
        let mut count = 0;
        for line in fixtures.lines() {
            if matches!(line.as_bytes().first(), None | Some(b'#')) {
                continue;
            }
            let (expected, instruction) = line.split_once('\t').unwrap();
            let mut parts = instruction.splitn(2, char::is_whitespace);
            let mnemonic = parts.next().unwrap();
            let operands = parts.next().unwrap_or("").trim();
            assert_eq!(enc(mnemonic, operands), expected, "{instruction}");
            count += 1;
        }
        assert_eq!(count, 117);
    }

    #[test]
    fn oracle_verified_m68000_m68020_m68040_fpu_forms_match_byte_for_byte() {
        let cases = [
            // Addressing modes (Motorola & MIT)
            ("move.l", "(%a0), %d0", "2010"),
            ("move.l", "(%a0)+, %d0", "2018"),
            ("move.l", "-(%a0), %d0", "2020"),
            ("move.l", "16(%a0), %d0", "20280010"),
            ("move.l", "8(%a0,%d1.w), %d0", "20301008"),
            ("move.l", "8(%a0,%d1.l*4), %d0", "20301c08"),
            ("move.l", "(%a0,%a1.l*2), %d0", "20309a00"),
            ("move.l", "16(%pc), %d0", "203a0010"),
            ("move.l", "8(%pc,%d2.w*2), %d0", "203b2208"),
            ("move.l", "(%pc), %d0", "203a0000"),
            ("move.l", "%a0@+, %d0", "2018"),
            ("move.l", "%a0@-, %d0", "2020"),
            ("move.l", "%a0@(8,%d1:l:4), %d0", "20301c08"),
            ("move.l", "%pc@(16), %d0", "203a0010"),
            ("move.l", "%pc@(8,%d2:w:2), %d0", "203b2208"),
            ("move.l", "8(%a0,%d1.l*8), %d0", "20301e08"),
            ("move.l", "%fp, %sp", "2e4e"),
            // Special register moves & logical immediates
            ("move.w", "%sr, %d0", "40c0"),
            ("move.w", "%ccr, %d0", "42c0"),
            ("move.w", "%d0, %sr", "46c0"),
            ("move.w", "%d0, %ccr", "44c0"),
            ("move.l", "%usp, %a0", "4e68"),
            ("move.l", "%a0, %usp", "4e60"),
            ("ori.b", "#0x1f, %ccr", "003c001f"),
            ("ori.w", "#0x2700, %sr", "007c2700"),
            ("andi.b", "#0x1f, %ccr", "023c001f"),
            ("andi.w", "#0x2700, %sr", "027c2700"),
            ("eori.b", "#0x1f, %ccr", "0a3c001f"),
            ("eori.w", "#0x2700, %sr", "0a7c2700"),
            // MOVEM / MOVEP / PEA / EXG / EXTB / LINK.L / RTD
            ("movem.l", "%d0-%d3/%a0-%a2, -(%sp)", "48e7f0e0"),
            ("movem.l", "(%sp)+, %d0-%d3/%a0-%a2", "4cdf070f"),
            ("movem.w", "#0x00ff, (%a0)", "489000ff"),
            ("movem.w", "%d3-%d0, (%a0)", "4890000f"),
            ("movep.w", "4(%a0), %d0", "01080004"),
            ("movep.l", "(%a0), %d0", "01480000"),
            ("movep.w", "%d1, 8(%a1)", "03890008"),
            ("movep.l", "%d1, 8(%a1)", "03c90008"),
            ("pea", "12(%a6)", "486e000c"),
            ("exg", "%d0, %d1", "c141"),
            ("exg", "%a0, %a1", "c149"),
            ("exg", "%d0, %a1", "c189"),
            ("exg", "%a1, %d0", "c189"),
            ("extb.l", "%d0", "49c0"),
            ("link.l", "%a6, #-16", "480efffffff0"),
            ("rtd", "#8", "4e740008"),
        ];
        for (mnemonic, operands, expected) in cases {
            assert_eq!(enc(mnemonic, operands), expected, "{mnemonic} {operands}");
        }
    }

    #[test]
    fn oracle_verified_bit_bcd_alu_branch_shift_cache_fpu_match() {
        let cases = [
            // Bit ops
            ("btst", "%d1, %d0", "0300"),
            ("btst", "#5, %d0", "08000005"),
            ("bchg", "#3, (%a0)", "08500003"),
            ("bclr", "%d2, 4(%a1)", "05a90004"),
            ("bset", "#7, (%a2)+", "08da0007"),
            // BCD & multiprecision
            ("abcd", "%d0, %d1", "c300"),
            ("abcd", "-(%a0), -(%a1)", "c308"),
            ("sbcd", "%d0, %d1", "8300"),
            ("sbcd", "-(%a0), -(%a1)", "8308"),
            ("nbcd", "%d0", "4800"),
            ("addx.l", "%d0, %d1", "d380"),
            ("addx.w", "-(%a0), -(%a1)", "d348"),
            ("subx.b", "%d2, %d3", "9702"),
            ("negx.l", "%d0", "4080"),
            // ADDA / SUBA / CMPA / CMPM
            ("adda.l", "%d0, %a1", "d3c0"),
            ("suba.w", "#16, %a2", "94fc0010"),
            ("cmpa.l", "%a0, %a1", "b3c8"),
            ("cmpm.l", "(%a0)+, (%a1)+", "b388"),
            // MUL / DIV (68000 + 68020)
            ("mulu.w", "%d1, %d0", "c0c1"),
            ("muls.w", "%d1, %d0", "c1c1"),
            ("divu.w", "%d1, %d0", "80c1"),
            ("divs.w", "%d1, %d0", "81c1"),
            ("mulu.l", "%d1, %d0", "4c010000"),
            ("muls.l", "%d1, %d2:%d0", "4c010c02"),
            ("divu.l", "%d1, %d0", "4c410000"),
            ("divs.l", "%d1, %d2:%d0", "4c410c02"),
            ("divul.l", "%d1, %d2:%d0", "4c410002"),
            ("divsl.l", "%d1, %d2:%d0", "4c410802"),
            // CHK / TAS / CAS / MOVES / JMP
            ("chk.w", "%d1, %d0", "4181"),
            ("chk.l", "%d1, %d0", "4101"),
            ("tas", "(%a0)", "4ad0"),
            ("cas.b", "%d0, %d1, (%a0)", "0ad00040"),
            ("cas.w", "%d0, %d1, (%a0)", "0cd00040"),
            ("cas.l", "%d0, %d1, (%a0)", "0ed00040"),
            ("moves.l", "%d0, (%a0)", "0e900800"),
            ("moves.w", "(%a0), %d1", "0e501000"),
            ("jmp", "(%a0)", "4ed0"),
            // DBcc / Scc
            ("dbra", "%d0, .+4", "51c80002"),
            ("dbf", "%d0, .+4", "51c80002"),
            ("dbeq", "%d1, .+4", "57c90002"),
            ("dbt", "%d0, 4", "50c80002"),
            ("seq", "%d0", "57c0"),
            ("sne", "(%a0)", "56d0"),
            ("st", "%d0", "50c0"),
            ("sf", "%d0", "51c0"),
            // Shifts & rotates (register, single-op, memory)
            ("roxl.w", "#2, %d0", "e550"),
            ("roxr.l", "%d1, %d2", "e2b2"),
            ("lsl.w", "%d0", "e348"),
            ("asl.w", "(%a0)", "e1d0"),
            ("lsr.w", "(%a0)", "e2d0"),
            ("rol.w", "(%a0)", "e7d0"),
            ("ror.w", "(%a0)", "e6d0"),
            ("roxl.w", "(%a0)", "e5d0"),
            ("roxr.w", "(%a0)", "e4d0"),
            // Sized branches (.s, .w, .l)
            ("bra.s", ".+6", "6004"),
            ("bra.w", ".+6", "60000004"),
            ("bra.l", ".+6", "60ff00000004"),
            ("beq.s", ".+6", "6704"),
            ("beq.l", ".+6", "67ff00000004"),
            ("bsr.s", ".+6", "6104"),
            ("bsr.l", ".+6", "61ff00000004"),
            // 68040 cache & 68881 FPU
            ("cinva", "bc", "f4d8"),
            ("cinvl", "dc, (%a0)", "f448"),
            ("cinvp", "ic, (%a1)", "f491"),
            ("cpushl", "nc, (%a2)", "f42a"),
            ("cpushp", "dc, (%a3)", "f473"),
            ("cpusha", "ic", "f4b8"),
            ("fnop", "", "f2800000"),
            ("fmove.x", "%fp0, %fp1", "f2000080"),
            ("fadd.x", "%fp2, %fp3", "f20009a2"),
            ("fsub.x", "%fp0, %fp1", "f20000a8"),
            ("fmul.x", "%fp0, %fp1", "f20000a3"),
            ("fdiv.x", "%fp0, %fp1", "f20000a0"),
            ("fcmp.x", "%fp0, %fp1", "f20000b8"),
            ("fabs.x", "%fp0, %fp1", "f2000098"),
            ("fneg.x", "%fp0, %fp1", "f200009a"),
            ("fsqrt.x", "%fp0, %fp1", "f2000084"),
            ("ftst.x", "%fp2", "f200083a"),
        ];
        for (mnemonic, operands, expected) in cases {
            assert_eq!(enc(mnemonic, operands), expected, "{mnemonic} {operands}");
        }
    }

    #[test]
    fn full_elf_relocations_match_m68k_elf_as() {
        let br_s = encode_elf_relocs("bra.s", "sym").unwrap();
        assert_eq!(hex(&br_s.bytes), "6000");
        assert_eq!(br_s.relocations.first().unwrap().kind, ElfRelocKind::Pc8);
        assert_eq!(br_s.relocations.first().unwrap().offset, 1);
        assert_eq!(br_s.relocations.first().unwrap().addend, -1);

        let br_l = encode_elf_relocs("bra.l", "sym").unwrap();
        assert_eq!(hex(&br_l.bytes), "60ff00000000");
        assert_eq!(br_l.relocations.first().unwrap().kind, ElfRelocKind::Pc32);
        assert_eq!(br_l.relocations.first().unwrap().offset, 2);

        let plt32 = encode_elf_relocs("bsr.l", "sym@PLTPC").unwrap();
        assert_eq!(hex(&plt32.bytes), "61ff00000000");
        assert_eq!(plt32.relocations.first().unwrap().kind, ElfRelocKind::Plt32);

        let plt16 = encode_elf_relocs("bsr.w", "sym@PLTPC").unwrap();
        assert_eq!(plt16.relocations.first().unwrap().kind, ElfRelocKind::Plt16);

        let plt8 = encode_elf_relocs("bsr.s", "sym@PLTPC").unwrap();
        assert_eq!(plt8.relocations.first().unwrap().kind, ElfRelocKind::Plt8);

        let gotpc = encode_elf_relocs("move.l", "sym@GOTPC(%pc), %d0").unwrap();
        assert_eq!(hex(&gotpc.bytes), "203b017000000000");
        assert_eq!(gotpc.relocations.first().unwrap().kind, ElfRelocKind::Got32);
        assert_eq!(gotpc.relocations.first().unwrap().offset, 4);
        assert_eq!(gotpc.relocations.first().unwrap().addend, 2);

        let pltpc_ea = encode_elf_relocs("move.l", "sym@PLTPC(%pc), %d0").unwrap();
        assert_eq!(
            pltpc_ea.relocations.first().unwrap().kind,
            ElfRelocKind::Plt32
        );

        let pc16_ea = encode_elf_relocs("move.l", "sym(%pc), %d0").unwrap();
        assert_eq!(hex(&pc16_ea.bytes), "203a0000");
        assert_eq!(
            pc16_ea.relocations.first().unwrap().kind,
            ElfRelocKind::Pc16
        );

        let got = encode_elf_relocs("move.l", "sym@GOT(%a5), %d0").unwrap();
        assert_eq!(hex(&got.bytes), "2035017000000000");
        assert_eq!(got.relocations.first().unwrap().kind, ElfRelocKind::Got32O);
        assert_eq!(got.relocations.first().unwrap().offset, 4);

        let plt_off = encode_elf_relocs("move.l", "sym@PLT(%a5), %d0").unwrap();
        assert_eq!(
            plt_off.relocations.first().unwrap().kind,
            ElfRelocKind::Plt32O
        );

        let imm16 = encode_elf_relocs("move.w", "#sym, %d0").unwrap();
        assert_eq!(hex(&imm16.bytes), "303c0000");
        assert_eq!(imm16.relocations.first().unwrap().kind, ElfRelocKind::Abs16);
        assert_eq!(imm16.relocations.first().unwrap().offset, 2);

        let imm8 = encode_elf_relocs("move.b", "#sym, %d0").unwrap();
        assert_eq!(hex(&imm8.bytes), "103c0000");
        assert_eq!(imm8.relocations.first().unwrap().kind, ElfRelocKind::Abs8);
        assert_eq!(imm8.relocations.first().unwrap().offset, 3);

        let got_imm_w = encode_elf_relocs("move.w", "#sym@GOT, %d0").unwrap();
        assert_eq!(
            got_imm_w.relocations.first().unwrap().kind,
            ElfRelocKind::Got16O
        );
        let got_imm_b = encode_elf_relocs("move.b", "#sym@GOT, %d0").unwrap();
        assert_eq!(
            got_imm_b.relocations.first().unwrap().kind,
            ElfRelocKind::Got8O
        );

        let db = encode_elf_relocs("dbf", "%d0, loop").unwrap();
        assert_eq!(hex(&db.bytes), "51c80000");
        assert_eq!(db.relocations.first().unwrap().kind, ElfRelocKind::Pc16);

        let movep_sym = encode_elf_relocs("movep.w", "off(%a0), %d0").unwrap();
        assert_eq!(
            movep_sym.relocations.first().unwrap().kind,
            ElfRelocKind::Abs16
        );
    }

    #[test]
    fn relocations_are_reported() {
        let branch = encode_with_relocs("bra", "ext+4").unwrap();
        assert_eq!(hex(&branch.bytes), "60000000");
        assert_eq!(branch.relocations.len(), 1);
        let reloc = branch.relocations.first().unwrap();
        assert_eq!(reloc.offset, 2);
        assert_eq!(reloc.kind, RelocKind::Pc16);
        assert_eq!(reloc.symbol, "ext");
        assert_eq!(reloc.addend, 4);
        assert_eq!(
            encode_with_relocs("bra", "4+ext")
                .unwrap()
                .relocations
                .first()
                .unwrap()
                .addend,
            4
        );

        let abs = encode_with_relocs("jsr", "ext-2").unwrap();
        assert_eq!(hex(&abs.bytes), "4eb900000000");
        assert_eq!(abs.relocations.first().unwrap().kind, RelocKind::Abs32);
        assert_eq!(abs.relocations.first().unwrap().addend, -2);
        assert_eq!(encode_with_relocs("nop", "").unwrap().relocations, []);
    }

    #[test]
    fn location_counter_branches_use_the_m68k_extension_word_pc() {
        for (target, expected) in [
            (".", "6000fffe"),
            (".+4", "60000002"),
            ("4+.", "60000002"),
            (".-2", "6000fffc"),
        ] {
            let encoded = encode_with_relocs("bra", target).unwrap();
            assert_eq!(hex(&encoded.bytes), expected, "bra {target}");
            assert_eq!(encoded.relocations, [], "bra {target}");
        }
        assert_eq!(err("bra", "1-."), ErrorKind::UnsupportedForm);
        assert_eq!(err("bra", ".+."), ErrorKind::UnsupportedForm);
    }

    #[test]
    fn encoding_errors_are_classified() {
        assert_eq!(err("bogus", ""), ErrorKind::UnknownMnemonic);
        assert_eq!(err("nop", "%d0"), ErrorKind::UnknownMnemonic);
        assert_eq!(err("trap", "#16"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("moveq", "#128,%d0"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("movea.b", "%d0,%a0"), ErrorKind::InvalidSize);
        assert_eq!(err("swap", "%a0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("addq.w", "#0,%d0"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("addq.b", "#1,%a0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("lsl.w", "#9,%d0"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("add.l", "%d0,%a0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("lea", "%d0,%a0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("jsr", "%d0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("bra", "%d0"), ErrorKind::InvalidOperand);
        assert_eq!(err("bra.s", ".+2"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("bra.s", "sym@GOT"), ErrorKind::UnsupportedForm);
        assert_eq!(
            err("move.l", "#0x100000000,%d0"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(err("move.l", "%d0,#1"), ErrorKind::UnsupportedForm);
        assert_eq!(err("cmp.l", "%d0,%a0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("eor.l", "%d0,%a0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("ori.l", "#1,%a0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("ori.l", "1,%d0"), ErrorKind::InvalidOperand);
        assert_eq!(err("ori.w", "#1,%ccr"), ErrorKind::InvalidSize);
        assert_eq!(err("ori.b", "#1,%sr"), ErrorKind::InvalidSize);
        assert_eq!(err("ori.w", "#1,%usp"), ErrorKind::UnsupportedForm);
        assert_eq!(err("link", "%d0,#0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("link.b", "%a6,#0"), ErrorKind::InvalidSize);
        assert_eq!(err("extb.w", "%d0"), ErrorKind::InvalidSize);
        assert_eq!(err("exg", "#1,%d0"), ErrorKind::InvalidOperand);
        assert_eq!(err("exg", "%d0,#1"), ErrorKind::InvalidOperand);
        assert_eq!(err("exg", "%d0,%sr"), ErrorKind::UnsupportedForm);
        assert_eq!(err("stop", "%d0"), ErrorKind::InvalidOperand);
        assert_eq!(err("bra", "#1"), ErrorKind::InvalidOperand);
    }

    #[test]
    fn extended_instruction_errors_and_edges_are_covered() {
        assert_eq!(err("move.b", "%sr,%d0"), ErrorKind::InvalidSize);
        assert_eq!(err("move.w", "%sr,%a0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("move.w", "%usp,%a0"), ErrorKind::InvalidSize);
        assert_eq!(err("move.w", "%pc,%d0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("move.b", "%d0,%sr"), ErrorKind::InvalidSize);
        assert_eq!(err("move.w", "%a0,%sr"), ErrorKind::UnsupportedForm);
        assert_eq!(err("move.w", "%a0,%usp"), ErrorKind::InvalidSize);
        assert_eq!(err("move.w", "%d0,%pc"), ErrorKind::UnsupportedForm);
        assert_eq!(err("movem.b", "%d0,(%a0)"), ErrorKind::InvalidSize);
        assert_eq!(err("movem.l", "%d0"), ErrorKind::OperandCount);
        assert_eq!(err("movem.l", "%d0,(%a0)+"), ErrorKind::UnsupportedForm);
        assert_eq!(err("movem.l", "-(%a0),%d0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("movem.l", "(%a0),(%a1)"), ErrorKind::InvalidOperand);
        assert_eq!(err("movep.b", "4(%a0),%d0"), ErrorKind::InvalidSize);
        assert_eq!(err("movep.w", "%d0,%d1"), ErrorKind::UnsupportedForm);
        assert_eq!(err("movep.w", "(%a0)+,%d0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("moves.w", "%d0,%d1"), ErrorKind::UnsupportedForm);
        assert_eq!(err("moves.w", "(%a0),(%a1)"), ErrorKind::UnsupportedForm);
        assert_eq!(err("cas.s", "%d0,%d1,(%a0)"), ErrorKind::InvalidSize);
        assert_eq!(err("cas.w", "%d0,%d1,%d2"), ErrorKind::UnsupportedForm);
        assert_eq!(err("cinva", "dc,(%a0)"), ErrorKind::OperandCount);
        assert_eq!(err("cinva", "zz"), ErrorKind::InvalidOperand);
        assert_eq!(err("cinvl", "dc,%a0"), ErrorKind::InvalidOperand);
        assert_eq!(err("cinvl", "dc,(%a0)+"), ErrorKind::UnsupportedForm);
        assert_eq!(err("chk.b", "%d1,%d0"), ErrorKind::InvalidSize);
        assert_eq!(err("chk.w", "%a0,%d0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("dbf", "%d0,%d1"), ErrorKind::InvalidOperand);
        assert_eq!(err("dbf", "%d0,sym@PLT"), ErrorKind::UnsupportedForm);
        assert_eq!(err("seq", "%a0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("fadd.w", "%fp0,%fp1"), ErrorKind::InvalidSize);
        assert_eq!(err("adda.b", "%d0,%a0"), ErrorKind::InvalidSize);
        assert_eq!(err("cmpm.w", "%d0,%d1"), ErrorKind::UnsupportedForm);
        assert_eq!(err("cmpm.w", "(%a0),(%a1)"), ErrorKind::UnsupportedForm);
        assert_eq!(err("addx.w", "%d0,%a0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("abcd", "%d0,%a0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("mulu.b", "%d0,%d1"), ErrorKind::InvalidSize);
        assert_eq!(err("mulu.w", "%a0,%d0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("mulu.l", "%d0"), ErrorKind::OperandCount);
        assert_eq!(err("mulu.l", "%a0,%d0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("mulu.l", "%d0,%a0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("mulu.l", "%d0,%a0:%d1"), ErrorKind::UnsupportedForm);
        assert_eq!(err("btst", "%d0,%a0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("bset", "%d0,%a0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("btst", "#1,#2"), ErrorKind::UnsupportedForm);
        assert_eq!(err("bset", "#1,%a0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("btst", "(%a0),%d0"), ErrorKind::InvalidOperand);
        assert_eq!(err("asl.b", "(%a0)"), ErrorKind::InvalidSize);
        assert_eq!(err("asl.w", "%a0"), ErrorKind::UnsupportedForm);
        assert_eq!(
            err("move.l", "sym@BAD(%a5),%d0"),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            err("move.l", "sym@BAD(%pc),%d0"),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            err("move.l", "sym(%a0,%d0.w),%d0"),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(err("move.l", "sym@BAD,%d0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("move.l", "#sym@BAD,%d0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("move.l", "%fp0,%d0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("sra", "%d0"), ErrorKind::UnknownMnemonic);
    }

    #[test]
    fn internal_encoder_error_helpers_are_covered() {
        assert_eq!(err("move.s", "%d0,%d1"), ErrorKind::InvalidSize);
        assert_eq!(err("add.s", "%d0,%d1"), ErrorKind::InvalidSize);
        assert_eq!(err("movem.l", "%sr,(%a0)"), ErrorKind::InvalidOperand);
        assert_eq!(
            super::encode_cache_op("bad", "dc").unwrap_err().kind(),
            ErrorKind::UnknownMnemonic
        );
        assert_eq!(
            super::encode_branch(
                "bra",
                Some(Size::Extended),
                &parse_operands("4").unwrap(),
                &mut Vec::new()
            )
            .unwrap_err()
            .kind(),
            ErrorKind::InvalidSize
        );
        assert_eq!(
            super::encode_immediate_binary(
                "bad",
                Size::Word,
                &stratum_gas_expr::Expr::Integer(1),
                &parse_operands("#1,%d0").unwrap(),
                &mut Vec::new()
            )
            .unwrap_err()
            .kind(),
            ErrorKind::UnknownMnemonic
        );
        let pair = parse_operands("%d0,%d1").unwrap();
        assert_eq!(
            super::encode_two_way_binary(
                "bad",
                Size::Word,
                pair.first().unwrap(),
                pair.get(1).unwrap(),
                &mut Vec::new()
            )
            .unwrap_err()
            .kind(),
            ErrorKind::UnknownMnemonic
        );
    }

    #[test]
    fn coverage_edge_cases_and_size_helpers_are_covered() {
        assert_eq!(enc("move.l", "#1,%d0"), "7001");
        assert_eq!(enc("bra", "4"), "60000002");
        assert_eq!(enc("jsr", "ext:l"), "4eb900000000");
        assert_eq!(encode_with_relocs("bra", "4").unwrap().relocations, []);
        assert_eq!(
            encode_with_relocs("move.l", "4,%d0").unwrap().relocations,
            []
        );
        assert_eq!(err("addq.w", "#1,#2"), ErrorKind::UnsupportedForm);
        assert_eq!(err("clr.l", "%a0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("trap", ""), ErrorKind::OperandCount);
        assert_eq!(
            split_size("move.x").unwrap_err().kind(),
            ErrorKind::InvalidSize
        );
        assert_eq!(split_size("move").unwrap(), ("move", None));
        assert_eq!(split_size("move.b").unwrap(), ("move", Some(Size::Byte)));
        assert_eq!(split_size("move.w").unwrap(), ("move", Some(Size::Word)));
        assert_eq!(split_size("move.l").unwrap(), ("move", Some(Size::Long)));
        assert_eq!(split_size("bra.s").unwrap(), ("bra", Some(Size::Short)));
        assert_eq!(
            split_size("fadd.x").unwrap(),
            ("fadd", Some(Size::Extended))
        );
        assert_eq!(
            super::encode_ext(Some(Size::Byte), &parse_operands("%d0").unwrap())
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidSize
        );
        assert_eq!(
            super::shift_kind("bad").unwrap_err().kind(),
            ErrorKind::UnknownMnemonic
        );
        assert_eq!(
            super::quick_count(9).unwrap_err().kind(),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(
            super::unsigned_bits(-1, 4).unwrap_err().kind(),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(
            super::masked_bits(0x1_0000_0000, 32).unwrap_err().kind(),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(super::branch_condition("bhi"), Some(0x62));
        assert_eq!(super::branch_condition("bls"), Some(0x63));
        assert_eq!(super::branch_condition("bcc"), Some(0x64));
        assert_eq!(super::branch_condition("blo"), Some(0x65));
        assert_eq!(super::branch_condition("bvc"), Some(0x68));
        assert_eq!(super::branch_condition("bvs"), Some(0x69));
        assert_eq!(super::branch_condition("bpl"), Some(0x6a));
        assert_eq!(super::branch_condition("bmi"), Some(0x6b));
        assert_eq!(super::branch_condition("bge"), Some(0x6c));
        assert_eq!(super::branch_condition("blt"), Some(0x6d));
        assert_eq!(super::branch_condition("bad"), None);
        assert_eq!(super::condition_code("hi"), Some(2));
        assert_eq!(super::condition_code("ls"), Some(3));
        assert_eq!(super::condition_code("cc"), Some(4));
        assert_eq!(super::condition_code("cs"), Some(5));
        assert_eq!(super::condition_code("vc"), Some(8));
        assert_eq!(super::condition_code("vs"), Some(9));
        assert_eq!(super::condition_code("pl"), Some(10));
        assert_eq!(super::condition_code("mi"), Some(11));
        assert_eq!(super::condition_code("ge"), Some(12));
        assert_eq!(super::condition_code("lt"), Some(13));
        assert_eq!(super::condition_code("gt"), Some(14));
        assert_eq!(super::condition_code("le"), Some(15));
        assert_eq!(nibble(16), '?');
    }

    #[test]
    fn remaining_m68k_encoder_branches_are_covered() {
        assert_eq!(err("nop.w", ""), ErrorKind::UnknownMnemonic);
        assert_eq!(enc("move.l", "#1, %a0"), "207c00000001");
        assert_eq!(enc("movem.l", "(%a0), %d0-%d1"), "4cd00003");
        assert_eq!(enc("movem.l", "%a0@+, %d0-%d1"), "4cd80003");
        assert_eq!(enc("movem.l", "%d0-%d1, 0x100"), "48f800030100");
        assert_eq!(
            err("movem.l", "%d0-%d1, 4(%pc)"),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(err("movep.w", "4(%a0), %a1"), ErrorKind::UnsupportedForm);
        assert_eq!(err("movep.w", "%a1, 4(%a0)"), ErrorKind::UnsupportedForm);
        assert_eq!(err("cinvl", "dc"), ErrorKind::OperandCount);
        assert_eq!(err("bra.s", ".+1"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(enc("addq.l", "#1, %a0"), "5288");
        assert_eq!(enc("tst.l", "%a0"), "4a88");
        assert_eq!(enc("cmpi.w", "#1, 4(%pc)"), "0c7a00010004");
        assert_eq!(err("cmpm.w", "(%a0)+, (%a1)"), ErrorKind::UnsupportedForm);
        assert_eq!(err("addx.w", "%a0, %d0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("addx.w", "(%a0), -(%a1)"), ErrorKind::UnsupportedForm);
        assert_eq!(err("addx.w", "-(%a0), (%a1)"), ErrorKind::UnsupportedForm);
        assert_eq!(err("abcd", "%a0, %d0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("abcd", "(%a0), -(%a1)"), ErrorKind::UnsupportedForm);
        assert_eq!(err("abcd", "-(%a0), (%a1)"), ErrorKind::UnsupportedForm);
        assert_eq!(err("mulu.l", "%d0, %d1:%a0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("btst", "%a0, %d0"), ErrorKind::InvalidOperand);
        assert_eq!(err("btst", "#1, %a0"), ErrorKind::UnsupportedForm);
        assert_eq!(enc("asl.w", "0x100"), "e1f80100");
        assert_eq!(err("asl.w", "4(%pc)"), ErrorKind::UnsupportedForm);
    }
}
