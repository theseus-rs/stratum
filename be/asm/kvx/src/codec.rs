//! KVX instruction encoder, decoder, IMMX extension helpers, and register parsers.

use crate::tables::{
    EU_ALU, EU_LSU, EU_MAU, KVX_FORMS, KvxField, KvxForm, KvxOperandKind, KvxSyntaxKind,
    PARALLEL_BIT, Revision, fp_rounding_name, parse_fp_rounding, parse_sfr as table_parse_sfr,
    sfr_name,
};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, Error, Expr, Instruction, InstructionEncoding, MemoryOperand, Operand, Register,
    Result,
};

/// Encodes an IMMX 27-bit immediate-extension syllable.
///
/// `eu_tag` carries the execution-unit selector in bits `[30:27]` (`0` = ALU, `2` = MAU,
/// `3` = LSU), `imm27` occupies bits `[26:0]`, and `parallel` sets bit `31` when another
/// syllable follows in the bundle.
#[must_use]
pub const fn immx(eu_tag: u8, imm27: u32, parallel: bool) -> u32 {
    let par = if parallel { PARALLEL_BIT } else { 0 };
    par | (((eu_tag as u32) & 0x0f) << 27) | (imm27 & 0x07ff_ffff)
}

/// Serializes 32-bit KVX syllables to little-endian bytes.
#[must_use]
pub fn emit_words(words: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(words.len() * 4);
    for &word in words {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out
}

/// Normalizes an `i128` immediate into 64-bit signed bits, accepting both signed `i64` and
/// unsigned `u64` constants.
fn normalize_64(imm: i128) -> Result<i64> {
    if let Ok(signed) = i64::try_from(imm) {
        Ok(signed)
    } else if let Ok(unsigned) = u64::try_from(imm) {
        Ok(unsigned.cast_signed())
    } else {
        Err(Error::ValueOutOfRange("64-bit immediate"))
    }
}

/// Normalizes an `i128` immediate into 32-bit wrapped bits (`-0x8000_0000..=0xffff_ffff`).
fn normalize_wrapped_32(imm: i128) -> Result<u32> {
    if let Ok(unsigned) = u32::try_from(imm) {
        Ok(unsigned)
    } else if let Ok(signed) = i32::try_from(imm) {
        Ok(signed.cast_unsigned())
    } else {
        Err(Error::ValueOutOfRange("32-bit immediate"))
    }
}

const fn fits_signed(val: i64, bits: u8) -> bool {
    let shift = 64 - bits;
    (val << shift) >> shift == val
}

/// Encodes a 10-bit immediate ALU instruction with optional 37-bit or 64-bit `IMMX` extensions.
///
/// `base_word` must have bits `[15:6]` clear (the `imm10` field) and bit `31` clear.
///
/// # Errors
///
/// Returns [`Error::ValueOutOfRange`] if `imm` exceeds 64 bits.
pub fn encode_imm_alu(base_word: u32, imm: i128) -> Result<Vec<u32>> {
    encode_imm_with_tag(base_word, imm, EU_ALU)
}

/// Encodes a 10-bit displacement LSU instruction with optional 37-bit or 64-bit `IMMX` extensions.
///
/// `base_word` must have bits `[15:6]` clear (the `disp10` field) and bit `31` clear.
///
/// # Errors
///
/// Returns [`Error::ValueOutOfRange`] if `disp` exceeds 64 bits.
pub fn encode_imm_lsu(base_word: u32, disp: i128) -> Result<Vec<u32>> {
    encode_imm_with_tag(base_word, disp, EU_LSU)
}

/// Encodes a 10-bit immediate MAU instruction with optional 37-bit or 64-bit `IMMX` extensions.
///
/// `base_word` must have bits `[15:6]` clear (the `imm10` field) and bit `31` clear.
///
/// # Errors
///
/// Returns [`Error::ValueOutOfRange`] if `imm` exceeds 64 bits.
pub fn encode_imm_mau(base_word: u32, imm: i128) -> Result<Vec<u32>> {
    encode_imm_with_tag(base_word, imm, EU_MAU)
}

fn encode_imm_with_tag(base_word: u32, imm: i128, eu_tag: u8) -> Result<Vec<u32>> {
    let val = normalize_64(imm)?;
    let bits = val.cast_unsigned();
    let lo10 = u32::try_from(bits & 0x3ff).unwrap_or(0);
    if fits_signed(val, 10) {
        return Ok(vec![(base_word & !PARALLEL_BIT) | (lo10 << 6)]);
    }
    let ext0 = u32::try_from((bits >> 10) & 0x07ff_ffff).unwrap_or(0);
    if fits_signed(val, 37) {
        return Ok(vec![
            base_word | PARALLEL_BIT | (lo10 << 6),
            immx(eu_tag, ext0, false),
        ]);
    }
    let ext1 = u32::try_from((bits >> 37) & 0x07ff_ffff).unwrap_or(0);
    Ok(vec![
        base_word | PARALLEL_BIT | (lo10 << 6),
        immx(eu_tag, ext0, true),
        immx(eu_tag, ext1, false),
    ])
}

/// Encodes a 32-bit wrapped immediate using 5 low bits `[10:6]` on `base_word` plus one
/// 27-bit `IMMX` syllable (`compw.<cond>` immediate and `kv3-v2` `muld`/`maddd` immediate).
fn encode_wrapped32_with_tag(base_word: u32, imm: i128, eu_tag: u8) -> Result<Vec<u32>> {
    let bits = normalize_wrapped_32(imm)?;
    let lo5 = bits & 0x1f;
    let hi27 = (bits >> 5) & 0x07ff_ffff;
    Ok(vec![
        (base_word & !(0x3f << 6)) | PARALLEL_BIT | (lo5 << 6),
        immx(eu_tag, hi27, false),
    ])
}

/// Encodes `make <rd> = <imm>` as 1 syllable (16-bit signed), 2 syllables (43-bit signed), or
/// 3 syllables (full 64-bit).
///
/// # Errors
///
/// Returns [`Error::ValueOutOfRange`] if `rd >= 64` or `imm` exceeds 64 bits.
pub fn encode_make(rd: u8, imm: i128) -> Result<Vec<u32>> {
    if rd >= 64 {
        return Err(Error::ValueOutOfRange("register index"));
    }
    let val = normalize_64(imm)?;
    let bits = val.cast_unsigned();
    let rd_bits = u32::from(rd) << 18;
    let base = 0x6000_0000 | rd_bits;
    if fits_signed(val, 16) {
        let lo16 = u32::try_from(bits & 0xffff).unwrap_or(0);
        return Ok(vec![base | lo16]);
    }
    let lo10 = u32::try_from(bits & 0x3ff).unwrap_or(0);
    let ext0 = u32::try_from((bits >> 10) & 0x07ff_ffff).unwrap_or(0);
    if fits_signed(val, 43) {
        let top6 = u32::try_from((bits >> 37) & 0x3f).unwrap_or(0);
        return Ok(vec![
            base | PARALLEL_BIT | (lo10 << 6) | top6,
            immx(EU_ALU, ext0, false),
        ]);
    }
    let ext1 = u32::try_from((bits >> 37) & 0x07ff_ffff).unwrap_or(0);
    Ok(vec![
        base | PARALLEL_BIT | (lo10 << 6),
        immx(EU_ALU, ext0, true),
        immx(EU_ALU, ext1, false),
    ])
}

/// Encodes a byte displacement into a signed word-scaled field of `bits` width.
///
/// # Errors
///
/// Returns [`Error::ValueOutOfRange`] if `disp` is not 4-byte aligned or exceeds the signed
/// `bits`-wide word range.
pub fn encode_word_disp(disp: i64, bits: u8) -> Result<u32> {
    if bits == 0 || bits > 32 {
        return Err(Error::Malformed("word displacement field width"));
    }
    if disp % 4 != 0 {
        return Err(Error::ValueOutOfRange("unaligned branch displacement"));
    }
    let words = disp / 4;
    if !fits_signed(words, bits) {
        return Err(Error::ValueOutOfRange("branch displacement"));
    }
    let mask = if bits == 32 {
        u64::from(u32::MAX)
    } else {
        (1_u64 << bits) - 1
    };
    Ok(u32::try_from(words.cast_unsigned() & mask).unwrap_or(0))
}

/// Parses a KVX 64-bit GPR name (`$r0`..`$r63`, `$sp`, `$tp`, `$fp`).
#[must_use]
pub fn parse_gpr(name: &str) -> Option<u8> {
    match name {
        "$sp" => Some(12),
        "$tp" => Some(13),
        "$fp" => Some(14),
        _ => {
            let suffix = name.strip_prefix("$r")?;
            if suffix.is_empty() || !suffix.as_bytes().iter().all(u8::is_ascii_digit) {
                return None;
            }
            let reg = suffix.parse::<u16>().ok()?;
            if reg < 64 {
                u8::try_from(reg).ok()
            } else {
                None
            }
        }
    }
}

/// Parses a KVX 128-bit even/odd GPR pair (`$r{2k}r{2k+1}` for `k in 0..32`).
#[must_use]
pub fn parse_gpr_pair(name: &str) -> Option<u8> {
    let rest = name.strip_prefix("$r")?;
    let (first_str, second_str) = rest.split_once('r')?;
    if first_str.is_empty()
        || second_str.is_empty()
        || !first_str.as_bytes().iter().all(u8::is_ascii_digit)
        || !second_str.as_bytes().iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let first = first_str.parse::<u16>().ok()?;
    let second = second_str.parse::<u16>().ok()?;
    if first < 64 && first.is_multiple_of(2) && second == first + 1 {
        u8::try_from(first).ok()
    } else {
        None
    }
}

/// Parses a KVX 256-bit aligned GPR quad (`$r{4k}r{4k+1}r{4k+2}r{4k+3}` for `k in 0..16`).
#[must_use]
pub fn parse_gpr_quad(name: &str) -> Option<u8> {
    let rest = name.strip_prefix("$r")?;
    let mut parts = rest.split('r');
    let p0 = parts.next()?;
    let p1 = parts.next()?;
    let p2 = parts.next()?;
    let p3 = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    for part in [p0, p1, p2, p3] {
        if part.is_empty() || !part.as_bytes().iter().all(u8::is_ascii_digit) {
            return None;
        }
    }
    let r0 = p0.parse::<u16>().ok()?;
    let r1 = p1.parse::<u16>().ok()?;
    let r2 = p2.parse::<u16>().ok()?;
    let r3 = p3.parse::<u16>().ok()?;
    if r0 < 64 && r0.is_multiple_of(4) && r1 == r0 + 1 && r2 == r0 + 2 && r3 == r0 + 3 {
        u8::try_from(r0).ok()
    } else {
        None
    }
}

/// Parses a KVX Special Function Register (SFR) name (`$pc`, `$ps`, `$ra`, `$spc`, ...).
#[must_use]
pub fn parse_sfr(name: &str) -> Option<u8> {
    table_parse_sfr(name)
}

/// Resolves a neutral [`Register`] operand to its architectural register index.
///
/// # Errors
///
/// Returns an error if the register name, class, or index is invalid or mismatched.
pub fn parse_register_operand(
    module: &AsmModule,
    reg: &Register,
    expected_class: Option<&str>,
) -> Result<u8> {
    let name = module.resolve(reg.name)?;
    if let Some(expected) = expected_class
        && let Some(actual) = reg.class
        && module.resolve(actual)? != expected
    {
        return Err(Error::Unsupported("KVX register class mismatch"));
    }
    let parsed = match expected_class {
        Some("gpr") => parse_gpr(name),
        Some("gpr_pair") => parse_gpr_pair(name),
        Some("gpr_quad") => parse_gpr_quad(name),
        Some("sfr") => parse_sfr(name),
        Some(_) => return Err(Error::Unsupported("unknown KVX register class")),
        None => parse_gpr(name)
            .or_else(|| parse_gpr_pair(name))
            .or_else(|| parse_gpr_quad(name))
            .or_else(|| parse_sfr(name)),
    }
    .ok_or(Error::Unsupported("invalid KVX register"))?;
    if let Some(index) = reg.index
        && u16::from(parsed) != index
    {
        return Err(Error::Malformed("KVX register name/index mismatch"));
    }
    Ok(parsed)
}

fn eval_expr_i128(expr: &Expr) -> Result<i128> {
    match expr {
        Expr::Integer(val) => Ok(*val),
        _ => Err(Error::Unsupported("KVX symbolic expression operand")),
    }
}

fn eval_operand_imm(operand: &Operand) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => eval_expr_i128(expr),
        _ => Err(Error::Unsupported("expected KVX immediate operand")),
    }
}

fn eval_operand_reg(module: &AsmModule, operand: &Operand, class: &str) -> Result<u8> {
    match operand {
        Operand::Register(reg) => parse_register_operand(module, reg, Some(class)),
        _ => Err(Error::Unsupported("expected KVX register operand")),
    }
}

fn insert_field(word: &mut u32, field: KvxField, raw: u32) {
    let m1 = u32::MAX >> (32 - field.width);
    *word |= (raw & m1) << field.lsb;
    if field.width2 > 0 {
        let m2 = u32::MAX >> (32 - field.width2);
        *word |= ((raw >> field.width) & m2) << field.lsb2;
    }
}

fn extract_field(word: u32, field: KvxField) -> u32 {
    let m1 = u32::MAX >> (32 - field.width);
    let mut raw = (word >> field.lsb) & m1;
    if field.width2 > 0 {
        let m2 = u32::MAX >> (32 - field.width2);
        raw |= ((word >> field.lsb2) & m2) << field.width;
    }
    raw
}

fn sign_extend_u32(raw: u32, bits: u8) -> i128 {
    let shift = 32 - bits;
    i128::from((raw << shift).cast_signed() >> shift)
}

fn encode_raw_transport(mnemonic: &str, operands: &[Operand]) -> Result<Option<Vec<u8>>> {
    if mnemonic.eq_ignore_ascii_case("insn")
        || mnemonic.eq_ignore_ascii_case("insn32")
        || mnemonic.eq_ignore_ascii_case(".word")
        || mnemonic.eq_ignore_ascii_case(".inst")
    {
        let [operand] = operands else {
            return Err(Error::Malformed("KVX 32-bit raw operand count"));
        };
        let value = eval_operand_imm(operand)?;
        let word = normalize_wrapped_32(value)?;
        return Ok(Some(word.to_le_bytes().to_vec()));
    }
    if mnemonic.eq_ignore_ascii_case("insn8") || mnemonic.eq_ignore_ascii_case(".byte") {
        let [operand] = operands else {
            return Err(Error::Malformed("KVX 8-bit raw operand count"));
        };
        let value = eval_operand_imm(operand)?;
        let byte = if let Ok(unsigned) = u8::try_from(value) {
            unsigned
        } else if let Ok(signed) = i8::try_from(value) {
            signed.cast_unsigned()
        } else {
            return Err(Error::ValueOutOfRange("8-bit raw value"));
        };
        return Ok(Some(vec![byte]));
    }
    Ok(None)
}

#[derive(Clone, Copy)]
enum RegKind {
    Gpr,
    GprPair,
    GprQuad,
    Sfr,
}

impl RegKind {
    const fn class_name(self) -> &'static str {
        match self {
            Self::Gpr => "gpr",
            Self::GprPair => "gpr_pair",
            Self::GprQuad => "gpr_quad",
            Self::Sfr => "sfr",
        }
    }

    fn encode_raw(self, val: u8) -> u32 {
        match self {
            Self::Gpr | Self::Sfr => u32::from(val),
            Self::GprPair => u32::from(val >> 1),
            Self::GprQuad => u32::from(val >> 2),
        }
    }

    fn decode_index(self, raw: u32) -> u8 {
        let scaled = match self {
            Self::Gpr | Self::Sfr => raw & 0xff,
            Self::GprPair => (raw & 0x1f) << 1,
            Self::GprQuad => (raw & 0x0f) << 2,
        };
        u8::try_from(scaled).unwrap_or(0)
    }

    fn format_name(self, index: u8) -> String {
        match self {
            Self::Gpr => format!("$r{index}"),
            Self::GprPair => format!("$r{index}r{}", index + 1),
            Self::GprQuad => format!("$r{index}r{}r{}r{}", index + 1, index + 2, index + 3),
            Self::Sfr => match sfr_name(index) {
                Some(name) => name.to_string(),
                None => format!("$s{index}"),
            },
        }
    }
}

const fn mem_reg_kind(kind: KvxOperandKind) -> RegKind {
    match kind {
        KvxOperandKind::GprPair => RegKind::GprPair,
        KvxOperandKind::GprQuad => RegKind::GprQuad,
        _ => RegKind::Gpr,
    }
}

#[derive(Clone, Copy)]
enum ScalarKind {
    Imm6,
    Imm12,
    Imm27,
    BitIndex,
    Branch17,
    Branch27,
}

fn encode_scalar_imm(val: i128, kind: ScalarKind) -> Result<u32> {
    match kind {
        ScalarKind::Imm6 => {
            if (-32..=63).contains(&val) {
                Ok(u32::try_from(val.cast_unsigned() & 0x3f).unwrap_or(0))
            } else {
                Err(Error::ValueOutOfRange("6-bit shift immediate"))
            }
        }
        ScalarKind::Imm12 => {
            if (-2048..=2047).contains(&val) {
                Ok(u32::try_from(val.cast_unsigned() & 0x0fff).unwrap_or(0))
            } else {
                Err(Error::ValueOutOfRange("12-bit signed immediate"))
            }
        }
        ScalarKind::Imm27 => {
            if (0..(1_i128 << 27)).contains(&val) {
                Ok(u32::try_from(val).unwrap_or(0))
            } else {
                Err(Error::ValueOutOfRange("27-bit IMMX immediate"))
            }
        }
        ScalarKind::BitIndex => {
            if (0..64_i128).contains(&val) {
                Ok(u32::try_from(val).unwrap_or(0))
            } else {
                Err(Error::ValueOutOfRange("bitfield index"))
            }
        }
        ScalarKind::Branch17 => {
            let Ok(disp) = i64::try_from(val) else {
                return Err(Error::ValueOutOfRange("branch17"));
            };
            encode_word_disp(disp, 17)
        }
        ScalarKind::Branch27 => {
            let Ok(disp) = i64::try_from(val) else {
                return Err(Error::ValueOutOfRange("branch27"));
            };
            encode_word_disp(disp, 27)
        }
    }
}

fn parse_mem_base(module: &AsmModule, mem: &MemoryOperand) -> Result<u8> {
    if mem.scale != 1 {
        return Err(Error::Unsupported("KVX memory scale must be 1"));
    }
    let Some(base_reg) = &mem.base else {
        return Err(Error::Unsupported("KVX memory operand requires base"));
    };
    parse_register_operand(module, base_reg, Some("gpr"))
}

fn encode_memory_operands(
    module: &AsmModule,
    syntax: KvxSyntaxKind,
    fields: [KvxField; 3],
    base_val: u32,
    mem: &MemoryOperand,
    reg_op: &Operand,
) -> Result<Vec<u8>> {
    let rs1 = parse_mem_base(module, mem)?;
    match (syntax, &mem.index, &mem.displacement) {
        (KvxSyntaxKind::LoadDisp, None, disp) => {
            let [f_rd, _, f_rs1] = fields;
            let rd_kind = mem_reg_kind(f_rd.kind);
            let rd = eval_operand_reg(module, reg_op, rd_kind.class_name())?;
            let mut word = base_val;
            insert_field(&mut word, f_rs1, u32::from(rs1));
            insert_field(&mut word, f_rd, rd_kind.encode_raw(rd));
            let disp_val = match disp {
                Some(expr) => eval_expr_i128(expr)?,
                None => 0,
            };
            Ok(emit_words(&encode_imm_lsu(word, disp_val)?))
        }
        (KvxSyntaxKind::LoadIdx, Some(idx_reg), None) => {
            let [f_rd, f_rs2, f_rs1] = fields;
            let rd = eval_operand_reg(module, reg_op, "gpr")?;
            let rs2 = parse_register_operand(module, idx_reg, Some("gpr"))?;
            let mut word = base_val;
            insert_field(&mut word, f_rd, u32::from(rd));
            insert_field(&mut word, f_rs2, u32::from(rs2));
            insert_field(&mut word, f_rs1, u32::from(rs1));
            Ok(emit_words(&[word]))
        }
        (KvxSyntaxKind::StoreDisp, None, disp) => {
            let [_, f_rs1, f_rs2] = fields;
            let src_kind = mem_reg_kind(f_rs2.kind);
            let rs2 = eval_operand_reg(module, reg_op, src_kind.class_name())?;
            let mut word = base_val;
            insert_field(&mut word, f_rs1, u32::from(rs1));
            insert_field(&mut word, f_rs2, src_kind.encode_raw(rs2));
            let disp_val = match disp {
                Some(expr) => eval_expr_i128(expr)?,
                None => 0,
            };
            Ok(emit_words(&encode_imm_lsu(word, disp_val)?))
        }
        (KvxSyntaxKind::StoreIdx, Some(idx_reg), None) => {
            let [f_rs2, f_rs1, f_rs3] = fields;
            let rs3 = eval_operand_reg(module, reg_op, "gpr")?;
            let rs2 = parse_register_operand(module, idx_reg, Some("gpr"))?;
            let mut word = base_val;
            insert_field(&mut word, f_rs2, u32::from(rs2));
            insert_field(&mut word, f_rs1, u32::from(rs1));
            insert_field(&mut word, f_rs3, u32::from(rs3));
            Ok(emit_words(&[word]))
        }
        _ => Err(Error::Unsupported("KVX memory operand shape")),
    }
}

fn encode_cache_memory_operand(
    module: &AsmModule,
    f_rs1: KvxField,
    base_val: u32,
    mem: &MemoryOperand,
) -> Result<Vec<u8>> {
    let rs1 = parse_mem_base(module, mem)?;
    if mem.index.is_some() {
        return Err(Error::Unsupported("KVX memory operand shape"));
    }
    let mut word = base_val;
    insert_field(&mut word, f_rs1, u32::from(rs1));
    let disp_val = match &mem.displacement {
        Some(expr) => eval_expr_i128(expr)?,
        None => 0,
    };
    Ok(emit_words(&encode_imm_lsu(word, disp_val)?))
}

fn try_encode_form(
    module: &AsmModule,
    form: KvxForm,
    base_val: u32,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    match (form.syntax, form.fields, operands) {
        (
            KvxSyntaxKind::LoadDisp | KvxSyntaxKind::LoadIdx,
            [f0, f1, f2],
            [rd, Operand::Memory(mem)],
        ) => {
            return encode_memory_operands(module, form.syntax, [*f0, *f1, *f2], base_val, mem, rd);
        }
        (
            KvxSyntaxKind::StoreDisp | KvxSyntaxKind::StoreIdx,
            [f0, f1, f2],
            [Operand::Memory(mem), src],
        ) => {
            return encode_memory_operands(
                module,
                form.syntax,
                [*f0, *f1, *f2],
                base_val,
                mem,
                src,
            );
        }
        (KvxSyntaxKind::CacheDisp, [_, f_rs1], [Operand::Memory(mem)]) => {
            return encode_cache_memory_operand(module, *f_rs1, base_val, mem);
        }
        (KvxSyntaxKind::Make, [_, _], [op_rd, op_imm]) => {
            let rd = eval_operand_reg(module, op_rd, "gpr")?;
            let imm = eval_operand_imm(op_imm)?;
            return Ok(emit_words(&encode_make(rd, imm)?));
        }
        _ => {}
    }

    if operands.len() != form.fields.len() {
        return Err(Error::Unsupported("KVX operand count"));
    }

    let mut word = base_val;
    let mut immx_val: Option<(i128, u8)> = None;

    for (field, operand) in form.fields.iter().zip(operands) {
        match field.kind {
            KvxOperandKind::Gpr => {
                let reg = eval_operand_reg(module, operand, RegKind::Gpr.class_name())?;
                insert_field(&mut word, *field, RegKind::Gpr.encode_raw(reg));
            }
            KvxOperandKind::GprPair => {
                let reg = eval_operand_reg(module, operand, RegKind::GprPair.class_name())?;
                insert_field(&mut word, *field, RegKind::GprPair.encode_raw(reg));
            }
            KvxOperandKind::GprQuad => {
                let reg = eval_operand_reg(module, operand, RegKind::GprQuad.class_name())?;
                insert_field(&mut word, *field, RegKind::GprQuad.encode_raw(reg));
            }
            KvxOperandKind::Sfr => {
                let reg = eval_operand_reg(module, operand, RegKind::Sfr.class_name())?;
                insert_field(&mut word, *field, RegKind::Sfr.encode_raw(reg));
            }
            KvxOperandKind::Imm10 | KvxOperandKind::Imm16 => {
                let val = eval_operand_imm(operand)?;
                immx_val = Some((val, form.eu));
            }
            KvxOperandKind::Imm6 => {
                let raw = encode_scalar_imm(eval_operand_imm(operand)?, ScalarKind::Imm6)?;
                insert_field(&mut word, *field, raw);
            }
            KvxOperandKind::Imm12 => {
                let raw = encode_scalar_imm(eval_operand_imm(operand)?, ScalarKind::Imm12)?;
                insert_field(&mut word, *field, raw);
            }
            KvxOperandKind::Imm27 => {
                let raw = encode_scalar_imm(eval_operand_imm(operand)?, ScalarKind::Imm27)?;
                insert_field(&mut word, *field, raw);
            }
            KvxOperandKind::Stop | KvxOperandKind::Start => {
                let raw = encode_scalar_imm(eval_operand_imm(operand)?, ScalarKind::BitIndex)?;
                insert_field(&mut word, *field, raw);
            }
            KvxOperandKind::Branch17 => {
                let raw = encode_scalar_imm(eval_operand_imm(operand)?, ScalarKind::Branch17)?;
                insert_field(&mut word, *field, raw);
            }
            KvxOperandKind::Branch27 => {
                let raw = encode_scalar_imm(eval_operand_imm(operand)?, ScalarKind::Branch27)?;
                insert_field(&mut word, *field, raw);
            }
        }
    }

    if let Some((imm, eu)) = immx_val {
        let words = encode_imm_with_tag(word, imm, eu)?;
        Ok(emit_words(&words))
    } else {
        Ok(emit_words(&[word]))
    }
}

fn split_fp_rounding(mnemonic: &str) -> Option<(&str, u8)> {
    let (base, suffix) = mnemonic.split_once('.')?;
    let code = parse_fp_rounding(suffix)?;
    Some((base, code))
}

fn encode_bcu_extra(
    module: &AsmModule,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<Option<Vec<u8>>> {
    let word = match (mnemonic, operands) {
        ("set", [sfr_op, rs1_op]) => {
            let sfr = eval_operand_reg(module, sfr_op, "sfr")?;
            let rs1 = eval_operand_reg(module, rs1_op, "gpr")?;
            0x0fc0_0000 | (u32::from(sfr) << 6) | u32::from(rs1)
        }
        ("wfxl", [sfr_op, rs1_op]) => {
            let sfr = eval_operand_reg(module, sfr_op, "sfr")?;
            let rs1 = eval_operand_reg(module, rs1_op, "gpr")?;
            0x0fb8_0000 | (u32::from(sfr) << 6) | u32::from(rs1)
        }
        ("wfxm", [sfr_op, rs1_op]) => {
            let sfr = eval_operand_reg(module, sfr_op, "sfr")?;
            let rs1 = eval_operand_reg(module, rs1_op, "gpr")?;
            0x0fbc_0000 | (u32::from(sfr) << 6) | u32::from(rs1)
        }
        ("iget", [rs1_op]) => {
            let rs1 = eval_operand_reg(module, rs1_op, "gpr")?;
            0x0fcc_0000 | u32::from(rs1)
        }
        _ => return Ok(None),
    };
    Ok(Some(emit_words(&[word])))
}

fn try_encode_wrapped32_imm(
    module: &AsmModule,
    revision: Revision,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<Option<Vec<u8>>> {
    let is_compw = mnemonic.starts_with("compw.");
    let is_v2_mau_imm = revision == Revision::Kv3V2 && matches!(mnemonic, "muld" | "maddd");
    if !is_compw && !is_v2_mau_imm {
        return Ok(None);
    }
    let [
        op_rd,
        op_rs1,
        op_imm @ (Operand::Immediate(_) | Operand::Expression(_)),
    ] = operands
    else {
        return Ok(None);
    };
    let Some((form, base_val)) = KVX_FORMS.iter().copied().find_map(|f| {
        let base = f.value_for(revision)?;
        (f.mnemonic == mnemonic).then_some((f, base))
    }) else {
        return Ok(None);
    };
    let rd = eval_operand_reg(module, op_rd, "gpr")?;
    let rs1 = eval_operand_reg(module, op_rs1, "gpr")?;
    let imm = eval_operand_imm(op_imm)?;
    let word = base_val | (u32::from(rd) << 18) | u32::from(rs1);
    let words = encode_wrapped32_with_tag(word, imm, form.eu)?;
    Ok(Some(emit_words(&words)))
}

/// Encodes one KVX [`Instruction`] according to the target [`Revision`] in `module`.
///
/// # Errors
///
/// Returns an error if the mnemonic, revision, operand count, operand kinds, or immediate
/// ranges are unsupported or malformed.
pub fn encode_instruction(module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
    let mnemonic = module.resolve(instruction.mnemonic)?;
    if let Some(raw) = encode_raw_transport(mnemonic, &instruction.operands)? {
        return Ok(raw);
    }
    if let Some(bcu) = encode_bcu_extra(module, mnemonic, &instruction.operands)? {
        return Ok(bcu);
    }

    let revision = Revision::from_module(module)?;
    let mut recognized = false;
    let mut last_err: Option<Error> = None;

    for &form in KVX_FORMS {
        if form.mnemonic != mnemonic
            || (instruction.opcode != 0 && instruction.opcode != form.opcode)
        {
            continue;
        }
        let Some(base_val) = form.value_for(revision) else {
            continue;
        };
        recognized = true;
        match try_encode_form(module, form, base_val, &instruction.operands) {
            Ok(bytes) => return Ok(bytes),
            Err(err @ (Error::Unsupported(_) | Error::ValueOutOfRange(_))) => {
                if last_err.is_none() {
                    last_err = Some(err);
                }
            }
            Err(err) => return Err(err),
        }
    }

    if let Some((base_mnem, rounding_code)) = split_fp_rounding(mnemonic) {
        for &form in KVX_FORMS {
            let Some(base_val) = form.value_for(revision) else {
                continue;
            };
            if form.mnemonic != base_mnem
                || !form.fp_rounding
                || (instruction.opcode != 0 && instruction.opcode != form.opcode)
            {
                continue;
            }
            let patched_val = (base_val & !0xf000) | (u32::from(rounding_code) << 12);
            recognized = true;
            match try_encode_form(module, form, patched_val, &instruction.operands) {
                Ok(bytes) => return Ok(bytes),
                Err(err @ (Error::Unsupported(_) | Error::ValueOutOfRange(_))) => {
                    if last_err.is_none() {
                        last_err = Some(err);
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }

    if let Some(bytes) =
        try_encode_wrapped32_imm(module, revision, mnemonic, &instruction.operands)?
    {
        return Ok(bytes);
    }

    if recognized {
        Err(last_err.unwrap_or(Error::Unsupported("KVX instruction operand form")))
    } else {
        Err(Error::Unsupported("KVX instruction mnemonic"))
    }
}

fn decode_register_operand(module: &mut AsmModule, kind: RegKind, index: u8) -> Result<Operand> {
    let name = kind.format_name(index);
    let name_sym = module.intern(&name)?;
    let class_sym = module.intern(kind.class_name())?;
    Ok(Operand::Register(Register {
        name: name_sym,
        class: Some(class_sym),
        index: Some(u16::from(index)),
    }))
}

fn sign_extend_64(bits: u64, width: u8) -> i128 {
    let shift = 64 - width;
    let signed = (bits.cast_signed() << shift) >> shift;
    i128::from(signed)
}

fn try_decode_immx_payload(form: KvxForm, word0: u32, bytes: &[u8]) -> Option<(i128, usize)> {
    if (word0 & PARALLEL_BIT) == 0 || !form.immx_capable {
        return None;
    }
    let ext0_bytes: [u8; 4] = bytes.get(4..8)?.try_into().ok()?;
    let ext0 = u32::from_le_bytes(ext0_bytes);
    let expected_tag = u32::from(form.eu) << 27;
    if (ext0 & 0x7800_0000) != expected_tag {
        return None;
    }
    let lo10 = u64::from((word0 >> 6) & 0x3ff);
    let mid27 = u64::from(ext0 & 0x07ff_ffff);
    if (ext0 & PARALLEL_BIT) == 0 {
        if form.syntax == KvxSyntaxKind::Make {
            let top6 = u64::from(word0 & 0x3f);
            let combined = (top6 << 37) | (mid27 << 10) | lo10;
            return Some((sign_extend_64(combined, 43), 8));
        }
        let combined = (mid27 << 10) | lo10;
        return Some((sign_extend_64(combined, 37), 8));
    }
    let ext1_bytes: [u8; 4] = bytes.get(8..12)?.try_into().ok()?;
    let ext1 = u32::from_le_bytes(ext1_bytes);
    if (ext1 & 0x7800_0000) != expected_tag {
        return None;
    }
    let top27 = u64::from(ext1 & 0x07ff_ffff);
    let combined = (top27 << 37) | (mid27 << 10) | lo10;
    Some((i128::from(combined.cast_signed()), 12))
}

fn decode_form_operands(
    module: &mut AsmModule,
    base: u32,
    fields: &[KvxField],
    imm_override: Option<i128>,
) -> Result<Vec<Operand>> {
    let mut decoded = Vec::with_capacity(fields.len());
    for &field in fields {
        let raw = extract_field(base, field);
        let op = match field.kind {
            KvxOperandKind::Gpr => {
                decode_register_operand(module, RegKind::Gpr, RegKind::Gpr.decode_index(raw))?
            }
            KvxOperandKind::GprPair => decode_register_operand(
                module,
                RegKind::GprPair,
                RegKind::GprPair.decode_index(raw),
            )?,
            KvxOperandKind::GprQuad => decode_register_operand(
                module,
                RegKind::GprQuad,
                RegKind::GprQuad.decode_index(raw),
            )?,
            KvxOperandKind::Sfr => {
                decode_register_operand(module, RegKind::Sfr, RegKind::Sfr.decode_index(raw))?
            }
            KvxOperandKind::Imm6 => Operand::Immediate(Expr::Integer(sign_extend_u32(raw, 6))),
            KvxOperandKind::Imm27 | KvxOperandKind::Stop | KvxOperandKind::Start => {
                Operand::Immediate(Expr::Integer(i128::from(raw)))
            }
            KvxOperandKind::Imm10 => Operand::Immediate(Expr::Integer(match imm_override {
                Some(val) => val,
                None => sign_extend_u32(raw, 10),
            })),
            KvxOperandKind::Imm12 => Operand::Immediate(Expr::Integer(sign_extend_u32(raw, 12))),
            KvxOperandKind::Imm16 => Operand::Immediate(Expr::Integer(match imm_override {
                Some(val) => val,
                None => sign_extend_u32(raw, 16),
            })),
            KvxOperandKind::Branch17 => {
                Operand::Immediate(Expr::Integer(sign_extend_u32(raw, 17) * 4))
            }
            KvxOperandKind::Branch27 => {
                Operand::Immediate(Expr::Integer(sign_extend_u32(raw, 27) * 4))
            }
        };
        decoded.push(op);
    }
    Ok(decoded)
}

fn finish_decoded(
    module: &mut AsmModule,
    opcode: u32,
    mnemonic: &str,
    operands: Vec<Operand>,
    revision: Revision,
    consumed: &[u8],
) -> Result<(Instruction, usize)> {
    let sym = module.intern(mnemonic)?;
    let mut instruction = Instruction::new(opcode, sym);
    instruction.operands = operands;
    let feat = match revision {
        Revision::Kv3V1 => "kv3-v1-base",
        Revision::Kv3V2 => "kv3-v2-base",
    };
    instruction.features.push(module.intern(feat)?);
    instruction.encoding = Some(InstructionEncoding {
        bytes: consumed.to_vec(),
        canonical: true,
    });
    Ok((instruction, consumed.len()))
}

fn try_decode_bcu_extra(
    module: &mut AsmModule,
    base: u32,
    word0_bytes: [u8; 4],
    revision: Revision,
) -> Result<Option<(Instruction, usize)>> {
    let (mnem, operands) = if (base & 0xffff_c000) == 0x0fc0_0000 {
        let sfr = decode_register_operand(
            module,
            RegKind::Sfr,
            RegKind::Sfr.decode_index((base >> 6) & 0xff),
        )?;
        let rs1 =
            decode_register_operand(module, RegKind::Gpr, RegKind::Gpr.decode_index(base & 0x3f))?;
        ("set", vec![sfr, rs1])
    } else if (base & 0xffff_c000) == 0x0fb8_0000 {
        let sfr = decode_register_operand(
            module,
            RegKind::Sfr,
            RegKind::Sfr.decode_index((base >> 6) & 0xff),
        )?;
        let rs1 =
            decode_register_operand(module, RegKind::Gpr, RegKind::Gpr.decode_index(base & 0x3f))?;
        ("wfxl", vec![sfr, rs1])
    } else if (base & 0xffff_c000) == 0x0fbc_0000 {
        let sfr = decode_register_operand(
            module,
            RegKind::Sfr,
            RegKind::Sfr.decode_index((base >> 6) & 0xff),
        )?;
        let rs1 =
            decode_register_operand(module, RegKind::Gpr, RegKind::Gpr.decode_index(base & 0x3f))?;
        ("wfxm", vec![sfr, rs1])
    } else if (base & 0xffff_ffc0) == 0x0fcc_0000 {
        let rs1 =
            decode_register_operand(module, RegKind::Gpr, RegKind::Gpr.decode_index(base & 0x3f))?;
        ("iget", vec![rs1])
    } else {
        return Ok(None);
    };
    Ok(Some(finish_decoded(
        module,
        0,
        mnem,
        operands,
        revision,
        &word0_bytes,
    )?))
}

fn try_decode_fp_rounding_variant(
    module: &mut AsmModule,
    base: u32,
    word0_bytes: [u8; 4],
    revision: Revision,
) -> Result<Option<(Instruction, usize)>> {
    let rnd_code = u8::try_from((base >> 12) & 0x0f).unwrap_or(0);
    let Some(suffix) = fp_rounding_name(rnd_code) else {
        return Ok(None);
    };
    for &form in KVX_FORMS {
        let Some(expected) = form.value_for(revision) else {
            continue;
        };
        if !form.fp_rounding {
            continue;
        }
        let mask_no_rnd = form.mask & !0xf000;
        if (base & mask_no_rnd) != (expected & mask_no_rnd) {
            continue;
        }
        let full_name = format!("{}.{suffix}", form.mnemonic);
        let operands = decode_form_operands(module, base, form.fields, None)?;
        return Ok(Some(finish_decoded(
            module,
            form.opcode,
            &full_name,
            operands,
            revision,
            &word0_bytes,
        )?));
    }
    Ok(None)
}

/// Decodes one KVX instruction (32-bit syllable, or 64/96-bit `IMMX`-extended instruction)
/// from the start of `bytes`.
///
/// Returns `Ok(None)` when fewer than 4 bytes remain or when `bytes` does not match any
/// known form for the module's active revision.
///
/// # Errors
///
/// Returns an error if module target metadata is malformed or interning fails.
pub fn decode_instruction(
    module: &mut AsmModule,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let [b0, b1, b2, b3, ..] = *bytes else {
        return Ok(None);
    };
    let word0_bytes = [b0, b1, b2, b3];
    let word0 = u32::from_le_bytes(word0_bytes);
    let base = word0 & !PARALLEL_BIT;
    let revision = Revision::from_module(module)?;

    if let Some(decoded) = try_decode_bcu_extra(module, base, word0_bytes, revision)? {
        return Ok(Some(decoded));
    }

    let mut matches = KVX_FORMS.iter().copied().filter(|form| {
        form.value_for(revision)
            .is_some_and(|expected| (base & form.mask) == (expected & form.mask))
    });
    let Some(first) = matches.next() else {
        return try_decode_fp_rounding_variant(module, base, word0_bytes, revision);
    };

    // Unary aliases fix the low ten bits, but a matching IMMX extends the binary form.
    let candidate = if first.syntax == KvxSyntaxKind::AluUnary && word0 & PARALLEL_BIT != 0 {
        matches.find(|form| form.immx_capable).unwrap_or(first)
    } else {
        first
    };
    let (form, imm_override, len) = match try_decode_immx_payload(candidate, word0, bytes) {
        Some((val, len)) => (candidate, Some(val), len),
        None => (first, None, 4),
    };
    let operands = decode_form_operands(module, base, form.fields, imm_override)?;
    let consumed = bytes.get(..len).unwrap_or(&word0_bytes);
    Ok(Some(finish_decoded(
        module,
        form.opcode,
        form.mnemonic,
        operands,
        revision,
        consumed,
    )?))
}
