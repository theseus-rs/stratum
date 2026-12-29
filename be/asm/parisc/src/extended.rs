use alloc::format;
use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, Error, Expr, Instruction, InstructionEncoding, MemoryOperand, Operand, Register,
    Result,
};

/// Number of extended structured PA-RISC 1.1/2.0 instruction forms beyond the
/// 14 declared forms in `spec/pa11-declared.tsv`.
pub const EXTENDED_FORMS: usize = 30;

pub fn encode_extended(
    module: &AsmModule,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<Option<u32>> {
    let (base, completers) = split_completers(mnemonic);
    if let Some(word) = encode_mem_and_imm(module, base, &completers, operands)? {
        return Ok(Some(word));
    }
    if let Some(word) = encode_alu_and_bitfield(module, base, &completers, operands)? {
        return Ok(Some(word));
    }
    encode_branch_and_sys(module, base, &completers, operands)
}

fn encode_mem_and_imm(
    module: &AsmModule,
    base: &str,
    completers: &[&str],
    operands: &[Operand],
) -> Result<Option<u32>> {
    if !completers.is_empty() {
        return Ok(None);
    }
    match base {
        "ldi" => {
            let [imm, dst] = expect_arr(operands, "parisc ldi")?;
            let im14 = encode_im14(imm_signed(module, imm, 14, "parisc ldi immediate")?);
            Ok(Some(
                0x3400_0000 | (u32::from(gpr(module, dst)?) << 16) | im14,
            ))
        }
        "ldil" | "addil" => {
            let [imm, reg] = expect_arr(operands, "parisc im21 instruction")?;
            let val = imm_i128(module, imm, "parisc im21 immediate")?;
            let im21 = if (0..=0x1f_ffff).contains(&val) && val % 2048 != 0 {
                u32::try_from(val).unwrap_or(0)
            } else {
                if val % 2048 != 0 || !(0..=0xffff_f800_i128).contains(&val) {
                    return Err(Error::ValueOutOfRange("parisc im21 immediate"));
                }
                u32::try_from(val >> 11).unwrap_or(0)
            };
            let op = if base == "ldil" {
                0x2000_0000
            } else {
                0x2800_0000
            };
            Ok(Some(
                op | (u32::from(gpr(module, reg)?) << 21) | encode_im21(im21),
            ))
        }
        "ldo" | "ldb" | "ldh" | "ldw" | "ldwm" => {
            let [mem, dst] = expect_arr(operands, "parisc load")?;
            let (base_reg, im14) = mem_disp14(module, mem)?;
            let op = match base {
                "ldo" => 0x3400_0000,
                "ldb" => 0x4000_0000,
                "ldh" => 0x4400_0000,
                "ldw" => 0x4800_0000,
                _ => 0x4c00_0000,
            };
            Ok(Some(
                op | (u32::from(base_reg) << 21) | (u32::from(gpr(module, dst)?) << 16) | im14,
            ))
        }
        "stb" | "sth" | "stw" | "stwm" => {
            let [src, mem] = expect_arr(operands, "parisc store")?;
            let (base_reg, im14) = mem_disp14(module, mem)?;
            let op = match base {
                "stb" => 0x6000_0000,
                "sth" => 0x6400_0000,
                "stw" => 0x6800_0000,
                _ => 0x6c00_0000,
            };
            Ok(Some(
                op | (u32::from(base_reg) << 21) | (u32::from(gpr(module, src)?) << 16) | im14,
            ))
        }
        _ => Ok(None),
    }
}

fn encode_alu_and_bitfield(
    module: &AsmModule,
    base: &str,
    completers: &[&str],
    operands: &[Operand],
) -> Result<Option<u32>> {
    match base {
        "addl" | "sh1add" | "sh2add" | "sh3add" | "sh1addl" | "sh2addl" | "sh3addl" => {
            if !completers.is_empty() {
                return Ok(None);
            }
            let [lhs, rhs, dst] = expect_arr(operands, "parisc alu3")?;
            let ext = match base {
                "addl" => 0x0a00,
                "sh1add" => 0x0640,
                "sh2add" => 0x0680,
                "sh3add" => 0x06c0,
                "sh1addl" => 0x0a40,
                "sh2addl" => 0x0a80,
                _ => 0x0ac0,
            };
            Ok(Some(
                0x0800_0000
                    | (u32::from(gpr(module, rhs)?) << 21)
                    | (u32::from(gpr(module, lhs)?) << 16)
                    | ext
                    | u32::from(gpr(module, dst)?),
            ))
        }
        "shladd" => {
            let logical = match completers {
                [] => false,
                ["l"] => true,
                _ => return Err(Error::Unsupported("parisc shladd completer")),
            };
            let [lhs, amt, rhs, dst] = expect_arr(operands, "parisc shladd")?;
            let shift = imm_range(module, amt, 1, 3, "parisc shladd shift")?;
            let ext_base = if logical { 0x0a00_u32 } else { 0x0600_u32 };
            Ok(Some(
                0x0800_0000
                    | (u32::from(gpr(module, rhs)?) << 21)
                    | (u32::from(gpr(module, lhs)?) << 16)
                    | (ext_base | (u32::from(shift) << 6))
                    | u32::from(gpr(module, dst)?),
            ))
        }
        "zdep" | "depwz" | "dep" => {
            if !completers.is_empty() {
                return Ok(None);
            }
            let [src, pos_op, len_op, dst] = expect_arr(operands, "parisc dep")?;
            let pos = imm_range(module, pos_op, 0, 31, "parisc dep position")?;
            let len = imm_range(module, len_op, 1, 32, "parisc dep length")?;
            let ext = if base == "dep" { 0x0c00 } else { 0x0800 };
            Ok(Some(
                0xd400_0000
                    | (u32::from(gpr(module, dst)?) << 21)
                    | (u32::from(gpr(module, src)?) << 16)
                    | ext
                    | (u32::from(31 - pos) << 5)
                    | u32::from((32 - len) & 0x1f),
            ))
        }
        "extru" | "extrs" | "extrw" => {
            let signed = match (base, completers) {
                ("extru", []) | ("extrw", ["u"]) => false,
                ("extrs", []) | ("extrw", [] | ["s"]) => true,
                _ => return Err(Error::Unsupported("parisc extr completer")),
            };
            let [src, pos_op, len_op, dst] = expect_arr(operands, "parisc extr")?;
            let pos = imm_range(module, pos_op, 0, 31, "parisc extr position")?;
            let len = imm_range(module, len_op, 1, 32, "parisc extr length")?;
            let ext = if signed { 0x1c00 } else { 0x1800 };
            Ok(Some(
                0xd000_0000
                    | (u32::from(gpr(module, src)?) << 21)
                    | (u32::from(gpr(module, dst)?) << 16)
                    | ext
                    | (u32::from(pos) << 5)
                    | u32::from((32 - len) & 0x1f),
            ))
        }
        _ => Ok(None),
    }
}

fn encode_branch_and_sys(
    module: &AsmModule,
    base: &str,
    completers: &[&str],
    operands: &[Operand],
) -> Result<Option<u32>> {
    match base {
        "combt" | "combf" => {
            let (c3, invert, nullify) = parse_cond_completers(completers)?;
            let [lhs, rhs, disp] = expect_arr(operands, "parisc comb")?;
            let is_false = (base == "combf") ^ invert;
            let op = if is_false { 0x8800_0000 } else { 0x8000_0000 };
            let d12 = encode_disp12(scaled_signed(module, disp, 12, 4, "parisc comb offset")?);
            Ok(Some(
                op | (u32::from(gpr(module, rhs)?) << 21)
                    | (u32::from(gpr(module, lhs)?) << 16)
                    | (u32::from(c3) << 13)
                    | d12
                    | (u32::from(nullify) << 1),
            ))
        }
        "comib" | "comibt" | "comibf" => {
            let (c3, invert, nullify) = parse_cond_completers(completers)?;
            let [imm, reg, disp] = expect_arr(operands, "parisc comib")?;
            let is_false = (base == "comibf") ^ invert;
            let op = if is_false { 0x8c00_0000 } else { 0x8400_0000 };
            let im5 = encode_im5(imm_signed(module, imm, 5, "parisc comib immediate")?);
            let d12 = encode_disp12(scaled_signed(module, disp, 12, 4, "parisc comib offset")?);
            Ok(Some(
                op | (u32::from(gpr(module, reg)?) << 21)
                    | (im5 << 16)
                    | (u32::from(c3) << 13)
                    | d12
                    | (u32::from(nullify) << 1),
            ))
        }
        "b" | "bl" => {
            let nullify = parse_nullify_only(completers)?;
            let (disp, link) = if base == "b" && operands.len() == 1 {
                let [disp] = expect_arr(operands, "parisc b")?;
                (disp, 0_u8)
            } else {
                let [disp, dst] = expect_arr(operands, "parisc bl")?;
                (disp, gpr(module, dst)?)
            };
            let d17 = encode_disp17(scaled_signed(module, disp, 17, 4, "parisc branch offset")?);
            Ok(Some(
                0xe800_0000 | (u32::from(link) << 21) | d17 | (u32::from(nullify) << 1),
            ))
        }
        "bv" => {
            let nullify = parse_nullify_only(completers)?;
            let (idx, base_reg) = match operands {
                [idx, base_op] => (gpr(module, idx)?, gpr(module, base_op)?),
                [Operand::Memory(mem)] => {
                    let Some(b) = &mem.base else {
                        return Err(Error::Malformed("parisc bv memory"));
                    };
                    let b_idx = gpr(module, &Operand::Register(*b))?;
                    let x_idx = match &mem.index {
                        Some(x) => gpr(module, &Operand::Register(*x))?,
                        None => 0,
                    };
                    (x_idx, b_idx)
                }
                _ => return Err(Error::Malformed("parisc bv")),
            };
            Ok(Some(
                0xe800_c000
                    | (u32::from(base_reg) << 21)
                    | (u32::from(idx) << 16)
                    | (u32::from(nullify) << 1),
            ))
        }
        "ble" => {
            let nullify = parse_nullify_only(completers)?;
            let [disp, sr_op, base_op] = expect_arr(operands, "parisc ble")?;
            let sr = space_reg(module, sr_op)?;
            let d17 = encode_disp17(scaled_signed(module, disp, 17, 4, "parisc ble offset")?);
            let s3 = ((u32::from(sr) & 3) << 1) | ((u32::from(sr) >> 2) & 1);
            Ok(Some(
                0xe400_0000
                    | (u32::from(gpr(module, base_op)?) << 21)
                    | (s3 << 13)
                    | d17
                    | (u32::from(nullify) << 1),
            ))
        }
        "break" if completers.is_empty() => {
            let [im5_op, im13_op] = expect_arr(operands, "parisc break")?;
            let im5 = imm_range(module, im5_op, 0, 31, "parisc break im5")?;
            let im13 = imm_u16(module, im13_op, 8191, "parisc break im13")?;
            Ok(Some((u32::from(im13) << 13) | u32::from(im5)))
        }
        _ => Ok(None),
    }
}

pub fn decode_extended(
    module: &mut AsmModule,
    word: u32,
    raw: [u8; 4],
) -> Result<Option<Instruction>> {
    let major = word >> 26;
    match major {
        0x00 if word & 0x0000_1fe0 == 0 => {
            let im13 = (word >> 13) & 0x1fff;
            let im5 = word & 0x1f;
            let mut insn = make_insn(module, "break", raw)?;
            insn.operands.push(dec_imm(i128::from(im5)));
            insn.operands.push(dec_imm(i128::from(im13)));
            Ok(Some(insn))
        }
        0x02 => decode_major_02(module, word, raw),
        0x08 | 0x0a => {
            let mnemonic = if major == 0x08 { "ldil" } else { "addil" };
            let reg = u8::try_from((word >> 21) & 0x1f).unwrap_or(0);
            let val = i128::from(decode_im21(word)) << 11;
            let mut insn = make_insn(module, mnemonic, raw)?;
            insn.operands.push(dec_imm(val));
            insn.operands.push(dec_gpr(module, reg)?);
            Ok(Some(insn))
        }
        0x0d | 0x10..=0x13 => {
            if major != 0x0d && word & 0x0000_c000 != 0 {
                return Ok(None);
            }
            let mnemonic = match major {
                0x0d => "ldo",
                0x10 => "ldb",
                0x11 => "ldh",
                0x12 => "ldw",
                _ => "ldwm",
            };
            let base_reg = u8::try_from((word >> 21) & 0x1f).unwrap_or(0);
            let dst_reg = u8::try_from((word >> 16) & 0x1f).unwrap_or(0);
            let disp = decode_im14(word);
            let mut insn = make_insn(module, mnemonic, raw)?;
            insn.operands.push(dec_mem(module, base_reg, disp)?);
            insn.operands.push(dec_gpr(module, dst_reg)?);
            Ok(Some(insn))
        }
        0x18..=0x1b => {
            if word & 0x0000_c000 != 0 {
                return Ok(None);
            }
            let mnemonic = match major {
                0x18 => "stb",
                0x19 => "sth",
                0x1a => "stw",
                _ => "stwm",
            };
            let base_reg = u8::try_from((word >> 21) & 0x1f).unwrap_or(0);
            let src_reg = u8::try_from((word >> 16) & 0x1f).unwrap_or(0);
            let disp = decode_im14(word);
            let mut insn = make_insn(module, mnemonic, raw)?;
            insn.operands.push(dec_gpr(module, src_reg)?);
            insn.operands.push(dec_mem(module, base_reg, disp)?);
            Ok(Some(insn))
        }
        0x20..=0x23 => decode_comb(module, major, word, raw),
        0x34 | 0x35 => decode_bitfield(module, major, word, raw),
        0x39 => {
            let nullify = (word >> 1) & 1 != 0;
            let base_reg = u8::try_from((word >> 21) & 0x1f).unwrap_or(0);
            let s3 = (word >> 13) & 7;
            let sr = u8::try_from(((s3 & 1) << 2) | (s3 >> 1)).unwrap_or(0);
            let disp = decode_disp17(word) * 4;
            let mnemonic = if nullify { "ble,n" } else { "ble" };
            let mut insn = make_insn(module, mnemonic, raw)?;
            insn.operands.push(dec_imm(disp));
            insn.operands.push(dec_sr(module, sr)?);
            insn.operands.push(dec_gpr(module, base_reg)?);
            Ok(Some(insn))
        }
        0x3a => decode_major_3a(module, word, raw),
        _ => Ok(None),
    }
}

fn decode_bitfield(
    module: &mut AsmModule,
    major: u32,
    word: u32,
    raw: [u8; 4],
) -> Result<Option<Instruction>> {
    if major == 0x34 && (word & 0x0000_fc00 == 0x0000_1800 || word & 0x0000_fc00 == 0x0000_1c00) {
        let mnemonic = if word & 0x0000_0400 == 0 {
            "extru"
        } else {
            "extrs"
        };
        let src = u8::try_from((word >> 21) & 0x1f).unwrap_or(0);
        let dst = u8::try_from((word >> 16) & 0x1f).unwrap_or(0);
        let pos = (word >> 5) & 0x1f;
        let len = 32 - (word & 0x1f);
        let mut insn = make_insn(module, mnemonic, raw)?;
        insn.operands.push(dec_gpr(module, src)?);
        insn.operands.push(dec_imm(i128::from(pos)));
        insn.operands.push(dec_imm(i128::from(len)));
        insn.operands.push(dec_gpr(module, dst)?);
        return Ok(Some(insn));
    }
    if major == 0x35 && (word & 0x0000_fc00 == 0x0000_0800 || word & 0x0000_fc00 == 0x0000_0c00) {
        let mnemonic = if word & 0x0000_0400 == 0 {
            "zdep"
        } else {
            "dep"
        };
        let dst = u8::try_from((word >> 21) & 0x1f).unwrap_or(0);
        let src = u8::try_from((word >> 16) & 0x1f).unwrap_or(0);
        let pos = 31 - ((word >> 5) & 0x1f);
        let len = 32 - (word & 0x1f);
        let mut insn = make_insn(module, mnemonic, raw)?;
        insn.operands.push(dec_gpr(module, src)?);
        insn.operands.push(dec_imm(i128::from(pos)));
        insn.operands.push(dec_imm(i128::from(len)));
        insn.operands.push(dec_gpr(module, dst)?);
        return Ok(Some(insn));
    }
    Ok(None)
}

fn decode_major_02(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Option<Instruction>> {
    let mnemonic = match word & 0x0000_ffe0 {
        0x0a00 => "addl",
        0x0640 => "sh1add",
        0x0680 => "sh2add",
        0x06c0 => "sh3add",
        0x0a40 => "sh1addl",
        0x0a80 => "sh2addl",
        0x0ac0 => "sh3addl",
        _ => return Ok(None),
    };
    let r2 = u8::try_from((word >> 21) & 0x1f).unwrap_or(0);
    let r1 = u8::try_from((word >> 16) & 0x1f).unwrap_or(0);
    let dst = u8::try_from(word & 0x1f).unwrap_or(0);
    let mut insn = make_insn(module, mnemonic, raw)?;
    insn.operands.push(dec_gpr(module, r1)?);
    insn.operands.push(dec_gpr(module, r2)?);
    insn.operands.push(dec_gpr(module, dst)?);
    Ok(Some(insn))
}

fn decode_comb(
    module: &mut AsmModule,
    major: u32,
    word: u32,
    raw: [u8; 4],
) -> Result<Option<Instruction>> {
    let c3 = (word >> 13) & 7;
    let nullify = (word >> 1) & 1 != 0;
    let base = match major {
        0x20 => "combt",
        0x21 => "comibt",
        0x22 => "combf",
        _ => "comibf",
    };
    let cond = match c3 {
        0 => "",
        1 => ",=",
        2 => ",<",
        3 => ",<=",
        4 => ",<<",
        5 => ",<<=",
        6 => ",sv",
        _ => ",od",
    };
    let n_suf = if nullify { ",n" } else { "" };
    let mnemonic = format!("{base}{cond}{n_suf}");
    let r2 = u8::try_from((word >> 21) & 0x1f).unwrap_or(0);
    let f1 = (word >> 16) & 0x1f;
    let disp = decode_disp12(word) * 4;
    let mut insn = make_insn(module, &mnemonic, raw)?;
    if major == 0x20 || major == 0x22 {
        insn.operands
            .push(dec_gpr(module, u8::try_from(f1).unwrap_or(0))?);
    } else {
        insn.operands.push(dec_imm(decode_im5(f1)));
    }
    insn.operands.push(dec_gpr(module, r2)?);
    insn.operands.push(dec_imm(disp));
    Ok(Some(insn))
}

fn decode_major_3a(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Option<Instruction>> {
    let ext3 = (word >> 13) & 7;
    let nullify = (word >> 1) & 1 != 0;
    if ext3 == 0 {
        let link = u8::try_from((word >> 21) & 0x1f).unwrap_or(0);
        let disp = decode_disp17(word) * 4;
        let mnemonic = if nullify { "bl,n" } else { "bl" };
        let mut insn = make_insn(module, mnemonic, raw)?;
        insn.operands.push(dec_imm(disp));
        insn.operands.push(dec_gpr(module, link)?);
        return Ok(Some(insn));
    }
    if ext3 == 6 && word & 0x0000_1ffd == 0 {
        let base_reg = u8::try_from((word >> 21) & 0x1f).unwrap_or(0);
        let idx_reg = u8::try_from((word >> 16) & 0x1f).unwrap_or(0);
        let mnemonic = if nullify { "bv,n" } else { "bv" };
        let mut insn = make_insn(module, mnemonic, raw)?;
        insn.operands.push(dec_gpr(module, idx_reg)?);
        insn.operands.push(dec_gpr(module, base_reg)?);
        return Ok(Some(insn));
    }
    Ok(None)
}

fn split_completers(mnemonic: &str) -> (&str, Vec<&str>) {
    let mut parts = mnemonic.split(',');
    let base = parts.next().unwrap_or(mnemonic);
    let completers: Vec<&str> = parts.filter(|part| !part.is_empty()).collect();
    (base, completers)
}

fn parse_nullify_only(completers: &[&str]) -> Result<bool> {
    match completers {
        [] => Ok(false),
        ["n"] => Ok(true),
        _ => Err(Error::Unsupported("parisc branch completer")),
    }
}

fn parse_cond_completers(completers: &[&str]) -> Result<(u8, bool, bool)> {
    let mut c3 = 0_u8;
    let mut invert = false;
    let mut nullify = false;
    for part in completers {
        if *part == "n" {
            nullify = true;
            continue;
        }
        let (code, inv) = match *part {
            "never" => (0, false),
            "=" | "eq" => (1, false),
            "<" | "lt" => (2, false),
            "<=" | "le" => (3, false),
            "<<" | "ltu" => (4, false),
            "<<=" | "leu" => (5, false),
            "sv" => (6, false),
            "od" => (7, false),
            "tr" => (0, true),
            "<>" | "ne" => (1, true),
            ">=" | "ge" => (2, true),
            ">" | "gt" => (3, true),
            ">>=" | "geu" => (4, true),
            ">>" | "gtu" => (5, true),
            "nsv" => (6, true),
            "ev" => (7, true),
            _ => return Err(Error::Unsupported("parisc condition completer")),
        };
        c3 = code;
        invert = inv;
    }
    Ok((c3, invert, nullify))
}

fn encode_im14(val: u32) -> u32 {
    ((val & 0x1fff) << 1) | ((val >> 13) & 1)
}

fn decode_im14(word: u32) -> i128 {
    let raw = ((word >> 1) & 0x1fff) | ((word & 1) << 13);
    sign_extend(raw, 14)
}

fn encode_im5(val: u32) -> u32 {
    ((val & 0xf) << 1) | ((val >> 4) & 1)
}

fn decode_im5(field: u32) -> i128 {
    let raw = ((field >> 1) & 0xf) | ((field & 1) << 4);
    sign_extend(raw, 5)
}

fn encode_im21(val: u32) -> u32 {
    (((val >> 2) & 0x1f) << 16)
        | (((val >> 7) & 3) << 14)
        | ((val & 3) << 12)
        | (((val >> 9) & 0x7ff) << 1)
        | ((val >> 20) & 1)
}

fn decode_im21(word: u32) -> u32 {
    ((word & 1) << 20)
        | (((word >> 1) & 0x7ff) << 9)
        | (((word >> 14) & 3) << 7)
        | (((word >> 16) & 0x1f) << 2)
        | ((word >> 12) & 3)
}

fn encode_disp12(d: u32) -> u32 {
    ((d & 0x3ff) << 3) | (((d >> 10) & 1) << 2) | ((d >> 11) & 1)
}

fn decode_disp12(word: u32) -> i128 {
    let raw = ((word & 1) << 11) | (((word >> 2) & 1) << 10) | ((word >> 3) & 0x3ff);
    sign_extend(raw, 12)
}

fn encode_disp17(d: u32) -> u32 {
    (((d >> 11) & 0x1f) << 16) | ((d & 0x3ff) << 3) | (((d >> 10) & 1) << 2) | ((d >> 16) & 1)
}

fn decode_disp17(word: u32) -> i128 {
    let raw = ((word & 1) << 16)
        | (((word >> 16) & 0x1f) << 11)
        | (((word >> 2) & 1) << 10)
        | ((word >> 3) & 0x3ff);
    sign_extend(raw, 17)
}

fn make_insn(module: &mut AsmModule, mnemonic: &str, raw: [u8; 4]) -> Result<Instruction> {
    let mut insn = Instruction::new(0, module.intern(mnemonic)?);
    insn.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok(insn)
}

fn dec_gpr(module: &mut AsmModule, index: u8) -> Result<Operand> {
    Ok(Operand::Register(Register {
        name: module.intern(&format!("r{index}"))?,
        class: Some(module.intern("gpr")?),
        index: Some(u16::from(index)),
    }))
}

fn dec_sr(module: &mut AsmModule, index: u8) -> Result<Operand> {
    Ok(Operand::Register(Register {
        name: module.intern(&format!("sr{index}"))?,
        class: Some(module.intern("space")?),
        index: Some(u16::from(index)),
    }))
}

fn dec_mem(module: &mut AsmModule, base_reg: u8, disp: i128) -> Result<Operand> {
    let base = Register {
        name: module.intern(&format!("r{base_reg}"))?,
        class: Some(module.intern("gpr")?),
        index: Some(u16::from(base_reg)),
    };
    let mut mem = MemoryOperand::new();
    mem.base = Some(base);
    mem.displacement = Some(Expr::Integer(disp));
    Ok(Operand::Memory(mem))
}

fn dec_imm(value: i128) -> Operand {
    Operand::Immediate(Expr::Integer(value))
}

fn expect_arr<'a, const N: usize>(
    operands: &'a [Operand],
    what: &'static str,
) -> Result<&'a [Operand; N]> {
    match operands.try_into() {
        Ok(arr) => Ok(arr),
        Err(_) => Err(Error::Malformed(what)),
    }
}

fn gpr(module: &AsmModule, operand: &Operand) -> Result<u8> {
    super::register_index(module, operand, super::RegisterClass::Gpr)
}

fn space_reg(module: &AsmModule, operand: &Operand) -> Result<u8> {
    match operand {
        Operand::Register(reg) => {
            let name = module.resolve(reg.name)?.trim_start_matches(['%', '$']);
            let rest = name
                .strip_prefix("sr")
                .or_else(|| name.strip_prefix("SR"))
                .ok_or(Error::Unsupported("parisc space register"))?;
            let idx = rest
                .parse::<u8>()
                .map_err(|_| Error::Unsupported("parisc space register"))?;
            if idx < 8 {
                Ok(idx)
            } else {
                Err(Error::ValueOutOfRange("parisc space register"))
            }
        }
        Operand::Immediate(_) | Operand::Expression(_) => {
            imm_range(module, operand, 0, 7, "parisc space register")
        }
        _ => Err(Error::Malformed("parisc space register")),
    }
}

fn mem_disp14(module: &AsmModule, operand: &Operand) -> Result<(u8, u32)> {
    let Operand::Memory(mem) = operand else {
        return Err(Error::Malformed("parisc memory operand"));
    };
    if mem.index.is_some() || mem.scale != 1 {
        return Err(Error::Unsupported("parisc indexed memory"));
    }
    let Some(base) = &mem.base else {
        return Err(Error::Malformed("parisc memory base"));
    };
    let base_reg = gpr(module, &Operand::Register(*base))?;
    let disp = match &mem.displacement {
        Some(expr) => super::expr_value(module, expr)?,
        None => 0,
    };
    if !(-8192..=8191).contains(&disp) {
        return Err(Error::ValueOutOfRange("parisc disp14"));
    }
    let raw = u32::try_from(disp & 0x3fff).unwrap_or(0);
    Ok((base_reg, encode_im14(raw)))
}

fn imm_i128(module: &AsmModule, operand: &Operand, what: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => super::expr_value(module, expr),
        _ => Err(Error::Malformed(what)),
    }
}

fn imm_range(
    module: &AsmModule,
    operand: &Operand,
    min: u8,
    max: u8,
    what: &'static str,
) -> Result<u8> {
    let val = imm_i128(module, operand, what)?;
    if (i128::from(min)..=i128::from(max)).contains(&val) {
        Ok(u8::try_from(val).unwrap_or(0))
    } else {
        Err(Error::ValueOutOfRange(what))
    }
}

fn imm_u16(module: &AsmModule, operand: &Operand, max: u16, what: &'static str) -> Result<u16> {
    let val = imm_i128(module, operand, what)?;
    if (0..=i128::from(max)).contains(&val) {
        Ok(u16::try_from(val).unwrap_or(0))
    } else {
        Err(Error::ValueOutOfRange(what))
    }
}

fn imm_signed(module: &AsmModule, operand: &Operand, bits: u8, what: &'static str) -> Result<u32> {
    let val = imm_i128(module, operand, what)?;
    let min = -(1_i128 << (bits - 1));
    let max = (1_i128 << (bits - 1)) - 1;
    if !(min..=max).contains(&val) {
        return Err(Error::ValueOutOfRange(what));
    }
    let mask = (1_i128 << bits) - 1;
    Ok(u32::try_from(val & mask).unwrap_or(0))
}

fn scaled_signed(
    module: &AsmModule,
    operand: &Operand,
    bits: u8,
    scale: i128,
    what: &'static str,
) -> Result<u32> {
    let val = imm_i128(module, operand, what)?;
    if val % scale != 0 {
        return Err(Error::ValueOutOfRange(what));
    }
    let scaled = val / scale;
    let min = -(1_i128 << (bits - 1));
    let max = (1_i128 << (bits - 1)) - 1;
    if !(min..=max).contains(&scaled) {
        return Err(Error::ValueOutOfRange(what));
    }
    let mask = (1_i128 << bits) - 1;
    Ok(u32::try_from(scaled & mask).unwrap_or(0))
}

fn sign_extend(value: u32, bits: u8) -> i128 {
    let shift = 32 - u32::from(bits);
    i128::from((value << shift).cast_signed() >> shift)
}
