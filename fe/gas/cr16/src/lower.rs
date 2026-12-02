use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{AsmModule, Expr, Instruction, MemoryOperand, Operand, Register, TargetBackend};

use crate::{Error, ErrorKind, Result};

const RAW_MNEMONICS: &[&str] = &[
    "insn16", ".short", "insn32", ".word", ".long", "insn48", "insn", ".insn", ".inst",
];

const DESTINATION_LAST_MNEMONICS: &[&str] = &[
    "addb", "addcb", "addcw", "addd", "addub", "adduw", "addw", "andb", "andd", "andw", "ashub",
    "ashud", "ashuw", "cmpb", "cmpd", "cmpw", "lshb", "lshd", "lshw", "movb", "movd", "movw",
    "movxb", "movxw", "movzb", "movzw", "mulb", "mulsb", "mulsw", "muluw", "mulw", "orb", "ord",
    "orw", "subb", "subcb", "subcw", "subd", "subw", "tbit", "xorb", "xord", "xorw",
];

pub(crate) const PROCESSOR_REGISTERS: &[&str] = &[
    "dbs", "dsr", "dcrl", "dcrh", "car0l", "car0h", "car1l", "car1h", "cfg", "psr", "intbasel",
    "intbaseh", "ispl", "isph", "uspl", "usph",
];

const DOUBLE_PROCESSOR_REGISTERS: &[(&str, u16)] = &[
    ("dbs", 0),
    ("dsr", 1),
    ("dcr", 2),
    ("car0", 4),
    ("car1", 6),
    ("cfg", 8),
    ("psr", 9),
    ("intbase", 10),
    ("isp", 12),
    ("usp", 14),
];

const CONDITIONS: &[&str] = &[
    "eq", "ne", "cs", "cc", "hi", "ls", "gt", "le", "fs", "fc", "lo", "hs", "lt", "ge",
];

const EXCEPTION_VECTORS: &[(&str, i128)] = &[
    ("svc", 5),
    ("dvz", 6),
    ("flg", 7),
    ("bpt", 8),
    ("trc", 9),
    ("und", 10),
    ("iad", 12),
    ("dbg", 14),
    ("ise", 15),
];

pub(crate) fn lower_and_encode(
    module: &mut AsmModule,
    mnemonic: &str,
    operands: &str,
) -> Result<Vec<u8>> {
    if operands.is_empty() {
        return encode_single(module, mnemonic, Vec::new());
    }
    if RAW_MNEMONICS.contains(&mnemonic) {
        let value = parse_integer(operands)?;
        return encode_single(
            module,
            mnemonic,
            vec![Operand::Immediate(Expr::Integer(value))],
        );
    }
    if mnemonic == "cinv" {
        return encode_cinv(module, operands);
    }
    if matches!(mnemonic, "macqw" | "macuw" | "macsw") {
        let [src1, src2, dst] = split_top_level::<3>(operands)?;
        let op0 = parse_gpr(module, src2)?;
        let op1 = parse_gpr(module, src1)?;
        let op2 = parse_register_pair(module, dst)?;
        return encode_single(module, mnemonic, vec![op0, op1, op2]);
    }
    if matches!(mnemonic, "push" | "pop" | "popret") {
        return encode_push_pop(module, mnemonic, operands);
    }
    if matches!(mnemonic, "loadm" | "loadmp" | "storm" | "stormp") {
        let count = parse_integer(operands)?;
        if !(1..=8).contains(&count) {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        return encode_single(
            module,
            mnemonic,
            vec![Operand::Immediate(Expr::Integer(count - 1))],
        );
    }
    if mnemonic == "excp" {
        let vector = parse_exception_vector(operands)?;
        return encode_single(
            module,
            mnemonic,
            vec![Operand::Immediate(Expr::Integer(vector))],
        );
    }
    if matches!(mnemonic, "lpr" | "lprd" | "spr" | "sprd") {
        return encode_proc_reg(module, mnemonic, operands);
    }
    if let Some(bytes) = try_encode_control_transfer(module, mnemonic, operands)? {
        return Ok(bytes);
    }
    if matches!(mnemonic, "loadb" | "loadw" | "loadd") {
        return encode_load(module, mnemonic, operands);
    }
    if matches!(mnemonic, "storb" | "storw" | "stord") {
        return encode_store(module, mnemonic, operands);
    }
    if matches!(
        mnemonic,
        "cbitb" | "sbitb" | "tbitb" | "cbitw" | "sbitw" | "tbitw"
    ) {
        return encode_mem_bitop(module, mnemonic, operands);
    }
    if DESTINATION_LAST_MNEMONICS.contains(&mnemonic) {
        return encode_dest_last(module, mnemonic, operands);
    }
    Err(Error::new(ErrorKind::UnsupportedForm))
}

fn try_encode_control_transfer(
    module: &mut AsmModule,
    mnemonic: &str,
    operands: &str,
) -> Result<Option<Vec<u8>>> {
    if matches!(mnemonic, "beq0b" | "beq0w" | "bne0b" | "bne0w") {
        let [reg, disp] = split_top_level::<2>(operands)?;
        let op0 = parse_gpr(module, reg)?;
        let op1 = Operand::Expression(Expr::Integer(parse_branch_disp(disp)?));
        return encode_single(module, mnemonic, vec![op0, op1]).map(Some);
    }
    if mnemonic == "bal" {
        return encode_bal(module, operands).map(Some);
    }
    if mnemonic == "jal" {
        return encode_jal(module, operands).map(Some);
    }
    if mnemonic == "jump" || mnemonic == "jusr" {
        let cond = if mnemonic == "jump" { "always" } else { "uc" };
        let op0 = parse_register_pair(module, operands)?;
        let op1 = Operand::ConditionCode(module.intern(cond)?);
        return encode_single(module, "jcondb", vec![op0, op1]).map(Some);
    }
    if let Some(cond) = mnemonic.strip_prefix('j')
        && CONDITIONS.contains(&cond)
    {
        let op0 = parse_register_pair(module, operands)?;
        let op1 = Operand::ConditionCode(module.intern(cond)?);
        return encode_single(module, "jcondb", vec![op0, op1]).map(Some);
    }
    if let Some(cond) = mnemonic.strip_prefix('s')
        && CONDITIONS.contains(&cond)
    {
        let op0 = parse_gpr(module, operands)?;
        let op1 = Operand::ConditionCode(module.intern(cond)?);
        return encode_single(module, "scond", vec![op0, op1]).map(Some);
    }
    if mnemonic == "br" {
        return encode_branch(module, "always", operands).map(Some);
    }
    if let Some(cond) = mnemonic.strip_prefix('b')
        && CONDITIONS.contains(&cond)
    {
        return encode_branch(module, cond, operands).map(Some);
    }
    Ok(None)
}

fn encode_single(
    module: &mut AsmModule,
    mnemonic: &str,
    operands: Vec<Operand>,
) -> Result<Vec<u8>> {
    let sym = module.intern(mnemonic)?;
    let mut instruction = Instruction::new(0, sym);
    instruction.operands = operands;
    Ok(stratum_asm_cr16::backend().encode_instruction(module, &instruction)?)
}

fn encode_best(module: &mut AsmModule, candidates: &[(&str, Vec<Operand>)]) -> Result<Vec<u8>> {
    let mut best: Option<Vec<u8>> = None;
    let mut first_err: Option<Error> = None;
    for (mnem, ops) in candidates {
        match encode_single(module, mnem, ops.clone()) {
            Ok(bytes) => {
                if best.as_ref().is_none_or(|cur| bytes.len() < cur.len()) {
                    best = Some(bytes);
                }
            }
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
    }
    best.ok_or_else(|| first_err.unwrap_or(Error::new(ErrorKind::UnsupportedForm)))
}

fn encode_cinv(module: &mut AsmModule, operands: &str) -> Result<Vec<u8>> {
    let inner = operands
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| Error::new(ErrorKind::UnsupportedForm))?;
    let mut has_d = false;
    let mut has_i = false;
    let mut has_u = false;
    for flag in inner.split(',').map(str::trim) {
        match flag {
            "d" => has_d = true,
            "i" => has_i = true,
            "u" => has_u = true,
            _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
        }
    }
    let mut suffix = String::new();
    if has_d {
        suffix.push('d');
    }
    if has_i {
        suffix.push('i');
    }
    if has_u {
        suffix.push('u');
    }
    let full = format!("cinv.{suffix}");
    encode_single(module, &full, Vec::new())
}

fn encode_push_pop(module: &mut AsmModule, mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let parts = split_top_level_vec(operands)?;
    match parts.as_slice() {
        ["ra"] => {
            let r14 = gpr_operand(module, 14)?;
            encode_single(
                module,
                mnemonic,
                vec![
                    r14,
                    Operand::Immediate(Expr::Integer(1)),
                    Operand::Immediate(Expr::Integer(0)),
                ],
            )
        }
        [count_str, reg_str] => {
            let count = parse_integer(count_str)?;
            if !(1..=8).contains(&count) {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            let reg = parse_gpr(module, reg_str)?;
            encode_single(
                module,
                mnemonic,
                vec![
                    reg,
                    Operand::Immediate(Expr::Integer(count - 1)),
                    Operand::Immediate(Expr::Integer(0)),
                ],
            )
        }
        [count_str, reg_str, "ra"] => {
            let count = parse_integer(count_str)?;
            if !(1..=8).contains(&count) {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            let reg = parse_gpr(module, reg_str)?;
            encode_single(
                module,
                mnemonic,
                vec![
                    reg,
                    Operand::Immediate(Expr::Integer(count - 1)),
                    Operand::Immediate(Expr::Integer(1)),
                ],
            )
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_proc_reg(module: &mut AsmModule, mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let [first, second] = split_top_level::<2>(operands)?;
    let (op0, op1) = match mnemonic {
        "lpr" => (
            parse_gpr(module, first)?,
            parse_processor_register(module, second)?,
        ),
        "lprd" => (
            parse_register_pair(module, first)?,
            parse_double_processor_register(module, second)?,
        ),
        "spr" => (
            parse_gpr(module, second)?,
            parse_processor_register(module, first)?,
        ),
        _ => (
            parse_register_pair(module, second)?,
            parse_double_processor_register(module, first)?,
        ),
    };
    encode_single(module, mnemonic, vec![op0, op1])
}

fn encode_bal(module: &mut AsmModule, operands: &str) -> Result<Vec<u8>> {
    let parts = split_top_level_vec(operands)?;
    match parts.as_slice() {
        [disp] => {
            let op0 = Operand::Expression(Expr::Integer(parse_branch_disp(disp)?));
            encode_single(module, "bal", vec![op0])
        }
        [link, disp] => {
            let op0 = Operand::Expression(Expr::Integer(parse_branch_disp(disp)?));
            let op1 = parse_register_pair(module, link)?;
            encode_single(module, "bal", vec![op0, op1])
        }
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn encode_jal(module: &mut AsmModule, operands: &str) -> Result<Vec<u8>> {
    let parts = split_top_level_vec(operands)?;
    match parts.as_slice() {
        [target] => {
            let op0 = parse_register_pair(module, target)?;
            encode_single(module, "jal", vec![op0])
        }
        [link, target] => {
            let op0 = parse_register_pair(module, link)?;
            let op1 = parse_register_pair(module, target)?;
            encode_single(module, "jal", vec![op0, op1])
        }
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn encode_branch(module: &mut AsmModule, cond: &str, operands: &str) -> Result<Vec<u8>> {
    let disp = parse_branch_disp(operands)?;
    let cc = Operand::ConditionCode(module.intern(cond)?);
    let expr = Operand::Expression(Expr::Integer(disp));
    let mut candidates = Vec::new();
    // Format 21 (`bra` 2-byte) covers signed 8-bit*2 (-256..=254) excluding -256 (0x80 escape).
    if (-254..=254).contains(&disp) {
        candidates.push(("bra", vec![expr.clone(), cc.clone()]));
    }
    // Format 22 (`br` 4-byte) covers signed 16-bit*2 (-65536..=65534).
    if (-65536..=65534).contains(&disp) {
        candidates.push(("br", vec![cc.clone(), expr]));
    }
    // Format 3a (`bra` 6-byte) covers signed 24-bit*2.
    let signed24 = if ((1_i128 << 23)..(1_i128 << 24)).contains(&disp) {
        disp - (1_i128 << 24)
    } else {
        disp
    };
    candidates.push((
        "bra",
        vec![Operand::Expression(Expr::Integer(signed24)), cc],
    ));
    encode_best(module, &candidates)
}

#[derive(Clone, Copy, Debug)]
enum MemAddr {
    Abs(i128),
    RegDisp { reg: u16, disp: i128 },
    PairDisp { pair: u16, disp: i128 },
    PrpDisp { prp: u16, disp: i128 },
}

fn parse_mem_addr(text: &str) -> Result<MemAddr> {
    let s = text.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let (idx_str, after) = rest
            .split_once(']')
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let idx_reg = gpr_index(idx_str.trim())?;
        let base_bit = match idx_reg {
            12 => 0_u16,
            13 => 8_u16,
            _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
        };
        let (disp, inner) = split_disp_paren(after)?;
        let prp_low = parse_prp_inner(inner)?;
        return Ok(MemAddr::PrpDisp {
            prp: base_bit | prp_low,
            disp,
        });
    }
    if s.contains('(') {
        let (disp, inner) = split_disp_paren(s)?;
        if inner.contains(',') {
            let pair = pair_index_inner(inner)?;
            return Ok(MemAddr::PairDisp { pair, disp });
        }
        let reg = gpr_index(inner)?;
        return Ok(MemAddr::RegDisp { reg, disp });
    }
    Ok(MemAddr::Abs(parse_integer(s)?))
}

fn split_disp_paren(text: &str) -> Result<(i128, &str)> {
    let (disp_raw, rest) = text
        .split_once('(')
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let inner = rest
        .strip_suffix(')')
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let disp_str = disp_raw.trim();
    let disp = if disp_str.is_empty() {
        0
    } else {
        parse_integer(disp_str)?
    };
    Ok((disp, inner.trim()))
}

fn parse_prp_inner(inner: &str) -> Result<u16> {
    if inner.contains(',') {
        let low = pair_index_inner(inner)?;
        if low % 2 == 0 && low <= 10 {
            return Ok(low / 2);
        }
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    match gpr_index(inner)? {
        12 => Ok(6),
        13 => Ok(7),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_load(module: &mut AsmModule, mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let [mem_str, dst_str] = split_top_level::<2>(operands)?;
    let dst = if mnemonic == "loadd" {
        parse_register_pair(module, dst_str)?
    } else {
        parse_gpr(module, dst_str)?
    };
    let addr = parse_mem_addr(mem_str)?;
    encode_mem_transfer(module, mnemonic, addr, dst)
}

fn encode_store(module: &mut AsmModule, mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let [src_str, mem_str] = split_top_level::<2>(operands)?;
    let src = if mnemonic == "stord" {
        parse_register_pair(module, src_str)?
    } else if src_str.starts_with('$') || src_str.starts_with('#') {
        Operand::Immediate(Expr::Integer(parse_integer(src_str)?))
    } else {
        parse_gpr(module, src_str)?
    };
    let addr = parse_mem_addr(mem_str)?;
    encode_mem_transfer(module, mnemonic, addr, src)
}

fn encode_mem_transfer(
    module: &mut AsmModule,
    mnemonic: &str,
    addr: MemAddr,
    reg_or_imm: Operand,
) -> Result<Vec<u8>> {
    match addr {
        MemAddr::Abs(abs) => encode_single(
            module,
            mnemonic,
            vec![Operand::Expression(Expr::Integer(abs)), reg_or_imm],
        ),
        MemAddr::RegDisp { reg, disp } => {
            let mem = memory_register(module, "gpr", &format!("r{reg}"), reg)?;
            encode_single(
                module,
                mnemonic,
                vec![mem, reg_or_imm, Operand::Expression(Expr::Integer(disp))],
            )
        }
        MemAddr::PairDisp { pair, disp } => {
            let mem = memory_register(module, "gpr-pair", &format!("rp{pair}"), pair)?;
            let mut candidates = Vec::new();
            if disp == 0 {
                candidates.push((mnemonic, vec![mem.clone(), reg_or_imm.clone()]));
            }
            candidates.push((
                mnemonic,
                vec![mem, reg_or_imm, Operand::Expression(Expr::Integer(disp))],
            ));
            encode_best(module, &candidates)
        }
        MemAddr::PrpDisp { prp, disp } => {
            let mem = memory_register(module, "pair-or-reduced", &format!("prp{prp}"), prp)?;
            if disp == 0 {
                let mut candidates = vec![(mnemonic, vec![mem.clone(), reg_or_imm.clone()])];
                candidates.push((
                    mnemonic,
                    vec![mem, reg_or_imm, Operand::Expression(Expr::Integer(0))],
                ));
                encode_best(module, &candidates)
            } else {
                encode_single(
                    module,
                    mnemonic,
                    vec![mem, reg_or_imm, Operand::Expression(Expr::Integer(disp))],
                )
            }
        }
    }
}

fn encode_mem_bitop(module: &mut AsmModule, mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let [pos_str, mem_str] = split_top_level::<2>(operands)?;
    let pos = Operand::Immediate(Expr::Integer(parse_integer(pos_str)?));
    let addr = parse_mem_addr(mem_str)?;
    encode_mem_transfer(module, mnemonic, addr, pos)
}

fn encode_dest_last(module: &mut AsmModule, mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let [source_str, dest_str] = split_top_level::<2>(operands)?;
    let dest = parse_value(module, dest_str)?;
    if matches!(dest, Operand::Immediate(_)) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let source = parse_value(module, source_str)?;

    // Positive immediate `lsh{b,w,d}` encodes as `ashu{b,w,d}` left-shift in CR16C.
    let effective_mnemonic = match (mnemonic, &source) {
        ("lshb", Operand::Immediate(Expr::Integer(v))) if *v >= 0 => "ashub",
        ("lshw", Operand::Immediate(Expr::Integer(v))) if *v >= 0 => "ashuw",
        ("lshd", Operand::Immediate(Expr::Integer(v))) if *v >= 0 => "ashud",
        _ => mnemonic,
    };

    let mut candidates = vec![
        (effective_mnemonic, vec![dest.clone(), source.clone()]),
        (effective_mnemonic, vec![source.clone(), dest.clone()]),
    ];

    // If source is an unsigned immediate matching the instruction's width with the sign bit set
    // (e.g. `$0xffffffff` for 32-bit `*d` == `-1`), also offer its signed interpretation.
    if let Operand::Immediate(Expr::Integer(val)) = source {
        if effective_mnemonic.ends_with('d') && (0x8000_0000..=0xffff_ffff).contains(&val) {
            let signed = Operand::Immediate(Expr::Integer(val - 0x1_0000_0000));
            candidates.push((effective_mnemonic, vec![dest.clone(), signed.clone()]));
            candidates.push((effective_mnemonic, vec![signed, dest]));
        } else if effective_mnemonic.ends_with('w') && (0x8000..=0xffff).contains(&val) {
            let signed = Operand::Immediate(Expr::Integer(val - 0x1_0000));
            candidates.push((effective_mnemonic, vec![dest.clone(), signed.clone()]));
            candidates.push((effective_mnemonic, vec![signed, dest]));
        }
    }

    encode_best(module, &candidates)
}

fn memory_register(module: &mut AsmModule, class: &str, name: &str, index: u16) -> Result<Operand> {
    Ok(Operand::Memory(MemoryOperand {
        base: Some(Register {
            name: module.intern(name)?,
            class: Some(module.intern(class)?),
            index: Some(index),
        }),
        index: None,
        scale: 1,
        displacement: None,
    }))
}

fn parse_branch_disp(text: &str) -> Result<i128> {
    let s = text.trim();
    let s = s.strip_prefix('*').unwrap_or(s).trim();
    parse_integer(s)
}

fn parse_exception_vector(text: &str) -> Result<i128> {
    let s = text.trim();
    if let Some((_, value)) = EXCEPTION_VECTORS.iter().find(|(name, _)| *name == s) {
        return Ok(*value);
    }
    parse_integer(s)
}

pub(crate) fn split_top_level<const N: usize>(text: &str) -> Result<[&str; N]> {
    let fields = split_top_level_vec(text)?;
    match <[&str; N]>::try_from(fields) {
        Ok(arr) => Ok(arr),
        Err(_) => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn split_top_level_vec(text: &str) -> Result<Vec<&str>> {
    let mut fields = Vec::new();
    let mut start = 0;
    let mut depth = 0_u32;
    for (index, character) in text.char_indices() {
        match character {
            '(' | '[' => depth = depth.saturating_add(1),
            ')' | ']' => {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| Error::new(ErrorKind::UnsupportedForm))?;
            }
            ',' if depth == 0 => {
                fields.push(text.split_at(index).0.split_at(start).1.trim());
                start = index + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    fields.push(text.split_at(start).1.trim());
    Ok(fields)
}

fn parse_value(module: &mut AsmModule, text: &str) -> Result<Operand> {
    if text.starts_with('$')
        || text.starts_with('#')
        || matches!(text.as_bytes().first(), Some(b'+' | b'-' | b'0'..=b'9'))
    {
        return Ok(Operand::Immediate(Expr::Integer(parse_integer(text)?)));
    }
    if text.starts_with('(') {
        return parse_register_pair(module, text);
    }
    parse_gpr(module, text)
}

pub(crate) fn parse_gpr(module: &mut AsmModule, text: &str) -> Result<Operand> {
    let index = gpr_index(text)?;
    gpr_operand(module, index)
}

fn gpr_operand(module: &mut AsmModule, index: u16) -> Result<Operand> {
    let canonical = format!("r{index}");
    Ok(Operand::Register(Register {
        name: module.intern(&canonical)?,
        class: Some(module.intern("gpr")?),
        index: Some(index),
    }))
}

pub(crate) fn parse_register_pair(module: &mut AsmModule, text: &str) -> Result<Operand> {
    let inner = text
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .ok_or_else(|| Error::new(ErrorKind::UnsupportedForm))?;
    let low = pair_index_inner(inner)?;
    let canonical = format!("rp{low}");
    Ok(Operand::Register(Register {
        name: module.intern(&canonical)?,
        class: Some(module.intern("gpr-pair")?),
        index: Some(low),
    }))
}

fn pair_index_inner(inner: &str) -> Result<u16> {
    let [high, low] = split_top_level::<2>(inner)?;
    let high = gpr_index(high)?;
    let low = gpr_index(low)?;
    if high != low.saturating_add(1) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    Ok(low)
}

pub(crate) fn gpr_index(text: &str) -> Result<u16> {
    match text.trim() {
        "ra" => Ok(14),
        "sp" => Ok(15),
        other => other
            .strip_prefix('r')
            .and_then(|index| index.parse::<u16>().ok())
            .filter(|index| *index <= 15)
            .ok_or_else(|| Error::new(ErrorKind::UnsupportedForm)),
    }
}

pub(crate) fn parse_processor_register(module: &mut AsmModule, text: &str) -> Result<Operand> {
    let index = PROCESSOR_REGISTERS
        .iter()
        .position(|candidate| *candidate == text)
        .and_then(|index| u16::try_from(index).ok())
        .ok_or_else(|| Error::new(ErrorKind::UnsupportedForm))?;
    Ok(Operand::Register(Register {
        name: module.intern(text)?,
        class: Some(module.intern("processor")?),
        index: Some(index),
    }))
}

fn parse_double_processor_register(module: &mut AsmModule, text: &str) -> Result<Operand> {
    let (_, index) = DOUBLE_PROCESSOR_REGISTERS
        .iter()
        .find(|(candidate, _)| *candidate == text)
        .ok_or_else(|| Error::new(ErrorKind::UnsupportedForm))?;
    Ok(Operand::Register(Register {
        name: module.intern(text)?,
        class: Some(module.intern("processor-pair")?),
        index: Some(*index),
    }))
}

pub(crate) fn parse_integer(text: &str) -> Result<i128> {
    let text = text.trim();
    let text = text
        .strip_prefix('#')
        .or_else(|| text.strip_prefix('$'))
        .unwrap_or(text);
    let (negative, digits) = if let Some(rest) = text.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = text.strip_prefix('+') {
        (false, rest)
    } else {
        (false, text)
    };
    let (radix, digits) = digits
        .strip_prefix("0x")
        .map_or((10, digits), |digits| (16, digits));
    if !digits.starts_with('+')
        && let Ok(magnitude) = u128::from_str_radix(digits, radix)
        && let Ok(value) = i128::try_from(magnitude)
    {
        return Ok(if negative { -value } else { value });
    }
    Err(Error::new(ErrorKind::UnsupportedForm))
}
