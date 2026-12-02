//! Clean-room PDP-11 GAS operand parser and encoder.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, AsmTarget, Expr, Instruction, IsaFamily, MemoryOperand, Operand, Register,
    TargetBackend,
};
use stratum_asm_pdp11::{backend, operand_has_ext_word};

use crate::expr::eval_expr;
use crate::{Error, ErrorKind, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegClass {
    Gpr,
    Fpr,
}

fn parse_reg_name(text: &str) -> Option<(RegClass, u16)> {
    let s = text.trim();
    if s.eq_ignore_ascii_case("r0") {
        Some((RegClass::Gpr, 0))
    } else if s.eq_ignore_ascii_case("r1") {
        Some((RegClass::Gpr, 1))
    } else if s.eq_ignore_ascii_case("r2") {
        Some((RegClass::Gpr, 2))
    } else if s.eq_ignore_ascii_case("r3") {
        Some((RegClass::Gpr, 3))
    } else if s.eq_ignore_ascii_case("r4") {
        Some((RegClass::Gpr, 4))
    } else if s.eq_ignore_ascii_case("r5") {
        Some((RegClass::Gpr, 5))
    } else if s.eq_ignore_ascii_case("r6") || s.eq_ignore_ascii_case("sp") {
        Some((RegClass::Gpr, 6))
    } else if s.eq_ignore_ascii_case("r7") || s.eq_ignore_ascii_case("pc") {
        Some((RegClass::Gpr, 7))
    } else if s.eq_ignore_ascii_case("fr0") || s.eq_ignore_ascii_case("ac0") {
        Some((RegClass::Fpr, 0))
    } else if s.eq_ignore_ascii_case("fr1") || s.eq_ignore_ascii_case("ac1") {
        Some((RegClass::Fpr, 1))
    } else if s.eq_ignore_ascii_case("fr2") || s.eq_ignore_ascii_case("ac2") {
        Some((RegClass::Fpr, 2))
    } else if s.eq_ignore_ascii_case("fr3") || s.eq_ignore_ascii_case("ac3") {
        Some((RegClass::Fpr, 3))
    } else if s.eq_ignore_ascii_case("fr4") || s.eq_ignore_ascii_case("ac4") {
        Some((RegClass::Fpr, 4))
    } else if s.eq_ignore_ascii_case("fr5") || s.eq_ignore_ascii_case("ac5") {
        Some((RegClass::Fpr, 5))
    } else {
        None
    }
}

fn parse_gpr(text: &str) -> Result<u16> {
    match parse_reg_name(text) {
        Some((RegClass::Gpr, idx)) => Ok(idx),
        Some((RegClass::Fpr, _)) => Err(Error::new(
            ErrorKind::InvalidOperand,
            format!(
                "floating-point register `{}` cannot be used here",
                text.trim()
            ),
        )),
        None => Err(Error::new(
            ErrorKind::InvalidOperand,
            format!("invalid PDP-11 register `{}`", text.trim()),
        )),
    }
}

fn strip_comment(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'\'' {
            i += 1;
            if bytes.get(i) == Some(&b'\\') {
                i += 2;
            } else {
                i += 1;
            }
            if bytes.get(i) == Some(&b'\'') {
                i += 1;
            }
            continue;
        }
        if b == b'#' {
            return s.get(..i).unwrap_or(s);
        }
        i += 1;
    }
    s
}

fn split_operands(operands: &str) -> Result<Vec<&str>> {
    let cleaned = strip_comment(operands).trim();
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let bytes = cleaned.as_bytes();
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'\'' => {
                i += 1;
                if bytes.get(i) == Some(&b'\\') {
                    i += 2;
                } else {
                    i += 1;
                }
                if bytes.get(i) == Some(&b'\'') {
                    i += 1;
                }
                continue;
            }
            b'(' => depth += 1,
            b')' => {
                if depth == 0 {
                    return Err(Error::new(ErrorKind::Syntax, "unmatched `)` in operands"));
                }
                depth -= 1;
            }
            b',' if depth == 0 => {
                let piece = cleaned.get(start..i).unwrap_or("").trim();
                if piece.is_empty() {
                    return Err(Error::new(ErrorKind::Syntax, "empty operand before `,`"));
                }
                parts.push(piece);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if depth != 0 {
        return Err(Error::new(ErrorKind::Syntax, "unclosed `(` in operands"));
    }
    let tail = cleaned.get(start..).unwrap_or("").trim();
    if tail.is_empty() {
        return Err(Error::new(ErrorKind::Syntax, "trailing `,` in operands"));
    }
    parts.push(tail);
    Ok(parts)
}

fn i64_to_u16(val: i64, what: &str) -> Result<u16> {
    if let Ok(u) = u16::try_from(val) {
        Ok(u)
    } else if let Ok(s) = i16::try_from(val) {
        Ok(u16::from_le_bytes(s.to_le_bytes()))
    } else {
        Err(Error::new(
            ErrorKind::OutOfRange,
            format!("{what} value {val} out of 16-bit range"),
        ))
    }
}

const fn gpr_name(idx: u16) -> &'static str {
    match idx & 7 {
        0 => "r0",
        1 => "r1",
        2 => "r2",
        3 => "r3",
        4 => "r4",
        5 => "r5",
        6 => "sp",
        _ => "pc",
    }
}

const fn fpr_name(idx: u16) -> &'static str {
    match idx {
        0 => "fr0",
        1 => "fr1",
        2 => "fr2",
        3 => "fr3",
        4 => "fr4",
        _ => "fr5",
    }
}

fn build_op6_operand(
    module: &mut AsmModule,
    op6: u16,
    ext: Option<u16>,
    is_fpp: bool,
) -> Result<Operand> {
    let mode = (op6 >> 3) & 7;
    let reg = op6 & 7;
    if mode == 0 {
        if is_fpp {
            return Ok(Operand::Register(Register {
                name: module.intern(fpr_name(reg))?,
                class: Some(module.intern("fpr")?),
                index: Some(reg),
            }));
        }
        return Ok(Operand::Register(Register {
            name: module.intern(gpr_name(reg))?,
            class: Some(module.intern("gpr")?),
            index: Some(reg),
        }));
    }
    if op6 == 0o27 {
        let imm =
            ext.ok_or_else(|| Error::new(ErrorKind::Syntax, "missing immediate extension word"))?;
        return Ok(Operand::Immediate(Expr::Integer(i128::from(imm))));
    }
    if mode == 1 {
        return Ok(Operand::Memory(MemoryOperand {
            base: Some(Register {
                name: module.intern(gpr_name(reg))?,
                class: Some(module.intern("gpr")?),
                index: Some(reg),
            }),
            index: None,
            scale: 1,
            displacement: None,
        }));
    }
    let kind = module.intern("pdp11_op6")?;
    let mut fields = alloc::vec![Operand::Immediate(Expr::Integer(i128::from(op6)))];
    if let Some(ext_word) = ext {
        fields.push(Operand::Immediate(Expr::Integer(i128::from(ext_word))));
    }
    Ok(Operand::TargetSpecific { kind, fields })
}

fn parse_paren_reg(inner: &str) -> Result<u16> {
    parse_gpr(inner.trim())
}

fn parse_bare_register_operand(
    module: &mut AsmModule,
    class: RegClass,
    idx: u16,
    deferred: bool,
    is_fpp: bool,
) -> Result<(Operand, bool)> {
    if deferred {
        if class != RegClass::Gpr {
            return Err(Error::new(
                ErrorKind::InvalidOperand,
                "floating-point register cannot be deferred",
            ));
        }
        return Ok((build_op6_operand(module, 0o10 | idx, None, false)?, false));
    }
    match (is_fpp, class) {
        (true, RegClass::Gpr) => Err(Error::new(
            ErrorKind::InvalidOperand,
            "general register not legal as floating-point operand",
        )),
        (false, RegClass::Fpr) => Err(Error::new(
            ErrorKind::InvalidOperand,
            "floating-point register not legal as general operand",
        )),
        _ => Ok((build_op6_operand(module, idx, None, is_fpp)?, false)),
    }
}

fn parse_indirect_or_indexed(
    module: &mut AsmModule,
    body: &str,
    pc: u16,
    deferred: bool,
) -> Result<Option<(Operand, bool)>> {
    if let Some(after_minus) = body.strip_prefix('-')
        && let Some(inner) = after_minus
            .trim_start()
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
    {
        let r = parse_paren_reg(inner)?;
        let op6 = if deferred { 0o50 | r } else { 0o40 | r };
        return Ok(Some((build_op6_operand(module, op6, None, false)?, false)));
    }
    if let Some(before_plus) = body.strip_suffix('+')
        && let Some(inner) = before_plus
            .trim_end()
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
    {
        let r = parse_paren_reg(inner)?;
        let op6 = if deferred { 0o30 | r } else { 0o20 | r };
        return Ok(Some((build_op6_operand(module, op6, None, false)?, false)));
    }
    if let Some(inner) = body.strip_prefix('(').and_then(|s| s.strip_suffix(')'))
        && !inner.contains('(')
        && !inner.contains(')')
    {
        let r = parse_paren_reg(inner)?;
        return if deferred {
            Ok(Some((
                build_op6_operand(module, 0o70 | r, Some(0), false)?,
                true,
            )))
        } else {
            Ok(Some((
                build_op6_operand(module, 0o10 | r, None, false)?,
                false,
            )))
        };
    }
    if let Some(body_no_close) = body.strip_suffix(')')
        && let Some(open_idx) = body_no_close.rfind('(')
    {
        let reg_part = body_no_close.get(open_idx + 1..).unwrap_or("").trim();
        let disp_part = body_no_close.get(..open_idx).unwrap_or("").trim();
        if !disp_part.is_empty() && !reg_part.is_empty() {
            if let Some((RegClass::Gpr, r)) = parse_reg_name(reg_part) {
                let word = i64_to_u16(eval_expr(disp_part, pc)?, "indexed displacement")?;
                let op6 = if deferred { 0o70 | r } else { 0o60 | r };
                return Ok(Some((
                    build_op6_operand(module, op6, Some(word), false)?,
                    true,
                )));
            }
            if let Some((RegClass::Fpr, _)) = parse_reg_name(reg_part) {
                return Err(Error::new(
                    ErrorKind::InvalidOperand,
                    "floating-point register cannot be used as index register",
                ));
            }
        }
    }
    Ok(None)
}

fn parse_general_operand(
    module: &mut AsmModule,
    text: &str,
    pc: u16,
    ext_offset: u16,
    is_fpp: bool,
) -> Result<(Operand, bool)> {
    let trimmed = text.trim();
    if let Some(imm_str) = trimmed.strip_prefix('$') {
        let word = i64_to_u16(eval_expr(imm_str, pc)?, "immediate")?;
        return Ok((build_op6_operand(module, 0o27, Some(word), is_fpp)?, true));
    }

    let (deferred, body) = if let Some(rest) = trimmed
        .strip_prefix('@')
        .or_else(|| trimmed.strip_prefix('*'))
    {
        (true, rest.trim())
    } else {
        (false, trimmed)
    };
    if body.is_empty() {
        return Err(Error::new(
            ErrorKind::Syntax,
            "missing operand after `@` or `*`",
        ));
    }
    if let Some(abs_str) = body.strip_prefix('$') {
        let word = i64_to_u16(eval_expr(abs_str, pc)?, "absolute address")?;
        return Ok((build_op6_operand(module, 0o37, Some(word), is_fpp)?, true));
    }
    if let Some((class, idx)) = parse_reg_name(body) {
        return parse_bare_register_operand(module, class, idx, deferred, is_fpp);
    }
    if let Some(parsed) = parse_indirect_or_indexed(module, body, pc, deferred)? {
        return Ok(parsed);
    }

    let target_u16 = i64_to_u16(eval_expr(body, pc)?, "PC-relative target")?;
    let ext_pc = pc.wrapping_add(ext_offset);
    let rel = target_u16.wrapping_sub(ext_pc.wrapping_add(2));
    let op6 = if deferred { 0o77 } else { 0o67 };
    Ok((
        build_op6_operand(module, op6, Some(rel), false)?,
        operand_has_ext_word(op6),
    ))
}

fn parse_gpr_operand(module: &mut AsmModule, text: &str) -> Result<Operand> {
    let r = parse_gpr(text)?;
    Ok(Operand::Register(Register {
        name: module.intern(gpr_name(r))?,
        class: Some(module.intern("gpr")?),
        index: Some(r),
    }))
}

fn parse_ac_operand(module: &mut AsmModule, text: &str) -> Result<Operand> {
    match parse_reg_name(text) {
        Some((RegClass::Fpr, idx)) if idx <= 3 => Ok(Operand::Register(Register {
            name: module.intern(fpr_name(idx))?,
            class: Some(module.intern("fpr")?),
            index: Some(idx),
        })),
        _ => Err(Error::new(
            ErrorKind::InvalidOperand,
            format!(
                "expected FPP accumulator fr0..fr3/ac0..ac3, got `{}`",
                text.trim()
            ),
        )),
    }
}

fn parse_branch8_operand(text: &str, pc: u16) -> Result<Operand> {
    let target = eval_expr(text, pc)?;
    let base = i64::from(pc) + 2;
    let disp = target - base;
    if (disp & 1) != 0 {
        return Err(Error::new(
            ErrorKind::OutOfRange,
            "branch target must be word-aligned (even offset)",
        ));
    }
    let word_off = disp / 2;
    if !(-128..=127).contains(&word_off) {
        return Err(Error::new(
            ErrorKind::OutOfRange,
            format!("branch offset {word_off} words out of 8-bit signed range (-128..=127)"),
        ));
    }
    Ok(Operand::Expression(Expr::Integer(i128::from(disp))))
}

fn parse_sob_offset_operand(text: &str, pc: u16) -> Result<Operand> {
    let target = eval_expr(text, pc)?;
    let base = i64::from(pc) + 2;
    let disp = target - base;
    if (disp & 1) != 0 || disp > 0 {
        return Err(Error::new(
            ErrorKind::OutOfRange,
            "sob target must be an even backward address from PC+2",
        ));
    }
    let word_off = (-disp) / 2;
    if !(0..=63).contains(&word_off) {
        return Err(Error::new(
            ErrorKind::OutOfRange,
            format!("sob backward offset {word_off} words out of 6-bit range (0..=63)"),
        ));
    }
    Ok(Operand::Expression(Expr::Integer(i128::from(disp))))
}

fn parse_imm_operand(text: &str, pc: u16, max: u16) -> Result<Operand> {
    let val = eval_expr(text, pc)?;
    let u = u16::try_from(val).map_err(|_| {
        Error::new(
            ErrorKind::OutOfRange,
            format!("immediate {val} out of range 0..={max}"),
        )
    })?;
    if u > max {
        return Err(Error::new(
            ErrorKind::OutOfRange,
            format!("immediate {u} exceeds maximum {max}"),
        ));
    }
    Ok(Operand::Immediate(Expr::Integer(i128::from(u))))
}

#[derive(Debug, Clone, Copy)]
enum MnemonicKind {
    Nullary,
    DoubleOp,
    SingleOp,
    SingleFppOp,
    Branch8,
    RegDst,
    DstReg,
    Reg3,
    Sob,
    FppSrcAc,
    FppAcDst,
    FppIntSrcAc,
    FppAcIntDst,
    Imm8,
    Imm6,
    Imm3,
}

fn classify_mnemonic(mnemonic: &str) -> Option<(String, MnemonicKind)> {
    let lower = mnemonic.trim().to_ascii_lowercase();
    let kind = match lower.as_str() {
        "mov" | "cmp" | "bit" | "bic" | "bis" | "add" | "movb" | "cmpb" | "bitb" | "bicb"
        | "bisb" | "sub" => MnemonicKind::DoubleOp,

        "swab" | "clr" | "com" | "inc" | "dec" | "neg" | "adc" | "sbc" | "tst" | "ror" | "rol"
        | "asr" | "asl" | "sxt" | "clrb" | "comb" | "incb" | "decb" | "negb" | "adcb" | "sbcb"
        | "tstb" | "rorb" | "rolb" | "asrb" | "aslb" | "jmp" | "mtps" | "mfps" | "mfpi"
        | "mtpi" | "mfpd" | "mtpd" | "csm" | "tstset" | "wrtlck" | "ldfps" | "stfps" | "stst" => {
            MnemonicKind::SingleOp
        }

        "clrf" | "tstf" | "absf" | "negf" | "clrd" | "tstd" | "absd" | "negd" => {
            MnemonicKind::SingleFppOp
        }

        "br" | "bne" | "beq" | "bge" | "blt" | "bgt" | "ble" | "bpl" | "bmi" | "bhi" | "blos"
        | "bvc" | "bvs" | "bcc" | "bhis" | "bcs" | "blo" => MnemonicKind::Branch8,

        "jsr" | "xor" => MnemonicKind::RegDst,
        "mul" | "div" | "ash" | "ashc" => MnemonicKind::DstReg,
        "rts" | "fadd" | "fsub" | "fmul" | "fdiv" | "l2dr" | "l2d" | "l3dr" | "l3d" => {
            MnemonicKind::Reg3
        }
        "sob" => MnemonicKind::Sob,

        "mulf" | "modf" | "addf" | "ldf" | "subf" | "cmpf" | "divf" | "muld" | "modd" | "addd"
        | "ldd" | "subd" | "cmpd" | "divd" | "ldcfd" | "ldcdf" => MnemonicKind::FppSrcAc,

        "stf" | "std" | "stcfd" | "stcdf" => MnemonicKind::FppAcDst,
        "ldexp" | "ldcif" | "ldclf" | "ldcid" | "ldcld" => MnemonicKind::FppIntSrcAc,
        "stexp" | "stcfi" | "stcfl" | "stcdi" | "stcdl" => MnemonicKind::FppAcIntDst,

        "emt" | "trap" | "sys" => MnemonicKind::Imm8,
        "mark" | "xfc" => MnemonicKind::Imm6,
        "spl" => MnemonicKind::Imm3,

        "halt" | "wait" | "rti" | "bpt" | "iot" | "reset" | "rtt" | "mfpt" | "ldub" | "med"
        | "nop" | "clc" | "clv" | "clz" | "cln" | "ccc" | "sec" | "sev" | "sez" | "sen" | "scc"
        | "cfcc" | "setf" | "seti" | "setd" | "setl" | "movc" | "movrc" | "movtc" | "locc"
        | "skpc" | "scanc" | "spanc" | "cmpc" | "matc" | "addn" | "subn" | "cmpn" | "cvtnl"
        | "cvtpn" | "cvtnp" | "ashn" | "cvtln" | "addp" | "subp" | "cmpp" | "cvtpl" | "mulp"
        | "divp" | "ashp" | "cvtlp" | "movci" | "movrci" | "movtci" | "locci" | "skpci"
        | "scanci" | "spanci" | "cmpci" | "matci" | "addni" | "subni" | "cmpni" | "cvtnli"
        | "cvtpni" | "cvtnpi" | "ashni" | "cvtlni" | "addpi" | "subpi" | "cmppi" | "cvtpli"
        | "mulpi" | "divpi" | "ashpi" | "cvtlpi" => MnemonicKind::Nullary,

        _ => return None,
    };
    Some((lower, kind))
}

fn try_encode_directive(mn: &str, ops: &[&str], pc: u16) -> Result<Option<Vec<u8>>> {
    if mn.eq_ignore_ascii_case(".word")
        || mn.eq_ignore_ascii_case(".short")
        || mn.eq_ignore_ascii_case(".hword")
        || mn.eq_ignore_ascii_case("insn")
        || mn.eq_ignore_ascii_case("insn16")
    {
        if ops.is_empty() {
            return Err(Error::new(
                ErrorKind::Syntax,
                format!("`{mn}` requires at least one expression operand"),
            ));
        }
        let mut out = Vec::with_capacity(ops.len() * 2);
        for (idx, op) in ops.iter().enumerate() {
            let cur_pc = pc.wrapping_add(u16::try_from(idx * 2).unwrap_or(0));
            let word = i64_to_u16(eval_expr(op, cur_pc)?, mn)?;
            out.extend_from_slice(&word.to_le_bytes());
        }
        return Ok(Some(out));
    }
    if mn.eq_ignore_ascii_case(".byte") || mn.eq_ignore_ascii_case("insn8") {
        if ops.is_empty() {
            return Err(Error::new(
                ErrorKind::Syntax,
                format!("`{mn}` requires at least one byte expression"),
            ));
        }
        let mut out = Vec::with_capacity(ops.len());
        for (idx, op) in ops.iter().enumerate() {
            let cur_pc = pc.wrapping_add(u16::try_from(idx).unwrap_or(0));
            let val = eval_expr(op, cur_pc)?;
            let byte = if let Ok(u) = u8::try_from(val) {
                u
            } else if let Ok(s) = i8::try_from(val) {
                u8::from_le_bytes(s.to_le_bytes())
            } else {
                return Err(Error::new(
                    ErrorKind::OutOfRange,
                    format!("byte value {val} out of range"),
                ));
            };
            out.push(byte);
        }
        return Ok(Some(out));
    }
    Ok(None)
}

fn populate_fpp_operands(
    module: &mut AsmModule,
    canon: &str,
    kind: MnemonicKind,
    ops: &[&str],
    pc: u16,
    insn: &mut Instruction,
) -> Result<()> {
    let [first, second] = ops else {
        return Err(Error::new(
            ErrorKind::InvalidOperand,
            format!("`{canon}` requires 2 operands"),
        ));
    };
    match kind {
        MnemonicKind::FppSrcAc | MnemonicKind::FppIntSrcAc => {
            let is_fpp = matches!(kind, MnemonicKind::FppSrcAc);
            let (src_op, _) = parse_general_operand(module, first, pc, 2, is_fpp)?;
            insn.operands.push(src_op);
            insn.operands.push(parse_ac_operand(module, second)?);
        }
        _ => {
            let is_fpp = matches!(kind, MnemonicKind::FppAcDst);
            insn.operands.push(parse_ac_operand(module, first)?);
            let (dst_op, _) = parse_general_operand(module, second, pc, 2, is_fpp)?;
            insn.operands.push(dst_op);
        }
    }
    Ok(())
}

fn require_one<'a>(ops: &[&'a str], canon: &str, what: &str) -> Result<&'a str> {
    let [op] = ops else {
        return Err(Error::new(
            ErrorKind::InvalidOperand,
            format!("`{canon}` requires {what}"),
        ));
    };
    Ok(*op)
}

fn require_two<'a>(ops: &[&'a str], canon: &str, what: &str) -> Result<(&'a str, &'a str)> {
    let [a, b] = ops else {
        return Err(Error::new(
            ErrorKind::InvalidOperand,
            format!("`{canon}` requires {what}"),
        ));
    };
    Ok((*a, *b))
}

fn populate_operands(
    module: &mut AsmModule,
    canon: &str,
    kind: MnemonicKind,
    ops: &[&str],
    pc: u16,
    insn: &mut Instruction,
) -> Result<()> {
    match kind {
        MnemonicKind::Nullary => {
            if !ops.is_empty() {
                return Err(Error::new(
                    ErrorKind::InvalidOperand,
                    format!("`{canon}` takes no operands"),
                ));
            }
        }
        MnemonicKind::DoubleOp => {
            let (src_s, dst_s) = require_two(ops, canon, "2 operands")?;
            let (src_op, src_has_ext) = parse_general_operand(module, src_s, pc, 2, false)?;
            let dst_ext_offset = if src_has_ext { 4 } else { 2 };
            let (dst_op, _) = parse_general_operand(module, dst_s, pc, dst_ext_offset, false)?;
            insn.operands.push(src_op);
            insn.operands.push(dst_op);
        }
        MnemonicKind::SingleOp | MnemonicKind::SingleFppOp => {
            let dst_s = require_one(ops, canon, "1 operand")?;
            let is_fpp = matches!(kind, MnemonicKind::SingleFppOp);
            let (dst_op, _) = parse_general_operand(module, dst_s, pc, 2, is_fpp)?;
            insn.operands.push(dst_op);
        }
        MnemonicKind::Branch8 => {
            let target_s = require_one(ops, canon, "1 branch target operand")?;
            insn.operands.push(parse_branch8_operand(target_s, pc)?);
        }
        MnemonicKind::RegDst => {
            let (reg_s, dst_s) = require_two(ops, canon, "<reg>, <dst> operands")?;
            insn.operands.push(parse_gpr_operand(module, reg_s)?);
            let (dst_op, _) = parse_general_operand(module, dst_s, pc, 2, false)?;
            insn.operands.push(dst_op);
        }
        MnemonicKind::DstReg => {
            let (src_s, reg_s) = require_two(ops, canon, "<src>, <reg> operands")?;
            let (src_op, _) = parse_general_operand(module, src_s, pc, 2, false)?;
            insn.operands.push(src_op);
            insn.operands.push(parse_gpr_operand(module, reg_s)?);
        }
        MnemonicKind::Reg3 => {
            let reg_s = require_one(ops, canon, "1 register operand")?;
            insn.operands.push(parse_gpr_operand(module, reg_s)?);
        }
        MnemonicKind::Sob => {
            let (reg_s, target_s) = require_two(ops, canon, "<reg>, <target> operands")?;
            insn.operands.push(parse_gpr_operand(module, reg_s)?);
            insn.operands.push(parse_sob_offset_operand(target_s, pc)?);
        }
        MnemonicKind::FppSrcAc
        | MnemonicKind::FppIntSrcAc
        | MnemonicKind::FppAcDst
        | MnemonicKind::FppAcIntDst => {
            populate_fpp_operands(module, canon, kind, ops, pc, insn)?;
        }
        MnemonicKind::Imm8 | MnemonicKind::Imm6 | MnemonicKind::Imm3 => {
            let imm_s = require_one(ops, canon, "1 immediate operand")?;
            let max = match kind {
                MnemonicKind::Imm8 => 255,
                MnemonicKind::Imm6 => 63,
                _ => 7,
            };
            insn.operands.push(parse_imm_operand(imm_s, pc, max)?);
        }
    }
    Ok(())
}

pub(crate) fn encode_at_impl(mnemonic: &str, operands: &str, pc: u16) -> Result<Vec<u8>> {
    let mn = mnemonic.trim();
    if mn.is_empty() {
        return Err(Error::new(ErrorKind::InvalidMnemonic, "empty mnemonic"));
    }
    let ops = split_operands(operands)?;
    if let Some(raw) = try_encode_directive(mn, &ops, pc)? {
        return Ok(raw);
    }

    let Some((canon, kind)) = classify_mnemonic(mn) else {
        return Err(Error::new(
            ErrorKind::InvalidMnemonic,
            format!("unknown PDP-11 mnemonic `{mn}`"),
        ));
    };

    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Pdp11));
    let mut insn = Instruction::new(0, module.intern(&canon)?);
    populate_operands(&mut module, &canon, kind, &ops, pc, &mut insn)?;
    backend()
        .encode_instruction(&module, &insn)
        .map_err(Error::from)
}
