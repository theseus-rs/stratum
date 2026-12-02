use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, Error, Expr, Instruction, InstructionEncoding, MemoryOperand, Operand, Register,
    Result,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reg {
    D(u8),
    A(u8),
    Mdr,
    Psw,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mem {
    Indirect(u8),
    Disp(u8, i128),
    Indexed(u8, u8),
    Abs(i128),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedOp {
    Reg(Reg),
    Imm(i128),
    Mem(Mem),
}

pub(crate) fn encode(module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
    let mnem = module.resolve(instruction.mnemonic)?.to_ascii_lowercase();
    let ops = parse_operands(module, &instruction.operands)?;
    match mnem.as_str() {
        "insn8" => encode_insn8(&ops),
        "rti" => encode_zero(&ops, &[0xEB]),
        "nop" => encode_zero(&ops, &[0xF6]),
        "rts" => encode_zero(&ops, &[0xFE]),
        "break" => encode_zero(&ops, &[0xFF]),
        "syscall" => encode_zero(&ops, &[0xF0, 0x10]),
        "extx" | "extxu" | "extxb" | "extxbu" | "rol" | "ror" | "asr" | "lsr" | "ext" | "not" => {
            encode_unary_d(&mnem, &ops)
        }
        "blt" | "bgt" | "bge" | "ble" | "bcs" | "bhi" | "bcc" | "bls" | "beq" | "bne" | "bra" => {
            encode_short_branch(&mnem, &ops)
        }
        "bltx" | "bgtx" | "bgex" | "blex" | "bcsx" | "bhix" | "bccx" | "blsx" | "beqx" | "bnex"
        | "bvcx" | "bvsx" | "bncx" | "bnsx" | "bvc" | "bvs" | "bnc" | "bns" => {
            encode_ext_branch(&mnem, &ops)
        }
        "jmp" | "jsr" => encode_jump_call(&mnem, &ops),
        "mov" => encode_mov(&ops),
        "movb" => encode_movb(&ops),
        "movbu" => encode_movbu(&ops),
        "movx" => encode_movx(&ops),
        "add" => encode_add(&ops),
        "sub" => encode_sub(&ops),
        "cmp" => encode_cmp(&ops),
        "addc" | "subc" | "mul" | "mulu" | "divu" => encode_d_d_alu(&mnem, &ops),
        "addnf" => encode_addnf(&ops),
        "and" | "or" | "xor" | "btst" => encode_logic(&mnem, &ops),
        "bset" | "bclr" => encode_bit_mem(&mnem, &ops),
        _ => Err(Error::Unsupported("instruction")),
    }
}

fn parse_operands(module: &AsmModule, operands: &[Operand]) -> Result<Vec<ParsedOp>> {
    let mut out = Vec::with_capacity(operands.len());
    for op in operands {
        out.push(parse_operand(module, op)?);
    }
    Ok(out)
}

fn parse_operand(module: &AsmModule, op: &Operand) -> Result<ParsedOp> {
    match op {
        Operand::Register(reg) => Ok(ParsedOp::Reg(parse_reg(module, *reg)?)),
        Operand::Immediate(Expr::Integer(v)) | Operand::Expression(Expr::Integer(v)) => {
            Ok(ParsedOp::Imm(*v))
        }
        Operand::Immediate(_) | Operand::Expression(_) => {
            Err(Error::Unsupported("non-constant expression"))
        }
        Operand::Memory(mem) => Ok(ParsedOp::Mem(parse_mem(module, mem)?)),
        _ => Err(Error::Unsupported("operand kind")),
    }
}

fn parse_reg(module: &AsmModule, reg: Register) -> Result<Reg> {
    match module.resolve(reg.name)?.to_ascii_lowercase().as_str() {
        "d0" => Ok(Reg::D(0)),
        "d1" => Ok(Reg::D(1)),
        "d2" => Ok(Reg::D(2)),
        "d3" => Ok(Reg::D(3)),
        "a0" => Ok(Reg::A(0)),
        "a1" => Ok(Reg::A(1)),
        "a2" => Ok(Reg::A(2)),
        "a3" => Ok(Reg::A(3)),
        "mdr" => Ok(Reg::Mdr),
        "psw" => Ok(Reg::Psw),
        _ => Err(Error::Unsupported("register")),
    }
}

fn parse_mem(module: &AsmModule, mem: &MemoryOperand) -> Result<Mem> {
    if mem.scale != 1 {
        return Err(Error::Unsupported("memory scale"));
    }
    match (mem.base, mem.index, &mem.displacement) {
        (Some(base), None, None) => match parse_reg(module, base)? {
            Reg::A(am) => Ok(Mem::Indirect(am)),
            _ => Err(Error::Unsupported("memory base register")),
        },
        (Some(base), None, Some(Expr::Integer(disp))) => match parse_reg(module, base)? {
            Reg::A(am) => Ok(Mem::Disp(am, *disp)),
            _ => Err(Error::Unsupported("memory base register")),
        },
        (Some(base), Some(index), None) => {
            match (parse_reg(module, base)?, parse_reg(module, index)?) {
                (Reg::A(am), Reg::D(di)) => Ok(Mem::Indexed(di, am)),
                _ => Err(Error::Unsupported("indexed memory registers")),
            }
        }
        (None, None, Some(Expr::Integer(addr))) => Ok(Mem::Abs(*addr)),
        _ => Err(Error::Unsupported("memory addressing mode")),
    }
}

fn to_s8(v: i128) -> Result<u8> {
    i8::try_from(v)
        .map(i8::cast_unsigned)
        .map_err(|_| Error::ValueOutOfRange("s8"))
}

fn to_u8(v: i128) -> Result<u8> {
    u8::try_from(v).map_err(|_| Error::ValueOutOfRange("u8"))
}

fn to_u16(v: i128) -> Result<[u8; 2]> {
    u16::try_from(v)
        .map(u16::to_le_bytes)
        .map_err(|_| Error::ValueOutOfRange("u16"))
}

fn to_i24(v: i128) -> Result<[u8; 3]> {
    let bits = if v < 0 {
        let neg = u32::try_from(v + 0x0100_0000).map_err(|_| Error::ValueOutOfRange("i24"))?;
        if neg < 0x0080_0000 {
            return Err(Error::ValueOutOfRange("i24"));
        }
        neg
    } else {
        let pos = u32::try_from(v).map_err(|_| Error::ValueOutOfRange("i24"))?;
        if pos > 0x00FF_FFFF {
            return Err(Error::ValueOutOfRange("i24"));
        }
        pos
    };
    let [b0, b1, b2, _] = bits.to_le_bytes();
    Ok([b0, b1, b2])
}

fn to_a24(v: i128) -> Result<[u8; 3]> {
    let pos = u32::try_from(v).map_err(|_| Error::ValueOutOfRange("a24"))?;
    if pos > 0x00FF_FFFF {
        return Err(Error::ValueOutOfRange("a24"));
    }
    let [b0, b1, b2, _] = pos.to_le_bytes();
    Ok([b0, b1, b2])
}

fn encode_zero(ops: &[ParsedOp], bytes: &[u8]) -> Result<Vec<u8>> {
    if !ops.is_empty() {
        return Err(Error::Malformed("operand count"));
    }
    Ok(bytes.to_vec())
}

fn encode_insn8(ops: &[ParsedOp]) -> Result<Vec<u8>> {
    let [op] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let ParsedOp::Imm(v) = *op else {
        return Err(Error::Unsupported("insn8 operand"));
    };
    Ok(vec![to_u8(v)?])
}

fn encode_unary_d(mnem: &str, ops: &[ParsedOp]) -> Result<Vec<u8>> {
    let [op] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let ParsedOp::Reg(Reg::D(dn)) = *op else {
        return Err(Error::Unsupported("operand form"));
    };
    Ok(match mnem {
        "extx" => vec![0xB0 | dn],
        "extxu" => vec![0xB4 | dn],
        "extxb" => vec![0xB8 | dn],
        "extxbu" => vec![0xBC | dn],
        "rol" => vec![0xF3, 0x30 | dn],
        "ror" => vec![0xF3, 0x34 | dn],
        "asr" => vec![0xF3, 0x38 | dn],
        "lsr" => vec![0xF3, 0x3C | dn],
        "ext" => vec![0xF3, 0xC1 | (dn << 2)],
        _ => vec![0xF3, 0xE4 | dn],
    })
}

fn encode_short_branch(mnem: &str, ops: &[ParsedOp]) -> Result<Vec<u8>> {
    let [op] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let ParsedOp::Imm(v) = *op else {
        return Err(Error::Unsupported("operand form"));
    };
    let opcode = match mnem {
        "blt" => 0xE0,
        "bgt" => 0xE1,
        "bge" => 0xE2,
        "ble" => 0xE3,
        "bcs" => 0xE4,
        "bhi" => 0xE5,
        "bcc" => 0xE6,
        "bls" => 0xE7,
        "beq" => 0xE8,
        "bne" => 0xE9,
        _ => 0xEA,
    };
    Ok(vec![opcode, to_s8(v)?])
}

fn encode_ext_branch(mnem: &str, ops: &[ParsedOp]) -> Result<Vec<u8>> {
    let [op] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let ParsedOp::Imm(v) = *op else {
        return Err(Error::Unsupported("operand form"));
    };
    let b1 = match mnem {
        "bltx" => 0xE0,
        "bgtx" => 0xE1,
        "bgex" => 0xE2,
        "blex" => 0xE3,
        "bcsx" => 0xE4,
        "bhix" => 0xE5,
        "bccx" => 0xE6,
        "blsx" => 0xE7,
        "beqx" => 0xE8,
        "bnex" => 0xE9,
        "bvcx" => 0xEC,
        "bvsx" => 0xED,
        "bncx" => 0xEE,
        "bnsx" => 0xEF,
        "bvc" => 0xFC,
        "bvs" => 0xFD,
        "bnc" => 0xFE,
        _ => 0xFF,
    };
    Ok(vec![0xF5, b1, to_s8(v)?])
}

fn encode_jump_call(mnem: &str, ops: &[ParsedOp]) -> Result<Vec<u8>> {
    let [op] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let is_jsr = mnem == "jsr";
    match *op {
        ParsedOp::Mem(Mem::Indirect(an)) => {
            let base = u8::from(is_jsr);
            Ok(vec![0xF0, base | (an << 2)])
        }
        ParsedOp::Imm(v) => {
            if let Ok(s16) = i16::try_from(v) {
                let [lo, hi] = s16.to_le_bytes();
                let op0 = if is_jsr { 0xFD } else { 0xFC };
                Ok(vec![op0, lo, hi])
            } else {
                let [b0, b1, b2] = to_i24(v)?;
                let op1 = if is_jsr { 0xE1 } else { 0xE0 };
                Ok(vec![0xF4, op1, b0, b1, b2])
            }
        }
        _ => Err(Error::Unsupported("operand form")),
    }
}

fn encode_disp(prefix: Option<u8>, short_op: u8, f7_op: u8, f4_op: u8, d: i128) -> Result<Vec<u8>> {
    if let Ok(s8) = i8::try_from(d) {
        let mut out = Vec::with_capacity(3);
        if let Some(p) = prefix {
            out.push(p);
        }
        out.push(short_op);
        out.push(s8.cast_unsigned());
        Ok(out)
    } else if let Ok(s16) = i16::try_from(d) {
        let [lo, hi] = s16.to_le_bytes();
        Ok(vec![0xF7, f7_op, lo, hi])
    } else {
        let [b0, b1, b2] = to_i24(d)?;
        Ok(vec![0xF4, f4_op, b0, b1, b2])
    }
}

fn encode_abs(prefix: Option<u8>, short_op: u8, f4_op: u8, addr: i128) -> Result<Vec<u8>> {
    if let Ok(u16_val) = u16::try_from(addr) {
        let [lo, hi] = u16_val.to_le_bytes();
        let mut out = Vec::with_capacity(4);
        if let Some(p) = prefix {
            out.push(p);
        }
        out.push(short_op);
        out.push(lo);
        out.push(hi);
        Ok(out)
    } else {
        let [b0, b1, b2] = to_a24(addr)?;
        Ok(vec![0xF4, f4_op, b0, b1, b2])
    }
}

fn encode_mov(ops: &[ParsedOp]) -> Result<Vec<u8>> {
    let [src, dst] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    match (*src, *dst) {
        (ParsedOp::Reg(Reg::D(dn)), ParsedOp::Reg(Reg::D(dm))) => {
            if dn == dm {
                return Err(Error::Unsupported("mov dn, dn"));
            }
            Ok(vec![0x80 | (dn << 2) | dm])
        }
        (ParsedOp::Reg(Reg::D(dn)), ParsedOp::Reg(Reg::A(am))) => {
            Ok(vec![0xF2, 0x30 | (dn << 2) | am])
        }
        (ParsedOp::Reg(Reg::A(an)), ParsedOp::Reg(Reg::A(am))) => {
            Ok(vec![0xF2, 0x70 | (an << 2) | am])
        }
        (ParsedOp::Reg(Reg::A(an)), ParsedOp::Reg(Reg::D(dm))) => {
            Ok(vec![0xF2, 0xF0 | (an << 2) | dm])
        }
        (ParsedOp::Reg(Reg::D(dn)), ParsedOp::Reg(Reg::Mdr)) => Ok(vec![0xF3, 0xC0 | (dn << 2)]),
        (ParsedOp::Reg(Reg::D(dn)), ParsedOp::Reg(Reg::Psw)) => Ok(vec![0xF3, 0xD0 | (dn << 2)]),
        (ParsedOp::Reg(Reg::Mdr), ParsedOp::Reg(Reg::D(dn))) => Ok(vec![0xF3, 0xE0 | dn]),
        (ParsedOp::Reg(Reg::Psw), ParsedOp::Reg(Reg::D(dn))) => Ok(vec![0xF3, 0xF0 | dn]),
        (ParsedOp::Imm(v), ParsedOp::Reg(Reg::D(dn))) => encode_mov_imm_d(v, dn),
        (ParsedOp::Imm(v), ParsedOp::Reg(Reg::A(an))) => encode_u16_or_i24(0xDC | an, 0x74 | an, v),
        _ => encode_mov_mem(*src, *dst),
    }
}

fn encode_mov_imm_d(v: i128, dn: u8) -> Result<Vec<u8>> {
    if let Ok(s8) = i8::try_from(v) {
        Ok(vec![0x80 | (dn << 2) | dn, s8.cast_unsigned()])
    } else if let Ok(s16) = i16::try_from(v) {
        let [lo, hi] = s16.to_le_bytes();
        Ok(vec![0xF8 | dn, lo, hi])
    } else {
        let [b0, b1, b2] = to_i24(v)?;
        Ok(vec![0xF4, 0x70 | dn, b0, b1, b2])
    }
}

fn encode_mov_mem(src: ParsedOp, dst: ParsedOp) -> Result<Vec<u8>> {
    match (src, dst) {
        (ParsedOp::Reg(Reg::D(dn)), ParsedOp::Mem(Mem::Indirect(am))) => Ok(vec![(am << 2) | dn]),
        (ParsedOp::Reg(Reg::A(an)), ParsedOp::Mem(Mem::Indirect(am))) => {
            Ok(vec![0x50 | (am << 2) | an, 0x00])
        }
        (ParsedOp::Mem(Mem::Indirect(am)), ParsedOp::Reg(Reg::D(dn))) => {
            Ok(vec![0x20 | (am << 2) | dn])
        }
        (ParsedOp::Mem(Mem::Indirect(am)), ParsedOp::Reg(Reg::A(an))) => {
            Ok(vec![0x70 | (am << 2) | an, 0x00])
        }
        (ParsedOp::Reg(Reg::D(dn)), ParsedOp::Mem(Mem::Disp(am, d))) => {
            let r = (am << 2) | dn;
            encode_disp(None, 0x40 | r, 0x80 | r, r, d)
        }
        (ParsedOp::Reg(Reg::A(an)), ParsedOp::Mem(Mem::Disp(am, d))) => {
            let r = (am << 2) | an;
            encode_disp(None, 0x50 | r, 0xA0 | r, 0x10 | r, d)
        }
        (ParsedOp::Mem(Mem::Disp(am, d)), ParsedOp::Reg(Reg::D(dn))) => {
            let r = (am << 2) | dn;
            encode_disp(None, 0x60 | r, 0xC0 | r, 0x80 | r, d)
        }
        (ParsedOp::Mem(Mem::Disp(am, d)), ParsedOp::Reg(Reg::A(an))) => {
            let r = (am << 2) | an;
            encode_disp(None, 0x70 | r, 0xB0 | r, 0xF0 | r, d)
        }
        (ParsedOp::Mem(Mem::Indexed(di, am)), ParsedOp::Reg(Reg::A(an))) => {
            Ok(vec![0xF1, (di << 4) | (am << 2) | an])
        }
        (ParsedOp::Mem(Mem::Indexed(di, am)), ParsedOp::Reg(Reg::D(dn))) => {
            Ok(vec![0xF1, 0x40 | (di << 4) | (am << 2) | dn])
        }
        (ParsedOp::Reg(Reg::A(an)), ParsedOp::Mem(Mem::Indexed(di, am))) => {
            Ok(vec![0xF1, 0x80 | (di << 4) | (am << 2) | an])
        }
        (ParsedOp::Reg(Reg::D(dn)), ParsedOp::Mem(Mem::Indexed(di, am))) => {
            Ok(vec![0xF1, 0xC0 | (di << 4) | (am << 2) | dn])
        }
        (ParsedOp::Reg(Reg::D(dn)), ParsedOp::Mem(Mem::Abs(addr))) => {
            encode_abs(None, 0xC0 | dn, 0x40 | dn, addr)
        }
        (ParsedOp::Mem(Mem::Abs(addr)), ParsedOp::Reg(Reg::D(dn))) => {
            encode_abs(None, 0xC8 | dn, 0xC0 | dn, addr)
        }
        (ParsedOp::Reg(Reg::A(an)), ParsedOp::Mem(Mem::Abs(addr))) => {
            encode_abs(Some(0xF7), 0x20 | an, 0x50 | an, addr)
        }
        (ParsedOp::Mem(Mem::Abs(addr)), ParsedOp::Reg(Reg::A(an))) => {
            encode_abs(Some(0xF7), 0x30 | an, 0xD0 | an, addr)
        }
        _ => Err(Error::Unsupported("operand form")),
    }
}

fn encode_movb(ops: &[ParsedOp]) -> Result<Vec<u8>> {
    let [src, dst] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    match (*src, *dst) {
        (ParsedOp::Reg(Reg::D(dn)), ParsedOp::Mem(Mem::Indirect(am))) => {
            Ok(vec![0x10 | (am << 2) | dn])
        }
        (ParsedOp::Mem(Mem::Indirect(am)), ParsedOp::Reg(Reg::D(dn))) => {
            Ok(vec![0xF5, 0x20 | (am << 2) | dn, 0x00])
        }
        (ParsedOp::Reg(Reg::D(dn)), ParsedOp::Mem(Mem::Disp(am, d))) => {
            let r = (am << 2) | dn;
            encode_disp(Some(0xF5), 0x10 | r, 0x90 | r, 0x20 | r, d)
        }
        (ParsedOp::Mem(Mem::Disp(am, d)), ParsedOp::Reg(Reg::D(dn))) => {
            let r = (am << 2) | dn;
            encode_disp(Some(0xF5), 0x20 | r, 0xD0 | r, 0xA0 | r, d)
        }
        (ParsedOp::Mem(Mem::Indexed(di, am)), ParsedOp::Reg(Reg::D(dn))) => {
            Ok(vec![0xF0, 0x40 | (di << 4) | (am << 2) | dn])
        }
        (ParsedOp::Reg(Reg::D(dn)), ParsedOp::Mem(Mem::Indexed(di, am))) => {
            Ok(vec![0xF0, 0xC0 | (di << 4) | (am << 2) | dn])
        }
        (ParsedOp::Reg(Reg::D(dn)), ParsedOp::Mem(Mem::Abs(addr))) => {
            encode_abs(None, 0xC4 | dn, 0x44 | dn, addr)
        }
        (ParsedOp::Mem(Mem::Abs(addr)), ParsedOp::Reg(Reg::D(dn))) => {
            let [b0, b1, b2] = to_a24(addr)?;
            Ok(vec![0xF4, 0xC4 | dn, b0, b1, b2])
        }
        _ => Err(Error::Unsupported("operand form")),
    }
}

fn encode_movbu(ops: &[ParsedOp]) -> Result<Vec<u8>> {
    let [src, dst] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    match (*src, *dst) {
        (ParsedOp::Mem(Mem::Indirect(am)), ParsedOp::Reg(Reg::D(dn))) => {
            Ok(vec![0x30 | (am << 2) | dn])
        }
        (ParsedOp::Mem(Mem::Disp(am, d)), ParsedOp::Reg(Reg::D(dn))) => {
            let r = (am << 2) | dn;
            encode_disp(Some(0xF5), 0x30 | r, 0x50 | r, 0x90 | r, d)
        }
        (ParsedOp::Mem(Mem::Indexed(di, am)), ParsedOp::Reg(Reg::D(dn))) => {
            Ok(vec![0xF0, 0x80 | (di << 4) | (am << 2) | dn])
        }
        (ParsedOp::Mem(Mem::Abs(addr)), ParsedOp::Reg(Reg::D(dn))) => {
            encode_abs(None, 0xCC | dn, 0xC8 | dn, addr)
        }
        _ => Err(Error::Unsupported("operand form")),
    }
}

fn encode_movx(ops: &[ParsedOp]) -> Result<Vec<u8>> {
    let [src, dst] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    match (*src, *dst) {
        (ParsedOp::Reg(Reg::D(dn)), ParsedOp::Mem(Mem::Indirect(am))) => {
            Ok(vec![0xF5, 0x50 | (am << 2) | dn, 0x00])
        }
        (ParsedOp::Mem(Mem::Indirect(am)), ParsedOp::Reg(Reg::D(dn))) => {
            Ok(vec![0xF5, 0x70 | (am << 2) | dn, 0x00])
        }
        (ParsedOp::Reg(Reg::D(dn)), ParsedOp::Mem(Mem::Disp(am, d))) => {
            let r = (am << 2) | dn;
            encode_disp(Some(0xF5), 0x50 | r, 0x60 | r, 0x30 | r, d)
        }
        (ParsedOp::Mem(Mem::Disp(am, d)), ParsedOp::Reg(Reg::D(dn))) => {
            let r = (am << 2) | dn;
            encode_disp(Some(0xF5), 0x70 | r, 0x70 | r, 0xB0 | r, d)
        }
        _ => Err(Error::Unsupported("operand form")),
    }
}

fn encode_s8_s16_i24(s8_op: u8, f7_op: u8, f4_op: u8, v: i128) -> Result<Vec<u8>> {
    if let Ok(s8) = i8::try_from(v) {
        Ok(vec![s8_op, s8.cast_unsigned()])
    } else if let Ok(s16) = i16::try_from(v) {
        let [lo, hi] = s16.to_le_bytes();
        Ok(vec![0xF7, f7_op, lo, hi])
    } else {
        let [b0, b1, b2] = to_i24(v)?;
        Ok(vec![0xF4, f4_op, b0, b1, b2])
    }
}

fn encode_u16_or_i24(u16_op: u8, f4_op: u8, v: i128) -> Result<Vec<u8>> {
    if let Ok(u16_val) = u16::try_from(v) {
        let [lo, hi] = u16_val.to_le_bytes();
        Ok(vec![u16_op, lo, hi])
    } else {
        let [b0, b1, b2] = to_i24(v)?;
        Ok(vec![0xF4, f4_op, b0, b1, b2])
    }
}

fn encode_f7_u16_or_i24(f7_op: u8, f4_op: u8, v: i128) -> Result<Vec<u8>> {
    if let Ok(u16_val) = u16::try_from(v) {
        let [lo, hi] = u16_val.to_le_bytes();
        Ok(vec![0xF7, f7_op, lo, hi])
    } else {
        let [b0, b1, b2] = to_i24(v)?;
        Ok(vec![0xF4, f4_op, b0, b1, b2])
    }
}

fn encode_add(ops: &[ParsedOp]) -> Result<Vec<u8>> {
    let [src, dst] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    match (*src, *dst) {
        (ParsedOp::Reg(Reg::D(dn)), ParsedOp::Reg(Reg::D(dm))) => Ok(vec![0x90 | (dn << 2) | dm]),
        (ParsedOp::Reg(Reg::D(dn)), ParsedOp::Reg(Reg::A(am))) => Ok(vec![0xF2, (dn << 2) | am]),
        (ParsedOp::Reg(Reg::A(an)), ParsedOp::Reg(Reg::A(am))) => {
            Ok(vec![0xF2, 0x40 | (an << 2) | am])
        }
        (ParsedOp::Reg(Reg::A(an)), ParsedOp::Reg(Reg::D(dm))) => {
            Ok(vec![0xF2, 0xC0 | (an << 2) | dm])
        }
        (ParsedOp::Imm(v), ParsedOp::Reg(Reg::A(an))) => {
            encode_s8_s16_i24(0xD0 | an, 0x08 | an, 0x64 | an, v)
        }
        (ParsedOp::Imm(v), ParsedOp::Reg(Reg::D(dn))) => {
            encode_s8_s16_i24(0xD4 | dn, 0x18 | dn, 0x60 | dn, v)
        }
        _ => Err(Error::Unsupported("operand form")),
    }
}

fn encode_sub(ops: &[ParsedOp]) -> Result<Vec<u8>> {
    let [src, dst] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    match (*src, *dst) {
        (ParsedOp::Reg(Reg::D(dn)), ParsedOp::Reg(Reg::D(dm))) => Ok(vec![0xA0 | (dn << 2) | dm]),
        (ParsedOp::Reg(Reg::D(dn)), ParsedOp::Reg(Reg::A(am))) => {
            Ok(vec![0xF2, 0x10 | (dn << 2) | am])
        }
        (ParsedOp::Reg(Reg::A(an)), ParsedOp::Reg(Reg::A(am))) => {
            Ok(vec![0xF2, 0x50 | (an << 2) | am])
        }
        (ParsedOp::Reg(Reg::A(an)), ParsedOp::Reg(Reg::D(dm))) => {
            Ok(vec![0xF2, 0xD0 | (an << 2) | dm])
        }
        (ParsedOp::Imm(v), ParsedOp::Reg(Reg::D(dn))) => {
            encode_f7_u16_or_i24(0x1C | dn, 0x68 | dn, v)
        }
        (ParsedOp::Imm(v), ParsedOp::Reg(Reg::A(an))) => {
            encode_f7_u16_or_i24(0x0C | an, 0x6C | an, v)
        }
        _ => Err(Error::Unsupported("operand form")),
    }
}

fn encode_cmp(ops: &[ParsedOp]) -> Result<Vec<u8>> {
    let [src, dst] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    match (*src, *dst) {
        (ParsedOp::Reg(Reg::D(dn)), ParsedOp::Reg(Reg::D(dm))) => {
            Ok(vec![0xF3, 0x90 | (dn << 2) | dm])
        }
        (ParsedOp::Reg(Reg::D(dn)), ParsedOp::Reg(Reg::A(am))) => {
            Ok(vec![0xF2, 0x20 | (dn << 2) | am])
        }
        (ParsedOp::Reg(Reg::A(an)), ParsedOp::Reg(Reg::A(am))) => {
            Ok(vec![0xF2, 0x60 | (an << 2) | am])
        }
        (ParsedOp::Reg(Reg::A(an)), ParsedOp::Reg(Reg::D(dm))) => {
            Ok(vec![0xF2, 0xE0 | (an << 2) | dm])
        }
        (ParsedOp::Imm(v), ParsedOp::Reg(Reg::D(dn))) => {
            encode_s8_s16_i24(0xD8 | dn, 0x48 | dn, 0x78 | dn, v)
        }
        (ParsedOp::Imm(v), ParsedOp::Reg(Reg::A(an))) => encode_u16_or_i24(0xEC | an, 0x7C | an, v),
        _ => Err(Error::Unsupported("operand form")),
    }
}

fn encode_d_d_alu(mnem: &str, ops: &[ParsedOp]) -> Result<Vec<u8>> {
    let [src, dst] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let (ParsedOp::Reg(Reg::D(dn)), ParsedOp::Reg(Reg::D(dm))) = (*src, *dst) else {
        return Err(Error::Unsupported("operand form"));
    };
    let (prefix, base) = match mnem {
        "addc" => (0xF2, 0x80),
        "subc" => (0xF2, 0x90),
        "mul" => (0xF3, 0x40),
        "mulu" => (0xF3, 0x50),
        _ => (0xF3, 0x60),
    };
    Ok(vec![prefix, base | (dn << 2) | dm])
}

fn encode_addnf(ops: &[ParsedOp]) -> Result<Vec<u8>> {
    let [src, dst] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let (ParsedOp::Imm(v), ParsedOp::Reg(Reg::A(an))) = (*src, *dst) else {
        return Err(Error::Unsupported("operand form"));
    };
    Ok(vec![0xF5, 0x0C | an, to_s8(v)?])
}

fn encode_logic(mnem: &str, ops: &[ParsedOp]) -> Result<Vec<u8>> {
    let [src, dst] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    match (mnem, *src, *dst) {
        ("and", ParsedOp::Reg(Reg::D(dn)), ParsedOp::Reg(Reg::D(dm))) => {
            Ok(vec![0xF3, (dn << 2) | dm])
        }
        ("or", ParsedOp::Reg(Reg::D(dn)), ParsedOp::Reg(Reg::D(dm))) => {
            Ok(vec![0xF3, 0x10 | (dn << 2) | dm])
        }
        ("xor", ParsedOp::Reg(Reg::D(dn)), ParsedOp::Reg(Reg::D(dm))) => {
            Ok(vec![0xF3, 0x20 | (dn << 2) | dm])
        }
        ("and", ParsedOp::Imm(v), ParsedOp::Reg(Reg::D(dn))) => encode_u8_or_u16(dn, dn, v),
        ("btst", ParsedOp::Imm(v), ParsedOp::Reg(Reg::D(dn))) => {
            encode_u8_or_u16(0x04 | dn, 0x04 | dn, v)
        }
        ("or", ParsedOp::Imm(v), ParsedOp::Reg(Reg::D(dn))) => {
            encode_u8_or_u16(0x08 | dn, 0x40 | dn, v)
        }
        ("xor", ParsedOp::Imm(v), ParsedOp::Reg(Reg::D(dn))) => {
            let [lo, hi] = to_u16(v)?;
            Ok(vec![0xF7, 0x4C | dn, lo, hi])
        }
        ("and", ParsedOp::Imm(v), ParsedOp::Reg(Reg::Psw)) => {
            let [lo, hi] = to_u16(v)?;
            Ok(vec![0xF7, 0x10, lo, hi])
        }
        ("or", ParsedOp::Imm(v), ParsedOp::Reg(Reg::Psw)) => {
            let [lo, hi] = to_u16(v)?;
            Ok(vec![0xF7, 0x14, lo, hi])
        }
        _ => Err(Error::Unsupported("operand form")),
    }
}

fn encode_u8_or_u16(f5_op: u8, f7_op: u8, v: i128) -> Result<Vec<u8>> {
    if let Ok(u8_val) = u8::try_from(v) {
        Ok(vec![0xF5, f5_op, u8_val])
    } else {
        let [lo, hi] = to_u16(v)?;
        Ok(vec![0xF7, f7_op, lo, hi])
    }
}

fn encode_bit_mem(mnem: &str, ops: &[ParsedOp]) -> Result<Vec<u8>> {
    let [src, dst] = ops else {
        return Err(Error::Malformed("operand count"));
    };
    let (ParsedOp::Reg(Reg::D(dn)), ParsedOp::Mem(Mem::Indirect(am))) = (*src, *dst) else {
        return Err(Error::Unsupported("operand form"));
    };
    let base = if mnem == "bset" { 0x20 } else { 0x30 };
    Ok(vec![0xF0, base | (am << 2) | dn])
}

// ---------------------------------------------------------------------------
// Decoder
// ---------------------------------------------------------------------------

pub(crate) fn decode(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let Some(&b0) = bytes.first() else {
        return Ok(None);
    };
    let decoded = match b0 {
        0xF0 => decode_f0(module, bytes)?,
        0xF1 => decode_f1(module, bytes)?,
        0xF2 => decode_f2(module, bytes)?,
        0xF3 => decode_f3(module, bytes)?,
        0xF4 => decode_f4(module, bytes)?,
        0xF5 => decode_f5(module, bytes)?,
        0xF7 => decode_f7(module, bytes)?,
        _ => decode_primary(module, b0, bytes)?,
    };
    if let Some(res) = decoded {
        Ok(Some(res))
    } else {
        Ok(Some(make_raw_byte(module, b0)?))
    }
}

fn make_insn(
    module: &mut AsmModule,
    opcode: u8,
    mnem: &str,
    operands: Vec<Operand>,
    raw: &[u8],
) -> Result<(Instruction, usize)> {
    let mut insn = Instruction::new(u32::from(opcode), module.intern(mnem)?);
    insn.operands = operands;
    insn.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok((insn, raw.len()))
}

fn make_raw_byte(module: &mut AsmModule, byte: u8) -> Result<(Instruction, usize)> {
    let mut insn = Instruction::new(u32::from(byte), module.intern("insn8")?);
    insn.operands = vec![Operand::Immediate(Expr::Integer(i128::from(byte)))];
    insn.encoding = Some(InstructionEncoding {
        bytes: vec![byte],
        canonical: false,
    });
    Ok((insn, 1))
}

fn reg_d(module: &mut AsmModule, idx: u8) -> Result<Register> {
    let name = match idx & 3 {
        0 => "d0",
        1 => "d1",
        2 => "d2",
        _ => "d3",
    };
    Ok(Register {
        name: module.intern(name)?,
        class: None,
        index: Some(u16::from(idx & 3)),
    })
}

fn reg_a(module: &mut AsmModule, idx: u8) -> Result<Register> {
    let name = match idx & 3 {
        0 => "a0",
        1 => "a1",
        2 => "a2",
        _ => "a3",
    };
    Ok(Register {
        name: module.intern(name)?,
        class: None,
        index: Some(u16::from(idx & 3)),
    })
}

fn reg_named(module: &mut AsmModule, name: &str) -> Result<Register> {
    Ok(Register {
        name: module.intern(name)?,
        class: None,
        index: None,
    })
}

fn op_d(module: &mut AsmModule, idx: u8) -> Result<Operand> {
    Ok(Operand::Register(reg_d(module, idx)?))
}

fn op_a(module: &mut AsmModule, idx: u8) -> Result<Operand> {
    Ok(Operand::Register(reg_a(module, idx)?))
}

const fn op_imm(v: i128) -> Operand {
    Operand::Immediate(Expr::Integer(v))
}

fn op_mem_ind(module: &mut AsmModule, am: u8) -> Result<Operand> {
    Ok(Operand::Memory(MemoryOperand {
        base: Some(reg_a(module, am)?),
        index: None,
        scale: 1,
        displacement: None,
    }))
}

fn op_mem_disp(module: &mut AsmModule, am: u8, disp: i128) -> Result<Operand> {
    Ok(Operand::Memory(MemoryOperand {
        base: Some(reg_a(module, am)?),
        index: None,
        scale: 1,
        displacement: Some(Expr::Integer(disp)),
    }))
}

fn op_mem_idx(module: &mut AsmModule, di: u8, am: u8) -> Result<Operand> {
    Ok(Operand::Memory(MemoryOperand {
        base: Some(reg_a(module, am)?),
        index: Some(reg_d(module, di)?),
        scale: 1,
        displacement: None,
    }))
}

const fn op_mem_abs(addr: i128) -> Operand {
    Operand::Memory(MemoryOperand {
        base: None,
        index: None,
        scale: 1,
        displacement: Some(Expr::Integer(addr)),
    })
}

fn decode_primary(
    module: &mut AsmModule,
    b0: u8,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let hi = (b0 >> 2) & 3;
    let lo = b0 & 3;
    match b0 {
        0x00..=0x3F => {
            let (mnem, ops) = match b0 & 0xF0 {
                0x00 => ("mov", vec![op_d(module, lo)?, op_mem_ind(module, hi)?]),
                0x10 => ("movb", vec![op_d(module, lo)?, op_mem_ind(module, hi)?]),
                0x20 => ("mov", vec![op_mem_ind(module, hi)?, op_d(module, lo)?]),
                _ => ("movbu", vec![op_mem_ind(module, hi)?, op_d(module, lo)?]),
            };
            Ok(Some(make_insn(module, b0, mnem, ops, &[b0])?))
        }
        0x40..=0x7F => decode_primary_disp8(module, bytes),
        0x80..=0x8F if hi == lo => {
            let Some(&b1) = bytes.get(1) else {
                return Ok(None);
            };
            let imm = i128::from(b1.cast_signed());
            let ops = vec![op_imm(imm), op_d(module, lo)?];
            Ok(Some(make_insn(module, b0, "mov", ops, &[b0, b1])?))
        }
        0x80..=0xAF => {
            let mnem = match b0 & 0xF0 {
                0x80 => "mov",
                0x90 => "add",
                _ => "sub",
            };
            let ops = vec![op_d(module, hi)?, op_d(module, lo)?];
            Ok(Some(make_insn(module, b0, mnem, ops, &[b0])?))
        }
        0xB0..=0xBF => {
            let mnem = match b0 & 0xFC {
                0xB0 => "extx",
                0xB4 => "extxu",
                0xB8 => "extxb",
                _ => "extxbu",
            };
            let ops = vec![op_d(module, lo)?];
            Ok(Some(make_insn(module, b0, mnem, ops, &[b0])?))
        }
        0xC0..=0xCF => decode_primary_abs16(module, bytes),
        0xD0..=0xDF => decode_primary_d0_df(module, b0, bytes),
        0xE0..=0xEF => decode_primary_e0_ef(module, b0, bytes),
        0xF6 => Ok(Some(make_insn(module, b0, "nop", vec![], &[b0])?)),
        0xF8..=0xFB => {
            let [_, v0, v1, ..] = bytes else {
                return Ok(None);
            };
            let val = i16::from_le_bytes([*v0, *v1]);
            if i8::try_from(val).is_ok() {
                return Ok(None);
            }
            let ops = vec![op_imm(i128::from(val)), op_d(module, lo)?];
            Ok(Some(make_insn(module, b0, "mov", ops, &[b0, *v0, *v1])?))
        }
        0xFC | 0xFD => {
            let [_, v0, v1, ..] = bytes else {
                return Ok(None);
            };
            let val = i16::from_le_bytes([*v0, *v1]);
            let mnem = if b0 == 0xFC { "jmp" } else { "jsr" };
            let ops = vec![op_imm(i128::from(val))];
            Ok(Some(make_insn(module, b0, mnem, ops, &[b0, *v0, *v1])?))
        }
        0xFE => Ok(Some(make_insn(module, b0, "rts", vec![], &[b0])?)),
        _ => Ok(Some(make_insn(module, b0, "break", vec![], &[b0])?)),
    }
}

fn decode_primary_disp8(
    module: &mut AsmModule,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let [b0, b1, ..] = *bytes else {
        return Ok(None);
    };
    let am = (b0 >> 2) & 3;
    let reg = b0 & 3;
    let disp = i128::from(b1.cast_signed());
    let ops = match b0 & 0xF0 {
        0x40 => vec![op_d(module, reg)?, op_mem_disp(module, am, disp)?],
        0x50 => vec![op_a(module, reg)?, op_mem_disp(module, am, disp)?],
        0x60 => vec![op_mem_disp(module, am, disp)?, op_d(module, reg)?],
        _ => vec![op_mem_disp(module, am, disp)?, op_a(module, reg)?],
    };
    Ok(Some(make_insn(module, b0, "mov", ops, &[b0, b1])?))
}

fn decode_primary_abs16(
    module: &mut AsmModule,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let [b0, v0, v1, ..] = *bytes else {
        return Ok(None);
    };
    let dn = b0 & 3;
    let addr = i128::from(u16::from_le_bytes([v0, v1]));
    let (mnem, ops) = match b0 & 0xFC {
        0xC0 => ("mov", vec![op_d(module, dn)?, op_mem_abs(addr)]),
        0xC4 => ("movb", vec![op_d(module, dn)?, op_mem_abs(addr)]),
        0xC8 => ("mov", vec![op_mem_abs(addr), op_d(module, dn)?]),
        _ => ("movbu", vec![op_mem_abs(addr), op_d(module, dn)?]),
    };
    Ok(Some(make_insn(module, b0, mnem, ops, &[b0, v0, v1])?))
}

fn decode_primary_d0_df(
    module: &mut AsmModule,
    b0: u8,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let r = b0 & 3;
    if b0 >= 0xDC {
        let [_, v0, v1, ..] = *bytes else {
            return Ok(None);
        };
        let val = i128::from(u16::from_le_bytes([v0, v1]));
        let ops = vec![op_imm(val), op_a(module, r)?];
        return Ok(Some(make_insn(module, b0, "mov", ops, &[b0, v0, v1])?));
    }
    let Some(&b1) = bytes.get(1) else {
        return Ok(None);
    };
    let imm = i128::from(b1.cast_signed());
    let (mnem, dst) = match b0 & 0xFC {
        0xD0 => ("add", op_a(module, r)?),
        0xD4 => ("add", op_d(module, r)?),
        _ => ("cmp", op_d(module, r)?),
    };
    let ops = vec![op_imm(imm), dst];
    Ok(Some(make_insn(module, b0, mnem, ops, &[b0, b1])?))
}

fn decode_primary_e0_ef(
    module: &mut AsmModule,
    b0: u8,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    if b0 == 0xEB {
        return Ok(Some(make_insn(module, b0, "rti", vec![], &[b0])?));
    }
    if b0 >= 0xEC {
        let [_, v0, v1, ..] = *bytes else {
            return Ok(None);
        };
        let val = i128::from(u16::from_le_bytes([v0, v1]));
        let ops = vec![op_imm(val), op_a(module, b0 & 3)?];
        return Ok(Some(make_insn(module, b0, "cmp", ops, &[b0, v0, v1])?));
    }
    let Some(&b1) = bytes.get(1) else {
        return Ok(None);
    };
    let rel = i128::from(b1.cast_signed());
    let mnem = match b0 {
        0xE0 => "blt",
        0xE1 => "bgt",
        0xE2 => "bge",
        0xE3 => "ble",
        0xE4 => "bcs",
        0xE5 => "bhi",
        0xE6 => "bcc",
        0xE7 => "bls",
        0xE8 => "beq",
        0xE9 => "bne",
        _ => "bra",
    };
    let ops = vec![op_imm(rel)];
    Ok(Some(make_insn(module, b0, mnem, ops, &[b0, b1])?))
}

fn decode_f0(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let [0xF0, b1, ..] = *bytes else {
        return Ok(None);
    };
    let raw = [0xF0, b1];
    let di = (b1 >> 4) & 3;
    let am = (b1 >> 2) & 3;
    let dn = b1 & 3;
    let (mnem, ops) = match b1 {
        0x00 | 0x04 | 0x08 | 0x0C => ("jmp", vec![op_mem_ind(module, am)?]),
        0x01 | 0x05 | 0x09 | 0x0D => ("jsr", vec![op_mem_ind(module, am)?]),
        0x10 => ("syscall", vec![]),
        0x20..=0x2F => ("bset", vec![op_d(module, dn)?, op_mem_ind(module, am)?]),
        0x30..=0x3F => ("bclr", vec![op_d(module, dn)?, op_mem_ind(module, am)?]),
        0x40..=0x7F => ("movb", vec![op_mem_idx(module, di, am)?, op_d(module, dn)?]),
        0x80..=0xBF => (
            "movbu",
            vec![op_mem_idx(module, di, am)?, op_d(module, dn)?],
        ),
        0xC0..=0xFF => ("movb", vec![op_d(module, dn)?, op_mem_idx(module, di, am)?]),
        _ => return Ok(None),
    };
    Ok(Some(make_insn(module, 0xF0, mnem, ops, &raw)?))
}

fn decode_f1(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let [0xF1, b1, ..] = *bytes else {
        return Ok(None);
    };
    let raw = [0xF1, b1];
    let di = (b1 >> 4) & 3;
    let am = (b1 >> 2) & 3;
    let reg = b1 & 3;
    let ops = match b1 & 0xC0 {
        0x00 => vec![op_mem_idx(module, di, am)?, op_a(module, reg)?],
        0x40 => vec![op_mem_idx(module, di, am)?, op_d(module, reg)?],
        0x80 => vec![op_a(module, reg)?, op_mem_idx(module, di, am)?],
        _ => vec![op_d(module, reg)?, op_mem_idx(module, di, am)?],
    };
    Ok(Some(make_insn(module, 0xF1, "mov", ops, &raw)?))
}

fn decode_f2(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let [0xF2, b1, ..] = *bytes else {
        return Ok(None);
    };
    let raw = [0xF2, b1];
    let src = (b1 >> 2) & 3;
    let dst = b1 & 3;
    let (mnem, ops) = match b1 & 0xF0 {
        0x00 => ("add", vec![op_d(module, src)?, op_a(module, dst)?]),
        0x10 => ("sub", vec![op_d(module, src)?, op_a(module, dst)?]),
        0x20 => ("cmp", vec![op_d(module, src)?, op_a(module, dst)?]),
        0x30 => ("mov", vec![op_d(module, src)?, op_a(module, dst)?]),
        0x40 => ("add", vec![op_a(module, src)?, op_a(module, dst)?]),
        0x50 => ("sub", vec![op_a(module, src)?, op_a(module, dst)?]),
        0x60 => ("cmp", vec![op_a(module, src)?, op_a(module, dst)?]),
        0x70 => ("mov", vec![op_a(module, src)?, op_a(module, dst)?]),
        0x80 => ("addc", vec![op_d(module, src)?, op_d(module, dst)?]),
        0x90 => ("subc", vec![op_d(module, src)?, op_d(module, dst)?]),
        0xC0 => ("add", vec![op_a(module, src)?, op_d(module, dst)?]),
        0xD0 => ("sub", vec![op_a(module, src)?, op_d(module, dst)?]),
        0xE0 => ("cmp", vec![op_a(module, src)?, op_d(module, dst)?]),
        0xF0 => ("mov", vec![op_a(module, src)?, op_d(module, dst)?]),
        _ => return Ok(None),
    };
    Ok(Some(make_insn(module, 0xF2, mnem, ops, &raw)?))
}

fn decode_f3(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let [0xF3, b1, ..] = *bytes else {
        return Ok(None);
    };
    let raw = [0xF3, b1];
    let src = (b1 >> 2) & 3;
    let dst = b1 & 3;
    let (mnem, ops) = match b1 {
        0x00..=0x0F => ("and", vec![op_d(module, src)?, op_d(module, dst)?]),
        0x10..=0x1F => ("or", vec![op_d(module, src)?, op_d(module, dst)?]),
        0x20..=0x2F => ("xor", vec![op_d(module, src)?, op_d(module, dst)?]),
        0x30..=0x33 => ("rol", vec![op_d(module, dst)?]),
        0x34..=0x37 => ("ror", vec![op_d(module, dst)?]),
        0x38..=0x3B => ("asr", vec![op_d(module, dst)?]),
        0x3C..=0x3F => ("lsr", vec![op_d(module, dst)?]),
        0x40..=0x4F => ("mul", vec![op_d(module, src)?, op_d(module, dst)?]),
        0x50..=0x5F => ("mulu", vec![op_d(module, src)?, op_d(module, dst)?]),
        0x60..=0x6F => ("divu", vec![op_d(module, src)?, op_d(module, dst)?]),
        0x90..=0x9F => ("cmp", vec![op_d(module, src)?, op_d(module, dst)?]),
        0xC0 | 0xC4 | 0xC8 | 0xCC => (
            "mov",
            vec![
                op_d(module, src)?,
                Operand::Register(reg_named(module, "mdr")?),
            ],
        ),
        0xC1 | 0xC5 | 0xC9 | 0xCD => ("ext", vec![op_d(module, src)?]),
        0xD0 | 0xD4 | 0xD8 | 0xDC => (
            "mov",
            vec![
                op_d(module, src)?,
                Operand::Register(reg_named(module, "psw")?),
            ],
        ),
        0xE0..=0xE3 => (
            "mov",
            vec![
                Operand::Register(reg_named(module, "mdr")?),
                op_d(module, dst)?,
            ],
        ),
        0xE4..=0xE7 => ("not", vec![op_d(module, dst)?]),
        0xF0..=0xF3 => (
            "mov",
            vec![
                Operand::Register(reg_named(module, "psw")?),
                op_d(module, dst)?,
            ],
        ),
        _ => return Ok(None),
    };
    Ok(Some(make_insn(module, 0xF3, mnem, ops, &raw)?))
}

fn decode_i24_outside_s16(u24: u32) -> Option<i128> {
    if u24 <= 0x7FFF {
        return None;
    }
    if (0x0080_0000..0x00FF_8000).contains(&u24) {
        Some(i128::from((u24 | 0xFF00_0000).cast_signed()))
    } else {
        Some(i128::from(u24))
    }
}

fn decode_i24_outside_u16(u24: u32) -> Option<i128> {
    if u24 <= 0xFFFF {
        return None;
    }
    if u24 >= 0x0080_0000 {
        Some(i128::from((u24 | 0xFF00_0000).cast_signed()))
    } else {
        Some(i128::from(u24))
    }
}

fn decode_f4(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let [0xF4, b1, v0, v1, v2, ..] = *bytes else {
        return Ok(None);
    };
    let raw = [0xF4, b1, v0, v1, v2];
    let u24 = u32::from_le_bytes([v0, v1, v2, 0]);
    let am = (b1 >> 2) & 3;
    let reg = b1 & 3;

    match b1 {
        0x00..=0x3F | 0x80..=0xBF | 0xF0..=0xFF => {
            let Some(disp) = decode_i24_outside_s16(u24) else {
                return Ok(None);
            };
            let (mnem, ops) = match b1 & 0xF0 {
                0x00 => (
                    "mov",
                    vec![op_d(module, reg)?, op_mem_disp(module, am, disp)?],
                ),
                0x10 => (
                    "mov",
                    vec![op_a(module, reg)?, op_mem_disp(module, am, disp)?],
                ),
                0x20 => (
                    "movb",
                    vec![op_d(module, reg)?, op_mem_disp(module, am, disp)?],
                ),
                0x30 => (
                    "movx",
                    vec![op_d(module, reg)?, op_mem_disp(module, am, disp)?],
                ),
                0x80 => (
                    "mov",
                    vec![op_mem_disp(module, am, disp)?, op_d(module, reg)?],
                ),
                0x90 => (
                    "movbu",
                    vec![op_mem_disp(module, am, disp)?, op_d(module, reg)?],
                ),
                0xA0 => (
                    "movb",
                    vec![op_mem_disp(module, am, disp)?, op_d(module, reg)?],
                ),
                0xB0 => (
                    "movx",
                    vec![op_mem_disp(module, am, disp)?, op_d(module, reg)?],
                ),
                _ => (
                    "mov",
                    vec![op_mem_disp(module, am, disp)?, op_a(module, reg)?],
                ),
            };
            Ok(Some(make_insn(module, 0xF4, mnem, ops, &raw)?))
        }
        0x40..=0x5F | 0xC0..=0xDF => decode_f4_abs(module, b1, u24, raw),
        0x60..=0x7F | 0xE0 | 0xE1 => decode_f4_imm(module, b1, u24, raw),
        _ => Ok(None),
    }
}

fn decode_f4_abs(
    module: &mut AsmModule,
    b1: u8,
    u24: u32,
    raw: [u8; 5],
) -> Result<Option<(Instruction, usize)>> {
    let reg = b1 & 3;
    let addr = i128::from(u24);
    if (0xC4..=0xC7).contains(&b1) {
        let ops = vec![op_mem_abs(addr), op_d(module, reg)?];
        return Ok(Some(make_insn(module, 0xF4, "movb", ops, &raw)?));
    }
    if u24 <= 0xFFFF {
        return Ok(None);
    }
    let (mnem, ops) = match b1 {
        0x40..=0x43 => ("mov", vec![op_d(module, reg)?, op_mem_abs(addr)]),
        0x44..=0x47 => ("movb", vec![op_d(module, reg)?, op_mem_abs(addr)]),
        0x50..=0x53 => ("mov", vec![op_a(module, reg)?, op_mem_abs(addr)]),
        0xC0..=0xC3 => ("mov", vec![op_mem_abs(addr), op_d(module, reg)?]),
        0xC8..=0xCB => ("movbu", vec![op_mem_abs(addr), op_d(module, reg)?]),
        0xD0..=0xD3 => ("mov", vec![op_mem_abs(addr), op_a(module, reg)?]),
        _ => return Ok(None),
    };
    Ok(Some(make_insn(module, 0xF4, mnem, ops, &raw)?))
}

fn decode_f4_imm(
    module: &mut AsmModule,
    b1: u8,
    u24: u32,
    raw: [u8; 5],
) -> Result<Option<(Instruction, usize)>> {
    let reg = b1 & 3;
    let (mnem, ops) = match b1 {
        0x60..=0x63 => {
            let Some(v) = decode_i24_outside_s16(u24) else {
                return Ok(None);
            };
            ("add", vec![op_imm(v), op_d(module, reg)?])
        }
        0x64..=0x67 => {
            let Some(v) = decode_i24_outside_s16(u24) else {
                return Ok(None);
            };
            ("add", vec![op_imm(v), op_a(module, reg)?])
        }
        0x68..=0x6B => {
            let Some(v) = decode_i24_outside_u16(u24) else {
                return Ok(None);
            };
            ("sub", vec![op_imm(v), op_d(module, reg)?])
        }
        0x6C..=0x6F => {
            let Some(v) = decode_i24_outside_u16(u24) else {
                return Ok(None);
            };
            ("sub", vec![op_imm(v), op_a(module, reg)?])
        }
        0x70..=0x73 => {
            let Some(v) = decode_i24_outside_s16(u24) else {
                return Ok(None);
            };
            ("mov", vec![op_imm(v), op_d(module, reg)?])
        }
        0x74..=0x77 => {
            let Some(v) = decode_i24_outside_u16(u24) else {
                return Ok(None);
            };
            ("mov", vec![op_imm(v), op_a(module, reg)?])
        }
        0x78..=0x7B => {
            let Some(v) = decode_i24_outside_s16(u24) else {
                return Ok(None);
            };
            ("cmp", vec![op_imm(v), op_d(module, reg)?])
        }
        0x7C..=0x7F => {
            let Some(v) = decode_i24_outside_u16(u24) else {
                return Ok(None);
            };
            ("cmp", vec![op_imm(v), op_a(module, reg)?])
        }
        0xE0 => {
            let Some(v) = decode_i24_outside_s16(u24) else {
                return Ok(None);
            };
            ("jmp", vec![op_imm(v)])
        }
        _ => {
            let Some(v) = decode_i24_outside_s16(u24) else {
                return Ok(None);
            };
            ("jsr", vec![op_imm(v)])
        }
    };
    Ok(Some(make_insn(module, 0xF4, mnem, ops, &raw)?))
}

fn decode_f5(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let [0xF5, b1, b2, ..] = *bytes else {
        return Ok(None);
    };
    let raw = [0xF5, b1, b2];
    let am = (b1 >> 2) & 3;
    let reg = b1 & 3;
    let u8_val = i128::from(b2);
    let s8_val = i128::from(b2.cast_signed());
    let (mnem, ops) = match b1 {
        0x00..=0x03 => ("and", vec![op_imm(u8_val), op_d(module, reg)?]),
        0x04..=0x07 => ("btst", vec![op_imm(u8_val), op_d(module, reg)?]),
        0x08..=0x0B => ("or", vec![op_imm(u8_val), op_d(module, reg)?]),
        0x0C..=0x0F => ("addnf", vec![op_imm(s8_val), op_a(module, reg)?]),
        0x10..=0x1F => (
            "movb",
            vec![op_d(module, reg)?, op_mem_disp(module, am, s8_val)?],
        ),
        0x20..=0x2F => (
            "movb",
            vec![op_mem_disp(module, am, s8_val)?, op_d(module, reg)?],
        ),
        0x30..=0x3F => (
            "movbu",
            vec![op_mem_disp(module, am, s8_val)?, op_d(module, reg)?],
        ),
        0x50..=0x5F => (
            "movx",
            vec![op_d(module, reg)?, op_mem_disp(module, am, s8_val)?],
        ),
        0x70..=0x7F => (
            "movx",
            vec![op_mem_disp(module, am, s8_val)?, op_d(module, reg)?],
        ),
        _ => {
            let Some(br) = decode_f5_branch_name(b1) else {
                return Ok(None);
            };
            (br, vec![op_imm(s8_val)])
        }
    };
    Ok(Some(make_insn(module, 0xF5, mnem, ops, &raw)?))
}

const fn decode_f5_branch_name(b1: u8) -> Option<&'static str> {
    match b1 {
        0xE0 => Some("bltx"),
        0xE1 => Some("bgtx"),
        0xE2 => Some("bgex"),
        0xE3 => Some("blex"),
        0xE4 => Some("bcsx"),
        0xE5 => Some("bhix"),
        0xE6 => Some("bccx"),
        0xE7 => Some("blsx"),
        0xE8 => Some("beqx"),
        0xE9 => Some("bnex"),
        0xEC => Some("bvcx"),
        0xED => Some("bvsx"),
        0xEE => Some("bncx"),
        0xEF => Some("bnsx"),
        0xFC => Some("bvc"),
        0xFD => Some("bvs"),
        0xFE => Some("bnc"),
        0xFF => Some("bns"),
        _ => None,
    }
}

fn decode_f7(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let [0xF7, b1, v0, v1, ..] = *bytes else {
        return Ok(None);
    };
    let raw = [0xF7, b1, v0, v1];
    let u16_val = u16::from_le_bytes([v0, v1]);
    let s16_val = u16_val.cast_signed();
    if b1 >= 0x50 {
        return decode_f7_disp(module, b1, s16_val, raw);
    }
    let reg = b1 & 3;
    let u_imm = i128::from(u16_val);
    let s_imm = i128::from(s16_val);
    let (mnem, ops) = match b1 {
        0x00..=0x03 if u16_val > 255 => ("and", vec![op_imm(u_imm), op_d(module, reg)?]),
        0x04..=0x07 if u16_val > 255 => ("btst", vec![op_imm(u_imm), op_d(module, reg)?]),
        0x08..=0x0B if i8::try_from(s16_val).is_err() => {
            ("add", vec![op_imm(s_imm), op_a(module, reg)?])
        }
        0x0C..=0x0F => ("sub", vec![op_imm(u_imm), op_a(module, reg)?]),
        0x10 => (
            "and",
            vec![op_imm(u_imm), Operand::Register(reg_named(module, "psw")?)],
        ),
        0x14 => (
            "or",
            vec![op_imm(u_imm), Operand::Register(reg_named(module, "psw")?)],
        ),
        0x18..=0x1B if i8::try_from(s16_val).is_err() => {
            ("add", vec![op_imm(s_imm), op_d(module, reg)?])
        }
        0x1C..=0x1F => ("sub", vec![op_imm(u_imm), op_d(module, reg)?]),
        0x20..=0x23 => ("mov", vec![op_a(module, reg)?, op_mem_abs(u_imm)]),
        0x30..=0x33 => ("mov", vec![op_mem_abs(u_imm), op_a(module, reg)?]),
        0x40..=0x43 if u16_val > 255 => ("or", vec![op_imm(u_imm), op_d(module, reg)?]),
        0x48..=0x4B if i8::try_from(s16_val).is_err() => {
            ("cmp", vec![op_imm(s_imm), op_d(module, reg)?])
        }
        0x4C..=0x4F => ("xor", vec![op_imm(u_imm), op_d(module, reg)?]),
        _ => return Ok(None),
    };
    Ok(Some(make_insn(module, 0xF7, mnem, ops, &raw)?))
}

fn decode_f7_disp(
    module: &mut AsmModule,
    b1: u8,
    s16_val: i16,
    raw: [u8; 4],
) -> Result<Option<(Instruction, usize)>> {
    if i8::try_from(s16_val).is_ok() {
        return Ok(None);
    }
    let am = (b1 >> 2) & 3;
    let reg = b1 & 3;
    let disp = i128::from(s16_val);
    let (mnem, ops) = match b1 & 0xF0 {
        0x50 => (
            "movbu",
            vec![op_mem_disp(module, am, disp)?, op_d(module, reg)?],
        ),
        0x60 => (
            "movx",
            vec![op_d(module, reg)?, op_mem_disp(module, am, disp)?],
        ),
        0x70 => (
            "movx",
            vec![op_mem_disp(module, am, disp)?, op_d(module, reg)?],
        ),
        0x80 => (
            "mov",
            vec![op_d(module, reg)?, op_mem_disp(module, am, disp)?],
        ),
        0x90 => (
            "movb",
            vec![op_d(module, reg)?, op_mem_disp(module, am, disp)?],
        ),
        0xA0 => (
            "mov",
            vec![op_a(module, reg)?, op_mem_disp(module, am, disp)?],
        ),
        0xB0 => (
            "mov",
            vec![op_mem_disp(module, am, disp)?, op_a(module, reg)?],
        ),
        0xC0 => (
            "mov",
            vec![op_mem_disp(module, am, disp)?, op_d(module, reg)?],
        ),
        0xD0 => (
            "movb",
            vec![op_mem_disp(module, am, disp)?, op_d(module, reg)?],
        ),
        _ => return Ok(None),
    };
    Ok(Some(make_insn(module, 0xF7, mnem, ops, &raw)?))
}
