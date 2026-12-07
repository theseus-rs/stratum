//! Structured MN10300 / AM30 / AM33 / `AM33_2` instruction decoder with `insn8` fallback.

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, Expr, Instruction, InstructionEncoding, MemoryOperand, Operand, Register, Result,
};

use crate::regs::{Hint, XR_NAMES, mk_fd, mk_fs, mk_gpr, mk_reg, sign_ext_24, zero_ext_24};
use crate::tables::{
    AM33_OPS, CC_EXT, CC_SHORT, FPU_BIN_OPS, FPU_CC, FPU_FMA_OPS, FPU_UNARY_OPS, ImmKind, MultiReg,
    PAIR_OPS, PairOpInfo,
};

const UDF_MNEMS: [&str; 16] = [
    "udf00", "udf01", "udf02", "udf03", "udf04", "udf05", "udf06", "udf07", "udf08", "udf09",
    "udf10", "udf11", "udf12", "udf13", "udf14", "udf15",
];

const UDFU_MNEMS: [&str; 16] = [
    "udfu00", "udfu01", "udfu02", "udfu03", "udfu04", "udfu05", "udfu06", "udfu07", "udfu08",
    "udfu09", "udfu10", "udfu11", "udfu12", "udfu13", "udfu14", "udfu15",
];

const UDF20_MNEMS: [&str; 16] = [
    "udf20", "udf21", "udf22", "udf23", "udf24", "udf25", "udf26", "udf27", "udf28", "udf29",
    "udf30", "udf31", "udf32", "udf33", "udf34", "udf35",
];

const BIT_MNEMS: [&str; 3] = ["bset", "bclr", "btst"];

pub fn decode(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let Some(&b0) = bytes.first() else {
        return Ok(None);
    };
    if let Some((mut insn, len)) = decode_structured(module, b0, bytes)? {
        let raw = bytes.get(..len).unwrap_or_default().to_vec();
        insn.encoding = Some(InstructionEncoding {
            bytes: raw,
            canonical: true,
        });
        return Ok(Some((insn, len)));
    }
    let mut fallback = build(module, Hint::Auto, "insn8", vec![imm(i128::from(b0))])?;
    fallback.encoding = Some(InstructionEncoding {
        bytes: vec![b0],
        canonical: false,
    });
    Ok(Some((fallback, 1)))
}

fn decode_structured(
    module: &mut AsmModule,
    b0: u8,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    match b0 {
        0xF0 => decode_f0(module, bytes),
        0xF1 => decode_f1(module, bytes),
        0xF2 => decode_f2(module, bytes),
        0xF3 => decode_f3_f4(module, bytes, false),
        0xF4 => decode_f3_f4(module, bytes, true),
        0xF5 => decode_f5(module, bytes),
        0xF6 => decode_f6(module, bytes),
        0xF7 => decode_f7(module, bytes),
        0xF8 => decode_f8(module, bytes),
        0xF9 => decode_f9(module, bytes),
        0xFA => decode_fa(module, bytes),
        0xFB => decode_fb(module, bytes),
        0xFC => decode_fc(module, bytes),
        0xFD => decode_fd(module, bytes),
        0xFE => decode_fe(module, bytes),
        _ => decode_base(module, b0, bytes),
    }
}

fn build(
    module: &mut AsmModule,
    hint: Hint,
    mnemonic: &str,
    operands: Vec<Operand>,
) -> Result<Instruction> {
    let sym = module.intern(mnemonic)?;
    let mut insn = Instruction::new(hint as u32, sym);
    insn.operands = operands;
    Ok(insn)
}

const fn imm(value: i128) -> Operand {
    Operand::Immediate(Expr::Integer(value))
}

fn d_op(module: &mut AsmModule, dn: u8) -> Result<Operand> {
    Ok(Operand::Register(mk_gpr(module, 12 + (dn & 3))?))
}

fn a_op(module: &mut AsmModule, an: u8) -> Result<Operand> {
    Ok(Operand::Register(mk_gpr(module, 8 + (an & 3))?))
}

fn e_op(module: &mut AsmModule, en: u8) -> Result<Operand> {
    Ok(Operand::Register(mk_gpr(module, en & 7)?))
}

fn gpr_op(module: &mut AsmModule, rn: u8) -> Result<Operand> {
    Ok(Operand::Register(mk_gpr(module, rn & 0xF)?))
}

fn sp_reg(module: &mut AsmModule) -> Result<Register> {
    mk_reg(module, "sp", None)
}

fn special_op(module: &mut AsmModule, name: &str) -> Result<Operand> {
    Ok(Operand::Register(mk_reg(module, name, None)?))
}

const fn mem_abs(addr: i128) -> Operand {
    Operand::Memory(MemoryOperand {
        base: None,
        index: None,
        scale: 1,
        displacement: Some(Expr::Integer(addr)),
    })
}

const fn mem_ind(base: Register) -> Operand {
    Operand::Memory(MemoryOperand {
        base: Some(base),
        index: None,
        scale: 1,
        displacement: None,
    })
}

const fn mem_disp(base: Register, disp: i128) -> Operand {
    Operand::Memory(MemoryOperand {
        base: Some(base),
        index: None,
        scale: 1,
        displacement: Some(Expr::Integer(disp)),
    })
}

const fn mem_idx(index: Register, base: Register) -> Operand {
    Operand::Memory(MemoryOperand {
        base: Some(base),
        index: Some(index),
        scale: 1,
        displacement: None,
    })
}

const fn mem_postinc(base: Register, disp: Option<i128>) -> Operand {
    Operand::Memory(MemoryOperand {
        base: Some(base),
        index: None,
        scale: 2,
        displacement: match disp {
            Some(d) => Some(Expr::Integer(d)),
            None => None,
        },
    })
}

fn sign_ext_4(nibble: u8) -> i128 {
    let v = nibble & 0xF;
    if v >= 8 {
        i128::from(v) - 16
    } else {
        i128::from(v)
    }
}

fn decode_base(
    module: &mut AsmModule,
    b0: u8,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    match b0 {
        0x00..=0x0F => decode_base_0x(module, b0, bytes),
        0x10..=0x1F => {
            let mnem = match (b0 >> 2) & 3 {
                0 => "extb",
                1 => "extbu",
                2 => "exth",
                _ => "exthu",
            };
            let op = d_op(module, b0 & 3)?;
            Ok(Some((build(module, Hint::Base, mnem, vec![op])?, 1)))
        }
        0x20..=0x2F => decode_base_2x(module, b0, bytes),
        0x30..=0x3F => decode_base_3x(module, b0, bytes),
        0x40..=0x4F => decode_base_4x(module, b0, bytes),
        0x50..=0x5F => decode_base_5x(module, b0, bytes),
        0x60..=0x6F => {
            let src = d_op(module, (b0 >> 2) & 3)?;
            let dst = mem_ind(mk_gpr(module, 8 + (b0 & 3))?);
            Ok(Some((build(module, Hint::Base, "mov", vec![src, dst])?, 1)))
        }
        0x70..=0x7F => {
            let src = mem_ind(mk_gpr(module, 8 + (b0 & 3))?);
            let dst = d_op(module, (b0 >> 2) & 3)?;
            Ok(Some((build(module, Hint::Base, "mov", vec![src, dst])?, 1)))
        }
        0x80..=0xBF => decode_base_8x_bx(module, b0, bytes),
        0xC0..=0xDF => decode_base_cx_dx(module, b0, bytes),
        0xE0..=0xEF => {
            let src = d_op(module, (b0 >> 2) & 3)?;
            let dst = d_op(module, b0 & 3)?;
            Ok(Some((build(module, Hint::Base, "add", vec![src, dst])?, 1)))
        }
        _ => Ok(Some((build(module, Hint::Auto, "break", vec![])?, 1))),
    }
}

fn decode_base_0x(
    module: &mut AsmModule,
    b0: u8,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let dn = (b0 >> 2) & 3;
    let kind = b0 & 3;
    if kind == 0 {
        let op = d_op(module, dn)?;
        return Ok(Some((build(module, Hint::Base, "clr", vec![op])?, 1)));
    }
    let &[_, lo, hi, ..] = bytes else {
        return Ok(None);
    };
    let addr = i128::from(u16::from_le_bytes([lo, hi]));
    let mnem = match kind {
        1 => "mov",
        2 => "movbu",
        _ => "movhu",
    };
    let src = d_op(module, dn)?;
    Ok(Some((
        build(module, Hint::Base, mnem, vec![src, mem_abs(addr)])?,
        3,
    )))
}

fn decode_base_2x(
    module: &mut AsmModule,
    b0: u8,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let r = b0 & 3;
    match (b0 >> 2) & 3 {
        0 => {
            let &[_, b1, ..] = bytes else {
                return Ok(None);
            };
            let dst = a_op(module, r)?;
            let ops = vec![imm(i128::from(b1.cast_signed())), dst];
            Ok(Some((build(module, Hint::Base, "add", ops)?, 2)))
        }
        1 => {
            let &[_, lo, hi, ..] = bytes else {
                return Ok(None);
            };
            let dst = a_op(module, r)?;
            let ops = vec![imm(i128::from(u16::from_le_bytes([lo, hi]))), dst];
            Ok(Some((build(module, Hint::Wide16, "mov", ops)?, 3)))
        }
        2 => {
            let &[_, b1, ..] = bytes else {
                return Ok(None);
            };
            let dst = d_op(module, r)?;
            let ops = vec![imm(i128::from(b1.cast_signed())), dst];
            Ok(Some((build(module, Hint::Base, "add", ops)?, 2)))
        }
        _ => {
            let &[_, lo, hi, ..] = bytes else {
                return Ok(None);
            };
            let dst = d_op(module, r)?;
            let ops = vec![imm(i128::from(i16::from_le_bytes([lo, hi]))), dst];
            Ok(Some((build(module, Hint::Wide16, "mov", ops)?, 3)))
        }
    }
}

fn decode_base_3x(
    module: &mut AsmModule,
    b0: u8,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let r = b0 & 3;
    if b0 >= 0x3C {
        let src = special_op(module, "sp")?;
        let dst = a_op(module, r)?;
        return Ok(Some((build(module, Hint::Base, "mov", vec![src, dst])?, 1)));
    }
    let &[_, lo, hi, ..] = bytes else {
        return Ok(None);
    };
    let addr = i128::from(u16::from_le_bytes([lo, hi]));
    let mnem = match (b0 >> 2) & 3 {
        0 => "mov",
        1 => "movbu",
        _ => "movhu",
    };
    let dst = d_op(module, r)?;
    Ok(Some((
        build(module, Hint::Base, mnem, vec![mem_abs(addr), dst])?,
        3,
    )))
}

fn decode_base_4x(
    module: &mut AsmModule,
    b0: u8,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let r = (b0 >> 2) & 3;
    match b0 & 3 {
        0 => {
            let op = d_op(module, r)?;
            Ok(Some((build(module, Hint::Base, "inc", vec![op])?, 1)))
        }
        1 => {
            let op = a_op(module, r)?;
            Ok(Some((build(module, Hint::Base, "inc", vec![op])?, 1)))
        }
        kind => {
            let &[_, disp, ..] = bytes else {
                return Ok(None);
            };
            let src = if kind == 2 {
                d_op(module, r)?
            } else {
                a_op(module, r)?
            };
            let dst = mem_disp(sp_reg(module)?, i128::from(disp));
            Ok(Some((build(module, Hint::Base, "mov", vec![src, dst])?, 2)))
        }
    }
}

fn decode_base_5x(
    module: &mut AsmModule,
    b0: u8,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let r = b0 & 3;
    match (b0 >> 2) & 3 {
        0 => {
            let op = a_op(module, r)?;
            Ok(Some((build(module, Hint::Base, "inc4", vec![op])?, 1)))
        }
        1 => {
            let op = d_op(module, r)?;
            Ok(Some((build(module, Hint::Base, "asl2", vec![op])?, 1)))
        }
        kind => {
            let &[_, disp, ..] = bytes else {
                return Ok(None);
            };
            let src = mem_disp(sp_reg(module)?, i128::from(disp));
            let dst = if kind == 2 {
                d_op(module, r)?
            } else {
                a_op(module, r)?
            };
            Ok(Some((build(module, Hint::Base, "mov", vec![src, dst])?, 2)))
        }
    }
}

fn decode_base_8x_bx(
    module: &mut AsmModule,
    b0: u8,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let is_cmp = b0 >= 0xA0;
    let is_addr = (b0 & 0x10) != 0;
    let mnem = if is_cmp { "cmp" } else { "mov" };
    let r1 = (b0 >> 2) & 3;
    let r2 = b0 & 3;
    let dst = if is_addr {
        a_op(module, r2)?
    } else {
        d_op(module, r2)?
    };
    if r1 == r2 {
        let &[_, b1, ..] = bytes else {
            return Ok(None);
        };
        let val = if is_addr {
            i128::from(b1)
        } else {
            i128::from(b1.cast_signed())
        };
        return Ok(Some((
            build(module, Hint::Base, mnem, vec![imm(val), dst])?,
            2,
        )));
    }
    let src = if is_addr {
        a_op(module, r1)?
    } else {
        d_op(module, r1)?
    };
    Ok(Some((build(module, Hint::Base, mnem, vec![src, dst])?, 1)))
}

fn decode_base_cx_dx(
    module: &mut AsmModule,
    b0: u8,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    if let Some(cc) = CC_SHORT.get(usize::from(b0.wrapping_sub(0xC0))) {
        let &[_, rel, ..] = bytes else {
            return Ok(None);
        };
        let name = format!("b{cc}");
        let ops = vec![imm(i128::from(rel.cast_signed()))];
        return Ok(Some((build(module, Hint::Auto, &name, ops)?, 2)));
    }
    if let Some(cc) = CC_SHORT.get(usize::from(b0.wrapping_sub(0xD0))) {
        let name = format!("l{cc}");
        return Ok(Some((build(module, Hint::Auto, &name, vec![])?, 1)));
    }
    decode_base_control_frame(module, b0, bytes)
}

fn decode_base_control_frame(
    module: &mut AsmModule,
    b0: u8,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    match b0 {
        0xCB => Ok(Some((build(module, Hint::Auto, "nop", vec![])?, 1))),
        0xDB => Ok(Some((build(module, Hint::Auto, "setlb", vec![])?, 1))),
        0xCC => {
            let &[_, lo, hi, ..] = bytes else {
                return Ok(None);
            };
            let rel = i128::from(i16::from_le_bytes([lo, hi]));
            Ok(Some((
                build(module, Hint::Wide16, "jmp", vec![imm(rel)])?,
                3,
            )))
        }
        0xDC => {
            let &[_, b1, b2, b3, b4, ..] = bytes else {
                return Ok(None);
            };
            let rel = i128::from(i32::from_le_bytes([b1, b2, b3, b4]));
            Ok(Some((
                build(module, Hint::Wide32, "jmp", vec![imm(rel)])?,
                5,
            )))
        }
        0xCD => {
            let &[_, lo, hi, mask, adj, ..] = bytes else {
                return Ok(None);
            };
            let rel = i128::from(i16::from_le_bytes([lo, hi]));
            let ops = vec![imm(rel), imm(i128::from(mask)), imm(i128::from(adj))];
            Ok(Some((build(module, Hint::Wide16, "call", ops)?, 5)))
        }
        0xDD => {
            let &[_, b1, b2, b3, b4, mask, adj, ..] = bytes else {
                return Ok(None);
            };
            let rel = i128::from(i32::from_le_bytes([b1, b2, b3, b4]));
            let ops = vec![imm(rel), imm(i128::from(mask)), imm(i128::from(adj))];
            Ok(Some((build(module, Hint::Wide32, "call", ops)?, 7)))
        }
        0xCE | 0xCF => {
            let &[_, mask, ..] = bytes else {
                return Ok(None);
            };
            let sp = mem_ind(sp_reg(module)?);
            let ops = if b0 == 0xCE {
                vec![sp, imm(i128::from(mask))]
            } else {
                vec![imm(i128::from(mask)), sp]
            };
            Ok(Some((build(module, Hint::Auto, "movm", ops)?, 2)))
        }
        _ => {
            let &[_, mask, adj, ..] = bytes else {
                return Ok(None);
            };
            let name = if b0 == 0xDE { "retf" } else { "ret" };
            let ops = vec![imm(i128::from(mask)), imm(i128::from(adj))];
            Ok(Some((build(module, Hint::Auto, name, ops)?, 3)))
        }
    }
}

fn decode_f0(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let &[_, b1, ..] = bytes else {
        return Ok(None);
    };
    let r = (b1 >> 2) & 3;
    let am = b1 & 3;
    let insn = match b1 {
        0x00..=0x0F => {
            let src = mem_ind(mk_gpr(module, 8 + am)?);
            let dst = a_op(module, r)?;
            build(module, Hint::PrefixF0, "mov", vec![src, dst])?
        }
        0x10..=0x1F => {
            let src = a_op(module, r)?;
            let dst = mem_ind(mk_gpr(module, 8 + am)?);
            build(module, Hint::PrefixF0, "mov", vec![src, dst])?
        }
        0x20..=0x2F => {
            let special = match r {
                0 => "usp",
                1 => "ssp",
                2 => "msp",
                _ => "pc",
            };
            let src = special_op(module, special)?;
            let dst = a_op(module, am)?;
            build(module, Hint::PrefixF0, "mov", vec![src, dst])?
        }
        0x30..=0x3F if am < 3 => {
            let special = match am {
                0 => "usp",
                1 => "ssp",
                _ => "msp",
            };
            let src = a_op(module, r)?;
            let dst = special_op(module, special)?;
            build(module, Hint::PrefixF0, "mov", vec![src, dst])?
        }
        0x40..=0x4F | 0x60..=0x6F => {
            let mnem = if b1 < 0x60 { "movbu" } else { "movhu" };
            let src = mem_ind(mk_gpr(module, 8 + am)?);
            let dst = d_op(module, r)?;
            build(module, Hint::PrefixF0, mnem, vec![src, dst])?
        }
        0x50..=0x5F | 0x70..=0x7F => {
            let mnem = if b1 < 0x70 { "movbu" } else { "movhu" };
            let src = d_op(module, r)?;
            let dst = mem_ind(mk_gpr(module, 8 + am)?);
            build(module, Hint::PrefixF0, mnem, vec![src, dst])?
        }
        0x80..=0x9F => {
            let mnem = if b1 < 0x90 { "bset" } else { "bclr" };
            let src = d_op(module, r)?;
            let dst = mem_ind(mk_gpr(module, 8 + am)?);
            build(module, Hint::PrefixF0, mnem, vec![src, dst])?
        }
        0xC0 => build(module, Hint::PrefixF0, "syscall", vec![])?,
        0xD0..=0xDD => {
            let cc = FPU_CC.get(usize::from(b1 - 0xD0)).copied().unwrap_or("");
            let mnem = format!("fl{cc}");
            build(module, Hint::PrefixF0, &mnem, vec![])?
        }
        0xE0..=0xEF => {
            let ops = vec![imm(i128::from(b1 & 0xF))];
            build(module, Hint::PrefixF0, "syscall", ops)?
        }
        0xF0..=0xF7 => {
            let mnem = if b1 < 0xF4 { "calls" } else { "jmp" };
            let target = mem_ind(mk_gpr(module, 8 + am)?);
            build(module, Hint::PrefixF0, mnem, vec![target])?
        }
        0xFC => build(module, Hint::PrefixF0, "rets", vec![])?,
        0xFD => build(module, Hint::PrefixF0, "rti", vec![])?,
        0xFE => build(module, Hint::PrefixF0, "trap", vec![])?,
        0xFF => build(module, Hint::PrefixF0, "rtm", vec![])?,
        _ => return Ok(None),
    };
    Ok(Some((insn, 2)))
}

fn decode_f1(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let &[_, b1, ..] = bytes else {
        return Ok(None);
    };
    let s = (b1 >> 2) & 3;
    let d = b1 & 3;
    let (mnem, s_addr, d_addr) = match b1 >> 4 {
        0x0 => ("sub", false, false),
        0x1 => ("sub", true, false),
        0x2 => ("sub", false, true),
        0x3 => ("sub", true, true),
        0x4 => ("addc", false, false),
        0x5 => ("add", true, false),
        0x6 => ("add", false, true),
        0x7 => ("add", true, true),
        0x8 => ("subc", false, false),
        0x9 => ("cmp", true, false),
        0xA => ("cmp", false, true),
        0xD => ("mov", true, false),
        0xE => ("mov", false, true),
        _ => return Ok(None),
    };
    let src = if s_addr {
        a_op(module, s)?
    } else {
        d_op(module, s)?
    };
    let dst = if d_addr {
        a_op(module, d)?
    } else {
        d_op(module, d)?
    };
    Ok(Some((
        build(module, Hint::PrefixF1, mnem, vec![src, dst])?,
        2,
    )))
}

fn decode_f2(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let &[_, b1, ..] = bytes else {
        return Ok(None);
    };
    let s = (b1 >> 2) & 3;
    let d = b1 & 3;
    let insn = match b1 {
        0x00..=0x2F | 0x40..=0x7F | 0x90..=0xBF => {
            let mnem = match b1 >> 4 {
                0x0 => "and",
                0x1 => "or",
                0x2 => "xor",
                0x4 => "mul",
                0x5 => "mulu",
                0x6 => "div",
                0x7 => "divu",
                0x9 => "asl",
                0xA => "lsr",
                _ => "asr",
            };
            let src = d_op(module, s)?;
            let dst = d_op(module, d)?;
            build(module, Hint::PrefixF2, mnem, vec![src, dst])?
        }
        0x30..=0x33 | 0x80..=0x87 | 0xD0..=0xD3 => {
            let mnem = match b1 >> 2 {
                0x0C => "not",
                0x20 => "rol",
                0x21 => "ror",
                _ => "ext",
            };
            let op = d_op(module, d)?;
            build(module, Hint::PrefixF2, mnem, vec![op])?
        }
        0xE0..=0xE7 | 0xEC..=0xEF => {
            let special = match (b1 >> 2) & 3 {
                0 => "mdr",
                1 => "psw",
                _ => "epsw",
            };
            let src = special_op(module, special)?;
            let dst = d_op(module, d)?;
            build(module, Hint::PrefixF2, "mov", vec![src, dst])?
        }
        0xF0..=0xFF => {
            let (src, dst_name) = match d {
                0 => (a_op(module, s)?, "sp"),
                1 => (d_op(module, s)?, "epsw"),
                2 => (d_op(module, s)?, "mdr"),
                _ => (d_op(module, s)?, "psw"),
            };
            let dst = special_op(module, dst_name)?;
            build(module, Hint::PrefixF2, "mov", vec![src, dst])?
        }
        _ => return Ok(None),
    };
    Ok(Some((insn, 2)))
}

fn decode_f3_f4(
    module: &mut AsmModule,
    bytes: &[u8],
    is_f4: bool,
) -> Result<Option<(Instruction, usize)>> {
    let &[_, b1, ..] = bytes else {
        return Ok(None);
    };
    let reg = (b1 >> 4) & 3;
    let di = (b1 >> 2) & 3;
    let am = b1 & 3;
    let mem_op = mem_idx(mk_gpr(module, 12 + di)?, mk_gpr(module, 8 + am)?);
    let hint = if is_f4 {
        Hint::PrefixF4
    } else {
        Hint::PrefixF3
    };
    let (mnem, is_store, reg_op) = if is_f4 {
        let m = if b1 < 0x80 { "movbu" } else { "movhu" };
        (m, (b1 & 0x40) != 0, d_op(module, reg)?)
    } else {
        let r_op = if b1 < 0x80 {
            d_op(module, reg)?
        } else {
            a_op(module, reg)?
        };
        ("mov", (b1 & 0x40) != 0, r_op)
    };
    let ops = if is_store {
        vec![reg_op, mem_op]
    } else {
        vec![mem_op, reg_op]
    };
    Ok(Some((build(module, hint, mnem, ops)?, 2)))
}

fn decode_f5(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let &[_, b1, ..] = bytes else {
        return Ok(None);
    };
    let insn = if (b1 & 0xC8) == 0x00 {
        let src = a_op(module, (b1 >> 4) & 3)?;
        let dst = e_op(module, b1 & 7)?;
        build(module, Hint::PrefixF5, "mov", vec![src, dst])?
    } else if (b1 & 0xC8) == 0x40 {
        let src = d_op(module, (b1 >> 4) & 3)?;
        let dst = e_op(module, b1 & 7)?;
        build(module, Hint::PrefixF5, "mov", vec![src, dst])?
    } else if (0x80..=0x9F).contains(&b1) {
        let src = e_op(module, (b1 >> 2) & 7)?;
        let dst = a_op(module, b1 & 3)?;
        build(module, Hint::PrefixF5, "mov", vec![src, dst])?
    } else if (0xC0..=0xDF).contains(&b1) {
        let src = e_op(module, (b1 >> 2) & 7)?;
        let dst = d_op(module, b1 & 3)?;
        build(module, Hint::PrefixF5, "mov", vec![src, dst])?
    } else {
        let mnem = UDF20_MNEMS
            .get(usize::from(b1 >> 4))
            .copied()
            .unwrap_or("udf20");
        let src = d_op(module, (b1 >> 2) & 3)?;
        let dst = d_op(module, b1 & 3)?;
        build(module, Hint::PrefixF5, mnem, vec![src, dst])?
    };
    Ok(Some((insn, 2)))
}

fn decode_f6(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let &[_, b1, ..] = bytes else {
        return Ok(None);
    };
    let dn = (b1 >> 2) & 3;
    let dm = b1 & 3;
    if dn == dm {
        let unary = match b1 >> 4 {
            0x3 => Some("mcst9"),
            0x6 => Some("mcst48"),
            0xC => Some("getchx"),
            0xD => Some("getclx"),
            0xF => Some("getx"),
            _ => None,
        };
        if let Some(mnem) = unary {
            let op = d_op(module, dn)?;
            return Ok(Some((build(module, Hint::PrefixF6, mnem, vec![op])?, 2)));
        }
    }
    let mnem = match b1 >> 4 {
        0x0 => "mulq",
        0x1 => "mulqu",
        0x4 => "sat16",
        0x5 => "sat24",
        0x7 => "bsch",
        0x8 => "swap",
        0x9 => "swaph",
        hi => UDF_MNEMS.get(usize::from(hi)).copied().unwrap_or("udf00"),
    };
    let src = d_op(module, dn)?;
    let dst = d_op(module, dm)?;
    Ok(Some((
        build(module, Hint::PrefixF6, mnem, vec![src, dst])?,
        2,
    )))
}

fn decode_f7(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let &[_, b1, b2, b3, ..] = bytes else {
        return Ok(None);
    };
    if b1 == 0xE0 {
        let Some(&cc) = CC_SHORT.get(usize::from(b3 & 0xF)) else {
            return Ok(None);
        };
        let mnem = format!("l{cc}_mov");
        let mem_op = mem_postinc(mk_gpr(module, b2 & 0xF)?, Some(sign_ext_4(b3 >> 4)));
        let dst = gpr_op(module, b2 >> 4)?;
        return Ok(Some((
            build(module, Hint::Auto, &mnem, vec![mem_op, dst])?,
            4,
        )));
    }
    let e_code = b1 & 0xF;
    let m_code = b1 >> 4;
    let Some((e_info, e_is_imm)) = find_pair_by_code(true, e_code) else {
        return Ok(None);
    };
    let Some((m_info, m_is_imm)) = find_pair_by_code(false, m_code) else {
        return Ok(None);
    };
    let e_dst = b2 & 0xF;
    let m_dst = b3 & 0xF;
    if e_info.writes_dst && m_info.writes_dst && e_dst == m_dst {
        return Ok(None);
    }
    let e_src = decode_pair_src(module, e_info, e_is_imm, b2 >> 4)?;
    let m_src = decode_pair_src(module, m_info, m_is_imm, b3 >> 4)?;
    let e_dst_op = gpr_op(module, e_dst)?;
    let m_dst_op = gpr_op(module, m_dst)?;
    let mnem = format!("{}_{}", e_info.name, m_info.name);
    let ops = vec![e_src, e_dst_op, m_src, m_dst_op];
    Ok(Some((build(module, Hint::Auto, &mnem, ops)?, 4)))
}

fn find_pair_by_code(is_e: bool, code: u8) -> Option<(&'static PairOpInfo, bool)> {
    for info in PAIR_OPS {
        let (reg_c, imm_c) = if is_e {
            (info.e_reg, info.e_imm)
        } else {
            (info.m_reg, info.m_imm)
        };
        if reg_c == Some(code) {
            return Some((info, false));
        }
        if imm_c == Some(code) {
            return Some((info, true));
        }
    }
    None
}

fn decode_pair_src(
    module: &mut AsmModule,
    info: &PairOpInfo,
    is_imm: bool,
    nibble: u8,
) -> Result<Operand> {
    if !is_imm {
        return gpr_op(module, nibble);
    }
    let val = if info.imm_unsigned {
        i128::from(nibble)
    } else {
        sign_ext_4(nibble)
    };
    Ok(imm(val))
}

fn decode_classic_disp_mem(
    module: &mut AsmModule,
    hint: Hint,
    b1: u8,
    disp: i128,
) -> Result<Instruction> {
    let r = (b1 >> 2) & 3;
    let am = b1 & 3;
    let mem_op = mem_disp(mk_gpr(module, 8 + am)?, disp);
    let (mnem, is_store, reg_op) = match b1 >> 4 {
        0 => ("mov", false, d_op(module, r)?),
        1 => ("mov", true, d_op(module, r)?),
        2 => ("mov", false, a_op(module, r)?),
        3 => ("mov", true, a_op(module, r)?),
        4 => ("movbu", false, d_op(module, r)?),
        5 => ("movbu", true, d_op(module, r)?),
        6 => ("movhu", false, d_op(module, r)?),
        _ => ("movhu", true, d_op(module, r)?),
    };
    let ops = if is_store {
        vec![reg_op, mem_op]
    } else {
        vec![mem_op, reg_op]
    };
    build(module, hint, mnem, ops)
}

fn decode_f8(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let &[_, b1, b2, ..] = bytes else {
        return Ok(None);
    };
    if b1 < 0x80 {
        let insn =
            decode_classic_disp_mem(module, Hint::PrefixF8, b1, i128::from(b2.cast_signed()))?;
        return Ok(Some((insn, 3)));
    }
    let r = b1 & 3;
    let u8v = i128::from(b2);
    let s8v = i128::from(b2.cast_signed());
    let insn = match b1 {
        0x90..=0x9F if (b1 & 3) >= 2 => {
            let mnem = if (b1 & 3) == 2 { "movbu" } else { "movhu" };
            let src = d_op(module, (b1 >> 2) & 3)?;
            let dst = mem_disp(sp_reg(module)?, u8v);
            build(module, Hint::PrefixF8, mnem, vec![src, dst])?
        }
        0xB8..=0xBF => {
            let mnem = if b1 < 0xBC { "movbu" } else { "movhu" };
            let src = mem_disp(sp_reg(module)?, u8v);
            let dst = d_op(module, r)?;
            build(module, Hint::PrefixF8, mnem, vec![src, dst])?
        }
        0xC0..=0xCB => {
            let mnem = match (b1 >> 2) & 3 {
                0 => "asl",
                1 => "lsr",
                _ => "asr",
            };
            let dst = d_op(module, r)?;
            build(module, Hint::PrefixF8, mnem, vec![imm(u8v), dst])?
        }
        0xCE => {
            let usp = mem_ind(mk_reg(module, "usp", None)?);
            build(module, Hint::PrefixF8, "movm", vec![usp, imm(u8v)])?
        }
        0xCF => {
            let usp = mem_ind(mk_reg(module, "usp", None)?);
            build(module, Hint::PrefixF8, "movm", vec![imm(u8v), usp])?
        }
        0xD0..=0xDD => {
            let cc = FPU_CC.get(usize::from(b1 - 0xD0)).copied().unwrap_or("");
            let mnem = format!("fb{cc}");
            build(module, Hint::PrefixF8, &mnem, vec![imm(s8v)])?
        }
        0xE0..=0xE7 | 0xEC..=0xEF => {
            let mnem = match (b1 >> 2) & 3 {
                0 => "and",
                1 => "or",
                _ => "btst",
            };
            let dst = d_op(module, r)?;
            build(module, Hint::PrefixF8, mnem, vec![imm(u8v), dst])?
        }
        0xE8..=0xEB => {
            let mnem = CC_EXT.get(usize::from(b1 - 0xE8)).copied().unwrap_or("bvc");
            build(module, Hint::PrefixF8, mnem, vec![imm(s8v)])?
        }
        0xF0..=0xF3 => {
            let mem_op = mem_disp(mk_gpr(module, 8 + r)?, s8v);
            let sp = special_op(module, "sp")?;
            build(module, Hint::PrefixF8, "mov", vec![mem_op, sp])?
        }
        0xF4..=0xF7 => {
            let sp = special_op(module, "sp")?;
            let mem_op = mem_disp(mk_gpr(module, 8 + r)?, s8v);
            build(module, Hint::PrefixF8, "mov", vec![sp, mem_op])?
        }
        0xFE => {
            let sp = special_op(module, "sp")?;
            build(module, Hint::PrefixF8, "add", vec![imm(s8v), sp])?
        }
        _ => return Ok(None),
    };
    Ok(Some((insn, 3)))
}

fn decode_fa(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let &[_, b1, lo, hi, ..] = bytes else {
        return Ok(None);
    };
    let s16 = i128::from(i16::from_le_bytes([lo, hi]));
    let u16v = i128::from(u16::from_le_bytes([lo, hi]));
    if b1 < 0x80 {
        let insn = decode_classic_disp_mem(module, Hint::PrefixFA, b1, s16)?;
        return Ok(Some((insn, 4)));
    }
    let r = b1 & 3;
    let hi_r = (b1 >> 2) & 3;
    let insn = match b1 {
        0x80..=0x8F if r == 0 => {
            let src = a_op(module, hi_r)?;
            build(module, Hint::PrefixFA, "mov", vec![src, mem_abs(u16v)])?
        }
        0x90..=0x9F => {
            let (mnem, src) = match r {
                0 => ("mov", a_op(module, hi_r)?),
                1 => ("mov", d_op(module, hi_r)?),
                2 => ("movbu", d_op(module, hi_r)?),
                _ => ("movhu", d_op(module, hi_r)?),
            };
            let dst = mem_disp(sp_reg(module)?, u16v);
            build(module, Hint::PrefixFA, mnem, vec![src, dst])?
        }
        0xA0..=0xA3 => {
            let dst = a_op(module, r)?;
            build(module, Hint::PrefixFA, "mov", vec![mem_abs(u16v), dst])?
        }
        0xB0..=0xBF => {
            let src = mem_disp(sp_reg(module)?, u16v);
            let (mnem, dst) = match (b1 >> 2) & 3 {
                0 => ("mov", a_op(module, r)?),
                1 => ("mov", d_op(module, r)?),
                2 => ("movbu", d_op(module, r)?),
                _ => ("movhu", d_op(module, r)?),
            };
            build(module, Hint::PrefixFA, mnem, vec![src, dst])?
        }
        0xC0..=0xC3 | 0xC8..=0xCB => {
            let mnem = if b1 < 0xC8 { "add" } else { "cmp" };
            let dst = d_op(module, r)?;
            build(module, Hint::PrefixFA, mnem, vec![imm(s16), dst])?
        }
        0xD0..=0xD3 => {
            let dst = a_op(module, r)?;
            build(module, Hint::PrefixFA, "add", vec![imm(s16), dst])?
        }
        0xD8..=0xDB => {
            let dst = a_op(module, r)?;
            build(module, Hint::PrefixFA, "cmp", vec![imm(u16v), dst])?
        }
        0xE0..=0xEF => {
            let mnem = match (b1 >> 2) & 3 {
                0 => "and",
                1 => "or",
                2 => "xor",
                _ => "btst",
            };
            let dst = d_op(module, r)?;
            build(module, Hint::PrefixFA, mnem, vec![imm(u16v), dst])?
        }
        0xF0..=0xFB => {
            let kind = usize::from((b1 - 0xF0) >> 2);
            let mnem = BIT_MNEMS.get(kind).copied().unwrap_or("bset");
            let mem_op = mem_disp(mk_gpr(module, 8 + r)?, i128::from(lo.cast_signed()));
            let ops = vec![imm(i128::from(hi)), mem_op];
            build(module, Hint::PrefixFA, mnem, ops)?
        }
        0xFC | 0xFD => {
            let mnem = if b1 == 0xFC { "and" } else { "or" };
            let psw = special_op(module, "psw")?;
            build(module, Hint::PrefixFA, mnem, vec![imm(u16v), psw])?
        }
        0xFE => {
            let sp = special_op(module, "sp")?;
            build(module, Hint::PrefixFA, "add", vec![imm(s16), sp])?
        }
        0xFF => build(module, Hint::PrefixFA, "calls", vec![imm(s16)])?,
        _ => return Ok(None),
    };
    Ok(Some((insn, 4)))
}

fn decode_fc(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let &[_, b1, b2, b3, b4, b5, ..] = bytes else {
        return Ok(None);
    };
    let s32 = i128::from(i32::from_le_bytes([b2, b3, b4, b5]));
    let u32v = i128::from(u32::from_le_bytes([b2, b3, b4, b5]));
    if b1 < 0x80 {
        let insn = decode_classic_disp_mem(module, Hint::PrefixFC, b1, s32)?;
        return Ok(Some((insn, 6)));
    }
    let r = b1 & 3;
    let hi_r = (b1 >> 2) & 3;
    let insn = match b1 {
        0x80..=0x8F => {
            let (mnem, src) = match r {
                0 => ("mov", a_op(module, hi_r)?),
                1 => ("mov", d_op(module, hi_r)?),
                2 => ("movbu", d_op(module, hi_r)?),
                _ => ("movhu", d_op(module, hi_r)?),
            };
            build(module, Hint::PrefixFC, mnem, vec![src, mem_abs(u32v)])?
        }
        0x90..=0x9F => {
            let (mnem, src) = match r {
                0 => ("mov", a_op(module, hi_r)?),
                1 => ("mov", d_op(module, hi_r)?),
                2 => ("movbu", d_op(module, hi_r)?),
                _ => ("movhu", d_op(module, hi_r)?),
            };
            let dst = mem_disp(sp_reg(module)?, u32v);
            build(module, Hint::PrefixFC, mnem, vec![src, dst])?
        }
        0xA0..=0xAF => {
            let (mnem, dst) = match (b1 >> 2) & 3 {
                0 => ("mov", a_op(module, r)?),
                1 => ("mov", d_op(module, r)?),
                2 => ("movbu", d_op(module, r)?),
                _ => ("movhu", d_op(module, r)?),
            };
            build(module, Hint::PrefixFC, mnem, vec![mem_abs(u32v), dst])?
        }
        0xB0..=0xBF => {
            let src = mem_disp(sp_reg(module)?, u32v);
            let (mnem, dst) = match (b1 >> 2) & 3 {
                0 => ("mov", a_op(module, r)?),
                1 => ("mov", d_op(module, r)?),
                2 => ("movbu", d_op(module, r)?),
                _ => ("movhu", d_op(module, r)?),
            };
            build(module, Hint::PrefixFC, mnem, vec![src, dst])?
        }
        0xC0..=0xDF => {
            let mnem = match (b1 >> 2) & 3 {
                0 => "add",
                1 => "sub",
                2 => "cmp",
                _ => "mov",
            };
            let dst = if b1 < 0xD0 {
                d_op(module, r)?
            } else {
                a_op(module, r)?
            };
            build(module, Hint::PrefixFC, mnem, vec![imm(s32), dst])?
        }
        0xE0..=0xEF => {
            let mnem = match (b1 >> 2) & 3 {
                0 => "and",
                1 => "or",
                2 => "xor",
                _ => "btst",
            };
            let dst = d_op(module, r)?;
            build(module, Hint::PrefixFC, mnem, vec![imm(u32v), dst])?
        }
        0xFC | 0xFD => {
            let mnem = if b1 == 0xFC { "and" } else { "or" };
            let epsw = special_op(module, "epsw")?;
            build(module, Hint::PrefixFC, mnem, vec![imm(u32v), epsw])?
        }
        0xFE => {
            let sp = special_op(module, "sp")?;
            build(module, Hint::PrefixFC, "add", vec![imm(s32), sp])?
        }
        0xFF => build(module, Hint::PrefixFC, "calls", vec![imm(s32)])?,
        _ => return Ok(None),
    };
    Ok(Some((insn, 6)))
}

fn decode_am33_mem(
    module: &mut AsmModule,
    hint: Hint,
    b1: u8,
    b2: u8,
    s_disp: Option<i128>,
    u_disp: Option<i128>,
) -> Result<Option<Instruction>> {
    let rn = b2 >> 4;
    let rm = b2 & 0xF;
    let (mnem, is_store, kind) = match b1 {
        0x0A => ("mov", false, 0),
        0x1A => ("mov", true, 0),
        0x2A => ("movbu", false, 0),
        0x3A => ("movbu", true, 0),
        0x4A => ("movhu", false, 0),
        0x5A => ("movhu", true, 0),
        0x6A => ("mov", false, 1),
        0x7A => ("mov", true, 1),
        0x8A => ("mov", false, 2),
        0x9A => ("mov", true, 2),
        0xAA => ("movbu", false, 2),
        0xBA => ("movbu", true, 2),
        0xCA => ("movhu", false, 2),
        0xDA => ("movhu", true, 2),
        0xEA => ("movhu", false, 1),
        0xFA => ("movhu", true, 1),
        _ => return Ok(None),
    };
    let mem_op = match kind {
        0 => {
            let base = mk_gpr(module, rm)?;
            match s_disp {
                Some(d) => mem_disp(base, d),
                None => mem_ind(base),
            }
        }
        1 => mem_postinc(mk_gpr(module, rm)?, s_disp),
        _ => {
            if rm != 0 {
                return Ok(None);
            }
            let sp = sp_reg(module)?;
            match u_disp {
                Some(d) => mem_disp(sp, d),
                None => mem_ind(sp),
            }
        }
    };
    let reg = gpr_op(module, rn)?;
    let ops = if is_store {
        vec![reg, mem_op]
    } else {
        vec![mem_op, reg]
    };
    Ok(Some(build(module, hint, mnem, ops)?))
}

fn decode_fmov_mem(
    module: &mut AsmModule,
    hint: Hint,
    b1: u8,
    b2: u8,
    s_disp: Option<i128>,
    u_disp: Option<i128>,
    fe_double: bool,
) -> Result<Option<Instruction>> {
    let hi_r = b2 >> 4;
    let lo_r = b2 & 0xF;
    let load_double_base = if fe_double { 0x40 } else { 0xA0 };

    // Loads: single 0x20..0x25, double load_double_base..+5
    let load_match = if (0x20..=0x25).contains(&b1) {
        Some((b1 - 0x20, false))
    } else if b1 >= load_double_base && b1 <= load_double_base + 5 {
        Some((b1 - load_double_base, true))
    } else {
        None
    };
    if let Some((off, is_dbl)) = load_match {
        if is_dbl && !lo_r.is_multiple_of(2) {
            return Ok(None);
        }
        let f_idx = ((off & 1) << 4) | lo_r;
        let mem = match off >> 1 {
            0 => {
                let base = mk_gpr(module, hi_r)?;
                match s_disp {
                    Some(d) => mem_disp(base, d),
                    None => mem_ind(base),
                }
            }
            1 => mem_postinc(mk_gpr(module, hi_r)?, s_disp),
            _ => {
                if hi_r != 0 {
                    return Ok(None);
                }
                let sp = sp_reg(module)?;
                match u_disp {
                    Some(d) => mem_disp(sp, d),
                    None => mem_ind(sp),
                }
            }
        };
        let dst = fpu_reg_op(module, f_idx, is_dbl)?;
        return Ok(Some(build(module, hint, "fmov", vec![mem, dst])?));
    }

    // Stores: single 0x30..0x34, 0x36; double 0xB0..0xB4, 0xB6 (or 0x50..0x54, 0x56 on 0xFE)
    let store_double_base = if fe_double { 0x50 } else { 0xB0 };
    let store_match = if matches!(b1, 0x30..=0x34 | 0x36) {
        Some((b1 - 0x30, false))
    } else if b1 >= store_double_base && matches!(b1 - store_double_base, 0..=4 | 6) {
        Some((b1 - store_double_base, true))
    } else {
        None
    };
    if let Some((off, is_dbl)) = store_match {
        if is_dbl && !hi_r.is_multiple_of(2) {
            return Ok(None);
        }
        let f_idx = (((off >> 1) & 1) << 4) | hi_r;
        let mem = if off >= 4 {
            if lo_r != 0 {
                return Ok(None);
            }
            let sp = sp_reg(module)?;
            match u_disp {
                Some(d) => mem_disp(sp, d),
                None => mem_ind(sp),
            }
        } else if (off & 1) == 0 {
            let base = mk_gpr(module, lo_r)?;
            match s_disp {
                Some(d) => mem_disp(base, d),
                None => mem_ind(base),
            }
        } else {
            mem_postinc(mk_gpr(module, lo_r)?, s_disp)
        };
        let src = fpu_reg_op(module, f_idx, is_dbl)?;
        return Ok(Some(build(module, hint, "fmov", vec![src, mem])?));
    }

    Ok(None)
}

fn fpu_reg_op(module: &mut AsmModule, idx: u8, double: bool) -> Result<Operand> {
    if double {
        Ok(Operand::Register(mk_fd(module, idx)?))
    } else {
        Ok(Operand::Register(mk_fs(module, idx)?))
    }
}

fn decode_udf_imm(module: &mut AsmModule, hint: Hint, b1: u8, val: i128) -> Result<Instruction> {
    let k = usize::from(b1 >> 4);
    let unsigned = (b1 & 0x04) != 0;
    let mnem = if unsigned {
        UDFU_MNEMS.get(k).copied().unwrap_or("udfu00")
    } else {
        UDF_MNEMS.get(k).copied().unwrap_or("udf00")
    };
    let dst = d_op(module, b1 & 3)?;
    build(module, hint, mnem, vec![imm(val), dst])
}

fn decode_f9(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let &[_, b1, b2, ..] = bytes else {
        return Ok(None);
    };
    if let Some(insn) = decode_am33_mem(module, Hint::PrefixF9, b1, b2, None, None)? {
        return Ok(Some((insn, 3)));
    }
    if let Some(insn) = decode_fmov_mem(module, Hint::PrefixF9, b1, b2, None, None, false)? {
        return Ok(Some((insn, 3)));
    }
    let hi_r = b2 >> 4;
    let lo_r = b2 & 0xF;

    if b1 == 0xA6 && lo_r == 0 {
        let mem = mem_ind(mk_gpr(module, hi_r)?);
        return Ok(Some((build(module, Hint::PrefixF9, "dcpf", vec![mem])?, 3)));
    }
    if b1 == 0xA7 && b2 == 0 {
        let mem = mem_ind(sp_reg(module)?);
        return Ok(Some((build(module, Hint::PrefixF9, "dcpf", vec![mem])?, 3)));
    }
    if b1 == 0xE8 && hi_r < 4 {
        let name = XR_NAMES.get(usize::from(hi_r)).copied().unwrap_or("sp");
        let src = special_op(module, name)?;
        let dst = gpr_op(module, lo_r)?;
        return Ok(Some((
            build(module, Hint::PrefixF9, "mov", vec![src, dst])?,
            3,
        )));
    }
    if b1 == 0xF8 && lo_r < 4 {
        let name = XR_NAMES.get(usize::from(lo_r)).copied().unwrap_or("sp");
        let src = gpr_op(module, hi_r)?;
        let dst = special_op(module, name)?;
        return Ok(Some((
            build(module, Hint::PrefixF9, "mov", vec![src, dst])?,
            3,
        )));
    }
    if let Some(entry) = AM33_OPS.iter().find(|e| e.op2 == Some(b1)) {
        if entry.unary_only {
            if hi_r != lo_r {
                return Ok(None);
            }
            let op = gpr_op(module, lo_r)?;
            return Ok(Some((
                build(module, Hint::PrefixF9, entry.mnemonic, vec![op])?,
                3,
            )));
        }
        let src = gpr_op(module, hi_r)?;
        let dst = gpr_op(module, lo_r)?;
        return Ok(Some((
            build(module, Hint::PrefixF9, entry.mnemonic, vec![src, dst])?,
            3,
        )));
    }
    if let Some(insn) = decode_f9_fpu(module, b1, hi_r, lo_r)? {
        return Ok(Some((insn, 3)));
    }
    // AM30 `udf`/`udfu` imm8 in non-FPU upper nibbles `0x0, 0x1, 0x8, 0x9`.
    if matches!(b1 >> 4, 0x0 | 0x1 | 0x8 | 0x9) && (b1 & 0xF) < 8 {
        let val = if (b1 & 0x04) != 0 {
            i128::from(b2)
        } else {
            i128::from(b2.cast_signed())
        };
        return Ok(Some((decode_udf_imm(module, Hint::PrefixF9, b1, val)?, 3)));
    }
    Ok(None)
}

fn decode_f9_fpu(
    module: &mut AsmModule,
    b1: u8,
    hi_r: u8,
    lo_r: u8,
) -> Result<Option<Instruction>> {
    match b1 {
        0x26..=0x27 => {
            let src = gpr_op(module, hi_r)?;
            let dst = fpu_reg_op(module, ((b1 & 1) << 4) | lo_r, false)?;
            return Ok(Some(build(module, Hint::PrefixF9, "fmov", vec![src, dst])?));
        }
        0x35 | 0x37 => {
            let src = fpu_reg_op(module, (((b1 >> 1) & 1) << 4) | hi_r, false)?;
            let dst = gpr_op(module, lo_r)?;
            return Ok(Some(build(module, Hint::PrefixF9, "fmov", vec![src, dst])?));
        }
        0xB5 if lo_r == 0 => {
            let src = gpr_op(module, hi_r)?;
            let dst = special_op(module, "fpcr")?;
            return Ok(Some(build(module, Hint::PrefixF9, "fmov", vec![src, dst])?));
        }
        0xB7 if hi_r == 0 => {
            let src = special_op(module, "fpcr")?;
            let dst = gpr_op(module, lo_r)?;
            return Ok(Some(build(module, Hint::PrefixF9, "fmov", vec![src, dst])?));
        }
        _ => {}
    }

    let is_dbl = (b1 & 0x80) != 0;
    let base_no_dbl = b1 & 0x7F;

    // 1-reg unary (`fabs`, `fneg`, `frsqrt`, `fsqrt`)
    if let Some(&(mnem, _, _)) = FPU_UNARY_OPS
        .iter()
        .find(|&&(_, f9_b, _)| (base_no_dbl & 0xFE) == f9_b)
    {
        if hi_r != 0 || (is_dbl && !lo_r.is_multiple_of(2)) {
            return Ok(None);
        }
        let op = fpu_reg_op(module, ((base_no_dbl & 1) << 4) | lo_r, is_dbl)?;
        return Ok(Some(build(module, Hint::PrefixF9, mnem, vec![op])?));
    }

    // 2-reg (`fmov`, `fcmp`, `fadd`, `fsub`, `fmul`, `fdiv`)
    let mnem_2 = match base_no_dbl & 0xFC {
        0x40 => Some("fmov"),
        0x54 => Some("fcmp"),
        b => FPU_BIN_OPS
            .iter()
            .find(|&&(_, op_b)| op_b == b)
            .map(|&(m, _)| m),
    };
    if let Some(mnem) = mnem_2 {
        if is_dbl && (!hi_r.is_multiple_of(2) || !lo_r.is_multiple_of(2)) {
            return Ok(None);
        }
        let f1 = (((base_no_dbl >> 1) & 1) << 4) | hi_r;
        let f2 = ((base_no_dbl & 1) << 4) | lo_r;
        let op1 = fpu_reg_op(module, f1, is_dbl)?;
        let op2 = fpu_reg_op(module, f2, is_dbl)?;
        return Ok(Some(build(module, Hint::PrefixF9, mnem, vec![op1, op2])?));
    }
    Ok(None)
}

fn decode_fb(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let &[_, b1, b2, b3, ..] = bytes else {
        return Ok(None);
    };
    let s8 = i128::from(b3.cast_signed());
    let u8v = i128::from(b3);
    if let Some(insn) = decode_am33_mem(module, Hint::PrefixFB, b1, b2, Some(s8), Some(u8v))? {
        return Ok(Some((insn, 4)));
    }
    if let Some(insn) = decode_am33_abs(module, Hint::PrefixFB, b1, b2, u8v)? {
        return Ok(Some((insn, 4)));
    }
    if let Some(insn) = decode_fmov_mem(module, Hint::PrefixFB, b1, b2, Some(s8), Some(u8v), false)?
    {
        return Ok(Some((insn, 4)));
    }
    let hi_r = b2 >> 4;
    let lo_r = b2 & 0xF;

    if let Some(insn) = decode_fb_am33(module, b1, hi_r, lo_r, b3)? {
        return Ok(Some((insn, 4)));
    }
    if let Some(insn) = decode_fb_fpu(module, b1, hi_r, lo_r, b3)? {
        return Ok(Some((insn, 4)));
    }
    // AM30 `udf00`/`udf01`/`udfu00`/`udfu01` imm16
    if matches!(b1 >> 4, 0x0 | 0x1) && (b1 & 0xF) < 8 {
        let val = if (b1 & 0x04) != 0 {
            i128::from(u16::from_le_bytes([b2, b3]))
        } else {
            i128::from(i16::from_le_bytes([b2, b3]))
        };
        return Ok(Some((decode_udf_imm(module, Hint::PrefixFB, b1, val)?, 4)));
    }
    Ok(None)
}

fn decode_fb_am33(
    module: &mut AsmModule,
    b1: u8,
    hi_r: u8,
    lo_r: u8,
    b3: u8,
) -> Result<Option<Instruction>> {
    // Indexed AM33 load/store (`0x8E..0xDE`)
    let idx_ls = match b1 {
        0x8E => Some(("mov", false)),
        0x9E => Some(("mov", true)),
        0xAE => Some(("movbu", false)),
        0xBE => Some(("movbu", true)),
        0xCE => Some(("movhu", false)),
        0xDE => Some(("movhu", true)),
        _ => None,
    };
    if let Some((mnem, is_store)) = idx_ls {
        if (b3 & 0xF) != 0 {
            return Ok(None);
        }
        let mem = mem_idx(mk_gpr(module, hi_r)?, mk_gpr(module, lo_r)?);
        let reg = gpr_op(module, b3 >> 4)?;
        let ops = if is_store {
            vec![reg, mem]
        } else {
            vec![mem, reg]
        };
        return Ok(Some(build(module, Hint::PrefixFB, mnem, ops)?));
    }
    if b1 == 0xA6 && b3 == 0 {
        let mem = mem_idx(mk_gpr(module, hi_r)?, mk_gpr(module, lo_r)?);
        return Ok(Some(build(module, Hint::PrefixFB, "dcpf", vec![mem])?));
    }
    if b1 == 0xA7 && lo_r == 0 {
        let mem = mem_disp(mk_gpr(module, hi_r)?, i128::from(b3.cast_signed()));
        return Ok(Some(build(module, Hint::PrefixFB, "dcpf", vec![mem])?));
    }
    if b1 == 0xAF && b3 == 0 {
        let ops = vec![gpr_op(module, hi_r)?, gpr_op(module, lo_r)?];
        return Ok(Some(build(module, Hint::PrefixFB, "sat24", ops)?));
    }
    if b1 == 0xF8 && hi_r == lo_r && lo_r < 4 {
        let name = XR_NAMES.get(usize::from(lo_r)).copied().unwrap_or("sp");
        let ops = vec![imm(i128::from(b3)), special_op(module, name)?];
        return Ok(Some(build(module, Hint::PrefixFB, "mov", ops)?));
    }
    // 3-reg and 4-reg ALU/MAC
    for entry in AM33_OPS {
        match entry.multi {
            MultiReg::Three(op3) if op3 == b1 => {
                if (b3 & 0xF) != 0 {
                    return Ok(None);
                }
                let ops = vec![
                    gpr_op(module, hi_r)?,
                    gpr_op(module, lo_r)?,
                    gpr_op(module, b3 >> 4)?,
                ];
                return Ok(Some(build(module, Hint::PrefixFB, entry.mnemonic, ops)?));
            }
            MultiReg::Four(op4) if op4 == b1 => {
                let ops = vec![
                    gpr_op(module, hi_r)?,
                    gpr_op(module, lo_r)?,
                    gpr_op(module, b3 >> 4)?,
                    gpr_op(module, b3 & 0xF)?,
                ];
                return Ok(Some(build(module, Hint::PrefixFB, entry.mnemonic, ops)?));
            }
            _ => {}
        }
    }
    // Immediate8 ALU/MAC
    if let Some((entry, kind)) = AM33_OPS
        .iter()
        .find_map(|e| e.op_imm.filter(|&(op, _)| op == b1).map(|(_, k)| (e, k)))
    {
        if hi_r != lo_r {
            return Ok(None);
        }
        let val = match kind {
            ImmKind::Signed8_24_32 => i128::from(b3.cast_signed()),
            ImmKind::Unsigned8_24_32 | ImmKind::Unsigned8Only => i128::from(b3),
            ImmKind::Imm32Only => return Ok(None),
        };
        let ops = vec![imm(val), gpr_op(module, lo_r)?];
        return Ok(Some(build(module, Hint::PrefixFB, entry.mnemonic, ops)?));
    }
    Ok(None)
}

fn decode_fb_fpu(
    module: &mut AsmModule,
    b1: u8,
    hi_r: u8,
    lo_r: u8,
    b3: u8,
) -> Result<Option<Instruction>> {
    // Indexed `fmov`
    if matches!(b1, 0x27 | 0x37 | 0x47 | 0x57) {
        if (b3 & 0x0D) != 0 {
            return Ok(None);
        }
        let is_dbl = b1 >= 0x47;
        let is_store = b1 == 0x37 || b1 == 0x57;
        let f_lo = b3 >> 4;
        if is_dbl && !f_lo.is_multiple_of(2) {
            return Ok(None);
        }
        let f_idx = (((b3 >> 1) & 1) << 4) | f_lo;
        let mem = mem_idx(mk_gpr(module, hi_r)?, mk_gpr(module, lo_r)?);
        let reg = fpu_reg_op(module, f_idx, is_dbl)?;
        let ops = if is_store {
            vec![reg, mem]
        } else {
            vec![mem, reg]
        };
        return Ok(Some(build(module, Hint::PrefixFB, "fmov", ops)?));
    }

    // 4-reg FMA (`0x80..=0x87`, `0x90..=0x97`)
    if let Some(&(mnem, _)) = FPU_FMA_OPS.iter().find(|&&(_, op_b)| (b1 & 0xFC) == op_b) {
        let f1 = (((b3 >> 3) & 1) << 4) | hi_r;
        let f2 = (((b3 >> 2) & 1) << 4) | lo_r;
        let f3 = (((b3 >> 1) & 1) << 4) | (b3 >> 4);
        let fa = ((b3 & 1) << 2) | (b1 & 3);
        let ops = vec![
            fpu_reg_op(module, f1, false)?,
            fpu_reg_op(module, f2, false)?,
            fpu_reg_op(module, f3, false)?,
            fpu_reg_op(module, fa, false)?,
        ];
        return Ok(Some(build(module, Hint::PrefixFB, mnem, ops)?));
    }

    // Conversions (`ftoi`, `itof`, `ftod`, `dtof`)
    let conv = match b1 {
        0x40 => Some(("ftoi", false, false)),
        0x42 => Some(("itof", false, false)),
        0x52 => Some(("ftod", false, true)),
        0x56 => Some(("dtof", true, false)),
        _ => None,
    };
    if let Some((mnem, d1, d2)) = conv {
        let f2_lo = b3 >> 4;
        if lo_r != 0
            || (b3 & 0x05) != 0
            || (d1 && !hi_r.is_multiple_of(2))
            || (d2 && !f2_lo.is_multiple_of(2))
        {
            return Ok(None);
        }
        let f1 = (((b3 >> 3) & 1) << 4) | hi_r;
        let f2 = (((b3 >> 1) & 1) << 4) | f2_lo;
        let op1 = fpu_reg_op(module, f1, d1)?;
        let op2 = fpu_reg_op(module, f2, d2)?;
        return Ok(Some(build(module, Hint::PrefixFB, mnem, vec![op1, op2])?));
    }

    let is_dbl = (b1 & 0x80) != 0;
    let base = b1 & 0x7F;

    // 3-reg binary (`fadd`, `fsub`, `fmul`, `fdiv`)
    if let Some(&(mnem, _)) = FPU_BIN_OPS.iter().find(|&&(_, op_b)| op_b == base) {
        let f3_lo = b3 >> 4;
        if (b3 & 1) != 0
            || (is_dbl
                && (!hi_r.is_multiple_of(2) || !lo_r.is_multiple_of(2) || !f3_lo.is_multiple_of(2)))
        {
            return Ok(None);
        }
        let f1 = (((b3 >> 3) & 1) << 4) | hi_r;
        let f2 = (((b3 >> 2) & 1) << 4) | lo_r;
        let f3 = (((b3 >> 1) & 1) << 4) | f3_lo;
        let ops = vec![
            fpu_reg_op(module, f1, is_dbl)?,
            fpu_reg_op(module, f2, is_dbl)?,
            fpu_reg_op(module, f3, is_dbl)?,
        ];
        return Ok(Some(build(module, Hint::PrefixFB, mnem, ops)?));
    }

    // 2-reg unary (`fabs`, `fneg`, `frsqrt`, `fsqrt`)
    if let Some(&(mnem, _, _)) = FPU_UNARY_OPS.iter().find(|&&(_, _, fb_b)| fb_b == base) {
        let f2_lo = b3 >> 4;
        if lo_r != 0
            || (b3 & 0x05) != 0
            || (is_dbl && (!hi_r.is_multiple_of(2) || !f2_lo.is_multiple_of(2)))
        {
            return Ok(None);
        }
        let f1 = (((b3 >> 3) & 1) << 4) | hi_r;
        let f2 = (((b3 >> 1) & 1) << 4) | f2_lo;
        let op1 = fpu_reg_op(module, f1, is_dbl)?;
        let op2 = fpu_reg_op(module, f2, is_dbl)?;
        return Ok(Some(build(module, Hint::PrefixFB, mnem, vec![op1, op2])?));
    }

    Ok(None)
}

fn decode_am33_abs(
    module: &mut AsmModule,
    hint: Hint,
    b1: u8,
    b2: u8,
    addr: i128,
) -> Result<Option<Instruction>> {
    let (mnem, is_store) = match b1 {
        0x0E => ("mov", false),
        0x1E => ("mov", true),
        0x2E => ("movbu", false),
        0x3E => ("movbu", true),
        0x4E => ("movhu", false),
        0x5E => ("movhu", true),
        _ => return Ok(None),
    };
    if (b2 & 0xF) != 0 {
        return Ok(None);
    }
    let reg = gpr_op(module, b2 >> 4)?;
    let mem_op = mem_abs(addr);
    let ops = if is_store {
        vec![reg, mem_op]
    } else {
        vec![mem_op, reg]
    };
    Ok(Some(build(module, hint, mnem, ops)?))
}

fn decode_fd(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let &[_, b1, b2, b3, b4, b5, ..] = bytes else {
        return Ok(None);
    };
    let s24 = sign_ext_24([b3, b4, b5]);
    let u24 = zero_ext_24([b3, b4, b5]);
    if let Some(insn) = decode_am33_mem(module, Hint::PrefixFD, b1, b2, Some(s24), Some(u24))? {
        return Ok(Some((insn, 6)));
    }
    if let Some(insn) = decode_am33_abs(module, Hint::PrefixFD, b1, b2, u24)? {
        return Ok(Some((insn, 6)));
    }
    if let Some(insn) =
        decode_fmov_mem(module, Hint::PrefixFD, b1, b2, Some(s24), Some(u24), false)?
    {
        return Ok(Some((insn, 6)));
    }
    let hi_r = b2 >> 4;
    let lo_r = b2 & 0xF;
    if b1 == 0xA7 && lo_r == 0 {
        let mem = mem_disp(mk_gpr(module, hi_r)?, s24);
        return Ok(Some((build(module, Hint::PrefixFD, "dcpf", vec![mem])?, 6)));
    }
    if b1 == 0xB5 {
        let val = i128::from(i32::from_le_bytes([b2, b3, b4, b5]));
        let fpcr = special_op(module, "fpcr")?;
        return Ok(Some((
            build(module, Hint::PrefixFD, "fmov", vec![imm(val), fpcr])?,
            6,
        )));
    }
    if b1 == 0xF8 && hi_r == lo_r && lo_r < 4 {
        let name = XR_NAMES.get(usize::from(lo_r)).copied().unwrap_or("sp");
        let ops = vec![imm(u24), special_op(module, name)?];
        return Ok(Some((build(module, Hint::PrefixFD, "mov", ops)?, 6)));
    }
    if let Some((entry, kind)) = AM33_OPS
        .iter()
        .find_map(|e| e.op_imm.filter(|&(op, _)| op == b1).map(|(_, k)| (e, k)))
    {
        if hi_r != lo_r {
            return Ok(None);
        }
        let val = match kind {
            ImmKind::Signed8_24_32 => s24,
            ImmKind::Unsigned8_24_32 => u24,
            ImmKind::Unsigned8Only | ImmKind::Imm32Only => return Ok(None),
        };
        let ops = vec![imm(val), gpr_op(module, lo_r)?];
        return Ok(Some((
            build(module, Hint::PrefixFD, entry.mnemonic, ops)?,
            6,
        )));
    }
    // AM30 `udf`/`udfu` imm32 in non-FPU upper nibbles.
    if !matches!(b1 >> 4, 0x2 | 0x3 | 0xA | 0xB) && (b1 & 0xF) < 8 {
        let val = i128::from(i32::from_le_bytes([b2, b3, b4, b5]));
        return Ok(Some((decode_udf_imm(module, Hint::PrefixFD, b1, val)?, 6)));
    }
    Ok(None)
}

fn decode_fe(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let &[_, b1, ..] = bytes else {
        return Ok(None);
    };
    if (0x80..=0x82).contains(&b1) {
        let &[_, _, lo, hi, mask, ..] = bytes else {
            return Ok(None);
        };
        let mnem = BIT_MNEMS
            .get(usize::from(b1 - 0x80))
            .copied()
            .unwrap_or("bset");
        let addr = i128::from(u16::from_le_bytes([lo, hi]));
        let ops = vec![imm(i128::from(mask)), mem_abs(addr)];
        return Ok(Some((build(module, Hint::Wide16, mnem, ops)?, 5)));
    }
    if b1 <= 0x02 {
        let &[_, _, a0, a1, a2, a3, mask, ..] = bytes else {
            return Ok(None);
        };
        let mnem = BIT_MNEMS.get(usize::from(b1)).copied().unwrap_or("bset");
        let addr = i128::from(u32::from_le_bytes([a0, a1, a2, a3]));
        let ops = vec![imm(i128::from(mask)), mem_abs(addr)];
        return Ok(Some((build(module, Hint::Wide32, mnem, ops)?, 7)));
    }
    let &[_, _, b2, b3, b4, b5, b6, ..] = bytes else {
        return Ok(None);
    };
    let s32 = i128::from(i32::from_le_bytes([b3, b4, b5, b6]));
    let u32v = i128::from(u32::from_le_bytes([b3, b4, b5, b6]));

    if let Some(insn) = decode_am33_mem(module, Hint::PrefixFE, b1, b2, Some(s32), Some(u32v))? {
        return Ok(Some((insn, 7)));
    }
    if let Some(insn) = decode_am33_abs(module, Hint::PrefixFE, b1, b2, u32v)? {
        return Ok(Some((insn, 7)));
    }
    if let Some(insn) =
        decode_fmov_mem(module, Hint::PrefixFE, b1, b2, Some(s32), Some(u32v), true)?
    {
        return Ok(Some((insn, 7)));
    }
    let hi_r = b2 >> 4;
    let lo_r = b2 & 0xF;
    if b1 == 0x46 && lo_r == 0 {
        let mem = mem_disp(mk_gpr(module, hi_r)?, s32);
        return Ok(Some((build(module, Hint::PrefixFE, "dcpf", vec![mem])?, 7)));
    }
    if b1 == 0xF8 && hi_r == lo_r && lo_r < 4 {
        let name = XR_NAMES.get(usize::from(lo_r)).copied().unwrap_or("sp");
        let ops = vec![imm(u32v), special_op(module, name)?];
        return Ok(Some((build(module, Hint::PrefixFE, "mov", ops)?, 7)));
    }
    if let Some((entry, kind)) = AM33_OPS
        .iter()
        .find_map(|e| e.op_imm.filter(|&(op, _)| op == b1).map(|(_, k)| (e, k)))
    {
        if hi_r != lo_r {
            return Ok(None);
        }
        let val = match kind {
            ImmKind::Signed8_24_32 | ImmKind::Imm32Only => s32,
            ImmKind::Unsigned8_24_32 => u32v,
            ImmKind::Unsigned8Only => return Ok(None),
        };
        let ops = vec![imm(val), gpr_op(module, lo_r)?];
        return Ok(Some((
            build(module, Hint::PrefixFE, entry.mnemonic, ops)?,
            7,
        )));
    }
    if let Some(insn) = decode_fe_fpu(module, b1, hi_r, lo_r, u32v)? {
        return Ok(Some((insn, 7)));
    }
    Ok(None)
}

fn decode_fe_fpu(
    module: &mut AsmModule,
    b1: u8,
    hi_r: u8,
    lo_r: u8,
    u32v: i128,
) -> Result<Option<Instruction>> {
    if matches!(b1, 0x26..=0x27) && hi_r == 0 {
        let ops = vec![
            imm(u32v),
            fpu_reg_op(module, ((b1 & 1) << 4) | lo_r, false)?,
        ];
        return Ok(Some(build(module, Hint::PrefixFE, "fmov", ops)?));
    }
    if matches!(b1, 0x35 | 0x37) && lo_r == 0 {
        let ops = vec![
            imm(u32v),
            fpu_reg_op(module, (((b1 >> 1) & 1) << 4) | hi_r, false)?,
        ];
        return Ok(Some(build(module, Hint::PrefixFE, "fcmp", ops)?));
    }
    if let Some(&(mnem, _)) = FPU_BIN_OPS.iter().find(|&&(_, op_b)| (b1 & 0xFC) == op_b) {
        let f1 = (((b1 >> 1) & 1) << 4) | hi_r;
        let f2 = ((b1 & 1) << 4) | lo_r;
        let ops = vec![
            imm(u32v),
            fpu_reg_op(module, f1, false)?,
            fpu_reg_op(module, f2, false)?,
        ];
        return Ok(Some(build(module, Hint::PrefixFE, mnem, ops)?));
    }
    Ok(None)
}
