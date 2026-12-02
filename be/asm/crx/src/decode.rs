use crate::tables::{
    ALU_OPS, CMPB_CCS, EXT3008_OPS, PREG_TABLE, ZERO_OPS, cc_name, decode_cst4, encode_cst4,
};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, Expr, Instruction, InstructionEncoding, MemoryOperand, Operand, Register, Result,
};

pub(crate) fn decode(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let Some((&b0, rest)) = bytes.split_first() else {
        return Ok(None);
    };
    let Some(&b1) = rest.first() else {
        let ops = vec![Operand::Immediate(Expr::Integer(i128::from(b0)))];
        let insn = make_insn(module, u32::from(b0), "insn8", ops, vec![b0], false)?;
        return Ok(Some((insn, 1)));
    };
    let hw0 = u16::from_le_bytes([b0, b1]);

    if let Some((name, ops, len)) = decode_structured(module, hw0, bytes)? {
        let raw = bytes.get(..len).map_or_default(<[u8]>::to_vec);
        let insn = make_insn(module, u32::from(hw0), &name, ops, raw, true)?;
        return Ok(Some((insn, len)));
    }

    let ops = vec![Operand::Immediate(Expr::Integer(i128::from(hw0)))];
    let insn = make_insn(module, u32::from(hw0), "insn16", ops, vec![b0, b1], false)?;
    Ok(Some((insn, 2)))
}

fn read_hw(bytes: &[u8], offset: usize) -> Option<u16> {
    let b0 = *bytes.get(offset)?;
    let b1 = *bytes.get(offset + 1)?;
    Some(u16::from_le_bytes([b0, b1]))
}

fn decode_structured(
    module: &mut AsmModule,
    hw0: u16,
    bytes: &[u8],
) -> Result<Option<(String, Vec<Operand>, usize)>> {
    for &(name, code) in ZERO_OPS {
        if hw0 == code {
            return Ok(Some((String::from(name), Vec::new(), 2)));
        }
    }
    let top = hw0 >> 12;
    if top <= 0x2 || (0x4..=0x6).contains(&top) {
        return decode_alu_or_reg_shift(module, hw0, bytes);
    }
    if top == 0x3 {
        return decode_prefix_3(module, hw0, bytes);
    }
    if top == 0x7 {
        return Ok(decode_bcc(hw0, bytes));
    }
    if matches!(top, 0x8..=0xA | 0xC..=0xE) {
        return decode_short_load_stor(module, hw0, bytes);
    }
    decode_high_16(module, hw0)
}

fn decode_alu_or_reg_shift(
    module: &mut AsmModule,
    hw0: u16,
    bytes: &[u8],
) -> Result<Option<(String, Vec<Operand>, usize)>> {
    let top = hw0 >> 12;
    let op_nib = (hw0 >> 8) & 0xF;
    let f4 = (hw0 >> 4) & 0xF;
    let rd = hw0 & 0xF;
    let sz_char = match top & 3 {
        0 => 'b',
        1 => 'w',
        _ => 'd',
    };

    if top >= 4 {
        if op_nib >= 0xD {
            let base = match op_nib {
                0xD => "sll",
                0xE => "srl",
                _ => "sra",
            };
            let ops = vec![make_gpr_op(module, f4)?, make_gpr_op(module, rd)?];
            return Ok(Some((format!("{base}{sz_char}"), ops, 2)));
        }
        for &(name, code) in ALU_OPS {
            if code == op_nib {
                let ops = vec![make_gpr_op(module, f4)?, make_gpr_op(module, rd)?];
                return Ok(Some((format!("{name}{sz_char}"), ops, 2)));
            }
        }
        return Ok(None);
    }

    let Some(name) = ALU_OPS
        .iter()
        .find_map(|&(n, c)| (c == op_nib).then_some(n))
    else {
        return Ok(None);
    };
    if let Some(val) = decode_cst4(f4) {
        let ops = vec![
            Operand::Immediate(Expr::Integer(val)),
            make_gpr_op(module, rd)?,
        ];
        return Ok(Some((format!("{name}{sz_char}"), ops, 2)));
    }
    if f4 == 0xE {
        let Some(hw1) = read_hw(bytes, 2) else {
            return Ok(None);
        };
        let val = i128::from(hw1.cast_signed());
        if encode_cst4(val).is_some() {
            return Ok(None);
        }
        let ops = vec![
            Operand::Immediate(Expr::Integer(val)),
            make_gpr_op(module, rd)?,
        ];
        return Ok(Some((format!("{name}{sz_char}"), ops, 4)));
    }
    if top == 2 {
        let (Some(hw1), Some(hw2)) = (read_hw(bytes, 2), read_hw(bytes, 4)) else {
            return Ok(None);
        };
        let imm32 = ((u32::from(hw1) << 16) | u32::from(hw2)).cast_signed();
        let val = i128::from(imm32);
        if (-32768..=32767).contains(&val) {
            return Ok(None);
        }
        let ops = vec![
            Operand::Immediate(Expr::Integer(val)),
            make_gpr_op(module, rd)?,
        ];
        return Ok(Some((format!("{name}{sz_char}"), ops, 6)));
    }
    Ok(None)
}

fn decode_bcc(hw0: u16, bytes: &[u8]) -> Option<(String, Vec<Operand>, usize)> {
    let cc = (hw0 >> 8) & 0xF;
    let name = if cc == 0xE {
        String::from("br")
    } else {
        let s = cc_name(cc)?;
        format!("b{s}")
    };
    let d8 = (hw0 & 0xFF) as u8;
    if d8 == 0x7E {
        let hw1 = read_hw(bytes, 2)?;
        let d = i128::from(hw1.cast_signed());
        if (-128..=125).contains(&d) {
            return None;
        }
        return Some((name, vec![Operand::Immediate(Expr::Integer(d << 1))], 4));
    }
    if d8 == 0x7F {
        let (hw1, hw2) = (read_hw(bytes, 2)?, read_hw(bytes, 4)?);
        let d = i128::from(((u32::from(hw1) << 16) | u32::from(hw2)).cast_signed());
        if (-32768..=32767).contains(&d) {
            return None;
        }
        return Some((name, vec![Operand::Immediate(Expr::Integer(d << 1))], 6));
    }
    let d = i128::from(d8.cast_signed());
    Some((name, vec![Operand::Immediate(Expr::Integer(d << 1))], 2))
}

fn decode_short_load_stor(
    module: &mut AsmModule,
    hw0: u16,
    bytes: &[u8],
) -> Result<Option<(String, Vec<Operand>, usize)>> {
    let top = hw0 >> 12;
    let is_store = top >= 0xC;
    let sz = if is_store { top - 0xC } else { top - 0x8 };
    let name = ls_name(is_store, sz);
    let reg = (hw0 >> 8) & 0xF;
    let u = (hw0 >> 4) & 0xF;
    let rb = hw0 & 0xF;

    let (disp, len) = if u <= 13 {
        (i128::from(u) << sz, 2)
    } else if u == 0xE {
        let Some(hw1) = read_hw(bytes, 2) else {
            return Ok(None);
        };
        let d = i128::from(hw1.cast_signed());
        let step = 1_i128 << sz;
        if d >= 0 && d <= 13 * step && (d & (step - 1)) == 0 {
            return Ok(None);
        }
        (d, 4)
    } else {
        let (Some(hw1), Some(hw2)) = (read_hw(bytes, 2), read_hw(bytes, 4)) else {
            return Ok(None);
        };
        let d = i128::from(((u32::from(hw1) << 16) | u32::from(hw2)).cast_signed());
        if (-32768..=32767).contains(&d) {
            return Ok(None);
        }
        (d, 6)
    };
    let mem = Operand::Memory(MemoryOperand {
        base: Some(make_gpr(module, rb)?),
        index: None,
        scale: 1,
        displacement: Some(Expr::Integer(disp)),
    });
    let reg_op = make_gpr_op(module, reg)?;
    let ops = if is_store {
        vec![reg_op, mem]
    } else {
        vec![mem, reg_op]
    };
    Ok(Some((String::from(name), ops, len)))
}

fn decode_high_16(
    module: &mut AsmModule,
    hw0: u16,
) -> Result<Option<(String, Vec<Operand>, usize)>> {
    let f4 = (hw0 >> 4) & 0xF;
    let r = hw0 & 0xF;

    if (0xB600..=0xB9FF).contains(&hw0) {
        let name = match hw0 >> 8 {
            0xB6 => "sllw",
            0xB7 => "srlw",
            0xB8 => "sraw",
            _ => "rotw",
        };
        let ops = vec![
            Operand::Immediate(Expr::Integer(i128::from(f4))),
            make_gpr_op(module, r)?,
        ];
        return Ok(Some((String::from(name), ops, 2)));
    }
    if (0xBA00..=0xBAEF).contains(&hw0) {
        let name = if f4 == 0xE {
            String::from("jump")
        } else {
            format!("j{}", cc_name(f4).unwrap_or(""))
        };
        return Ok(Some((name, vec![make_gpr_op(module, r)?], 2)));
    }
    if (0xBB00..=0xBBDF).contains(&hw0) {
        let s = cc_name(f4).unwrap_or("");
        return Ok(Some((format!("s{s}"), vec![make_gpr_op(module, r)?], 2)));
    }
    if (0xBD00..=0xBFFF).contains(&hw0) {
        let name = match hw0 >> 8 {
            0xBD => "cbitw",
            0xBE => "sbitw",
            _ => "tbitw",
        };
        return Ok(Some((
            String::from(name),
            vec![
                Operand::Immediate(Expr::Integer(i128::from(f4))),
                make_ind0(module, r)?,
            ],
            2,
        )));
    }
    decode_f_16(module, hw0)
}

fn decode_f_16(module: &mut AsmModule, hw0: u16) -> Result<Option<(String, Vec<Operand>, usize)>> {
    let r = hw0 & 0xF;
    if (0xF000..=0xF5FF).contains(&hw0) {
        let cnt = (hw0 >> 4) & 0x1F;
        let name = match hw0 & 0xFE00 {
            0xF000 => "slld",
            0xF200 => "srld",
            _ => "srad",
        };
        let ops = vec![
            Operand::Immediate(Expr::Integer(i128::from(cnt))),
            make_gpr_op(module, r)?,
        ];
        return Ok(Some((String::from(name), ops, 2)));
    }
    if (0xF600..=0xFBFF).contains(&hw0) {
        let pos = (hw0 >> 4) & 0x1F;
        let name = match hw0 & 0xFE00 {
            0xF600 => "cbitd",
            0xF800 => "sbitd",
            _ => "tbitd",
        };
        return Ok(Some((
            String::from(name),
            vec![
                Operand::Immediate(Expr::Integer(i128::from(pos))),
                make_ind0(module, r)?,
            ],
            2,
        )));
    }
    if (0xFC00..=0xFDFF).contains(&hw0) {
        let cnt = (hw0 >> 4) & 7;
        let name = match hw0 & 0xFF80 {
            0xFC00 => "sllb",
            0xFC80 => "srlb",
            0xFD00 => "srab",
            _ => "rotb",
        };
        let ops = vec![
            Operand::Immediate(Expr::Integer(i128::from(cnt))),
            make_gpr_op(module, r)?,
        ];
        return Ok(Some((String::from(name), ops, 2)));
    }
    if (0xFE00..=0xFF7F).contains(&hw0) {
        let pos = (hw0 >> 4) & 7;
        let name = match hw0 & 0xFF80 {
            0xFE00 => "cbitb",
            0xFE80 => "sbitb",
            _ => "tbitb",
        };
        return Ok(Some((
            String::from(name),
            vec![
                Operand::Immediate(Expr::Integer(i128::from(pos))),
                make_ind0(module, r)?,
            ],
            2,
        )));
    }
    let single = match hw0 & 0xFFF0 {
        0xFF80 => "jal",
        0xFF90 => "getrfid",
        0xFFA0 => "setrfid",
        0xFFB0 => "push",
        0xFFC0 => "pop",
        0xFFD0 => "popret",
        0xFFF0 => {
            return Ok(Some((
                String::from("excp"),
                vec![Operand::Immediate(Expr::Integer(i128::from(r)))],
                2,
            )));
        }
        _ => return Ok(None),
    };
    Ok(Some((
        String::from(single),
        vec![make_gpr_op(module, r)?],
        2,
    )))
}

fn decode_prefix_3(
    module: &mut AsmModule,
    hw0: u16,
    bytes: &[u8],
) -> Result<Option<(String, Vec<Operand>, usize)>> {
    if hw0 == 0x3008 {
        return decode_3008(module, bytes);
    }
    if hw0 == 0x3009 || hw0 == 0x300A {
        let Some(hw1) = read_hw(bytes, 2) else {
            return Ok(None);
        };
        if hw0 == 0x3009 {
            if (hw1 & 0xF000) != 0 {
                return Ok(None);
            }
            let Some(pname) = preg_name(hw1 & 0xFF) else {
                return Ok(None);
            };
            let ops = vec![
                make_gpr_op(module, (hw1 >> 8) & 0xF)?,
                make_named_op(module, pname)?,
            ];
            return Ok(Some((String::from("mtpr"), ops, 4)));
        }
        if (hw1 & 0x00F0) != 0 {
            return Ok(None);
        }
        let Some(pname) = preg_name(hw1 >> 8) else {
            return Ok(None);
        };
        let ops = vec![
            make_named_op(module, pname)?,
            make_gpr_op(module, hw1 & 0xF)?,
        ];
        return Ok(Some((String::from("mfpr"), ops, 4)));
    }
    if (0x3010..=0x301F).contains(&hw0) || (0x3110..=0x311F).contains(&hw0) {
        return decode_cop(module, hw0, bytes);
    }
    if (0x3040..=0x30EF).contains(&hw0) || (0x3140..=0x31EF).contains(&hw0) {
        return decode_dbnz_bal_cmpb(module, hw0, bytes);
    }
    if (0x3200..=0x37FF).contains(&hw0) {
        return decode_ext_load_stor_multi(module, hw0, bytes);
    }
    if (0x3900..=0x3DFF).contains(&hw0) {
        return decode_ext_bit(module, hw0, bytes);
    }
    if (0x3E00..=0x3EFF).contains(&hw0) {
        let Some(hw1) = read_hw(bytes, 2) else {
            return Ok(None);
        };
        let name = if (hw0 & 0x0080) != 0 { "rim" } else { "ram" };
        let sh5 = (hw0 >> 2) & 0x1F;
        let hi5 = ((hw0 & 3) << 3) | ((hw1 >> 13) & 7);
        let lo5 = (hw1 >> 8) & 0x1F;
        let rs = (hw1 >> 4) & 0xF;
        let rd = hw1 & 0xF;
        let ops = vec![
            Operand::Immediate(Expr::Integer(i128::from(sh5))),
            Operand::Immediate(Expr::Integer(i128::from(hi5))),
            Operand::Immediate(Expr::Integer(i128::from(lo5))),
            make_gpr_op(module, rs)?,
            make_gpr_op(module, rd)?,
        ];
        return Ok(Some((String::from(name), ops, 4)));
    }
    Ok(None)
}

fn decode_3008(
    module: &mut AsmModule,
    bytes: &[u8],
) -> Result<Option<(String, Vec<Operand>, usize)>> {
    let Some(hw1) = read_hw(bytes, 2) else {
        return Ok(None);
    };
    let op8 = hw1 >> 8;
    let rs = (hw1 >> 4) & 0xF;
    let rd = hw1 & 0xF;

    if (0xF000..=0xF1FF).contains(&hw1) {
        let cnt = (hw1 >> 4) & 0x1F;
        let ops = vec![
            Operand::Immediate(Expr::Integer(i128::from(cnt))),
            make_gpr_op(module, rd)?,
        ];
        return Ok(Some((String::from("rotd"), ops, 4)));
    }
    if (0xF600..=0xFBFF).contains(&hw1) {
        let pos = (hw1 >> 4) & 0x1F;
        let name = match hw1 & 0xFE00 {
            0xF600 => "cbitd",
            0xF800 => "sbitd",
            _ => "tbitd",
        };
        let ops = vec![
            Operand::Immediate(Expr::Integer(i128::from(pos))),
            make_gpr_op(module, rd)?,
        ];
        return Ok(Some((String::from(name), ops, 4)));
    }
    if (0x7000..=0x7DFF).contains(&hw1) {
        let cc_s = cc_name(op8 & 0xF).unwrap_or("");
        let ops = vec![make_gpr_op(module, rs)?, make_gpr_op(module, rd)?];
        return Ok(Some((format!("cmov{cc_s}d"), ops, 4)));
    }
    if matches!(op8, 0x33 | 0x37 | 0x38 | 0x39 | 0x3A) {
        let name = match op8 {
            0x33 => "jalid",
            0x37 => "jal",
            0x38 => "cbitd",
            0x39 => "sbitd",
            _ => "tbitd",
        };
        let ops = vec![make_gpr_op(module, rs)?, make_gpr_op(module, rd)?];
        return Ok(Some((String::from(name), ops, 4)));
    }
    for &(name, code) in EXT3008_OPS {
        if code == op8 {
            let ops = vec![make_gpr_op(module, rs)?, make_gpr_op(module, rd)?];
            return Ok(Some((String::from(name), ops, 4)));
        }
    }
    Ok(None)
}

fn decode_cop(
    module: &mut AsmModule,
    hw0: u16,
    bytes: &[u8],
) -> Result<Option<(String, Vec<Operand>, usize)>> {
    let cpid = hw0 & 0xF;
    let cpid_op = Operand::Immediate(Expr::Integer(i128::from(cpid)));
    if hw0 >= 0x3100 {
        return decode_cop_48(module, cpid_op, bytes);
    }
    let Some(hw1) = read_hw(bytes, 2) else {
        return Ok(None);
    };
    if cpid == 0 && hw1 <= 0x000F {
        return Ok(Some((
            String::from("cinv"),
            vec![Operand::Immediate(Expr::Integer(i128::from(hw1)))],
            4,
        )));
    }
    if (hw1 & 0xF800) == 0x3000 {
        let sub = (hw1 >> 8) & 7;
        let hi = (hw1 >> 4) & 0xF;
        let lo = hw1 & 0xF;
        let (name, o1, o2) = match sub {
            0 => (
                "mtcr",
                make_gpr_op(module, hi)?,
                make_cop_op(module, lo, false)?,
            ),
            1 => (
                "mfcr",
                make_cop_op(module, hi, false)?,
                make_gpr_op(module, lo)?,
            ),
            2 => (
                "mtcsr",
                make_gpr_op(module, hi)?,
                make_cop_op(module, lo, true)?,
            ),
            3 => (
                "mfcsr",
                make_cop_op(module, hi, true)?,
                make_gpr_op(module, lo)?,
            ),
            4 => (
                "ldcr",
                make_gpr_op(module, hi)?,
                make_cop_op(module, lo, false)?,
            ),
            5 => (
                "stcr",
                make_cop_op(module, lo, false)?,
                make_gpr_op(module, hi)?,
            ),
            6 => (
                "ldcsr",
                make_gpr_op(module, hi)?,
                make_cop_op(module, lo, true)?,
            ),
            _ => (
                "stcsr",
                make_cop_op(module, lo, true)?,
                make_gpr_op(module, hi)?,
            ),
        };
        return Ok(Some((String::from(name), vec![cpid_op, o1, o2], 4)));
    }
    if (hw1 & 0xF000) == 0x7000 {
        let cc4 = (hw1 >> 8) & 0xF;
        let d = i128::from(((hw1 & 0xFF) as u8).cast_signed()) << 1;
        return Ok(Some((
            String::from("bcop"),
            vec![
                Operand::Immediate(Expr::Integer(i128::from(cc4))),
                cpid_op,
                Operand::Immediate(Expr::Integer(d)),
            ],
            4,
        )));
    }
    if (hw1 & 0xF000) == 0xB000 {
        let op4 = (hw1 >> 8) & 0xF;
        let ops = vec![
            cpid_op,
            Operand::Immediate(Expr::Integer(i128::from(op4))),
            make_gpr_op(module, (hw1 >> 4) & 0xF)?,
            make_gpr_op(module, hw1 & 0xF)?,
        ];
        return Ok(Some((String::from("cpdop"), ops, 4)));
    }
    Ok(Some((
        String::from("cpi"),
        vec![cpid_op, Operand::Immediate(Expr::Integer(i128::from(hw1)))],
        4,
    )))
}

fn decode_cop_48(
    module: &mut AsmModule,
    cpid_op: Operand,
    bytes: &[u8],
) -> Result<Option<(String, Vec<Operand>, usize)>> {
    let (Some(hw1), Some(hw2)) = (read_hw(bytes, 2), read_hw(bytes, 4)) else {
        return Ok(None);
    };
    if (hw1 & 0xFFC0) == 0x3000 {
        let name = match hw1 & 0x0030 {
            0x0000 => "loadmcr",
            0x0010 => "stormcr",
            0x0020 => "loadmcsr",
            _ => "stormcsr",
        };
        let ops = vec![
            cpid_op,
            make_gpr_op(module, hw1 & 0xF)?,
            Operand::Immediate(Expr::Integer(i128::from(hw2))),
        ];
        return Ok(Some((String::from(name), ops, 6)));
    }
    if (hw1 & 0xF000) == 0x7000 {
        let cc4 = (hw1 >> 8) & 0xF;
        let d = sign_ext24((u32::from(hw1 & 0xFF) << 16) | u32::from(hw2));
        if (-128..=127).contains(&d) {
            return Ok(None);
        }
        let ops = vec![
            Operand::Immediate(Expr::Integer(i128::from(cc4))),
            cpid_op,
            Operand::Immediate(Expr::Integer(d << 1)),
        ];
        return Ok(Some((String::from("bcop"), ops, 6)));
    }
    if (hw1 & 0xF000) == 0xB000 {
        let op4 = (hw1 >> 8) & 0xF;
        let ops = vec![
            cpid_op,
            Operand::Immediate(Expr::Integer(i128::from(op4))),
            make_gpr_op(module, (hw1 >> 4) & 0xF)?,
            make_gpr_op(module, hw1 & 0xF)?,
            Operand::Immediate(Expr::Integer(i128::from(hw2))),
        ];
        return Ok(Some((String::from("cpdop"), ops, 6)));
    }
    Ok(Some((
        String::from("cpi"),
        vec![
            cpid_op,
            Operand::Immediate(Expr::Integer(i128::from(hw1))),
            Operand::Immediate(Expr::Integer(i128::from(hw2))),
        ],
        6,
    )))
}

fn decode_dbnz_bal_cmpb(
    module: &mut AsmModule,
    hw0: u16,
    bytes: &[u8],
) -> Result<Option<(String, Vec<Operand>, usize)>> {
    let is_long = (hw0 & 0x0100) != 0;
    let sub = (hw0 >> 4) & 0xF;
    let low = hw0 & 0xF;

    if (4..=7).contains(&sub) {
        let name = match sub {
            4 => "dbnzb",
            5 => "dbnzw",
            6 => "dbnzd",
            _ => "bal",
        };
        let (d, len) = if is_long {
            let (Some(hw1), Some(hw2)) = (read_hw(bytes, 2), read_hw(bytes, 4)) else {
                return Ok(None);
            };
            let v = i128::from(((u32::from(hw1) << 16) | u32::from(hw2)).cast_signed());
            if (-32768..=32767).contains(&v) {
                return Ok(None);
            }
            (v, 6)
        } else {
            let Some(hw1) = read_hw(bytes, 2) else {
                return Ok(None);
            };
            (i128::from(hw1.cast_signed()), 4)
        };
        let ops = vec![
            make_gpr_op(module, low)?,
            Operand::Immediate(Expr::Integer(d << 1)),
        ];
        return Ok(Some((String::from(name), ops, len)));
    }

    if matches!(sub, 0x8..=0xA | 0xC..=0xE) {
        let is_imm = sub >= 0xC;
        let sz = if is_imm { sub - 0xC } else { sub - 0x8 };
        let sz_ch = match sz {
            0 => 'b',
            1 => 'w',
            _ => 'd',
        };
        let op1 = if is_imm {
            let Some(v) = decode_cst4(low) else {
                return Ok(None);
            };
            Operand::Immediate(Expr::Integer(v))
        } else {
            make_gpr_op(module, low)?
        };
        let Some(hw1) = read_hw(bytes, 2) else {
            return Ok(None);
        };
        let r2 = (hw1 >> 12) & 0xF;
        let cc = (hw1 >> 8) & 0xF;
        if !CMPB_CCS.contains(&cc) {
            return Ok(None);
        }
        let cc_s = cc_name(cc).unwrap_or("");
        let (d, len) = if is_long {
            let Some(hw2) = read_hw(bytes, 4) else {
                return Ok(None);
            };
            let v = sign_ext24((u32::from(hw1 & 0xFF) << 16) | u32::from(hw2));
            if (-128..=127).contains(&v) {
                return Ok(None);
            }
            (v, 6)
        } else {
            (i128::from(((hw1 & 0xFF) as u8).cast_signed()), 4)
        };
        let ops = vec![
            op1,
            make_gpr_op(module, r2)?,
            Operand::Immediate(Expr::Integer(d << 1)),
        ];
        return Ok(Some((format!("cmpb{cc_s}{sz_ch}"), ops, len)));
    }
    Ok(None)
}

fn decode_ext_load_stor_multi(
    module: &mut AsmModule,
    hw0: u16,
    bytes: &[u8],
) -> Result<Option<(String, Vec<Operand>, usize)>> {
    let hi8 = hw0 >> 8;
    let mid = (hw0 >> 4) & 0xF;
    let low = hw0 & 0xF;

    if matches!(hi8, 0x32 | 0x34) && (4..=7).contains(&mid) {
        let Some(hw1) = read_hw(bytes, 2) else {
            return Ok(None);
        };
        let (name, forbid_base) = match (hi8, mid) {
            (0x32, 4) => ("loadm", false),
            (0x32, 5) => ("loadma", false),
            (0x32, 6) => ("popret", true),
            (0x34, 4) => ("storm", false),
            (0x34, 5) => ("storma", false),
            (0x34, 6) => ("push", false),
            (0x34, 7) => ("pushx", true),
            _ => return Ok(None),
        };
        if forbid_base && (hw1 & (1_u16 << low)) != 0 {
            return Ok(None);
        }
        let ops = vec![
            make_gpr_op(module, low)?,
            Operand::Immediate(Expr::Integer(i128::from(hw1))),
        ];
        return Ok(Some((String::from(name), ops, 4)));
    }

    decode_ext_load_stor_addr(module, hw0, bytes)
}

fn decode_ext_load_stor_addr(
    module: &mut AsmModule,
    hw0: u16,
    bytes: &[u8],
) -> Result<Option<(String, Vec<Operand>, usize)>> {
    let hi8 = hw0 >> 8;
    let mid = (hw0 >> 4) & 0xF;
    let low = hw0 & 0xF;
    let is_imm4 = hi8 >= 0x36;
    let is_store = hi8 >= 0x34;
    let is_48 = (hi8 & 1) == 1;
    let (mode, sz) = match mid {
        0..=2 if is_48 => (0_u8, mid),
        4..=6 if is_imm4 => (1, mid - 4),
        8..=10 if !is_48 => (2, mid - 8),
        12..=14 => (3, mid - 12),
        _ => return Ok(None),
    };

    let (mem, len) = match mode {
        0 => {
            let (Some(hw1), Some(hw2)) = (read_hw(bytes, 2), read_hw(bytes, 4)) else {
                return Ok(None);
            };
            let addr = i128::from((u32::from(hw1) << 16) | u32::from(hw2));
            (
                MemoryOperand {
                    base: None,
                    index: None,
                    scale: 1,
                    displacement: Some(Expr::Integer(addr)),
                },
                6,
            )
        }
        1 => {
            let Some(hw1) = read_hw(bytes, 2) else {
                return Ok(None);
            };
            let rb = hw1 >> 12;
            let (disp, len) = if is_48 {
                let Some(hw2) = read_hw(bytes, 4) else {
                    return Ok(None);
                };
                let d = sign_ext28((u32::from(hw1 & 0xFFF) << 16) | u32::from(hw2));
                if (-2048..=2047).contains(&d) {
                    return Ok(None);
                }
                (d, 6)
            } else {
                (sign_ext12(hw1 & 0xFFF), 4)
            };
            (
                MemoryOperand {
                    base: Some(make_gpr(module, rb)?),
                    index: None,
                    scale: 1,
                    displacement: Some(Expr::Integer(disp)),
                },
                len,
            )
        }
        2 => {
            let Some(hw1) = read_hw(bytes, 2) else {
                return Ok(None);
            };
            (
                MemoryOperand {
                    base: Some(make_gpr(module, hw1 >> 12)?),
                    index: None,
                    scale: 2,
                    displacement: Some(Expr::Integer(sign_ext12(hw1 & 0xFFF))),
                },
                4,
            )
        }
        _ => {
            let Some((m, l)) = decode_indexed_mem(module, is_48, bytes)? else {
                return Ok(None);
            };
            (m, l)
        }
    };

    let name = ls_name(is_store, sz);
    let val_op = if is_imm4 {
        Operand::Immediate(Expr::Integer(i128::from(low)))
    } else {
        make_gpr_op(module, low)?
    };
    let ops = if is_store {
        vec![val_op, Operand::Memory(mem)]
    } else {
        vec![Operand::Memory(mem), val_op]
    };
    Ok(Some((String::from(name), ops, len)))
}

fn decode_ext_bit(
    module: &mut AsmModule,
    hw0: u16,
    bytes: &[u8],
) -> Result<Option<(String, Vec<Operand>, usize)>> {
    let hi8 = hw0 >> 8;
    let bsel = hw0 & 0xFF;
    let (name, pos) = match bsel {
        0x00..=0x07 => ("cbitb", bsel),
        0x08..=0x0F => ("sbitb", bsel - 0x08),
        0x10..=0x17 => ("tbitb", bsel - 0x10),
        0x20..=0x2F => ("cbitw", bsel - 0x20),
        0x30..=0x3F => ("sbitw", bsel - 0x30),
        0x40..=0x4F => ("tbitw", bsel - 0x40),
        0x60..=0x7F => ("cbitd", bsel - 0x60),
        0x80..=0x9F => ("sbitd", bsel - 0x80),
        0xA0..=0xBF => ("tbitd", bsel - 0xA0),
        _ => return Ok(None),
    };
    let (mem, len) = match hi8 {
        0x39 => {
            let (Some(hw1), Some(hw2)) = (read_hw(bytes, 2), read_hw(bytes, 4)) else {
                return Ok(None);
            };
            let addr = i128::from((u32::from(hw1) << 16) | u32::from(hw2));
            (
                MemoryOperand {
                    base: None,
                    index: None,
                    scale: 1,
                    displacement: Some(Expr::Integer(addr)),
                },
                6,
            )
        }
        0x3A => {
            let Some(hw1) = read_hw(bytes, 2) else {
                return Ok(None);
            };
            let d = sign_ext12(hw1 & 0xFFF);
            if d == 0 {
                return Ok(None);
            }
            (
                MemoryOperand {
                    base: Some(make_gpr(module, hw1 >> 12)?),
                    index: None,
                    scale: 1,
                    displacement: Some(Expr::Integer(d)),
                },
                4,
            )
        }
        0x3B => {
            let (Some(hw1), Some(hw2)) = (read_hw(bytes, 2), read_hw(bytes, 4)) else {
                return Ok(None);
            };
            let d = sign_ext28((u32::from(hw1 & 0xFFF) << 16) | u32::from(hw2));
            if (-2048..=2047).contains(&d) {
                return Ok(None);
            }
            (
                MemoryOperand {
                    base: Some(make_gpr(module, hw1 >> 12)?),
                    index: None,
                    scale: 1,
                    displacement: Some(Expr::Integer(d)),
                },
                6,
            )
        }
        _ => {
            let Some((m, l)) = decode_indexed_mem(module, hi8 == 0x3D, bytes)? else {
                return Ok(None);
            };
            (m, l)
        }
    };
    let ops = vec![
        Operand::Immediate(Expr::Integer(i128::from(pos))),
        Operand::Memory(mem),
    ];
    Ok(Some((String::from(name), ops, len)))
}

fn decode_indexed_mem(
    module: &mut AsmModule,
    is_48: bool,
    bytes: &[u8],
) -> Result<Option<(MemoryOperand, usize)>> {
    let Some(hw1) = read_hw(bytes, 2) else {
        return Ok(None);
    };
    let rb = hw1 >> 12;
    let ri = (hw1 >> 8) & 0xF;
    let scale = 1_u8 << ((hw1 >> 6) & 3);
    let (disp, len) = if is_48 {
        let Some(hw2) = read_hw(bytes, 4) else {
            return Ok(None);
        };
        let d = sign_ext22((u32::from(hw1 & 0x3F) << 16) | u32::from(hw2));
        if (-32..=31).contains(&d) {
            return Ok(None);
        }
        (d, 6)
    } else {
        (sign_ext6(hw1 & 0x3F), 4)
    };
    Ok(Some((
        MemoryOperand {
            base: Some(make_gpr(module, rb)?),
            index: Some(make_gpr(module, ri)?),
            scale,
            displacement: Some(Expr::Integer(disp)),
        },
        len,
    )))
}

const fn ls_name(is_store: bool, sz: u16) -> &'static str {
    match (is_store, sz) {
        (false, 0) => "loadb",
        (false, 1) => "loadw",
        (false, _) => "loadd",
        (true, 0) => "storb",
        (true, 1) => "storw",
        (true, _) => "stord",
    }
}

fn preg_name(id: u16) -> Option<&'static str> {
    PREG_TABLE.iter().find_map(|&(n, v)| (v == id).then_some(n))
}

fn sign_ext6(v: u16) -> i128 {
    let s = (u32::from(v) << 26).cast_signed() >> 26;
    i128::from(s)
}

fn sign_ext12(v: u16) -> i128 {
    let s = (u32::from(v) << 20).cast_signed() >> 20;
    i128::from(s)
}

const fn sign_ext22(v: u32) -> i128 {
    let s = ((v << 10).cast_signed()) >> 10;
    s as i128
}

const fn sign_ext24(v: u32) -> i128 {
    let s = ((v << 8).cast_signed()) >> 8;
    s as i128
}

const fn sign_ext28(v: u32) -> i128 {
    let s = ((v << 4).cast_signed()) >> 4;
    s as i128
}

fn make_gpr(module: &mut AsmModule, idx: u16) -> Result<Register> {
    Ok(Register {
        name: module.intern(&format!("r{idx}"))?,
        class: None,
        index: Some(idx),
    })
}

fn make_gpr_op(module: &mut AsmModule, idx: u16) -> Result<Operand> {
    Ok(Operand::Register(make_gpr(module, idx)?))
}

fn make_cop_op(module: &mut AsmModule, idx: u16, special: bool) -> Result<Operand> {
    let name = if special {
        format!("cs{idx}")
    } else {
        format!("c{idx}")
    };
    Ok(Operand::Register(Register {
        name: module.intern(&name)?,
        class: None,
        index: Some(idx),
    }))
}

fn make_named_op(module: &mut AsmModule, name: &str) -> Result<Operand> {
    Ok(Operand::Register(Register {
        name: module.intern(name)?,
        class: None,
        index: None,
    }))
}

fn make_ind0(module: &mut AsmModule, rb: u16) -> Result<Operand> {
    Ok(Operand::Memory(MemoryOperand {
        base: Some(make_gpr(module, rb)?),
        index: None,
        scale: 1,
        displacement: Some(Expr::Integer(0)),
    }))
}

fn make_insn(
    module: &mut AsmModule,
    opcode: u32,
    mnemonic: &str,
    operands: Vec<Operand>,
    raw: Vec<u8>,
    canonical: bool,
) -> Result<Instruction> {
    let mnemonic = module.intern(mnemonic)?;
    let mut insn = Instruction::new(opcode, mnemonic);
    insn.operands = operands;
    insn.encoding = Some(InstructionEncoding {
        bytes: raw,
        canonical,
    });
    Ok(insn)
}
