//! Clean-room Adapteva Epiphany instruction encoder and decoder tables and helpers.

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, Error, Expr, Instruction, InstructionEncoding, Operand, Register, Result,
};

pub const STRUCTURED_FORMS: usize = 88;

const GPR_NAMES: [&str; 64] = [
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
    "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26", "r27",
    "r28", "r29", "r30", "r31", "r32", "r33", "r34", "r35", "r36", "r37", "r38", "r39", "r40",
    "r41", "r42", "r43", "r44", "r45", "r46", "r47", "r48", "r49", "r50", "r51", "r52", "r53",
    "r54", "r55", "r56", "r57", "r58", "r59", "r60", "r61", "r62", "r63",
];

const BRANCH_CC: [&str; 16] = [
    "beq", "bne", "bgtu", "bgteu", "blteu", "bltu", "bgt", "bgte", "blt", "blte", "bbeq", "bbne",
    "bblt", "bblte", "b", "bl",
];

const MOV_CC: [&str; 15] = [
    "moveq", "movne", "movgtu", "movgteu", "movlteu", "movltu", "movgt", "movgte", "movlt",
    "movlte", "movbeq", "movbne", "movblt", "movblte", "mov",
];

const ALU_OPS: [&str; 8] = ["eor", "add", "lsl", "sub", "lsr", "and", "asr", "orr"];
const FPU3_OPS: [&str; 5] = ["fadd", "fsub", "fmul", "fmadd", "fmsub"];
const IALU2_OPS: [&str; 5] = ["iadd", "isub", "imul", "imadd", "imsub"];

const SPECIAL_REGS: &[(u8, u8, &str)] = &[
    (0, 0, "config"),
    (0, 1, "status"),
    (0, 2, "pc"),
    (0, 3, "debug"),
    (0, 4, "iab"),
    (0, 5, "lc"),
    (0, 6, "ls"),
    (0, 7, "le"),
    (0, 8, "iret"),
    (0, 9, "imask"),
    (0, 10, "ilat"),
    (0, 11, "ilatst"),
    (0, 12, "ilatcl"),
    (0, 13, "ipend"),
    (0, 14, "ctimer0"),
    (0, 15, "ctimer1"),
    (0, 16, "hstatus"),
    (1, 0, "dma0config"),
    (1, 1, "dma0stride"),
    (1, 2, "dma0count"),
    (1, 3, "dma0srcaddr"),
    (1, 4, "dma0dstaddr"),
    (1, 5, "dma0auto0"),
    (1, 6, "dma0auto1"),
    (1, 7, "dma0status"),
    (1, 8, "dma1config"),
    (1, 9, "dma1stride"),
    (1, 10, "dma1count"),
    (1, 11, "dma1srcaddr"),
    (1, 12, "dma1dstaddr"),
    (1, 13, "dma1auto0"),
    (1, 14, "dma1auto1"),
    (1, 15, "dma1status"),
    (2, 0, "memconfig"),
    (2, 1, "memstatus"),
    (2, 2, "memprotect"),
    (2, 3, "memreserve"),
    (3, 0, "meshconfig"),
    (3, 1, "coreid"),
    (3, 2, "meshmulticast"),
    (3, 3, "swreset"),
];

const FIXED16: &[(&str, u16)] = &[
    ("wand", 0x0182),
    ("gie", 0x0192),
    ("gid", 0x0392),
    ("nop", 0x01A2),
    ("snop", 0x03A2),
    ("idle", 0x01B2),
    ("bkpt", 0x01C2),
    ("mbkpt", 0x03C2),
    ("rti", 0x01D2),
    ("swi", 0x01E2),
    ("sync", 0x01F2),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Suffix {
    None,
    Short,
    Byte,
    Long,
}

fn split_suffix(mnemonic: &str) -> (&str, Suffix) {
    if let Some(base) = mnemonic.strip_suffix(".s") {
        (base, Suffix::Short)
    } else if let Some(base) = mnemonic.strip_suffix(".b") {
        (base, Suffix::Byte)
    } else if let Some(base) = mnemonic.strip_suffix(".l") {
        (base, Suffix::Long)
    } else {
        (mnemonic, Suffix::None)
    }
}

pub fn parse_gpr_name(name: &str) -> Option<u32> {
    let lower = name.to_ascii_lowercase();
    match lower.as_str() {
        "a1" => return Some(0),
        "a2" => return Some(1),
        "a3" => return Some(2),
        "a4" => return Some(3),
        "v1" => return Some(4),
        "v2" => return Some(5),
        "v3" => return Some(6),
        "v4" => return Some(7),
        "v5" => return Some(8),
        "v6" | "sb" => return Some(9),
        "v7" | "sl" => return Some(10),
        "v8" | "fp" => return Some(11),
        "ip" => return Some(12),
        "sp" => return Some(13),
        "lr" => return Some(14),
        _ => {}
    }
    let digits = lower.strip_prefix('r')?;
    let idx: u32 = digits.parse().ok()?;
    (idx < 64).then_some(idx)
}

pub fn parse_special_reg(name: &str) -> Option<(u8, u8)> {
    SPECIAL_REGS
        .iter()
        .find(|(_, _, n)| n.eq_ignore_ascii_case(name))
        .map(|(g, i, _)| (*g, *i))
}

fn special_reg_name(group: u8, index: u8) -> Option<&'static str> {
    SPECIAL_REGS
        .iter()
        .find(|(g, i, _)| *g == group && *i == index)
        .map(|(_, _, n)| *n)
}

fn gpr_from_reg(module: &AsmModule, reg: &Register) -> Result<u32> {
    if let Some(idx) = reg.index {
        let idx = u32::from(idx);
        if idx < 64 {
            return Ok(idx);
        }
        return Err(Error::ValueOutOfRange("epiphany register index"));
    }
    let name = module.resolve(reg.name)?;
    parse_gpr_name(name).ok_or(Error::Malformed("unknown epiphany register"))
}

fn gpr_operand(module: &AsmModule, operand: &Operand) -> Result<u32> {
    let Operand::Register(reg) = operand else {
        return Err(Error::Malformed("expected epiphany register"));
    };
    gpr_from_reg(module, reg)
}

fn sreg_operand(module: &AsmModule, operand: &Operand) -> Result<(u8, u8)> {
    let name = match operand {
        Operand::Register(reg) => module.resolve(reg.name)?,
        Operand::Opaque(sym) => module.resolve(*sym)?,
        _ => return Err(Error::Malformed("expected epiphany special register")),
    };
    parse_special_reg(name).ok_or(Error::Malformed("unknown epiphany special register"))
}

fn imm_operand(operand: &Operand) -> Result<i128> {
    match operand {
        Operand::Immediate(Expr::Integer(v)) | Operand::Expression(Expr::Integer(v)) => Ok(*v),
        _ => Err(Error::Malformed("expected epiphany immediate")),
    }
}

const fn rd32(r: u32) -> u32 {
    ((r & 7) << 13) | (((r >> 3) & 7) << 29)
}

const fn rn32(r: u32) -> u32 {
    ((r & 7) << 10) | (((r >> 3) & 7) << 26)
}

const fn rm32(r: u32) -> u32 {
    ((r & 7) << 7) | (((r >> 3) & 7) << 23)
}

#[expect(clippy::cast_possible_truncation, reason = "r < 8 fits in u16")]
const fn rd16(r: u32) -> u16 {
    ((r & 7) << 13) as u16
}

#[expect(clippy::cast_possible_truncation, reason = "r < 8 fits in u16")]
const fn rn16(r: u32) -> u16 {
    ((r & 7) << 10) as u16
}

#[expect(clippy::cast_possible_truncation, reason = "r < 8 fits in u16")]
const fn rm16(r: u32) -> u16 {
    ((r & 7) << 7) as u16
}

fn require_no_suffix(suffix: Suffix) -> Result<()> {
    if suffix != Suffix::None {
        return Err(Error::Unsupported("epiphany instruction"));
    }
    Ok(())
}

fn require_optional_long(suffix: Suffix) -> Result<bool> {
    match suffix {
        Suffix::None => Ok(false),
        Suffix::Long => Ok(true),
        Suffix::Short | Suffix::Byte => Err(Error::Unsupported("epiphany instruction")),
    }
}

pub fn encode(module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
    let raw_mnemonic = module.resolve(instruction.mnemonic)?;
    let lower = raw_mnemonic.to_ascii_lowercase();
    let ops = &instruction.operands;

    if let Some(bytes) = try_encode_raw(&lower, ops)? {
        return Ok(bytes);
    }

    let (base, suffix) = split_suffix(&lower);

    if let Some((_, fixed)) = FIXED16.iter().find(|(n, _)| *n == base) {
        require_no_suffix(suffix)?;
        if !ops.is_empty() {
            return Err(Error::Malformed("epiphany operand count"));
        }
        return Ok(fixed.to_le_bytes().to_vec());
    }
    if base == "rts" {
        require_no_suffix(suffix)?;
        if !ops.is_empty() {
            return Err(Error::Malformed("epiphany operand count"));
        }
        return Ok(0x0402_194F_u32.to_le_bytes().to_vec());
    }
    if base == "unimpl" {
        require_no_suffix(suffix)?;
        if !ops.is_empty() {
            return Err(Error::Malformed("epiphany operand count"));
        }
        return Ok(0x000F_000F_u32.to_le_bytes().to_vec());
    }
    if base == "trap" {
        require_no_suffix(suffix)?;
        let [o0] = ops.as_slice() else {
            return Err(Error::Malformed("epiphany operand count"));
        };
        let imm = imm_operand(o0)?;
        if !(0..=63).contains(&imm) {
            return Err(Error::ValueOutOfRange("epiphany trap immediate"));
        }
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "0..=63"
        )]
        let half = 0x03E2_u16 | ((imm as u16) << 10);
        return Ok(half.to_le_bytes().to_vec());
    }
    if matches!(base, "jr" | "jalr") {
        require_no_suffix(suffix)?;
        let [o0] = ops.as_slice() else {
            return Err(Error::Malformed("epiphany operand count"));
        };
        let rn = gpr_operand(module, o0)?;
        let is_jalr = base == "jalr";
        if rn < 8 {
            let half = if is_jalr { 0x0152 } else { 0x0142 } | rn16(rn);
            return Ok(half.to_le_bytes().to_vec());
        }
        let word = if is_jalr { 0x0002_015F } else { 0x0002_014F } | rn32(rn);
        return Ok(word.to_le_bytes().to_vec());
    }
    if let Some(cc) = BRANCH_CC.iter().position(|n| *n == base) {
        return encode_branch(cc, suffix, ops);
    }
    if matches!(
        base,
        "ldrb"
            | "ldrh"
            | "ldr"
            | "ldrd"
            | "strb"
            | "strh"
            | "str"
            | "strd"
            | "testsetb"
            | "testseth"
            | "testset"
    ) {
        return encode_mem(module, base, suffix, ops);
    }
    encode_move_alu_fpu(module, base, suffix, ops)
}

fn try_encode_raw(lower: &str, ops: &[Operand]) -> Result<Option<Vec<u8>>> {
    if matches!(lower, "insn32" | "insn" | ".insn" | ".word" | ".long") {
        let [o0] = ops else {
            return Err(Error::Malformed("epiphany operand count"));
        };
        let w = u32::try_from(imm_operand(o0)?)
            .map_err(|_| Error::ValueOutOfRange("epiphany raw word"))?;
        return Ok(Some(w.to_le_bytes().to_vec()));
    }
    if matches!(lower, "insn16" | ".short" | ".hword") {
        let [o0] = ops else {
            return Err(Error::Malformed("epiphany operand count"));
        };
        let h = u16::try_from(imm_operand(o0)?)
            .map_err(|_| Error::ValueOutOfRange("epiphany raw halfword"))?;
        return Ok(Some(h.to_le_bytes().to_vec()));
    }
    if matches!(lower, "insn8" | ".byte") {
        let [o0] = ops else {
            return Err(Error::Malformed("epiphany operand count"));
        };
        let b = u8::try_from(imm_operand(o0)?)
            .map_err(|_| Error::ValueOutOfRange("epiphany raw byte"))?;
        return Ok(Some(vec![b]));
    }
    Ok(None)
}

fn encode_branch(cc: usize, suffix: Suffix, ops: &[Operand]) -> Result<Vec<u8>> {
    let [o0] = ops else {
        return Err(Error::Malformed("epiphany operand count"));
    };
    let disp = imm_operand(o0)?;
    let imm = disp >> 1;
    #[expect(clippy::cast_possible_truncation, reason = "cc is 0..=15")]
    let cc_u32 = cc as u32;
    let use_short = match suffix {
        Suffix::Short => true,
        Suffix::Long => false,
        Suffix::None => (-128..=127).contains(&imm),
        Suffix::Byte => return Err(Error::Unsupported("epiphany instruction")),
    };
    if use_short {
        if !(-128..=127).contains(&imm) {
            return Err(Error::ValueOutOfRange("epiphany simm8 branch displacement"));
        }
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "-128..=127"
        )]
        let half = (((imm as u16) & 0xFF) << 8) | ((cc_u32 as u16) << 4);
        return Ok(half.to_le_bytes().to_vec());
    }
    if !(-8_388_608..=8_388_607).contains(&imm) {
        return Err(Error::ValueOutOfRange(
            "epiphany simm24 branch displacement",
        ));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "fits in 24 bits"
    )]
    let word = (((imm as u32) & 0xFF_FFFF) << 8) | (cc_u32 << 4) | 0x8;
    Ok(word.to_le_bytes().to_vec())
}

const fn post_modify_load_clobbers_base(
    size_bits: u32,
    is_store: bool,
    pm: bool,
    rd: u32,
    rn: u32,
) -> bool {
    pm && !is_store && (rd == rn || (size_bits == 3 && rd + 1 == rn))
}

fn encode_mem(module: &AsmModule, base: &str, suffix: Suffix, ops: &[Operand]) -> Result<Vec<u8>> {
    let force_long = require_optional_long(suffix)?;
    let [o0, o1] = ops else {
        return Err(Error::Malformed("epiphany operand count"));
    };
    let rd = gpr_operand(module, o0)?;
    let (size_bits, is_store, is_testset): (u32, bool, bool) = match base {
        "ldrb" => (0, false, false),
        "ldrh" => (1, false, false),
        "ldr" => (2, false, false),
        "ldrd" => (3, false, false),
        "strb" => (0, true, false),
        "strh" => (1, true, false),
        "str" => (2, true, false),
        "strd" => (3, true, false),
        "testsetb" => (0, false, true),
        "testseth" => (1, false, true),
        _ => (2, false, true),
    };
    let s_bit = u32::from(is_store);

    let Operand::TargetSpecific { kind, fields } = o1 else {
        return Err(Error::Malformed("expected epiphany memory operand"));
    };
    let kind_name = module.resolve(*kind)?;
    if kind_name == "mem_disp" {
        if is_testset {
            return Err(Error::Malformed(
                "testset requires indexed register addressing",
            ));
        }
        if size_bits == 3 && (rd & 1) != 0 {
            return Err(Error::Malformed("epiphany doubleword rd must be even"));
        }
        let [f_rn, f_off, f_pm] = fields.as_slice() else {
            return Err(Error::Malformed("epiphany mem_disp fields"));
        };
        let rn = gpr_operand(module, f_rn)?;
        let offset = imm_operand(f_off)?;
        let pm = imm_operand(f_pm)? != 0;
        if post_modify_load_clobbers_base(size_bits, is_store, pm, rd, rn) {
            return Err(Error::Malformed(
                "epiphany post-modify load forbids rd/rn overlap",
            ));
        }
        if !(-2047..=2047).contains(&offset) {
            return Err(Error::ValueOutOfRange("epiphany memory displacement"));
        }
        let sub = offset < 0;
        #[expect(clippy::cast_possible_truncation, reason = "0..=2047")]
        let mag = offset.unsigned_abs() as u32;
        if !force_long && !pm && !sub && rd < 8 && rn < 8 && mag <= 7 {
            #[expect(clippy::cast_possible_truncation, reason = "fits in 16 bits")]
            let half = rd16(rd)
                | rn16(rn)
                | ((mag as u16) << 7)
                | ((size_bits as u16) << 5)
                | ((s_bit as u16) << 4)
                | 0x4;
            return Ok(half.to_le_bytes().to_vec());
        }
        let word = rd32(rd)
            | rn32(rn)
            | (u32::from(pm) << 25)
            | (u32::from(sub) << 24)
            | (((mag >> 3) & 0xFF) << 16)
            | ((mag & 7) << 7)
            | (size_bits << 5)
            | (s_bit << 4)
            | 0xC;
        return Ok(word.to_le_bytes().to_vec());
    }
    if kind_name == "mem_idx" {
        return encode_mem_idx(
            module, rd, size_bits, is_store, is_testset, force_long, fields,
        );
    }
    Err(Error::Malformed("unknown epiphany memory operand kind"))
}

fn encode_mem_idx(
    module: &AsmModule,
    rd: u32,
    size_bits: u32,
    is_store: bool,
    is_testset: bool,
    force_long: bool,
    fields: &[Operand],
) -> Result<Vec<u8>> {
    let [base_op, idx_op, f_pm, f_sub, f_exp] = fields else {
        return Err(Error::Malformed("epiphany mem_idx fields"));
    };
    let rn = gpr_operand(module, base_op)?;
    let rm = gpr_operand(module, idx_op)?;
    let pm = imm_operand(f_pm)? != 0;
    let sub = imm_operand(f_sub)? != 0;
    let explicit_sign = imm_operand(f_exp)? != 0;
    if is_testset && pm {
        return Err(Error::Malformed("testset forbids post-modify addressing"));
    }
    if post_modify_load_clobbers_base(size_bits, is_store, pm, rd, rn) {
        return Err(Error::Malformed(
            "epiphany post-modify load forbids rd/rn overlap",
        ));
    }
    let s_bit = u32::from(is_store);
    let use_16bit =
        !is_testset && !force_long && !sub && !explicit_sign && rd < 8 && rn < 8 && rm < 8;
    if size_bits == 3 && (rd & 1) != 0 && !(use_16bit && pm) {
        return Err(Error::Malformed("epiphany doubleword rd must be even"));
    }
    if use_16bit {
        let op_nibble: u16 = if pm { 0x5 } else { 0x1 };
        #[expect(clippy::cast_possible_truncation, reason = "fits in 16 bits")]
        let half = rd16(rd)
            | rn16(rn)
            | rm16(rm)
            | ((size_bits as u16) << 5)
            | ((s_bit as u16) << 4)
            | op_nibble;
        return Ok(half.to_le_bytes().to_vec());
    }
    let op_nibble = if pm { 0xD } else { 0x9 };
    let ts_bit = u32::from(is_testset) << 21;
    let word = rd32(rd)
        | rn32(rn)
        | rm32(rm)
        | ts_bit
        | (u32::from(sub) << 20)
        | (size_bits << 5)
        | (s_bit << 4)
        | op_nibble;
    Ok(word.to_le_bytes().to_vec())
}

fn encode_move_alu_fpu(
    module: &AsmModule,
    base: &str,
    suffix: Suffix,
    ops: &[Operand],
) -> Result<Vec<u8>> {
    if base == "mov" {
        return encode_mov(module, suffix, ops);
    }
    if base == "movt" {
        let _ = require_optional_long(suffix)?;
        let [o0, o1] = ops else {
            return Err(Error::Malformed("epiphany operand count"));
        };
        let rd = gpr_operand(module, o0)?;
        let imm16 = encode_imm16(imm_operand(o1)?)?;
        let word = 0x1002_000B | rd32(rd) | (((imm16 >> 8) & 0xFF) << 20) | ((imm16 & 0xFF) << 5);
        return Ok(word.to_le_bytes().to_vec());
    }
    if let Some(cc) = MOV_CC.iter().position(|n| *n == base) {
        let force_long = require_optional_long(suffix)?;
        let [o0, o1] = ops else {
            return Err(Error::Malformed("epiphany operand count"));
        };
        let rd = gpr_operand(module, o0)?;
        let rn = gpr_operand(module, o1)?;
        #[expect(clippy::cast_possible_truncation, reason = "cc is 0..=14")]
        let cc_u32 = cc as u32;
        if !force_long && rd < 8 && rn < 8 {
            #[expect(clippy::cast_possible_truncation, reason = "fits in 16 bits")]
            let half = rd16(rd) | rn16(rn) | ((cc_u32 as u16) << 4) | 0x2;
            return Ok(half.to_le_bytes().to_vec());
        }
        let word = 0x0002_000F | rd32(rd) | rn32(rn) | (cc_u32 << 4);
        return Ok(word.to_le_bytes().to_vec());
    }
    if matches!(base, "movfs" | "movts") {
        let force_long = require_optional_long(suffix)?;
        let [o0, o1] = ops else {
            return Err(Error::Malformed("epiphany operand count"));
        };
        let (rd, (group, sidx)) = if base == "movfs" {
            (gpr_operand(module, o0)?, sreg_operand(module, o1)?)
        } else {
            (gpr_operand(module, o1)?, sreg_operand(module, o0)?)
        };
        let is_fs = base == "movfs";
        if !force_long && rd < 8 && group == 0 && sidx < 8 {
            let half = if is_fs { 0x0112 } else { 0x0102 } | rd16(rd) | rn16(u32::from(sidx));
            return Ok(half.to_le_bytes().to_vec());
        }
        let word = if is_fs { 0x0002_011F } else { 0x0002_010F }
            | rd32(rd)
            | rn32(u32::from(sidx))
            | (u32::from(group) << 20);
        return Ok(word.to_le_bytes().to_vec());
    }
    encode_alu_shift_fpu(module, base, suffix, ops)
}

fn encode_mov(module: &AsmModule, suffix: Suffix, ops: &[Operand]) -> Result<Vec<u8>> {
    let [o0, o1] = ops else {
        return Err(Error::Malformed("epiphany operand count"));
    };
    let rd = gpr_operand(module, o0)?;
    if let Operand::Register(_) = o1 {
        let force_long = require_optional_long(suffix)?;
        let rn = gpr_operand(module, o1)?;
        if !force_long && rd < 8 && rn < 8 {
            let half = rd16(rd) | rn16(rn) | 0x00E2;
            return Ok(half.to_le_bytes().to_vec());
        }
        let word = 0x0002_00EF | rd32(rd) | rn32(rn);
        return Ok(word.to_le_bytes().to_vec());
    }
    let imm = imm_operand(o1)?;
    let use_short = match suffix {
        Suffix::Byte => true,
        Suffix::Long => false,
        Suffix::None => rd < 8 && (0..=255).contains(&imm),
        Suffix::Short => return Err(Error::Unsupported("epiphany instruction")),
    };
    if use_short {
        if rd >= 8 {
            return Err(Error::ValueOutOfRange("epiphany mov.b requires r0..r7"));
        }
        if !(0..=255).contains(&imm) {
            return Err(Error::ValueOutOfRange("epiphany mov.b uimm8"));
        }
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "0..=255"
        )]
        let half = rd16(rd) | ((imm as u16) << 5) | 0x0003;
        return Ok(half.to_le_bytes().to_vec());
    }
    let imm16 = encode_imm16(imm)?;
    let word = 0x0002_000B | rd32(rd) | (((imm16 >> 8) & 0xFF) << 20) | ((imm16 & 0xFF) << 5);
    Ok(word.to_le_bytes().to_vec())
}

fn encode_imm16(value: i128) -> Result<u32> {
    if !(-32_768..=65_535).contains(&value) {
        return Err(Error::ValueOutOfRange("epiphany imm16"));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "16-bit range"
    )]
    Ok((value as u32) & 0xFFFF)
}

fn encode_alu_shift_fpu(
    module: &AsmModule,
    base: &str,
    suffix: Suffix,
    ops: &[Operand],
) -> Result<Vec<u8>> {
    if matches!(base, "fext" | "fdep" | "lfsr") {
        let _ = require_optional_long(suffix)?;
        let [o0, o1, o2] = ops else {
            return Err(Error::Malformed("epiphany operand count"));
        };
        let rd = gpr_operand(module, o0)?;
        let rn = gpr_operand(module, o1)?;
        let rm = gpr_operand(module, o2)?;
        let sub = match base {
            "fext" => 0x001A_000F_u32,
            "fdep" => 0x001A_001F,
            _ => 0x001A_002F,
        };
        return Ok((sub | rd32(rd) | rn32(rn) | rm32(rm))
            .to_le_bytes()
            .to_vec());
    }
    if base == "bitr" {
        let force_long = require_optional_long(suffix)?;
        let [o0, o1] = ops else {
            return Err(Error::Malformed("epiphany operand count"));
        };
        let rd = gpr_operand(module, o0)?;
        let rn = gpr_operand(module, o1)?;
        if !force_long && rd < 8 && rn < 8 {
            return Ok((0x001E | rd16(rd) | rn16(rn)).to_le_bytes().to_vec());
        }
        return Ok((0x000E_001F | rd32(rd) | rn32(rn)).to_le_bytes().to_vec());
    }
    if let Some(op_idx) = ALU_OPS.iter().position(|n| *n == base) {
        let [o0, o1, o2] = ops else {
            return Err(Error::Malformed("epiphany operand count"));
        };
        let rd = gpr_operand(module, o0)?;
        let rn = gpr_operand(module, o1)?;
        if let Operand::Register(_) = o2 {
            let force_long = require_optional_long(suffix)?;
            let rm = gpr_operand(module, o2)?;
            #[expect(clippy::cast_possible_truncation, reason = "0..=7")]
            let op_u32 = op_idx as u32;
            if !force_long && rd < 8 && rn < 8 && rm < 8 {
                #[expect(clippy::cast_possible_truncation, reason = "fits in 16 bits")]
                let half = rd16(rd) | rn16(rn) | rm16(rm) | ((op_u32 as u16) << 4) | 0xA;
                return Ok(half.to_le_bytes().to_vec());
            }
            let word = 0x000A_000F | rd32(rd) | rn32(rn) | rm32(rm) | (op_u32 << 4);
            return Ok(word.to_le_bytes().to_vec());
        }
        if matches!(base, "add" | "sub") {
            return encode_add_sub_imm(base == "sub", suffix, rd, rn, imm_operand(o2)?);
        }
        if matches!(base, "lsr" | "lsl" | "asr") {
            return encode_shift_imm(base, suffix, rd, rn, imm_operand(o2)?);
        }
        return Err(Error::Malformed(
            "epiphany ALU op requires register third operand",
        ));
    }
    encode_fpu(module, base, suffix, ops)
}

fn encode_add_sub_imm(
    is_sub: bool,
    suffix: Suffix,
    rd: u32,
    rn: u32,
    imm: i128,
) -> Result<Vec<u8>> {
    let use_short = match suffix {
        Suffix::Short => true,
        Suffix::Long => false,
        Suffix::None => rd < 8 && rn < 8 && (-4..=3).contains(&imm),
        Suffix::Byte => return Err(Error::Unsupported("epiphany instruction")),
    };
    if use_short {
        if rd >= 8 || rn >= 8 || !(-4..=3).contains(&imm) {
            return Err(Error::ValueOutOfRange("epiphany simm3 add/sub"));
        }
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "-4..=3"
        )]
        let half =
            rd16(rd) | rn16(rn) | (((imm as u16) & 7) << 7) | if is_sub { 0x0033 } else { 0x0013 };
        return Ok(half.to_le_bytes().to_vec());
    }
    if !(-1024..=1023).contains(&imm) {
        return Err(Error::ValueOutOfRange("epiphany simm11 add/sub"));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "-1024..=1023"
    )]
    let raw = (imm as u32) & 0x7FF;
    let word = rd32(rd)
        | rn32(rn)
        | (((raw >> 3) & 0xFF) << 16)
        | ((raw & 7) << 7)
        | if is_sub { 0x003B } else { 0x001B };
    Ok(word.to_le_bytes().to_vec())
}

fn encode_shift_imm(base: &str, suffix: Suffix, rd: u32, rn: u32, imm: i128) -> Result<Vec<u8>> {
    let force_long = require_optional_long(suffix)?;
    if !(0..=31).contains(&imm) {
        return Err(Error::ValueOutOfRange("epiphany shift immediate"));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "0..=31"
    )]
    let u5 = imm as u32;
    if !force_long && rd < 8 && rn < 8 {
        let base16: u16 = match base {
            "lsr" => 0x0006,
            "lsl" => 0x0016,
            _ => 0x000E,
        };
        #[expect(clippy::cast_possible_truncation, reason = "0..=31")]
        let half = rd16(rd) | rn16(rn) | ((u5 as u16) << 5) | base16;
        return Ok(half.to_le_bytes().to_vec());
    }
    let base32: u32 = match base {
        "lsr" => 0x0006_000F,
        "lsl" => 0x0006_001F,
        _ => 0x000E_000F,
    };
    Ok((base32 | rd32(rd) | rn32(rn) | (u5 << 5))
        .to_le_bytes()
        .to_vec())
}

fn encode_fpu(module: &AsmModule, base: &str, suffix: Suffix, ops: &[Operand]) -> Result<Vec<u8>> {
    if let Some(op_idx) = FPU3_OPS
        .iter()
        .position(|n| *n == base)
        .or_else(|| IALU2_OPS.iter().position(|n| *n == base))
    {
        let force_long = require_optional_long(suffix)?;
        let [o0, o1, o2] = ops else {
            return Err(Error::Malformed("epiphany operand count"));
        };
        let rd = gpr_operand(module, o0)?;
        let rn = gpr_operand(module, o1)?;
        let rm = gpr_operand(module, o2)?;
        #[expect(clippy::cast_possible_truncation, reason = "0..=4")]
        let op_u32 = op_idx as u32;
        if !force_long && rd < 8 && rn < 8 && rm < 8 {
            #[expect(clippy::cast_possible_truncation, reason = "fits in 16 bits")]
            let half = rd16(rd) | rn16(rn) | rm16(rm) | ((op_u32 as u16) << 4) | 0x7;
            return Ok(half.to_le_bytes().to_vec());
        }
        let word = 0x0007_000F | rd32(rd) | rn32(rn) | rm32(rm) | (op_u32 << 4);
        return Ok(word.to_le_bytes().to_vec());
    }
    if matches!(base, "float" | "fix") {
        let force_long = require_optional_long(suffix)?;
        let [o0, o1] = ops else {
            return Err(Error::Malformed("epiphany operand count"));
        };
        let rd = gpr_operand(module, o0)?;
        let rn = gpr_operand(module, o1)?;
        let is_fix = base == "fix";
        if !force_long && rd < 8 && rn < 8 {
            let half = rd16(rd) | rn16(rn) | if is_fix { 0x0067 } else { 0x0057 };
            return Ok(half.to_le_bytes().to_vec());
        }
        let word = rd32(rd) | rn32(rn) | if is_fix { 0x0007_006F } else { 0x0007_005F };
        return Ok(word.to_le_bytes().to_vec());
    }
    if matches!(base, "fabs" | "frecip" | "fsqrt") {
        let _ = require_optional_long(suffix)?;
        let [o0, o1] = ops else {
            return Err(Error::Malformed("epiphany operand count"));
        };
        let rd = gpr_operand(module, o0)?;
        let rn = gpr_operand(module, o1)?;
        let base32 = match base {
            "fabs" => 0x0007_007F_u32,
            "frecip" => 0x0017_000F,
            _ => 0x0017_001F,
        };
        return Ok((base32 | rd32(rd) | rn32(rn)).to_le_bytes().to_vec());
    }
    Err(Error::Unsupported("epiphany instruction"))
}

fn make_gpr(module: &mut AsmModule, idx: u32) -> Result<Operand> {
    let i = usize::try_from(idx)
        .ok()
        .ok_or(Error::ValueOutOfRange("epiphany reg"))?;
    let name = *GPR_NAMES
        .get(i)
        .ok_or(Error::ValueOutOfRange("epiphany reg"))?;
    Ok(Operand::Register(Register {
        name: module.intern(name)?,
        class: Some(module.intern("gpr")?),
        index: Some(
            u16::try_from(idx)
                .ok()
                .ok_or(Error::ValueOutOfRange("epiphany reg"))?,
        ),
    }))
}

fn make_sreg(module: &mut AsmModule, name: &str) -> Result<Operand> {
    Ok(Operand::Register(Register {
        name: module.intern(name)?,
        class: Some(module.intern("sreg")?),
        index: None,
    }))
}

fn make_insn(
    module: &mut AsmModule,
    name: &str,
    opcode: u32,
    operands: Vec<Operand>,
    raw: &[u8],
) -> Result<Instruction> {
    let mnemonic = module.intern(name)?;
    let mut insn = Instruction::new(opcode, mnemonic);
    insn.operands = operands;
    insn.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok(insn)
}

fn make_raw(module: &mut AsmModule, name: &str, value: u32, raw: &[u8]) -> Result<Instruction> {
    let mnemonic = module.intern(name)?;
    let mut insn = Instruction::new(0, mnemonic);
    insn.features.push(module.intern("raw")?);
    insn.operands
        .push(Operand::Immediate(Expr::Integer(i128::from(value))));
    insn.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: false,
    });
    Ok(insn)
}

fn sign_extend(bits: u32, width: u32) -> i128 {
    let sign = 1_u32 << (width - 1);
    if (bits & sign) != 0 {
        i128::from(bits) - (1_i128 << width)
    } else {
        i128::from(bits)
    }
}

const fn is_32bit_nibble(nibble: u8) -> bool {
    matches!(nibble & 0xF, 0x8 | 0x9 | 0xB | 0xC | 0xD | 0xF)
}

pub fn decode(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let Some(&first) = bytes.first() else {
        return Ok(None);
    };
    if bytes.len() < 2 {
        return Ok(Some((
            make_raw(module, "insn8", u32::from(first), &[first])?,
            1,
        )));
    }
    if is_32bit_nibble(first) {
        let Some([b0, b1, b2, b3]) = bytes.get(..4).and_then(|s| <[u8; 4]>::try_from(s).ok())
        else {
            let raw = [
                first,
                *bytes.get(1).ok_or(Error::Malformed("epiphany byte"))?,
            ];
            let half = u16::from_le_bytes(raw);
            return Ok(Some((
                make_raw(module, "insn16", u32::from(half), &raw)?,
                2,
            )));
        };
        let raw = [b0, b1, b2, b3];
        let word = u32::from_le_bytes(raw);
        if let Some(insn) = decode32(module, word, raw)? {
            return Ok(Some((insn, 4)));
        }
        return Ok(Some((make_raw(module, "insn32", word, &raw)?, 4)));
    }
    let raw = [
        first,
        *bytes.get(1).ok_or(Error::Malformed("epiphany byte"))?,
    ];
    let half = u16::from_le_bytes(raw);
    if let Some(insn) = decode16(module, half, raw)? {
        return Ok(Some((insn, 2)));
    }
    Ok(Some((
        make_raw(module, "insn16", u32::from(half), &raw)?,
        2,
    )))
}

fn mem_name(size_bits: u32, is_store: bool) -> &'static str {
    match (is_store, size_bits) {
        (false, 0) => "ldrb",
        (false, 1) => "ldrh",
        (false, 2) => "ldr",
        (false, _) => "ldrd",
        (true, 0) => "strb",
        (true, 1) => "strh",
        (true, 2) => "str",
        (true, _) => "strd",
    }
}

fn decode16(module: &mut AsmModule, half: u16, raw: [u8; 2]) -> Result<Option<Instruction>> {
    let nibble = half & 0xF;
    let rd = u32::from((half >> 13) & 7);
    let rn = u32::from((half >> 10) & 7);
    let rm = u32::from((half >> 7) & 7);
    let op3 = usize::from((half >> 4) & 7);

    match nibble {
        0x0 => {
            let cc = usize::from((half >> 4) & 0xF);
            let name = format!("{}.s", BRANCH_CC.get(cc).copied().unwrap_or("b"));
            let disp = sign_extend(u32::from((half >> 8) & 0xFF), 8) << 1;
            make_insn(
                module,
                &name,
                u32::from(half & 0xFF),
                vec![Operand::Expression(Expr::Integer(disp))],
                &raw,
            )
            .map(Some)
        }
        0x1 | 0x4 | 0x5 => decode16_mem(module, half, rd, rn, rm, raw),
        0x2 => decode16_op2(module, half, rd, rn, raw),
        0x3 => {
            if (half & 0x10) == 0 {
                let imm = i128::from((half >> 5) & 0xFF);
                let ops = vec![
                    make_gpr(module, rd)?,
                    Operand::Immediate(Expr::Integer(imm)),
                ];
                return make_insn(module, "mov.b", 0x0003, ops, &raw).map(Some);
            }
            let name = match (half >> 4) & 7 {
                1 => "add.s",
                3 => "sub.s",
                _ => return Ok(None),
            };
            let simm3 = sign_extend(rm, 3);
            let ops = vec![
                make_gpr(module, rd)?,
                make_gpr(module, rn)?,
                Operand::Immediate(Expr::Integer(simm3)),
            ];
            make_insn(module, name, u32::from(half & 0x7F), ops, &raw).map(Some)
        }
        0x6 => {
            let name = if (half & 0x10) == 0 { "lsr" } else { "lsl" };
            let u5 = i128::from((half >> 5) & 0x1F);
            let ops = vec![
                make_gpr(module, rd)?,
                make_gpr(module, rn)?,
                Operand::Immediate(Expr::Integer(u5)),
            ];
            make_insn(module, name, u32::from(half & 0x1F), ops, &raw).map(Some)
        }
        0x7 => {
            if let Some(&name) = FPU3_OPS.get(op3) {
                let ops = vec![
                    make_gpr(module, rd)?,
                    make_gpr(module, rn)?,
                    make_gpr(module, rm)?,
                ];
                return make_insn(module, name, u32::from(half & 0x7F), ops, &raw).map(Some);
            }
            if matches!(op3, 5 | 6) && rm == 0 {
                let name = if op3 == 5 { "float" } else { "fix" };
                let ops = vec![make_gpr(module, rd)?, make_gpr(module, rn)?];
                return make_insn(module, name, u32::from(half & 0x3FF), ops, &raw).map(Some);
            }
            Ok(None)
        }
        0xA => {
            let name = ALU_OPS.get(op3).copied().unwrap_or("eor");
            let ops = vec![
                make_gpr(module, rd)?,
                make_gpr(module, rn)?,
                make_gpr(module, rm)?,
            ];
            make_insn(module, name, u32::from(half & 0x7F), ops, &raw).map(Some)
        }
        _ => {
            if (half & 0x10) == 0 {
                let u5 = i128::from((half >> 5) & 0x1F);
                let ops = vec![
                    make_gpr(module, rd)?,
                    make_gpr(module, rn)?,
                    Operand::Immediate(Expr::Integer(u5)),
                ];
                return make_insn(module, "asr", 0x000E, ops, &raw).map(Some);
            }
            if (half >> 5).trailing_zeros() >= 5 {
                let ops = vec![make_gpr(module, rd)?, make_gpr(module, rn)?];
                return make_insn(module, "bitr", 0x001E, ops, &raw).map(Some);
            }
            Ok(None)
        }
    }
}

fn decode16_mem(
    module: &mut AsmModule,
    half: u16,
    rd: u32,
    rn: u32,
    rm: u32,
    raw: [u8; 2],
) -> Result<Option<Instruction>> {
    let nibble = half & 0xF;
    let is_store = ((half >> 4) & 1) != 0;
    let size_bits = u32::from((half >> 5) & 3);
    if size_bits == 3 && (rd & 1) != 0 && nibble != 0x5 {
        return Ok(None);
    }
    if nibble == 0x4 {
        let kind = module.intern("mem_disp")?;
        let mem = Operand::TargetSpecific {
            kind,
            fields: vec![
                make_gpr(module, rn)?,
                Operand::Immediate(Expr::Integer(i128::from(rm))),
                Operand::Immediate(Expr::Integer(0)),
            ],
        };
        let ops = vec![make_gpr(module, rd)?, mem];
        return make_insn(
            module,
            mem_name(size_bits, is_store),
            u32::from(half & 0x7F),
            ops,
            &raw,
        )
        .map(Some);
    }
    let pm = nibble == 0x5;
    if post_modify_load_clobbers_base(size_bits, is_store, pm, rd, rn) {
        return Ok(None);
    }
    let kind = module.intern("mem_idx")?;
    let mem = Operand::TargetSpecific {
        kind,
        fields: vec![
            make_gpr(module, rn)?,
            make_gpr(module, rm)?,
            Operand::Immediate(Expr::Integer(i128::from(u8::from(pm)))),
            Operand::Immediate(Expr::Integer(0)),
            Operand::Immediate(Expr::Integer(0)),
        ],
    };
    let ops = vec![make_gpr(module, rd)?, mem];
    make_insn(
        module,
        mem_name(size_bits, is_store),
        u32::from(half & 0x7F),
        ops,
        &raw,
    )
    .map(Some)
}

fn decode16_op2(
    module: &mut AsmModule,
    half: u16,
    rd: u32,
    rn: u32,
    raw: [u8; 2],
) -> Result<Option<Instruction>> {
    if let Some((name, _)) = FIXED16.iter().find(|(_, code)| *code == half) {
        return make_insn(module, name, u32::from(half), Vec::new(), &raw).map(Some);
    }
    if (half & 0x03FF) == 0x03E2 {
        let u6 = i128::from((half >> 10) & 0x3F);
        return make_insn(
            module,
            "trap",
            0x03E2,
            vec![Operand::Immediate(Expr::Integer(u6))],
            &raw,
        )
        .map(Some);
    }
    if (half & 0xE3FF) == 0x0142 {
        let ops = vec![make_gpr(module, rn)?];
        return make_insn(module, "jr", 0x0142, ops, &raw).map(Some);
    }
    if (half & 0xE3FF) == 0x0152 {
        let ops = vec![make_gpr(module, rn)?];
        return make_insn(module, "jalr", 0x0152, ops, &raw).map(Some);
    }
    if (half & 0x03FF) == 0x0102 {
        #[expect(clippy::cast_possible_truncation, reason = "rn < 8")]
        let sname = special_reg_name(0, rn as u8).unwrap_or("config");
        let ops = vec![make_sreg(module, sname)?, make_gpr(module, rd)?];
        return make_insn(module, "movts", 0x0102, ops, &raw).map(Some);
    }
    if (half & 0x03FF) == 0x0112 {
        #[expect(clippy::cast_possible_truncation, reason = "rn < 8")]
        let sname = special_reg_name(0, rn as u8).unwrap_or("config");
        let ops = vec![make_gpr(module, rd)?, make_sreg(module, sname)?];
        return make_insn(module, "movfs", 0x0112, ops, &raw).map(Some);
    }
    if (half & 0x030F) == 0x0002
        && let Some(&name) = MOV_CC.get(usize::from((half >> 4) & 0xF))
    {
        let ops = vec![make_gpr(module, rd)?, make_gpr(module, rn)?];
        return make_insn(module, name, u32::from(half & 0x03FF), ops, &raw).map(Some);
    }
    Ok(None)
}

fn decode32(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Option<Instruction>> {
    let nibble = word & 0xF;
    let rd = ((word >> 13) & 7) | (((word >> 29) & 7) << 3);
    let rn = ((word >> 10) & 7) | (((word >> 26) & 7) << 3);
    let rm = ((word >> 7) & 7) | (((word >> 23) & 7) << 3);

    match nibble {
        0x8 => {
            let cc = usize::try_from((word >> 4) & 0xF).unwrap_or(14);
            let name = format!("{}.l", BRANCH_CC.get(cc).copied().unwrap_or("b"));
            let disp = sign_extend((word >> 8) & 0xFF_FFFF, 24) << 1;
            make_insn(
                module,
                &name,
                word & 0xFF,
                vec![Operand::Expression(Expr::Integer(disp))],
                &raw,
            )
            .map(Some)
        }
        0x9 | 0xC | 0xD => decode32_mem(module, word, rd, rn, rm, raw),
        0xB => {
            if (word & 0x100F_001F) == 0x0002_000B || (word & 0x100F_001F) == 0x1002_000B {
                let is_movt = ((word >> 28) & 1) != 0;
                let imm16 = ((word >> 5) & 0xFF) | (((word >> 20) & 0xFF) << 8);
                let name = if is_movt { "movt.l" } else { "mov.l" };
                let ops = vec![
                    make_gpr(module, rd)?,
                    Operand::Immediate(Expr::Integer(i128::from(imm16))),
                ];
                return make_insn(module, name, word & 0x100F_001F, ops, &raw).map(Some);
            }
            if (word & 0x0300_007F) == 0x0000_001B || (word & 0x0300_007F) == 0x0000_003B {
                let name = if (word & 0x7F) == 0x1B {
                    "add.l"
                } else {
                    "sub.l"
                };
                let raw11 = ((word >> 7) & 7) | (((word >> 16) & 0xFF) << 3);
                let simm11 = sign_extend(raw11, 11);
                let ops = vec![
                    make_gpr(module, rd)?,
                    make_gpr(module, rn)?,
                    Operand::Immediate(Expr::Integer(simm11)),
                ];
                return make_insn(module, name, word & 0x0300_007F, ops, &raw).map(Some);
            }
            Ok(None)
        }
        _ => decode32_op_f(module, word, rd, rn, rm, raw),
    }
}

fn decode32_mem(
    module: &mut AsmModule,
    word: u32,
    rd: u32,
    rn: u32,
    rm: u32,
    raw: [u8; 4],
) -> Result<Option<Instruction>> {
    let nibble = word & 0xF;
    let size_bits = (word >> 5) & 3;
    let is_store = ((word >> 4) & 1) != 0;
    if nibble == 0xC {
        let pm = ((word >> 25) & 1) != 0;
        let sub = ((word >> 24) & 1) != 0;
        let mag = ((word >> 7) & 7) | (((word >> 16) & 0xFF) << 3);
        if (size_bits == 3 && (rd & 1) != 0)
            || post_modify_load_clobbers_base(size_bits, is_store, pm, rd, rn)
            || (sub && mag == 0)
        {
            return Ok(None);
        }
        let signed_off = if sub {
            -i128::from(mag)
        } else {
            i128::from(mag)
        };
        let kind = module.intern("mem_disp")?;
        let mem = Operand::TargetSpecific {
            kind,
            fields: vec![
                make_gpr(module, rn)?,
                Operand::Immediate(Expr::Integer(signed_off)),
                Operand::Immediate(Expr::Integer(i128::from(u8::from(pm)))),
            ],
        };
        let name = format!("{}.l", mem_name(size_bits, is_store));
        let ops = vec![make_gpr(module, rd)?, mem];
        return make_insn(module, &name, word & 0x0300_007F, ops, &raw).map(Some);
    }
    if ((word >> 16) & 0xF) != 0 {
        return Ok(None);
    }
    let pm = nibble == 0xD;
    let ts = (word >> 21) & 3;
    let sub = ((word >> 20) & 1) != 0;
    let name = if ts == 1 {
        if pm || is_store || size_bits == 3 {
            return Ok(None);
        }
        match size_bits {
            0 => "testsetb.l",
            1 => "testseth.l",
            _ => "testset.l",
        }
    } else if ts == 0 {
        if (size_bits == 3 && (rd & 1) != 0)
            || post_modify_load_clobbers_base(size_bits, is_store, pm, rd, rn)
        {
            return Ok(None);
        }
        match (is_store, size_bits) {
            (false, 0) => "ldrb.l",
            (false, 1) => "ldrh.l",
            (false, 2) => "ldr.l",
            (false, _) => "ldrd.l",
            (true, 0) => "strb.l",
            (true, 1) => "strh.l",
            (true, 2) => "str.l",
            (true, _) => "strd.l",
        }
    } else {
        return Ok(None);
    };
    let kind = module.intern("mem_idx")?;
    let mem = Operand::TargetSpecific {
        kind,
        fields: vec![
            make_gpr(module, rn)?,
            make_gpr(module, rm)?,
            Operand::Immediate(Expr::Integer(i128::from(u8::from(pm)))),
            Operand::Immediate(Expr::Integer(i128::from(u8::from(sub)))),
            Operand::Immediate(Expr::Integer(1)),
        ],
    };
    let ops = vec![make_gpr(module, rd)?, mem];
    make_insn(module, name, word & 0x007F_007F, ops, &raw).map(Some)
}

fn decode32_op_f(
    module: &mut AsmModule,
    word: u32,
    rd: u32,
    rn: u32,
    rm: u32,
    raw: [u8; 4],
) -> Result<Option<Instruction>> {
    if word == 0x000F_000F {
        return make_insn(module, "unimpl", word, Vec::new(), &raw).map(Some);
    }
    if word == 0x0402_194F {
        return make_insn(module, "rts", word, Vec::new(), &raw).map(Some);
    }
    if (word & 0xE3FF_E3FF) == 0x0002_014F && rn >= 8 {
        let ops = vec![make_gpr(module, rn)?];
        return make_insn(module, "jr", 0x0002_014F, ops, &raw).map(Some);
    }
    if (word & 0xE3FF_E3FF) == 0x0002_015F && rn >= 8 {
        let ops = vec![make_gpr(module, rn)?];
        return make_insn(module, "jalr", 0x0002_015F, ops, &raw).map(Some);
    }
    if (word & 0x03CF_03FF) == 0x0002_010F || (word & 0x03CF_03FF) == 0x0002_011F {
        #[expect(clippy::cast_possible_truncation, reason = "group 0..=3, rn 0..=63")]
        let Some(sname) = special_reg_name(((word >> 20) & 3) as u8, rn as u8) else {
            return Ok(None);
        };
        let is_fs = (word & 0x10) != 0;
        let ops = if is_fs {
            vec![make_gpr(module, rd)?, make_sreg(module, sname)?]
        } else {
            vec![make_sreg(module, sname)?, make_gpr(module, rd)?]
        };
        let name = if is_fs { "movfs.l" } else { "movts.l" };
        return make_insn(module, name, word & 0x03FF_03FF, ops, &raw).map(Some);
    }
    if (word & 0x03FF_030F) == 0x0002_000F
        && let Some(&base_name) = MOV_CC.get(usize::try_from((word >> 4) & 0xF).unwrap_or(15))
    {
        let name = format!("{base_name}.l");
        let ops = vec![make_gpr(module, rd)?, make_gpr(module, rn)?];
        return make_insn(module, &name, word & 0x03FF_03FF, ops, &raw).map(Some);
    }
    decode32_op_f_alu_fpu(module, word, rd, rn, rm, raw)
}

fn decode32_op_f_alu_fpu(
    module: &mut AsmModule,
    word: u32,
    rd: u32,
    rn: u32,
    rm: u32,
    raw: [u8; 4],
) -> Result<Option<Instruction>> {
    let op3 = usize::try_from((word >> 4) & 7).unwrap_or(0);
    if (word & 0x007F_000F) == 0x000A_000F {
        let name = format!("{}.l", ALU_OPS.get(op3).copied().unwrap_or("eor"));
        let ops = vec![
            make_gpr(module, rd)?,
            make_gpr(module, rn)?,
            make_gpr(module, rm)?,
        ];
        return make_insn(module, &name, word & 0x007F_007F, ops, &raw).map(Some);
    }
    if (word & 0x007F_000F) == 0x001A_000F && op3 <= 2 {
        let name = match op3 {
            0 => "fext",
            1 => "fdep",
            _ => "lfsr",
        };
        let ops = vec![
            make_gpr(module, rd)?,
            make_gpr(module, rn)?,
            make_gpr(module, rm)?,
        ];
        return make_insn(module, name, word & 0x007F_007F, ops, &raw).map(Some);
    }
    if (word & 0x03FF_001F) == 0x0006_000F
        || (word & 0x03FF_001F) == 0x0006_001F
        || (word & 0x03FF_001F) == 0x000E_000F
    {
        let name = match word & 0x000F_001F {
            0x0006_000F => "lsr.l",
            0x0006_001F => "lsl.l",
            _ => "asr.l",
        };
        let u5 = i128::from((word >> 5) & 0x1F);
        let ops = vec![
            make_gpr(module, rd)?,
            make_gpr(module, rn)?,
            Operand::Immediate(Expr::Integer(u5)),
        ];
        return make_insn(module, name, word & 0x03FF_001F, ops, &raw).map(Some);
    }
    if (word & 0x03FF_03FF) == 0x000E_001F {
        let ops = vec![make_gpr(module, rd)?, make_gpr(module, rn)?];
        return make_insn(module, "bitr.l", 0x000E_001F, ops, &raw).map(Some);
    }
    if (word & 0x007F_000F) == 0x0007_000F {
        if let Some(&base_name) = FPU3_OPS.get(op3) {
            let name = format!("{base_name}.l");
            let ops = vec![
                make_gpr(module, rd)?,
                make_gpr(module, rn)?,
                make_gpr(module, rm)?,
            ];
            return make_insn(module, &name, word & 0x007F_007F, ops, &raw).map(Some);
        }
        if rm == 0 {
            let name = match op3 {
                5 => "float.l",
                6 => "fix.l",
                _ => "fabs",
            };
            let ops = vec![make_gpr(module, rd)?, make_gpr(module, rn)?];
            return make_insn(module, name, word & 0x03FF_03FF, ops, &raw).map(Some);
        }
    }
    if (word & 0x03FF_03FF) == 0x0017_000F || (word & 0x03FF_03FF) == 0x0017_001F {
        let name = if (word & 0x10) == 0 {
            "frecip"
        } else {
            "fsqrt"
        };
        let ops = vec![make_gpr(module, rd)?, make_gpr(module, rn)?];
        return make_insn(module, name, word & 0x03FF_03FF, ops, &raw).map(Some);
    }
    Ok(None)
}
