//! PDP-11 `TargetBackend` encoder and decoder implementation.

use stratum_asm::alloc_prelude::{Vec, vec};
use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    MemoryOperand, Operand, Register, Result, TargetBackend,
};

use crate::METADATA;
use crate::tables::{FORMS, FormShape, INSTRUCTION_FORMS, Pdp11Form, operand_has_ext_word};

const GPR_NAMES: [&str; 8] = ["r0", "r1", "r2", "r3", "r4", "r5", "sp", "pc"];
const FPR_NAMES: [&str; 6] = ["fr0", "fr1", "fr2", "fr3", "fr4", "fr5"];

/// DEC PDP-11 assembly target backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Backend;

/// Returns the PDP-11 target backend instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

impl Backend {
    /// Returns the target ISA family (`IsaFamily::Pdp11`).
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Pdp11
    }

    /// Returns the number of structured instruction forms in [`crate::INSTRUCTIONS`].
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns static metadata for the PDP-11 backend.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        METADATA
    }
}

fn i128_to_u16(value: i128, what: &'static str) -> Result<u16> {
    if let Ok(unsigned) = u16::try_from(value) {
        Ok(unsigned)
    } else if let Ok(signed) = i16::try_from(value) {
        Ok(u16::from_le_bytes(signed.to_le_bytes()))
    } else {
        Err(Error::ValueOutOfRange(what))
    }
}

fn parse_gpr_name(name: &str) -> Option<u16> {
    if name.eq_ignore_ascii_case("r0") {
        Some(0)
    } else if name.eq_ignore_ascii_case("r1") {
        Some(1)
    } else if name.eq_ignore_ascii_case("r2") {
        Some(2)
    } else if name.eq_ignore_ascii_case("r3") {
        Some(3)
    } else if name.eq_ignore_ascii_case("r4") {
        Some(4)
    } else if name.eq_ignore_ascii_case("r5") {
        Some(5)
    } else if name.eq_ignore_ascii_case("r6") || name.eq_ignore_ascii_case("sp") {
        Some(6)
    } else if name.eq_ignore_ascii_case("r7") || name.eq_ignore_ascii_case("pc") {
        Some(7)
    } else {
        None
    }
}

fn parse_fpr_name(name: &str) -> Option<u16> {
    if name.eq_ignore_ascii_case("fr0") || name.eq_ignore_ascii_case("ac0") {
        Some(0)
    } else if name.eq_ignore_ascii_case("fr1") || name.eq_ignore_ascii_case("ac1") {
        Some(1)
    } else if name.eq_ignore_ascii_case("fr2") || name.eq_ignore_ascii_case("ac2") {
        Some(2)
    } else if name.eq_ignore_ascii_case("fr3") || name.eq_ignore_ascii_case("ac3") {
        Some(3)
    } else if name.eq_ignore_ascii_case("fr4") || name.eq_ignore_ascii_case("ac4") {
        Some(4)
    } else if name.eq_ignore_ascii_case("fr5") || name.eq_ignore_ascii_case("ac5") {
        Some(5)
    } else {
        None
    }
}

fn resolve_gpr(module: &AsmModule, reg: Register) -> Result<u16> {
    if let Some(class) = reg.class
        && module.resolve(class)?.eq_ignore_ascii_case("fpr")
    {
        return Err(Error::Malformed("expected general-purpose register"));
    }
    if let Some(index) = reg.index {
        if index < 8 {
            return Ok(index);
        }
        return Err(Error::ValueOutOfRange("PDP-11 general register index"));
    }
    let name = module.resolve(reg.name)?;
    parse_gpr_name(name).ok_or(Error::Malformed("unknown PDP-11 general register"))
}

fn resolve_fpr(module: &AsmModule, reg: Register, max_idx: u16) -> Result<u16> {
    if let Some(class) = reg.class
        && module.resolve(class)?.eq_ignore_ascii_case("gpr")
    {
        return Err(Error::Malformed("expected floating-point register"));
    }
    let idx = if let Some(index) = reg.index {
        index
    } else {
        let name = module.resolve(reg.name)?;
        parse_fpr_name(name).ok_or(Error::Malformed("unknown PDP-11 floating-point register"))?
    };
    if idx <= max_idx {
        Ok(idx)
    } else {
        Err(Error::ValueOutOfRange("PDP-11 FPP register index"))
    }
}

fn encode_reg3(module: &AsmModule, operand: &Operand) -> Result<u16> {
    match operand {
        Operand::Register(reg) => resolve_gpr(module, *reg),
        _ => Err(Error::Malformed("expected PDP-11 register operand")),
    }
}

fn encode_ac2(module: &AsmModule, operand: &Operand) -> Result<u16> {
    match operand {
        Operand::Register(reg) => resolve_fpr(module, *reg, 3),
        _ => Err(Error::Malformed("expected PDP-11 FPP accumulator operand")),
    }
}

fn encode_imm_range(operand: &Operand, max: u16, what: &'static str) -> Result<u16> {
    let val = match operand {
        Operand::Immediate(Expr::Integer(v)) | Operand::Expression(Expr::Integer(v)) => *v,
        Operand::Immediate(_) | Operand::Expression(_) => {
            return Err(Error::Unsupported("symbolic PDP-11 immediate"));
        }
        _ => return Err(Error::Malformed("expected PDP-11 immediate operand")),
    };
    let Ok(u) = u16::try_from(val) else {
        return Err(Error::ValueOutOfRange(what));
    };
    if u > max {
        return Err(Error::ValueOutOfRange(what));
    }
    Ok(u)
}

fn encode_op6(module: &AsmModule, operand: &Operand, is_fpp: bool) -> Result<(u16, Option<u16>)> {
    match operand {
        Operand::Register(reg) => {
            let idx = if is_fpp {
                resolve_fpr(module, *reg, 5)?
            } else {
                resolve_gpr(module, *reg)?
            };
            Ok((idx, None))
        }
        Operand::Immediate(Expr::Integer(val)) => {
            let ext = i128_to_u16(*val, "16-bit PDP-11 immediate")?;
            Ok((0o27, Some(ext)))
        }
        Operand::Immediate(_) => Err(Error::Unsupported("symbolic PDP-11 immediate")),
        Operand::Memory(mem) => {
            if mem.index.is_some() || mem.scale != 1 {
                return Err(Error::Unsupported("scaled/indexed PDP-11 memory operand"));
            }
            match (mem.base, &mem.displacement) {
                (Some(base), None) => {
                    let r = resolve_gpr(module, base)?;
                    Ok((0o10 | r, None))
                }
                (Some(base), Some(Expr::Integer(disp))) => {
                    let r = resolve_gpr(module, base)?;
                    let ext = i128_to_u16(*disp, "16-bit PDP-11 displacement")?;
                    Ok((0o60 | r, Some(ext)))
                }
                (None, Some(Expr::Integer(addr))) => {
                    let ext = i128_to_u16(*addr, "16-bit PDP-11 absolute address")?;
                    Ok((0o37, Some(ext)))
                }
                (Some(_) | None, Some(_)) => {
                    Err(Error::Unsupported("symbolic PDP-11 memory displacement"))
                }
                (None, None) => Err(Error::Malformed("empty PDP-11 memory operand")),
            }
        }
        Operand::TargetSpecific { kind, fields } => {
            if module.resolve(*kind)? != "pdp11_op6" {
                return Err(Error::Unsupported("target-specific PDP-11 operand kind"));
            }
            let Some(Operand::Immediate(Expr::Integer(op6_val))) = fields.first() else {
                return Err(Error::Malformed("missing PDP-11 op6 encoding field"));
            };
            let Ok(op6) = u16::try_from(*op6_val) else {
                return Err(Error::ValueOutOfRange("6-bit PDP-11 operand"));
            };
            if op6 > 0o77 {
                return Err(Error::ValueOutOfRange("6-bit PDP-11 operand"));
            }
            if operand_has_ext_word(op6) {
                let [_, Operand::Immediate(Expr::Integer(ext_val))] = fields.as_slice() else {
                    return Err(Error::Malformed(
                        "expected extension word for PDP-11 operand",
                    ));
                };
                let ext = i128_to_u16(*ext_val, "16-bit PDP-11 extension word")?;
                Ok((op6, Some(ext)))
            } else if fields.len() == 1 {
                Ok((op6, None))
            } else {
                Err(Error::Malformed(
                    "unexpected extension word for PDP-11 operand",
                ))
            }
        }
        _ => Err(Error::Malformed("invalid PDP-11 operand kind")),
    }
}

fn encode_branch8(operand: &Operand) -> Result<u16> {
    let byte_disp = match operand {
        Operand::Expression(Expr::Integer(v)) | Operand::Immediate(Expr::Integer(v)) => *v,
        Operand::Expression(_) | Operand::Immediate(_) => {
            return Err(Error::Unsupported("symbolic PDP-11 branch target"));
        }
        _ => return Err(Error::Malformed("expected PDP-11 branch offset")),
    };
    if (byte_disp & 1) != 0 {
        return Err(Error::ValueOutOfRange("unaligned PDP-11 branch offset"));
    }
    let word_off = byte_disp / 2;
    let Ok(off8) = i8::try_from(word_off) else {
        return Err(Error::ValueOutOfRange("PDP-11 8-bit branch offset"));
    };
    Ok(u16::from(u8::from_le_bytes(off8.to_le_bytes())))
}

fn encode_sob_offset(operand: &Operand) -> Result<u16> {
    match operand {
        Operand::Expression(Expr::Integer(byte_disp)) => {
            if *byte_disp > 0 || (*byte_disp & 1) != 0 {
                return Err(Error::ValueOutOfRange("PDP-11 sob backward offset"));
            }
            let word_off = (-*byte_disp) / 2;
            let Ok(off6) = u16::try_from(word_off) else {
                return Err(Error::ValueOutOfRange("PDP-11 6-bit sob offset"));
            };
            if off6 > 63 {
                return Err(Error::ValueOutOfRange("PDP-11 6-bit sob offset"));
            }
            Ok(off6)
        }
        Operand::Immediate(Expr::Integer(word_off)) => {
            let Ok(off6) = u16::try_from(*word_off) else {
                return Err(Error::ValueOutOfRange("PDP-11 6-bit sob offset"));
            };
            if off6 > 63 {
                return Err(Error::ValueOutOfRange("PDP-11 6-bit sob offset"));
            }
            Ok(off6)
        }
        Operand::Expression(_) | Operand::Immediate(_) => {
            Err(Error::Unsupported("symbolic PDP-11 sob target"))
        }
        _ => Err(Error::Malformed("expected PDP-11 sob offset")),
    }
}

fn encode_raw(mnemonic: &str, operands: &[Operand]) -> Result<Option<Vec<u8>>> {
    if mnemonic.eq_ignore_ascii_case("insn8") || mnemonic.eq_ignore_ascii_case(".byte") {
        let [op] = operands else {
            return Err(Error::Malformed("raw byte operand count"));
        };
        let byte = match op {
            Operand::Immediate(Expr::Integer(v)) | Operand::Expression(Expr::Integer(v)) => {
                u8::try_from(*v).map_err(|_| Error::ValueOutOfRange("raw byte"))?
            }
            Operand::Immediate(_) | Operand::Expression(_) => {
                return Err(Error::Unsupported("symbolic raw byte"));
            }
            _ => return Err(Error::Malformed("raw byte operand")),
        };
        return Ok(Some(vec![byte]));
    }
    if mnemonic.eq_ignore_ascii_case("insn")
        || mnemonic.eq_ignore_ascii_case("insn16")
        || mnemonic.eq_ignore_ascii_case(".word")
        || mnemonic.eq_ignore_ascii_case(".inst")
    {
        let [op] = operands else {
            return Err(Error::Malformed("raw word operand count"));
        };
        let word = match op {
            Operand::Immediate(Expr::Integer(v)) | Operand::Expression(Expr::Integer(v)) => {
                i128_to_u16(*v, "raw 16-bit word")?
            }
            Operand::Immediate(_) | Operand::Expression(_) => {
                return Err(Error::Unsupported("symbolic raw word"));
            }
            _ => return Err(Error::Malformed("raw word operand")),
        };
        return Ok(Some(word.to_le_bytes().to_vec()));
    }
    Ok(None)
}

fn find_form(mnemonic: &str, opcode: u32) -> Option<&'static Pdp11Form> {
    if opcode != 0
        && let Some(found) = FORMS
            .iter()
            .find(|f| f.opcode == opcode && f.mnemonic.eq_ignore_ascii_case(mnemonic))
    {
        return Some(found);
    }
    FORMS
        .iter()
        .find(|f| f.mnemonic.eq_ignore_ascii_case(mnemonic))
}

fn make_gpr(module: &mut AsmModule, idx: u16) -> Result<Register> {
    let name_str = GPR_NAMES
        .get(usize::from(idx))
        .ok_or(Error::ValueOutOfRange("GPR index"))?;
    Ok(Register {
        name: module.intern(name_str)?,
        class: Some(module.intern("gpr")?),
        index: Some(idx),
    })
}

fn make_fpr(module: &mut AsmModule, idx: u16) -> Result<Register> {
    let name_str = FPR_NAMES
        .get(usize::from(idx))
        .ok_or(Error::ValueOutOfRange("FPR index"))?;
    Ok(Register {
        name: module.intern(name_str)?,
        class: Some(module.intern("fpr")?),
        index: Some(idx),
    })
}

fn decode_op6(module: &mut AsmModule, op6: u16, ext: Option<u16>, is_fpp: bool) -> Result<Operand> {
    let mode = (op6 >> 3) & 7;
    let reg = op6 & 7;
    if let Some(ext_word) = ext {
        if op6 == 0o27 {
            return Ok(Operand::Immediate(Expr::Integer(i128::from(ext_word))));
        }
        if mode == 6 && reg != 7 {
            let base = make_gpr(module, reg)?;
            let signed = i16::from_le_bytes(ext_word.to_le_bytes());
            return Ok(Operand::Memory(MemoryOperand {
                base: Some(base),
                index: None,
                scale: 1,
                displacement: Some(Expr::Integer(i128::from(signed))),
            }));
        }
        let kind = module.intern("pdp11_op6")?;
        return Ok(Operand::TargetSpecific {
            kind,
            fields: vec![
                Operand::Immediate(Expr::Integer(i128::from(op6))),
                Operand::Immediate(Expr::Integer(i128::from(ext_word))),
            ],
        });
    }
    if mode == 0 {
        let r = if is_fpp {
            make_fpr(module, reg)?
        } else {
            make_gpr(module, reg)?
        };
        return Ok(Operand::Register(r));
    }
    if mode == 1 {
        let base = make_gpr(module, reg)?;
        return Ok(Operand::Memory(MemoryOperand {
            base: Some(base),
            index: None,
            scale: 1,
            displacement: None,
        }));
    }
    let kind = module.intern("pdp11_op6")?;
    Ok(Operand::TargetSpecific {
        kind,
        fields: vec![Operand::Immediate(Expr::Integer(i128::from(op6)))],
    })
}

fn decode_raw_fallback(
    module: &mut AsmModule,
    first: u8,
    second: Option<u8>,
) -> Result<Option<(Instruction, usize)>> {
    if let Some(second) = second {
        let word = u16::from_le_bytes([first, second]);
        let mut insn = Instruction::new(0, module.intern("insn")?);
        insn.operands
            .push(Operand::Immediate(Expr::Integer(i128::from(word))));
        insn.encoding = Some(InstructionEncoding {
            bytes: vec![first, second],
            canonical: false,
        });
        return Ok(Some((insn, 2)));
    }
    let mut insn = Instruction::new(0, module.intern("insn8")?);
    insn.operands
        .push(Operand::Immediate(Expr::Integer(i128::from(first))));
    insn.encoding = Some(InstructionEncoding {
        bytes: vec![first],
        canonical: false,
    });
    Ok(Some((insn, 1)))
}

fn encode_fpp_words(
    module: &AsmModule,
    shape: FormShape,
    base: u16,
    operands: &[Operand],
) -> Result<(u16, Option<u16>)> {
    match shape {
        FormShape::FppSrcAc | FormShape::FppIntSrcAc => {
            let is_fpp = shape == FormShape::FppSrcAc;
            let [src_op, ac_op] = operands else {
                return Err(Error::Malformed("expected <src>, <ac> operands"));
            };
            let (src6, ext) = encode_op6(module, src_op, is_fpp)?;
            let ac = encode_ac2(module, ac_op)?;
            Ok((base | (ac << 6) | src6, ext))
        }
        _ => {
            let is_fpp = shape == FormShape::FppAcDst;
            let [ac_op, dst_op] = operands else {
                return Err(Error::Malformed("expected <ac>, <dst> operands"));
            };
            let ac = encode_ac2(module, ac_op)?;
            let (dst6, ext) = encode_op6(module, dst_op, is_fpp)?;
            Ok((base | (ac << 6) | dst6, ext))
        }
    }
}

fn encode_form_words(
    module: &AsmModule,
    form: &Pdp11Form,
    operands: &[Operand],
) -> Result<(u16, Option<u16>, Option<u16>)> {
    let mut word = form.value;
    let mut ext1: Option<u16> = None;
    let mut ext2: Option<u16> = None;

    match form.shape {
        FormShape::Nullary => {
            if !operands.is_empty() {
                return Err(Error::Malformed("expected zero operands"));
            }
        }
        FormShape::DoubleOp => {
            let [src_op, dst_op] = operands else {
                return Err(Error::Malformed("expected <src>, <dst> operands"));
            };
            let (src6, s_ext) = encode_op6(module, src_op, false)?;
            let (dst6, d_ext) = encode_op6(module, dst_op, false)?;
            word |= (src6 << 6) | dst6;
            ext1 = s_ext;
            ext2 = d_ext;
        }
        FormShape::SingleOp | FormShape::SingleFppOp => {
            let is_fpp = form.shape == FormShape::SingleFppOp;
            let [dst_op] = operands else {
                return Err(Error::Malformed("expected single operand"));
            };
            let (dst6, d_ext) = encode_op6(module, dst_op, is_fpp)?;
            word |= dst6;
            ext1 = d_ext;
        }
        FormShape::Branch8 => {
            let [off_op] = operands else {
                return Err(Error::Malformed("expected branch offset operand"));
            };
            word |= encode_branch8(off_op)?;
        }
        FormShape::RegDst => {
            let [reg_op, dst_op] = operands else {
                return Err(Error::Malformed("expected <reg>, <dst> operands"));
            };
            let r = encode_reg3(module, reg_op)?;
            let (dst6, d_ext) = encode_op6(module, dst_op, false)?;
            word |= (r << 6) | dst6;
            ext1 = d_ext;
        }
        FormShape::DstReg => {
            let [src_op, reg_op] = operands else {
                return Err(Error::Malformed("expected <src>, <reg> operands"));
            };
            let (src6, s_ext) = encode_op6(module, src_op, false)?;
            let r = encode_reg3(module, reg_op)?;
            word |= (r << 6) | src6;
            ext1 = s_ext;
        }
        FormShape::Reg3 => {
            let [reg_op] = operands else {
                return Err(Error::Malformed("expected <reg> operand"));
            };
            word |= encode_reg3(module, reg_op)?;
        }
        FormShape::Sob => {
            let [reg_op, off_op] = operands else {
                return Err(Error::Malformed("expected <reg>, <offset> operands"));
            };
            word |= (encode_reg3(module, reg_op)? << 6) | encode_sob_offset(off_op)?;
        }
        FormShape::FppSrcAc
        | FormShape::FppIntSrcAc
        | FormShape::FppAcDst
        | FormShape::FppAcIntDst => {
            (word, ext1) = encode_fpp_words(module, form.shape, word, operands)?;
        }
        FormShape::Imm8 | FormShape::Imm6 | FormShape::Imm3 => {
            let [imm_op] = operands else {
                return Err(Error::Malformed("expected immediate operand"));
            };
            let (max, what) = match form.shape {
                FormShape::Imm8 => (0xff, "8-bit PDP-11 immediate"),
                FormShape::Imm6 => (0x3f, "6-bit PDP-11 immediate"),
                _ => (0x07, "3-bit PDP-11 immediate"),
            };
            word |= encode_imm_range(imm_op, max, what)?;
        }
    }
    Ok((word, ext1, ext2))
}

enum ExtRead {
    Absent,
    Word(u16),
    Truncated,
}

fn read_op_ext(bytes: &[u8], cursor: &mut usize, op6: u16) -> ExtRead {
    if !operand_has_ext_word(op6) {
        return ExtRead::Absent;
    }
    let (Some(&lo), Some(&hi)) = (bytes.get(*cursor), bytes.get(*cursor + 1)) else {
        return ExtRead::Truncated;
    };
    *cursor += 2;
    ExtRead::Word(u16::from_le_bytes([lo, hi]))
}

fn decode_fpp_operands(
    module: &mut AsmModule,
    shape: FormShape,
    word: u16,
    bytes: &[u8],
    cursor: &mut usize,
    insn: &mut Instruction,
) -> Result<bool> {
    let ac = (word >> 6) & 3;
    let op6 = word & 0x3f;
    let is_fpp = matches!(shape, FormShape::FppSrcAc | FormShape::FppAcDst);
    if is_fpp && (op6 >> 3) == 0 && (op6 & 7) >= 6 {
        return Ok(false);
    }
    let ext = match read_op_ext(bytes, cursor, op6) {
        ExtRead::Absent => None,
        ExtRead::Word(w) => Some(w),
        ExtRead::Truncated => return Ok(false),
    };
    match shape {
        FormShape::FppSrcAc | FormShape::FppIntSrcAc => {
            insn.operands.push(decode_op6(module, op6, ext, is_fpp)?);
            insn.operands.push(Operand::Register(make_fpr(module, ac)?));
        }
        _ => {
            insn.operands.push(Operand::Register(make_fpr(module, ac)?));
            insn.operands.push(decode_op6(module, op6, ext, is_fpp)?);
        }
    }
    Ok(true)
}

fn decode_form_operands(
    module: &mut AsmModule,
    form: &Pdp11Form,
    word: u16,
    bytes: &[u8],
    insn: &mut Instruction,
) -> Result<Option<usize>> {
    let mut cursor = 2usize;

    match form.shape {
        FormShape::Nullary => {}
        FormShape::DoubleOp => {
            let src6 = (word >> 6) & 0x3f;
            let dst6 = word & 0x3f;
            let src_ext = match read_op_ext(bytes, &mut cursor, src6) {
                ExtRead::Absent => None,
                ExtRead::Word(w) => Some(w),
                ExtRead::Truncated => return Ok(None),
            };
            let dst_ext = match read_op_ext(bytes, &mut cursor, dst6) {
                ExtRead::Absent => None,
                ExtRead::Word(w) => Some(w),
                ExtRead::Truncated => return Ok(None),
            };
            insn.operands
                .push(decode_op6(module, src6, src_ext, false)?);
            insn.operands
                .push(decode_op6(module, dst6, dst_ext, false)?);
        }
        FormShape::SingleOp | FormShape::SingleFppOp => {
            let is_fpp = form.shape == FormShape::SingleFppOp;
            let dst6 = word & 0x3f;
            if is_fpp && (dst6 >> 3) == 0 && (dst6 & 7) >= 6 {
                return Ok(None);
            }
            let ext = match read_op_ext(bytes, &mut cursor, dst6) {
                ExtRead::Absent => None,
                ExtRead::Word(w) => Some(w),
                ExtRead::Truncated => return Ok(None),
            };
            insn.operands.push(decode_op6(module, dst6, ext, is_fpp)?);
        }
        FormShape::Branch8 => {
            let off8 = i8::from_le_bytes([(word & 0xff) as u8]);
            insn.operands
                .push(Operand::Expression(Expr::Integer(i128::from(off8) * 2)));
        }
        FormShape::RegDst => {
            let r = (word >> 6) & 7;
            let dst6 = word & 0x3f;
            let ext = match read_op_ext(bytes, &mut cursor, dst6) {
                ExtRead::Absent => None,
                ExtRead::Word(w) => Some(w),
                ExtRead::Truncated => return Ok(None),
            };
            insn.operands.push(Operand::Register(make_gpr(module, r)?));
            insn.operands.push(decode_op6(module, dst6, ext, false)?);
        }
        FormShape::DstReg => {
            let r = (word >> 6) & 7;
            let src6 = word & 0x3f;
            let ext = match read_op_ext(bytes, &mut cursor, src6) {
                ExtRead::Absent => None,
                ExtRead::Word(w) => Some(w),
                ExtRead::Truncated => return Ok(None),
            };
            insn.operands.push(decode_op6(module, src6, ext, false)?);
            insn.operands.push(Operand::Register(make_gpr(module, r)?));
        }
        FormShape::Reg3 => {
            insn.operands
                .push(Operand::Register(make_gpr(module, word & 7)?));
        }
        FormShape::Sob => {
            let r = (word >> 6) & 7;
            let off6 = word & 0x3f;
            insn.operands.push(Operand::Register(make_gpr(module, r)?));
            insn.operands
                .push(Operand::Expression(Expr::Integer(-2 * i128::from(off6))));
        }
        FormShape::FppSrcAc
        | FormShape::FppIntSrcAc
        | FormShape::FppAcDst
        | FormShape::FppAcIntDst => {
            if !decode_fpp_operands(module, form.shape, word, bytes, &mut cursor, insn)? {
                return Ok(None);
            }
        }
        FormShape::Imm8 => {
            insn.operands
                .push(Operand::Immediate(Expr::Integer(i128::from(word & 0xff))));
        }
        FormShape::Imm6 => {
            insn.operands
                .push(Operand::Immediate(Expr::Integer(i128::from(word & 0x3f))));
        }
        FormShape::Imm3 => {
            insn.operands
                .push(Operand::Immediate(Expr::Integer(i128::from(word & 0x07))));
        }
    }

    Ok(Some(cursor))
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        let mnemonic = module.resolve(instruction.mnemonic)?;
        if let Some(raw) = encode_raw(mnemonic, &instruction.operands)? {
            return Ok(raw);
        }
        let Some(form) = find_form(mnemonic, instruction.opcode) else {
            return Err(Error::Unsupported("PDP-11 instruction mnemonic"));
        };
        let (word, ext1, ext2) = encode_form_words(module, form, &instruction.operands)?;
        let mut out = Vec::with_capacity(6);
        out.extend_from_slice(&word.to_le_bytes());
        if let Some(w) = ext1 {
            out.extend_from_slice(&w.to_le_bytes());
        }
        if let Some(w) = ext2 {
            out.extend_from_slice(&w.to_le_bytes());
        }
        Ok(out)
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        let Some(&b0) = bytes.first() else {
            return Ok(None);
        };
        let Some(&b1) = bytes.get(1) else {
            return decode_raw_fallback(module, b0, None);
        };
        let word = u16::from_le_bytes([b0, b1]);
        let Some(form) = FORMS.iter().find(|f| (word & f.mask) == f.value) else {
            return decode_raw_fallback(module, b0, Some(b1));
        };

        let mut insn = Instruction::new(form.opcode, module.intern(form.mnemonic)?);
        insn.features.push(module.intern(form.feature)?);

        let Some(cursor) = decode_form_operands(module, form, word, bytes, &mut insn)? else {
            return decode_raw_fallback(module, b0, Some(b1));
        };
        insn.encoding = Some(InstructionEncoding {
            bytes: bytes.iter().take(cursor).copied().collect(),
            canonical: true,
        });
        Ok(Some((insn, cursor)))
    }
}

#[cfg(test)]
mod tests {
    use stratum_asm::alloc_prelude::{Vec, vec};
    use stratum_asm::{
        AsmModule, AsmTarget, Expr, Instruction, IsaFamily, Operand, Register, TargetBackend,
    };

    use super::backend;
    use crate::tables::operand_has_ext_word;
    use crate::{INSTRUCTION_FORMS, METADATA};

    #[derive(Debug, PartialEq, Eq)]
    struct SmokeResults {
        family: IsaFamily,
        count: usize,
        meta_family: IsaFamily,
        mov_bytes: Vec<u8>,
        rts_bytes: Vec<u8>,
        br_bytes: Vec<u8>,
        sob_bytes: Vec<u8>,
        emt_bytes: Vec<u8>,
        addf_bytes: Vec<u8>,
        flags: [bool; 6],
    }

    fn run_smoke() -> stratum_asm::Result<SmokeResults> {
        let b = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Pdp11));
        let gpr_named = Register {
            name: module.intern("r0")?,
            class: None,
            index: None,
        };
        let fpr_named = Register {
            name: module.intern("fr0")?,
            class: None,
            index: None,
        };

        let mut mov = Instruction::new(1, module.intern("mov")?);
        mov.operands = vec![
            Operand::Immediate(Expr::Integer(0x1234)),
            Operand::Register(gpr_named),
        ];
        let mut rts = Instruction::new(0, module.intern("rts")?);
        rts.operands = vec![Operand::Register(gpr_named)];
        let mut br = Instruction::new(0, module.intern("br")?);
        br.operands = vec![Operand::Expression(Expr::Integer(0))];
        let mut sob = Instruction::new(0, module.intern("sob")?);
        sob.operands = vec![
            Operand::Register(gpr_named),
            Operand::Immediate(Expr::Integer(0)),
        ];
        let mut emt = Instruction::new(0, module.intern("emt")?);
        emt.operands = vec![Operand::Immediate(Expr::Integer(1))];
        let mut addf = Instruction::new(0, module.intern("addf")?);
        addf.operands = vec![Operand::Register(fpr_named), Operand::Register(fpr_named)];
        let mut raw_oob = Instruction::new(0, module.intern("insn8")?);
        raw_oob.operands = vec![Operand::Immediate(Expr::Integer(256))];

        Ok(SmokeResults {
            family: b.family(),
            count: b.instruction_count(),
            meta_family: b.metadata().family,
            mov_bytes: b.encode_instruction(&module, &mov)?,
            rts_bytes: b.encode_instruction(&module, &rts)?,
            br_bytes: b.encode_instruction(&module, &br)?,
            sob_bytes: b.encode_instruction(&module, &sob)?,
            emt_bytes: b.encode_instruction(&module, &emt)?,
            addf_bytes: b.encode_instruction(&module, &addf)?,
            flags: [
                operand_has_ext_word(0o27),
                operand_has_ext_word(0o00),
                b.encode_instruction(&module, &raw_oob).is_err(),
                b.decode_instruction(&mut module, &[0x00, 0x0a])?.is_some(),
                b.decode_instruction(&mut module, &[0x40, 0xf4])?.is_some(),
                b.decode_instruction(&mut module, &[0x08, 0x00])?.is_some(),
            ],
        })
    }

    #[test]
    fn codec_unit_smoke_covers_all_functions() {
        assert_eq!(
            run_smoke().ok(),
            Some(SmokeResults {
                family: IsaFamily::Pdp11,
                count: INSTRUCTION_FORMS,
                meta_family: METADATA.family,
                mov_bytes: vec![0xc0, 0x15, 0x34, 0x12],
                rts_bytes: vec![0x80, 0x00],
                br_bytes: vec![0x00, 0x01],
                sob_bytes: vec![0x00, 0x7e],
                emt_bytes: vec![0x01, 0x88],
                addf_bytes: vec![0x00, 0xf4],
                flags: [true, false, true, true, true, true],
            })
        );
    }
}
