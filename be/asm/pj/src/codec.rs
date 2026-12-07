//! Instruction encoder and decoder for the picoJava (`pj`) architecture.

use crate::tables::{FORMS, FormKind, PjForm};
use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{AsmModule, Error, Expr, Instruction, InstructionEncoding, Operand, Result};

const OPCODE_LDC: u8 = 0x12;
const OPCODE_LDC_W: u8 = 0x13;
const OPCODE_LDC2_W: u8 = 0x14;
const OPCODE_SIPUSH: u8 = 0x11;
const OPCODE_TABLESWITCH: u8 = 0xaa;
const OPCODE_LOOKUPSWITCH: u8 = 0xab;
const OPCODE_INVOKEINTERFACE: u8 = 0xb9;
const OPCODE_NEW: u8 = 0xbb;
const OPCODE_NEWARRAY: u8 = 0xbc;
const OPCODE_ANEWARRAY: u8 = 0xbd;
const OPCODE_CHECKCAST: u8 = 0xc0;
const OPCODE_INSTANCEOF: u8 = 0xc1;
const OPCODE_WIDE: u8 = 0xc4;
const OPCODE_MULTIANEWARRAY: u8 = 0xc5;
const OPCODE_IFNULL: u8 = 0xc6;
const OPCODE_IFNONNULL: u8 = 0xc7;
const OPCODE_BREAKPOINT: u8 = 0xca;
const OPCODE_SETHI: u8 = 0xed;
const OPCODE_IINC: u8 = 0x84;
const OPCODE_EXTENDED_PREFIX: u8 = 0xff;

const OPCODE_WIDE_FORMAT1: u32 = 0x1_00c4;
const OPCODE_WIDE_FORMAT2: u32 = 0x2_00c4;

#[derive(Clone, Copy)]
enum DualOpKind {
    U8,
    U16,
    Branch16,
    MultiANewArray,
}

#[derive(Clone, Copy)]
struct DualForm {
    primary_byte: u8,
    mnemonic: &'static str,
    op_kind: DualOpKind,
}

const DUAL_FORMS: &[DualForm] = &[
    DualForm {
        primary_byte: OPCODE_LDC,
        mnemonic: "ldc",
        op_kind: DualOpKind::U8,
    },
    DualForm {
        primary_byte: OPCODE_LDC_W,
        mnemonic: "ldc_w",
        op_kind: DualOpKind::U16,
    },
    DualForm {
        primary_byte: OPCODE_LDC2_W,
        mnemonic: "ldc2_w",
        op_kind: DualOpKind::U16,
    },
    DualForm {
        primary_byte: OPCODE_NEW,
        mnemonic: "new",
        op_kind: DualOpKind::U16,
    },
    DualForm {
        primary_byte: OPCODE_NEWARRAY,
        mnemonic: "newarray",
        op_kind: DualOpKind::U8,
    },
    DualForm {
        primary_byte: OPCODE_ANEWARRAY,
        mnemonic: "anewarray",
        op_kind: DualOpKind::U16,
    },
    DualForm {
        primary_byte: OPCODE_CHECKCAST,
        mnemonic: "checkcast",
        op_kind: DualOpKind::U16,
    },
    DualForm {
        primary_byte: OPCODE_INSTANCEOF,
        mnemonic: "instanceof",
        op_kind: DualOpKind::U16,
    },
    DualForm {
        primary_byte: OPCODE_MULTIANEWARRAY,
        mnemonic: "multianewarray",
        op_kind: DualOpKind::MultiANewArray,
    },
    DualForm {
        primary_byte: OPCODE_IFNULL,
        mnemonic: "ifnull",
        op_kind: DualOpKind::Branch16,
    },
    DualForm {
        primary_byte: OPCODE_IFNONNULL,
        mnemonic: "ifnonnull",
        op_kind: DualOpKind::Branch16,
    },
];

#[derive(Clone, Copy)]
enum PrimaryDecodeKind {
    Zero1,
    ZeroPad3,
    ImmI8,
    ImmU8,
    ImmI16,
    ImmU16,
    Branch32,
    ImmU8I8,
    InvokeInterface,
}

pub(crate) fn encode_instruction_at(
    module: &AsmModule,
    instruction: &Instruction,
    address: u64,
) -> Result<Vec<u8>> {
    let mnemonic = module.resolve(instruction.mnemonic)?;
    if is_raw_mnemonic(mnemonic) {
        return encode_raw(mnemonic, instruction);
    }
    if mnemonic.eq_ignore_ascii_case("tableswitch") && !instruction.operands.is_empty() {
        if instruction.opcode != 0 && instruction.opcode != u32::from(OPCODE_TABLESWITCH) {
            return Err(Error::Unsupported("instruction encoding"));
        }
        return encode_tableswitch(instruction, address);
    }
    if mnemonic.eq_ignore_ascii_case("lookupswitch") && !instruction.operands.is_empty() {
        if instruction.opcode != 0 && instruction.opcode != u32::from(OPCODE_LOOKUPSWITCH) {
            return Err(Error::Unsupported("instruction encoding"));
        }
        return encode_lookupswitch(instruction, address);
    }

    let mut first_operand_error = None;
    for form in FORMS {
        if !form.mnemonic.eq_ignore_ascii_case(mnemonic) {
            continue;
        }
        if instruction.opcode != 0 && instruction.opcode != form.opcode {
            continue;
        }
        match encode_form(form, &instruction.operands) {
            Ok(bytes) => return Ok(bytes),
            Err(err) => {
                if first_operand_error.is_none() {
                    first_operand_error = Some(err);
                }
            }
        }
    }

    Err(first_operand_error.unwrap_or(Error::Unsupported("instruction encoding")))
}

pub(crate) fn decode_instruction_at(
    module: &mut AsmModule,
    bytes: &[u8],
    address: u64,
) -> Result<Option<(Instruction, usize)>> {
    let Some(&b0) = bytes.first() else {
        return Ok(None);
    };

    if b0 == OPCODE_EXTENDED_PREFIX {
        let Some(prefix) = bytes.first_chunk::<2>() else {
            return decode_raw_byte(module, b0);
        };
        let [_, b1] = *prefix;
        let Some(form) = FORMS
            .iter()
            .find(|form| form.kind == FormKind::Ext2 && form.ext_byte == b1)
        else {
            return decode_raw_byte(module, b0);
        };
        return build_decoded(module, form.opcode, form.mnemonic, Vec::new(), prefix).map(Some);
    }

    if b0 == OPCODE_TABLESWITCH {
        return decode_tableswitch(module, bytes, address);
    }
    if b0 == OPCODE_LOOKUPSWITCH {
        return decode_lookupswitch(module, bytes, address);
    }
    if b0 == OPCODE_WIDE {
        return decode_wide(module, bytes);
    }

    if let Some(dual) = DUAL_FORMS.iter().find(|dual| dual.primary_byte == b0) {
        return match decode_dual_form(module, *dual, bytes)? {
            Some(decoded) => Ok(Some(decoded)),
            None => decode_raw_byte(module, b0),
        };
    }

    let Some((form, kind)) = FORMS.iter().find_map(|form| {
        let kind = primary_decode_kind(form.kind)?;
        (form.primary_byte == b0).then_some((form, kind))
    }) else {
        return decode_raw_byte(module, b0);
    };

    match decode_fixed_primary(module, form, kind, bytes)? {
        Some(decoded) => Ok(Some(decoded)),
        None => decode_raw_byte(module, b0),
    }
}

fn decode_raw_byte(module: &mut AsmModule, byte: u8) -> Result<Option<(Instruction, usize)>> {
    let mnemonic = module.intern("insn8")?;
    let mut instruction = Instruction::new(0x2_0101, mnemonic);
    instruction.operands.push(imm_op(i128::from(byte)));
    instruction.encoding = Some(InstructionEncoding {
        bytes: vec![byte],
        canonical: false,
    });
    Ok(Some((instruction, 1)))
}

const fn primary_decode_kind(kind: FormKind) -> Option<PrimaryDecodeKind> {
    match kind {
        FormKind::Zero1 => Some(PrimaryDecodeKind::Zero1),
        FormKind::ZeroPad3 => Some(PrimaryDecodeKind::ZeroPad3),
        FormKind::ImmI8 => Some(PrimaryDecodeKind::ImmI8),
        FormKind::ImmU8 => Some(PrimaryDecodeKind::ImmU8),
        FormKind::ImmI16 | FormKind::Branch16 => Some(PrimaryDecodeKind::ImmI16),
        FormKind::ImmU16 => Some(PrimaryDecodeKind::ImmU16),
        FormKind::Branch32 => Some(PrimaryDecodeKind::Branch32),
        FormKind::ImmU8I8 => Some(PrimaryDecodeKind::ImmU8I8),
        FormKind::InvokeInterface => Some(PrimaryDecodeKind::InvokeInterface),
        FormKind::Ext2
        | FormKind::ZeroPad2
        | FormKind::ZeroPad4
        | FormKind::MultiANewArray
        | FormKind::WideFormat1
        | FormKind::WideFormat2
        | FormKind::Ipush => None,
    }
}

fn is_raw_mnemonic(mnemonic: &str) -> bool {
    ["insn8", "insn", ".byte", ".inst"]
        .iter()
        .any(|candidate| mnemonic.eq_ignore_ascii_case(candidate))
}

fn encode_raw(mnemonic: &str, instruction: &Instruction) -> Result<Vec<u8>> {
    if instruction.operands.is_empty()
        && let Some(encoding) = &instruction.encoding
    {
        if encoding.bytes.len() == 1
            || (!mnemonic.eq_ignore_ascii_case("insn8") && !encoding.bytes.is_empty())
        {
            return Ok(encoding.bytes.clone());
        }
        return Err(Error::Malformed("raw-byte transport width"));
    }
    let [operand] = instruction.operands.as_slice() else {
        return Err(Error::Malformed("raw-byte operand count"));
    };
    let value = eval_integer(operand)?;
    if mnemonic.eq_ignore_ascii_case("insn8") || mnemonic.eq_ignore_ascii_case(".byte") {
        let byte = u8::try_from(value).map_err(|_| Error::ValueOutOfRange("raw byte"))?;
        return Ok(vec![byte]);
    }
    if let Ok(byte) = u8::try_from(value) {
        Ok(vec![byte])
    } else if let Ok(word) = u16::try_from(value) {
        Ok(word.to_be_bytes().to_vec())
    } else if let Ok(dword) = u32::try_from(value) {
        Ok(dword.to_be_bytes().to_vec())
    } else {
        Err(Error::ValueOutOfRange("raw instruction"))
    }
}

fn eval_integer(operand: &Operand) -> Result<i128> {
    match operand {
        Operand::Immediate(Expr::Integer(value)) | Operand::Expression(Expr::Integer(value)) => {
            Ok(*value)
        }
        Operand::Immediate(_) | Operand::Expression(_) => {
            Err(Error::Unsupported("symbolic immediate expression"))
        }
        _ => Err(Error::Unsupported("instruction operand form")),
    }
}

fn eval_u8(operand: &Operand) -> Result<u8> {
    u8::try_from(eval_integer(operand)?).map_err(|_| Error::ValueOutOfRange("u8 immediate"))
}

fn eval_i8(operand: &Operand) -> Result<i8> {
    i8::try_from(eval_integer(operand)?).map_err(|_| Error::ValueOutOfRange("i8 immediate"))
}

fn eval_u16(operand: &Operand) -> Result<u16> {
    u16::try_from(eval_integer(operand)?).map_err(|_| Error::ValueOutOfRange("u16 immediate"))
}

fn eval_i16(operand: &Operand) -> Result<i16> {
    i16::try_from(eval_integer(operand)?).map_err(|_| Error::ValueOutOfRange("i16 immediate"))
}

fn eval_i32(operand: &Operand) -> Result<i32> {
    i32::try_from(eval_integer(operand)?).map_err(|_| Error::ValueOutOfRange("i32 immediate"))
}

fn eval_u32_bits(operand: &Operand) -> Result<u32> {
    let value = eval_integer(operand)?;
    if value < 0 {
        i32::try_from(value)
            .map(i32::cast_unsigned)
            .map_err(|_| Error::ValueOutOfRange("32-bit immediate"))
    } else {
        u32::try_from(value).map_err(|_| Error::ValueOutOfRange("32-bit immediate"))
    }
}

fn encode_form(form: &PjForm, operands: &[Operand]) -> Result<Vec<u8>> {
    match form.kind {
        FormKind::Zero1 => {
            expect_len(operands, 0)?;
            Ok(vec![form.primary_byte])
        }
        FormKind::Ext2 => {
            expect_len(operands, 0)?;
            Ok(vec![OPCODE_EXTENDED_PREFIX, form.ext_byte])
        }
        FormKind::ZeroPad2 => {
            expect_len(operands, 0)?;
            Ok(vec![form.primary_byte, 0x00])
        }
        FormKind::ZeroPad3 => {
            expect_len(operands, 0)?;
            Ok(vec![form.primary_byte, 0x00, 0x00])
        }
        FormKind::ZeroPad4 => {
            expect_len(operands, 0)?;
            Ok(vec![form.primary_byte, 0x00, 0x00, 0x00])
        }
        FormKind::ImmI8 => {
            let [op] = operands else {
                return Err(Error::Unsupported("instruction operand form"));
            };
            let val = eval_i8(op)?;
            Ok(vec![form.primary_byte, val.cast_unsigned()])
        }
        FormKind::ImmU8 => {
            let [op] = operands else {
                return Err(Error::Unsupported("instruction operand form"));
            };
            let val = eval_u8(op)?;
            Ok(vec![form.primary_byte, val])
        }
        FormKind::ImmI16 | FormKind::Branch16 => {
            let [op] = operands else {
                return Err(Error::Unsupported("instruction operand form"));
            };
            let [hi, lo] = eval_i16(op)?.to_be_bytes();
            Ok(vec![form.primary_byte, hi, lo])
        }
        FormKind::ImmU16 => {
            let [op] = operands else {
                return Err(Error::Unsupported("instruction operand form"));
            };
            let [hi, lo] = eval_u16(op)?.to_be_bytes();
            Ok(vec![form.primary_byte, hi, lo])
        }
        FormKind::Branch32 => {
            let [op] = operands else {
                return Err(Error::Unsupported("instruction operand form"));
            };
            let [b3, b2, b1, b0] = eval_i32(op)?.to_be_bytes();
            Ok(vec![form.primary_byte, b3, b2, b1, b0])
        }
        FormKind::ImmU8I8 => {
            let [op0, op1] = operands else {
                return Err(Error::Unsupported("instruction operand form"));
            };
            let idx = eval_u8(op0)?;
            let off = eval_i8(op1)?;
            Ok(vec![form.primary_byte, idx, off.cast_unsigned()])
        }
        FormKind::InvokeInterface => encode_invokeinterface(operands),
        FormKind::MultiANewArray => encode_multianewarray(operands),
        FormKind::WideFormat1 => encode_wide_format1(operands),
        FormKind::WideFormat2 => encode_wide_format2(operands),
        FormKind::Ipush => encode_ipush(operands),
    }
}

fn encode_multianewarray(operands: &[Operand]) -> Result<Vec<u8>> {
    let [op0, op1] = operands else {
        return Err(Error::Unsupported("instruction operand form"));
    };
    let [hi, lo] = eval_u16(op0)?.to_be_bytes();
    let dims = eval_u8(op1)?;
    Ok(vec![OPCODE_MULTIANEWARRAY, hi, lo, dims])
}

fn encode_wide_format1(operands: &[Operand]) -> Result<Vec<u8>> {
    let [op0, op1] = operands else {
        return Err(Error::Unsupported("instruction operand form"));
    };
    let subop = eval_u8(op0)?;
    if subop == OPCODE_IINC {
        return Err(Error::Unsupported("wide iinc requires 3 operands"));
    }
    let [hi, lo] = eval_u16(op1)?.to_be_bytes();
    Ok(vec![OPCODE_WIDE, subop, hi, lo])
}

fn encode_wide_format2(operands: &[Operand]) -> Result<Vec<u8>> {
    let [op0, op1, op2] = operands else {
        return Err(Error::Unsupported("instruction operand form"));
    };
    let subop = eval_u8(op0)?;
    if subop != OPCODE_IINC {
        return Err(Error::Unsupported("3-operand wide requires iinc subop"));
    }
    let [idx_hi, idx_lo] = eval_u16(op1)?.to_be_bytes();
    let [c_hi, c_lo] = eval_i16(op2)?.to_be_bytes();
    Ok(vec![OPCODE_WIDE, OPCODE_IINC, idx_hi, idx_lo, c_hi, c_lo])
}

fn encode_ipush(operands: &[Operand]) -> Result<Vec<u8>> {
    let [op] = operands else {
        return Err(Error::Unsupported("instruction operand form"));
    };
    let [hi0, hi1, lo0, lo1] = eval_u32_bits(op)?.to_be_bytes();
    Ok(vec![OPCODE_SIPUSH, lo0, lo1, OPCODE_SETHI, hi0, hi1])
}

fn encode_invokeinterface(operands: &[Operand]) -> Result<Vec<u8>> {
    match operands {
        [op0, op1] => {
            let [hi, lo] = eval_u16(op0)?.to_be_bytes();
            let count = eval_u8(op1)?;
            Ok(vec![OPCODE_INVOKEINTERFACE, hi, lo, count, 0x00])
        }
        [op0, op1, op2] => {
            let [hi, lo] = eval_u16(op0)?.to_be_bytes();
            let count = eval_u8(op1)?;
            let pad = eval_u8(op2)?;
            if pad != 0 {
                return Err(Error::ValueOutOfRange("invokeinterface trailing zero byte"));
            }
            Ok(vec![OPCODE_INVOKEINTERFACE, hi, lo, count, 0x00])
        }
        _ => Err(Error::Unsupported("instruction operand form")),
    }
}

fn switch_padding(address: u64) -> usize {
    let rem = (address.wrapping_add(1)) % 4;
    match rem {
        1 => 3,
        2 => 2,
        3 => 1,
        _ => 0,
    }
}

fn encode_tableswitch(instruction: &Instruction, address: u64) -> Result<Vec<u8>> {
    let [op_default, op_low, op_high, rest @ ..] = instruction.operands.as_slice() else {
        return Err(Error::Unsupported(
            "tableswitch requires default, low, high",
        ));
    };
    let default_off = eval_i32(op_default)?;
    let low = eval_i32(op_low)?;
    let high = eval_i32(op_high)?;
    if low > high {
        return Err(Error::ValueOutOfRange("tableswitch low > high"));
    }
    let expected_count = u64::from(high.abs_diff(low)) + 1;
    if (rest.len() as u64) != expected_count {
        return Err(Error::Malformed("tableswitch jump offset count mismatch"));
    }

    let pad = switch_padding(address);
    let mut out = Vec::with_capacity(1 + pad + 12 + rest.len().saturating_mul(4));
    out.push(OPCODE_TABLESWITCH);
    out.resize(1 + pad, 0x00);
    out.extend_from_slice(&default_off.to_be_bytes());
    out.extend_from_slice(&low.to_be_bytes());
    out.extend_from_slice(&high.to_be_bytes());
    for operand in rest {
        out.extend_from_slice(&eval_i32(operand)?.to_be_bytes());
    }
    Ok(out)
}

fn encode_lookupswitch(instruction: &Instruction, address: u64) -> Result<Vec<u8>> {
    let [op_default, op_npairs, rest @ ..] = instruction.operands.as_slice() else {
        return Err(Error::Unsupported(
            "lookupswitch requires default and npairs",
        ));
    };
    let default_off = eval_i32(op_default)?;
    let npairs = eval_i32(op_npairs)?;
    if npairs < 0 {
        return Err(Error::ValueOutOfRange("lookupswitch negative npairs"));
    }
    let expected_rest = u64::from(npairs.cast_unsigned()) * 2;
    if (rest.len() as u64) != expected_rest {
        return Err(Error::Malformed("lookupswitch pair operand count mismatch"));
    }

    let pad = switch_padding(address);
    let mut out = Vec::with_capacity(1 + pad + 8 + rest.len().saturating_mul(4));
    out.push(OPCODE_LOOKUPSWITCH);
    out.resize(1 + pad, 0x00);
    out.extend_from_slice(&default_off.to_be_bytes());
    out.extend_from_slice(&npairs.to_be_bytes());
    for operand in rest {
        out.extend_from_slice(&eval_i32(operand)?.to_be_bytes());
    }
    Ok(out)
}

fn expect_len(operands: &[Operand], expected: usize) -> Result<()> {
    if operands.len() == expected {
        Ok(())
    } else {
        Err(Error::Unsupported("instruction operand form"))
    }
}

fn decode_tableswitch(
    module: &mut AsmModule,
    bytes: &[u8],
    address: u64,
) -> Result<Option<(Instruction, usize)>> {
    let pad = switch_padding(address);
    if let Some((prefix_and_pad, after_pad)) = bytes.split_at_checked(1 + pad)
        && prefix_and_pad.iter().skip(1).all(|&b| b == 0)
        && let Some((header, table_bytes)) = after_pad.split_first_chunk::<12>()
    {
        let [d3, d2, d1, d0, l3, l2, l1, l0, h3, h2, h1, h0] = *header;
        let default_off = i32::from_be_bytes([d3, d2, d1, d0]);
        let low = i32::from_be_bytes([l3, l2, l1, l0]);
        let high = i32::from_be_bytes([h3, h2, h1, h0]);
        if low <= high {
            let count_u64 = u64::from(high.abs_diff(low)) + 1;
            let (chunks, _) = table_bytes.as_chunks::<4>();
            if count_u64 <= chunks.len() as u64 {
                let mut operands = Vec::new();
                operands.push(imm_op(i128::from(default_off)));
                operands.push(imm_op(i128::from(low)));
                operands.push(imm_op(i128::from(high)));
                let mut raw_bytes = Vec::with_capacity(prefix_and_pad.len() + 12);
                raw_bytes.extend_from_slice(prefix_and_pad);
                raw_bytes.extend_from_slice(header);
                for (&chunk, _) in chunks.iter().zip(0..count_u64) {
                    operands.push(imm_op(i128::from(i32::from_be_bytes(chunk))));
                    raw_bytes.extend_from_slice(&chunk);
                }
                return build_decoded(
                    module,
                    u32::from(OPCODE_TABLESWITCH),
                    "tableswitch",
                    operands,
                    &raw_bytes,
                )
                .map(Some);
            }
        }
    }

    build_decoded(
        module,
        u32::from(OPCODE_TABLESWITCH),
        "tableswitch",
        Vec::new(),
        &[OPCODE_TABLESWITCH],
    )
    .map(Some)
}

fn decode_lookupswitch(
    module: &mut AsmModule,
    bytes: &[u8],
    address: u64,
) -> Result<Option<(Instruction, usize)>> {
    let pad = switch_padding(address);
    if let Some((prefix_and_pad, after_pad)) = bytes.split_at_checked(1 + pad)
        && prefix_and_pad.iter().skip(1).all(|&b| b == 0)
        && let Some((header, table_bytes)) = after_pad.split_first_chunk::<8>()
    {
        let [d3, d2, d1, d0, n3, n2, n1, n0] = *header;
        let default_off = i32::from_be_bytes([d3, d2, d1, d0]);
        let npairs = i32::from_be_bytes([n3, n2, n1, n0]);
        if npairs >= 0 {
            let pair_count_u64 = u64::from(npairs.cast_unsigned());
            let (pairs, _) = table_bytes.as_chunks::<8>();
            if pair_count_u64 <= pairs.len() as u64 {
                let mut operands = Vec::new();
                operands.push(imm_op(i128::from(default_off)));
                operands.push(imm_op(i128::from(npairs)));
                let mut raw_bytes = Vec::with_capacity(prefix_and_pad.len() + 8);
                raw_bytes.extend_from_slice(prefix_and_pad);
                raw_bytes.extend_from_slice(header);
                for (&pair, _) in pairs.iter().zip(0..pair_count_u64) {
                    let [m3, m2, m1, m0, o3, o2, o1, o0] = pair;
                    operands.push(imm_op(i128::from(i32::from_be_bytes([m3, m2, m1, m0]))));
                    operands.push(imm_op(i128::from(i32::from_be_bytes([o3, o2, o1, o0]))));
                    raw_bytes.extend_from_slice(&pair);
                }
                return build_decoded(
                    module,
                    u32::from(OPCODE_LOOKUPSWITCH),
                    "lookupswitch",
                    operands,
                    &raw_bytes,
                )
                .map(Some);
            }
        }
    }

    build_decoded(
        module,
        u32::from(OPCODE_LOOKUPSWITCH),
        "lookupswitch",
        Vec::new(),
        &[OPCODE_LOOKUPSWITCH],
    )
    .map(Some)
}

fn decode_wide(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    if let Some(prefix) = bytes.first_chunk::<6>() {
        let [_, subop, idx_hi, idx_lo, c_hi, c_lo] = *prefix;
        if subop == OPCODE_IINC {
            let idx = u16::from_be_bytes([idx_hi, idx_lo]);
            let delta = i16::from_be_bytes([c_hi, c_lo]);
            let operands = vec![
                imm_op(i128::from(OPCODE_IINC)),
                imm_op(i128::from(idx)),
                imm_op(i128::from(delta)),
            ];
            return build_decoded(module, OPCODE_WIDE_FORMAT2, "wide", operands, prefix).map(Some);
        }
    }

    if let Some(prefix) = bytes.first_chunk::<4>() {
        let [_, subop, idx_hi, idx_lo] = *prefix;
        if is_valid_wide_format1_subop(subop) {
            let idx = u16::from_be_bytes([idx_hi, idx_lo]);
            let operands = vec![imm_op(i128::from(subop)), imm_op(i128::from(idx))];
            return build_decoded(module, OPCODE_WIDE_FORMAT1, "wide", operands, prefix).map(Some);
        }
    }

    build_decoded(
        module,
        u32::from(OPCODE_WIDE),
        "wide",
        Vec::new(),
        &[OPCODE_WIDE],
    )
    .map(Some)
}

const fn is_valid_wide_format1_subop(subop: u8) -> bool {
    matches!(subop, 0x15..=0x19 | 0x36..=0x3a | 0xa9)
}

fn decode_dual_form(
    module: &mut AsmModule,
    dual: DualForm,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let zero_opcode = u32::from(dual.primary_byte);
    let op_opcode = 0x1_0000 | zero_opcode;
    match dual.op_kind {
        DualOpKind::U8 => {
            let Some(prefix) = bytes.first_chunk::<2>() else {
                return Ok(None);
            };
            let [_, b1] = *prefix;
            if b1 == 0 {
                build_decoded(module, zero_opcode, dual.mnemonic, Vec::new(), prefix).map(Some)
            } else {
                build_decoded(
                    module,
                    op_opcode,
                    dual.mnemonic,
                    vec![imm_op(i128::from(b1))],
                    prefix,
                )
                .map(Some)
            }
        }
        DualOpKind::U16 => {
            let Some(prefix) = bytes.first_chunk::<3>() else {
                return Ok(None);
            };
            let [_, b1, b2] = *prefix;
            if [b1, b2] == [0, 0] {
                build_decoded(module, zero_opcode, dual.mnemonic, Vec::new(), prefix).map(Some)
            } else {
                let val = u16::from_be_bytes([b1, b2]);
                build_decoded(
                    module,
                    op_opcode,
                    dual.mnemonic,
                    vec![imm_op(i128::from(val))],
                    prefix,
                )
                .map(Some)
            }
        }
        DualOpKind::Branch16 => {
            let Some(prefix) = bytes.first_chunk::<3>() else {
                return Ok(None);
            };
            let [_, b1, b2] = *prefix;
            if [b1, b2] == [0, 0] {
                build_decoded(module, zero_opcode, dual.mnemonic, Vec::new(), prefix).map(Some)
            } else {
                let val = i16::from_be_bytes([b1, b2]);
                build_decoded(
                    module,
                    op_opcode,
                    dual.mnemonic,
                    vec![imm_op(i128::from(val))],
                    prefix,
                )
                .map(Some)
            }
        }
        DualOpKind::MultiANewArray => {
            let Some(prefix) = bytes.first_chunk::<4>() else {
                return Ok(None);
            };
            let [_, b1, b2, dims] = *prefix;
            if [b1, b2, dims] == [0, 0, 0] {
                build_decoded(module, zero_opcode, dual.mnemonic, Vec::new(), prefix).map(Some)
            } else {
                let idx = u16::from_be_bytes([b1, b2]);
                build_decoded(
                    module,
                    op_opcode,
                    dual.mnemonic,
                    vec![imm_op(i128::from(idx)), imm_op(i128::from(dims))],
                    prefix,
                )
                .map(Some)
            }
        }
    }
}

fn decode_fixed_primary(
    module: &mut AsmModule,
    form: &PjForm,
    kind: PrimaryDecodeKind,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let (prefix, operands): (&[u8], Vec<Operand>) = match kind {
        PrimaryDecodeKind::Zero1 => (&[form.primary_byte][..], Vec::new()),
        PrimaryDecodeKind::ZeroPad3 => {
            let Some(prefix) = bytes.first_chunk::<3>() else {
                return Ok(None);
            };
            let [_, b1, b2] = *prefix;
            if [b1, b2] != [0, 0] {
                return Ok(None);
            }
            (prefix.as_slice(), Vec::new())
        }
        PrimaryDecodeKind::ImmI8 => {
            let Some(prefix) = bytes.first_chunk::<2>() else {
                return Ok(None);
            };
            let [_, b1] = *prefix;
            (
                prefix.as_slice(),
                vec![imm_op(i128::from(b1.cast_signed()))],
            )
        }
        PrimaryDecodeKind::ImmU8 => {
            let Some(prefix) = bytes.first_chunk::<2>() else {
                return Ok(None);
            };
            let [_, b1] = *prefix;
            (prefix.as_slice(), vec![imm_op(i128::from(b1))])
        }
        PrimaryDecodeKind::ImmI16 => {
            let Some(prefix) = bytes.first_chunk::<3>() else {
                return Ok(None);
            };
            let [_, b1, b2] = *prefix;
            (
                prefix.as_slice(),
                vec![imm_op(i128::from(i16::from_be_bytes([b1, b2])))],
            )
        }
        PrimaryDecodeKind::ImmU16 => {
            let Some(prefix) = bytes.first_chunk::<3>() else {
                return Ok(None);
            };
            let [_, b1, b2] = *prefix;
            (
                prefix.as_slice(),
                vec![imm_op(i128::from(u16::from_be_bytes([b1, b2])))],
            )
        }
        PrimaryDecodeKind::Branch32 => {
            let Some(prefix) = bytes.first_chunk::<5>() else {
                return Ok(None);
            };
            let [_, b1, b2, b3, b4] = *prefix;
            let val = i32::from_be_bytes([b1, b2, b3, b4]);
            (prefix.as_slice(), vec![imm_op(i128::from(val))])
        }
        PrimaryDecodeKind::ImmU8I8 => {
            let Some(prefix) = bytes.first_chunk::<3>() else {
                return Ok(None);
            };
            let [_, b1, b2] = *prefix;
            (
                prefix.as_slice(),
                vec![imm_op(i128::from(b1)), imm_op(i128::from(b2.cast_signed()))],
            )
        }
        PrimaryDecodeKind::InvokeInterface => {
            let Some(prefix) = bytes.first_chunk::<5>() else {
                return Ok(None);
            };
            let [_, b1, b2, count, pad] = *prefix;
            if pad != 0 {
                return Ok(None);
            }
            let idx = u16::from_be_bytes([b1, b2]);
            (
                prefix.as_slice(),
                vec![imm_op(i128::from(idx)), imm_op(i128::from(count))],
            )
        }
    };

    build_decoded(module, form.opcode, form.mnemonic, operands, prefix).map(Some)
}

const fn imm_op(value: i128) -> Operand {
    Operand::Immediate(Expr::Integer(value))
}

fn build_decoded(
    module: &mut AsmModule,
    opcode: u32,
    mnemonic_name: &str,
    operands: Vec<Operand>,
    bytes: &[u8],
) -> Result<(Instruction, usize)> {
    let mnemonic = module.intern(mnemonic_name)?;
    let mut instruction = Instruction::new(opcode, mnemonic);
    instruction.operands = operands;
    instruction.encoding = Some(InstructionEncoding {
        bytes: bytes.to_vec(),
        canonical: true,
    });
    Ok((instruction, bytes.len()))
}

const _: usize = {
    assert!(OPCODE_BREAKPOINT == 0xca);
    0
};
