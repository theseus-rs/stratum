#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod error;
mod expr;

use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{AsmModule, Expr, Instruction, Operand, TargetBackend};
use stratum_asm_pj::{INSTRUCTIONS, backend};
use stratum_oir::TargetSpec;

pub use error::{Error, ErrorKind, Result};

/// Encodes one picoJava (`pj`) GAS instruction mnemonic and operand string into machine bytes.
///
/// # Errors
///
/// Returns [`Error`] if `mnemonic` is unknown, `operands` has invalid syntax or wrong operand
/// count, or any immediate value falls outside the allowed range.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnem = mnemonic.trim();
    let ops = operands.trim();
    if mnem.is_empty() {
        return Err(Error::new(ErrorKind::UnknownMnemonic, "empty mnemonic"));
    }

    if mnem.eq_ignore_ascii_case("wide") {
        return encode_wide(ops);
    }

    if mnem.eq_ignore_ascii_case("breakpoint") {
        if !ops.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidOperand,
                "breakpoint takes no GAS operands",
            ));
        }
        return encode_via_backend("breakpoint", &[]);
    }

    if mnem.eq_ignore_ascii_case("insn8")
        || !INSTRUCTIONS
            .iter()
            .any(|def| def.mnemonic.eq_ignore_ascii_case(mnem))
    {
        return Err(Error::new(
            ErrorKind::UnknownMnemonic,
            alloc::format!("unknown mnemonic '{mnem}'"),
        ));
    }

    let parsed = expr::parse_operands(ops)?;
    let normalized = normalize_gas_operands(mnem, &parsed)?;
    encode_via_backend(mnem, &normalized)
}

fn encode_wide(ops: &str) -> Result<Vec<u8>> {
    let Some(&first_byte) = ops.as_bytes().first() else {
        return encode_via_backend("wide", &[]);
    };

    if first_byte.is_ascii_alphabetic() {
        let (sub_mnem, sub_ops) = split_first_word(ops);
        let parsed = expr::parse_operands(sub_ops)?;
        if sub_mnem.eq_ignore_ascii_case("iinc") {
            let [idx, delta] = parsed.as_slice() else {
                return Err(Error::new(
                    ErrorKind::InvalidOperand,
                    "wide iinc requires 2 operands",
                ));
            };
            let idx_val = wrap_u16_or_i16(*idx)?;
            let delta_val = wrap_i16(*delta)?;
            return encode_via_backend("wide", &[0x84, idx_val, delta_val]);
        }
        let Some(subop) = wide_format1_subop(sub_mnem) else {
            return Err(Error::new(
                ErrorKind::InvalidOperand,
                alloc::format!("unsupported wide sub-instruction '{sub_mnem}'"),
            ));
        };
        let [idx] = parsed.as_slice() else {
            return Err(Error::new(
                ErrorKind::InvalidOperand,
                "wide instruction requires 1 local index operand",
            ));
        };
        let idx_val = wrap_u16_or_i16(*idx)?;
        return encode_via_backend("wide", &[i128::from(subop), idx_val]);
    }

    let parsed = expr::parse_operands(ops)?;
    match parsed.as_slice() {
        [subop, idx] => encode_via_backend("wide", &[wrap_u8(*subop)?, wrap_u16_or_i16(*idx)?]),
        [subop, idx, delta] => encode_via_backend(
            "wide",
            &[wrap_u8(*subop)?, wrap_u16_or_i16(*idx)?, wrap_i16(*delta)?],
        ),
        _ => Err(Error::new(
            ErrorKind::InvalidOperand,
            "wide expects 0, 2, or 3 operands",
        )),
    }
}

fn split_first_word(input: &str) -> (&str, &str) {
    let trimmed = input.trim_start();
    match trimmed.find(|c: char| c.is_ascii_whitespace() || c == ',') {
        Some(idx) => {
            let head = trimmed.get(..idx).unwrap_or(trimmed);
            let tail = trimmed.get(idx..).unwrap_or("").trim_start();
            let tail = tail.strip_prefix(',').map_or(tail, str::trim_start);
            (head, tail)
        }
        None => (trimmed, ""),
    }
}

fn wide_format1_subop(mnem: &str) -> Option<u8> {
    if mnem.eq_ignore_ascii_case("iload") {
        Some(0x15)
    } else if mnem.eq_ignore_ascii_case("lload") {
        Some(0x16)
    } else if mnem.eq_ignore_ascii_case("fload") {
        Some(0x17)
    } else if mnem.eq_ignore_ascii_case("dload") {
        Some(0x18)
    } else if mnem.eq_ignore_ascii_case("aload") {
        Some(0x19)
    } else if mnem.eq_ignore_ascii_case("istore") {
        Some(0x36)
    } else if mnem.eq_ignore_ascii_case("lstore") {
        Some(0x37)
    } else if mnem.eq_ignore_ascii_case("fstore") {
        Some(0x38)
    } else if mnem.eq_ignore_ascii_case("dstore") {
        Some(0x39)
    } else if mnem.eq_ignore_ascii_case("astore") {
        Some(0x3a)
    } else if mnem.eq_ignore_ascii_case("ret") {
        Some(0xa9)
    } else {
        None
    }
}

fn normalize_gas_operands(mnem: &str, values: &[i128]) -> Result<Vec<i128>> {
    if mnem.eq_ignore_ascii_case("bipush") {
        let [v] = values else {
            return Err(Error::new(
                ErrorKind::InvalidOperand,
                "bipush requires 1 operand",
            ));
        };
        return Ok(vec![wrap_i8(*v)?]);
    }
    if mnem.eq_ignore_ascii_case("sipush") || is_branch16_mnemonic(mnem) {
        if values.is_empty() && is_optional_zero_pad_branch16(mnem) {
            return Ok(Vec::new());
        }
        let [v] = values else {
            return Err(Error::new(
                ErrorKind::InvalidOperand,
                "instruction requires 1 operand",
            ));
        };
        return Ok(vec![wrap_i16(*v)?]);
    }
    if mnem.eq_ignore_ascii_case("goto_w") || mnem.eq_ignore_ascii_case("jsr_w") {
        let [v] = values else {
            return Err(Error::new(
                ErrorKind::InvalidOperand,
                "wide branch requires 1 operand",
            ));
        };
        return Ok(vec![wrap_i32(*v)?]);
    }
    if mnem.eq_ignore_ascii_case("ipush") {
        let [v] = values else {
            return Err(Error::new(
                ErrorKind::InvalidOperand,
                "ipush requires 1 operand",
            ));
        };
        if *v < i128::from(i32::MIN) || *v > i128::from(u32::MAX) {
            return Err(Error::new(
                ErrorKind::ValueOutOfRange,
                "ipush immediate out of 32-bit range",
            ));
        }
        return Ok(vec![*v]);
    }
    if mnem.eq_ignore_ascii_case("iinc") || is_indexed_mem_mnemonic(mnem) {
        let [idx, off] = values else {
            return Err(Error::new(
                ErrorKind::InvalidOperand,
                "instruction requires 2 operands",
            ));
        };
        return Ok(vec![wrap_u8(*idx)?, wrap_i8(*off)?]);
    }
    if mnem.eq_ignore_ascii_case("invokeinterface") {
        return match values {
            [idx, count] => Ok(vec![wrap_u16(*idx)?, wrap_u8(*count)?]),
            [idx, count, pad] => Ok(vec![wrap_u16(*idx)?, wrap_u8(*count)?, wrap_u8(*pad)?]),
            _ => Err(Error::new(
                ErrorKind::InvalidOperand,
                "invokeinterface requires 2 operands",
            )),
        };
    }
    Ok(values.to_vec())
}

fn is_branch16_mnemonic(mnem: &str) -> bool {
    [
        "ifeq",
        "ifne",
        "iflt",
        "ifge",
        "ifgt",
        "ifle",
        "if_icmpeq",
        "if_icmpne",
        "if_icmplt",
        "if_icmpge",
        "if_icmpgt",
        "if_icmple",
        "if_acmpeq",
        "if_acmpne",
        "goto",
        "jsr",
        "ifnull",
        "ifnonnull",
    ]
    .iter()
    .any(|candidate| mnem.eq_ignore_ascii_case(candidate))
}

fn is_optional_zero_pad_branch16(mnem: &str) -> bool {
    mnem.eq_ignore_ascii_case("ifnull") || mnem.eq_ignore_ascii_case("ifnonnull")
}

fn is_indexed_mem_mnemonic(mnem: &str) -> bool {
    [
        "load_word_index",
        "load_short_index",
        "load_char_index",
        "load_byte_index",
        "load_ubyte_index",
        "store_word_index",
        "na_store_word_index",
        "store_short_index",
        "store_byte_index",
    ]
    .iter()
    .any(|candidate| mnem.eq_ignore_ascii_case(candidate))
}

fn wrap_u8(val: i128) -> Result<i128> {
    if (0..=255).contains(&val) {
        Ok(val)
    } else {
        Err(Error::new(
            ErrorKind::ValueOutOfRange,
            "unsigned 8-bit immediate out of range",
        ))
    }
}

fn wrap_i8(val: i128) -> Result<i128> {
    if let Ok(signed) = i8::try_from(val) {
        Ok(i128::from(signed))
    } else if let Ok(byte) = u8::try_from(val) {
        Ok(i128::from(byte.cast_signed()))
    } else {
        Err(Error::new(
            ErrorKind::ValueOutOfRange,
            "8-bit immediate out of range",
        ))
    }
}

fn wrap_u16(val: i128) -> Result<i128> {
    if (0..=65535).contains(&val) {
        Ok(val)
    } else {
        Err(Error::new(
            ErrorKind::ValueOutOfRange,
            "unsigned 16-bit immediate out of range",
        ))
    }
}

fn wrap_u16_or_i16(val: i128) -> Result<i128> {
    if let Ok(word) = u16::try_from(val) {
        Ok(i128::from(word))
    } else if let Ok(signed) = i16::try_from(val) {
        Ok(i128::from(signed.cast_unsigned()))
    } else {
        Err(Error::new(
            ErrorKind::ValueOutOfRange,
            "16-bit immediate out of range",
        ))
    }
}

fn wrap_i16(val: i128) -> Result<i128> {
    if let Ok(signed) = i16::try_from(val) {
        Ok(i128::from(signed))
    } else if let Ok(word) = u16::try_from(val) {
        Ok(i128::from(word.cast_signed()))
    } else {
        Err(Error::new(
            ErrorKind::ValueOutOfRange,
            "16-bit immediate out of range",
        ))
    }
}

fn wrap_i32(val: i128) -> Result<i128> {
    if let Ok(signed) = i32::try_from(val) {
        Ok(i128::from(signed))
    } else if let Ok(dword) = u32::try_from(val) {
        Ok(i128::from(dword.cast_signed()))
    } else {
        Err(Error::new(
            ErrorKind::ValueOutOfRange,
            "32-bit immediate out of range",
        ))
    }
}

fn encode_via_backend(mnemonic: &str, values: &[i128]) -> Result<Vec<u8>> {
    let mut module = AsmModule::from_target_spec(TargetSpec::pj());
    let sym = module.intern(mnemonic).map_err(map_backend_error)?;
    let mut insn = Instruction::new(0, sym);
    insn.operands = values
        .iter()
        .map(|&v| Operand::Immediate(Expr::Integer(v)))
        .collect();
    backend()
        .encode_instruction(&module, &insn)
        .map_err(map_backend_error)
}

fn map_backend_error(err: stratum_asm::Error) -> Error {
    match err {
        stratum_asm::Error::ValueOutOfRange(msg) => Error::new(ErrorKind::ValueOutOfRange, msg),
        stratum_asm::Error::Malformed(msg) | stratum_asm::Error::Unsupported(msg) => {
            Error::new(ErrorKind::InvalidOperand, msg)
        }
        other => Error::new(ErrorKind::Syntax, alloc::format!("{other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use core::error::Error as _;

    #[test]
    fn encodes_primary_and_extended_instructions() {
        assert_eq!(encode("nop", "").unwrap(), [0x00]);
        assert_eq!(encode("NOP", "").unwrap(), [0x00]);
        assert_eq!(encode("bipush", "-1").unwrap(), [0x10, 0xff]);
        assert_eq!(encode("bipush", "0xff").unwrap(), [0x10, 0xff]);
        assert_eq!(encode("sipush", "0x1234").unwrap(), [0x11, 0x12, 0x34]);
        assert_eq!(encode("iinc", "1+1, 2+3").unwrap(), [0x84, 0x02, 0x05]);
        assert_eq!(encode("iinc", "1+1 2+3").unwrap(), [0x84, 0x02, 0x05]);
        assert!(encode("iinc", "1 - 2").is_err());
        assert_eq!(encode("ifeq", "4").unwrap(), [0x99, 0x00, 0x04]);
        assert_eq!(
            encode("goto_w", "0x12345678").unwrap(),
            [0xc8, 0x12, 0x34, 0x56, 0x78]
        );
        assert_eq!(
            encode("jsr_w", "-4").unwrap(),
            [0xc9, 0xff, 0xff, 0xff, 0xfc]
        );
        assert_eq!(
            encode("invokeinterface", "0x1234, 5").unwrap(),
            [0xb9, 0x12, 0x34, 0x05, 0x00]
        );
        assert_eq!(
            encode("invokeinterface", "0x1234 5").unwrap(),
            [0xb9, 0x12, 0x34, 0x05, 0x00]
        );
        assert_eq!(encode("load_ubyte", "").unwrap(), [0xff, 0x00]);
        assert_eq!(encode("return0", "").unwrap(), [0xff, 0x0d]);
        assert_eq!(encode("iucmp", "").unwrap(), [0xff, 0x15]);
        assert_eq!(encode("return1", "").unwrap(), [0xff, 0x1d]);
        assert_eq!(encode("return2", "").unwrap(), [0xff, 0x2d]);
        assert_eq!(encode("get_current_class", "").unwrap(), [0xff, 0x37]);
        assert_eq!(encode("write_global3", "").unwrap(), [0xff, 0x7d]);
        assert_eq!(
            encode("multianewarray", "0,0").unwrap(),
            [0xc5, 0x00, 0x00, 0x00]
        );
    }

    #[test]
    fn encodes_zero_pad_quirks_and_wide_and_ipush() {
        assert_eq!(encode("ldc", "").unwrap(), [0x12, 0x00]);
        assert_eq!(encode("ldc_w", "").unwrap(), [0x13, 0x00, 0x00]);
        assert_eq!(encode("ldc2_w", "").unwrap(), [0x14, 0x00, 0x00]);
        assert_eq!(encode("new", "").unwrap(), [0xbb, 0x00, 0x00]);
        assert_eq!(encode("newarray", "").unwrap(), [0xbc, 0x00]);
        assert_eq!(encode("anewarray", "").unwrap(), [0xbd, 0x00, 0x00]);
        assert_eq!(encode("checkcast", "").unwrap(), [0xc0, 0x00, 0x00]);
        assert_eq!(encode("instanceof", "").unwrap(), [0xc1, 0x00, 0x00]);
        assert_eq!(
            encode("multianewarray", "").unwrap(),
            [0xc5, 0x00, 0x00, 0x00]
        );
        assert_eq!(encode("ifnull", "").unwrap(), [0xc6, 0x00, 0x00]);
        assert_eq!(encode("ifnonnull", "").unwrap(), [0xc7, 0x00, 0x00]);
        assert_eq!(encode("breakpoint", "").unwrap(), [0xca, 0x00, 0x00]);
        assert_eq!(encode("tableswitch", "").unwrap(), [0xaa]);
        assert_eq!(encode("lookupswitch", "").unwrap(), [0xab]);
        assert_eq!(encode("wide", "").unwrap(), [0xc4]);
        assert_eq!(
            encode("wide", "iload 0x0123").unwrap(),
            [0xc4, 0x15, 0x01, 0x23]
        );
        assert_eq!(
            encode("wide", "iinc 2, 300").unwrap(),
            [0xc4, 0x84, 0x00, 0x02, 0x01, 0x2c]
        );
        assert_eq!(
            encode("ipush", "0x12345678").unwrap(),
            [0x11, 0x56, 0x78, 0xed, 0x12, 0x34]
        );
    }

    #[test]
    fn errors_and_expressions() {
        assert_eq!(encode("bipush", "'A' + 1").unwrap(), [0x10, 0x42]);
        assert_eq!(encode("bipush", "0b1010").unwrap(), [0x10, 0x0a]);
        assert_eq!(encode("bipush", "010").unwrap(), [0x10, 0x08]);
        assert_eq!(encode("bipush", "~0").unwrap(), [0x10, 0xff]);
        assert_eq!(
            encode("sipush", "(1 << 8) | 2").unwrap(),
            [0x11, 0x01, 0x02]
        );

        let err = encode("impdep1", "").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnknownMnemonic);
        assert!(err.source().is_none());
        assert_ne!(err.to_string(), "");

        assert_eq!(
            encode("bipush", "256").unwrap_err().kind(),
            ErrorKind::ValueOutOfRange
        );
        assert_eq!(
            encode("nop", "1").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
    }

    #[test]
    fn encodes_all_wide_forms_and_errors() {
        let format1_cases = [
            ("iload", 0x15_u8),
            ("lload", 0x16),
            ("fload", 0x17),
            ("dload", 0x18),
            ("aload", 0x19),
            ("istore", 0x36),
            ("lstore", 0x37),
            ("fstore", 0x38),
            ("dstore", 0x39),
            ("astore", 0x3a),
            ("ret", 0xa9),
        ];
        for (sub, opcode) in format1_cases {
            let ops = alloc::format!("{sub} 0x0102");
            assert_eq!(encode("wide", &ops).unwrap(), [0xc4, opcode, 0x01, 0x02]);
        }

        assert_eq!(
            encode("wide", "iload, 0x0123").unwrap(),
            [0xc4, 0x15, 0x01, 0x23]
        );
        assert_eq!(
            encode("wide", "iload -1").unwrap(),
            [0xc4, 0x15, 0xff, 0xff]
        );
        assert_eq!(
            encode("wide", "iinc 2, 0xffff").unwrap(),
            [0xc4, 0x84, 0x00, 0x02, 0xff, 0xff]
        );
        assert_eq!(
            encode("wide", "0x15, 0x0123").unwrap(),
            [0xc4, 0x15, 0x01, 0x23]
        );
        assert_eq!(
            encode("wide", "0x84, 2, 300").unwrap(),
            [0xc4, 0x84, 0x00, 0x02, 0x01, 0x2c]
        );

        assert_eq!(
            encode("wide", "iinc 2").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            encode("wide", "nop 1").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            encode("wide", "iload").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            encode("wide", "0x15").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            encode("wide", "256, 1").unwrap_err().kind(),
            ErrorKind::ValueOutOfRange
        );
        assert_eq!(
            encode("wide", "iload 65536").unwrap_err().kind(),
            ErrorKind::ValueOutOfRange
        );
        assert_eq!(
            encode("wide", "iload -32769").unwrap_err().kind(),
            ErrorKind::ValueOutOfRange
        );
        assert_eq!(
            encode("wide", "iinc 2, 65536").unwrap_err().kind(),
            ErrorKind::ValueOutOfRange
        );
    }

    #[test]
    fn validates_mnemonics_and_immediate_ranges() {
        assert_eq!(
            encode("", "").unwrap_err().kind(),
            ErrorKind::UnknownMnemonic
        );
        assert_eq!(
            encode("   ", "").unwrap_err().kind(),
            ErrorKind::UnknownMnemonic
        );
        assert_eq!(
            encode("breakpoint", "0").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            encode("insn8", "0").unwrap_err().kind(),
            ErrorKind::UnknownMnemonic
        );

        assert_eq!(
            encode("bipush", "").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            encode("sipush", "").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(encode("sipush", "0xffff").unwrap(), [0x11, 0xff, 0xff]);
        assert_eq!(
            encode("sipush", "65536").unwrap_err().kind(),
            ErrorKind::ValueOutOfRange
        );
        assert_eq!(
            encode("ifeq", "1, 2").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            encode("goto_w", "").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            encode("goto_w", "0xfffffffc").unwrap(),
            [0xc8, 0xff, 0xff, 0xff, 0xfc]
        );
        assert_eq!(
            encode("goto_w", "0x100000000").unwrap_err().kind(),
            ErrorKind::ValueOutOfRange
        );
        assert_eq!(
            encode("goto_w", "-2147483649").unwrap_err().kind(),
            ErrorKind::ValueOutOfRange
        );

        assert_eq!(
            encode("ipush", "").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            encode("ipush", "-1").unwrap(),
            [0x11, 0xff, 0xff, 0xed, 0xff, 0xff]
        );
        assert_eq!(
            encode("ipush", "-2147483649").unwrap_err().kind(),
            ErrorKind::ValueOutOfRange
        );
        assert_eq!(
            encode("ipush", "4294967296").unwrap_err().kind(),
            ErrorKind::ValueOutOfRange
        );
    }

    #[test]
    fn validates_indexed_mem_invokeinterface_and_backend_errors() {
        assert_eq!(
            encode("load_word_index", "1, -2").unwrap(),
            [0xee, 0x01, 0xfe]
        );
        assert_eq!(
            encode("iinc", "256, 1").unwrap_err().kind(),
            ErrorKind::ValueOutOfRange
        );

        assert_eq!(
            encode("invokeinterface", "0x1234, 5, 0").unwrap(),
            [0xb9, 0x12, 0x34, 0x05, 0x00]
        );
        assert_eq!(
            encode("invokeinterface", "0x1234, 5, 1")
                .unwrap_err()
                .kind(),
            ErrorKind::ValueOutOfRange
        );
        assert_eq!(
            encode("invokeinterface", "0x1234").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            encode("invokeinterface", "65536, 5").unwrap_err().kind(),
            ErrorKind::ValueOutOfRange
        );
        assert_eq!(
            encode("tableswitch", "0, 1, 2").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );

        assert_eq!(
            map_backend_error(stratum_asm::Error::ValueOutOfRange("range")).kind(),
            ErrorKind::ValueOutOfRange
        );
        assert_eq!(
            map_backend_error(stratum_asm::Error::Malformed("bad")).kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            map_backend_error(stratum_asm::Error::Unsupported("op")).kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            map_backend_error(stratum_asm::Error::UnknownSymbol).kind(),
            ErrorKind::Syntax
        );
    }
}
