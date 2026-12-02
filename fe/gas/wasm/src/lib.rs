#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

#[doc(hidden)]
pub mod alloc_prelude {
    pub use alloc::string::{String, ToString};
    pub use alloc::vec::Vec;
}

mod reloc;

pub use reloc::{Encoded, RelocKind, RelocReq};

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use stratum_asm::{AsmModule, Expr, Instruction, Operand, TargetBackend};
use stratum_oir::TargetSpec;

const PADDED_LEB32: [u8; 5] = [0x80, 0x80, 0x80, 0x80, 0x00];
const PADDED_LEB64: [u8; 10] = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00];

/// A classification of a WebAssembly GAS adapter failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The mnemonic is not one of the covered instructions.
    UnknownMnemonic,
    /// An operand was syntactically malformed.
    InvalidOperand,
    /// The instruction was given the wrong number of operands.
    OperandCount,
    /// An immediate value did not fit its encodable field.
    ImmediateOutOfRange,
    /// The operand combination is outside the supported instruction forms.
    UnsupportedForm,
    /// The backend rejected the instruction for a non-parser reason.
    Backend,
}

impl ErrorKind {
    /// Returns a short, human-readable description of the error kind.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::UnknownMnemonic => "unknown or unsupported mnemonic",
            Self::InvalidOperand => "malformed operand",
            Self::OperandCount => "wrong number of operands",
            Self::ImmediateOutOfRange => "immediate out of range",
            Self::UnsupportedForm => "unsupported instruction form",
            Self::Backend => "backend encoding failed",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl core::error::Error for ErrorKind {}

/// A WebAssembly GAS adapter failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
}

impl Error {
    /// Creates an error of `kind`.
    #[must_use]
    pub const fn new(kind: ErrorKind) -> Self {
        Self { kind }
    }

    /// Returns the classification of this error.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.kind)
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.kind)
    }
}

impl From<stratum_asm::Error> for Error {
    fn from(error: stratum_asm::Error) -> Self {
        match error {
            stratum_asm::Error::Malformed(what) => {
                if what.contains("operand") {
                    Self::new(ErrorKind::OperandCount)
                } else {
                    Self::new(ErrorKind::InvalidOperand)
                }
            }
            stratum_asm::Error::ValueOutOfRange(_) => Self::new(ErrorKind::ImmediateOutOfRange),
            stratum_asm::Error::Unsupported(what) => {
                if what.contains("operand") {
                    Self::new(ErrorKind::UnsupportedForm)
                } else {
                    Self::new(ErrorKind::UnknownMnemonic)
                }
            }
            stratum_asm::Error::Arena(_)
            | stratum_asm::Error::Oir(_)
            | stratum_asm::Error::UnknownSection
            | stratum_asm::Error::UnknownItem
            | stratum_asm::Error::UnknownSymbol => Self::new(ErrorKind::Backend),
        }
    }
}

/// Convenience result alias for fallible WebAssembly GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single `wasm32` WebAssembly instruction into its binary bytecode.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand text is malformed, an immediate is
/// out of range, or the requested operand combination is unsupported.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    Ok(encode_with_relocs(mnemonic, operands)?.bytes)
}

/// Encodes a single `wasm64` (memory64) WebAssembly instruction into its binary bytecode.
///
/// # Errors
///
/// Returns an [`Error`] under the same conditions as [`encode`].
pub fn encode_wasm64(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    Ok(encode_with_relocs_wasm64(mnemonic, operands)?.bytes)
}

/// Encodes a single `wasm32` WebAssembly instruction together with any symbolic relocations.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand text is malformed, or an immediate
/// is out of range.
pub fn encode_with_relocs(mnemonic: &str, operands: &str) -> Result<Encoded> {
    encode_internal(TargetSpec::wasm32(), false, mnemonic, operands)
}

/// Encodes a single `wasm64` WebAssembly instruction together with any symbolic relocations.
///
/// # Errors
///
/// Returns an [`Error`] under the same conditions as [`encode_with_relocs`].
pub fn encode_with_relocs_wasm64(mnemonic: &str, operands: &str) -> Result<Encoded> {
    encode_internal(TargetSpec::wasm64(), true, mnemonic, operands)
}

fn encode_internal(
    spec: TargetSpec,
    memory64: bool,
    mnemonic: &str,
    operands: &str,
) -> Result<Encoded> {
    let gas_mnemonic = mnemonic.to_ascii_lowercase();
    let canonical =
        normalized_mnemonic(&gas_mnemonic).ok_or(Error::new(ErrorKind::UnknownMnemonic))?;
    let tokens = operand_tokens(operands);

    if let Some(encoded) = try_encode_exception_handling(&canonical, &tokens)? {
        return Ok(encoded);
    }
    if let Some(encoded) = try_encode_multi_memory(&canonical, &tokens)? {
        return Ok(encoded);
    }
    if let Some(encoded) = try_encode_symbolic(&canonical, &tokens, memory64)? {
        return Ok(encoded);
    }
    if is_memarg_mnemonic(&canonical) {
        return encode_memarg_instruction(spec, memory64, &canonical, &tokens);
    }

    let parsed = parse_operands(&canonical, &tokens)?;
    encode_via_backend(spec, &canonical, parsed).map(|bytes| Encoded {
        bytes,
        relocations: Vec::new(),
    })
}

fn encode_via_backend(spec: TargetSpec, mnemonic: &str, operands: Vec<Operand>) -> Result<Vec<u8>> {
    let mut module = AsmModule::from_target_spec(spec);
    let interned = module.intern(mnemonic)?;
    let mut instruction = Instruction::new(0, interned);
    instruction.operands = operands;
    Ok(stratum_asm_wasm::backend().encode_instruction(&module, &instruction)?)
}

fn normalized_mnemonic(mnemonic: &str) -> Option<String> {
    let mapped = match mnemonic {
        "get_local" => "local.get",
        "set_local" => "local.set",
        "tee_local" => "local.tee",
        "get_global" => "global.get",
        "set_global" => "global.set",
        "current_memory" => "memory.size",
        "grow_memory" => "memory.grow",
        "i32.wrap/i64" => "i32.wrap_i64",
        "i32.trunc_s/f32" => "i32.trunc_f32_s",
        "i32.trunc_u/f32" => "i32.trunc_f32_u",
        "i32.trunc_s/f64" => "i32.trunc_f64_s",
        "i32.trunc_u/f64" => "i32.trunc_f64_u",
        "i64.extend_s/i32" => "i64.extend_i32_s",
        "i64.extend_u/i32" => "i64.extend_i32_u",
        "i64.trunc_s/f32" => "i64.trunc_f32_s",
        "i64.trunc_u/f32" => "i64.trunc_f32_u",
        "i64.trunc_s/f64" => "i64.trunc_f64_s",
        "i64.trunc_u/f64" => "i64.trunc_f64_u",
        "f32.convert_s/i32" => "f32.convert_i32_s",
        "f32.convert_u/i32" => "f32.convert_i32_u",
        "f32.convert_s/i64" => "f32.convert_i64_s",
        "f32.convert_u/i64" => "f32.convert_i64_u",
        "f32.demote/f64" => "f32.demote_f64",
        "f64.convert_s/i32" => "f64.convert_i32_s",
        "f64.convert_u/i32" => "f64.convert_i32_u",
        "f64.convert_s/i64" => "f64.convert_i64_s",
        "f64.convert_u/i64" => "f64.convert_i64_u",
        "f64.promote/f32" => "f64.promote_f32",
        "i32.reinterpret/f32" => "i32.reinterpret_f32",
        "i64.reinterpret/f64" => "i64.reinterpret_f64",
        "f32.reinterpret/i32" => "f32.reinterpret_i32",
        "f64.reinterpret/i64" => "f64.reinterpret_i64",
        "i32.trunc_s:sat/f32" => "i32.trunc_sat_f32_s",
        "i32.trunc_u:sat/f32" => "i32.trunc_sat_f32_u",
        "i32.trunc_s:sat/f64" => "i32.trunc_sat_f64_s",
        "i32.trunc_u:sat/f64" => "i32.trunc_sat_f64_u",
        "i64.trunc_s:sat/f32" => "i64.trunc_sat_f32_s",
        "i64.trunc_u:sat/f32" => "i64.trunc_sat_f32_u",
        "i64.trunc_s:sat/f64" => "i64.trunc_sat_f64_s",
        "i64.trunc_u:sat/f64" => "i64.trunc_sat_f64_u",
        "signature" => return None,
        _ => mnemonic,
    };
    Some(mapped.to_string())
}

fn operand_tokens(operands: &str) -> Vec<&str> {
    operands
        .split(|ch: char| ch == ',' || ch.is_whitespace())
        .filter(|token| !token.is_empty())
        .collect()
}

fn try_encode_exception_handling(mnemonic: &str, tokens: &[&str]) -> Result<Option<Encoded>> {
    match mnemonic {
        "try" => {
            let (bytes, relocations) = encode_block_header(0x06, tokens)?;
            Ok(Some(Encoded { bytes, relocations }))
        }
        "catch" => Ok(Some(encode_single_u32_or_sym(
            &[0x07],
            tokens,
            RelocKind::TagIndexLeb,
        )?)),
        "throw" => Ok(Some(encode_single_u32_or_sym(
            &[0x08],
            tokens,
            RelocKind::TagIndexLeb,
        )?)),
        "rethrow" => Ok(Some(encode_single_u32_only(&[0x09], tokens)?)),
        "throw_ref" => {
            expect_count(tokens, 0)?;
            Ok(Some(Encoded {
                bytes: vec![0x0a],
                relocations: Vec::new(),
            }))
        }
        "delegate" => Ok(Some(encode_single_u32_only(&[0x18], tokens)?)),
        "catch_all" => {
            expect_count(tokens, 0)?;
            Ok(Some(Encoded {
                bytes: vec![0x19],
                relocations: Vec::new(),
            }))
        }
        "try_table" => Ok(Some(encode_try_table(tokens)?)),
        _ => Ok(None),
    }
}

fn encode_try_table(tokens: &[&str]) -> Result<Encoded> {
    let Some(&first) = tokens.first() else {
        return Ok(Encoded {
            bytes: vec![0x1f, 0x40, 0x00],
            relocations: Vec::new(),
        });
    };
    let mut bytes = vec![0x1f];
    let mut relocations = Vec::new();
    let mut idx = 0;
    if matches!(first, "catch" | "catch_ref" | "catch_all" | "catch_all_ref") {
        bytes.push(0x40);
    } else {
        let (bt_bytes, bt_reloc) = encode_block_type_token(first, bytes.len())?;
        bytes.extend_from_slice(&bt_bytes);
        if let Some(reloc) = bt_reloc {
            relocations.push(reloc);
        }
        idx = 1;
    }

    let mut clauses: Vec<(u8, Option<&str>, &str)> = Vec::new();
    while let Some(&kw) = tokens.get(idx) {
        match kw {
            "catch" | "catch_ref" => {
                let kind_byte = u8::from(kw != "catch");
                let tag = tokens
                    .get(idx + 1)
                    .copied()
                    .ok_or_else(|| Error::new(ErrorKind::OperandCount))?;
                let label = tokens
                    .get(idx + 2)
                    .copied()
                    .ok_or_else(|| Error::new(ErrorKind::OperandCount))?;
                clauses.push((kind_byte, Some(tag), label));
                idx += 3;
            }
            "catch_all" | "catch_all_ref" => {
                let kind_byte = if kw == "catch_all" { 0x02 } else { 0x03 };
                let label = tokens
                    .get(idx + 1)
                    .copied()
                    .ok_or_else(|| Error::new(ErrorKind::OperandCount))?;
                clauses.push((kind_byte, None, label));
                idx += 2;
            }
            _ => return Err(Error::new(ErrorKind::InvalidOperand)),
        }
    }

    push_uleb128(&mut bytes, clauses.len() as u64);

    for (kind_byte, tag_opt, label_tok) in clauses {
        bytes.push(kind_byte);
        if let Some(tag_tok) = tag_opt {
            append_u32_or_sym(
                &mut bytes,
                &mut relocations,
                tag_tok,
                RelocKind::TagIndexLeb,
            )?;
        }
        let label = parse_u32(label_tok)?;
        push_uleb128(&mut bytes, u64::from(label));
    }

    Ok(Encoded { bytes, relocations })
}

fn try_encode_multi_memory(mnemonic: &str, tokens: &[&str]) -> Result<Option<Encoded>> {
    match mnemonic {
        "memory.size" | "memory.grow" => {
            if tokens.len() > 1 {
                return Err(Error::new(ErrorKind::OperandCount));
            }
            let mem = match tokens.first() {
                Some(&tok) => parse_u32(tok)?,
                None => 0,
            };
            if mem == 0 {
                return Ok(None);
            }
            let opcode = if mnemonic == "memory.size" {
                0x3f
            } else {
                0x40
            };
            let mut bytes = vec![opcode];
            push_uleb128(&mut bytes, u64::from(mem));
            Ok(Some(Encoded {
                bytes,
                relocations: Vec::new(),
            }))
        }
        "memory.fill" => {
            if tokens.len() > 1 {
                return Err(Error::new(ErrorKind::OperandCount));
            }
            let mem = match tokens.first() {
                Some(&tok) => parse_u32(tok)?,
                None => 0,
            };
            if mem == 0 {
                return Ok(None);
            }
            let mut bytes = vec![0xfc, 0x0b];
            push_uleb128(&mut bytes, u64::from(mem));
            Ok(Some(Encoded {
                bytes,
                relocations: Vec::new(),
            }))
        }
        "memory.init" => {
            if let [data_tok, mem_tok] = tokens {
                let data = parse_u32(data_tok)?;
                let mem = parse_u32(mem_tok)?;
                if mem != 0 {
                    let mut bytes = vec![0xfc, 0x08];
                    push_uleb128(&mut bytes, u64::from(data));
                    push_uleb128(&mut bytes, u64::from(mem));
                    return Ok(Some(Encoded {
                        bytes,
                        relocations: Vec::new(),
                    }));
                }
            }
            Ok(None)
        }
        "memory.copy" => {
            if let [dst_tok, src_tok] = tokens {
                let dst = parse_u32(dst_tok)?;
                let src = parse_u32(src_tok)?;
                if dst != 0 || src != 0 {
                    let mut bytes = vec![0xfc, 0x0a];
                    push_uleb128(&mut bytes, u64::from(dst));
                    push_uleb128(&mut bytes, u64::from(src));
                    return Ok(Some(Encoded {
                        bytes,
                        relocations: Vec::new(),
                    }));
                }
            }
            Ok(None)
        }
        _ => Ok(None),
    }
}

fn try_encode_symbolic(mnemonic: &str, tokens: &[&str], memory64: bool) -> Result<Option<Encoded>> {
    match mnemonic {
        "block" | "loop" | "if" => try_encode_symbolic_block(mnemonic, tokens),
        "call" | "return_call" | "ref.func" => try_encode_symbolic_single(
            match mnemonic {
                "call" => &[0x10],
                "return_call" => &[0x12],
                _ => &[0xd2],
            },
            tokens,
            RelocKind::FunctionIndexLeb,
        ),
        "call_ref" | "return_call_ref" => try_encode_symbolic_single(
            if mnemonic == "call_ref" {
                &[0x14]
            } else {
                &[0x15]
            },
            tokens,
            RelocKind::TypeIndexLeb,
        ),
        "call_indirect" | "return_call_indirect" => {
            try_encode_symbolic_call_indirect(mnemonic, tokens)
        }
        "global.get" | "global.set" => try_encode_symbolic_single(
            if mnemonic == "global.get" {
                &[0x23]
            } else {
                &[0x24]
            },
            tokens,
            RelocKind::GlobalIndexLeb,
        ),
        "table.get" | "table.set" | "table.grow" | "table.size" | "table.fill" => {
            let prefix: &[u8] = match mnemonic {
                "table.get" => &[0x25],
                "table.set" => &[0x26],
                "table.grow" => &[0xfc, 0x0f],
                "table.size" => &[0xfc, 0x10],
                _ => &[0xfc, 0x11],
            };
            try_encode_symbolic_single(prefix, tokens, RelocKind::TableNumberLeb)
        }
        "i32.const" => try_encode_symbolic_i32_const(tokens),
        "i64.const" => try_encode_symbolic_i64_const(tokens, memory64),
        _ => Ok(None),
    }
}

fn try_encode_symbolic_block(mnemonic: &str, tokens: &[&str]) -> Result<Option<Encoded>> {
    let [tok] = tokens else {
        return Ok(None);
    };
    let is_eh_ref = *tok == "exnref";
    if !is_eh_ref
        && (is_named_block_type(tok)
            || parse_integer(tok).is_ok()
            || parse_symbol_expr(tok).is_none())
    {
        return Ok(None);
    }
    let opcode = match mnemonic {
        "block" => 0x02,
        "loop" => 0x03,
        _ => 0x04,
    };
    let (bytes, relocations) = encode_block_header(opcode, tokens)?;
    Ok(Some(Encoded { bytes, relocations }))
}

fn try_encode_symbolic_single(
    prefix: &[u8],
    tokens: &[&str],
    kind: RelocKind,
) -> Result<Option<Encoded>> {
    let [tok] = tokens else {
        return Ok(None);
    };
    if parse_integer(tok).is_ok() || parse_symbol_expr(tok).is_none() {
        return Ok(None);
    }
    Ok(Some(encode_single_u32_or_sym(prefix, tokens, kind)?))
}

fn try_encode_symbolic_call_indirect(mnemonic: &str, tokens: &[&str]) -> Result<Option<Encoded>> {
    let (type_tok, table_tok) = match tokens {
        [type_tok] => (*type_tok, None),
        [type_tok, table_tok] => (*type_tok, Some(*table_tok)),
        _ => return Ok(None),
    };
    let is_sym = |t: &str| parse_integer(t).is_err() && parse_symbol_expr(t).is_some();
    if !is_sym(type_tok) && !table_tok.is_some_and(is_sym) {
        return Ok(None);
    }
    let opcode = if mnemonic == "call_indirect" {
        0x11
    } else {
        0x13
    };
    let mut bytes = vec![opcode];
    let mut relocations = Vec::new();
    append_u32_or_sym(
        &mut bytes,
        &mut relocations,
        type_tok,
        RelocKind::TypeIndexLeb,
    )?;
    match table_tok {
        Some(tok) => {
            append_u32_or_sym(&mut bytes, &mut relocations, tok, RelocKind::TableNumberLeb)?;
        }
        None => bytes.push(0x00),
    }
    Ok(Some(Encoded { bytes, relocations }))
}

fn try_encode_symbolic_i32_const(tokens: &[&str]) -> Result<Option<Encoded>> {
    let [tok] = tokens else {
        return Ok(None);
    };
    if parse_integer(tok).is_ok() {
        return Ok(None);
    }
    Ok(Some(encode_i32_const_symbolic(tok)?))
}

fn try_encode_symbolic_i64_const(tokens: &[&str], memory64: bool) -> Result<Option<Encoded>> {
    let [tok] = tokens else {
        return Ok(None);
    };
    if parse_integer(tok).is_ok() {
        return Ok(None);
    }
    let (symbol, addend, modifier) =
        parse_symbol_with_modifier(tok).ok_or_else(|| Error::new(ErrorKind::InvalidOperand))?;
    let kind = match modifier {
        None | Some("MEMORY_ADDR_SLEB64") => RelocKind::MemoryAddrSleb64,
        Some("MEMORY_ADDR_SLEB") if !memory64 => RelocKind::MemoryAddrSleb,
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    let mut bytes = vec![0x42];
    let offset = bytes.len();
    if kind == RelocKind::MemoryAddrSleb {
        bytes.extend_from_slice(&PADDED_LEB32);
    } else {
        bytes.extend_from_slice(&PADDED_LEB64);
    }
    Ok(Some(Encoded {
        bytes,
        relocations: vec![RelocReq {
            offset,
            kind,
            symbol,
            addend,
        }],
    }))
}

fn encode_i32_const_symbolic(token: &str) -> Result<Encoded> {
    let (symbol, addend, modifier) =
        parse_symbol_with_modifier(token).ok_or_else(|| Error::new(ErrorKind::InvalidOperand))?;
    let (kind, fixed_i32) = match modifier {
        None | Some("MEMORY_ADDR_SLEB") => (RelocKind::MemoryAddrSleb, false),
        Some("TBREL" | "TABLE_INDEX_SLEB") => (RelocKind::TableIndexSleb, false),
        Some("TABLE_INDEX_I32") => (RelocKind::TableIndexI32, true),
        Some("MEMORY_ADDR_I32") => (RelocKind::MemoryAddrI32, true),
        Some("FUNCTION_OFFSET_I32") => (RelocKind::FunctionOffsetI32, true),
        Some("SECTION_OFFSET_I32") => (RelocKind::SectionOffsetI32, true),
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    let mut bytes = vec![0x41];
    let offset = bytes.len();
    if fixed_i32 {
        bytes.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    } else {
        bytes.extend_from_slice(&PADDED_LEB32);
    }
    Ok(Encoded {
        bytes,
        relocations: vec![RelocReq {
            offset,
            kind,
            symbol,
            addend,
        }],
    })
}

fn encode_block_header(opcode: u8, tokens: &[&str]) -> Result<(Vec<u8>, Vec<RelocReq>)> {
    if tokens.is_empty() {
        return Ok((vec![opcode, 0x40], Vec::new()));
    }
    let [token] = tokens else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let (bt_bytes, reloc) = encode_block_type_token(token, 1)?;
    let mut bytes = Vec::with_capacity(1 + bt_bytes.len());
    bytes.push(opcode);
    bytes.extend_from_slice(&bt_bytes);
    let relocations = reloc.into_iter().collect();
    Ok((bytes, relocations))
}

fn encode_block_type_token(token: &str, offset: usize) -> Result<(Vec<u8>, Option<RelocReq>)> {
    if let Some(value) = named_block_type_value(token) {
        let mut bytes = Vec::new();
        push_sleb128(&mut bytes, value);
        return Ok((bytes, None));
    }
    if let Ok(index) = parse_integer(token) {
        let index_u32 =
            u32::try_from(index).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?;
        let mut bytes = Vec::new();
        push_sleb128(&mut bytes, i64::from(index_u32));
        return Ok((bytes, None));
    }
    if let Some((symbol, addend)) = parse_symbol_expr(token) {
        return Ok((
            PADDED_LEB32.to_vec(),
            Some(RelocReq {
                offset,
                kind: RelocKind::TypeIndexLeb,
                symbol,
                addend,
            }),
        ));
    }
    Err(Error::new(ErrorKind::InvalidOperand))
}

fn encode_single_u32_only(prefix: &[u8], tokens: &[&str]) -> Result<Encoded> {
    let [token] = tokens else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let value = parse_u32(token)?;
    let mut bytes = prefix.to_vec();
    push_uleb128(&mut bytes, u64::from(value));
    Ok(Encoded {
        bytes,
        relocations: Vec::new(),
    })
}

fn encode_single_u32_or_sym(prefix: &[u8], tokens: &[&str], kind: RelocKind) -> Result<Encoded> {
    let [token] = tokens else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let mut bytes = prefix.to_vec();
    let mut relocations = Vec::new();
    append_u32_or_sym(&mut bytes, &mut relocations, token, kind)?;
    Ok(Encoded { bytes, relocations })
}

fn append_u32_or_sym(
    bytes: &mut Vec<u8>,
    relocations: &mut Vec<RelocReq>,
    token: &str,
    kind: RelocKind,
) -> Result<()> {
    if let Ok(value) = parse_integer(token) {
        let index = u32::try_from(value).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?;
        push_uleb128(bytes, u64::from(index));
        return Ok(());
    }
    let (symbol, addend) =
        parse_symbol_expr(token).ok_or_else(|| Error::new(ErrorKind::InvalidOperand))?;
    let offset = bytes.len();
    bytes.extend_from_slice(&PADDED_LEB32);
    relocations.push(RelocReq {
        offset,
        kind,
        symbol,
        addend,
    });
    Ok(())
}

fn parse_operands(mnemonic: &str, tokens: &[&str]) -> Result<Vec<Operand>> {
    if matches!(mnemonic, "block" | "loop" | "if") {
        return parse_block_type_operands(tokens);
    }
    if mnemonic == "br_table" {
        return parse_br_table_operands(tokens);
    }
    if mnemonic == "select" {
        return parse_select_operands(tokens);
    }
    if mnemonic == "ref.null" {
        return parse_heap_type_operands(tokens);
    }
    if mnemonic == "f32.const" {
        return parse_f32_operand(tokens);
    }
    if mnemonic == "f64.const" {
        return parse_f64_operand(tokens);
    }
    if mnemonic == "v128.const" {
        return parse_v128_const_operands(tokens);
    }
    tokens
        .iter()
        .map(|token| Ok(Operand::Immediate(Expr::Integer(parse_integer(token)?))))
        .collect()
}

fn parse_block_type_operands(tokens: &[&str]) -> Result<Vec<Operand>> {
    let [token] = tokens else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    if let Some(value) = named_block_type_value(token) {
        return Ok(vec![Operand::Immediate(Expr::Integer(i128::from(value)))]);
    }
    if let Ok(value) = parse_integer(token) {
        let index = u32::try_from(value).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?;
        return Ok(vec![Operand::Immediate(Expr::Integer(i128::from(index)))]);
    }
    Err(Error::new(ErrorKind::InvalidOperand))
}

fn is_named_block_type(token: &str) -> bool {
    named_block_type_value(token).is_some()
}

fn named_block_type_value(token: &str) -> Option<i64> {
    match token {
        "[]" | "void" => Some(-0x40),
        "[i]" | "i32" => Some(-1),
        "[l]" | "i64" => Some(-2),
        "[f]" | "f32" => Some(-3),
        "[d]" | "f64" => Some(-4),
        "[v]" | "v128" => Some(-5),
        "funcref" => Some(-0x10),
        "externref" => Some(-0x11),
        "exnref" => Some(-0x17),
        _ => None,
    }
}

fn parse_br_table_operands(tokens: &[&str]) -> Result<Vec<Operand>> {
    if tokens.is_empty() {
        return Err(Error::new(ErrorKind::OperandCount));
    }
    let mut out = Vec::with_capacity(tokens.len());
    for raw in tokens {
        let cleaned = raw.trim_matches(|ch| ch == '{' || ch == '}');
        if cleaned.is_empty() {
            continue;
        }
        let value = parse_integer(cleaned)?;
        out.push(Operand::Immediate(Expr::Integer(value)));
    }
    if out.is_empty() {
        return Err(Error::new(ErrorKind::OperandCount));
    }
    Ok(out)
}

fn parse_select_operands(tokens: &[&str]) -> Result<Vec<Operand>> {
    if tokens.is_empty() {
        return Ok(Vec::new());
    }
    let [token] = tokens else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let code: i128 = match *token {
        "i32" => 0x7f,
        "i64" => 0x7e,
        "f32" => 0x7d,
        "f64" => 0x7c,
        "v128" => 0x7b,
        "funcref" => 0x70,
        "externref" => 0x6f,
        _ => parse_integer(token)?,
    };
    Ok(vec![Operand::Immediate(Expr::Integer(code))])
}

fn parse_heap_type_operands(tokens: &[&str]) -> Result<Vec<Operand>> {
    let [token] = tokens else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let value: i128 = match *token {
        "func" | "funcref" => -0x10,
        "extern" | "externref" => -0x11,
        "nofunc" => -0x0d,
        "noextern" => -0x0e,
        _ => parse_integer(token)?,
    };
    Ok(vec![Operand::Immediate(Expr::Integer(value))])
}

fn parse_v128_const_operands(tokens: &[&str]) -> Result<Vec<Operand>> {
    let Some(&first) = tokens.first() else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rest = tokens.get(1..).unwrap_or(&[]);
    let bytes: Vec<u8> = match first {
        "i8x16" => {
            expect_count(rest, 16)?;
            let mut out = Vec::with_capacity(16);
            for tok in rest {
                out.push(parse_lane_u8(tok)?);
            }
            out
        }
        "i16x8" => {
            expect_count(rest, 8)?;
            let mut out = Vec::with_capacity(16);
            for tok in rest {
                out.extend_from_slice(&parse_lane_u16(tok)?.to_le_bytes());
            }
            out
        }
        "i32x4" => {
            expect_count(rest, 4)?;
            let mut out = Vec::with_capacity(16);
            for tok in rest {
                out.extend_from_slice(&parse_lane_u32(tok)?.to_le_bytes());
            }
            out
        }
        "i64x2" => {
            expect_count(rest, 2)?;
            let mut out = Vec::with_capacity(16);
            for tok in rest {
                out.extend_from_slice(&parse_lane_u64(tok)?.to_le_bytes());
            }
            out
        }
        "f32x4" => {
            expect_count(rest, 4)?;
            let mut out = Vec::with_capacity(16);
            for tok in rest {
                out.extend_from_slice(&parse_float32_bits(tok)?.to_le_bytes());
            }
            out
        }
        "f64x2" => {
            expect_count(rest, 2)?;
            let mut out = Vec::with_capacity(16);
            for tok in rest {
                out.extend_from_slice(&parse_float64_bits(tok)?.to_le_bytes());
            }
            out
        }
        _ => {
            expect_count(tokens, 16)?;
            let mut out = Vec::with_capacity(16);
            for tok in tokens {
                out.push(parse_lane_u8(tok)?);
            }
            out
        }
    };
    Ok(bytes
        .into_iter()
        .map(|byte| Operand::Immediate(Expr::Integer(i128::from(byte))))
        .collect())
}

fn parse_lane_u8(token: &str) -> Result<u8> {
    let val = parse_integer(token)?;
    if (-128..=255).contains(&val) {
        Ok(u8::try_from(val & 0xff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn parse_lane_u16(token: &str) -> Result<u16> {
    let val = parse_integer(token)?;
    if (-32_768..=65_535).contains(&val) {
        Ok(u16::try_from(val & 0xffff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn parse_lane_u32(token: &str) -> Result<u32> {
    let val = parse_integer(token)?;
    if (i128::from(i32::MIN)..=i128::from(u32::MAX)).contains(&val) {
        Ok(u32::try_from(val & 0xffff_ffff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn parse_lane_u64(token: &str) -> Result<u64> {
    let val = parse_integer(token)?;
    if (i128::from(i64::MIN)..=i128::from(u64::MAX)).contains(&val) {
        Ok(u64::try_from(val & 0xffff_ffff_ffff_ffff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn is_memarg_mnemonic(mnemonic: &str) -> bool {
    mnemonic.contains(".load")
        || mnemonic.contains(".store")
        || mnemonic.contains(".atomic.rmw")
        || matches!(
            mnemonic,
            "memory.atomic.notify" | "memory.atomic.wait32" | "memory.atomic.wait64"
        )
}

fn is_memlane_mnemonic(mnemonic: &str) -> bool {
    mnemonic.ends_with("_lane")
        && (mnemonic.starts_with("v128.load") || mnemonic.starts_with("v128.store"))
}

struct ParsedMemArg {
    align: u32,
    memory: u32,
    offset: OffsetArg,
}

enum OffsetArg {
    Constant(u64),
    Symbol(String, i64),
}

fn encode_memarg_instruction(
    spec: TargetSpec,
    memory64: bool,
    mnemonic: &str,
    tokens: &[&str],
) -> Result<Encoded> {
    let is_lane = is_memlane_mnemonic(mnemonic);
    let (mem_tokens, lane_value) = if is_lane {
        let Some((&lane_tok, rest)) = tokens.split_last() else {
            return Err(Error::new(ErrorKind::OperandCount));
        };
        let lane = parse_u32(lane_tok)?;
        (rest, Some(lane))
    } else {
        (tokens, None)
    };

    let memarg = parse_memarg(mnemonic, mem_tokens, memory64)?;
    if memarg.memory == 0
        && let OffsetArg::Constant(offset) = memarg.offset
    {
        let mut ops = vec![
            Operand::Immediate(Expr::Integer(i128::from(memarg.align))),
            Operand::Immediate(Expr::Integer(i128::from(offset))),
        ];
        if let Some(lane) = lane_value {
            ops.push(Operand::Immediate(Expr::Integer(i128::from(lane))));
        }
        return encode_via_backend(spec, mnemonic, ops).map(|bytes| Encoded {
            bytes,
            relocations: Vec::new(),
        });
    }

    // Validate opcode, alignment, and lane via backend with offset=0, then rewrite memarg.
    let mut probe_ops = vec![
        Operand::Immediate(Expr::Integer(i128::from(memarg.align))),
        Operand::Immediate(Expr::Integer(0)),
    ];
    if let Some(lane) = lane_value {
        probe_ops.push(Operand::Immediate(Expr::Integer(i128::from(lane))));
    }
    let probe_bytes = encode_via_backend(spec, mnemonic, probe_ops)?;
    let suffix_len = if is_lane { 3 } else { 2 };
    let opcode_len = probe_bytes
        .len()
        .checked_sub(suffix_len)
        .ok_or(Error::new(ErrorKind::Backend))?;
    let opcode_prefix = probe_bytes
        .get(..opcode_len)
        .ok_or(Error::new(ErrorKind::Backend))?;

    let mut bytes = opcode_prefix.to_vec();
    let mut relocations = Vec::new();
    if memarg.memory != 0 {
        push_uleb128(&mut bytes, u64::from(memarg.align | 0x40));
        push_uleb128(&mut bytes, u64::from(memarg.memory));
    } else {
        push_uleb128(&mut bytes, u64::from(memarg.align));
    }
    match memarg.offset {
        OffsetArg::Constant(offset) => push_uleb128(&mut bytes, offset),
        OffsetArg::Symbol(symbol, addend) => {
            let reloc_offset = bytes.len();
            let kind = if memory64 {
                bytes.extend_from_slice(&PADDED_LEB64);
                RelocKind::MemoryAddrLeb64
            } else {
                bytes.extend_from_slice(&PADDED_LEB32);
                RelocKind::MemoryAddrLeb
            };
            relocations.push(RelocReq {
                offset: reloc_offset,
                kind,
                symbol,
                addend,
            });
        }
    }
    if let Some(lane) = lane_value {
        bytes.push(u8::try_from(lane).unwrap_or(0));
    }

    Ok(Encoded { bytes, relocations })
}

fn parse_memarg(mnemonic: &str, tokens: &[&str], memory64: bool) -> Result<ParsedMemArg> {
    let default_align =
        natural_alignment(mnemonic).ok_or_else(|| Error::new(ErrorKind::UnknownMnemonic))?;

    let Some((&first, rest)) = tokens.split_first() else {
        return Ok(ParsedMemArg {
            align: default_align,
            memory: 0,
            offset: OffsetArg::Constant(0),
        });
    };

    // Legacy GAS syntax: `a=<p2align> <offset>` (or `a=<p2align> mem=<m> <offset>`).
    if let Some(align_str) = first.strip_prefix("a=") {
        let align = parse_u32(align_str)?;
        return match rest {
            [offset_tok] => Ok(ParsedMemArg {
                align,
                memory: 0,
                offset: parse_offset_arg(offset_tok, memory64)?,
            }),
            [mem_tok, offset_tok] => {
                let mem_str = mem_tok
                    .strip_prefix("mem=")
                    .or_else(|| mem_tok.strip_prefix("memory="))
                    .ok_or_else(|| Error::new(ErrorKind::InvalidOperand))?;
                Ok(ParsedMemArg {
                    align,
                    memory: parse_u32(mem_str)?,
                    offset: parse_offset_arg(offset_tok, memory64)?,
                })
            }
            _ => Err(Error::new(ErrorKind::OperandCount)),
        };
    }

    // WAT / LLVM key=value syntax: `[offset=<off>] [align=<bytes>|p2align=<p2>] [mem=<m>]`.
    let mut align = default_align;
    let mut memory = 0_u32;
    let mut offset = OffsetArg::Constant(0);

    for &tok in tokens {
        if let Some(off_str) = tok.strip_prefix("offset=") {
            offset = parse_offset_arg(off_str, memory64)?;
        } else if let Some(al_str) = tok.strip_prefix("align=") {
            let bytes = parse_u32(al_str)?;
            if bytes == 0 || !bytes.is_power_of_two() {
                return Err(Error::new(ErrorKind::ImmediateOutOfRange));
            }
            align = bytes.trailing_zeros();
        } else if let Some(p2_str) = tok.strip_prefix("p2align=") {
            align = parse_u32(p2_str)?;
        } else if let Some(mem_str) = tok
            .strip_prefix("mem=")
            .or_else(|| tok.strip_prefix("memory="))
        {
            memory = parse_u32(mem_str)?;
        } else {
            return Err(Error::new(ErrorKind::InvalidOperand));
        }
    }

    Ok(ParsedMemArg {
        align,
        memory,
        offset,
    })
}

fn parse_offset_arg(token: &str, memory64: bool) -> Result<OffsetArg> {
    if let Ok(value) = parse_integer(token) {
        if memory64 {
            let offset =
                u64::try_from(value).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?;
            return Ok(OffsetArg::Constant(offset));
        }
        let offset =
            u32::try_from(value).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?;
        return Ok(OffsetArg::Constant(u64::from(offset)));
    }
    let (symbol, addend) =
        parse_symbol_expr(token).ok_or_else(|| Error::new(ErrorKind::InvalidOperand))?;
    Ok(OffsetArg::Symbol(symbol, addend))
}

fn natural_alignment(mnemonic: &str) -> Option<u32> {
    if mnemonic == "memory.atomic.notify" || mnemonic == "memory.atomic.wait32" {
        return Some(2);
    }
    if mnemonic == "memory.atomic.wait64" {
        return Some(3);
    }
    if mnemonic.contains("atomic") {
        if mnemonic.contains("load8") || mnemonic.contains("store8") || mnemonic.contains("rmw8.") {
            return Some(0);
        }
        if mnemonic.contains("load16")
            || mnemonic.contains("store16")
            || mnemonic.contains("rmw16.")
        {
            return Some(1);
        }
        if mnemonic.contains("load32")
            || mnemonic.contains("store32")
            || mnemonic.contains("rmw32.")
            || mnemonic.starts_with("i32.")
        {
            return Some(2);
        }
        if mnemonic.starts_with("i64.") {
            return Some(3);
        }
    }
    match mnemonic {
        "i32.load" | "f32.load" | "i32.store" | "f32.store" | "i64.load32_s" | "i64.load32_u"
        | "i64.store32" | "v128.load32_zero" | "v128.load32_splat" | "v128.load32_lane"
        | "v128.store32_lane" => Some(2),
        "i64.load" | "f64.load" | "i64.store" | "f64.store" | "v128.load8x8_s"
        | "v128.load8x8_u" | "v128.load16x4_s" | "v128.load16x4_u" | "v128.load32x2_s"
        | "v128.load32x2_u" | "v128.load64_splat" | "v128.load64_zero" | "v128.load64_lane"
        | "v128.store64_lane" => Some(3),
        "i32.load8_s" | "i32.load8_u" | "i64.load8_s" | "i64.load8_u" | "i32.store8"
        | "i64.store8" | "v128.load8_splat" | "v128.load8_lane" | "v128.store8_lane" => Some(0),
        "i32.load16_s" | "i32.load16_u" | "i64.load16_s" | "i64.load16_u" | "i32.store16"
        | "i64.store16" | "v128.load16_splat" | "v128.load16_lane" | "v128.store16_lane" => Some(1),
        "v128.load" | "v128.store" => Some(4),
        _ => None,
    }
}

fn parse_f32_operand(tokens: &[&str]) -> Result<Vec<Operand>> {
    let [token] = tokens else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let value = parse_float32_bits(token)?;
    Ok(vec![Operand::Immediate(Expr::Integer(i128::from(value)))])
}

fn parse_f64_operand(tokens: &[&str]) -> Result<Vec<Operand>> {
    let [token] = tokens else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let value = parse_float64_bits(token)?;
    Ok(vec![Operand::Immediate(Expr::Integer(i128::from(value)))])
}

fn parse_u32(text: &str) -> Result<u32> {
    let value = parse_integer(text)?;
    u32::try_from(value).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))
}

fn expect_count(tokens: &[&str], expected: usize) -> Result<()> {
    if tokens.len() == expected {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::OperandCount))
    }
}

fn push_uleb128(bytes: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = u8::try_from(value & 0x7f).unwrap_or(0);
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        bytes.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn push_sleb128(bytes: &mut Vec<u8>, mut value: i64) {
    loop {
        let mut byte = u8::try_from(value & 0x7f).unwrap_or(0);
        value >>= 7;
        let done = (value == 0 && (byte & 0x40) == 0) || (value == -1 && (byte & 0x40) != 0);
        if !done {
            byte |= 0x80;
        }
        bytes.push(byte);
        if done {
            break;
        }
    }
}

fn parse_integer(text: &str) -> Result<i128> {
    let text = text.trim();
    let (negative, raw) = match text.strip_prefix('-') {
        Some(raw) => (true, raw),
        None => match text.strip_prefix('+') {
            Some(raw) => (false, raw),
            None => (false, text),
        },
    };
    if raw.is_empty() {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    let (radix, digits) =
        if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
            (16, hex)
        } else if let Some(binary) = raw.strip_prefix("0b").or_else(|| raw.strip_prefix("0B")) {
            (2, binary)
        } else if let Some(octal) = raw.strip_prefix("0o").or_else(|| raw.strip_prefix("0O")) {
            (8, octal)
        } else if let Some(octal) = raw.strip_prefix('0')
            && !octal.is_empty()
        {
            (8, octal)
        } else {
            (10, raw)
        };
    if !digits.starts_with('+')
        && let Ok(magnitude) = u128::from_str_radix(digits, radix)
        && let Ok(value) = i128::try_from(magnitude)
    {
        return Ok(if negative { -value } else { value });
    }
    Err(Error::new(ErrorKind::InvalidOperand))
}

fn parse_symbol_with_modifier(text: &str) -> Option<(String, i64, Option<&str>)> {
    let (base, modifier) = match text.split_once('@') {
        Some((lhs, rhs)) if !rhs.is_empty() => (lhs, Some(rhs)),
        Some(_) => return None,
        None => (text, None),
    };
    let (symbol, addend) = parse_symbol_expr(base)?;
    Some((symbol, addend, modifier))
}

fn parse_symbol_expr(text: &str) -> Option<(String, i64)> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    if let Some(pos) = text.find(['+', '-']) {
        let sym = text.get(..pos)?;
        if !is_valid_symbol(sym) {
            return None;
        }
        let rest = text.get(pos..)?;
        let addend_val = parse_integer(rest).ok()?;
        let addend = i64::try_from(addend_val).ok()?;
        return Some((sym.to_string(), addend));
    }
    if is_valid_symbol(text) {
        Some((text.to_string(), 0))
    } else {
        None
    }
}

fn is_valid_symbol(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || matches!(first, '_' | '.' | '$')) {
        return false;
    }
    chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '$'))
}

fn parse_float32_bits(text: &str) -> Result<u32> {
    if let Ok(integer) = parse_integer(text) {
        return u32::try_from(integer).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange));
    }
    if let Some(bits) = parse_special_f32(text)? {
        return Ok(bits);
    }
    if let Some(value) = parse_hex_float(text)? {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "explicit f64-to-f32 IEEE-754 rounding"
        )]
        return Ok((value as f32).to_bits());
    }
    let value = text
        .parse::<f32>()
        .map_err(|_| Error::new(ErrorKind::InvalidOperand))?;
    Ok(value.to_bits())
}

fn parse_float64_bits(text: &str) -> Result<u64> {
    if let Ok(integer) = parse_integer(text) {
        return u64::try_from(integer).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange));
    }
    if let Some(bits) = parse_special_f64(text)? {
        return Ok(bits);
    }
    if let Some(value) = parse_hex_float(text)? {
        return Ok(value.to_bits());
    }
    let value = text
        .parse::<f64>()
        .map_err(|_| Error::new(ErrorKind::InvalidOperand))?;
    Ok(value.to_bits())
}

fn parse_special_f32(text: &str) -> Result<Option<u32>> {
    let (sign, rest) = strip_sign(text);
    let sign_bit = if sign { 0x8000_0000_u32 } else { 0 };
    if rest.eq_ignore_ascii_case("inf") || rest.eq_ignore_ascii_case("infinity") {
        return Ok(Some(sign_bit | 0x7f80_0000));
    }
    if rest.eq_ignore_ascii_case("nan") {
        return Ok(Some(sign_bit | 0x7fc0_0000));
    }
    if let Some(payload_hex) = rest
        .strip_prefix("nan:0x")
        .or_else(|| rest.strip_prefix("nan:0X"))
    {
        let payload = u32::from_str_radix(payload_hex, 16)
            .map_err(|_| Error::new(ErrorKind::InvalidOperand))?;
        if payload == 0 || payload > 0x007f_ffff {
            return Err(Error::new(ErrorKind::ImmediateOutOfRange));
        }
        return Ok(Some(sign_bit | 0x7f80_0000 | payload));
    }
    Ok(None)
}

fn parse_special_f64(text: &str) -> Result<Option<u64>> {
    let (sign, rest) = strip_sign(text);
    let sign_bit = if sign { 0x8000_0000_0000_0000_u64 } else { 0 };
    if rest.eq_ignore_ascii_case("inf") || rest.eq_ignore_ascii_case("infinity") {
        return Ok(Some(sign_bit | 0x7ff0_0000_0000_0000));
    }
    if rest.eq_ignore_ascii_case("nan") {
        return Ok(Some(sign_bit | 0x7ff8_0000_0000_0000));
    }
    if let Some(payload_hex) = rest
        .strip_prefix("nan:0x")
        .or_else(|| rest.strip_prefix("nan:0X"))
    {
        let payload = u64::from_str_radix(payload_hex, 16)
            .map_err(|_| Error::new(ErrorKind::InvalidOperand))?;
        if payload == 0 || payload > 0x000f_ffff_ffff_ffff {
            return Err(Error::new(ErrorKind::ImmediateOutOfRange));
        }
        return Ok(Some(sign_bit | 0x7ff0_0000_0000_0000 | payload));
    }
    Ok(None)
}

fn strip_sign(text: &str) -> (bool, &str) {
    if let Some(rest) = text.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = text.strip_prefix('+') {
        (false, rest)
    } else {
        (false, text)
    }
}

fn parse_hex_float(text: &str) -> Result<Option<f64>> {
    let (negative, rest) = strip_sign(text);
    let Some(hex_body) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) else {
        return Ok(None);
    };
    let Some((mantissa_str, exp_str)) = hex_body
        .split_once('p')
        .or_else(|| hex_body.split_once('P'))
    else {
        return Ok(None);
    };
    let exp = exp_str
        .parse::<i32>()
        .map_err(|_| Error::new(ErrorKind::InvalidOperand))?;
    let (int_part, frac_part) = match mantissa_str.split_once('.') {
        Some((i, f)) => (i, f),
        None => (mantissa_str, ""),
    };
    if int_part.is_empty() && frac_part.is_empty() {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    let mut acc = 0.0_f64;
    for ch in int_part.chars() {
        let digit = ch
            .to_digit(16)
            .ok_or_else(|| Error::new(ErrorKind::InvalidOperand))?;
        acc = acc * 16.0 + f64::from(digit);
    }
    let mut scale = 1.0_f64 / 16.0;
    for ch in frac_part.chars() {
        let digit = ch
            .to_digit(16)
            .ok_or_else(|| Error::new(ErrorKind::InvalidOperand))?;
        acc += f64::from(digit) * scale;
        scale /= 16.0;
    }
    let scaled = scale_pow2(acc, exp);
    Ok(Some(if negative { -scaled } else { scaled }))
}

fn scale_pow2(mut value: f64, mut exp: i32) -> f64 {
    while exp > 0 {
        let step = exp.min(1023);
        let factor = f64::from_bits(u64::try_from(step + 1023).unwrap_or(0) << 52);
        value *= factor;
        exp -= step;
    }
    while exp < 0 {
        let step = exp.max(-1022);
        let factor = f64::from_bits(u64::try_from(step + 1023).unwrap_or(0) << 52);
        value *= factor;
        exp -= step;
    }
    value
}

#[cfg(test)]
mod tests {
    use super::{
        Error, ErrorKind, RelocKind, encode, encode_wasm64, encode_with_relocs,
        encode_with_relocs_wasm64, is_valid_symbol, natural_alignment, normalized_mnemonic,
        operand_tokens, parse_float32_bits, parse_float64_bits, parse_integer,
        parse_symbol_with_modifier, scale_pow2,
    };
    use crate::alloc_prelude::*;
    use alloc::format;
    use core::error::Error as _;

    fn hex(bytes: &[u8]) -> String {
        let mut out = String::new();
        for byte in bytes {
            out.push(nibble(byte >> 4));
            out.push(nibble(byte & 0x0f));
        }
        out
    }

    fn nibble(value: u8) -> char {
        match value {
            0..=9 => char::from(b'0' + value),
            10..=15 => char::from(b'a' + (value - 10)),
            _ => '?',
        }
    }

    fn enc(mnemonic: &str, operands: &str) -> String {
        encode(mnemonic, operands)
            .ok()
            .map_or_default(|bytes| hex(&bytes))
    }

    fn err(mnemonic: &str, operands: &str) -> ErrorKind {
        encode(mnemonic, operands)
            .err()
            .map_or(ErrorKind::Backend, |error| error.kind())
    }

    #[test]
    fn core_gas_forms_encode() {
        assert_eq!(enc("nop", ""), "01");
        assert_eq!(enc("block", "[]"), "0240");
        assert_eq!(enc("block", "void"), "0240");
        assert_eq!(enc("loop", "[i]"), "037f");
        assert_eq!(enc("loop", "i32"), "037f");
        assert_eq!(enc("if", "[l]"), "047e");
        assert_eq!(enc("if", "i64"), "047e");
        assert_eq!(enc("block", "[f]"), "027d");
        assert_eq!(enc("block", "f32"), "027d");
        assert_eq!(enc("block", "[d]"), "027c");
        assert_eq!(enc("block", "f64"), "027c");
        assert_eq!(enc("block", "[v]"), "027b");
        assert_eq!(enc("block", "v128"), "027b");
        assert_eq!(enc("block", "funcref"), "0270");
        assert_eq!(enc("block", "externref"), "026f");
        assert_eq!(enc("block", "exnref"), "0269");
        assert_eq!(enc("block", "3"), "0203");
        assert_eq!(enc("get_local", "3"), "2003");
        assert_eq!(enc("local.get", "3"), "2003");
        assert_eq!(enc("local.set", "4"), "2104");
        assert_eq!(enc("local.tee", "5"), "2205");
        assert_eq!(enc("global.get", "6"), "2306");
        assert_eq!(enc("global.set", "7"), "2407");
        assert_eq!(enc("current_memory", "0"), "3f00");
        assert_eq!(enc("memory.size", ""), "3f00");
        assert_eq!(enc("memory.grow", "0"), "4000");
        assert_eq!(enc("i32.load", "a=2 16"), "280210");
        assert_eq!(enc("i32.load", "offset=16 align=4"), "280210");
        assert_eq!(enc("i32.load", "p2align=2 offset=16"), "280210");
        assert_eq!(enc("i32.load", ""), "280200");
        assert_eq!(enc("i32.const", "-1"), "417f");
        assert_eq!(enc("i64.const", "-1"), "427f");
        assert_eq!(enc("f32.const", "1.0"), "430000803f");
        assert_eq!(enc("f64.const", "1.0"), "44000000000000f03f");
        assert_eq!(enc("i32.wrap/i64", ""), "a7");
        assert_eq!(enc("f64.promote/f32", ""), "bb");
        assert_eq!(enc("br_table", "0, 1, 2"), "0e02000102");
        assert_eq!(enc("br_table", "{0, 1}"), "0e010001");
        assert_eq!(enc("return_call", "5"), "1205");
        assert_eq!(enc("return_call_indirect", "1, 0"), "130100");
        assert_eq!(enc("call_ref", "2"), "1402");
        assert_eq!(enc("return_call_ref", "3"), "1503");
        assert_eq!(enc("select", ""), "1b");
        assert_eq!(enc("select", "i32"), "1c017f");
        assert_eq!(enc("select", "i64"), "1c017e");
        assert_eq!(enc("select", "f32"), "1c017d");
        assert_eq!(enc("select", "f64"), "1c017c");
        assert_eq!(enc("select", "v128"), "1c017b");
        assert_eq!(enc("select", "funcref"), "1c0170");
        assert_eq!(enc("select", "externref"), "1c016f");
        assert_eq!(enc("select", "0x7f"), "1c017f");
    }

    #[test]
    fn extensions_simd_atomics_bulk_ref_eh_multimem_encode() {
        // Sign-extension & saturating truncation (0xfc)
        assert_eq!(enc("i32.extend8_s", ""), "c0");
        assert_eq!(enc("i64.extend32_s", ""), "c4");
        assert_eq!(enc("i32.trunc_sat_f32_s", ""), "fc00");
        assert_eq!(enc("i32.trunc_s:sat/f32", ""), "fc00");
        assert_eq!(enc("i32.trunc_u:sat/f32", ""), "fc01");
        assert_eq!(enc("i32.trunc_s:sat/f64", ""), "fc02");
        assert_eq!(enc("i32.trunc_u:sat/f64", ""), "fc03");
        assert_eq!(enc("i64.trunc_s:sat/f32", ""), "fc04");
        assert_eq!(enc("i64.trunc_u:sat/f32", ""), "fc05");
        assert_eq!(enc("i64.trunc_s:sat/f64", ""), "fc06");
        assert_eq!(enc("i64.trunc_u:sat/f64", ""), "fc07");

        // Bulk memory & tables (0xfc)
        assert_eq!(enc("memory.init", "1, 0"), "fc080100");
        assert_eq!(enc("data.drop", "2"), "fc0902");
        assert_eq!(enc("memory.copy", "0, 0"), "fc0a0000");
        assert_eq!(enc("memory.fill", "0"), "fc0b00");
        assert_eq!(enc("memory.fill", ""), "fc0b00");
        assert_eq!(enc("table.get", "0"), "2500");
        assert_eq!(enc("table.set", "1"), "2601");
        assert_eq!(enc("table.init", "0, 1"), "fc0c0001");
        assert_eq!(enc("elem.drop", "3"), "fc0d03");
        assert_eq!(enc("table.copy", "0, 1"), "fc0e0001");
        assert_eq!(enc("table.grow", "0"), "fc0f00");
        assert_eq!(enc("table.size", "0"), "fc1000");
        assert_eq!(enc("table.fill", "0"), "fc1100");

        // Multi-memory
        assert_eq!(enc("memory.size", "1"), "3f01");
        assert_eq!(enc("memory.grow", "2"), "4002");
        assert_eq!(enc("memory.fill", "1"), "fc0b01");
        assert_eq!(enc("memory.init", "3, 1"), "fc080301");
        assert_eq!(enc("memory.copy", "1, 0"), "fc0a0100");
        assert_eq!(enc("memory.copy", "0, 2"), "fc0a0002");
        assert_eq!(enc("i32.load", "a=2 mem=1 16"), "28420110");
        assert_eq!(enc("i32.load", "a=2 memory=2 8"), "28420208");
        assert_eq!(enc("i32.store", "offset=4 align=4 mem=1"), "36420104");
        assert_eq!(enc("i32.store", "offset=4 memory=1"), "36420104");

        // Reference types
        assert_eq!(enc("ref.null", "func"), "d070");
        assert_eq!(enc("ref.null", "funcref"), "d070");
        assert_eq!(enc("ref.null", "extern"), "d06f");
        assert_eq!(enc("ref.null", "nofunc"), "d073");
        assert_eq!(enc("ref.null", "noextern"), "d072");
        assert_eq!(enc("ref.null", "0"), "d000");
        assert_eq!(enc("ref.is_null", ""), "d1");
        assert_eq!(enc("ref.func", "4"), "d204");
        assert_eq!(enc("ref.as_non_null", ""), "d4");
        assert_eq!(enc("br_on_null", "0"), "d500");
        assert_eq!(enc("br_on_non_null", "1"), "d601");

        // Exception handling
        assert_eq!(enc("try", ""), "0640");
        assert_eq!(enc("try", "i32"), "067f");
        assert_eq!(enc("try", "2"), "0602");
        assert_eq!(enc("try", "200"), "06c801");
        assert_eq!(enc("catch", "0"), "0700");
        assert_eq!(enc("throw", "200"), "08c801");
        assert_eq!(enc("rethrow", "0"), "0900");
        assert_eq!(enc("throw_ref", ""), "0a");
        assert_eq!(enc("delegate", "1"), "1801");
        assert_eq!(enc("catch_all", ""), "19");
        assert_eq!(enc("try_table", ""), "1f4000");
        assert_eq!(
            enc(
                "try_table",
                "i32 catch 0 1 catch_ref 2 3 catch_all 4 catch_all_ref 5"
            ),
            "1f7f0400000101020302040305"
        );
        assert_eq!(enc("try_table", "catch_all 0"), "1f40010200");
    }

    #[test]
    fn simd_atomics_and_wasm64_encode() {
        // SIMD (0xfd)
        assert_eq!(enc("v128.load", "offset=0 align=16"), "fd000400");
        assert_eq!(enc("v128.store", "a=4 32"), "fd0b0420");
        assert_eq!(
            enc("v128.const", "0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15"),
            "fd0c000102030405060708090a0b0c0d0e0f"
        );
        assert_eq!(
            enc("v128.const", "i8x16 -1 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14"),
            "fd0cff000102030405060708090a0b0c0d0e"
        );
        assert_eq!(
            enc("v128.const", "i16x8 1 -1 2 3 4 5 6 7"),
            "fd0c0100ffff020003000400050006000700"
        );
        assert_eq!(
            enc("v128.const", "i32x4 1 2 3 -1"),
            "fd0c010000000200000003000000ffffffff"
        );
        assert_eq!(
            enc("v128.const", "i64x2 1 -1"),
            "fd0c0100000000000000ffffffffffffffff"
        );
        assert_eq!(
            enc("v128.const", "f32x4 1.0 0.0 -1.0 2.0"),
            "fd0c0000803f00000000000080bf00000040"
        );
        assert_eq!(
            enc("v128.const", "f64x2 1.0 -1.0"),
            "fd0c000000000000f03f000000000000f0bf"
        );
        assert_eq!(
            enc("i8x16.shuffle", "0 1 2 3 4 5 6 7 16 17 18 19 20 21 22 23"),
            "fd0d00010203040506071011121314151617"
        );
        assert_eq!(enc("i32x4.splat", ""), "fd11");
        assert_eq!(enc("i32x4.extract_lane", "2"), "fd1b02");
        assert_eq!(enc("i32x4.replace_lane", "3"), "fd1c03");
        assert_eq!(enc("v128.load32_lane", "offset=8 align=4 2"), "fd56020802");
        assert_eq!(enc("v128.store32_lane", "a=2 mem=1 8 1"), "fd5a42010801");
        assert_eq!(enc("i32x4.add", ""), "fdae01");
        assert_eq!(enc("f32x4.mul", ""), "fde601");
        assert_eq!(enc("f64x2.add", ""), "fdf001");

        // Atomics (0xfe)
        assert_eq!(enc("memory.atomic.notify", "offset=0 align=4"), "fe000200");
        assert_eq!(enc("memory.atomic.wait32", "a=2 4"), "fe010204");
        assert_eq!(enc("memory.atomic.wait64", ""), "fe020300");
        assert_eq!(enc("atomic.fence", ""), "fe0300");
        assert_eq!(enc("i32.atomic.load", ""), "fe100200");
        assert_eq!(enc("i64.atomic.load", ""), "fe110300");
        assert_eq!(enc("i32.atomic.load8_u", ""), "fe120000");
        assert_eq!(enc("i32.atomic.load16_u", ""), "fe130100");
        assert_eq!(enc("i64.atomic.load32_u", ""), "fe160200");
        assert_eq!(enc("i32.atomic.store", "offset=8"), "fe170208");
        assert_eq!(enc("i32.atomic.rmw.add", "offset=4"), "fe1e0204");
        assert_eq!(enc("i64.atomic.rmw.cmpxchg", ""), "fe490300");

        // Wasm64
        assert_eq!(
            hex(&encode_wasm64("i64.load", "offset=0x100000000").unwrap()),
            "29038080808010"
        );
    }

    #[test]
    fn wasm_relocations_are_emitted_with_padded_leb() {
        let call = encode_with_relocs("call", "fib").unwrap();
        assert_eq!(hex(&call.bytes), "108080808000");
        assert_eq!(call.relocations.len(), 1);
        assert_eq!(call.relocations.first().unwrap().offset, 1);
        assert_eq!(
            call.relocations.first().unwrap().kind,
            RelocKind::FunctionIndexLeb
        );
        assert_eq!(call.relocations.first().unwrap().symbol, "fib");

        let rcall = encode_with_relocs("return_call", "tail_fn").unwrap();
        assert_eq!(hex(&rcall.bytes), "128080808000");
        assert_eq!(
            rcall.relocations.first().unwrap().kind,
            RelocKind::FunctionIndexLeb
        );

        let rfunc = encode_with_relocs("ref.func", "cb").unwrap();
        assert_eq!(hex(&rfunc.bytes), "d28080808000");
        assert_eq!(
            rfunc.relocations.first().unwrap().kind,
            RelocKind::FunctionIndexLeb
        );

        let ci = encode_with_relocs("call_indirect", "sig_t, tbl").unwrap();
        assert_eq!(hex(&ci.bytes), "1180808080008080808000");
        assert_eq!(ci.relocations.len(), 2);
        assert_eq!(
            ci.relocations.first().unwrap().kind,
            RelocKind::TypeIndexLeb
        );
        assert_eq!(
            ci.relocations.get(1).unwrap().kind,
            RelocKind::TableNumberLeb
        );
        assert_eq!(ci.relocations.get(1).unwrap().offset, 6);

        let ci1 = encode_with_relocs("call_indirect", "sig_t").unwrap();
        assert_eq!(hex(&ci1.bytes), "11808080800000");
        assert_eq!(ci1.relocations.len(), 1);

        let rci = encode_with_relocs("return_call_indirect", "0, tbl").unwrap();
        assert_eq!(hex(&rci.bytes), "13008080808000");
        assert_eq!(
            rci.relocations.first().unwrap().kind,
            RelocKind::TableNumberLeb
        );

        let cref = encode_with_relocs("call_ref", "sig_t").unwrap();
        assert_eq!(hex(&cref.bytes), "148080808000");
        assert_eq!(
            cref.relocations.first().unwrap().kind,
            RelocKind::TypeIndexLeb
        );

        let rcref = encode_with_relocs("return_call_ref", "sig_t").unwrap();
        assert_eq!(hex(&rcref.bytes), "158080808000");

        let blk = encode_with_relocs("block", "sig_t").unwrap();
        assert_eq!(hex(&blk.bytes), "028080808000");
        assert_eq!(
            blk.relocations.first().unwrap().kind,
            RelocKind::TypeIndexLeb
        );
        assert_eq!(
            hex(&encode_with_relocs("loop", "sig_t").unwrap().bytes),
            "038080808000"
        );
        assert_eq!(
            hex(&encode_with_relocs("if", "sig_t").unwrap().bytes),
            "048080808000"
        );

        let gget = encode_with_relocs("global.get", "__stack_pointer").unwrap();
        assert_eq!(hex(&gget.bytes), "238080808000");
        assert_eq!(
            gget.relocations.first().unwrap().kind,
            RelocKind::GlobalIndexLeb
        );
        let gset = encode_with_relocs("global.set", "__stack_pointer").unwrap();
        assert_eq!(hex(&gset.bytes), "248080808000");

        for (mn, expected_prefix) in [
            ("table.get", "25"),
            ("table.set", "26"),
            ("table.grow", "fc0f"),
            ("table.size", "fc10"),
            ("table.fill", "fc11"),
        ] {
            let t = encode_with_relocs(mn, "tbl").unwrap();
            assert_eq!(hex(&t.bytes), format!("{expected_prefix}8080808000"));
            assert_eq!(
                t.relocations.first().unwrap().kind,
                RelocKind::TableNumberLeb
            );
        }

        let thr = encode_with_relocs("throw", "cpp_exc").unwrap();
        assert_eq!(hex(&thr.bytes), "088080808000");
        assert_eq!(
            thr.relocations.first().unwrap().kind,
            RelocKind::TagIndexLeb
        );
        let tt = encode_with_relocs("try_table", "sig_t catch my_tag 0").unwrap();
        assert_eq!(tt.relocations.len(), 2);
        assert_eq!(
            tt.relocations.first().unwrap().kind,
            RelocKind::TypeIndexLeb
        );
        assert_eq!(tt.relocations.get(1).unwrap().kind, RelocKind::TagIndexLeb);
    }

    #[test]
    fn wasm_memory_and_const_relocations_are_emitted() {
        let mem = encode_with_relocs("i32.load", "offset=data_sym+8 align=4").unwrap();
        assert_eq!(hex(&mem.bytes), "28028080808000");
        assert_eq!(
            mem.relocations.first().unwrap().kind,
            RelocKind::MemoryAddrLeb
        );
        assert_eq!(mem.relocations.first().unwrap().offset, 2);
        assert_eq!(mem.relocations.first().unwrap().addend, 8);

        let mem64 = encode_with_relocs_wasm64("i64.load", "a=3 data_sym-4").unwrap();
        assert_eq!(hex(&mem64.bytes), "290380808080808080808000");
        assert_eq!(
            mem64.relocations.first().unwrap().kind,
            RelocKind::MemoryAddrLeb64
        );
        assert_eq!(mem64.relocations.first().unwrap().addend, -4);

        let const_sleb = encode_with_relocs("i32.const", "buf+16").unwrap();
        assert_eq!(hex(&const_sleb.bytes), "418080808000");
        assert_eq!(
            const_sleb.relocations.first().unwrap().kind,
            RelocKind::MemoryAddrSleb
        );
        assert_eq!(const_sleb.relocations.first().unwrap().addend, 16);

        let table_sleb = encode_with_relocs("i32.const", "fn_ptr@TBREL").unwrap();
        assert_eq!(
            table_sleb.relocations.first().unwrap().kind,
            RelocKind::TableIndexSleb
        );

        let table_i32 = encode_with_relocs("i32.const", "fn_ptr@TABLE_INDEX_I32").unwrap();
        assert_eq!(hex(&table_i32.bytes), "4100000000");
        assert_eq!(
            table_i32.relocations.first().unwrap().kind,
            RelocKind::TableIndexI32
        );

        let mem_i32 = encode_with_relocs("i32.const", "buf@MEMORY_ADDR_I32").unwrap();
        assert_eq!(
            mem_i32.relocations.first().unwrap().kind,
            RelocKind::MemoryAddrI32
        );

        let fn_offset = encode_with_relocs("i32.const", "func@FUNCTION_OFFSET_I32").unwrap();
        assert_eq!(
            fn_offset.relocations.first().unwrap().kind,
            RelocKind::FunctionOffsetI32
        );

        let sec_offset = encode_with_relocs("i32.const", "sec@SECTION_OFFSET_I32").unwrap();
        assert_eq!(
            sec_offset.relocations.first().unwrap().kind,
            RelocKind::SectionOffsetI32
        );

        let const_i64 = encode_with_relocs_wasm64("i64.const", "buf").unwrap();
        assert_eq!(hex(&const_i64.bytes), "4280808080808080808000");
        assert_eq!(
            const_i64.relocations.first().unwrap().kind,
            RelocKind::MemoryAddrSleb64
        );

        let const_i64_32 = encode_with_relocs("i64.const", "buf@MEMORY_ADDR_SLEB").unwrap();
        assert_eq!(hex(&const_i64_32.bytes), "428080808000");
        assert_eq!(
            const_i64_32.relocations.first().unwrap().kind,
            RelocKind::MemoryAddrSleb
        );
    }

    #[test]
    fn float_special_and_hex_literals_encode() {
        assert_eq!(parse_float32_bits("inf"), Ok(f32::INFINITY.to_bits()));
        assert_eq!(parse_float32_bits("+inf"), Ok(f32::INFINITY.to_bits()));
        assert_eq!(parse_float32_bits("-inf"), Ok(f32::NEG_INFINITY.to_bits()));
        assert_eq!(parse_float32_bits("nan"), Ok(0x7fc0_0000));
        assert_eq!(parse_float32_bits("-nan"), Ok(0xffc0_0000));
        assert_eq!(parse_float32_bits("nan:0x1234"), Ok(0x7f80_1234));
        assert_eq!(parse_float32_bits("0x1.8p1"), Ok(3.0_f32.to_bits()));
        assert_eq!(parse_float32_bits("-0x1.0p-1"), Ok((-0.5_f32).to_bits()));
        assert_eq!(parse_float32_bits("0x1p0"), Ok(1.0_f32.to_bits()));
        assert_eq!(parse_float32_bits("0x.8p1"), Ok(1.0_f32.to_bits()));

        assert_eq!(parse_float64_bits("inf"), Ok(f64::INFINITY.to_bits()));
        assert_eq!(
            parse_float64_bits("-infinity"),
            Ok(f64::NEG_INFINITY.to_bits())
        );
        assert_eq!(parse_float64_bits("nan"), Ok(0x7ff8_0000_0000_0000));
        assert_eq!(parse_float64_bits("-nan"), Ok(0xfff8_0000_0000_0000));
        assert_eq!(
            parse_float64_bits("nan:0x200000"),
            Ok(0x7ff0_0000_0020_0000)
        );
        assert_eq!(parse_float64_bits("0x1.8p1"), Ok(3.0_f64.to_bits()));
        assert_eq!(scale_pow2(1.0, 2000), f64::INFINITY);
        assert_eq!(scale_pow2(1.0, -2000), 0.0);
    }

    #[test]
    fn malformed_forms_report_stable_error_kinds() {
        assert_eq!(err("not_an_instruction", ""), ErrorKind::UnknownMnemonic);
        assert_eq!(err("block", ""), ErrorKind::OperandCount);
        assert_eq!(err("block", "[x]"), ErrorKind::InvalidOperand);
        assert_eq!(err("block", "-99"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("i32.load", "2 16"), ErrorKind::InvalidOperand);
        assert_eq!(err("i32.load", "a=2"), ErrorKind::OperandCount);
        assert_eq!(err("i32.load", "a=2 bad=1 0"), ErrorKind::InvalidOperand);
        assert_eq!(err("i32.load", "align=3"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("i32.load", "align=0"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("i32.load", "offset=-1"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("i32.load", "offset=1bad"), ErrorKind::InvalidOperand);
        assert_eq!(
            encode_wasm64("i64.load", "offset=-1").unwrap_err().kind(),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(err("v128.load32_lane", ""), ErrorKind::OperandCount);
        assert_eq!(
            err("v128.load32_lane", "a=2 0 99"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(err("f32.const", "bad"), ErrorKind::InvalidOperand);
        assert_eq!(err("f32.const", "-1"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("f32.const", "nan:0x0"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(
            err("f32.const", "nan:0x800000"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(err("f32.const", "nan:0xzz"), ErrorKind::InvalidOperand);
        assert_eq!(err("f32.const", "0x.p1"), ErrorKind::InvalidOperand);
        assert_eq!(err("f32.const", "0x1.gp1"), ErrorKind::InvalidOperand);
        assert_eq!(err("f32.const", "0xg.1p1"), ErrorKind::InvalidOperand);
        assert_eq!(err("f32.const", "0x1pbad"), ErrorKind::InvalidOperand);
        assert_eq!(err("f64.const", "nan:0x0"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(
            err("f64.const", "nan:0x10000000000000"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(err("f64.const", "nan:0xzz"), ErrorKind::InvalidOperand);
        assert_eq!(err("f64.const", "0x.p1"), ErrorKind::InvalidOperand);
        assert_eq!(err("br_table", ""), ErrorKind::OperandCount);
        assert_eq!(err("br_table", "{}"), ErrorKind::OperandCount);
        assert_eq!(err("select", "i32 i64"), ErrorKind::OperandCount);
        assert_eq!(err("ref.null", ""), ErrorKind::OperandCount);
        assert_eq!(err("v128.const", ""), ErrorKind::OperandCount);
        assert_eq!(
            err("v128.const", "i8x16 256 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(
            err("v128.const", "i16x8 70000 0 0 0 0 0 0 0"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(
            err("v128.const", "i32x4 5000000000 0 0 0"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(
            err("v128.const", "i64x2 20000000000000000000 0"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(err("try", "i32 i64"), ErrorKind::OperandCount);
        assert_eq!(err("try", "[x]"), ErrorKind::InvalidOperand);
        assert_eq!(err("try", "-5"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("rethrow", "-1"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("throw", ""), ErrorKind::OperandCount);
    }

    #[test]
    fn malformed_eh_and_symbolic_forms_report_stable_error_kinds() {
        assert_eq!(err("throw", "1bad"), ErrorKind::InvalidOperand);
        assert_eq!(err("throw", "-1"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("rethrow", ""), ErrorKind::OperandCount);
        assert_eq!(err("throw_ref", "1"), ErrorKind::OperandCount);
        assert_eq!(err("catch_all", "1"), ErrorKind::OperandCount);
        assert_eq!(err("try_table", "catch 0"), ErrorKind::OperandCount);
        assert_eq!(err("try_table", "catch"), ErrorKind::OperandCount);
        assert_eq!(err("try_table", "catch_all"), ErrorKind::OperandCount);
        assert_eq!(
            err("try_table", "catch -1 0"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(err("try_table", "i32 bogus"), ErrorKind::InvalidOperand);
        assert_eq!(err("memory.size", "0 1"), ErrorKind::OperandCount);
        assert_eq!(err("memory.fill", "0 1"), ErrorKind::OperandCount);
        assert_eq!(err("i32.const", "sym@UNKNOWN"), ErrorKind::UnsupportedForm);
        assert_eq!(err("i32.const", "1bad"), ErrorKind::InvalidOperand);
        assert_eq!(err("i64.const", "sym@UNKNOWN"), ErrorKind::UnsupportedForm);
        assert_eq!(err("i64.const", "1bad"), ErrorKind::InvalidOperand);
        assert_eq!(err("i32.const", "sym@"), ErrorKind::InvalidOperand);
        assert_eq!(err("i32.const", "sym+bad"), ErrorKind::InvalidOperand);
        assert_eq!(err("i32.const", "1bad+4"), ErrorKind::InvalidOperand);
        assert_eq!(err("i32.const", ""), ErrorKind::InvalidOperand);
        assert_eq!(err("i64.const", ""), ErrorKind::InvalidOperand);
        assert_eq!(err("call", ""), ErrorKind::InvalidOperand);
        assert_eq!(err("call_indirect", ""), ErrorKind::OperandCount);
        assert_eq!(
            err("call_indirect", "-1, tbl"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(
            err("call_indirect", "sig_t, -1"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(enc("memory.init", "1"), "fc080100");
        assert_eq!(enc("memory.copy", ""), "fc0a0000");
        assert_eq!(err("catch", ""), ErrorKind::OperandCount);
        assert_eq!(err("f32.const", "0x1.0"), ErrorKind::InvalidOperand);
        assert_eq!(natural_alignment("other.atomic.load"), None);
    }

    #[test]
    fn parser_and_error_contract_are_complete() {
        assert_eq!(nibble(16), '?');
        assert!(!is_valid_symbol(""));
        assert!(!is_valid_symbol("1abc"));
        assert!(is_valid_symbol("_foo.bar$1"));
        assert_eq!(parse_symbol_with_modifier(""), None);
        assert_eq!(natural_alignment("i32.load8_s"), Some(0));
        assert_eq!(natural_alignment("i32.load16_s"), Some(1));
        assert_eq!(natural_alignment("i64.load"), Some(3));
        assert_eq!(natural_alignment("i32.atomic.load"), Some(2));
        assert_eq!(natural_alignment("i64.atomic.load"), Some(3));
        assert_eq!(natural_alignment("i32.atomic.load8_u"), Some(0));
        assert_eq!(natural_alignment("i32.atomic.load16_u"), Some(1));
        assert_eq!(natural_alignment("unknown.load"), None);
        assert_eq!(err("unknown.load", ""), ErrorKind::UnknownMnemonic);
        assert_eq!(operand_tokens("1,  2\t3"), ["1", "2", "3"]);
        assert_eq!(normalized_mnemonic("signature"), None);
        for (gas, canonical) in [
            ("set_local", "local.set"),
            ("tee_local", "local.tee"),
            ("get_global", "global.get"),
            ("set_global", "global.set"),
            ("grow_memory", "memory.grow"),
            ("i32.trunc_s/f32", "i32.trunc_f32_s"),
            ("i32.trunc_u/f32", "i32.trunc_f32_u"),
            ("i32.trunc_s/f64", "i32.trunc_f64_s"),
            ("i32.trunc_u/f64", "i32.trunc_f64_u"),
            ("i64.extend_s/i32", "i64.extend_i32_s"),
            ("i64.extend_u/i32", "i64.extend_i32_u"),
            ("i64.trunc_s/f32", "i64.trunc_f32_s"),
            ("i64.trunc_u/f32", "i64.trunc_f32_u"),
            ("i64.trunc_s/f64", "i64.trunc_f64_s"),
            ("i64.trunc_u/f64", "i64.trunc_f64_u"),
            ("f32.convert_s/i32", "f32.convert_i32_s"),
            ("f32.convert_u/i32", "f32.convert_i32_u"),
            ("f32.convert_s/i64", "f32.convert_i64_s"),
            ("f32.convert_u/i64", "f32.convert_i64_u"),
            ("f32.demote/f64", "f32.demote_f64"),
            ("f64.convert_s/i32", "f64.convert_i32_s"),
            ("f64.convert_u/i32", "f64.convert_i32_u"),
            ("f64.convert_s/i64", "f64.convert_i64_s"),
            ("f64.convert_u/i64", "f64.convert_i64_u"),
            ("i32.reinterpret/f32", "i32.reinterpret_f32"),
            ("i64.reinterpret/f64", "i64.reinterpret_f64"),
            ("f32.reinterpret/i32", "f32.reinterpret_i32"),
            ("f64.reinterpret/i64", "f64.reinterpret_i64"),
        ] {
            assert_eq!(normalized_mnemonic(gas).as_deref(), Some(canonical));
        }
        assert_eq!(err("block", "[] [i]"), ErrorKind::OperandCount);
        assert_eq!(err("f32.const", ""), ErrorKind::OperandCount);
        assert_eq!(err("f64.const", ""), ErrorKind::OperandCount);
        assert_eq!(err("f64.const", "bad"), ErrorKind::InvalidOperand);
        assert_eq!(err("f64.const", "-1"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(parse_float32_bits("1065353216"), Ok(1.0_f32.to_bits()));
        assert_eq!(
            parse_float64_bits("4607182418800017408"),
            Ok(1.0_f64.to_bits())
        );
        assert_eq!(parse_float32_bits("1.5"), Ok(1.5_f32.to_bits()));
        assert_eq!(parse_float64_bits("1.5"), Ok(1.5_f64.to_bits()));

        for (text, expected) in [
            ("+42", Ok(42)),
            ("-42", Ok(-42)),
            ("0x2a", Ok(42)),
            ("0X2A", Ok(42)),
            ("0b101010", Ok(42)),
            ("0B101010", Ok(42)),
            ("0o52", Ok(42)),
            ("0O52", Ok(42)),
            ("052", Ok(42)),
            ("0", Ok(0)),
        ] {
            assert_eq!(parse_integer(text), expected, "{text}");
        }
        for text in ["", "+", "-", "0xgg", "0b2", "0o8", "09", "bad"] {
            assert!(parse_integer(text).is_err(), "{text}");
        }
    }

    #[test]
    fn error_display_and_conversions_are_complete() {
        for (kind, message) in [
            (
                ErrorKind::UnknownMnemonic,
                "unknown or unsupported mnemonic",
            ),
            (ErrorKind::InvalidOperand, "malformed operand"),
            (ErrorKind::OperandCount, "wrong number of operands"),
            (ErrorKind::ImmediateOutOfRange, "immediate out of range"),
            (ErrorKind::UnsupportedForm, "unsupported instruction form"),
            (ErrorKind::Backend, "backend encoding failed"),
        ] {
            let error = Error::new(kind);
            assert_eq!(kind.message(), message);
            assert_eq!(format!("{kind}"), message);
            assert_eq!(format!("{error}"), message);
            assert!(error.source().is_some());
        }
        for (source, expected) in [
            (
                stratum_asm::Error::Malformed("operand"),
                ErrorKind::OperandCount,
            ),
            (
                stratum_asm::Error::Malformed("syntax"),
                ErrorKind::InvalidOperand,
            ),
            (
                stratum_asm::Error::ValueOutOfRange("immediate"),
                ErrorKind::ImmediateOutOfRange,
            ),
            (
                stratum_asm::Error::Unsupported("operand"),
                ErrorKind::UnsupportedForm,
            ),
            (
                stratum_asm::Error::Unsupported("instruction"),
                ErrorKind::UnknownMnemonic,
            ),
            (stratum_asm::Error::UnknownSection, ErrorKind::Backend),
        ] {
            assert_eq!(Error::from(source).kind(), expected);
        }
    }

    #[test]
    fn covers_remaining_symbolic_atomic_sleb_int_and_f32_edge_cases() {
        assert_eq!(err("call", "1bad"), ErrorKind::InvalidOperand);
        assert_eq!(
            encode_with_relocs_wasm64("i64.const", "buf@MEMORY_ADDR_SLEB")
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(enc("try", "64"), "06c000");
        assert_eq!(enc("i32.atomic.store8", ""), "fe190000");
        assert_eq!(enc("i32.atomic.rmw8.add_u", ""), "fe200000");
        assert_eq!(enc("i32.atomic.store16", ""), "fe1a0100");
        assert_eq!(enc("i32.atomic.rmw16.add_u", ""), "fe210100");
        assert_eq!(enc("i64.atomic.store32", ""), "fe1d0200");
        assert_eq!(enc("i64.atomic.rmw32.add_u", ""), "fe240200");
        assert_eq!(parse_float32_bits("infinity"), Ok(f32::INFINITY.to_bits()));
        for bad_int in ["++1", "0x+1", "0x80000000000000000000000000000000"] {
            assert!(parse_integer(bad_int).is_err(), "{bad_int}");
        }
    }
}
