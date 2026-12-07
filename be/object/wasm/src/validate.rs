//! Clean-room WebAssembly binary module validator.
//!
//! Validates wasm32 binary modules against the W3C WebAssembly 2.0 specification plus the
//! wasm32 proposals representable by [`stratum_oir`]: reference types, bulk memory and table
//! operations, multi-memory, sign-extension, non-trapping float-to-int conversions,
//! multi-value, tail calls, fixed-width and relaxed SIMD, threads/shared memory/atomics, and
//! extended numeric constant expressions.
//!
//! Proposals whose binary structures cannot be projected losslessly into OIR (memory64,
//! exception handling tags, typed function references, GC, and the component model) are
//! intentionally rejected.

use crate::consts::{
    DESC_FUNC, DESC_GLOBAL, DESC_MEMORY, DESC_TABLE, OP_END, SECTION_CODE, SECTION_CUSTOM,
    SECTION_DATA, SECTION_DATA_COUNT, SECTION_ELEMENT, SECTION_EXPORT, SECTION_FUNCTION,
    SECTION_GLOBAL, SECTION_IMPORT, SECTION_MEMORY, SECTION_START, SECTION_TABLE, SECTION_TYPE,
    TYPE_FUNC, WASM_MAGIC, WASM_VERSION,
};
use crate::read::section_rank;
use stratum_oir::{Error, Result};

extern crate alloc;
use alloc::collections::BTreeSet;
use alloc::vec;
use alloc::vec::Vec;

const MAX_MEMORY32_PAGES: u32 = 65_536;
const MAX_CONTROL_DEPTH: usize = 4_096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ValType {
    I32,
    I64,
    F32,
    F64,
    V128,
    FuncRef,
    ExternRef,
}

impl ValType {
    const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x7F => Some(Self::I32),
            0x7E => Some(Self::I64),
            0x7D => Some(Self::F32),
            0x7C => Some(Self::F64),
            0x7B => Some(Self::V128),
            0x70 => Some(Self::FuncRef),
            0x6F => Some(Self::ExternRef),
            _ => None,
        }
    }

    const fn from_ref_byte(byte: u8) -> Option<Self> {
        match byte {
            0x70 => Some(Self::FuncRef),
            0x6F => Some(Self::ExternRef),
            _ => None,
        }
    }

    const fn is_ref(self) -> bool {
        matches!(self, Self::FuncRef | Self::ExternRef)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BlockType {
    Empty,
    Value(ValType),
    TypeIndex(u32),
}

#[derive(Clone, Debug)]
struct FuncType {
    params: Vec<ValType>,
    results: Vec<ValType>,
}

#[derive(Clone, Copy, Debug)]
struct GlobalEntry {
    val_type: ValType,
    mutable: bool,
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn ensure_empty(&self) -> Result<()> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(Error::Malformed("trailing bytes in WebAssembly payload"))
        }
    }

    fn eof(&self, needed: usize) -> Error {
        Error::UnexpectedEof {
            offset: self.pos,
            needed,
            len: self.bytes.len(),
        }
    }

    fn read_u8(&mut self) -> Result<u8> {
        let byte = self
            .bytes
            .get(self.pos)
            .copied()
            .ok_or_else(|| self.eof(1))?;
        self.pos += 1;
        Ok(byte)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(len).ok_or(Error::UnexpectedEof {
            offset: self.pos,
            needed: len,
            len: self.bytes.len(),
        })?;
        let slice = self.bytes.get(self.pos..end).ok_or_else(|| self.eof(len))?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u32(&mut self) -> Result<u32> {
        let mut result: u32 = 0;
        for shift in (0_u32..28).step_by(7) {
            let byte = self.read_u8()?;
            result |= u32::from(byte & 0x7F) << shift;
            if byte & 0x80 == 0 {
                return Ok(result);
            }
        }
        let byte = self.read_u8()?;
        let low = u32::from(byte & 0x7F);
        if byte & 0x80 != 0 || low > 0x0F {
            return Err(Error::MalformedLeb128);
        }
        Ok(result | (low << 28))
    }

    fn read_i32(&mut self) -> Result<i32> {
        let mut result: u32 = 0;
        for shift in (0_u32..28).step_by(7) {
            let byte = self.read_u8()?;
            result |= u32::from(byte & 0x7F) << shift;
            if byte & 0x80 == 0 {
                if byte & 0x40 != 0 {
                    result |= !0_u32 << (shift + 7);
                }
                return Ok(i32::from_ne_bytes(result.to_ne_bytes()));
            }
        }
        let byte = self.read_u8()?;
        let sign_bits = byte & 0x78;
        if byte & 0x80 != 0 || (sign_bits != 0x00 && sign_bits != 0x78) {
            return Err(Error::MalformedLeb128);
        }
        result |= u32::from(byte & 0x0F) << 28;
        Ok(i32::from_ne_bytes(result.to_ne_bytes()))
    }

    fn read_i64(&mut self) -> Result<i64> {
        let mut result: u64 = 0;
        for shift in (0_u32..63).step_by(7) {
            let byte = self.read_u8()?;
            result |= u64::from(byte & 0x7F) << shift;
            if byte & 0x80 == 0 {
                if byte & 0x40 != 0 {
                    result |= !0_u64 << (shift + 7);
                }
                return Ok(i64::from_ne_bytes(result.to_ne_bytes()));
            }
        }
        let byte = self.read_u8()?;
        if byte != 0x00 && byte != 0x7F {
            return Err(Error::MalformedLeb128);
        }
        result |= u64::from(byte & 0x01) << 63;
        Ok(i64::from_ne_bytes(result.to_ne_bytes()))
    }

    fn read_val_type(&mut self) -> Result<ValType> {
        ValType::from_byte(self.read_u8()?)
            .ok_or(Error::Malformed("invalid WebAssembly value type"))
    }

    fn read_ref_type(&mut self) -> Result<ValType> {
        ValType::from_ref_byte(self.read_u8()?)
            .ok_or(Error::Malformed("invalid WebAssembly reference type"))
    }

    fn read_block_type(&mut self) -> Result<BlockType> {
        let first = self.read_u8()?;
        if first == 0x40 {
            return Ok(BlockType::Empty);
        }
        if let Some(val_type) = ValType::from_byte(first) {
            return Ok(BlockType::Value(val_type));
        }
        if first < 0x40 {
            return Ok(BlockType::TypeIndex(u32::from(first)));
        }
        if first & 0x80 == 0 {
            return Err(Error::Malformed("invalid WebAssembly block type"));
        }
        let mut result = u32::from(first & 0x7F);
        for shift in (7_u32..28).step_by(7) {
            let byte = self.read_u8()?;
            result |= u32::from(byte & 0x7F) << shift;
            if byte & 0x80 == 0 {
                if byte & 0x40 != 0 {
                    return Err(Error::Malformed("negative multi-byte block type"));
                }
                return Ok(BlockType::TypeIndex(result));
            }
        }
        let byte = self.read_u8()?;
        if byte > 0x0F {
            return Err(Error::Malformed("invalid WebAssembly block type"));
        }
        result |= u32::from(byte) << 28;
        Ok(BlockType::TypeIndex(result))
    }

    fn read_name(&mut self) -> Result<&'a str> {
        let len = u32_to_usize(self.read_u32()?)?;
        let bytes = self.read_bytes(len)?;
        core::str::from_utf8(bytes)
            .ok()
            .ok_or(Error::Malformed("invalid UTF-8 name"))
    }
}

fn u32_to_usize(value: u32) -> Result<usize> {
    usize::try_from(value)
        .ok()
        .ok_or(Error::ValueOutOfRange("wasm length"))
}

fn push_checked<T>(vec: &mut Vec<T>, item: T) -> Result<()> {
    vec.try_reserve(1)
        .ok()
        .ok_or(Error::ValueOutOfRange("wasm section capacity"))?;
    vec.push(item);
    Ok(())
}

struct ModuleContext {
    types: Vec<FuncType>,
    funcs: Vec<u32>,
    defined_func_types: Vec<u32>,
    tables: Vec<ValType>,
    memories: u32,
    globals: Vec<GlobalEntry>,
    imported_global_count: usize,
    elems: Vec<ValType>,
    data_count: Option<u32>,
    declared_funcs: BTreeSet<u32>,
}

impl ModuleContext {
    const fn new() -> Self {
        Self {
            types: Vec::new(),
            funcs: Vec::new(),
            defined_func_types: Vec::new(),
            tables: Vec::new(),
            memories: 0,
            globals: Vec::new(),
            imported_global_count: 0,
            elems: Vec::new(),
            data_count: None,
            declared_funcs: BTreeSet::new(),
        }
    }

    fn func_type(&self, type_idx: u32) -> Result<&FuncType> {
        self.types
            .get(u32_to_usize(type_idx)?)
            .ok_or(Error::Malformed("type index out of range"))
    }

    fn func_sig(&self, func_idx: u32) -> Result<&FuncType> {
        let type_idx = self
            .funcs
            .get(u32_to_usize(func_idx)?)
            .copied()
            .ok_or(Error::Malformed("function index out of range"))?;
        self.func_type(type_idx)
    }

    fn table_type(&self, table_idx: u32) -> Result<ValType> {
        self.tables
            .get(u32_to_usize(table_idx)?)
            .copied()
            .ok_or(Error::Malformed("table index out of range"))
    }

    fn require_memory(&self, mem_idx: u32) -> Result<()> {
        if mem_idx < self.memories {
            Ok(())
        } else {
            Err(Error::Malformed("memory index out of range"))
        }
    }

    fn global(&self, global_idx: u32) -> Result<GlobalEntry> {
        self.globals
            .get(u32_to_usize(global_idx)?)
            .copied()
            .ok_or(Error::Malformed("global index out of range"))
    }

    fn elem_type(&self, elem_idx: u32) -> Result<ValType> {
        self.elems
            .get(u32_to_usize(elem_idx)?)
            .copied()
            .ok_or(Error::Malformed("element segment index out of range"))
    }

    fn require_data(&self, data_idx: u32) -> Result<()> {
        let count = self
            .data_count
            .ok_or(Error::Malformed("data count section required"))?;
        if data_idx < count {
            Ok(())
        } else {
            Err(Error::Malformed("data segment index out of range"))
        }
    }
}

fn validate_limits(cursor: &mut Cursor<'_>, max_allowed: u32, allow_shared: bool) -> Result<()> {
    match cursor.read_u8()? {
        0x00 => {
            let min = cursor.read_u32()?;
            if min > max_allowed {
                return Err(Error::Malformed("limits exceed maximum"));
            }
            Ok(())
        }
        flags @ (0x01 | 0x03) => {
            if flags == 0x03 && !allow_shared {
                return Err(Error::Malformed("shared limits are only valid on memories"));
            }
            let min = cursor.read_u32()?;
            let max = cursor.read_u32()?;
            if min > max || max > max_allowed {
                return Err(Error::Malformed("invalid limits bounds"));
            }
            Ok(())
        }
        _ => Err(Error::Malformed("unsupported limits flags")),
    }
}

fn validate_table_type(cursor: &mut Cursor<'_>) -> Result<ValType> {
    let ref_type = cursor.read_ref_type()?;
    validate_limits(cursor, u32::MAX, false)?;
    Ok(ref_type)
}

fn validate_global_type(cursor: &mut Cursor<'_>) -> Result<GlobalEntry> {
    let val_type = cursor.read_val_type()?;
    let mutable = match cursor.read_u8()? {
        0x00 => false,
        0x01 => true,
        _ => return Err(Error::Malformed("invalid global mutability")),
    };
    Ok(GlobalEntry { val_type, mutable })
}

fn validate_const_expr(
    cursor: &mut Cursor<'_>,
    ctx: &mut ModuleContext,
    expected: ValType,
) -> Result<()> {
    let mut stack: Vec<ValType> = Vec::new();
    loop {
        let op = cursor.read_u8()?;
        match op {
            OP_END => {
                return if stack.as_slice() == [expected] {
                    Ok(())
                } else {
                    Err(Error::Malformed("constant expression type mismatch"))
                };
            }
            0x41 => {
                let _ = cursor.read_i32()?;
                push_checked(&mut stack, ValType::I32)?;
            }
            0x42 => {
                let _ = cursor.read_i64()?;
                push_checked(&mut stack, ValType::I64)?;
            }
            0x43 => {
                let _ = cursor.read_bytes(4)?;
                push_checked(&mut stack, ValType::F32)?;
            }
            0x44 => {
                let _ = cursor.read_bytes(8)?;
                push_checked(&mut stack, ValType::F64)?;
            }
            0xD0 => {
                let ref_type = cursor.read_ref_type()?;
                push_checked(&mut stack, ref_type)?;
            }
            0xD2 => {
                let func_idx = cursor.read_u32()?;
                let _ = ctx.func_sig(func_idx)?;
                let _ = ctx.declared_funcs.insert(func_idx);
                push_checked(&mut stack, ValType::FuncRef)?;
            }
            0x23 => {
                let global_idx = cursor.read_u32()?;
                let idx = u32_to_usize(global_idx)?;
                if idx >= ctx.imported_global_count {
                    return Err(Error::Malformed(
                        "constant expression global index must reference an imported global",
                    ));
                }
                let global = ctx.global(global_idx)?;
                if global.mutable {
                    return Err(Error::Malformed(
                        "constant expression cannot read mutable global",
                    ));
                }
                push_checked(&mut stack, global.val_type)?;
            }
            0xFD => {
                if cursor.read_u32()? != 0x0C {
                    return Err(Error::Malformed("unsupported SIMD constant expression"));
                }
                let _ = cursor.read_bytes(16)?;
                push_checked(&mut stack, ValType::V128)?;
            }
            0x6A..=0x6C => {
                let rhs = stack
                    .pop()
                    .ok_or(Error::Malformed("constant expression underflow"))?;
                let lhs = stack
                    .pop()
                    .ok_or(Error::Malformed("constant expression underflow"))?;
                if lhs != ValType::I32 || rhs != ValType::I32 {
                    return Err(Error::Malformed("constant expression type mismatch"));
                }
                push_checked(&mut stack, ValType::I32)?;
            }
            0x7C..=0x7E => {
                let rhs = stack
                    .pop()
                    .ok_or(Error::Malformed("constant expression underflow"))?;
                let lhs = stack
                    .pop()
                    .ok_or(Error::Malformed("constant expression underflow"))?;
                if lhs != ValType::I64 || rhs != ValType::I64 {
                    return Err(Error::Malformed("constant expression type mismatch"));
                }
                push_checked(&mut stack, ValType::I64)?;
            }
            _ => return Err(Error::Malformed("unsupported constant expression opcode")),
        }
    }
}

fn validate_type_section(payload: &[u8], ctx: &mut ModuleContext) -> Result<()> {
    let mut cursor = Cursor::new(payload);
    let count = cursor.read_u32()?;
    for _ in 0..count {
        if cursor.read_u8()? != TYPE_FUNC {
            return Err(Error::Malformed("unsupported type definition form"));
        }
        let param_count = cursor.read_u32()?;
        let mut params = Vec::new();
        for _ in 0..param_count {
            push_checked(&mut params, cursor.read_val_type()?)?;
        }
        let result_count = cursor.read_u32()?;
        let mut results = Vec::new();
        for _ in 0..result_count {
            push_checked(&mut results, cursor.read_val_type()?)?;
        }
        push_checked(&mut ctx.types, FuncType { params, results })?;
    }
    cursor.ensure_empty()
}

fn validate_import_section(payload: &[u8], ctx: &mut ModuleContext) -> Result<()> {
    let mut cursor = Cursor::new(payload);
    let count = cursor.read_u32()?;
    for _ in 0..count {
        let _module = cursor.read_name()?;
        let _name = cursor.read_name()?;
        match cursor.read_u8()? {
            DESC_FUNC => {
                let type_idx = cursor.read_u32()?;
                let _ = ctx.func_type(type_idx)?;
                push_checked(&mut ctx.funcs, type_idx)?;
            }
            DESC_TABLE => {
                let ref_type = validate_table_type(&mut cursor)?;
                push_checked(&mut ctx.tables, ref_type)?;
            }
            DESC_MEMORY => {
                validate_limits(&mut cursor, MAX_MEMORY32_PAGES, true)?;
                ctx.memories = ctx
                    .memories
                    .checked_add(1)
                    .ok_or(Error::ValueOutOfRange("memory count"))?;
            }
            DESC_GLOBAL => {
                let global = validate_global_type(&mut cursor)?;
                push_checked(&mut ctx.globals, global)?;
                ctx.imported_global_count += 1;
            }
            _ => return Err(Error::Malformed("invalid import descriptor")),
        }
    }
    cursor.ensure_empty()
}

fn validate_function_section(payload: &[u8], ctx: &mut ModuleContext) -> Result<()> {
    let mut cursor = Cursor::new(payload);
    let count = cursor.read_u32()?;
    for _ in 0..count {
        let type_idx = cursor.read_u32()?;
        let _ = ctx.func_type(type_idx)?;
        push_checked(&mut ctx.funcs, type_idx)?;
        push_checked(&mut ctx.defined_func_types, type_idx)?;
    }
    cursor.ensure_empty()
}

fn validate_table_section(payload: &[u8], ctx: &mut ModuleContext) -> Result<()> {
    let mut cursor = Cursor::new(payload);
    let count = cursor.read_u32()?;
    for _ in 0..count {
        let ref_type = validate_table_type(&mut cursor)?;
        push_checked(&mut ctx.tables, ref_type)?;
    }
    cursor.ensure_empty()
}

fn validate_memory_section(payload: &[u8], ctx: &mut ModuleContext) -> Result<()> {
    let mut cursor = Cursor::new(payload);
    let count = cursor.read_u32()?;
    for _ in 0..count {
        validate_limits(&mut cursor, MAX_MEMORY32_PAGES, true)?;
        ctx.memories = ctx
            .memories
            .checked_add(1)
            .ok_or(Error::ValueOutOfRange("memory count"))?;
    }
    cursor.ensure_empty()
}

fn validate_global_section(payload: &[u8], ctx: &mut ModuleContext) -> Result<()> {
    let mut cursor = Cursor::new(payload);
    let count = cursor.read_u32()?;
    for _ in 0..count {
        let global = validate_global_type(&mut cursor)?;
        validate_const_expr(&mut cursor, ctx, global.val_type)?;
        push_checked(&mut ctx.globals, global)?;
    }
    cursor.ensure_empty()
}

fn validate_export_section(payload: &[u8], ctx: &mut ModuleContext) -> Result<()> {
    let mut cursor = Cursor::new(payload);
    let count = cursor.read_u32()?;
    let mut names = BTreeSet::new();
    for _ in 0..count {
        let name = cursor.read_name()?;
        if !names.insert(name) {
            return Err(Error::Malformed("duplicate export name"));
        }
        let desc = cursor.read_u8()?;
        let idx = cursor.read_u32()?;
        match desc {
            DESC_FUNC => {
                let _ = ctx.func_sig(idx)?;
                let _ = ctx.declared_funcs.insert(idx);
            }
            DESC_TABLE => {
                let _ = ctx.table_type(idx)?;
            }
            DESC_MEMORY => ctx.require_memory(idx)?,
            DESC_GLOBAL => {
                let _ = ctx.global(idx)?;
            }
            _ => return Err(Error::Malformed("invalid export descriptor")),
        }
    }
    cursor.ensure_empty()
}

fn validate_start_section(payload: &[u8], ctx: &ModuleContext) -> Result<()> {
    let mut cursor = Cursor::new(payload);
    let func_idx = cursor.read_u32()?;
    let sig = ctx.func_sig(func_idx)?;
    if !sig.params.is_empty() || !sig.results.is_empty() {
        return Err(Error::Malformed("start function must have type [] -> []"));
    }
    cursor.ensure_empty()
}

fn read_elem_func_indices(cursor: &mut Cursor<'_>, ctx: &mut ModuleContext) -> Result<()> {
    let count = cursor.read_u32()?;
    for _ in 0..count {
        let func_idx = cursor.read_u32()?;
        let _ = ctx.func_sig(func_idx)?;
        let _ = ctx.declared_funcs.insert(func_idx);
    }
    Ok(())
}

fn read_elem_expressions(
    cursor: &mut Cursor<'_>,
    ctx: &mut ModuleContext,
    expected: ValType,
) -> Result<()> {
    let count = cursor.read_u32()?;
    for _ in 0..count {
        validate_const_expr(cursor, ctx, expected)?;
    }
    Ok(())
}

fn validate_element_section(payload: &[u8], ctx: &mut ModuleContext) -> Result<()> {
    let mut cursor = Cursor::new(payload);
    let count = cursor.read_u32()?;
    for _ in 0..count {
        let flags = cursor.read_u32()?;
        let elem_type = match flags {
            0 => {
                if ctx.table_type(0)? != ValType::FuncRef {
                    return Err(Error::Malformed("element type mismatch with table"));
                }
                validate_const_expr(&mut cursor, ctx, ValType::I32)?;
                read_elem_func_indices(&mut cursor, ctx)?;
                ValType::FuncRef
            }
            1 | 3 => {
                if cursor.read_u8()? != 0x00 {
                    return Err(Error::Malformed("invalid element kind"));
                }
                read_elem_func_indices(&mut cursor, ctx)?;
                ValType::FuncRef
            }
            2 => {
                let table_idx = cursor.read_u32()?;
                if ctx.table_type(table_idx)? != ValType::FuncRef {
                    return Err(Error::Malformed("element type mismatch with table"));
                }
                validate_const_expr(&mut cursor, ctx, ValType::I32)?;
                if cursor.read_u8()? != 0x00 {
                    return Err(Error::Malformed("invalid element kind"));
                }
                read_elem_func_indices(&mut cursor, ctx)?;
                ValType::FuncRef
            }
            4 => {
                if ctx.table_type(0)? != ValType::FuncRef {
                    return Err(Error::Malformed("element type mismatch with table"));
                }
                validate_const_expr(&mut cursor, ctx, ValType::I32)?;
                read_elem_expressions(&mut cursor, ctx, ValType::FuncRef)?;
                ValType::FuncRef
            }
            5 | 7 => {
                let ref_type = cursor.read_ref_type()?;
                read_elem_expressions(&mut cursor, ctx, ref_type)?;
                ref_type
            }
            6 => {
                let table_idx = cursor.read_u32()?;
                validate_const_expr(&mut cursor, ctx, ValType::I32)?;
                let ref_type = cursor.read_ref_type()?;
                if ctx.table_type(table_idx)? != ref_type {
                    return Err(Error::Malformed("element type mismatch with table"));
                }
                read_elem_expressions(&mut cursor, ctx, ref_type)?;
                ref_type
            }
            _ => return Err(Error::Malformed("unsupported element segment flags")),
        };
        push_checked(&mut ctx.elems, elem_type)?;
    }
    cursor.ensure_empty()
}

fn validate_data_count_section(payload: &[u8], ctx: &mut ModuleContext) -> Result<()> {
    let mut cursor = Cursor::new(payload);
    let count = cursor.read_u32()?;
    cursor.ensure_empty()?;
    ctx.data_count = Some(count);
    Ok(())
}

fn validate_data_section(payload: &[u8], ctx: &mut ModuleContext) -> Result<()> {
    let mut cursor = Cursor::new(payload);
    let count = cursor.read_u32()?;
    if let Some(expected) = ctx.data_count
        && count != expected
    {
        return Err(Error::Malformed("data count mismatch"));
    }
    for _ in 0..count {
        match cursor.read_u32()? {
            0 => {
                ctx.require_memory(0)?;
                validate_const_expr(&mut cursor, ctx, ValType::I32)?;
            }
            1 => {}
            2 => {
                let mem_idx = cursor.read_u32()?;
                ctx.require_memory(mem_idx)?;
                validate_const_expr(&mut cursor, ctx, ValType::I32)?;
            }
            _ => return Err(Error::Malformed("unsupported data segment flags")),
        }
        let len = u32_to_usize(cursor.read_u32()?)?;
        let _ = cursor.read_bytes(len)?;
    }
    cursor.ensure_empty()
}

fn validate_custom_section(payload: &[u8]) -> Result<()> {
    let mut cursor = Cursor::new(payload);
    let _name = cursor.read_name()?;
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Operand {
    Known(ValType),
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FrameKind {
    Function,
    Block,
    Loop,
    If,
    Else,
}

#[derive(Clone, Debug)]
struct ControlFrame {
    kind: FrameKind,
    params: Vec<ValType>,
    results: Vec<ValType>,
    height: usize,
    unreachable: bool,
}

impl ControlFrame {
    fn label_types(&self) -> &[ValType] {
        match self.kind {
            FrameKind::Loop => &self.params,
            FrameKind::Function | FrameKind::Block | FrameKind::If | FrameKind::Else => {
                &self.results
            }
        }
    }
}

struct FuncValidator<'a> {
    ctx: &'a ModuleContext,
    params: &'a [ValType],
    local_runs: Vec<(u32, ValType)>,
    values: Vec<Operand>,
    controls: Vec<ControlFrame>,
}

impl<'a> FuncValidator<'a> {
    fn new(ctx: &'a ModuleContext, sig: &'a FuncType) -> Self {
        let root = ControlFrame {
            kind: FrameKind::Function,
            params: sig.params.clone(),
            results: sig.results.clone(),
            height: 0,
            unreachable: false,
        };
        Self {
            ctx,
            params: &sig.params,
            local_runs: Vec::new(),
            values: Vec::new(),
            controls: vec![root],
        }
    }

    fn read_locals(&mut self, cursor: &mut Cursor<'_>) -> Result<()> {
        let mut total = u32::try_from(self.params.len())
            .ok()
            .ok_or(Error::ValueOutOfRange("local count"))?;
        let group_count = cursor.read_u32()?;
        for _ in 0..group_count {
            let count = cursor.read_u32()?;
            let val_type = cursor.read_val_type()?;
            total = total
                .checked_add(count)
                .ok_or(Error::ValueOutOfRange("local count"))?;
            if count > 0 {
                push_checked(&mut self.local_runs, (total, val_type))?;
            }
        }
        Ok(())
    }

    fn local_type(&self, idx: u32) -> Result<ValType> {
        let idx_usize = u32_to_usize(idx)?;
        if let Some(&val_type) = self.params.get(idx_usize) {
            return Ok(val_type);
        }
        let pos = self.local_runs.partition_point(|&(end, _)| end <= idx);
        self.local_runs
            .get(pos)
            .map(|&(_, val_type)| val_type)
            .ok_or(Error::Malformed("local index out of range"))
    }

    fn top_ctrl(&self) -> Result<&ControlFrame> {
        self.controls
            .last()
            .ok_or(Error::Malformed("control stack underflow"))
    }

    fn top_ctrl_mut(&mut self) -> Result<&mut ControlFrame> {
        self.controls
            .last_mut()
            .ok_or(Error::Malformed("control stack underflow"))
    }

    fn label_frame(&self, depth: u32) -> Result<&ControlFrame> {
        let depth = u32_to_usize(depth)?;
        let len = self.controls.len();
        if depth >= len {
            return Err(Error::Malformed("branch label depth out of range"));
        }
        self.controls
            .get(len - 1 - depth)
            .ok_or(Error::Malformed("branch label depth out of range"))
    }

    fn push_opd(&mut self, opd: Operand) -> Result<()> {
        push_checked(&mut self.values, opd)
    }

    fn push_val(&mut self, val: ValType) -> Result<()> {
        self.push_opd(Operand::Known(val))
    }

    fn push_vals(&mut self, vals: &[ValType]) -> Result<()> {
        for &val in vals {
            self.push_val(val)?;
        }
        Ok(())
    }

    fn pop_opd(&mut self) -> Result<Operand> {
        let frame = self.top_ctrl()?;
        if self.values.len() == frame.height {
            if frame.unreachable {
                return Ok(Operand::Unknown);
            }
            return Err(Error::Malformed("operand stack underflow"));
        }
        self.values
            .pop()
            .ok_or(Error::Malformed("operand stack underflow"))
    }

    fn pop_val(&mut self, expected: ValType) -> Result<()> {
        match self.pop_opd()? {
            Operand::Unknown => Ok(()),
            Operand::Known(actual) if actual == expected => Ok(()),
            Operand::Known(_) => Err(Error::Malformed("operand type mismatch")),
        }
    }

    fn pop_vals(&mut self, expected: &[ValType]) -> Result<()> {
        for &val in expected.iter().rev() {
            self.pop_val(val)?;
        }
        Ok(())
    }

    fn unary(&mut self, input: ValType, output: ValType) -> Result<()> {
        self.pop_val(input)?;
        self.push_val(output)
    }

    fn binary(&mut self, left: ValType, right: ValType, output: ValType) -> Result<()> {
        self.pop_val(right)?;
        self.pop_val(left)?;
        self.push_val(output)
    }

    fn ternary(&mut self, a: ValType, b: ValType, c: ValType, output: ValType) -> Result<()> {
        self.pop_val(c)?;
        self.pop_val(b)?;
        self.pop_val(a)?;
        self.push_val(output)
    }

    fn mark_unreachable(&mut self) -> Result<()> {
        let height = {
            let frame = self.top_ctrl_mut()?;
            frame.unreachable = true;
            frame.height
        };
        self.values.truncate(height);
        Ok(())
    }

    fn resolve_block_type(&self, bt: BlockType) -> Result<(Vec<ValType>, Vec<ValType>)> {
        match bt {
            BlockType::Empty => Ok((Vec::new(), Vec::new())),
            BlockType::Value(val_type) => Ok((Vec::new(), vec![val_type])),
            BlockType::TypeIndex(idx) => {
                let sig = self.ctx.func_type(idx)?;
                Ok((sig.params.clone(), sig.results.clone()))
            }
        }
    }

    fn push_ctrl(&mut self, kind: FrameKind, bt: BlockType) -> Result<()> {
        if self.controls.len() >= MAX_CONTROL_DEPTH {
            return Err(Error::ValueOutOfRange("control nesting depth"));
        }
        let (params, results) = self.resolve_block_type(bt)?;
        self.pop_vals(&params)?;
        let height = self.values.len();
        push_checked(
            &mut self.controls,
            ControlFrame {
                kind,
                params: params.clone(),
                results,
                height,
                unreachable: false,
            },
        )?;
        self.push_vals(&params)
    }

    fn pop_ctrl(&mut self) -> Result<ControlFrame> {
        let (results, height) = {
            let frame = self.top_ctrl()?;
            (frame.results.clone(), frame.height)
        };
        self.pop_vals(&results)?;
        if self.values.len() != height {
            return Err(Error::Malformed("extra operands on stack at block end"));
        }
        self.controls
            .pop()
            .ok_or(Error::Malformed("control stack underflow"))
    }

    fn validate_memarg(
        &self,
        cursor: &mut Cursor<'_>,
        max_align: u32,
        exact_align: bool,
    ) -> Result<()> {
        let raw_align = cursor.read_u32()?;
        let (align, mem_idx) = if raw_align & 0x40 != 0 {
            let align = raw_align & !0x40;
            let mem_idx = cursor.read_u32()?;
            (align, mem_idx)
        } else {
            (raw_align, 0)
        };
        let _offset = cursor.read_u32()?;
        self.ctx.require_memory(mem_idx)?;
        if exact_align {
            if align != max_align {
                return Err(Error::Malformed(
                    "atomic instruction requires natural alignment",
                ));
            }
        } else if align > max_align {
            return Err(Error::Malformed("memory alignment exceeds natural width"));
        }
        Ok(())
    }

    fn validate_body(&mut self, body: &[u8]) -> Result<()> {
        let mut cursor = Cursor::new(body);
        self.read_locals(&mut cursor)?;
        while !self.controls.is_empty() {
            let op = cursor.read_u8()?;
            self.step(op, &mut cursor)?;
        }
        cursor.ensure_empty()
    }

    #[expect(
        clippy::too_many_lines,
        reason = "single-byte WebAssembly opcode dispatch is clearer as one exhaustive match"
    )]
    fn step(&mut self, op: u8, cursor: &mut Cursor<'_>) -> Result<()> {
        match op {
            0x00 => self.mark_unreachable(),
            0x01 => Ok(()),
            0x02 => {
                let bt = cursor.read_block_type()?;
                self.push_ctrl(FrameKind::Block, bt)
            }
            0x03 => {
                let bt = cursor.read_block_type()?;
                self.push_ctrl(FrameKind::Loop, bt)
            }
            0x04 => {
                let bt = cursor.read_block_type()?;
                self.pop_val(ValType::I32)?;
                self.push_ctrl(FrameKind::If, bt)
            }
            0x05 => {
                let frame = self.pop_ctrl()?;
                if frame.kind != FrameKind::If {
                    return Err(Error::Malformed("else without matching if"));
                }
                let height = self.values.len();
                let params = frame.params.clone();
                push_checked(
                    &mut self.controls,
                    ControlFrame {
                        kind: FrameKind::Else,
                        params: frame.params,
                        results: frame.results,
                        height,
                        unreachable: false,
                    },
                )?;
                self.push_vals(&params)
            }
            0x0B => {
                let frame = self.pop_ctrl()?;
                if frame.kind == FrameKind::If && frame.params != frame.results {
                    return Err(Error::Malformed(
                        "if block without else must have identical param and result types",
                    ));
                }
                self.push_vals(&frame.results)
            }
            0x0C => {
                let depth = cursor.read_u32()?;
                let label_types = self.label_frame(depth)?.label_types().to_vec();
                self.pop_vals(&label_types)?;
                self.mark_unreachable()
            }
            0x0D => {
                let depth = cursor.read_u32()?;
                let label_types = self.label_frame(depth)?.label_types().to_vec();
                self.pop_val(ValType::I32)?;
                self.pop_vals(&label_types)?;
                self.push_vals(&label_types)
            }
            0x0E => {
                let count = cursor.read_u32()?;
                let mut targets = Vec::new();
                for _ in 0..count {
                    push_checked(&mut targets, cursor.read_u32()?)?;
                }
                let default_depth = cursor.read_u32()?;
                self.pop_val(ValType::I32)?;
                let default_types = self.label_frame(default_depth)?.label_types().to_vec();
                for target in targets {
                    let target_types = self.label_frame(target)?.label_types().to_vec();
                    if target_types.len() != default_types.len() {
                        return Err(Error::Malformed("br_table target arity mismatch"));
                    }
                    self.pop_vals(&target_types)?;
                    self.push_vals(&target_types)?;
                }
                self.pop_vals(&default_types)?;
                self.mark_unreachable()
            }
            0x0F => {
                let results = self
                    .controls
                    .first()
                    .ok_or(Error::Malformed("missing function frame"))?
                    .results
                    .clone();
                self.pop_vals(&results)?;
                self.mark_unreachable()
            }
            0x10 => {
                let func_idx = cursor.read_u32()?;
                let sig = self.ctx.func_sig(func_idx)?;
                self.pop_vals(&sig.params)?;
                self.push_vals(&sig.results)
            }
            0x11 => {
                let type_idx = cursor.read_u32()?;
                let table_idx = cursor.read_u32()?;
                if self.ctx.table_type(table_idx)? != ValType::FuncRef {
                    return Err(Error::Malformed("call_indirect requires funcref table"));
                }
                let sig = self.ctx.func_type(type_idx)?;
                self.pop_val(ValType::I32)?;
                self.pop_vals(&sig.params)?;
                self.push_vals(&sig.results)
            }
            0x12 => {
                let func_idx = cursor.read_u32()?;
                let sig = self.ctx.func_sig(func_idx)?;
                let func_results = &self
                    .controls
                    .first()
                    .ok_or(Error::Malformed("missing function frame"))?
                    .results;
                if &sig.results != func_results {
                    return Err(Error::Malformed("return_call result type mismatch"));
                }
                self.pop_vals(&sig.params)?;
                self.mark_unreachable()
            }
            0x13 => {
                let type_idx = cursor.read_u32()?;
                let table_idx = cursor.read_u32()?;
                if self.ctx.table_type(table_idx)? != ValType::FuncRef {
                    return Err(Error::Malformed(
                        "return_call_indirect requires funcref table",
                    ));
                }
                let sig = self.ctx.func_type(type_idx)?;
                let func_results = &self
                    .controls
                    .first()
                    .ok_or(Error::Malformed("missing function frame"))?
                    .results;
                if &sig.results != func_results {
                    return Err(Error::Malformed(
                        "return_call_indirect result type mismatch",
                    ));
                }
                self.pop_val(ValType::I32)?;
                self.pop_vals(&sig.params)?;
                self.mark_unreachable()
            }
            0x1A => {
                let _ = self.pop_opd()?;
                Ok(())
            }
            0x1B => {
                self.pop_val(ValType::I32)?;
                let t2 = self.pop_opd()?;
                let t1 = self.pop_opd()?;
                if matches!(t1, Operand::Known(v) if v.is_ref())
                    || matches!(t2, Operand::Known(v) if v.is_ref())
                {
                    return Err(Error::Malformed(
                        "untyped select cannot operate on reference types",
                    ));
                }
                let unified = match (t1, t2) {
                    (Operand::Unknown, other) | (other, Operand::Unknown) => other,
                    (Operand::Known(a), Operand::Known(b)) if a == b => Operand::Known(a),
                    _ => return Err(Error::Malformed("select operand type mismatch")),
                };
                self.push_opd(unified)
            }
            0x1C => {
                if cursor.read_u32()? != 1 {
                    return Err(Error::Malformed("typed select requires exactly one type"));
                }
                let val_type = cursor.read_val_type()?;
                self.pop_val(ValType::I32)?;
                self.pop_val(val_type)?;
                self.pop_val(val_type)?;
                self.push_val(val_type)
            }
            0x20 => {
                let val_type = self.local_type(cursor.read_u32()?)?;
                self.push_val(val_type)
            }
            0x21 => {
                let val_type = self.local_type(cursor.read_u32()?)?;
                self.pop_val(val_type)
            }
            0x22 => {
                let val_type = self.local_type(cursor.read_u32()?)?;
                self.unary(val_type, val_type)
            }
            0x23 => {
                let global = self.ctx.global(cursor.read_u32()?)?;
                self.push_val(global.val_type)
            }
            0x24 => {
                let global = self.ctx.global(cursor.read_u32()?)?;
                if !global.mutable {
                    return Err(Error::Malformed("cannot mutate immutable global"));
                }
                self.pop_val(global.val_type)
            }
            0x25 => {
                let table_type = self.ctx.table_type(cursor.read_u32()?)?;
                self.unary(ValType::I32, table_type)
            }
            0x26 => {
                let table_type = self.ctx.table_type(cursor.read_u32()?)?;
                self.pop_val(table_type)?;
                self.pop_val(ValType::I32)
            }
            0x28 => {
                self.validate_memarg(cursor, 2, false)?;
                self.unary(ValType::I32, ValType::I32)
            }
            0x29 => {
                self.validate_memarg(cursor, 3, false)?;
                self.unary(ValType::I32, ValType::I64)
            }
            0x2A => {
                self.validate_memarg(cursor, 2, false)?;
                self.unary(ValType::I32, ValType::F32)
            }
            0x2B => {
                self.validate_memarg(cursor, 3, false)?;
                self.unary(ValType::I32, ValType::F64)
            }
            0x2C | 0x2D => {
                self.validate_memarg(cursor, 0, false)?;
                self.unary(ValType::I32, ValType::I32)
            }
            0x2E | 0x2F => {
                self.validate_memarg(cursor, 1, false)?;
                self.unary(ValType::I32, ValType::I32)
            }
            0x30 | 0x31 => {
                self.validate_memarg(cursor, 0, false)?;
                self.unary(ValType::I32, ValType::I64)
            }
            0x32 | 0x33 => {
                self.validate_memarg(cursor, 1, false)?;
                self.unary(ValType::I32, ValType::I64)
            }
            0x34 | 0x35 => {
                self.validate_memarg(cursor, 2, false)?;
                self.unary(ValType::I32, ValType::I64)
            }
            0x36 => {
                self.validate_memarg(cursor, 2, false)?;
                self.pop_val(ValType::I32)?;
                self.pop_val(ValType::I32)
            }
            0x37 => {
                self.validate_memarg(cursor, 3, false)?;
                self.pop_val(ValType::I64)?;
                self.pop_val(ValType::I32)
            }
            0x38 => {
                self.validate_memarg(cursor, 2, false)?;
                self.pop_val(ValType::F32)?;
                self.pop_val(ValType::I32)
            }
            0x39 => {
                self.validate_memarg(cursor, 3, false)?;
                self.pop_val(ValType::F64)?;
                self.pop_val(ValType::I32)
            }
            0x3A => {
                self.validate_memarg(cursor, 0, false)?;
                self.pop_val(ValType::I32)?;
                self.pop_val(ValType::I32)
            }
            0x3B => {
                self.validate_memarg(cursor, 1, false)?;
                self.pop_val(ValType::I32)?;
                self.pop_val(ValType::I32)
            }
            0x3C => {
                self.validate_memarg(cursor, 0, false)?;
                self.pop_val(ValType::I64)?;
                self.pop_val(ValType::I32)
            }
            0x3D => {
                self.validate_memarg(cursor, 1, false)?;
                self.pop_val(ValType::I64)?;
                self.pop_val(ValType::I32)
            }
            0x3E => {
                self.validate_memarg(cursor, 2, false)?;
                self.pop_val(ValType::I64)?;
                self.pop_val(ValType::I32)
            }
            0x3F => {
                self.ctx.require_memory(cursor.read_u32()?)?;
                self.push_val(ValType::I32)
            }
            0x40 => {
                self.ctx.require_memory(cursor.read_u32()?)?;
                self.unary(ValType::I32, ValType::I32)
            }
            0x41 => {
                let _ = cursor.read_i32()?;
                self.push_val(ValType::I32)
            }
            0x42 => {
                let _ = cursor.read_i64()?;
                self.push_val(ValType::I64)
            }
            0x43 => {
                let _ = cursor.read_bytes(4)?;
                self.push_val(ValType::F32)
            }
            0x44 => {
                let _ = cursor.read_bytes(8)?;
                self.push_val(ValType::F64)
            }
            0x45 | 0x67..=0x69 | 0xC0 | 0xC1 => self.unary(ValType::I32, ValType::I32),
            0x46..=0x4F | 0x6A..=0x78 => self.binary(ValType::I32, ValType::I32, ValType::I32),
            0x50 | 0xA7 => self.unary(ValType::I64, ValType::I32),
            0x51..=0x5A => self.binary(ValType::I64, ValType::I64, ValType::I32),
            0x5B..=0x60 => self.binary(ValType::F32, ValType::F32, ValType::I32),
            0x61..=0x66 => self.binary(ValType::F64, ValType::F64, ValType::I32),
            0x79..=0x7B | 0xC2..=0xC4 => self.unary(ValType::I64, ValType::I64),
            0x7C..=0x8A => self.binary(ValType::I64, ValType::I64, ValType::I64),
            0x8B..=0x91 => self.unary(ValType::F32, ValType::F32),
            0x92..=0x98 => self.binary(ValType::F32, ValType::F32, ValType::F32),
            0x99..=0x9F => self.unary(ValType::F64, ValType::F64),
            0xA0..=0xA6 => self.binary(ValType::F64, ValType::F64, ValType::F64),
            0xA8 | 0xA9 | 0xBC => self.unary(ValType::F32, ValType::I32),
            0xAA | 0xAB => self.unary(ValType::F64, ValType::I32),
            0xAC | 0xAD => self.unary(ValType::I32, ValType::I64),
            0xAE | 0xAF => self.unary(ValType::F32, ValType::I64),
            0xB0 | 0xB1 | 0xBD => self.unary(ValType::F64, ValType::I64),
            0xB2 | 0xB3 | 0xBE => self.unary(ValType::I32, ValType::F32),
            0xB4 | 0xB5 => self.unary(ValType::I64, ValType::F32),
            0xB6 => self.unary(ValType::F64, ValType::F32),
            0xB7 | 0xB8 => self.unary(ValType::I32, ValType::F64),
            0xB9 | 0xBA | 0xBF => self.unary(ValType::I64, ValType::F64),
            0xBB => self.unary(ValType::F32, ValType::F64),
            0xD0 => {
                let ref_type = cursor.read_ref_type()?;
                self.push_val(ref_type)
            }
            0xD1 => {
                let opd = self.pop_opd()?;
                if matches!(opd, Operand::Known(v) if !v.is_ref()) {
                    return Err(Error::Malformed("ref.is_null requires a reference operand"));
                }
                self.push_val(ValType::I32)
            }
            0xD2 => {
                let func_idx = cursor.read_u32()?;
                let _ = self.ctx.func_sig(func_idx)?;
                if !self.ctx.declared_funcs.contains(&func_idx) {
                    return Err(Error::Malformed("undeclared function reference"));
                }
                self.push_val(ValType::FuncRef)
            }
            0xFC => self.step_fc(cursor),
            0xFD => self.step_fd(cursor),
            0xFE => self.step_fe(cursor),
            _ => Err(Error::Malformed("invalid WebAssembly opcode")),
        }
    }

    fn step_fc(&mut self, cursor: &mut Cursor<'_>) -> Result<()> {
        match cursor.read_u32()? {
            0 | 1 => self.unary(ValType::F32, ValType::I32),
            2 | 3 => self.unary(ValType::F64, ValType::I32),
            4 | 5 => self.unary(ValType::F32, ValType::I64),
            6 | 7 => self.unary(ValType::F64, ValType::I64),
            8 => {
                let data_idx = cursor.read_u32()?;
                let mem_idx = cursor.read_u32()?;
                self.ctx.require_data(data_idx)?;
                self.ctx.require_memory(mem_idx)?;
                self.pop_vals(&[ValType::I32, ValType::I32, ValType::I32])
            }
            9 => {
                let data_idx = cursor.read_u32()?;
                self.ctx.require_data(data_idx)
            }
            10 => {
                let dst_mem = cursor.read_u32()?;
                let src_mem = cursor.read_u32()?;
                self.ctx.require_memory(dst_mem)?;
                self.ctx.require_memory(src_mem)?;
                self.pop_vals(&[ValType::I32, ValType::I32, ValType::I32])
            }
            11 => {
                let mem_idx = cursor.read_u32()?;
                self.ctx.require_memory(mem_idx)?;
                self.pop_vals(&[ValType::I32, ValType::I32, ValType::I32])
            }
            12 => {
                let elem_idx = cursor.read_u32()?;
                let table_idx = cursor.read_u32()?;
                if self.ctx.elem_type(elem_idx)? != self.ctx.table_type(table_idx)? {
                    return Err(Error::Malformed("table.init element/table type mismatch"));
                }
                self.pop_vals(&[ValType::I32, ValType::I32, ValType::I32])
            }
            13 => {
                let elem_idx = cursor.read_u32()?;
                let _ = self.ctx.elem_type(elem_idx)?;
                Ok(())
            }
            14 => {
                let dst_table = cursor.read_u32()?;
                let src_table = cursor.read_u32()?;
                if self.ctx.table_type(dst_table)? != self.ctx.table_type(src_table)? {
                    return Err(Error::Malformed("table.copy table type mismatch"));
                }
                self.pop_vals(&[ValType::I32, ValType::I32, ValType::I32])
            }
            15 => {
                let table_type = self.ctx.table_type(cursor.read_u32()?)?;
                self.binary(table_type, ValType::I32, ValType::I32)
            }
            16 => {
                let _ = self.ctx.table_type(cursor.read_u32()?)?;
                self.push_val(ValType::I32)
            }
            17 => {
                let table_type = self.ctx.table_type(cursor.read_u32()?)?;
                self.pop_vals(&[ValType::I32, table_type, ValType::I32])
            }
            _ => Err(Error::Malformed("invalid 0xFC opcode")),
        }
    }

    fn require_lane(cursor: &mut Cursor<'_>, limit: u8) -> Result<()> {
        if cursor.read_u8()? < limit {
            Ok(())
        } else {
            Err(Error::Malformed("SIMD lane index out of range"))
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "SIMD opcode table maps each W3C 0xFD sub-opcode directly to its operand signature"
    )]
    fn step_fd(&mut self, cursor: &mut Cursor<'_>) -> Result<()> {
        let sub = cursor.read_u32()?;
        match sub {
            0x00 => {
                self.validate_memarg(cursor, 4, false)?;
                self.unary(ValType::I32, ValType::V128)
            }
            0x01..=0x06 | 0x0A | 0x5D => {
                self.validate_memarg(cursor, 3, false)?;
                self.unary(ValType::I32, ValType::V128)
            }
            0x07 => {
                self.validate_memarg(cursor, 0, false)?;
                self.unary(ValType::I32, ValType::V128)
            }
            0x08 => {
                self.validate_memarg(cursor, 1, false)?;
                self.unary(ValType::I32, ValType::V128)
            }
            0x09 | 0x5C => {
                self.validate_memarg(cursor, 2, false)?;
                self.unary(ValType::I32, ValType::V128)
            }
            0x0B => {
                self.validate_memarg(cursor, 4, false)?;
                self.pop_val(ValType::V128)?;
                self.pop_val(ValType::I32)
            }
            0x0C => {
                let _ = cursor.read_bytes(16)?;
                self.push_val(ValType::V128)
            }
            0x0D => {
                let lanes = cursor.read_bytes(16)?;
                if lanes.iter().any(|&lane| lane >= 32) {
                    return Err(Error::Malformed("i8x16.shuffle lane index out of range"));
                }
                self.binary(ValType::V128, ValType::V128, ValType::V128)
            }
            0x0F..=0x11 => self.unary(ValType::I32, ValType::V128),
            0x12 => self.unary(ValType::I64, ValType::V128),
            0x13 => self.unary(ValType::F32, ValType::V128),
            0x14 => self.unary(ValType::F64, ValType::V128),
            0x15 | 0x16 => {
                Self::require_lane(cursor, 16)?;
                self.unary(ValType::V128, ValType::I32)
            }
            0x17 => {
                Self::require_lane(cursor, 16)?;
                self.binary(ValType::V128, ValType::I32, ValType::V128)
            }
            0x18 | 0x19 => {
                Self::require_lane(cursor, 8)?;
                self.unary(ValType::V128, ValType::I32)
            }
            0x1A => {
                Self::require_lane(cursor, 8)?;
                self.binary(ValType::V128, ValType::I32, ValType::V128)
            }
            0x1B => {
                Self::require_lane(cursor, 4)?;
                self.unary(ValType::V128, ValType::I32)
            }
            0x1C => {
                Self::require_lane(cursor, 4)?;
                self.binary(ValType::V128, ValType::I32, ValType::V128)
            }
            0x1D => {
                Self::require_lane(cursor, 2)?;
                self.unary(ValType::V128, ValType::I64)
            }
            0x1E => {
                Self::require_lane(cursor, 2)?;
                self.binary(ValType::V128, ValType::I64, ValType::V128)
            }
            0x1F => {
                Self::require_lane(cursor, 4)?;
                self.unary(ValType::V128, ValType::F32)
            }
            0x20 => {
                Self::require_lane(cursor, 4)?;
                self.binary(ValType::V128, ValType::F32, ValType::V128)
            }
            0x21 => {
                Self::require_lane(cursor, 2)?;
                self.unary(ValType::V128, ValType::F64)
            }
            0x22 => {
                Self::require_lane(cursor, 2)?;
                self.binary(ValType::V128, ValType::F64, ValType::V128)
            }
            0x54..=0x57 => {
                let (align, limit) = match sub {
                    0x54 => (0, 16),
                    0x55 => (1, 8),
                    0x56 => (2, 4),
                    _ => (3, 2),
                };
                self.validate_memarg(cursor, align, false)?;
                Self::require_lane(cursor, limit)?;
                self.binary(ValType::I32, ValType::V128, ValType::V128)
            }
            0x58..=0x5B => {
                let (align, limit) = match sub {
                    0x58 => (0, 16),
                    0x59 => (1, 8),
                    0x5A => (2, 4),
                    _ => (3, 2),
                };
                self.validate_memarg(cursor, align, false)?;
                Self::require_lane(cursor, limit)?;
                self.pop_val(ValType::V128)?;
                self.pop_val(ValType::I32)
            }
            // v128 -> i32 predicates and bitmasks
            0x53 | 0x63 | 0x64 | 0x83 | 0x84 | 0xA3 | 0xA4 | 0xC3 | 0xC4 => {
                self.unary(ValType::V128, ValType::I32)
            }
            // (v128, i32) -> v128 vector shifts
            0x6B..=0x6D | 0x8B..=0x8D | 0xAB..=0xAD | 0xCB..=0xCD => {
                self.binary(ValType::V128, ValType::I32, ValType::V128)
            }
            // (v128, v128, v128) -> v128 ternary ops (bitselect + relaxed madd/laneselect/dot_add)
            0x52 | 0x105..=0x10C | 0x113 => {
                self.ternary(ValType::V128, ValType::V128, ValType::V128, ValType::V128)
            }
            // v128 -> v128 unary ops
            0x4D
            | 0x5E..=0x62
            | 0x67..=0x6A
            | 0x74..=0x75
            | 0x7A
            | 0x7C..=0x81
            | 0x87..=0x8A
            | 0x94
            | 0xA0..=0xA1
            | 0xA7..=0xAA
            | 0xC0..=0xC1
            | 0xC7..=0xCA
            | 0xE0..=0xE1
            | 0xE3
            | 0xEC..=0xED
            | 0xEF
            | 0xF8..=0xFF
            | 0x101..=0x104 => self.unary(ValType::V128, ValType::V128),
            // (v128, v128) -> v128 binary ops
            0x0E
            | 0x23..=0x4C
            | 0x4E..=0x51
            | 0x65..=0x66
            | 0x6E..=0x73
            | 0x76..=0x79
            | 0x7B
            | 0x82
            | 0x85..=0x86
            | 0x8E..=0x93
            | 0x95..=0x99
            | 0x9B..=0x9F
            | 0xAE
            | 0xB1
            | 0xB5..=0xBA
            | 0xBC..=0xBF
            | 0xCE
            | 0xD1
            | 0xD5..=0xDF
            | 0xE4..=0xEB
            | 0xF0..=0xF7
            | 0x100
            | 0x10D..=0x112 => self.binary(ValType::V128, ValType::V128, ValType::V128),
            _ => Err(Error::Malformed("invalid 0xFD SIMD opcode")),
        }
    }

    fn step_fe(&mut self, cursor: &mut Cursor<'_>) -> Result<()> {
        let sub = cursor.read_u32()?;
        match sub {
            0x00 => {
                self.validate_memarg(cursor, 2, true)?;
                self.binary(ValType::I32, ValType::I32, ValType::I32)
            }
            0x01 => {
                self.validate_memarg(cursor, 2, true)?;
                self.ternary(ValType::I32, ValType::I32, ValType::I64, ValType::I32)
            }
            0x02 => {
                self.validate_memarg(cursor, 3, true)?;
                self.ternary(ValType::I32, ValType::I64, ValType::I64, ValType::I32)
            }
            0x03 => {
                if cursor.read_u8()? != 0x00 {
                    return Err(Error::Malformed("atomic.fence immediate must be zero"));
                }
                Ok(())
            }
            0x10..=0x16 => {
                let (align, output) = atomic_width_and_type(sub - 0x10);
                self.validate_memarg(cursor, align, true)?;
                self.unary(ValType::I32, output)
            }
            0x17..=0x1D => {
                let (align, value_type) = atomic_width_and_type(sub - 0x17);
                self.validate_memarg(cursor, align, true)?;
                self.pop_val(value_type)?;
                self.pop_val(ValType::I32)
            }
            0x1E..=0x47 => {
                let (align, value_type) = atomic_width_and_type((sub - 0x1E) % 7);
                self.validate_memarg(cursor, align, true)?;
                self.binary(ValType::I32, value_type, value_type)
            }
            0x48..=0x4E => {
                let (align, value_type) = atomic_width_and_type(sub - 0x48);
                self.validate_memarg(cursor, align, true)?;
                self.ternary(ValType::I32, value_type, value_type, value_type)
            }
            _ => Err(Error::Malformed("invalid 0xFE atomic opcode")),
        }
    }
}

const fn atomic_width_and_type(slot: u32) -> (u32, ValType) {
    match slot {
        0 => (2, ValType::I32),
        1 => (3, ValType::I64),
        2 => (0, ValType::I32),
        3 => (1, ValType::I32),
        4 => (0, ValType::I64),
        5 => (1, ValType::I64),
        _ => (2, ValType::I64),
    }
}

fn validate_code_section(payload: &[u8], ctx: &ModuleContext) -> Result<()> {
    let mut cursor = Cursor::new(payload);
    let count = u32_to_usize(cursor.read_u32()?)?;
    if count != ctx.defined_func_types.len() {
        return Err(Error::Malformed("function/code section count mismatch"));
    }
    for &type_idx in &ctx.defined_func_types {
        let body_len = u32_to_usize(cursor.read_u32()?)?;
        let body = cursor.read_bytes(body_len)?;
        let sig = ctx.func_type(type_idx)?;
        let mut validator = FuncValidator::new(ctx, sig);
        validator.validate_body(body)?;
    }
    cursor.ensure_empty()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SectionId {
    Custom,
    Type,
    Import,
    Function,
    Table,
    Memory,
    Global,
    Export,
    Start,
    Element,
    Code,
    Data,
    DataCount,
}

impl SectionId {
    const fn from_byte(id: u8) -> Option<Self> {
        match id {
            SECTION_CUSTOM => Some(Self::Custom),
            SECTION_TYPE => Some(Self::Type),
            SECTION_IMPORT => Some(Self::Import),
            SECTION_FUNCTION => Some(Self::Function),
            SECTION_TABLE => Some(Self::Table),
            SECTION_MEMORY => Some(Self::Memory),
            SECTION_GLOBAL => Some(Self::Global),
            SECTION_EXPORT => Some(Self::Export),
            SECTION_START => Some(Self::Start),
            SECTION_ELEMENT => Some(Self::Element),
            SECTION_CODE => Some(Self::Code),
            SECTION_DATA => Some(Self::Data),
            SECTION_DATA_COUNT => Some(Self::DataCount),
            _ => None,
        }
    }
}

/// Validates a wasm32 binary module.
pub(crate) fn validate_module(bytes: &[u8]) -> Result<()> {
    let mut cursor = Cursor::new(bytes);
    if cursor.read_bytes(4)? != WASM_MAGIC {
        return Err(Error::Malformed("bad wasm magic"));
    }
    if cursor.read_bytes(4)? != WASM_VERSION {
        return Err(Error::Malformed("unsupported wasm version"));
    }

    let mut ctx = ModuleContext::new();
    let mut last_rank: u8 = 0;
    let mut saw_code = false;
    let mut saw_data = false;

    while cursor.remaining() > 0 {
        let id = cursor.read_u8()?;
        let section_id = SectionId::from_byte(id).ok_or(Error::Malformed("bad section id"))?;
        let rank = section_rank(id);
        if section_id != SectionId::Custom {
            if rank <= last_rank {
                return Err(Error::Malformed("sections out of order"));
            }
            last_rank = rank;
        }
        let size = u32_to_usize(cursor.read_u32()?)?;
        let payload = cursor.read_bytes(size)?;

        match section_id {
            SectionId::Custom => validate_custom_section(payload)?,
            SectionId::Type => validate_type_section(payload, &mut ctx)?,
            SectionId::Import => validate_import_section(payload, &mut ctx)?,
            SectionId::Function => validate_function_section(payload, &mut ctx)?,
            SectionId::Table => validate_table_section(payload, &mut ctx)?,
            SectionId::Memory => validate_memory_section(payload, &mut ctx)?,
            SectionId::Global => validate_global_section(payload, &mut ctx)?,
            SectionId::Export => validate_export_section(payload, &mut ctx)?,
            SectionId::Start => validate_start_section(payload, &ctx)?,
            SectionId::Element => validate_element_section(payload, &mut ctx)?,
            SectionId::DataCount => validate_data_count_section(payload, &mut ctx)?,
            SectionId::Code => {
                validate_code_section(payload, &ctx)?;
                saw_code = true;
            }
            SectionId::Data => {
                validate_data_section(payload, &mut ctx)?;
                saw_data = true;
            }
        }
    }

    if !ctx.defined_func_types.is_empty() && !saw_code {
        return Err(Error::Malformed(
            "function section has definitions but code section is absent",
        ));
    }
    if ctx.data_count.is_some_and(|count| count != 0) && !saw_data {
        return Err(Error::Malformed(
            "data count is nonzero but data section is absent",
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consts::VAL_I32;

    fn push_u32(out: &mut Vec<u8>, mut value: u32) {
        loop {
            let mut byte = (value & 0x7F).to_le_bytes()[0];
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    fn section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
        out.push(id);
        push_u32(out, u32::try_from(payload.len()).unwrap());
        out.extend_from_slice(payload);
    }

    fn module_with(sections: &[(u8, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&WASM_MAGIC);
        out.extend_from_slice(&WASM_VERSION);
        for &(id, payload) in sections {
            section(&mut out, id, payload);
        }
        out
    }

    fn single_func_module(
        params: &[u8],
        results: &[u8],
        extra_sections: &[(u8, &[u8])],
        locals: &[(u32, u8)],
        code: &[u8],
    ) -> Vec<u8> {
        let mut types = Vec::new();
        push_u32(&mut types, 1);
        types.push(TYPE_FUNC);
        push_u32(&mut types, u32::try_from(params.len()).unwrap());
        types.extend_from_slice(params);
        push_u32(&mut types, u32::try_from(results.len()).unwrap());
        types.extend_from_slice(results);

        let funcs = [1_u8, 0];

        let mut body = Vec::new();
        push_u32(&mut body, u32::try_from(locals.len()).unwrap());
        for &(count, ty) in locals {
            push_u32(&mut body, count);
            body.push(ty);
        }
        body.extend_from_slice(code);

        let mut code_sec = Vec::new();
        push_u32(&mut code_sec, 1);
        push_u32(&mut code_sec, u32::try_from(body.len()).unwrap());
        code_sec.extend_from_slice(&body);

        let mut all = Vec::new();
        all.push((SECTION_TYPE, types.as_slice()));
        all.push((SECTION_FUNCTION, funcs.as_slice()));
        all.extend_from_slice(extra_sections);
        all.push((SECTION_CODE, code_sec.as_slice()));
        all.sort_by_key(|&(id, _)| section_rank(id));
        module_with(&all)
    }

    #[test]
    fn leb128_and_block_type_decoders_enforce_exact_widths() {
        let mut c = Cursor::new(&[0xFF, 0xFF, 0xFF, 0xFF, 0x0F]);
        assert_eq!(c.read_u32().unwrap(), u32::MAX);
        assert!(
            Cursor::new(&[0xFF, 0xFF, 0xFF, 0xFF, 0x10])
                .read_u32()
                .is_err()
        );
        assert!(
            Cursor::new(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x00])
                .read_u32()
                .is_err()
        );

        let mut c = Cursor::new(&[0x80, 0x80, 0x80, 0x80, 0x78]);
        assert_eq!(c.read_i32().unwrap(), i32::MIN);
        let mut c = Cursor::new(&[0xFF, 0xFF, 0xFF, 0xFF, 0x07]);
        assert_eq!(c.read_i32().unwrap(), i32::MAX);
        assert!(
            Cursor::new(&[0x80, 0x80, 0x80, 0x80, 0x08])
                .read_i32()
                .is_err()
        );
        assert!(
            Cursor::new(&[0x80, 0x80, 0x80, 0x80, 0x70])
                .read_i32()
                .is_err()
        );

        let mut c = Cursor::new(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7F]);
        assert_eq!(c.read_i64().unwrap(), i64::MIN);
        let mut c = Cursor::new(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]);
        assert_eq!(c.read_i64().unwrap(), i64::MAX);
        assert!(
            Cursor::new(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01])
                .read_i64()
                .is_err()
        );
        assert!(
            Cursor::new(&[
                0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00
            ])
            .read_i64()
            .is_err()
        );

        assert_eq!(
            Cursor::new(&[0x40]).read_block_type().unwrap(),
            BlockType::Empty
        );
        assert_eq!(
            Cursor::new(&[0x7F]).read_block_type().unwrap(),
            BlockType::Value(ValType::I32)
        );
        assert_eq!(
            Cursor::new(&[0x03]).read_block_type().unwrap(),
            BlockType::TypeIndex(3)
        );
        assert_eq!(
            Cursor::new(&[0x80, 0x00]).read_block_type().unwrap(),
            BlockType::TypeIndex(0)
        );
        assert_eq!(
            Cursor::new(&[0xFF, 0xFF, 0xFF, 0xFF, 0x0F])
                .read_block_type()
                .unwrap(),
            BlockType::TypeIndex(u32::MAX)
        );
        assert!(Cursor::new(&[0x41]).read_block_type().is_err());
        assert!(Cursor::new(&[0xC0, 0x7F]).read_block_type().is_err());
        assert!(
            Cursor::new(&[0x80, 0x80, 0x80, 0x80, 0x10])
                .read_block_type()
                .is_err()
        );
    }

    #[test]
    fn validates_control_flow_polymorphism_and_tail_calls() {
        // Multi-value block, loop, if/else, br, br_if, br_table, return, call, call_indirect.
        let types = [
            2_u8, TYPE_FUNC, 1, 0x7F, 1, 0x7F, // type 0: (i32) -> (i32)
            TYPE_FUNC, 0, 0, // type 1: () -> ()
        ];
        let funcs = [1_u8, 0];
        let tables = [1_u8, 0x70, 0x00, 1];
        let body = [
            0_u8, // 0 locals
            0x01, // nop
            0x20, 0, // local.get 0
            0x02, 0, // block (type 0: i32 -> i32)
            0x03, 0, // loop (type 0: i32 -> i32)
            0x20, 0, // local.get 0
            0x0D, 0, // br_if 0 (loop)
            0x20, 0, // local.get 0
            0x04, 0, // if (type 0: i32 -> i32)
            0x0C, 2,    // br 2 (outer block)
            0x05, // else
            0x0F, // return
            0x0B, // end if
            0x0B, // end loop
            0x0B, // end block
            0x20, 0, // local.get 0 (table index)
            0x11, 0, 0, // call_indirect type 0 table 0
            0x10, 0, // call 0
            0x20, 0, // local.get 0
            0x0E, 1, 0, 0,    // br_table [0] 0
            0x00, // unreachable
            0x0B, // end func
        ];
        let mut code = Vec::new();
        push_u32(&mut code, 1);
        push_u32(&mut code, u32::try_from(body.len()).unwrap());
        code.extend_from_slice(&body);
        assert!(
            validate_module(&module_with(&[
                (SECTION_TYPE, &types),
                (SECTION_FUNCTION, &funcs),
                (SECTION_TABLE, &tables),
                (SECTION_CODE, &code),
            ]))
            .is_ok()
        );

        // Tail calls: return_call and return_call_indirect.
        let tail_ok = single_func_module(
            &[VAL_I32],
            &[VAL_I32],
            &[(SECTION_TABLE, &[1, 0x70, 0, 1])],
            &[],
            &[0x20, 0, 0x12, 0, 0x20, 0, 0x20, 0, 0x13, 0, 0, 0x0B],
        );
        assert!(validate_module(&tail_ok).is_ok());

        // return_call with mismatched return type must fail.
        let bad_tail_types = [
            2_u8, TYPE_FUNC, 0, 1, 0x7F, // type 0: () -> i32
            TYPE_FUNC, 0, 1, 0x7E, // type 1: () -> i64
        ];
        let bad_tail_funcs = [2_u8, 0, 1];
        let bad_tail_code = [
            2_u8, // 2 bodies
            4, 0, 0x12, 1, 0x0B, // func 0: return_call 1 (mismatch!)
            4, 0, 0x42, 0, 0x0B, // func 1: i64.const 0
        ];
        assert!(
            validate_module(&module_with(&[
                (SECTION_TYPE, &bad_tail_types),
                (SECTION_FUNCTION, &bad_tail_funcs),
                (SECTION_CODE, &bad_tail_code),
            ]))
            .is_err()
        );

        // If without else where param != result must fail.
        let bad_if = single_func_module(
            &[],
            &[VAL_I32],
            &[],
            &[],
            &[0x41, 1, 0x04, 0x7F, 0x41, 0, 0x0B, 0x0B],
        );
        assert!(validate_module(&bad_if).is_err());

        // Else without if must fail.
        let bad_else = single_func_module(&[], &[], &[], &[], &[0x05, 0x0B]);
        assert!(validate_module(&bad_else).is_err());

        // Polymorphic br_table with mismatched target types must fail.
        let bad_br_table = single_func_module(
            &[],
            &[VAL_I32],
            &[],
            &[],
            &[0x02, 0x7E, 0x00, 0x0E, 1, 0, 1, 0x0B, 0x1A, 0x41, 0, 0x0B],
        );
        assert!(validate_module(&bad_br_table).is_err());

        // Extra operands at end must fail.
        let extra = single_func_module(&[], &[], &[], &[], &[0x41, 0, 0x0B]);
        assert!(validate_module(&extra).is_err());

        // Underflow must fail.
        let underflow = single_func_module(&[], &[VAL_I32], &[], &[], &[0x0B]);
        assert!(validate_module(&underflow).is_err());

        // Excessive control nesting depth must fail.
        let mut deep = Vec::new();
        for _ in 0..=MAX_CONTROL_DEPTH {
            deep.extend_from_slice(&[0x02, 0x40]);
        }
        deep.extend(core::iter::repeat_n(0x0B, MAX_CONTROL_DEPTH + 2));
        assert!(validate_module(&single_func_module(&[], &[], &[], &[], &deep)).is_err());
    }

    #[test]
    fn validates_select_locals_globals_tables_and_references() {
        // Untyped select accepts numeric, rejects funcref; typed select accepts funcref.
        let select_num = single_func_module(
            &[],
            &[VAL_I32],
            &[],
            &[],
            &[0x41, 1, 0x41, 2, 0x41, 0, 0x1B, 0x0B],
        );
        assert!(validate_module(&select_num).is_ok());

        let select_ref_untyped = single_func_module(
            &[],
            &[0x70],
            &[],
            &[],
            &[0xD0, 0x70, 0xD0, 0x70, 0x41, 0, 0x1B, 0x0B],
        );
        assert!(validate_module(&select_ref_untyped).is_err());

        let select_ref_typed = single_func_module(
            &[],
            &[0x70],
            &[],
            &[],
            &[0xD0, 0x70, 0xD0, 0x70, 0x41, 0, 0x1C, 1, 0x70, 0x0B],
        );
        assert!(validate_module(&select_ref_typed).is_ok());

        let select_typed_arity2 =
            single_func_module(&[], &[], &[], &[], &[0x00, 0x1C, 2, 0x7F, 0x7F, 0x0B]);
        assert!(validate_module(&select_typed_arity2).is_err());

        // Locals run-length lookup (including large count without OOM) and bounds check.
        let big_locals = single_func_module(
            &[VAL_I32],
            &[0x7E],
            &[],
            &[(100_000, 0x7E)],
            &[
                0x20, 0, 0x21, 0, 0x20, 0, 0x22, 0, 0x1A, 0x20, 0xA0, 0x8D, 0x06, 0x0B,
            ],
        );
        assert!(validate_module(&big_locals).is_ok());

        let oob_local = single_func_module(&[], &[], &[], &[(1, VAL_I32)], &[0x20, 1, 0x1A, 0x0B]);
        assert!(validate_module(&oob_local).is_err());

        // Immutable global.set fails; mutable global.set succeeds.
        let mut_global = [1_u8, VAL_I32, 1, 0x41, 0, 0x0B];
        let immut_global = [1_u8, VAL_I32, 0, 0x41, 0, 0x0B];
        let global_set = [0x23, 0, 0x24, 0, 0x0B];
        assert!(
            validate_module(&single_func_module(
                &[],
                &[],
                &[(SECTION_GLOBAL, &mut_global)],
                &[],
                &global_set
            ))
            .is_ok()
        );
        assert!(
            validate_module(&single_func_module(
                &[],
                &[],
                &[(SECTION_GLOBAL, &immut_global)],
                &[],
                &global_set
            ))
            .is_err()
        );

        // ref.func requires declaration (export / element / global); ref.is_null requires ref.
        let undeclared_ref_func = single_func_module(&[], &[0x70], &[], &[], &[0xD2, 0, 0x0B]);
        assert!(validate_module(&undeclared_ref_func).is_err());

        let export_func0 = [1_u8, 1, b'f', DESC_FUNC, 0];
        let declared_ref_func = single_func_module(
            &[],
            &[VAL_I32],
            &[(SECTION_EXPORT, &export_func0)],
            &[],
            &[0xD2, 0, 0xD1, 0x0B],
        );
        assert!(validate_module(&declared_ref_func).is_ok());

        let bad_is_null = single_func_module(&[], &[VAL_I32], &[], &[], &[0x41, 0, 0xD1, 0x0B]);
        assert!(validate_module(&bad_is_null).is_err());

        // table.get / table.set.
        let table_sec = [1_u8, 0x6F, 0x00, 1];
        let table_ops = single_func_module(
            &[],
            &[],
            &[(SECTION_TABLE, &table_sec)],
            &[],
            &[0x41, 0, 0x41, 0, 0x25, 0, 0x26, 0, 0x0B],
        );
        assert!(validate_module(&table_ops).is_ok());
    }

    #[test]
    fn validates_memory_multi_memory_numeric_and_bulk_ops() {
        // Two memories, multi-memory load/store, memory.size/grow, bulk memory + table ops,
        // saturating truncations, numeric ops, sign extension.
        let memories = [2_u8, 0x00, 1, 0x00, 1];
        let tables = [2_u8, 0x70, 0x00, 2, 0x70, 0x00, 2];
        let elems = [1_u8, 1, 0x00, 1, 0];
        let data_count = [1_u8];
        let data = [1_u8, 1, 0];

        let code = [
            // Loads/stores including multi-memory memarg (align | 0x40, mem_idx = 1)
            0x41, 0, 0x28, 0x42, 1, 0, // i32.load mem=1 align=2 offset=0
            0x41, 0, 0x29, 3, 0,    // i64.load align=3
            0xA7, // i32.wrap_i64
            0x6A, // i32.add
            0xC0, // i32.extend8_s
            0xAC, // i64.extend_i32_s
            0xC4, // i64.extend32_s
            0xB4, // f32.convert_i64_s
            0xBB, // f64.promote_f32
            0xFC, 2, // i32.trunc_sat_f64_s
            0x41, 0, 0x36, 0x42, 1, 0, // i32.store mem=1
            0x3F, 1, // memory.size 1
            0x40, 1,    // memory.grow 1
            0x1A, // drop
            // Bulk memory ops
            0x41, 0, 0x41, 0, 0x41, 0, 0xFC, 8, 0, 1, // memory.init data=0 mem=1
            0xFC, 9, 0, // data.drop 0
            0x41, 0, 0x41, 0, 0x41, 0, 0xFC, 10, 1, 0, // memory.copy dst=1 src=0
            0x41, 0, 0x41, 0, 0x41, 0, 0xFC, 11, 1, // memory.fill mem=1
            // Bulk table ops
            0x41, 0, 0x41, 0, 0x41, 0, 0xFC, 12, 0, 1, // table.init elem=0 table=1
            0xFC, 13, 0, // elem.drop 0
            0x41, 0, 0x41, 0, 0x41, 0, 0xFC, 14, 1, 0, // table.copy dst=1 src=0
            0xD0, 0x70, 0x41, 1, 0xFC, 15, 0, 0x1A, // table.grow 0; drop
            0xFC, 16, 0, 0x1A, // table.size 0; drop
            0x41, 0, 0xD0, 0x70, 0x41, 1, 0xFC, 17, 0, // table.fill 0
            0x0B,
        ];

        assert!(
            validate_module(&single_func_module(
                &[],
                &[],
                &[
                    (SECTION_TABLE, &tables),
                    (SECTION_MEMORY, &memories),
                    (SECTION_ELEMENT, &elems),
                    (SECTION_DATA_COUNT, &data_count),
                    (SECTION_DATA, &data),
                ],
                &[],
                &code,
            ))
            .is_ok()
        );

        // memory.init without DataCount section must fail.
        assert!(
            validate_module(&single_func_module(
                &[],
                &[],
                &[(SECTION_MEMORY, &memories), (SECTION_DATA, &data)],
                &[],
                &[0x41, 0, 0x41, 0, 0x41, 0, 0xFC, 8, 0, 0, 0x0B],
            ))
            .is_err()
        );

        // Over-aligned i32.load (align = 3 > natural 2) must fail.
        assert!(
            validate_module(&single_func_module(
                &[],
                &[],
                &[(SECTION_MEMORY, &[1, 0, 1])],
                &[],
                &[0x41, 0, 0x28, 3, 0, 0x1A, 0x0B],
            ))
            .is_err()
        );

        // table.copy between funcref and externref tables must fail.
        let mixed_tables = [2_u8, 0x70, 0x00, 1, 0x6F, 0x00, 1];
        assert!(
            validate_module(&single_func_module(
                &[],
                &[],
                &[(SECTION_TABLE, &mixed_tables)],
                &[],
                &[0x41, 0, 0x41, 0, 0x41, 0, 0xFC, 14, 0, 1, 0x0B],
            ))
            .is_err()
        );
    }

    #[test]
    fn validates_simd_relaxed_simd_and_atomics() {
        let shared_mem = [1_u8, 0x03, 1, 2];

        // SIMD + relaxed SIMD sequence.
        let mut simd_code = Vec::new();
        simd_code.extend_from_slice(&[0x41, 0, 0xFD, 0x00, 4, 0]); // v128.load align=4
        simd_code.extend_from_slice(&[0xFD, 0x0C]); // v128.const
        simd_code.extend_from_slice(&[0; 16]);
        simd_code.extend_from_slice(&[0xFD, 0x0D]); // i8x16.shuffle
        simd_code.extend_from_slice(&[0, 1, 2, 3, 4, 5, 6, 7, 16, 17, 18, 19, 20, 21, 22, 31]);
        simd_code.extend_from_slice(&[0xFD, 0x53, 0x1A]); // v128.any_true; drop
        simd_code.extend_from_slice(&[0x41, 7, 0xFD, 0x0F]); // i8x16.splat
        simd_code.extend_from_slice(&[0xFD, 0x15, 15, 0x1A]); // i8x16.extract_lane_s 15; drop
        // Relaxed SIMD ternary (0x105 = f32x4.relaxed_madd -> ULEB128 [0x85, 0x02])
        simd_code.extend_from_slice(&[0x41, 0]); // address for v128.load8_lane below
        for _ in 0..3 {
            simd_code.extend_from_slice(&[0xFD, 0x0C]);
            simd_code.extend_from_slice(&[0; 16]);
        }
        simd_code.extend_from_slice(&[0xFD, 0x85, 0x02]);
        simd_code.extend_from_slice(&[0xFD, 0x54, 0, 0, 15]); // v128.load8_lane [i32, v128] -> [v128]
        // Store v128 at addr 0: need [i32, v128]
        simd_code.push(0x1A); // drop v128
        simd_code.extend_from_slice(&[0x41, 0, 0xFD, 0x0C]);
        simd_code.extend_from_slice(&[0; 16]);
        simd_code.extend_from_slice(&[0xFD, 0x0B, 4, 0]); // v128.store
        simd_code.push(0x0B);

        assert!(
            validate_module(&single_func_module(
                &[],
                &[],
                &[(SECTION_MEMORY, &shared_mem)],
                &[],
                &simd_code,
            ))
            .is_ok()
        );

        // Out-of-range shuffle lane (>= 32) must fail.
        let mut bad_shuffle = Vec::new();
        bad_shuffle.extend_from_slice(&[0xFD, 0x0C]);
        bad_shuffle.extend_from_slice(&[0; 16]);
        bad_shuffle.extend_from_slice(&[0xFD, 0x0C]);
        bad_shuffle.extend_from_slice(&[0; 16]);
        bad_shuffle.extend_from_slice(&[0xFD, 0x0D]);
        bad_shuffle.extend_from_slice(&[32; 16]);
        bad_shuffle.extend_from_slice(&[0x1A, 0x0B]);
        assert!(validate_module(&single_func_module(&[], &[], &[], &[], &bad_shuffle)).is_err());

        // Unassigned SIMD opcode gap (0x9A) must fail.
        let bad_simd_gap = single_func_module(&[], &[], &[], &[], &[0x00, 0xFD, 0x9A, 0x01, 0x0B]);
        assert!(validate_module(&bad_simd_gap).is_err());

        // Atomic operations with natural alignment succeed.
        let atomics_ok = single_func_module(
            &[],
            &[],
            &[(SECTION_MEMORY, &shared_mem)],
            &[],
            &[
                0xFE, 0x03, 0x00, // atomic.fence 0
                0x41, 0, 0x41, 1, 0xFE, 0x00, 2, 0, 0x1A, // memory.atomic.notify
                0x41, 0, 0x41, 0, 0x42, 0, 0xFE, 0x01, 2, 0, 0x1A, // wait32
                0x41, 0, 0x42, 0, 0x42, 0, 0xFE, 0x02, 3, 0, 0x1A, // wait64
                0x41, 0, 0xFE, 0x10, 2, 0, 0x1A, // i32.atomic.load align=2
                0x41, 0, 0x41, 1, 0xFE, 0x17, 2, 0, // i32.atomic.store align=2
                0x41, 0, 0x41, 1, 0xFE, 0x1E, 2, 0, 0x1A, // i32.atomic.rmw.add align=2
                0x41, 0, 0x42, 1, 0x42, 2, 0xFE, 0x49, 3, 0,
                0x1A, // i64.atomic.rmw.cmpxchg align=3
                0x0B,
            ],
        );
        assert!(validate_module(&atomics_ok).is_ok());

        // Atomic load with non-natural alignment (align=0 for i32.atomic.load) must fail.
        let bad_atomic_align = single_func_module(
            &[],
            &[],
            &[(SECTION_MEMORY, &shared_mem)],
            &[],
            &[0x41, 0, 0xFE, 0x10, 0, 0, 0x1A, 0x0B],
        );
        assert!(validate_module(&bad_atomic_align).is_err());

        // atomic.fence with non-zero reserved byte must fail.
        let bad_fence = single_func_module(&[], &[], &[], &[], &[0xFE, 0x03, 0x01, 0x0B]);
        assert!(validate_module(&bad_fence).is_err());

        // Shared memory without max (flags=0x02) and shared table (flags=0x03) must fail.
        assert!(validate_module(&module_with(&[(SECTION_MEMORY, &[1, 0x02, 1])])).is_err());
        assert!(validate_module(&module_with(&[(SECTION_TABLE, &[1, 0x70, 0x03, 1, 2])])).is_err());
    }

    #[test]
    fn cursor_and_section_error_paths() {
        // Cursor overflow, negative SLEB128, invalid UTF-8 name, trailing bytes.
        let mut overflow = Cursor::new(&[0x01]);
        assert_eq!(overflow.read_u8().unwrap(), 0x01);
        assert!(overflow.read_bytes(usize::MAX).is_err());

        assert_eq!(Cursor::new(&[0x7F]).read_i32().unwrap(), -1);
        assert_eq!(Cursor::new(&[0x7F]).read_i64().unwrap(), -1);
        assert!(Cursor::new(&[1, 0xFF]).read_name().is_err());
        assert!(validate_module(&module_with(&[(SECTION_CUSTOM, &[1, 0xFF])])).is_err());
        assert!(validate_module(&module_with(&[(SECTION_TYPE, &[0, 0xFF])])).is_err());

        // F32, F64, ExternRef value types and invalid reference type.
        let types = [1_u8, TYPE_FUNC, 3, 0x7D, 0x7C, 0x6F, 0];
        assert!(validate_module(&module_with(&[(SECTION_TYPE, &types)])).is_ok());
        assert!(validate_module(&module_with(&[(SECTION_TABLE, &[1, 0x7F, 0x00, 1])])).is_err());

        // Memory limits exceeding max_allowed or min > max.
        let mut mem_over = vec![1_u8, 0x00];
        push_u32(&mut mem_over, MAX_MEMORY32_PAGES + 1);
        assert!(validate_module(&module_with(&[(SECTION_MEMORY, &mem_over)])).is_err());
        assert!(validate_module(&module_with(&[(SECTION_MEMORY, &[1, 0x01, 5, 2])])).is_err());

        // Invalid global mutability, invalid import descriptor, invalid export descriptor.
        assert!(
            validate_module(&module_with(&[(
                SECTION_GLOBAL,
                &[1, VAL_I32, 0x02, 0x41, 0, 0x0B]
            )]))
            .is_err()
        );
        assert!(
            validate_module(&module_with(&[(
                SECTION_IMPORT,
                &[1, 1, b'm', 1, b'n', 0xFF]
            )]))
            .is_err()
        );
        assert!(
            validate_module(&module_with(&[(SECTION_EXPORT, &[1, 1, b'e', 0xFF, 0])])).is_err()
        );
    }

    #[test]
    fn const_expr_and_segment_validation_paths() {
        // Valid const exprs: i64.const, f32.const, ref.func, i64.add.
        let mut globals = vec![4_u8];
        globals.extend_from_slice(&[0x7E, 0, 0x42, 7, 0x0B]);
        globals.extend_from_slice(&[0x7D, 0, 0x43, 0, 0, 0, 0, 0x0B]);
        globals.extend_from_slice(&[0x70, 0, 0xD2, 0, 0x0B]);
        globals.extend_from_slice(&[0x7E, 0, 0x42, 1, 0x42, 2, 0x7C, 0x0B]);
        assert!(
            validate_module(&single_func_module(
                &[],
                &[],
                &[(SECTION_GLOBAL, &globals)],
                &[],
                &[0x0B]
            ))
            .is_ok()
        );

        // Invalid const exprs: bad SIMD sub-opcode, i32.add mismatch, i64.add mismatch, bad opcode.
        for bad_global in [
            &[1_u8, 0x7B, 0, 0xFD, 0x00, 0x0B][..],
            &[1_u8, 0x7F, 0, 0x42, 0, 0x42, 0, 0x6A, 0x0B][..],
            &[1_u8, 0x7E, 0, 0x41, 0, 0x41, 0, 0x7C, 0x0B][..],
            &[1_u8, 0x7F, 0, 0x01, 0x0B][..],
        ] {
            assert!(validate_module(&module_with(&[(SECTION_GLOBAL, bad_global)])).is_err());
        }

        // Element segments: valid flags 2, 4, 5 and error cases for flags 1, 2, 4, 6, 8.
        let tables_ok = [2_u8, 0x70, 0x00, 1, 0x70, 0x00, 1];
        let elems_ok = [
            3_u8, // 3 segments
            2, 1, 0x41, 0, 0x0B, 0x00, 1, 0, // flags=2 active table=1
            4, 0x41, 0, 0x0B, 1, 0xD0, 0x70, 0x0B, // flags=4 active table=0 exprs
            5, 0x6F, 1, 0xD0, 0x6F, 0x0B, // flags=5 passive externref exprs
        ];
        assert!(
            validate_module(&single_func_module(
                &[],
                &[],
                &[(SECTION_TABLE, &tables_ok), (SECTION_ELEMENT, &elems_ok)],
                &[],
                &[0x0B],
            ))
            .is_ok()
        );

        let ext_table = [1_u8, 0x6F, 0x00, 1];
        let func_table = [1_u8, 0x70, 0x00, 1];
        for (tbl, elem) in [
            (&func_table[..], &[1_u8, 1, 0x01, 0][..]), // flags=1 bad elemkind
            (&ext_table[..], &[1_u8, 2, 0, 0x41, 0, 0x0B, 0x00, 0][..]), // flags=2 table mismatch
            (&func_table[..], &[1_u8, 2, 0, 0x41, 0, 0x0B, 0x01, 0][..]), // flags=2 bad elemkind
            (&ext_table[..], &[1_u8, 4, 0x41, 0, 0x0B, 0][..]), // flags=4 table mismatch
            (&func_table[..], &[1_u8, 6, 0, 0x41, 0, 0x0B, 0x6F, 0][..]), // flags=6 table mismatch
            (&func_table[..], &[1_u8, 8][..]),          // unsupported flags=8
        ] {
            assert!(
                validate_module(&single_func_module(
                    &[],
                    &[],
                    &[(SECTION_TABLE, tbl), (SECTION_ELEMENT, elem)],
                    &[],
                    &[0x0B],
                ))
                .is_err()
            );
        }

        // Data segments: flags=2 valid, data count mismatch, unsupported flags=3, data idx OOB.
        let two_mems = [2_u8, 0x00, 1, 0x00, 1];
        let data_flag2 = [1_u8, 2, 1, 0x41, 0, 0x0B, 1, 0xAA];
        assert!(
            validate_module(&module_with(&[
                (SECTION_MEMORY, &two_mems),
                (SECTION_DATA_COUNT, &[1]),
                (SECTION_DATA, &data_flag2),
            ]))
            .is_ok()
        );
        assert!(
            validate_module(&module_with(&[
                (SECTION_MEMORY, &two_mems),
                (SECTION_DATA_COUNT, &[2]),
                (SECTION_DATA, &data_flag2),
            ]))
            .is_err()
        );
        assert!(validate_module(&module_with(&[(SECTION_DATA, &[1, 3, 0])])).is_err());
        assert!(
            validate_module(&single_func_module(
                &[],
                &[],
                &[(SECTION_DATA_COUNT, &[1]), (SECTION_DATA, &[1, 1, 0])],
                &[],
                &[0xFC, 9, 1, 0x0B],
            ))
            .is_err()
        );
    }

    #[test]
    fn control_flow_and_select_edge_cases() {
        // Zero-count local group is valid.
        assert!(
            validate_module(&single_func_module(&[], &[], &[], &[(0, VAL_I32)], &[0x0B])).is_ok()
        );

        // Out-of-range branch label depth.
        assert!(
            validate_module(&single_func_module(&[], &[], &[], &[], &[0x0C, 5, 0x0B])).is_err()
        );

        // br_table target arity mismatch (inner void block vs outer i32 function).
        assert!(
            validate_module(&single_func_module(
                &[],
                &[VAL_I32],
                &[],
                &[],
                &[0x02, 0x40, 0x41, 0, 0x0E, 1, 0, 1, 0x0B, 0x41, 0, 0x0B],
            ))
            .is_err()
        );

        // call_indirect / return_call_indirect on externref table, plus return_call_indirect mismatch.
        let ext_table = [1_u8, 0x6F, 0x00, 1];
        assert!(
            validate_module(&single_func_module(
                &[],
                &[],
                &[(SECTION_TABLE, &ext_table)],
                &[],
                &[0x41, 0, 0x11, 0, 0, 0x0B],
            ))
            .is_err()
        );
        assert!(
            validate_module(&single_func_module(
                &[],
                &[],
                &[(SECTION_TABLE, &ext_table)],
                &[],
                &[0x41, 0, 0x13, 0, 0, 0x0B],
            ))
            .is_err()
        );
        let mismatch_types = [2_u8, TYPE_FUNC, 0, 1, 0x7F, TYPE_FUNC, 0, 1, 0x7E];
        let mismatch_funcs = [1_u8, 0];
        let func_table = [1_u8, 0x70, 0x00, 1];
        let mismatch_code = [1_u8, 7, 0, 0x41, 0, 0x13, 1, 0, 0x0B];
        assert!(
            validate_module(&module_with(&[
                (SECTION_TYPE, &mismatch_types),
                (SECTION_FUNCTION, &mismatch_funcs),
                (SECTION_TABLE, &func_table),
                (SECTION_CODE, &mismatch_code),
            ]))
            .is_err()
        );

        // Untyped select with polymorphic Unknown operand succeeds; mismatched types fail.
        assert!(
            validate_module(&single_func_module(
                &[],
                &[VAL_I32],
                &[],
                &[],
                &[0x00, 0x41, 1, 0x41, 0, 0x1B, 0x0B],
            ))
            .is_ok()
        );
        assert!(
            validate_module(&single_func_module(
                &[],
                &[VAL_I32],
                &[],
                &[],
                &[0x41, 1, 0x42, 2, 0x41, 0, 0x1B, 0x0B],
            ))
            .is_err()
        );
    }

    #[test]
    fn validates_all_memory_numeric_and_fc_opcodes() {
        let mem = [1_u8, 0x00, 1];
        let code = [
            // Loads: f32, f64, i32.load8/16, i64.load8/16/32
            0x41, 0, 0x2A, 2, 0, 0x1A, // f32.load
            0x41, 0, 0x2B, 3, 0, 0x1A, // f64.load
            0x41, 0, 0x2C, 0, 0, 0x1A, // i32.load8_s
            0x41, 0, 0x2E, 1, 0, 0x1A, // i32.load16_s
            0x41, 0, 0x30, 0, 0, 0x1A, // i64.load8_s
            0x41, 0, 0x32, 1, 0, 0x1A, // i64.load16_s
            0x41, 0, 0x34, 2, 0, 0x1A, // i64.load32_s
            // Stores: i64, f32, f64, i32.store8/16, i64.store8/16/32
            0x41, 0, 0x42, 0, 0x37, 3, 0, // i64.store
            0x41, 0, 0x43, 0, 0, 0, 0, 0x38, 2, 0, // f32.store
            0x41, 0, 0x44, 0, 0, 0, 0, 0, 0, 0, 0, 0x39, 3, 0, // f64.store
            0x41, 0, 0x41, 0, 0x3A, 0, 0, // i32.store8
            0x41, 0, 0x41, 0, 0x3B, 1, 0, // i32.store16
            0x41, 0, 0x42, 0, 0x3C, 0, 0, // i64.store8
            0x41, 0, 0x42, 0, 0x3D, 1, 0, // i64.store16
            0x41, 0, 0x42, 0, 0x3E, 2, 0, // i64.store32
            // Numeric ops, comparisons, conversions, and 0xFC trunc_sat variants
            0x42, 1, 0x42, 2, 0x51, 0x1A, // i64.eq
            0x43, 0, 0, 0, 0, 0x43, 0, 0, 0, 0, 0x5B, 0x1A, // f32.eq
            0x44, 0, 0, 0, 0, 0, 0, 0, 0, 0x44, 0, 0, 0, 0, 0, 0, 0, 0, 0x61, 0x1A, // f64.eq
            0x42, 1, 0x42, 2, 0x7C, 0x1A, // i64.add
            0x43, 0, 0, 0, 0, 0x8B, 0x43, 0, 0, 0, 0, 0x92, 0xA8,
            0x1A, // f32.abs/add/trunc_i32
            0x44, 0, 0, 0, 0, 0, 0, 0, 0, 0x99, 0x44, 0, 0, 0, 0, 0, 0, 0, 0, 0xA0, 0xAA,
            0x1A, // f64.abs/add/trunc_i32
            0x43, 0, 0, 0, 0, 0xAE, 0x1A, // i64.trunc_f32_s
            0x44, 0, 0, 0, 0, 0, 0, 0, 0, 0xB0, 0xB9, 0xB6, 0xFC, 0, 0xB2, 0xFC, 4,
            0x1A, // f64->i64->f64->f32->trunc_sat->f32->trunc_sat_i64
            0x41, 0, 0xB7, 0xFC, 6, 0x1A, // i32->f64->i64.trunc_sat_f64_s
            0x0B,
        ];
        assert!(
            validate_module(&single_func_module(
                &[],
                &[],
                &[(SECTION_MEMORY, &mem)],
                &[],
                &code,
            ))
            .is_ok()
        );

        // 0xFC table.init element/table type mismatch and invalid 0xFC sub-opcode.
        let ext_table = [1_u8, 0x6F, 0x00, 1];
        let func_elem = [1_u8, 1, 0x00, 0];
        assert!(
            validate_module(&single_func_module(
                &[],
                &[],
                &[(SECTION_TABLE, &ext_table), (SECTION_ELEMENT, &func_elem)],
                &[],
                &[0x41, 0, 0x41, 0, 0x41, 0, 0xFC, 12, 0, 0, 0x0B],
            ))
            .is_err()
        );
        assert!(
            validate_module(&single_func_module(&[], &[], &[], &[], &[0xFC, 18, 0x0B])).is_err()
        );
    }

    #[test]
    fn validates_all_simd_and_atomic_opcode_families() {
        let shared_mem = [1_u8, 0x03, 1, 2];

        // SIMD loads, splats, extract/replace lanes, load_lane/store_lane, shift, unary, binary.
        let mut simd = Vec::new();
        simd.extend_from_slice(&[0x41, 0, 0xFD, 0x01, 3, 0, 0x1A]); // v128.load8x8_s
        simd.extend_from_slice(&[0x41, 0, 0xFD, 0x07, 0, 0, 0x1A]); // v128.load8_splat
        simd.extend_from_slice(&[0x41, 0, 0xFD, 0x08, 1, 0, 0x1A]); // v128.load16_splat
        simd.extend_from_slice(&[0x41, 0, 0xFD, 0x09, 2, 0, 0x1A]); // v128.load32_splat
        simd.extend_from_slice(&[0x42, 0, 0xFD, 0x12, 0x1A]); // i64x2.splat
        simd.extend_from_slice(&[0x43, 0, 0, 0, 0, 0xFD, 0x13, 0x1A]); // f32x4.splat
        simd.extend_from_slice(&[0x44, 0, 0, 0, 0, 0, 0, 0, 0, 0xFD, 0x14]); // f64x2.splat -> v128
        simd.extend_from_slice(&[0x41, 0, 0xFD, 0x17, 0]); // i8x16.replace_lane 0
        simd.extend_from_slice(&[0xFD, 0x18, 0, 0x1A]); // i16x8.extract_lane_s 0; drop
        simd.extend_from_slice(&[0x41, 0, 0xFD, 0x0F, 0x41, 0, 0xFD, 0x1A, 0]); // i16x8.replace_lane 0
        simd.extend_from_slice(&[0xFD, 0x1B, 0, 0x1A]); // i32x4.extract_lane 0; drop
        simd.extend_from_slice(&[0x41, 0, 0xFD, 0x0F, 0x41, 0, 0xFD, 0x1C, 0]); // i32x4.replace_lane 0
        simd.extend_from_slice(&[0xFD, 0x1D, 0, 0x1A]); // i64x2.extract_lane 0; drop
        simd.extend_from_slice(&[0x41, 0, 0xFD, 0x0F, 0x42, 0, 0xFD, 0x1E, 0]); // i64x2.replace_lane 0
        simd.extend_from_slice(&[0xFD, 0x1F, 0, 0x1A]); // f32x4.extract_lane 0; drop
        simd.extend_from_slice(&[0x41, 0, 0xFD, 0x0F, 0x43, 0, 0, 0, 0, 0xFD, 0x20, 0]); // f32x4.replace_lane 0
        simd.extend_from_slice(&[0xFD, 0x21, 0, 0x1A]); // f64x2.extract_lane 0; drop
        simd.extend_from_slice(&[
            0x41, 0, 0xFD, 0x0F, 0x44, 0, 0, 0, 0, 0, 0, 0, 0, 0xFD, 0x22, 0,
        ]); // f64x2.replace_lane 0 -> v128
        simd.extend_from_slice(&[0x41, 0, 0xFD, 0x6B]); // i8x16.shl -> v128
        simd.extend_from_slice(&[0xFD, 0x4D]); // v128.not (unary) -> v128
        simd.extend_from_slice(&[0x41, 0, 0xFD, 0x0F, 0xFD, 0x0E]); // i8x16.swizzle (binary) -> v128
        // load16/32/64_lane (note stack order: [i32, v128])
        simd.extend_from_slice(&[0x1A]); // drop v128
        for (op, align) in [(0x55, 1), (0x56, 2), (0x57, 3)] {
            simd.extend_from_slice(&[0x41, 0, 0x41, 0, 0xFD, 0x0F, 0xFD, op, align, 0, 0, 0x1A]);
        }
        // store8/16/32/64_lane
        for (op, align) in [(0x58, 0), (0x59, 1), (0x5A, 2), (0x5B, 3)] {
            simd.extend_from_slice(&[0x41, 0, 0x41, 0, 0xFD, 0x0F, 0xFD, op, align, 0, 0]);
        }
        simd.push(0x0B);
        assert!(
            validate_module(&single_func_module(
                &[],
                &[],
                &[(SECTION_MEMORY, &shared_mem)],
                &[],
                &simd,
            ))
            .is_ok()
        );

        // Out-of-range SIMD lane index fails.
        assert!(
            validate_module(&single_func_module(
                &[],
                &[],
                &[],
                &[],
                &[0x41, 0, 0xFD, 0x0F, 0xFD, 0x15, 16, 0x1A, 0x0B],
            ))
            .is_err()
        );

        // Atomic loads covering width/type slots 2..=6 and invalid 0xFE sub-opcode.
        let atomic_slots = [
            0x41, 0, 0xFE, 0x12, 0, 0, 0x1A, // i32.atomic.load8_u (slot 2, align 0)
            0x41, 0, 0xFE, 0x13, 1, 0, 0x1A, // i32.atomic.load16_u (slot 3, align 1)
            0x41, 0, 0xFE, 0x14, 0, 0, 0x1A, // i64.atomic.load8_u (slot 4, align 0)
            0x41, 0, 0xFE, 0x15, 1, 0, 0x1A, // i64.atomic.load16_u (slot 5, align 1)
            0x41, 0, 0xFE, 0x16, 2, 0, 0x1A, // i64.atomic.load32_u (slot 6, align 2)
            0x0B,
        ];
        assert!(
            validate_module(&single_func_module(
                &[],
                &[],
                &[(SECTION_MEMORY, &shared_mem)],
                &[],
                &atomic_slots,
            ))
            .is_ok()
        );
        assert!(
            validate_module(&single_func_module(&[], &[], &[], &[], &[0xFE, 0x4F, 0x0B])).is_err()
        );
    }

    #[test]
    fn validates_remaining_branch_edge_cases() {
        // 5th byte of i32 SLEB128 with continuation bit set.
        assert!(
            validate_module(&single_func_module(
                &[],
                &[],
                &[],
                &[],
                &[0x41, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00, 0x1A, 0x0B],
            ))
            .is_err()
        );

        // Memory limits with min <= max but max > 65536 (65537 = 0x81 0x80 0x04).
        assert!(
            validate_module(&module_with(&[(
                SECTION_MEMORY,
                &[1, 0x01, 1, 0x81, 0x80, 0x04],
            )]))
            .is_err()
        );

        // Extended const expr binary ops with valid lhs and mismatched rhs.
        assert!(
            validate_module(&module_with(&[(
                SECTION_GLOBAL,
                &[1, VAL_I32, 0, 0x41, 1, 0x42, 2, 0x6A, 0x0B],
            )]))
            .is_err()
        );
        assert!(
            validate_module(&module_with(&[(
                SECTION_GLOBAL,
                &[1, 0x7E, 0, 0x42, 1, 0x41, 2, 0x7C, 0x0B],
            )]))
            .is_err()
        );

        // Start function with empty params but non-empty results.
        assert!(
            validate_module(&single_func_module(
                &[],
                &[VAL_I32],
                &[(SECTION_START, &[0])],
                &[],
                &[0x41, 0, 0x0B],
            ))
            .is_err()
        );

        // Valid `if` block without `else` (empty params == empty results).
        assert!(
            validate_module(&single_func_module(
                &[],
                &[],
                &[],
                &[],
                &[0x41, 1, 0x04, 0x40, 0x01, 0x0B, 0x0B],
            ))
            .is_ok()
        );

        // Untyped `select` with non-ref first operand and ref second operand.
        assert!(
            validate_module(&single_func_module(
                &[],
                &[],
                &[],
                &[],
                &[0x41, 0, 0xD0, 0x70, 0x41, 1, 0x1B, 0x1A, 0x0B],
            ))
            .is_err()
        );
    }
}
