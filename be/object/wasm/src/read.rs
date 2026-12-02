//! Parses WebAssembly binary modules into [`ObjectModule`].

use crate::consts::{
    DESC_FUNC, DESC_GLOBAL, DESC_MEMORY, DESC_TABLE, EXPORT_START, OP_END, OP_I32_CONST, REF_FUNC,
    SECTION_CODE, SECTION_CUSTOM, SECTION_DATA, SECTION_DATA_COUNT, SECTION_ELEMENT,
    SECTION_EXPORT, SECTION_FUNCTION, SECTION_GLOBAL, SECTION_IMPORT, SECTION_MAX_STANDARD,
    SECTION_MEMORY, SECTION_START, SECTION_TABLE, SECTION_TYPE, TYPE_FUNC, VAL_I32, WASM_MAGIC,
    WASM_VERSION,
};
use crate::validate::validate_module;
use stratum_oir::{
    BinaryFormat, ByteReader, Error, Export, FormatFacts, Import, ObjectModule, Result, Section,
    SectionFlags, SectionKind, SymbolBinding, SymbolEntry, SymbolFlags, SymbolKind, TargetSpec,
    WasmFacts, WasmSection,
};

extern crate alloc;
use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

const MAX_MEMORY32_PAGES: u64 = 65_536;
const MAX_TABLE32_ELEMENTS: u64 = u32::MAX as u64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct GlobalType {
    value_type: u8,
    mutable: bool,
}

#[derive(Clone)]
struct Counts {
    types: u64,
    start_compatible_types: Vec<bool>,
    start_compatible_functions: Vec<bool>,
    imported_funcs: u64,
    functions: u64,
    imported_tables: u64,
    tables: u64,
    table_types: Vec<u8>,
    imported_memories: u64,
    memories: u64,
    imported_globals: u64,
    imported_global_types: Vec<GlobalType>,
    globals: u64,
    data_count: Option<u64>,
}

impl Counts {
    const fn new() -> Self {
        Self {
            types: 0,
            start_compatible_types: Vec::new(),
            start_compatible_functions: Vec::new(),
            imported_funcs: 0,
            functions: 0,
            imported_tables: 0,
            tables: 0,
            table_types: Vec::new(),
            imported_memories: 0,
            memories: 0,
            imported_globals: 0,
            imported_global_types: Vec::new(),
            globals: 0,
            data_count: None,
        }
    }
}

fn increment_count(value: &mut u64, what: &'static str) -> Result<()> {
    *value = value.checked_add(1).ok_or(Error::ValueOutOfRange(what))?;
    Ok(())
}

fn total_count(imported: u64, defined: u64, what: &'static str) -> Result<u64> {
    imported
        .checked_add(defined)
        .ok_or(Error::ValueOutOfRange(what))
}

fn u64_to_usize(value: u64, what: &'static str) -> Result<usize> {
    u64_to_usize_with_max(value, what, usize::MAX as u64)
}

fn u64_to_usize_with_max(value: u64, what: &'static str, max: u64) -> Result<usize> {
    if value > max {
        return Err(Error::ValueOutOfRange(what));
    }
    usize::try_from(value).or(Err(Error::ValueOutOfRange(what)))
}

fn ensure_empty(r: &ByteReader<'_>) -> Result<()> {
    if r.remaining() == 0 {
        Ok(())
    } else {
        Err(Error::Malformed("section has trailing bytes"))
    }
}

fn read_name(r: &mut ByteReader<'_>) -> Result<String> {
    let len = r.read_uleb128()?;
    let len = u64_to_usize(len, "name length")?;
    let bytes = r.read_bytes(len)?;
    let value = core::str::from_utf8(bytes)
        .ok()
        .ok_or(Error::Malformed("invalid UTF-8 name"))?;
    Ok(value.to_string())
}

pub(crate) fn section_rank(id: u8) -> u8 {
    match id {
        SECTION_TYPE => 1,
        SECTION_IMPORT => 2,
        SECTION_FUNCTION => 3,
        SECTION_TABLE => 4,
        SECTION_MEMORY => 5,
        SECTION_GLOBAL => 6,
        SECTION_EXPORT => 7,
        SECTION_START => 8,
        SECTION_ELEMENT => 9,
        SECTION_DATA_COUNT => 10,
        SECTION_CODE => 11,
        SECTION_DATA => 12,
        _ => 0,
    }
}

pub(crate) fn section_name(id: u8, payload: &[u8]) -> Result<&'static str> {
    match id {
        SECTION_CUSTOM => {
            let mut r = ByteReader::new(payload, stratum_oir::Endianness::Little);
            let name = read_name(&mut r)?;
            if name == "name" {
                Ok("wasm.custom.name")
            } else {
                Ok("wasm.custom")
            }
        }
        SECTION_TYPE => Ok("wasm.type"),
        SECTION_IMPORT => Ok("wasm.import"),
        SECTION_FUNCTION => Ok("wasm.function"),
        SECTION_TABLE => Ok("wasm.table"),
        SECTION_MEMORY => Ok("wasm.memory"),
        SECTION_GLOBAL => Ok("wasm.global"),
        SECTION_EXPORT => Ok("wasm.export"),
        SECTION_START => Ok("wasm.start"),
        SECTION_ELEMENT => Ok("wasm.element"),
        SECTION_CODE => Ok("wasm.code"),
        SECTION_DATA => Ok("wasm.data"),
        SECTION_DATA_COUNT => Ok("wasm.data_count"),
        _ => Err(Error::Malformed("bad section id")),
    }
}

pub(crate) fn section_kind(id: u8, name: &str) -> SectionKind {
    match id {
        SECTION_CODE => SectionKind::Text,
        SECTION_DATA => SectionKind::Data,
        SECTION_CUSTOM if matches_name_section(name) => SectionKind::Debug,
        _ => SectionKind::Other,
    }
}

fn matches_name_section(name: &str) -> bool {
    name == "wasm.custom.name"
}

pub(crate) const fn section_flags(kind: SectionKind) -> SectionFlags {
    match kind {
        SectionKind::Text => SectionFlags::code(),
        SectionKind::Data => SectionFlags::data(),
        _ => SectionFlags::read_only(),
    }
}

fn validate_value_type(value: u8) -> Result<()> {
    match value {
        0x7F | 0x7E | 0x7D | 0x7C | 0x7B | 0x70 | 0x6F => Ok(()),
        _ => Err(Error::Malformed("bad value type")),
    }
}

fn read_limits(
    r: &mut ByteReader<'_>,
    maximum: u64,
    what: &'static str,
    allow_shared: bool,
) -> Result<()> {
    match r.read_u8()? {
        0x00 => {
            if r.read_uleb128()? > maximum {
                return Err(Error::ValueOutOfRange(what));
            }
            Ok(())
        }
        flags @ (0x01 | 0x03) => {
            if flags == 0x03 && !allow_shared {
                return Err(Error::Malformed("bad limits flags"));
            }
            let min = r.read_uleb128()?;
            let max = r.read_uleb128()?;
            if min > max {
                return Err(Error::Malformed("limits minimum exceeds maximum"));
            }
            if max > maximum {
                return Err(Error::ValueOutOfRange(what));
            }
            Ok(())
        }
        _ => Err(Error::Malformed("bad limits flags")),
    }
}

fn read_table_type(r: &mut ByteReader<'_>) -> Result<u8> {
    let reference_type = read_reference_type(r)?;
    read_limits(r, MAX_TABLE32_ELEMENTS, "table size", false)?;
    Ok(reference_type)
}

fn read_global_type(r: &mut ByteReader<'_>) -> Result<GlobalType> {
    let value_type = r.read_u8()?;
    validate_value_type(value_type)?;
    let mutable = match r.read_u8()? {
        0x00 => false,
        0x01 => true,
        _ => return Err(Error::Malformed("bad mutability")),
    };
    Ok(GlobalType {
        value_type,
        mutable,
    })
}

fn push_const_type(stack: &mut Vec<u8>, value_type: u8) -> Result<()> {
    stack
        .try_reserve(1)
        .ok()
        .ok_or(Error::ValueOutOfRange("constant expression stack"))?;
    stack.push(value_type);
    Ok(())
}

fn apply_const_binary(stack: &mut Vec<u8>, value_type: u8) -> Result<()> {
    let right = stack
        .pop()
        .ok_or(Error::Malformed("constant expression stack underflow"))?;
    let left = stack
        .pop()
        .ok_or(Error::Malformed("constant expression stack underflow"))?;
    if left != value_type || right != value_type {
        return Err(Error::Malformed(
            "constant expression operand type mismatch",
        ));
    }
    push_const_type(stack, value_type)
}

fn read_const_expr(r: &mut ByteReader<'_>, counts: &Counts, expected_type: u8) -> Result<()> {
    let mut stack = Vec::new();
    loop {
        let op = r.read_u8()?;
        let value_type = match op {
            OP_END => {
                return if stack.as_slice() == [expected_type] {
                    Ok(())
                } else if stack.is_empty() {
                    Err(Error::Malformed("constant expression has no result"))
                } else {
                    Err(Error::Malformed("constant expression type mismatch"))
                };
            }
            OP_I32_CONST => {
                let _ = r.read_sleb128()?;
                VAL_I32
            }
            0x42 => {
                let _ = r.read_sleb128()?;
                0x7E
            }
            0x43 => {
                let _ = r.read_u32()?;
                0x7D
            }
            0x44 => {
                let _ = r.read_u64()?;
                0x7C
            }
            0xFD => {
                if r.read_uleb128()? != 0x0C {
                    return Err(Error::Malformed("unsupported SIMD constant expression"));
                }
                let _ = r.read_bytes(16)?;
                0x7B
            }
            0x23 => {
                let index = r.read_uleb128()?;
                let index = u64_to_usize(index, "constant global index")?;
                let global = counts
                    .imported_global_types
                    .get(index)
                    .ok_or(Error::Malformed("constant global index out of range"))?;
                if global.mutable {
                    return Err(Error::Malformed(
                        "constant expression references mutable global",
                    ));
                }
                global.value_type
            }
            0xD2 => {
                let functions =
                    total_count(counts.imported_funcs, counts.functions, "function count")?;
                if r.read_uleb128()? >= functions {
                    return Err(Error::Malformed("constant function index out of range"));
                }
                REF_FUNC
            }
            0xD0 => read_reference_type(r)?,
            0x6A..=0x6C => {
                apply_const_binary(&mut stack, VAL_I32)?;
                continue;
            }
            0x7C..=0x7E => {
                apply_const_binary(&mut stack, 0x7E)?;
                continue;
            }
            _ => return Err(Error::Malformed("unsupported const expr opcode")),
        };
        push_const_type(&mut stack, value_type)?;
    }
}

fn validate_type(payload: &[u8], counts: &mut Counts) -> Result<()> {
    let mut r = ByteReader::new(payload, stratum_oir::Endianness::Little);
    let count = r.read_uleb128()?;
    for _ in 0..count {
        if r.read_u8()? != TYPE_FUNC {
            return Err(Error::Malformed("bad type form"));
        }
        let params = r.read_uleb128()?;
        for _ in 0..params {
            validate_value_type(r.read_u8()?)?;
        }
        let results = r.read_uleb128()?;
        for _ in 0..results {
            validate_value_type(r.read_u8()?)?;
        }
        counts
            .start_compatible_types
            .try_reserve(1)
            .ok()
            .ok_or(Error::ValueOutOfRange("type count"))?;
        counts
            .start_compatible_types
            .push(params == 0 && results == 0);
    }
    ensure_empty(&r)?;
    counts.types = count;
    Ok(())
}

fn add_symbol(module: &mut ObjectModule, name: &str, kind: SymbolKind, index: u64) -> Result<()> {
    let name = module.intern(name)?;
    let symbol = SymbolEntry {
        name,
        kind,
        binding: SymbolBinding::Global,
        section: None,
        value: index,
        size: 0,
        flags: SymbolFlags::none(),
    };
    let _ = module.add_symbol(symbol)?;
    Ok(())
}

fn validate_import(payload: &[u8], module: &mut ObjectModule, counts: &mut Counts) -> Result<()> {
    let mut r = ByteReader::new(payload, stratum_oir::Endianness::Little);
    let count = r.read_uleb128()?;
    for _ in 0..count {
        let library = read_name(&mut r)?;
        let name = read_name(&mut r)?;
        let desc = r.read_u8()?;
        match desc {
            DESC_FUNC => {
                let type_index = r.read_uleb128()?;
                if type_index >= counts.types {
                    return Err(Error::Malformed("function import type out of range"));
                }
                let compatible = counts
                    .start_compatible_types
                    .get(u64_to_usize(type_index, "function import type")?)
                    .copied()
                    .ok_or(Error::Malformed("function import type out of range"))?;
                counts
                    .start_compatible_functions
                    .try_reserve(1)
                    .ok()
                    .ok_or(Error::ValueOutOfRange("function import count"))?;
                counts.start_compatible_functions.push(compatible);
                increment_count(&mut counts.imported_funcs, "function import count")?;
                let index = counts.imported_funcs - 1;
                add_symbol(module, &name, SymbolKind::Function, index)?;
            }
            DESC_TABLE => {
                let table_type = read_table_type(&mut r)?;
                counts
                    .table_types
                    .try_reserve(1)
                    .ok()
                    .ok_or(Error::ValueOutOfRange("table import count"))?;
                counts.table_types.push(table_type);
                increment_count(&mut counts.imported_tables, "table import count")?;
            }
            DESC_MEMORY => {
                read_limits(&mut r, MAX_MEMORY32_PAGES, "memory size", true)?;
                increment_count(&mut counts.imported_memories, "memory import count")?;
            }
            DESC_GLOBAL => {
                let global_type = read_global_type(&mut r)?;
                increment_count(&mut counts.imported_globals, "global import count")?;
                counts.imported_global_types.push(global_type);
            }
            _ => return Err(Error::Malformed("bad import descriptor")),
        }
        let library = module.intern(&library)?;
        let name = module.intern(&name)?;
        module.add_import(Import {
            library,
            name,
            ordinal: None,
            hint: None,
        });
    }
    ensure_empty(&r)
}

fn validate_function(payload: &[u8], counts: &mut Counts) -> Result<()> {
    let mut r = ByteReader::new(payload, stratum_oir::Endianness::Little);
    let count = r.read_uleb128()?;
    for _ in 0..count {
        let type_index = r.read_uleb128()?;
        if type_index >= counts.types {
            return Err(Error::Malformed("function type out of range"));
        }
        let compatible = counts
            .start_compatible_types
            .get(u64_to_usize(type_index, "function type")?)
            .copied()
            .ok_or(Error::Malformed("function type out of range"))?;
        counts
            .start_compatible_functions
            .try_reserve(1)
            .ok()
            .ok_or(Error::ValueOutOfRange("function count"))?;
        counts.start_compatible_functions.push(compatible);
    }
    ensure_empty(&r)?;
    counts.functions = count;
    Ok(())
}

fn validate_table(payload: &[u8], counts: &mut Counts) -> Result<()> {
    let mut r = ByteReader::new(payload, stratum_oir::Endianness::Little);
    let count = r.read_uleb128()?;
    for _ in 0..count {
        let table_type = read_table_type(&mut r)?;
        counts
            .table_types
            .try_reserve(1)
            .ok()
            .ok_or(Error::ValueOutOfRange("table count"))?;
        counts.table_types.push(table_type);
    }
    ensure_empty(&r)?;
    counts.tables = count;
    Ok(())
}

fn validate_memory(payload: &[u8], counts: &mut Counts) -> Result<()> {
    let mut r = ByteReader::new(payload, stratum_oir::Endianness::Little);
    let count = r.read_uleb128()?;
    for _ in 0..count {
        read_limits(&mut r, MAX_MEMORY32_PAGES, "memory size", true)?;
    }
    ensure_empty(&r)?;
    counts.memories = count;
    Ok(())
}

fn validate_global(payload: &[u8], counts: &mut Counts) -> Result<()> {
    let mut r = ByteReader::new(payload, stratum_oir::Endianness::Little);
    let count = r.read_uleb128()?;
    for _ in 0..count {
        let global_type = read_global_type(&mut r)?;
        read_const_expr(&mut r, counts, global_type.value_type)?;
    }
    ensure_empty(&r)?;
    counts.globals = count;
    Ok(())
}

fn validate_export(payload: &[u8], module: &mut ObjectModule, counts: &Counts) -> Result<()> {
    let mut r = ByteReader::new(payload, stratum_oir::Endianness::Little);
    let count = r.read_uleb128()?;
    let mut names = BTreeSet::new();
    for _ in 0..count {
        let name = read_name(&mut r)?;
        let name_id = module.intern(&name)?;
        if !names.insert(name_id) {
            return Err(Error::Malformed("duplicate export name"));
        }
        let desc = r.read_u8()?;
        let index = r.read_uleb128()?;
        let (kind, limit) = match desc {
            DESC_FUNC => (
                SymbolKind::Function,
                total_count(counts.imported_funcs, counts.functions, "function count")?,
            ),
            DESC_TABLE => (
                SymbolKind::None,
                total_count(counts.imported_tables, counts.tables, "table count")?,
            ),
            DESC_MEMORY => (
                SymbolKind::Object,
                total_count(counts.imported_memories, counts.memories, "memory count")?,
            ),
            DESC_GLOBAL => (
                SymbolKind::Object,
                total_count(counts.imported_globals, counts.globals, "global count")?,
            ),
            _ => return Err(Error::Malformed("bad export descriptor")),
        };
        if index >= limit {
            return Err(Error::Malformed("export index out of range"));
        }
        if desc == DESC_FUNC {
            add_symbol(module, &name, kind, index)?;
            if name == EXPORT_START {
                module.set_entry(index);
            }
        }
        module.add_export(Export {
            name: name_id,
            address: index,
            ordinal: None,
        });
    }
    ensure_empty(&r)
}

fn validate_start(payload: &[u8], module: &mut ObjectModule, counts: &Counts) -> Result<()> {
    let mut r = ByteReader::new(payload, stratum_oir::Endianness::Little);
    let index = r.read_uleb128()?;
    if index >= total_count(counts.imported_funcs, counts.functions, "function count")? {
        return Err(Error::Malformed("start function out of range"));
    }
    if !counts
        .start_compatible_functions
        .get(u64_to_usize(index, "start function index")?)
        .copied()
        .unwrap_or(false)
    {
        return Err(Error::Malformed("start function must have type [] -> []"));
    }
    module.set_entry(index);
    ensure_empty(&r)
}

fn read_element_kind(r: &mut ByteReader<'_>) -> Result<()> {
    if r.read_u8()? == 0 {
        Ok(())
    } else {
        Err(Error::Malformed("bad element kind"))
    }
}

fn read_reference_type(r: &mut ByteReader<'_>) -> Result<u8> {
    match r.read_u8()? {
        value @ (0x70 | 0x6F) => Ok(value),
        _ => Err(Error::Malformed("bad reference type")),
    }
}

fn read_function_indices(r: &mut ByteReader<'_>, functions: u64) -> Result<()> {
    let count = r.read_uleb128()?;
    for _ in 0..count {
        if r.read_uleb128()? >= functions {
            return Err(Error::Malformed("element function index out of range"));
        }
    }
    Ok(())
}

fn read_element_expressions(
    r: &mut ByteReader<'_>,
    counts: &Counts,
    expected_type: u8,
) -> Result<()> {
    let count = r.read_uleb128()?;
    for _ in 0..count {
        read_const_expr(r, counts, expected_type)?;
    }
    Ok(())
}

fn require_table_type(index: u64, counts: &Counts, expected: u8) -> Result<()> {
    if index >= total_count(counts.imported_tables, counts.tables, "table count")? {
        return Err(Error::Malformed("element table index out of range"));
    }
    let actual = counts
        .table_types
        .get(u64_to_usize(index, "element table index")?)
        .copied()
        .ok_or(Error::Malformed("element table index out of range"))?;
    if actual == expected {
        Ok(())
    } else {
        Err(Error::Malformed("element type does not match table type"))
    }
}

fn require_memory_index(index: u64, counts: &Counts) -> Result<()> {
    if index < total_count(counts.imported_memories, counts.memories, "memory count")? {
        Ok(())
    } else {
        Err(Error::Malformed("data memory index out of range"))
    }
}

fn validate_element(payload: &[u8], counts: &Counts) -> Result<()> {
    let mut r = ByteReader::new(payload, stratum_oir::Endianness::Little);
    let count = r.read_uleb128()?;
    let functions = total_count(counts.imported_funcs, counts.functions, "function count")?;
    for _ in 0..count {
        let flags = r.read_uleb128()?;
        match flags {
            0 => {
                require_table_type(0, counts, REF_FUNC)?;
                read_const_expr(&mut r, counts, VAL_I32)?;
                read_function_indices(&mut r, functions)?;
            }
            1 | 3 => {
                read_element_kind(&mut r)?;
                read_function_indices(&mut r, functions)?;
            }
            2 => {
                require_table_type(r.read_uleb128()?, counts, REF_FUNC)?;
                read_const_expr(&mut r, counts, VAL_I32)?;
                read_element_kind(&mut r)?;
                read_function_indices(&mut r, functions)?;
            }
            4 => {
                require_table_type(0, counts, REF_FUNC)?;
                read_const_expr(&mut r, counts, VAL_I32)?;
                read_element_expressions(&mut r, counts, REF_FUNC)?;
            }
            5 | 7 => {
                let element_type = read_reference_type(&mut r)?;
                read_element_expressions(&mut r, counts, element_type)?;
            }
            6 => {
                let table = r.read_uleb128()?;
                read_const_expr(&mut r, counts, VAL_I32)?;
                let element_type = read_reference_type(&mut r)?;
                require_table_type(table, counts, element_type)?;
                read_element_expressions(&mut r, counts, element_type)?;
            }
            _ => return Err(Error::Malformed("unsupported element segment")),
        }
    }
    ensure_empty(&r)
}

fn validate_code(payload: &[u8], counts: &Counts) -> Result<()> {
    let mut r = ByteReader::new(payload, stratum_oir::Endianness::Little);
    let count = r.read_uleb128()?;
    if count != counts.functions {
        return Err(Error::Malformed("function/code count mismatch"));
    }
    for _ in 0..count {
        let size = r.read_uleb128()?;
        let size = u64_to_usize(size, "body length")?;
        let body = r.read_bytes(size)?;
        let mut body_reader = ByteReader::new(body, stratum_oir::Endianness::Little);
        let local_count = body_reader.read_uleb128()?;
        for _ in 0..local_count {
            let _ = body_reader.read_uleb128()?;
            validate_value_type(body_reader.read_u8()?)?;
        }
        if body_reader.remaining() == 0 {
            return Err(Error::Malformed("empty function expression"));
        }
        if body.last().copied() != Some(OP_END) {
            return Err(Error::Malformed("function body missing terminal end"));
        }
    }
    ensure_empty(&r)
}

fn validate_data(payload: &[u8], counts: &Counts) -> Result<()> {
    let mut r = ByteReader::new(payload, stratum_oir::Endianness::Little);
    let count = r.read_uleb128()?;
    if let Some(expected) = counts.data_count
        && count != expected
    {
        return Err(Error::Malformed("data count mismatch"));
    }
    for _ in 0..count {
        let flags = r.read_uleb128()?;
        match flags {
            0 => {
                require_memory_index(0, counts)?;
                read_const_expr(&mut r, counts, VAL_I32)?;
            }
            1 => {}
            2 => {
                require_memory_index(r.read_uleb128()?, counts)?;
                read_const_expr(&mut r, counts, VAL_I32)?;
            }
            _ => return Err(Error::Malformed("unsupported data segment")),
        }
        let len = r.read_uleb128()?;
        let len = u64_to_usize(len, "data length")?;
        let _ = r.read_bytes(len)?;
    }
    ensure_empty(&r)
}

fn validate_data_count(payload: &[u8], counts: &mut Counts) -> Result<()> {
    let mut r = ByteReader::new(payload, stratum_oir::Endianness::Little);
    let count = r.read_uleb128()?;
    ensure_empty(&r)?;
    counts.data_count = Some(count);
    Ok(())
}

fn validate_name(payload: &[u8]) -> Result<()> {
    let mut r = ByteReader::new(payload, stratum_oir::Endianness::Little);
    let name = read_name(&mut r)?;
    if name != "name" {
        return Ok(());
    }
    let mut last_subsection = 0;
    while r.remaining() > 0 {
        let id = r.read_u8()?;
        if id != 0 && id <= last_subsection {
            return Err(Error::Malformed("name subsections out of order"));
        }
        if id != 0 {
            last_subsection = id;
        }
        let size = r.read_uleb128()?;
        let size = u64_to_usize(size, "name subsection")?;
        let _ = r.read_bytes(size)?;
    }
    Ok(())
}

fn validate_section(
    id: u8,
    payload: &[u8],
    module: &mut ObjectModule,
    counts: &mut Counts,
) -> Result<()> {
    match id {
        SECTION_CUSTOM => validate_name(payload),
        SECTION_TYPE => validate_type(payload, counts),
        SECTION_IMPORT => validate_import(payload, module, counts),
        SECTION_FUNCTION => validate_function(payload, counts),
        SECTION_TABLE => validate_table(payload, counts),
        SECTION_MEMORY => validate_memory(payload, counts),
        SECTION_GLOBAL => validate_global(payload, counts),
        SECTION_EXPORT => validate_export(payload, module, counts),
        SECTION_START => validate_start(payload, module, counts),
        SECTION_ELEMENT => validate_element(payload, counts),
        SECTION_CODE => validate_code(payload, counts),
        SECTION_DATA => validate_data(payload, counts),
        SECTION_DATA_COUNT => validate_data_count(payload, counts),
        _ => Err(Error::Malformed("bad section id")),
    }
}

fn validate_required_sections(counts: &Counts, saw_code: bool, saw_data: bool) -> Result<()> {
    if counts.functions != 0 && !saw_code {
        return Err(Error::Malformed(
            "function section has definitions but code section is absent",
        ));
    }
    if counts.data_count.is_some_and(|count| count != 0) && !saw_data {
        return Err(Error::Malformed(
            "data count is nonzero but data section is absent",
        ));
    }
    Ok(())
}

/// Validates and parses `wasm32` binary bytes into an [`ObjectModule`].
///
/// Recovers standard and custom section payloads as preserved Wasm format facts, projects import
/// and export metadata and code/data roles, and sets [`ObjectModule::entry`] only when the module
/// declares a `start` section or exports `_start`. Also accessible through [`crate::Wasm`] via
/// [`stratum_oir::OirBridge::read`], and pairs with [`crate::write()`] for byte-identical
/// round-trips.
///
/// # Errors
///
/// Returns an error for malformed headers, invalid section ids, truncated payloads, invalid LEB128
/// encodings, unsupported proposals (such as `memory64`, exception tags, GC types, or components),
/// or malformed subsection encodings.
pub fn read(bytes: &[u8]) -> Result<ObjectModule> {
    validate_module(bytes)?;
    project_module(bytes)
}

fn project_module(bytes: &[u8]) -> Result<ObjectModule> {
    let mut r = ByteReader::new(bytes, stratum_oir::Endianness::Little);
    if r.read_bytes(4)? != WASM_MAGIC {
        return Err(Error::Malformed("bad wasm magic"));
    }
    if r.read_bytes(4)? != WASM_VERSION {
        return Err(Error::Malformed("unsupported wasm version"));
    }

    let mut module = ObjectModule::new(BinaryFormat::Wasm, TargetSpec::wasm32());
    let mut facts = WasmFacts::new();
    let mut counts = Counts::new();
    let mut last_rank = 0;
    let mut saw_code = false;
    let mut saw_data = false;

    while r.remaining() > 0 {
        let id = r.read_u8()?;
        if id > SECTION_MAX_STANDARD {
            return Err(Error::Malformed("bad section id"));
        }
        let rank = section_rank(id);
        if id != SECTION_CUSTOM {
            if rank <= last_rank {
                return Err(Error::Malformed("sections out of order"));
            }
            last_rank = rank;
        }
        let size = r.read_uleb128()?;
        let size = u64_to_usize(size, "section length")?;
        let payload = r.read_bytes(size)?;
        let name = section_name(id, payload)?;
        validate_section(id, payload, &mut module, &mut counts)?;
        saw_code |= id == SECTION_CODE;
        saw_data |= id == SECTION_DATA;
        let name_id = module.intern(name)?;
        let kind = section_kind(id, name);
        let size = u64::try_from(payload.len()).unwrap_or(u64::MAX);
        facts.sections.push(WasmSection {
            id,
            name: name_id,
            payload: payload.to_vec(),
        });
        let section = Section {
            name: name_id,
            kind,
            flags: section_flags(kind),
            align: 1,
            address: 0,
            data: payload.to_vec(),
            size,
        };
        let _ = module.add_section(section)?;
    }

    validate_required_sections(&counts, saw_code, saw_data)?;

    facts.entry = module.entry();
    module.set_format_facts(FormatFacts::Wasm(facts));
    Ok(module)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consts::{EXPORT_MEMORY, REF_FUNC, VAL_I32};
    use crate::write;
    use stratum_oir::{ByteWriter, Endianness};

    fn finish(w: ByteWriter) -> Vec<u8> {
        w.finish().unwrap()
    }

    fn payload(mut build: impl FnMut(&mut ByteWriter)) -> Vec<u8> {
        let mut w = ByteWriter::new(Endianness::Little);
        build(&mut w);
        finish(w)
    }

    fn write_i32_zero_expr(w: &mut ByteWriter) {
        w.write_u8(OP_I32_CONST);
        w.write_sleb128(0);
        w.write_u8(OP_END);
    }

    fn write_function_index_vector(w: &mut ByteWriter, index: u64) {
        w.write_uleb128(1);
        w.write_uleb128(index);
    }

    fn write_ref_null_vector(w: &mut ByteWriter) {
        w.write_uleb128(1);
        w.write_u8(0xD0);
        w.write_u8(REF_FUNC);
        w.write_u8(OP_END);
    }

    fn wasm_with_sections(sections: &[(u8, &[u8])]) -> Vec<u8> {
        let mut w = ByteWriter::new(Endianness::Little);
        w.write_bytes(&WASM_MAGIC);
        w.write_bytes(&WASM_VERSION);
        for (id, payload) in sections {
            w.write_u8(*id);
            w.write_uleb128(u64::try_from(payload.len()).unwrap());
            w.write_bytes(payload);
        }
        finish(w)
    }

    fn wasm_with_one_section(id: u8, body: &[u8]) -> Vec<u8> {
        wasm_with_sections(&[(id, body)])
    }

    fn named_payload(name: &str) -> Vec<u8> {
        payload(|w| write::write_name(w, name).unwrap())
    }

    fn type_payload(type_count: u64) -> Vec<u8> {
        payload(|w| {
            w.write_uleb128(type_count);
            for _ in 0..type_count {
                w.write_u8(TYPE_FUNC);
                w.write_uleb128(0);
                w.write_uleb128(0);
            }
        })
    }

    fn module() -> ObjectModule {
        ObjectModule::new(BinaryFormat::Wasm, TargetSpec::wasm32())
    }

    fn counts_with_types(types: u64) -> Counts {
        Counts {
            types,
            start_compatible_types: alloc::vec![true; usize::try_from(types).unwrap()],
            ..Counts::new()
        }
    }

    fn counts_with_imported_global(value_type: u8, mutable: bool) -> Counts {
        let mut counts = Counts::new();
        counts.imported_globals = 1;
        counts.imported_global_types.push(GlobalType {
            value_type,
            mutable,
        });
        counts
    }

    #[test]
    fn helpers_reject_bad_input() {
        assert!(u64_to_usize_with_max(2, "usize", 1).is_err());

        let reader = ByteReader::new(&[0], Endianness::Little);
        assert!(ensure_empty(&reader).is_err());
        assert_eq!(
            section_name(SECTION_CUSTOM, &named_payload("other")).unwrap(),
            "wasm.custom"
        );
        assert!(section_name(SECTION_MAX_STANDARD + 1, &[]).is_err());
        assert!(validate_value_type(0).is_err());
        let mut bad_name = ByteReader::new(&[1, 0xff], Endianness::Little);
        assert!(read_name(&mut bad_name).is_err());
        let mut short_name = ByteReader::new(&[2, b'a'], Endianness::Little);
        assert!(read_name(&mut short_name).is_err());
        let mut bad_table = ByteReader::new(&[0], Endianness::Little);
        assert!(read_table_type(&mut bad_table).is_err());
        let mut bad_reference = ByteReader::new(&[0], Endianness::Little);
        assert!(read_reference_type(&mut bad_reference).is_err());
        let mut bad_limits = ByteReader::new(&[2], Endianness::Little);
        assert!(read_limits(&mut bad_limits, 1, "test limit", false).is_err());
        for bytes in [&[0, 2][..], &[1, 0, 2], &[3, 0, 0]] {
            let mut limits = ByteReader::new(bytes, Endianness::Little);
            assert!(read_limits(&mut limits, 1, "test limit", false).is_err());
        }

        let mut mismatched_tables = Counts::new();
        mismatched_tables.tables = 1;
        mismatched_tables.table_types.push(REF_FUNC);
        assert!(require_table_type(0, &mismatched_tables, 0x6F).is_err());

        let mut missing_code = Counts::new();
        missing_code.functions = 1;
        assert!(validate_required_sections(&missing_code, false, false).is_err());
        let mut missing_data = Counts::new();
        missing_data.data_count = Some(1);
        assert!(validate_required_sections(&missing_data, false, false).is_err());
    }

    #[test]
    fn projection_parser_reports_header_id_and_order_errors() {
        let mut bad_magic = WASM_MAGIC;
        bad_magic[0] = 1;
        let mut bytes = bad_magic.to_vec();
        bytes.extend_from_slice(&WASM_VERSION);
        assert!(project_module(&bytes).is_err());

        let mut bad_version = Vec::from(WASM_MAGIC);
        bad_version.extend_from_slice(&[2, 0, 0, 0]);
        assert!(project_module(&bad_version).is_err());

        assert!(project_module(&wasm_with_one_section(SECTION_MAX_STANDARD + 1, &[])).is_err());
        let empty_types = [0];
        assert!(
            project_module(&wasm_with_sections(&[
                (SECTION_TYPE, empty_types.as_slice()),
                (SECTION_TYPE, empty_types.as_slice()),
            ]))
            .is_err()
        );
    }

    #[test]
    fn limit_and_type_variants_are_validated() {
        let limits = payload(|w| {
            w.write_uleb128(1);
            w.write_u8(1);
            w.write_uleb128(2);
            w.write_uleb128(3);
        });
        assert!(validate_memory(&limits, &mut Counts::new()).is_ok());

        let bad_limits = payload(|w| {
            w.write_uleb128(1);
            w.write_u8(1);
            w.write_uleb128(4);
            w.write_uleb128(3);
        });
        assert!(validate_memory(&bad_limits, &mut Counts::new()).is_err());

        let bad_form = payload(|w| {
            w.write_uleb128(1);
            w.write_u8(0);
        });
        assert!(validate_type(&bad_form, &mut Counts::new()).is_err());

        let bad_function = payload(|w| {
            w.write_uleb128(1);
            w.write_uleb128(2);
        });
        assert!(validate_function(&bad_function, &mut counts_with_types(1)).is_err());
    }

    #[test]
    fn public_reader_accepts_advertised_simd_and_shared_memory_and_rejects_bad_code() {
        let simd_type = [
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x05, 0x01, 0x60, 0x01, 0x7b,
            0x00,
        ];
        assert!(read(&simd_type).is_ok());

        let shared_memory = [
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x05, 0x04, 0x01, 0x03, 0x01, 0x01,
        ];
        assert!(read(&shared_memory).is_ok());

        let v128_global = [
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x06, 0x16, 0x01, 0x7b, 0x00, 0xfd,
            0x0c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0b,
        ];
        let parsed = read(&v128_global).unwrap();
        assert_eq!(write(&parsed).unwrap(), v128_global);

        let extended_const = [
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x06, 0x09, 0x01, 0x7f, 0x00, 0x41,
            0x01, 0x41, 0x02, 0x6a, 0x0b,
        ];
        let parsed = read(&extended_const).unwrap();
        assert_eq!(write(&parsed).unwrap(), extended_const);

        let invalid_opcode = [
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
            0x03, 0x02, 0x01, 0x00, 0x0a, 0x05, 0x01, 0x03, 0x00, 0xff, 0x0b,
        ];
        assert!(read(&invalid_opcode).is_err());

        let oversized_i32_const = [
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x06, 0x0a, 0x01, 0x7f, 0x00, 0x41,
            0x80, 0x80, 0x80, 0x80, 0x08, 0x0b,
        ];
        assert!(read(&oversized_i32_const).is_err());

        // The codec intentionally projects wasm32 core modules, so validation must reject
        // proposal sections and encodings that its object model cannot represent losslessly.
        let memory64 = [
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x05, 0x03, 0x01, 0x04, 0x00,
        ];
        assert!(validate_module(&memory64).is_err());
        let exception_tag = [
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
            0x0d, 0x03, 0x01, 0x00, 0x00,
        ];
        assert!(validate_module(&exception_tag).is_err());
    }

    #[test]
    fn imports_cover_all_descriptor_arms() {
        let import_payload = payload(|w| {
            w.write_uleb128(3);
            for (name, desc) in [
                ("table", DESC_TABLE),
                ("memory", DESC_MEMORY),
                ("global", DESC_GLOBAL),
            ] {
                write::write_name(w, "env").unwrap();
                write::write_name(w, name).unwrap();
                w.write_u8(desc);
                if desc == DESC_TABLE {
                    w.write_u8(REF_FUNC);
                    w.write_u8(0);
                    w.write_uleb128(1);
                } else if desc == DESC_MEMORY {
                    w.write_u8(0);
                    w.write_uleb128(1);
                } else {
                    w.write_u8(VAL_I32);
                    w.write_u8(1);
                }
            }
        });
        let mut object = module();
        let mut counts = counts_with_types(1);
        assert!(validate_import(&import_payload, &mut object, &mut counts).is_ok());
        assert_eq!(
            counts.imported_global_types,
            [GlobalType {
                value_type: VAL_I32,
                mutable: true,
            }]
        );

        let bad_type = payload(|w| {
            w.write_uleb128(1);
            write::write_name(w, "env").unwrap();
            write::write_name(w, "f").unwrap();
            w.write_u8(DESC_FUNC);
            w.write_uleb128(1);
        });
        assert!(validate_import(&bad_type, &mut module(), &mut counts_with_types(1)).is_err());

        let bad_desc = payload(|w| {
            w.write_uleb128(1);
            write::write_name(w, "env").unwrap();
            write::write_name(w, "x").unwrap();
            w.write_u8(9);
        });
        assert!(validate_import(&bad_desc, &mut module(), &mut counts_with_types(1)).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the table exercises every standard constant-expression producer, extended operator, and rejection edge together"
    )]
    fn global_and_const_expr_variants_are_validated() {
        for (opcode, value_type, valid) in [
            (OP_I32_CONST, VAL_I32, true),
            (0x42, 0x7E, true),
            (0x43, 0x7D, true),
            (0x44, 0x7C, true),
            (0xFD, 0x7B, true),
            (0x23, VAL_I32, true),
            (0xD2, REF_FUNC, true),
            (0xD0, 0x6F, true),
            (0, VAL_I32, false),
        ] {
            let body = payload(|w| {
                w.write_uleb128(1);
                w.write_u8(value_type);
                w.write_u8(0);
                w.write_u8(opcode);
                match opcode {
                    OP_I32_CONST | 0x42 => w.write_sleb128(-1),
                    0x43 => w.write_u32(1),
                    0x44 => w.write_u64(1),
                    0xFD => {
                        w.write_uleb128(0x0C);
                        w.write_bytes(&[0; 16]);
                    }
                    0x23 | 0xD2 => w.write_uleb128(0),
                    0xD0 => w.write_u8(value_type),
                    _ => {}
                }
                w.write_u8(OP_END);
            });
            let mut counts = counts_with_imported_global(VAL_I32, false);
            counts.functions = 1;
            assert_eq!(validate_global(&body, &mut counts).is_ok(), valid);
        }

        let bad_simd = payload(|w| {
            w.write_uleb128(1);
            w.write_u8(0x7B);
            w.write_u8(0);
            w.write_u8(0xFD);
            w.write_uleb128(0);
            w.write_u8(OP_END);
        });
        assert!(validate_global(&bad_simd, &mut Counts::new()).is_err());

        for (value_type, const_opcode, operators) in [
            (VAL_I32, OP_I32_CONST, [0x6A, 0x6B, 0x6C]),
            (0x7E, 0x42, [0x7C, 0x7D, 0x7E]),
        ] {
            for operator in operators {
                let body = payload(|w| {
                    w.write_uleb128(1);
                    w.write_u8(value_type);
                    w.write_u8(0);
                    w.write_u8(const_opcode);
                    w.write_sleb128(1);
                    w.write_u8(const_opcode);
                    w.write_sleb128(2);
                    w.write_u8(operator);
                    w.write_u8(OP_END);
                });
                assert!(validate_global(&body, &mut Counts::new()).is_ok());
            }
        }

        let mut stack = Vec::new();
        assert!(apply_const_binary(&mut stack, VAL_I32).is_err());
        push_const_type(&mut stack, VAL_I32).unwrap();
        push_const_type(&mut stack, 0x7E).unwrap();
        assert!(apply_const_binary(&mut stack, VAL_I32).is_err());

        let global_get = |result_type| {
            payload(|w| {
                w.write_uleb128(1);
                w.write_u8(result_type);
                w.write_u8(0);
                w.write_u8(0x23);
                w.write_uleb128(0);
                w.write_u8(OP_END);
            })
        };
        assert!(
            validate_global(
                &global_get(VAL_I32),
                &mut counts_with_imported_global(VAL_I32, true),
            )
            .is_err()
        );
        assert!(
            validate_global(
                &global_get(0x7E),
                &mut counts_with_imported_global(VAL_I32, false),
            )
            .is_err()
        );

        let extra_value = payload(|w| {
            w.write_uleb128(1);
            w.write_u8(VAL_I32);
            w.write_u8(0);
            for value in [0_i64, 1] {
                w.write_u8(OP_I32_CONST);
                w.write_sleb128(value);
            }
            w.write_u8(OP_END);
        });
        assert!(validate_global(&extra_value, &mut Counts::new()).is_err());

        let empty_expression = payload(|w| {
            w.write_uleb128(1);
            w.write_u8(VAL_I32);
            w.write_u8(0);
            w.write_u8(OP_END);
        });
        assert!(validate_global(&empty_expression, &mut Counts::new()).is_err());

        let bad_mutability = payload(|w| {
            w.write_uleb128(1);
            w.write_u8(VAL_I32);
            w.write_u8(2);
        });
        assert!(validate_global(&bad_mutability, &mut Counts::new()).is_err());

        let bad_opcode = payload(|w| {
            w.write_uleb128(1);
            w.write_u8(VAL_I32);
            w.write_u8(0);
            w.write_u8(0x45);
        });
        assert!(validate_global(&bad_opcode, &mut Counts::new()).is_err());
    }

    #[test]
    fn exports_and_start_are_validated() {
        let bad_export = payload(|w| {
            w.write_uleb128(1);
            write::write_name(w, "bad").unwrap();
            w.write_u8(9);
            w.write_uleb128(0);
        });
        assert!(validate_export(&bad_export, &mut module(), &Counts::new()).is_err());

        let memory_export = payload(|w| {
            w.write_uleb128(1);
            write::write_name(w, EXPORT_MEMORY).unwrap();
            w.write_u8(DESC_MEMORY);
            w.write_uleb128(0);
        });
        let mut counts = Counts::new();
        counts.memories = 1;
        assert!(validate_export(&memory_export, &mut module(), &counts).is_ok());

        let start = payload(|w| w.write_uleb128(2));
        assert!(validate_start(&start, &mut module(), &counts_with_types(0)).is_err());

        let duplicate_export = payload(|w| {
            w.write_uleb128(2);
            for _ in 0..2 {
                write::write_name(w, "same").unwrap();
                w.write_u8(DESC_FUNC);
                w.write_uleb128(0);
            }
        });
        let mut function_counts = Counts::new();
        function_counts.functions = 1;
        assert!(validate_export(&duplicate_export, &mut module(), &function_counts).is_err());

        let out_of_range_export = payload(|w| {
            w.write_uleb128(1);
            write::write_name(w, "missing").unwrap();
            w.write_u8(DESC_FUNC);
            w.write_uleb128(0);
        });
        assert!(validate_export(&out_of_range_export, &mut module(), &Counts::new()).is_err());

        let incompatible_start = payload(|w| w.write_uleb128(0));
        let mut incompatible_counts = Counts::new();
        incompatible_counts.functions = 1;
        incompatible_counts.start_compatible_functions.push(false);
        assert!(validate_start(&incompatible_start, &mut module(), &incompatible_counts,).is_err());
    }

    #[test]
    fn public_reader_rejects_duplicate_exports_and_typed_start_functions() {
        let function_section = payload(|w| {
            w.write_uleb128(1);
            w.write_uleb128(0);
        });
        let body = write::empty_body();
        let code_section = write::build_code_section(&[body.as_slice()]).unwrap();

        let duplicate_exports = payload(|w| {
            w.write_uleb128(2);
            for _ in 0..2 {
                write::write_name(w, "x").unwrap();
                w.write_u8(DESC_FUNC);
                w.write_uleb128(0);
            }
        });
        let types = type_payload(1);
        assert!(
            read(&wasm_with_sections(&[
                (SECTION_TYPE, types.as_slice()),
                (SECTION_FUNCTION, function_section.as_slice()),
                (SECTION_EXPORT, duplicate_exports.as_slice()),
                (SECTION_CODE, code_section.as_slice()),
            ]))
            .is_err()
        );

        let typed_start = payload(|w| {
            w.write_uleb128(1);
            w.write_u8(TYPE_FUNC);
            w.write_uleb128(1);
            w.write_u8(VAL_I32);
            w.write_uleb128(0);
        });
        let start = payload(|w| w.write_uleb128(0));
        assert!(
            read(&wasm_with_sections(&[
                (SECTION_TYPE, typed_start.as_slice()),
                (SECTION_FUNCTION, function_section.as_slice()),
                (SECTION_START, start.as_slice()),
                (SECTION_CODE, code_section.as_slice()),
            ]))
            .is_err()
        );
        assert_eq!(
            read(&wasm_with_sections(&[
                (SECTION_TYPE, types.as_slice()),
                (SECTION_FUNCTION, function_section.as_slice()),
                (SECTION_START, start.as_slice()),
                (SECTION_CODE, code_section.as_slice()),
            ]))
            .unwrap()
            .entry(),
            Some(0)
        );

        let imported_function = payload(|w| {
            w.write_uleb128(1);
            write::write_name(w, "env").unwrap();
            write::write_name(w, "start").unwrap();
            w.write_u8(DESC_FUNC);
            w.write_uleb128(0);
        });
        assert!(
            read(&wasm_with_sections(&[
                (SECTION_TYPE, typed_start.as_slice()),
                (SECTION_IMPORT, imported_function.as_slice()),
                (SECTION_START, start.as_slice()),
            ]))
            .is_err()
        );
        assert!(
            read(&wasm_with_sections(&[
                (SECTION_TYPE, types.as_slice()),
                (SECTION_IMPORT, imported_function.as_slice()),
                (SECTION_START, start.as_slice()),
            ]))
            .is_ok()
        );
    }

    #[test]
    fn public_reader_rejects_out_of_range_exports_for_every_index_space() {
        let type_section = type_payload(1);
        let function_section = payload(|w| {
            w.write_uleb128(1);
            w.write_uleb128(0);
        });
        let table_section = payload(|w| {
            w.write_uleb128(1);
            w.write_u8(REF_FUNC);
            w.write_u8(0);
            w.write_uleb128(1);
        });
        let memory_section = payload(|w| {
            w.write_uleb128(1);
            w.write_u8(0);
            w.write_uleb128(1);
        });
        let global_section = payload(|w| {
            w.write_uleb128(1);
            w.write_u8(VAL_I32);
            w.write_u8(0);
            w.write_u8(OP_I32_CONST);
            w.write_sleb128(0);
            w.write_u8(OP_END);
        });
        for (prefix, descriptor) in [
            (
                alloc::vec![
                    (SECTION_TYPE, type_section.as_slice()),
                    (SECTION_FUNCTION, function_section.as_slice())
                ],
                DESC_FUNC,
            ),
            (
                alloc::vec![(SECTION_TABLE, table_section.as_slice())],
                DESC_TABLE,
            ),
            (
                alloc::vec![(SECTION_MEMORY, memory_section.as_slice())],
                DESC_MEMORY,
            ),
            (
                alloc::vec![(SECTION_GLOBAL, global_section.as_slice())],
                DESC_GLOBAL,
            ),
        ] {
            let export_section = payload(|w| {
                w.write_uleb128(1);
                write::write_name(w, "x").unwrap();
                w.write_u8(descriptor);
                w.write_uleb128(1);
            });
            let mut sections = prefix;
            sections.push((SECTION_EXPORT, export_section.as_slice()));
            assert!(read(&wasm_with_sections(&sections)).is_err());
        }
    }

    #[test]
    fn element_section_forms_are_validated() {
        let mut counts = Counts::new();
        counts.functions = 1;
        counts.tables = 1;
        counts.table_types.push(REF_FUNC);
        for flags in 0_u64..=7 {
            let segment = payload(|w| {
                w.write_uleb128(1);
                w.write_uleb128(flags);
                if flags == 0 {
                    write_i32_zero_expr(w);
                    write_function_index_vector(w, 0);
                }
                if matches!(flags, 1 | 3) {
                    w.write_u8(0);
                    write_function_index_vector(w, 0);
                }
                if flags == 2 {
                    w.write_uleb128(0);
                    write_i32_zero_expr(w);
                    w.write_u8(0);
                    write_function_index_vector(w, 0);
                }
                if flags == 4 {
                    write_i32_zero_expr(w);
                    write_ref_null_vector(w);
                }
                if matches!(flags, 5 | 7) {
                    w.write_u8(REF_FUNC);
                    write_ref_null_vector(w);
                }
                if flags == 6 {
                    w.write_uleb128(0);
                    write_i32_zero_expr(w);
                    w.write_u8(REF_FUNC);
                    write_ref_null_vector(w);
                }
            });
            assert!(
                validate_element(&segment, &counts).is_ok(),
                "element flags {flags}"
            );
        }

        for flags in [1_u64, 2, 3] {
            let bad_kind = payload(|w| {
                w.write_uleb128(1);
                w.write_uleb128(flags);
                if flags == 2 {
                    w.write_uleb128(0);
                    write_i32_zero_expr(w);
                }
                w.write_u8(1);
            });
            assert!(validate_element(&bad_kind, &counts).is_err());
        }

        let unsupported = payload(|w| {
            w.write_uleb128(1);
            w.write_uleb128(8);
        });
        assert!(validate_element(&unsupported, &counts).is_err());

        let bad_function = payload(|w| {
            w.write_uleb128(1);
            w.write_uleb128(3);
            w.write_u8(0);
            write_function_index_vector(w, 1);
        });
        assert!(validate_element(&bad_function, &counts).is_err());

        let bad_ref_function = payload(|w| {
            w.write_uleb128(1);
            w.write_uleb128(5);
            w.write_u8(REF_FUNC);
            w.write_uleb128(1);
            w.write_u8(0xD2);
            w.write_uleb128(1);
            w.write_u8(OP_END);
        });
        assert!(validate_element(&bad_ref_function, &counts).is_err());

        let bad_table = payload(|w| {
            w.write_uleb128(1);
            w.write_uleb128(2);
            w.write_uleb128(1);
            write_i32_zero_expr(w);
            w.write_u8(0);
            w.write_uleb128(0);
        });
        assert!(validate_element(&bad_table, &counts).is_err());
    }

    #[test]
    fn active_element_types_must_match_their_selected_tables() {
        let types = type_payload(1);
        let functions = payload(|w| {
            w.write_uleb128(1);
            w.write_uleb128(0);
        });
        let extern_table = payload(|w| {
            w.write_uleb128(1);
            w.write_u8(0x6F);
            w.write_u8(0);
            w.write_uleb128(1);
        });
        let legacy_funcref = payload(|w| {
            w.write_uleb128(1);
            w.write_uleb128(0);
            write_i32_zero_expr(w);
            write_function_index_vector(w, 0);
        });
        let body = write::empty_body();
        let code = write::build_code_section(&[body.as_slice()]).unwrap();
        assert!(
            read(&wasm_with_sections(&[
                (SECTION_TYPE, types.as_slice()),
                (SECTION_FUNCTION, functions.as_slice()),
                (SECTION_TABLE, extern_table.as_slice()),
                (SECTION_ELEMENT, legacy_funcref.as_slice()),
                (SECTION_CODE, code.as_slice()),
            ]))
            .is_err()
        );

        let matching_externref = payload(|w| {
            w.write_uleb128(1);
            w.write_uleb128(6);
            w.write_uleb128(0);
            write_i32_zero_expr(w);
            w.write_u8(0x6F);
            w.write_uleb128(1);
            w.write_u8(0xD0);
            w.write_u8(0x6F);
            w.write_u8(OP_END);
        });
        assert!(
            read(&wasm_with_sections(&[
                (SECTION_TABLE, extern_table.as_slice()),
                (SECTION_ELEMENT, matching_externref.as_slice()),
            ]))
            .is_ok()
        );
    }

    #[test]
    fn code_and_data_edge_cases_are_validated() {
        let mismatch = payload(|w| w.write_uleb128(1));
        assert!(validate_code(&mismatch, &Counts::new()).is_err());

        let with_locals = payload(|w| {
            w.write_uleb128(1);
            w.write_uleb128(4);
            w.write_uleb128(1);
            w.write_uleb128(1);
            w.write_u8(VAL_I32);
            w.write_u8(OP_END);
        });
        let mut counts = Counts::new();
        counts.functions = 1;
        assert!(validate_code(&with_locals, &counts).is_ok());

        let empty_expr = payload(|w| {
            w.write_uleb128(1);
            w.write_uleb128(1);
            w.write_uleb128(0);
        });
        assert!(validate_code(&empty_expr, &counts).is_err());

        let missing_end = payload(|w| {
            w.write_uleb128(1);
            w.write_uleb128(2);
            w.write_uleb128(0);
            w.write_u8(0);
        });
        assert!(validate_code(&missing_end, &counts).is_err());

        let passive_data = payload(|w| {
            w.write_uleb128(1);
            w.write_uleb128(1);
            w.write_uleb128(0);
        });
        assert!(validate_data(&passive_data, &Counts::new()).is_ok());

        let memory_indexed_data = payload(|w| {
            w.write_uleb128(1);
            w.write_uleb128(2);
            w.write_uleb128(0);
            w.write_u8(OP_I32_CONST);
            w.write_sleb128(0);
            w.write_u8(OP_END);
            w.write_uleb128(0);
        });
        let mut memory_counts = Counts::new();
        memory_counts.memories = 1;
        assert!(validate_data(&memory_indexed_data, &memory_counts).is_ok());
        assert!(validate_data(&memory_indexed_data, &Counts::new()).is_err());

        let mut expected = Counts::new();
        expected.data_count = Some(2);
        assert!(validate_data(&passive_data, &expected).is_err());

        let bad_segment = payload(|w| {
            w.write_uleb128(1);
            w.write_uleb128(3);
        });
        assert!(validate_data(&bad_segment, &Counts::new()).is_err());
    }

    #[test]
    fn name_sections_and_validate_section_default_are_covered() {
        assert!(validate_name(&named_payload("not-name")).is_ok());

        let out_of_order = payload(|w| {
            write::write_name(w, "name").unwrap();
            w.write_u8(1);
            w.write_uleb128(0);
            w.write_u8(1);
            w.write_uleb128(0);
        });
        assert!(validate_name(&out_of_order).is_err());
        assert!(
            validate_section(
                SECTION_MAX_STANDARD + 1,
                &[],
                &mut module(),
                &mut Counts::new()
            )
            .is_err()
        );
    }

    #[test]
    fn top_level_order_and_default_entry_are_covered() {
        let mut bad_version = alloc::vec![];
        bad_version.extend_from_slice(&WASM_MAGIC);
        bad_version.extend_from_slice(&[2, 0, 0, 0]);
        assert!(read(&bad_version).is_err());

        let mut bad_section_id = alloc::vec![];
        bad_section_id.extend_from_slice(&WASM_MAGIC);
        bad_section_id.extend_from_slice(&WASM_VERSION);
        bad_section_id.push(SECTION_MAX_STANDARD + 1);
        bad_section_id.push(0);
        assert!(read(&bad_section_id).is_err());

        let mut missing_section_size = alloc::vec![];
        missing_section_size.extend_from_slice(&WASM_MAGIC);
        missing_section_size.extend_from_slice(&WASM_VERSION);
        missing_section_size.push(SECTION_CUSTOM);
        assert!(read(&missing_section_size).is_err());

        let mut truncated_section_payload = alloc::vec![];
        truncated_section_payload.extend_from_slice(&WASM_MAGIC);
        truncated_section_payload.extend_from_slice(&WASM_VERSION);
        truncated_section_payload.push(SECTION_CUSTOM);
        truncated_section_payload.push(2);
        truncated_section_payload.push(0);
        assert!(read(&truncated_section_payload).is_err());

        let bad_custom_name = wasm_with_one_section(SECTION_CUSTOM, &[0x80]);
        assert!(read(&bad_custom_name).is_err());

        let memory = write::build_memory_section().unwrap();
        let types = write::build_type_section().unwrap();
        let out_of_order = wasm_with_sections(&[
            (SECTION_MEMORY, memory.as_slice()),
            (SECTION_TYPE, types.as_slice()),
        ]);
        assert!(read(&out_of_order).is_err());

        let funcs = write::build_function_section(2).unwrap();
        let body = write::empty_body();
        let code = write::build_code_section(&[body.as_slice(), body.as_slice()]).unwrap();
        let bytes = wasm_with_sections(&[
            (SECTION_TYPE, types.as_slice()),
            (SECTION_FUNCTION, funcs.as_slice()),
            (SECTION_CODE, code.as_slice()),
        ]);
        let module = read(&bytes).unwrap();
        assert_eq!(module.entry(), None);
        assert!(module.wasm().is_some());
    }

    #[test]
    fn code_body_must_end_with_end_opcode() {
        let types = write::build_type_section().unwrap();
        let funcs = write::build_function_section(1).unwrap();
        let mut body = write::empty_body();
        let _ = body.pop();
        let code = write::build_code_section(&[body.as_slice()]).unwrap();
        let bytes = wasm_with_sections(&[
            (SECTION_TYPE, types.as_slice()),
            (SECTION_FUNCTION, funcs.as_slice()),
            (SECTION_CODE, code.as_slice()),
        ]);

        assert!(read(&bytes).is_err());
    }

    #[test]
    fn nonempty_function_and_data_counts_require_their_payload_sections() {
        let types = write::build_type_section().unwrap();
        let funcs = write::build_function_section(1).unwrap();
        let missing_code = wasm_with_sections(&[
            (SECTION_TYPE, types.as_slice()),
            (SECTION_FUNCTION, funcs.as_slice()),
        ]);
        assert!(read(&missing_code).is_err());

        let nonzero_data_count = payload(|w| w.write_uleb128(1));
        assert!(
            read(&wasm_with_one_section(
                SECTION_DATA_COUNT,
                &nonzero_data_count
            ))
            .is_err()
        );

        let zero_data_count = payload(|w| w.write_uleb128(0));
        assert!(read(&wasm_with_one_section(SECTION_DATA_COUNT, &zero_data_count)).is_ok());
    }

    #[test]
    fn all_standard_section_names_are_recognized() {
        for id in SECTION_CUSTOM..=SECTION_MAX_STANDARD {
            let body = match id {
                SECTION_TYPE => type_payload(1),
                SECTION_IMPORT => payload(|w| w.write_uleb128(0)),
                SECTION_FUNCTION => payload(|w| w.write_uleb128(0)),
                SECTION_TABLE => payload(|w| w.write_uleb128(0)),
                SECTION_MEMORY => payload(|w| w.write_uleb128(0)),
                SECTION_GLOBAL => payload(|w| w.write_uleb128(0)),
                SECTION_EXPORT => payload(|w| w.write_uleb128(0)),
                SECTION_START => payload(|w| w.write_uleb128(0)),
                SECTION_ELEMENT => payload(|w| w.write_uleb128(0)),
                SECTION_CODE => payload(|w| w.write_uleb128(0)),
                SECTION_DATA => payload(|w| w.write_uleb128(0)),
                SECTION_DATA_COUNT => payload(|w| w.write_uleb128(0)),
                _ => Vec::new(),
            };
            let bytes = wasm_with_one_section(id, &body);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "section sweep verifies parser handles every section id without panicking"
            )]
            let _ = read(&bytes);
        }
    }

    #[test]
    fn non_name_custom_section_and_left_const_binary_mismatch() {
        assert_eq!(
            section_kind(SECTION_CUSTOM, "wasm.custom"),
            SectionKind::Other
        );
        let mut stack = alloc::vec![0x7E, VAL_I32];
        assert!(apply_const_binary(&mut stack, VAL_I32).is_err());
    }
}
