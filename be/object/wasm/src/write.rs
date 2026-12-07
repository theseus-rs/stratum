//! Serializes an [`ObjectModule`] into WebAssembly binary format.

use crate::consts::{
    DESC_FUNC, DESC_GLOBAL, DESC_MEMORY, DESC_TABLE, EXPORT_MEMORY, EXPORT_START, OP_CALL, OP_DROP,
    OP_END, OP_I32_CONST, REF_FUNC, SECTION_CODE, SECTION_CUSTOM, SECTION_DATA, SECTION_DATA_COUNT,
    SECTION_ELEMENT, SECTION_EXPORT, SECTION_FUNCTION, SECTION_GLOBAL, SECTION_IMPORT,
    SECTION_MEMORY, SECTION_START, SECTION_TABLE, SECTION_TYPE, TYPE_FUNC, VAL_I32, WASI_FD_WRITE,
    WASI_MODULE, WASM_MAGIC, WASM_VERSION,
};
use stratum_oir::{
    BinaryFormat, ByteReader, ByteWriter, Endianness, Error, ObjectKind, ObjectModule, Result,
    SymbolBinding, SymbolFlags, SymbolKind, TargetSpec, WasmFacts, WasmSection,
};

extern crate alloc;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Index of the exported `_start` function in the combined import/function space.
pub const ENTRY_FUNC_INDEX: u64 = 1;

fn writer() -> ByteWriter {
    ByteWriter::new(Endianness::Little)
}

fn finish(w: ByteWriter) -> Result<Vec<u8>> {
    w.finish()
}

fn usize_to_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

/// Writes a length-prefixed name (`vec(byte)`).
#[expect(
    clippy::unnecessary_wraps,
    reason = "fallible signature kept symmetric with the other section writers"
)]
pub(crate) fn write_name(w: &mut ByteWriter, name: &str) -> Result<()> {
    let bytes = name.as_bytes();
    w.write_uleb128(usize_to_u64(bytes.len()));
    w.write_bytes(bytes);
    Ok(())
}

/// Appends a section: id byte, `uleb128` payload length, then the payload.
#[expect(
    clippy::unnecessary_wraps,
    reason = "fallible signature kept symmetric with the other section writers"
)]
fn emit_section(main: &mut ByteWriter, id: u8, payload: &[u8]) -> Result<()> {
    main.write_u8(id);
    main.write_uleb128(usize_to_u64(payload.len()));
    main.write_bytes(payload);
    Ok(())
}

pub(crate) fn raw_section_id(name: &str) -> Option<u8> {
    match name {
        "wasm.custom" => Some(SECTION_CUSTOM),
        "wasm.type" => Some(SECTION_TYPE),
        "wasm.import" => Some(SECTION_IMPORT),
        "wasm.function" => Some(SECTION_FUNCTION),
        "wasm.table" => Some(SECTION_TABLE),
        "wasm.memory" => Some(SECTION_MEMORY),
        "wasm.global" => Some(SECTION_GLOBAL),
        "wasm.export" => Some(SECTION_EXPORT),
        "wasm.start" => Some(SECTION_START),
        "wasm.element" => Some(SECTION_ELEMENT),
        "wasm.code" => Some(SECTION_CODE),
        "wasm.data" => Some(SECTION_DATA),
        "wasm.data_count" => Some(SECTION_DATA_COUNT),
        _ if name.starts_with("wasm.custom.") => Some(SECTION_CUSTOM),
        _ => None,
    }
}

fn write_raw_sections(module: &ObjectModule) -> Result<Option<Vec<u8>>> {
    let mut sections = Vec::new();
    let mut saw_non_raw = false;
    for (_, section) in module.sections() {
        let name = module.resolve(section.name)?;
        if let Some(id) = raw_section_id(name) {
            sections.push(WasmSection {
                id,
                name: section.name,
                payload: section.data.clone(),
            });
        } else {
            saw_non_raw = true;
        }
    }
    if !sections.is_empty() && saw_non_raw {
        return Err(Error::Unsupported(
            "Wasm writer cannot mix raw Wasm sections with semantic sections",
        ));
    }
    if sections.is_empty() {
        return Ok(None);
    }

    let mut facts = WasmFacts {
        sections,
        entry: None,
    };
    facts.entry = fact_entry(&facts)?;
    validate_wasm_facts(module, &facts)?;

    let bytes = write_fact_sections(&facts)?;
    // Raw sections must still form a valid module. This catches payload and cross-section errors
    // which the lossless generic-projection checks deliberately do not duplicate.
    let _ = crate::read(&bytes)?;
    Ok(Some(bytes))
}

fn write_fact_sections(facts: &WasmFacts) -> Result<Vec<u8>> {
    let mut w = writer();
    w.write_bytes(&WASM_MAGIC);
    w.write_bytes(&WASM_VERSION);
    for section in &facts.sections {
        emit_section(&mut w, section.id, &section.payload)?;
    }
    finish(w)
}

fn validate_wasm_facts(module: &ObjectModule, facts: &WasmFacts) -> Result<()> {
    validate_unrepresented_projection(module)?;
    validate_section_projection(module, facts)?;
    let projected_entry = fact_entry(facts)?;
    if facts.entry != projected_entry || module.entry() != projected_entry {
        return Err(Error::Unsupported(
            "Wasm facts and generic entry point disagree",
        ));
    }
    validate_import_projection(module, facts)?;
    validate_export_projection(module, facts)?;
    validate_symbol_projection(module, facts)
}

fn validate_unrepresented_projection(module: &ObjectModule) -> Result<()> {
    if !module.segments().is_empty()
        || module.relocation_count() != 0
        || module.tls_template().is_some()
        || !module.debug().is_empty()
    {
        return Err(Error::Unsupported(
            "Wasm facts cannot represent generic segment, relocation, TLS, or debug state",
        ));
    }
    Ok(())
}

fn fact_entry(facts: &WasmFacts) -> Result<Option<u64>> {
    let mut entry = None;
    for section in &facts.sections {
        let mut r = ByteReader::new(&section.payload, Endianness::Little);
        match section.id {
            SECTION_EXPORT => {
                let count = r.read_uleb128()?;
                for _ in 0..count {
                    let name = read_name(&mut r)?;
                    let desc = r.read_u8()?;
                    let value = r.read_uleb128()?;
                    match desc {
                        DESC_FUNC if name == EXPORT_START => entry = Some(value),
                        DESC_FUNC | DESC_TABLE | DESC_MEMORY | DESC_GLOBAL => {}
                        _ => return Err(Error::Malformed("bad export descriptor")),
                    }
                }
                ensure_empty(&r)?;
            }
            SECTION_START => {
                entry = Some(r.read_uleb128()?);
                ensure_empty(&r)?;
            }
            _ => {}
        }
    }
    Ok(entry)
}

fn validate_section_projection(module: &ObjectModule, facts: &WasmFacts) -> Result<()> {
    if facts.sections.len() != module.section_count() {
        return Err(Error::Unsupported(
            "Wasm facts and generic sections disagree",
        ));
    }

    let mut last_rank = 0;
    for (fact, (_, section)) in facts.sections.iter().zip(module.sections()) {
        let rank = crate::read::section_rank(fact.id);
        if fact.id != SECTION_CUSTOM && rank <= last_rank {
            return Err(Error::Malformed("Wasm fact sections out of order"));
        }
        if fact.id != SECTION_CUSTOM {
            last_rank = rank;
        }

        let expected_name = crate::read::section_name(fact.id, &fact.payload)?;
        let expected_kind = crate::read::section_kind(fact.id, expected_name);
        let expected_size = usize_to_u64(fact.payload.len());
        if module.resolve(fact.name)? != expected_name
            || module.resolve(section.name)? != expected_name
            || section.kind != expected_kind
            || section.flags != crate::read::section_flags(expected_kind)
            || section.align != 1
            || section.address != 0
            || section.size != expected_size
            || section.data != fact.payload
        {
            return Err(Error::Unsupported(
                "Wasm facts and generic sections disagree",
            ));
        }
    }
    Ok(())
}

fn validate_import_projection(module: &ObjectModule, facts: &WasmFacts) -> Result<()> {
    let fact_imports = fact_imports(facts)?;
    if fact_imports.len() != module.imports().len() {
        return Err(Error::Unsupported(
            "Wasm facts and generic imports disagree",
        ));
    }
    for ((library, name), import) in fact_imports.iter().zip(module.imports()) {
        if module.resolve(import.library)? != library
            || module.resolve(import.name)? != name
            || import.ordinal.is_some()
            || import.hint.is_some()
        {
            return Err(Error::Unsupported(
                "Wasm facts and generic imports disagree",
            ));
        }
    }
    Ok(())
}

fn validate_export_projection(module: &ObjectModule, facts: &WasmFacts) -> Result<()> {
    let fact_exports = fact_exports(facts)?;
    if fact_exports.len() != module.exports().len() {
        return Err(Error::Unsupported(
            "Wasm facts and generic exports disagree",
        ));
    }
    for ((name, address), export) in fact_exports.iter().zip(module.exports()) {
        if module.resolve(export.name)? != name
            || export.address != *address
            || export.ordinal.is_some()
        {
            return Err(Error::Unsupported(
                "Wasm facts and generic exports disagree",
            ));
        }
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
struct ProjectedSymbol {
    name: String,
    value: u64,
}

fn validate_symbol_projection(module: &ObjectModule, facts: &WasmFacts) -> Result<()> {
    let projected = fact_symbols(facts)?;
    if projected.len() != module.symbol_count() {
        return Err(Error::Unsupported(
            "Wasm facts and generic symbols disagree",
        ));
    }
    for (expected, (_, actual)) in projected.iter().zip(module.symbols()) {
        if module.resolve(actual.name)? != expected.name
            || actual.value != expected.value
            || actual.size != 0
            || actual.section.is_some()
            || actual.kind != SymbolKind::Function
            || actual.binding != SymbolBinding::Global
            || actual.flags != SymbolFlags::none()
        {
            return Err(Error::Unsupported(
                "Wasm facts and generic symbols disagree",
            ));
        }
    }
    Ok(())
}

fn fact_symbols(facts: &WasmFacts) -> Result<Vec<ProjectedSymbol>> {
    let mut symbols = Vec::new();
    let mut imported_functions = 0_u64;
    for section in &facts.sections {
        let mut r = ByteReader::new(&section.payload, Endianness::Little);
        match section.id {
            SECTION_IMPORT => {
                let count = r.read_uleb128()?;
                for _ in 0..count {
                    let _ = read_name(&mut r)?;
                    let name = read_name(&mut r)?;
                    if skip_import_desc(&mut r)? == DESC_FUNC {
                        symbols.push(ProjectedSymbol {
                            name,
                            value: imported_functions,
                        });
                        imported_functions += 1;
                    }
                }
                ensure_empty(&r)?;
            }
            SECTION_EXPORT => {
                let count = r.read_uleb128()?;
                for _ in 0..count {
                    let name = read_name(&mut r)?;
                    let desc = r.read_u8()?;
                    let value = r.read_uleb128()?;
                    match desc {
                        DESC_FUNC => symbols.push(ProjectedSymbol { name, value }),
                        DESC_TABLE | DESC_MEMORY | DESC_GLOBAL => {}
                        _ => return Err(Error::Malformed("bad export descriptor")),
                    }
                }
                ensure_empty(&r)?;
            }
            _ => {}
        }
    }
    Ok(symbols)
}

fn fact_imports(facts: &WasmFacts) -> Result<Vec<(String, String)>> {
    let mut imports = Vec::new();
    for section in &facts.sections {
        if section.id != SECTION_IMPORT {
            continue;
        }
        let mut r = ByteReader::new(&section.payload, Endianness::Little);
        let count = r.read_uleb128()?;
        for _ in 0..count {
            let library = read_name(&mut r)?;
            let name = read_name(&mut r)?;
            skip_import_desc(&mut r)?;
            imports.push((library, name));
        }
        ensure_empty(&r)?;
    }
    Ok(imports)
}

fn fact_exports(facts: &WasmFacts) -> Result<Vec<(String, u64)>> {
    let mut exports = Vec::new();
    for section in &facts.sections {
        if section.id != SECTION_EXPORT {
            continue;
        }
        let mut r = ByteReader::new(&section.payload, Endianness::Little);
        let count = r.read_uleb128()?;
        for _ in 0..count {
            let name = read_name(&mut r)?;
            match r.read_u8()? {
                DESC_FUNC | DESC_TABLE | DESC_MEMORY | DESC_GLOBAL => {}
                _ => return Err(Error::Malformed("bad export descriptor")),
            }
            let index = r.read_uleb128()?;
            exports.push((name, index));
        }
        ensure_empty(&r)?;
    }
    Ok(exports)
}

fn read_name(r: &mut ByteReader<'_>) -> Result<String> {
    let len = r.read_uleb128()?;
    let len = usize::try_from(len).or(Err(Error::ValueOutOfRange("name length")))?;
    let bytes = r.read_bytes(len)?;
    let value = core::str::from_utf8(bytes)
        .ok()
        .ok_or(Error::Malformed("invalid UTF-8 name"))?;
    Ok(value.to_string())
}

fn skip_import_desc(r: &mut ByteReader<'_>) -> Result<u8> {
    let desc = r.read_u8()?;
    match desc {
        DESC_FUNC => {
            let _ = r.read_uleb128()?;
        }
        DESC_TABLE => {
            let _ = r.read_u8()?;
            skip_limits(r, false)?;
        }
        DESC_MEMORY => skip_limits(r, true)?,
        DESC_GLOBAL => {
            let _ = r.read_u8()?;
            let _ = r.read_u8()?;
        }
        _ => return Err(Error::Malformed("bad import descriptor")),
    }
    Ok(desc)
}

fn skip_limits(r: &mut ByteReader<'_>, allow_shared: bool) -> Result<()> {
    match r.read_u8()? {
        0x00 => {
            let _ = r.read_uleb128()?;
        }
        flags @ (0x01 | 0x03) => {
            if flags == 0x03 && !allow_shared {
                return Err(Error::Malformed("bad limits flags"));
            }
            let _ = r.read_uleb128()?;
            let _ = r.read_uleb128()?;
        }
        _ => return Err(Error::Malformed("bad limits flags")),
    }
    Ok(())
}

fn ensure_empty(r: &ByteReader<'_>) -> Result<()> {
    if r.remaining() == 0 {
        Ok(())
    } else {
        Err(Error::Malformed("section has trailing bytes"))
    }
}

/// Serializes `module` to a `wasm32` binary module.
///
/// When `module` carries preserved Wasm format facts, those standard and custom section payloads
/// are emitted directly after verifying consistency with generic OIR imports, exports, and entry
/// metadata. Legacy OIR modules without Wasm facts are laid out as a canonical `wasm32-wasi`
/// command module. Pair with [`crate::read()`] or [`crate::Wasm`] for round-trips.
///
/// # Errors
///
/// Returns an error if the target is not `wasm32`, the module is not a Wasm executable, the module
/// lacks a lossless raw/fact projection, or a length does not fit its encoding.
pub fn write(module: &ObjectModule) -> Result<Vec<u8>> {
    if module.target() != TargetSpec::wasm32() {
        return Err(Error::Unsupported("Wasm writer supports wasm32 only"));
    }
    if module.format() != BinaryFormat::Wasm {
        return Err(Error::Unsupported("Wasm writer requires Wasm modules"));
    }
    if module.kind() != ObjectKind::Executable {
        return Err(Error::Unsupported(
            "Wasm writer supports executable modules only",
        ));
    }
    if module.symbols().any(|(_, symbol)| {
        matches!(
            symbol.kind,
            SymbolKind::IndirectFunction | SymbolKind::Common | SymbolKind::File
        ) || symbol.binding == SymbolBinding::Unique
    }) {
        return Err(Error::Unsupported("Wasm ELF-specific symbol semantics"));
    }
    if let Some(facts) = module.wasm() {
        validate_wasm_facts(module, facts)?;
        let bytes = write_fact_sections(facts)?;
        // A matching generic projection does not prove that the native section payloads form a
        // valid Wasm module. Keep the fact path subject to the same full validation as raw-section
        // output so this writer never emits bytes that its own reader rejects.
        let _ = crate::read(&bytes)?;
        return Ok(bytes);
    }
    if let Some(bytes) = write_raw_sections(module)? {
        return Ok(bytes);
    }
    Err(Error::Unsupported(
        "Wasm writer requires lossless format facts or raw sections",
    ))
}

pub(crate) fn build_type_section() -> Result<Vec<u8>> {
    let mut w = writer();
    w.write_uleb128(2);
    w.write_u8(TYPE_FUNC);
    w.write_uleb128(4);
    for _ in 0..4 {
        w.write_u8(VAL_I32);
    }
    w.write_uleb128(1);
    w.write_u8(VAL_I32);
    w.write_u8(TYPE_FUNC);
    w.write_uleb128(0);
    w.write_uleb128(0);
    finish(w)
}

pub(crate) fn build_import_section() -> Result<Vec<u8>> {
    let mut w = writer();
    w.write_uleb128(1);
    write_name(&mut w, WASI_MODULE)?;
    write_name(&mut w, WASI_FD_WRITE)?;
    w.write_u8(DESC_FUNC);
    w.write_uleb128(0);
    finish(w)
}

pub(crate) fn build_function_section(count: u64) -> Result<Vec<u8>> {
    let mut w = writer();
    w.write_uleb128(count);
    for _ in 0..count {
        w.write_uleb128(1);
    }
    finish(w)
}

pub(crate) fn build_table_section() -> Result<Vec<u8>> {
    let mut w = writer();
    w.write_uleb128(1);
    w.write_u8(REF_FUNC);
    w.write_u8(0x00);
    w.write_uleb128(1);
    finish(w)
}

pub(crate) fn build_memory_section() -> Result<Vec<u8>> {
    let mut w = writer();
    w.write_uleb128(1);
    w.write_u8(0x00);
    w.write_uleb128(1);
    finish(w)
}

pub(crate) fn build_global_section() -> Result<Vec<u8>> {
    let mut w = writer();
    w.write_uleb128(1);
    w.write_u8(VAL_I32);
    w.write_u8(0x00);
    w.write_u8(OP_I32_CONST);
    w.write_sleb128(42);
    w.write_u8(OP_END);
    finish(w)
}

pub(crate) fn build_export_section(full: bool) -> Result<Vec<u8>> {
    let mut w = writer();
    w.write_uleb128(if full { 5 } else { 2 });
    write_name(&mut w, EXPORT_MEMORY)?;
    w.write_u8(DESC_MEMORY);
    w.write_uleb128(0);
    write_name(&mut w, EXPORT_START)?;
    w.write_u8(DESC_FUNC);
    w.write_uleb128(ENTRY_FUNC_INDEX);
    if full {
        write_name(&mut w, "helper")?;
        w.write_u8(DESC_FUNC);
        w.write_uleb128(2);
        write_name(&mut w, "table")?;
        w.write_u8(DESC_TABLE);
        w.write_uleb128(0);
        write_name(&mut w, "answer")?;
        w.write_u8(DESC_GLOBAL);
        w.write_uleb128(0);
    }
    finish(w)
}

pub(crate) fn build_start_section() -> Result<Vec<u8>> {
    let mut w = writer();
    w.write_uleb128(ENTRY_FUNC_INDEX);
    finish(w)
}

pub(crate) fn build_element_section() -> Result<Vec<u8>> {
    let mut w = writer();
    w.write_uleb128(1);
    w.write_uleb128(0);
    w.write_u8(OP_I32_CONST);
    w.write_sleb128(0);
    w.write_u8(OP_END);
    w.write_uleb128(2);
    w.write_uleb128(ENTRY_FUNC_INDEX);
    w.write_uleb128(2);
    finish(w)
}

pub(crate) fn build_code_section(bodies: &[&[u8]]) -> Result<Vec<u8>> {
    let mut w = writer();
    w.write_uleb128(usize_to_u64(bodies.len()));
    for body in bodies {
        w.write_uleb128(usize_to_u64(body.len()));
        w.write_bytes(body);
    }
    finish(w)
}

pub(crate) fn build_data_count_section(count: u64) -> Result<Vec<u8>> {
    let mut w = writer();
    w.write_uleb128(count);
    finish(w)
}

pub(crate) fn build_data_section(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut w = writer();
    w.write_uleb128(1);
    w.write_uleb128(0);
    w.write_u8(OP_I32_CONST);
    w.write_sleb128(0);
    w.write_u8(OP_END);
    w.write_uleb128(usize_to_u64(bytes.len()));
    w.write_bytes(bytes);
    finish(w)
}

pub(crate) fn build_name_section() -> Result<Vec<u8>> {
    let mut w = writer();
    write_name(&mut w, "name")?;
    let mut module_name = writer();
    write_name(&mut module_name, "stratum.sample")?;
    emit_section(&mut w, 0, &finish(module_name)?)?;
    let mut function_names = writer();
    function_names.write_uleb128(3);
    function_names.write_uleb128(0);
    write_name(&mut function_names, WASI_FD_WRITE)?;
    function_names.write_uleb128(1);
    write_name(&mut function_names, EXPORT_START)?;
    function_names.write_uleb128(2);
    write_name(&mut function_names, "helper")?;
    emit_section(&mut w, 1, &finish(function_names)?)?;
    finish(w)
}

/// Builds the `_start` function body that calls `fd_write(1, iovec=0, 1, nwritten)`.
#[must_use]
pub fn start_body() -> Vec<u8> {
    alloc::vec![
        0x00,
        OP_I32_CONST,
        0x01,
        OP_I32_CONST,
        0x00,
        OP_I32_CONST,
        0x01,
        OP_I32_CONST,
        0x18,
        OP_CALL,
        0x00,
        OP_DROP,
        OP_END,
    ]
}

/// Builds an empty `() -> ()` function body.
#[must_use]
pub fn empty_body() -> Vec<u8> {
    alloc::vec![0x00, OP_END]
}

#[cfg(test)]
mod tests {
    use super::*;
    use stratum_oir::{
        BinaryFormat, Export, FormatFacts, Import, Section, SectionFlags, SectionKind, SymbolEntry,
        TargetSpec, TlsTemplate, WasmFacts, WasmSection,
    };

    fn module(target: TargetSpec) -> ObjectModule {
        ObjectModule::new(BinaryFormat::Wasm, target)
    }

    #[test]
    fn rejects_elf_specific_symbol_semantics() {
        for (kind, binding) in [
            (SymbolKind::IndirectFunction, SymbolBinding::Global),
            (SymbolKind::Object, SymbolBinding::Unique),
            (SymbolKind::File, SymbolBinding::Local),
        ] {
            let mut module = module(TargetSpec::wasm32());
            let name = module.intern("special").unwrap();
            module
                .add_symbol(SymbolEntry {
                    name,
                    value: 0,
                    size: 0,
                    section: None,
                    kind,
                    binding,
                    flags: SymbolFlags::none(),
                })
                .unwrap();
            assert!(matches!(
                write(&module),
                Err(Error::Unsupported("Wasm ELF-specific symbol semantics"))
            ));
        }
    }

    fn add_section(module: &mut ObjectModule, name: &str, kind: SectionKind, data: &[u8]) {
        let name = module.intern(name).unwrap();
        let flags = match kind {
            SectionKind::Text => SectionFlags::code(),
            SectionKind::Data => SectionFlags::data(),
            _ => SectionFlags::read_only(),
        };
        let _ = module
            .add_section(Section {
                name,
                kind,
                address: 0,
                align: 1,
                flags,
                data: data.to_vec(),
                size: u64::try_from(data.len()).unwrap(),
            })
            .unwrap();
    }

    fn wasm_section(
        module: &mut ObjectModule,
        id: u8,
        name: &str,
        payload: Vec<u8>,
    ) -> WasmSection {
        WasmSection {
            id,
            name: module.intern(name).unwrap(),
            payload,
        }
    }

    fn import_payload(entries: &[(&str, &str, &[u8])]) -> Vec<u8> {
        let mut w = writer();
        w.write_uleb128(u64::try_from(entries.len()).unwrap());
        for (library, name, desc) in entries {
            write_name(&mut w, library).unwrap();
            write_name(&mut w, name).unwrap();
            w.write_bytes(desc);
        }
        w.finish().unwrap()
    }

    fn export_payload(entries: &[(&str, u8, u64)]) -> Vec<u8> {
        let mut w = writer();
        w.write_uleb128(u64::try_from(entries.len()).unwrap());
        for (name, desc, index) in entries {
            write_name(&mut w, name).unwrap();
            w.write_u8(*desc);
            w.write_uleb128(*index);
        }
        w.finish().unwrap()
    }

    #[test]
    fn raw_section_ids_cover_all_names() {
        for (name, expected) in [
            ("wasm.custom", SECTION_CUSTOM),
            ("wasm.type", SECTION_TYPE),
            ("wasm.import", SECTION_IMPORT),
            ("wasm.function", SECTION_FUNCTION),
            ("wasm.table", SECTION_TABLE),
            ("wasm.memory", SECTION_MEMORY),
            ("wasm.global", SECTION_GLOBAL),
            ("wasm.export", SECTION_EXPORT),
            ("wasm.start", SECTION_START),
            ("wasm.element", SECTION_ELEMENT),
            ("wasm.code", SECTION_CODE),
            ("wasm.data", SECTION_DATA),
            ("wasm.data_count", SECTION_DATA_COUNT),
            ("wasm.custom.name", SECTION_CUSTOM),
        ] {
            assert_eq!(raw_section_id(name), Some(expected));
        }
        assert_eq!(raw_section_id(".text"), None);
    }

    #[test]
    fn raw_section_writer_handles_empty_raw_and_mixed_modules() {
        let mut empty = module(TargetSpec::wasm32());
        add_section(&mut empty, ".note", SectionKind::Other, &[1]);
        assert!(write_raw_sections(&empty).unwrap().is_none());

        let mut raw = module(TargetSpec::wasm32());
        add_section(
            &mut raw,
            "wasm.custom.name",
            SectionKind::Debug,
            &[4, b'n', b'a', b'm', b'e'],
        );
        let bytes = write_raw_sections(&raw).unwrap().unwrap();
        assert_eq!(bytes.get(..4), Some(WASM_MAGIC.as_slice()));
        let bytes = write(&raw).unwrap();
        assert_eq!(bytes.get(..4), Some(WASM_MAGIC.as_slice()));

        let mut mixed = module(TargetSpec::wasm32());
        add_section(&mut mixed, ".note", SectionKind::Other, &[1]);
        add_section(
            &mut mixed,
            "wasm.custom.name",
            SectionKind::Debug,
            &[4, b'n', b'a', b'm', b'e'],
        );
        assert!(write_raw_sections(&mixed).is_err());
    }

    #[test]
    fn write_rejects_non_wasm_and_lossy_legacy_sections() {
        let non_wasm = module(TargetSpec::x86_64());
        assert!(write(&non_wasm).is_err());

        let wrong_format = ObjectModule::new(BinaryFormat::Elf, TargetSpec::wasm32());
        assert!(write(&wrong_format).is_err());

        for kind in [
            ObjectKind::Relocatable,
            ObjectKind::Shared,
            ObjectKind::Core,
        ] {
            let mut unsupported = module(TargetSpec::wasm32());
            unsupported.set_kind(kind);
            assert!(write(&unsupported).is_err());
        }

        let mut legacy = module(TargetSpec::wasm32());
        let body = empty_body();
        add_section(&mut legacy, ".text", SectionKind::Text, &body);
        add_section(&mut legacy, ".data", SectionKind::Data, &[1, 2, 3]);
        assert!(write(&legacy).is_err());
    }

    #[test]
    fn fact_writer_rejects_projection_mismatches() {
        let mut entry_mismatch = module(TargetSpec::wasm32());
        let facts = WasmFacts {
            sections: Vec::new(),
            entry: None,
        };
        entry_mismatch.set_format_facts(FormatFacts::Wasm(facts));
        entry_mismatch.set_entry(0);
        assert!(write(&entry_mismatch).is_err());

        let mut export_mismatch = module(TargetSpec::wasm32());
        let export_payload = build_export_section(false).unwrap();
        let sections = alloc::vec![wasm_section(
            &mut export_mismatch,
            SECTION_EXPORT,
            "wasm.export",
            export_payload,
        )];
        export_mismatch.set_format_facts(FormatFacts::Wasm(WasmFacts {
            sections,
            entry: None,
        }));
        assert!(write(&export_mismatch).is_err());

        let name = export_mismatch.intern(EXPORT_MEMORY).unwrap();
        export_mismatch.add_export(Export {
            name,
            address: 0,
            ordinal: None,
        });
        assert!(write(&export_mismatch).is_err());

        let start = export_mismatch.intern(EXPORT_START).unwrap();
        export_mismatch.add_export(Export {
            name: start,
            address: 2,
            ordinal: None,
        });
        assert!(write(&export_mismatch).is_err());
    }

    #[test]
    fn projection_validators_reject_order_count_and_value_mismatches() {
        let mut order_module = module(TargetSpec::wasm32());
        add_section(&mut order_module, "wasm.data", SectionKind::Data, &[]);
        add_section(&mut order_module, "wasm.type", SectionKind::Other, &[]);
        let order_facts = WasmFacts {
            sections: alloc::vec![
                wasm_section(&mut order_module, SECTION_DATA, "wasm.data", Vec::new()),
                wasm_section(&mut order_module, SECTION_TYPE, "wasm.type", Vec::new()),
            ],
            entry: None,
        };
        assert!(matches!(
            validate_section_projection(&order_module, &order_facts),
            Err(Error::Malformed("Wasm fact sections out of order"))
        ));

        let mut projection_module = module(TargetSpec::wasm32());
        add_section(&mut projection_module, "wasm.type", SectionKind::Other, &[]);
        let projection_facts = WasmFacts {
            sections: alloc::vec![wasm_section(
                &mut projection_module,
                SECTION_TYPE,
                "wasm.type",
                alloc::vec![1],
            )],
            entry: None,
        };
        assert!(validate_section_projection(&projection_module, &projection_facts).is_err());

        let mut import_module = module(TargetSpec::wasm32());
        let descriptor = [DESC_FUNC, 0];
        let import_facts = WasmFacts {
            sections: alloc::vec![wasm_section(
                &mut import_module,
                SECTION_IMPORT,
                "wasm.import",
                import_payload(&[("env", "func", descriptor.as_slice())]),
            )],
            entry: None,
        };
        assert!(validate_import_projection(&import_module, &import_facts).is_err());
        let library = import_module.intern("env").unwrap();
        let wrong_name = import_module.intern("wrong").unwrap();
        import_module.add_import(Import {
            library,
            name: wrong_name,
            ordinal: None,
            hint: None,
        });
        assert!(validate_import_projection(&import_module, &import_facts).is_err());

        let mut symbol_module = module(TargetSpec::wasm32());
        assert!(validate_symbol_projection(&symbol_module, &import_facts).is_err());
        let symbol_name = symbol_module.intern("func").unwrap();
        let _ = symbol_module
            .add_symbol(SymbolEntry {
                name: symbol_name,
                value: 1,
                size: 0,
                section: None,
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        assert!(validate_symbol_projection(&symbol_module, &import_facts).is_err());

        let mut export_module = module(TargetSpec::wasm32());
        let export_facts = WasmFacts {
            sections: alloc::vec![wasm_section(
                &mut export_module,
                SECTION_EXPORT,
                "wasm.export",
                export_payload(&[("value", DESC_FUNC, 0)]),
            )],
            entry: None,
        };
        assert!(validate_export_projection(&export_module, &export_facts).is_err());

        let mut unrepresented = module(TargetSpec::wasm32());
        unrepresented.set_tls_template(TlsTemplate {
            address: 0,
            file_size: 0,
            memory_size: 0,
            align: 1,
        });
        assert!(validate_unrepresented_projection(&unrepresented).is_err());
        let wrong_name = export_module.intern("wrong").unwrap();
        export_module.add_export(Export {
            name: wrong_name,
            address: 0,
            ordinal: None,
        });
        assert!(validate_export_projection(&export_module, &export_facts).is_err());
    }

    #[test]
    fn fact_writer_validates_import_projection_and_descriptor_edges() {
        let mut shared_table_limits = ByteReader::new(&[0x03, 0, 0], Endianness::Little);
        assert!(skip_limits(&mut shared_table_limits, false).is_err());

        let mut import_mismatch = module(TargetSpec::wasm32());
        let payload = build_import_section().unwrap();
        let sections = alloc::vec![wasm_section(
            &mut import_mismatch,
            SECTION_IMPORT,
            "wasm.import",
            payload,
        )];
        import_mismatch.set_format_facts(FormatFacts::Wasm(WasmFacts {
            sections,
            entry: None,
        }));
        assert!(write(&import_mismatch).is_err());

        let library = import_mismatch.intern(WASI_MODULE).unwrap();
        let wrong_name = import_mismatch.intern("wrong").unwrap();
        import_mismatch.add_import(Import {
            library,
            name: wrong_name,
            ordinal: None,
            hint: None,
        });
        assert!(write(&import_mismatch).is_err());

        let func_desc = [DESC_FUNC, 0];
        let table_desc = [DESC_TABLE, REF_FUNC, 0x00, 1];
        let memory_desc = [DESC_MEMORY, 0x01, 1, 2];
        let global_desc = [DESC_GLOBAL, VAL_I32, 0];
        let payload = import_payload(&[
            ("env", "func", func_desc.as_slice()),
            ("env", "table", table_desc.as_slice()),
            ("env", "memory", memory_desc.as_slice()),
            ("env", "global", global_desc.as_slice()),
        ]);
        let facts = WasmFacts {
            sections: alloc::vec![wasm_section(
                &mut import_mismatch,
                SECTION_IMPORT,
                "wasm.import.full",
                payload,
            )],
            entry: None,
        };
        assert_eq!(fact_imports(&facts).unwrap().len(), 4);
        assert_eq!(fact_symbols(&facts).unwrap().len(), 1);

        let bad_desc = [0xff];
        let bad_desc = import_payload(&[("env", "bad", bad_desc.as_slice())]);
        let facts = WasmFacts {
            sections: alloc::vec![wasm_section(
                &mut import_mismatch,
                SECTION_IMPORT,
                "wasm.import.bad",
                bad_desc,
            )],
            entry: None,
        };
        assert!(fact_imports(&facts).is_err());

        let bad_limits_desc = [DESC_MEMORY, 0xff];
        let bad_limits = import_payload(&[("env", "bad_limits", bad_limits_desc.as_slice())]);
        let facts = WasmFacts {
            sections: alloc::vec![wasm_section(
                &mut import_mismatch,
                SECTION_IMPORT,
                "wasm.import.bad_limits",
                bad_limits,
            )],
            entry: None,
        };
        assert!(fact_imports(&facts).is_err());

        let mut trailing = import_payload(&[("env", "func", func_desc.as_slice())]);
        trailing.push(0);
        let facts = WasmFacts {
            sections: alloc::vec![wasm_section(
                &mut import_mismatch,
                SECTION_IMPORT,
                "wasm.import.trailing",
                trailing,
            )],
            entry: None,
        };
        assert!(fact_imports(&facts).is_err());
    }

    #[test]
    fn fact_export_parser_rejects_bad_descriptors() {
        let mut module = module(TargetSpec::wasm32());
        let payload = export_payload(&[("bad", 0xff, 0)]);
        let facts = WasmFacts {
            sections: alloc::vec![wasm_section(
                &mut module,
                SECTION_EXPORT,
                "wasm.export.bad",
                payload,
            )],
            entry: None,
        };

        assert!(fact_exports(&facts).is_err());
        assert!(fact_symbols(&facts).is_err());
        assert!(fact_entry(&facts).is_err());

        let mut bad_utf8 = ByteReader::new(&[1, 0xff], Endianness::Little);
        assert!(matches!(
            read_name(&mut bad_utf8),
            Err(Error::Malformed("invalid UTF-8 name"))
        ));
    }
}
