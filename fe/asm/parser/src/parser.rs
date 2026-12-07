use crate::alloc_prelude::*;
use crate::error::{Error, Result};
use stratum_asm::{
    AddressPolicy, Align, AsmItem, AsmItemId, AsmModule, AsmSection, AsmSectionId, AsmSegment,
    AsmSymbol, AsmSymbolId, AsmTarget, BinaryOp, Data, DataValue, Directive, ElfSectionAttributes,
    ElfSectionGroup, ElfSectionType, Expr, FileLine, Fixup, Instruction, InstructionEncoding,
    MemoryOperand, Operand, Register, UnaryOp,
};
use stratum_diagnostics::{FileId, Span};
use stratum_oir::{
    Architecture, Endianness, ObjectKind, RelocKind, SectionFlags, SectionKind, SymbolBinding,
    SymbolFlags, SymbolKind, SymbolVisibility, TlsTemplate,
};

const CANONICAL_NAME_PREFIX: &str = "__stratum_name_";

/// Parses canonical Stratum assembly `source` for `target` ([`AsmTarget`]) into an
/// [`AsmModule`].
///
/// The inverse operation is [`print`](crate::print()).
///
/// # Errors
///
/// Returns an [`Error`] for malformed directives, missing sections, target mismatches,
/// malformed operands, or invalid integer literals.
///
/// # Examples
///
/// ```
/// use stratum_asm::AsmTarget;
/// use stratum_asm_parser::parse;
/// use stratum_oir::TargetSpec;
///
/// let module = parse(".text\n_start:\nnop\n", AsmTarget::from_spec(TargetSpec::x86_64())).unwrap();
/// assert_eq!(module.sections().count(), 1);
/// ```
pub fn parse(source: &str, target: AsmTarget) -> Result<AsmModule> {
    let serialized_item_limit = source
        .lines()
        .filter(|line| line.split_ascii_whitespace().next() == Some(".item"))
        .count();
    let mut parser = Parser {
        module: AsmModule::new(target),
        current_section: None,
        offset: 0,
        pending_symbol: None,
        pending_instruction: None,
        pending_item: None,
        item_map: Vec::new(),
        pending_elf_identities: Vec::new(),
        serialized_item_limit,
        seen_headers: 0,
    };
    parser.parse(source)?;
    Ok(parser.module)
}

struct Parser {
    module: AsmModule,
    current_section: Option<AsmSectionId>,
    offset: u32,
    pending_symbol: Option<SymbolMetadata>,
    pending_instruction: Option<InstructionMetadata>,
    pending_item: Option<u32>,
    item_map: Vec<Option<AsmItemId>>,
    pending_elf_identities: Vec<PendingElfIdentities>,
    serialized_item_limit: usize,
    seen_headers: u8,
}

const SEEN_TARGET: u8 = 1 << 0;
const SEEN_OBJECT_KIND: u8 = 1 << 1;
const SEEN_ENTRY: u8 = 1 << 2;
const SEEN_TLS_TEMPLATE: u8 = 1 << 3;
const SEEN_ELF_FLAGS: u8 = 1 << 4;

#[derive(Debug, Clone, Copy)]
struct SymbolMetadata {
    name: stratum_asm::Symbol,
    size: u64,
    kind: SymbolKind,
    binding: SymbolBinding,
    flags: SymbolFlags,
}

#[derive(Debug, Clone)]
struct InstructionMetadata {
    opcode: u32,
    encoding: Option<InstructionEncoding>,
    features: Vec<stratum_asm::Symbol>,
}

#[derive(Debug, Clone, Copy, Default)]
struct ElfIdentityFields {
    link_order: Option<AsmSectionId>,
    info_link: Option<AsmSectionId>,
    link: Option<AsmSectionId>,
    group_signature: Option<AsmSymbolId>,
    group_owned: Option<bool>,
}

impl ElfIdentityFields {
    const fn is_empty(self) -> bool {
        self.link_order.is_none()
            && self.info_link.is_none()
            && self.link.is_none()
            && self.group_signature.is_none()
            && self.group_owned.is_none()
    }
}

#[derive(Debug, Clone, Copy)]
struct PendingElfIdentities {
    section: AsmSectionId,
    fields: ElfIdentityFields,
}

impl Parser {
    fn parse(&mut self, source: &str) -> Result<()> {
        for raw in source.lines() {
            let start = self.offset;
            self.offset = self
                .offset
                .saturating_add(u32::try_from(raw.len()).unwrap_or(u32::MAX))
                .saturating_add(1);
            let line = strip_comment(raw).trim();
            if line.is_empty() {
                continue;
            }
            let dot_instruction = self.pending_instruction.is_some() && line.starts_with('.');
            if self.pending_symbol.is_some() && !line.ends_with(':') {
                return Err(Error::Syntax("symbol metadata must precede its label"));
            }
            if self.pending_instruction.is_some() && line.ends_with(':') {
                return Err(Error::Syntax(
                    "instruction metadata must precede its instruction",
                ));
            }
            if self.pending_item.is_some()
                && line.starts_with('.')
                && !dot_instruction
                && !is_item_continuation(line)
            {
                return Err(Error::Syntax("item metadata must precede its item"));
            }
            let line_len = u32::try_from(line.len()).unwrap_or(u32::MAX);
            let span = Span::new(FileId::from_raw(0), start, start.saturating_add(line_len));
            if line.ends_with(':') {
                self.label(line.trim_end_matches(':').trim(), span)?;
            } else if line.starts_with('.') && !dot_instruction {
                self.directive(line, span)?;
            } else {
                self.instruction(line, span)?;
            }
        }
        if self.pending_symbol.is_some() {
            return Err(Error::Syntax("symbol metadata missing label"));
        }
        if self.pending_instruction.is_some() {
            return Err(Error::Syntax("instruction metadata missing instruction"));
        }
        if self.pending_item.is_some() {
            return Err(Error::Syntax("item metadata missing item"));
        }
        for (_, symbol) in self.module.symbols() {
            if symbol
                .section
                .is_some_and(|section| self.module.get_section(section).is_none())
            {
                return Err(Error::Syntax("symbol references unknown section"));
            }
        }
        self.apply_pending_elf_identities()?;
        Ok(())
    }

    fn apply_pending_elf_identities(&mut self) -> Result<()> {
        for pending in core::mem::take(&mut self.pending_elf_identities) {
            let elf = self
                .module
                .get_section(pending.section)
                .ok_or(Error::Syntax(
                    "ELF identity owner references unknown section",
                ))?
                .elf;
            if let Some(target) = pending.fields.link_order {
                validate_section_identity(&self.module, elf.link_order, target)?;
                self.module
                    .set_elf_link_order_section(pending.section, Some(target))?;
            }
            if let Some(target) = pending.fields.info_link {
                validate_section_identity(&self.module, elf.info_link, target)?;
                self.module
                    .set_elf_info_link_section(pending.section, Some(target))?;
            }
            if let Some(target) = pending.fields.link {
                validate_section_identity(&self.module, elf.link, target)?;
                self.module
                    .set_elf_link_section(pending.section, Some(target))?;
            }
            if let Some(signature) = pending.fields.group_signature {
                let expected = elf
                    .group
                    .ok_or(Error::Syntax("group symbol without ELF section group"))?
                    .signature;
                let actual = self
                    .module
                    .get_symbol(signature)
                    .ok_or(Error::Syntax("group references unknown signature symbol"))?
                    .name;
                if expected != actual {
                    return Err(Error::Syntax("ELF group identity/name mismatch"));
                }
                self.module
                    .set_elf_group_signature_symbol(pending.section, Some(signature))?;
            }
            if let Some(owned) = pending.fields.group_owned {
                if owned && pending.fields.group_signature.is_none() {
                    return Err(Error::Syntax("owned group signature without exact symbol"));
                }
                self.module
                    .set_elf_group_signature_owned(pending.section, owned)?;
            }
        }
        Ok(())
    }

    fn label(&mut self, name: &str, span: Span) -> Result<()> {
        if name.is_empty() {
            return Err(Error::Syntax("empty label"));
        }
        let section = self
            .current_section
            .ok_or(Error::Syntax("label before section"))?;
        let name = self.module.intern(name)?;
        let metadata = match self.pending_symbol.take() {
            Some(metadata) if metadata.name == name => metadata,
            Some(_) => return Err(Error::Syntax("symbol metadata label mismatch")),
            None => SymbolMetadata {
                name,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            },
        };
        let existing = self
            .module
            .symbols()
            .find_map(|(symbol, entry)| (entry.name == name).then_some(symbol));
        let symbol = if let Some(symbol) = existing {
            symbol
        } else {
            self.module.add_symbol(AsmSymbol {
                name,
                section: Some(section),
                offset: 0,
                size: metadata.size,
                kind: metadata.kind,
                binding: metadata.binding,
                flags: metadata.flags,
            })?
        };
        self.add_item(section, AsmItem::Label(symbol), span)?;
        Ok(())
    }

    fn directive(&mut self, line: &str, span: Span) -> Result<()> {
        let mut parts = line.split_whitespace();
        let directive = parts.next().ok_or(Error::Syntax("missing directive"))?;
        match directive {
            ".target" => self.target(parts),
            ".object_kind" => self.object_kind(parts),
            ".elf_flags" => self.elf_flags(parts),
            ".entry" => self.entry(parts),
            ".tls_template" => self.tls_template(parts),
            ".segment" => self.segment(parts),
            ".section" => self.section_directive(parts),
            ".text" => {
                ensure_no_fields(parts)?;
                self.section_kind(".text", SectionKind::Text, SectionFlags::code())
            }
            ".data" => {
                ensure_no_fields(parts)?;
                self.section_kind(".data", SectionKind::Data, SectionFlags::data())
            }
            ".rodata" => {
                ensure_no_fields(parts)?;
                self.section_kind(
                    ".rodata",
                    SectionKind::ReadOnlyData,
                    SectionFlags::read_only(),
                )
            }
            ".bss" => {
                ensure_no_fields(parts)?;
                self.section_kind(".bss", SectionKind::Bss, SectionFlags::data())
            }
            ".symbol" => self.symbol_metadata(parts),
            ".symtab" => self.symbol_table_entry(parts),
            ".item" => self.item_metadata(parts),
            ".label" => self.symbol_label(parts, span),
            ".fixup" => self.fixup(parts),
            ".insn" => self.instruction_metadata(parts),
            ".dataitem" => self.data_item(parts, span),
            ".directive" => self.neutral_directive(parts, span),
            ".fileline" => self.file_line(parts, span),
            ".opaque" => self.opaque_bytes(parts, span),
            ".align" => {
                let bytes = parse_u64(parts.next().ok_or(Error::Syntax("missing alignment"))?)?;
                let fill = match parts.next() {
                    Some(value) => Some(parse_u8(value)?),
                    None => None,
                };
                ensure_no_fields(parts)?;
                let section = self.section_required()?;
                self.add_item(section, AsmItem::Align(Align { bytes, fill }), span)?;
                Ok(())
            }
            ".byte" => self.data_list(parts, 1, span),
            ".u16" => self.data_list(parts, 2, span),
            ".u32" => self.data_list(parts, 4, span),
            ".u64" => self.data_list(parts, 8, span),
            ".zero" => {
                let count = parse_u64(parts.next().ok_or(Error::Syntax("missing zero count"))?)?;
                ensure_no_fields(parts)?;
                let section = self.section_required()?;
                let data = AsmItem::Data(Data {
                    values: vec![DataValue::ZeroFill(count)],
                });
                self.add_item(section, data, span)?;
                Ok(())
            }
            _ => Err(Error::Syntax("unsupported directive")),
        }
    }

    fn target<'a>(&mut self, mut parts: impl Iterator<Item = &'a str>) -> Result<()> {
        if self.seen_headers & SEEN_TARGET != 0 {
            return Err(Error::Syntax("duplicate target directive"));
        }
        let first = parts
            .next()
            .ok_or(Error::Syntax("missing target identity"))?;
        if let Some(family) = first.strip_prefix("family=") {
            self.extended_target(family, parts)?;
        } else {
            let arch = first
                .strip_prefix("arch=")
                .ok_or(Error::Syntax("invalid target architecture field"))?;
            let endian = required_field(&mut parts, "endian=")?;
            let pointer_bits = parse_u8(required_field(&mut parts, "ptr=")?)?;
            ensure_no_fields(parts)?;
            validate_concrete_target(self.module.target(), arch, endian, pointer_bits)?;
        }
        self.seen_headers |= SEEN_TARGET;
        Ok(())
    }

    fn extended_target<'a>(
        &mut self,
        family: &str,
        mut parts: impl Iterator<Item = &'a str>,
    ) -> Result<()> {
        if family != canonical_isa_family_name(self.module.target().family) {
            return Err(Error::Syntax(
                "target directive does not match the selected family",
            ));
        }
        let arch = required_field(&mut parts, "arch=")?;
        if arch == "none" {
            if self.module.target().spec.is_some() {
                return Err(Error::Syntax(
                    "target directive does not match the selected target",
                ));
            }
        } else {
            let endian = required_field(&mut parts, "endian=")?;
            let pointer_bits = parse_u8(required_field(&mut parts, "ptr=")?)?;
            validate_concrete_target(self.module.target(), arch, endian, pointer_bits)?;
        }
        let mode = required_field(&mut parts, "mode=")?;
        let features = required_field(&mut parts, "features=")?;
        ensure_no_fields(parts)?;

        let mode = if mode == "none" {
            None
        } else {
            Some(intern_hex_name(&mut self.module, mode)?)
        };
        let mut parsed_features = Vec::new();
        if features != "none" {
            for feature in features.split(',') {
                parsed_features.push(intern_hex_name(&mut self.module, feature)?);
            }
        }
        self.module.target_mut().mode = mode;
        self.module.target_mut().features = parsed_features;
        Ok(())
    }

    fn object_kind<'a>(&mut self, mut parts: impl Iterator<Item = &'a str>) -> Result<()> {
        if self.seen_headers & SEEN_OBJECT_KIND != 0 {
            return Err(Error::Syntax("duplicate object kind"));
        }
        let kind = parse_object_kind(parts.next().ok_or(Error::Syntax("missing object kind"))?)?;
        ensure_no_fields(parts)?;
        self.module.set_object_kind(kind);
        self.seen_headers |= SEEN_OBJECT_KIND;
        Ok(())
    }

    fn entry<'a>(&mut self, mut parts: impl Iterator<Item = &'a str>) -> Result<()> {
        if self.seen_headers & SEEN_ENTRY != 0 {
            return Err(Error::Syntax("duplicate entry"));
        }
        let entry = parse_u64(parts.next().ok_or(Error::Syntax("missing entry"))?)?;
        ensure_no_fields(parts)?;
        self.module.set_entry(entry);
        self.seen_headers |= SEEN_ENTRY;
        Ok(())
    }

    fn elf_flags<'a>(&mut self, mut parts: impl Iterator<Item = &'a str>) -> Result<()> {
        if self.seen_headers & SEEN_ELF_FLAGS != 0 {
            return Err(Error::Syntax("duplicate ELF header flags"));
        }
        let flags = parse_u32(
            parts
                .next()
                .ok_or(Error::Syntax("missing ELF header flags"))?,
        )?;
        ensure_no_fields(parts)?;
        self.module.set_elf_header_flags(flags);
        self.seen_headers |= SEEN_ELF_FLAGS;
        Ok(())
    }

    fn tls_template<'a>(&mut self, mut parts: impl Iterator<Item = &'a str>) -> Result<()> {
        if self.seen_headers & SEEN_TLS_TEMPLATE != 0 {
            return Err(Error::Syntax("duplicate TLS template"));
        }
        let address = parse_u64(required_field(&mut parts, "address=")?)?;
        let file_size = parse_u64(required_field(&mut parts, "file_size=")?)?;
        let memory_size = parse_u64(required_field(&mut parts, "memory_size=")?)?;
        let align = parse_u64(required_field(&mut parts, "align=")?)?;
        ensure_no_fields(parts)?;
        self.module.set_tls_template(TlsTemplate {
            address,
            file_size,
            memory_size,
            align,
        });
        self.seen_headers |= SEEN_TLS_TEMPLATE;
        Ok(())
    }

    fn segment<'a>(&mut self, mut parts: impl Iterator<Item = &'a str>) -> Result<()> {
        let name = intern_hex_name(&mut self.module, required_field(&mut parts, "name=")?)?;
        let address = parse_u64(required_field(&mut parts, "address=")?)?;
        let vm_size = parse_u64(required_field(&mut parts, "vm_size=")?)?;
        let flags = parse_section_flags(required_field(&mut parts, "flags=")?)?;
        let section_list = required_field(&mut parts, "sections=")?;
        ensure_no_fields(parts)?;
        let mut sections = Vec::new();
        if section_list != "none" {
            for value in section_list.split(',') {
                if value.is_empty() {
                    return Err(Error::Syntax("empty segment section id"));
                }
                let section = AsmSectionId::from_raw(parse_u32(value)?);
                if self.module.get_section(section).is_none() || sections.contains(&section) {
                    return Err(Error::Syntax("invalid segment section id"));
                }
                sections.push(section);
            }
        }
        self.module.add_segment(AsmSegment {
            name,
            address,
            vm_size,
            flags,
            sections,
        });
        Ok(())
    }

    fn symbol_metadata<'a>(&mut self, mut parts: impl Iterator<Item = &'a str>) -> Result<()> {
        self.section_required()?;
        let name = self.intern_name(parts.next().ok_or(Error::Syntax("missing symbol name"))?)?;
        let mut size = None;
        let mut kind = None;
        let mut binding = None;
        let mut flags = None;
        for field in parts {
            let (key, value) = field
                .split_once('=')
                .ok_or(Error::Syntax("symbol metadata must use key=value"))?;
            match key {
                "size" if size.is_none() => size = Some(parse_u64(value)?),
                "kind" if kind.is_none() => kind = Some(parse_symbol_kind(value)?),
                "binding" if binding.is_none() => binding = Some(parse_symbol_binding(value)?),
                "flags" if flags.is_none() => flags = Some(parse_symbol_flags(value)?),
                "size" | "kind" | "binding" | "flags" => {
                    return Err(Error::Syntax("duplicate symbol metadata field"));
                }
                _ => return Err(Error::Syntax("unknown symbol metadata field")),
            }
        }
        self.pending_symbol = Some(SymbolMetadata {
            name,
            size: size.ok_or(Error::Syntax("missing symbol size"))?,
            kind: kind.ok_or(Error::Syntax("missing symbol kind"))?,
            binding: binding.ok_or(Error::Syntax("missing symbol binding"))?,
            flags: flags.ok_or(Error::Syntax("missing symbol flags"))?,
        });
        Ok(())
    }

    fn symbol_table_entry<'a>(&mut self, mut parts: impl Iterator<Item = &'a str>) -> Result<()> {
        let id = parse_id_field(
            parts.next().ok_or(Error::Syntax("missing symbol id"))?,
            "id=",
        )?;
        if usize::try_from(id).ok() != Some(self.module.symbol_count()) {
            return Err(Error::Syntax("non-sequential symbol id"));
        }
        let name_field = parts.next().ok_or(Error::Syntax("missing symbol name"))?;
        let name_hex = name_field
            .strip_prefix("name=")
            .ok_or(Error::Syntax("invalid symbol name field"))?;
        let name = intern_hex_name(&mut self.module, name_hex)?;
        let section_field = required_field(&mut parts, "section=")?;
        let section = if section_field == "none" {
            None
        } else {
            Some(AsmSectionId::from_raw(parse_u32(section_field)?))
        };
        let offset = parse_u64(required_field(&mut parts, "offset=")?)?;
        let size = parse_u64(required_field(&mut parts, "size=")?)?;
        let binding = parse_symbol_binding(required_field(&mut parts, "binding=")?)?;
        let kind = parse_symbol_kind(required_field(&mut parts, "kind=")?)?;
        let flags = parse_symbol_flags(required_field(&mut parts, "flags=")?)?;
        ensure_no_fields(parts)?;
        self.module.add_symbol(AsmSymbol {
            name,
            section,
            offset,
            size,
            kind,
            binding,
            flags,
        })?;
        Ok(())
    }

    fn symbol_label<'a>(
        &mut self,
        mut parts: impl Iterator<Item = &'a str>,
        span: Span,
    ) -> Result<()> {
        let section = self.section_required()?;
        let symbol = AsmSymbolId::from_raw(parse_id_field(
            parts.next().ok_or(Error::Syntax("missing label symbol"))?,
            "symbol=",
        )?);
        ensure_no_fields(parts)?;
        let entry = self
            .module
            .get_symbol(symbol)
            .ok_or(Error::Syntax("label references unknown symbol"))?;
        if entry.section != Some(section) {
            return Err(Error::Syntax("label symbol section mismatch"));
        }
        self.add_item(section, AsmItem::Label(symbol), span)?;
        Ok(())
    }

    fn item_metadata<'a>(&mut self, mut parts: impl Iterator<Item = &'a str>) -> Result<()> {
        self.section_required()?;
        let id = parse_id_field(parts.next().ok_or(Error::Syntax("missing item id"))?, "id=")?;
        ensure_no_fields(parts)?;
        self.pending_item = Some(id);
        Ok(())
    }

    fn fixup<'a>(&mut self, mut parts: impl Iterator<Item = &'a str>) -> Result<()> {
        let section = AsmSectionId::from_raw(parse_id_field(
            parts.next().ok_or(Error::Syntax("missing fixup section"))?,
            "section=",
        )?);
        let item_index = parse_usize(required_field(&mut parts, "item=")?)?;
        let offset = parse_u64(required_field(&mut parts, "offset=")?)?;
        let width = parse_u8(required_field(&mut parts, "width=")?)?;
        let target = self.expression(&decode_hex_text(required_field(&mut parts, "target=")?)?)?;
        let symbol = match required_field(&mut parts, "symbol=")? {
            "none" => None,
            value => Some(AsmSymbolId::from_raw(parse_u32(value)?)),
        };
        let kind = parse_reloc_kind(required_field(&mut parts, "kind=")?)?;
        let addend = parse_i64(required_field(&mut parts, "addend=")?)?;
        let mut pc_relative = None;
        let mut explicit_addend = None;
        for field in parts {
            let (name, value) = field
                .split_once('=')
                .ok_or(Error::Syntax("invalid fixup metadata field"))?;
            let value = parse_bool(value)?;
            let slot = match name {
                "pcrel" => &mut pc_relative,
                "explicit_addend" => &mut explicit_addend,
                _ => return Err(Error::Syntax("unknown fixup metadata field")),
            };
            if slot.replace(value).is_some() {
                return Err(Error::Syntax("duplicate fixup metadata field"));
            }
        }
        let item = self
            .item_map
            .get(item_index)
            .copied()
            .flatten()
            .ok_or(Error::Syntax("fixup references unknown item"))?;
        if !self
            .module
            .get_section(section)
            .is_some_and(|entry| entry.items.contains(&item))
        {
            return Err(Error::Syntax("fixup item section mismatch"));
        }
        let fixup = Fixup {
            section,
            item,
            offset,
            width,
            target,
            kind,
            addend,
        };
        let fixup_id = if let Some(symbol) = symbol {
            if self.module.get_symbol(symbol).is_none() {
                return Err(Error::Syntax("fixup references unknown symbol"));
            }
            self.module.add_fixup_for_symbol(fixup, symbol)?
        } else {
            self.module.add_fixup(fixup)?
        };
        if let Some(value) = pc_relative {
            self.module.set_fixup_pc_relative(fixup_id, value)?;
        }
        if let Some(value) = explicit_addend {
            self.module.set_fixup_explicit_addend(fixup_id, value)?;
        }
        Ok(())
    }

    fn instruction_metadata<'a>(&mut self, mut parts: impl Iterator<Item = &'a str>) -> Result<()> {
        self.section_required()?;
        let opcode = parse_u32(required_field(&mut parts, "opcode=")?)?;
        let encoding = parse_instruction_encoding(required_field(&mut parts, "encoding=")?)?;
        let mut features = Vec::new();
        for field in parts {
            let feature = field
                .strip_prefix("feature=")
                .ok_or(Error::Syntax("invalid instruction feature field"))?;
            features.push(intern_hex_name(&mut self.module, feature)?);
        }
        self.pending_instruction = Some(InstructionMetadata {
            opcode,
            encoding,
            features,
        });
        Ok(())
    }

    fn data_item<'a>(&mut self, parts: impl Iterator<Item = &'a str>, span: Span) -> Result<()> {
        let mut values = Vec::new();
        for field in parts {
            if let Some(bytes) = field.strip_prefix("bytes:") {
                values.push(DataValue::Bytes(parse_hex_bytes(bytes)?));
            } else if let Some(count) = field.strip_prefix("zero:") {
                values.push(DataValue::ZeroFill(parse_u64(count)?));
            } else if let Some(integer) = field.strip_prefix("int:") {
                let (width, expression) = integer
                    .split_once(':')
                    .ok_or(Error::Syntax("invalid data integer"))?;
                let expression = decode_hex_text(expression)?;
                values.push(DataValue::Integer {
                    value: self.expression(&expression)?,
                    width: parse_u8(width)?,
                });
            } else {
                return Err(Error::Syntax("invalid data item value"));
            }
        }
        let section = self.section_required()?;
        self.add_item(section, AsmItem::Data(Data { values }), span)?;
        Ok(())
    }

    fn neutral_directive<'a>(
        &mut self,
        mut parts: impl Iterator<Item = &'a str>,
        span: Span,
    ) -> Result<()> {
        let name = required_field(&mut parts, "name=")?;
        let name = intern_hex_name(&mut self.module, name)?;
        let mut args = Vec::new();
        for field in parts {
            let value = field
                .strip_prefix("arg=")
                .ok_or(Error::Syntax("invalid directive argument field"))?;
            args.push(self.expression(&decode_hex_text(value)?)?);
        }
        let section = self.section_required()?;
        self.add_item(section, AsmItem::Directive(Directive { name, args }), span)?;
        Ok(())
    }

    fn file_line<'a>(
        &mut self,
        mut parts: impl Iterator<Item = &'a str>,
        span: Span,
    ) -> Result<()> {
        let file = parse_u32(required_field(&mut parts, "file=")?)?;
        let line = parse_u32(required_field(&mut parts, "line=")?)?;
        let column = parse_u32(required_field(&mut parts, "column=")?)?;
        ensure_no_fields(parts)?;
        let section = self.section_required()?;
        let added = self.add_item(
            section,
            AsmItem::FileLine(FileLine { file, line, column }),
            span,
        );
        added?;
        Ok(())
    }

    fn opaque_bytes<'a>(
        &mut self,
        mut parts: impl Iterator<Item = &'a str>,
        span: Span,
    ) -> Result<()> {
        let bytes = parse_hex_bytes(required_field(&mut parts, "bytes=")?)?;
        ensure_no_fields(parts)?;
        let section = self.section_required()?;
        self.add_item(section, AsmItem::OpaqueBytes(bytes), span)?;
        Ok(())
    }

    fn section_directive<'a>(&mut self, mut parts: impl Iterator<Item = &'a str>) -> Result<()> {
        let name_field = parts.next().ok_or(Error::Syntax("missing section name"))?;
        let decoded_name = name_field
            .strip_prefix("name=")
            .map(decode_hex_text)
            .transpose()?;
        let name = decoded_name.as_deref().unwrap_or(name_field);
        let Some(kind_field) = parts.next() else {
            return self.section(name);
        };
        let kind = parse_section_kind(
            kind_field
                .strip_prefix("kind=")
                .ok_or(Error::Syntax("invalid section kind field"))?,
        )?;
        let align = parse_u64(required_field(&mut parts, "align=")?)?;
        let flags = parse_section_flags(required_field(&mut parts, "flags=")?)?;
        let address = parse_section_address(required_field(&mut parts, "address=")?)?;
        let (elf, identities) = match parts.next() {
            Some(section_type) => {
                let section_type = section_type
                    .strip_prefix("elf_type=")
                    .ok_or(Error::Syntax("invalid ELF section type field"))?;
                let elf_flags = required_field(&mut parts, "elf_flags=")?;
                let processor_or_entsize = parts
                    .next()
                    .ok_or(Error::Syntax("missing processor_flags or entsize field"))?;
                let (processor_flags, entsize) = if let Some(processor_flags) =
                    processor_or_entsize.strip_prefix("processor_flags=")
                {
                    (
                        parse_u64(processor_flags)?,
                        parse_u64(required_field(&mut parts, "entsize=")?)?,
                    )
                } else if let Some(entsize) = processor_or_entsize.strip_prefix("entsize=") {
                    // Keep accepting canonical text produced before processor-specific
                    // section flags were represented. New output emits the explicit field.
                    (0, parse_u64(entsize)?)
                } else {
                    return Err(Error::Syntax("invalid processor_flags or entsize field"));
                };
                let link_order = required_field(&mut parts, "link_order=")?;
                let info_or_group = parts
                    .next()
                    .ok_or(Error::Syntax("missing info_link or group field"))?;
                let (info_link, link, info, group) =
                    if let Some(info_link) = info_or_group.strip_prefix("info_link=") {
                        let link_or_group = parts
                            .next()
                            .ok_or(Error::Syntax("missing link or group field"))?;
                        if let Some(link) = link_or_group.strip_prefix("link=") {
                            (
                                info_link,
                                link,
                                parse_u32(required_field(&mut parts, "info=")?)?,
                                required_field(&mut parts, "group=")?,
                            )
                        } else if let Some(group) = link_or_group.strip_prefix("group=") {
                            (info_link, "none", 0, group)
                        } else {
                            return Err(Error::Syntax("invalid link or group field"));
                        }
                    } else if let Some(group) = info_or_group.strip_prefix("group=") {
                        // Keep accepting canonical text produced before info links were
                        // represented. New output always emits the explicit field.
                        ("none", "none", 0, group)
                    } else {
                        return Err(Error::Syntax("invalid info_link or group field"));
                    };
                let elf = parse_elf_section_attributes(
                    section_type,
                    elf_flags,
                    (processor_flags, entsize),
                    link_order,
                    info_link,
                    link,
                    info,
                    group,
                    &mut self.module,
                )?;
                (elf, parse_elf_identity_fields(parts)?)
            }
            None => (
                ElfSectionAttributes::default(),
                ElfIdentityFields::default(),
            ),
        };
        self.add_section_with_elf(name, kind, align, flags, address, elf)?;
        if !identities.is_empty() {
            self.pending_elf_identities.push(PendingElfIdentities {
                section: self.section_required()?,
                fields: identities,
            });
        }
        Ok(())
    }

    fn section(&mut self, name: &str) -> Result<()> {
        let kind = match name {
            ".text" => SectionKind::Text,
            ".data" => SectionKind::Data,
            ".rodata" => SectionKind::ReadOnlyData,
            ".bss" => SectionKind::Bss,
            _ => SectionKind::Other,
        };
        let flags = match kind {
            SectionKind::Text => SectionFlags::code(),
            SectionKind::Data | SectionKind::Bss => SectionFlags::data(),
            SectionKind::ReadOnlyData | SectionKind::Debug | SectionKind::Other => {
                SectionFlags::read_only()
            }
        };
        self.section_kind(name, kind, flags)
    }

    fn section_kind(&mut self, name: &str, kind: SectionKind, flags: SectionFlags) -> Result<()> {
        self.add_section(name, kind, 1, flags, AddressPolicy::Relocatable)
    }

    fn add_section(
        &mut self,
        name: &str,
        kind: SectionKind,
        align: u64,
        flags: SectionFlags,
        address: AddressPolicy,
    ) -> Result<()> {
        self.add_section_with_elf(
            name,
            kind,
            align,
            flags,
            address,
            ElfSectionAttributes::default(),
        )
    }

    fn add_section_with_elf(
        &mut self,
        name: &str,
        kind: SectionKind,
        align: u64,
        flags: SectionFlags,
        address: AddressPolicy,
        elf: ElfSectionAttributes,
    ) -> Result<()> {
        let name = self.module.intern(name)?;
        let mut section = AsmSection::new(name, kind, align, flags);
        section.address = address;
        section.elf = elf;
        let section = self.module.add_section(section)?;
        self.current_section = Some(section);
        Ok(())
    }

    fn data_list<'a>(
        &mut self,
        parts: impl Iterator<Item = &'a str>,
        width: u8,
        span: Span,
    ) -> Result<()> {
        let mut values = Vec::new();
        for raw in parts {
            for value in raw.split(',').filter(|value| !value.is_empty()) {
                values.push(DataValue::Integer {
                    value: Expr::Integer(parse_i128(value)?),
                    width,
                });
            }
        }
        if values.is_empty() {
            return Err(Error::Syntax("missing data value"));
        }
        let section = self.section_required()?;
        self.add_item(section, AsmItem::Data(Data { values }), span)?;
        Ok(())
    }

    fn instruction(&mut self, line: &str, span: Span) -> Result<()> {
        let (mnemonic, operands) = split_mnemonic(line)?;
        let section = self.section_required()?;
        let mnemonic = self.intern_name(mnemonic)?;
        let operands = self.operands(operands)?;
        let metadata = self
            .pending_instruction
            .take()
            .unwrap_or(InstructionMetadata {
                opcode: 0,
                encoding: None,
                features: Vec::new(),
            });
        let mut instruction = Instruction::new(metadata.opcode, mnemonic);
        instruction.operands = operands;
        instruction.encoding = metadata.encoding;
        instruction.features = metadata.features;
        self.add_item(section, AsmItem::Instruction(instruction), span)?;
        Ok(())
    }

    fn operands(&mut self, raw: &str) -> Result<Vec<Operand>> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Ok(Vec::new());
        }
        let mut operands = Vec::new();
        for operand in split_top_level(raw, ',')? {
            operands.push(self.operand(operand.trim())?);
        }
        Ok(operands)
    }

    fn operand(&mut self, raw: &str) -> Result<Operand> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err(Error::Syntax("empty operand"));
        }
        if let Some(name) = raw.strip_prefix('%') {
            return Ok(Operand::Register(self.register_name(name)?));
        }
        if let Some(args) = call_args(raw, "reg")? {
            return Ok(Operand::Register(self.register(args)?));
        }
        if let Some(args) = call_args(raw, "imm")? {
            return Ok(Operand::Immediate(self.expression(args)?));
        }
        if let Some(args) = call_args(raw, "expr")? {
            return Ok(Operand::Expression(self.expression(args)?));
        }
        if let Some(args) = call_args(raw, "mem")? {
            return Ok(Operand::Memory(self.memory(args)?));
        }
        if let Some(args) = call_args(raw, "lane")? {
            return Ok(Operand::VectorLane(parse_u8(args)?));
        }
        if let Some(args) = call_args(raw, "pred")? {
            return Ok(Operand::Predicate(self.intern_name(args)?));
        }
        if let Some(args) = call_args(raw, "mask")? {
            return Ok(Operand::Mask(self.intern_name(args)?));
        }
        if let Some(args) = call_args(raw, "cc")? {
            return Ok(Operand::ConditionCode(self.intern_name(args)?));
        }
        if let Some(args) = call_args(raw, "opaque")? {
            return Ok(Operand::Opaque(self.intern_name(args)?));
        }
        if let Some(args) = call_args(raw, "target")? {
            return self.target_specific(args);
        }
        Ok(Operand::Expression(self.expression(raw)?))
    }

    fn register(&mut self, raw: &str) -> Result<Register> {
        let mut name = None;
        let mut class = None;
        let mut index = None;
        let mut positional = 0_u8;
        for arg in split_top_level(raw, ',')? {
            let arg = arg.trim();
            if let Some((key, value)) = split_key_value(arg)? {
                match key {
                    "name" => name = Some(self.intern_name(value)?),
                    "class" => class = Some(self.intern_name(value)?),
                    "index" => {
                        let value = parse_u64(value)?;
                        index = Some(
                            u16::try_from(value)
                                .map_err(|_| Error::Syntax("register index out of range"))?,
                        );
                    }
                    _ => return Err(Error::Syntax("unknown register field")),
                }
            } else {
                match positional {
                    0 => name = Some(self.intern_name(arg)?),
                    1 => class = Some(self.intern_name(arg)?),
                    2 => {
                        let value = parse_u64(arg)?;
                        index = Some(
                            u16::try_from(value)
                                .map_err(|_| Error::Syntax("register index out of range"))?,
                        );
                    }
                    _ => return Err(Error::Syntax("too many register fields")),
                }
                positional = positional.saturating_add(1);
            }
        }
        let name = name.ok_or(Error::Syntax("missing register name"))?;
        Ok(Register { name, class, index })
    }

    fn register_name(&mut self, raw: &str) -> Result<Register> {
        let name = self.intern_name(raw)?;
        Ok(Register {
            name,
            class: None,
            index: None,
        })
    }

    fn memory(&mut self, raw: &str) -> Result<MemoryOperand> {
        let mut memory = MemoryOperand::new();
        if raw.trim().is_empty() {
            return Err(Error::Syntax("empty memory operand"));
        }
        for arg in split_top_level(raw, ',')? {
            let (key, value) = split_key_value(arg.trim())?
                .ok_or(Error::Syntax("memory fields must use key=value"))?;
            match key {
                "base" => memory.base = Some(self.register_operand(value)?),
                "index" => memory.index = Some(self.register_operand(value)?),
                "scale" => memory.scale = parse_u8(value)?,
                "disp" | "displacement" => memory.displacement = Some(self.expression(value)?),
                _ => return Err(Error::Syntax("unknown memory field")),
            }
        }
        Ok(memory)
    }

    fn register_operand(&mut self, raw: &str) -> Result<Register> {
        match self.operand(raw)? {
            Operand::Register(register) => Ok(register),
            _ => Err(Error::Syntax("expected register operand")),
        }
    }

    fn target_specific(&mut self, raw: &str) -> Result<Operand> {
        if raw.trim().is_empty() {
            return Err(Error::Syntax("missing target operand kind"));
        }
        let mut fields = split_top_level(raw, ',')?;
        let kind = self.intern_name(fields.remove(0).trim())?;
        let mut parsed = Vec::new();
        for field in fields {
            parsed.push(self.operand(field.trim())?);
        }
        Ok(Operand::TargetSpecific {
            kind,
            fields: parsed,
        })
    }

    fn expression(&mut self, raw: &str) -> Result<Expr> {
        ExprParser::new(&mut self.module, raw).parse()
    }

    fn intern_name(&mut self, raw: &str) -> Result<stratum_asm::Symbol> {
        let raw = raw.trim();
        if let Some(encoded) = raw.strip_prefix(CANONICAL_NAME_PREFIX) {
            return intern_hex_name(&mut self.module, encoded);
        }
        if raw.is_empty() {
            return Err(Error::Syntax("empty name"));
        }
        self.module.intern(raw).map_err(Error::from)
    }

    fn section_required(&self) -> Result<AsmSectionId> {
        self.current_section
            .ok_or(Error::Syntax("item before section"))
    }

    fn add_item(&mut self, section: AsmSectionId, item: AsmItem, span: Span) -> Result<AsmItemId> {
        let item = self.module.add_item(section, item, span)?;
        if let Some(serialized) = self.pending_item.take() {
            let index = usize::try_from(serialized)
                .ok()
                .ok_or(Error::Syntax("item id out of range"))?;
            if index >= self.serialized_item_limit {
                return Err(Error::Syntax("item id exceeds serialized item count"));
            }
            if self.item_map.len() <= index {
                self.item_map.resize(index + 1, None);
            }
            let slot = self
                .item_map
                .get_mut(index)
                .ok_or(Error::Syntax("item id out of range"))?;
            if slot.replace(item).is_some() {
                return Err(Error::Syntax("duplicate item id"));
            }
        }
        Ok(item)
    }
}

fn is_item_continuation(line: &str) -> bool {
    [
        ".insn",
        ".label",
        ".align",
        ".byte",
        ".u16",
        ".u32",
        ".u64",
        ".zero",
        ".dataitem",
        ".directive",
        ".fileline",
        ".opaque",
    ]
    .into_iter()
    .any(|name| line == name || line.starts_with(&format!("{name} ")))
}

fn strip_comment(line: &str) -> &str {
    line.find(['#', ';'])
        .map_or(line, |index| line.split_at(index).0)
}

fn split_mnemonic(line: &str) -> Result<(&str, &str)> {
    let line = line.trim();
    if line.is_empty() {
        return Err(Error::Syntax("missing mnemonic"));
    }
    for (index, ch) in line.char_indices() {
        if ch.is_whitespace() {
            let mnemonic = line
                .get(..index)
                .ok_or(Error::Syntax("invalid mnemonic boundary"))?;
            let operands = line
                .get(index..)
                .ok_or(Error::Syntax("invalid operand boundary"))?;
            return Ok((mnemonic, operands.trim()));
        }
    }
    Ok((line, ""))
}

fn call_args<'a>(raw: &'a str, name: &str) -> Result<Option<&'a str>> {
    let Some(rest) = raw.strip_prefix(name) else {
        return Ok(None);
    };
    if !rest.starts_with('(') {
        return Ok(None);
    }
    if !raw.ends_with(')') {
        return Err(Error::Syntax("unterminated operand form"));
    }
    let inner = raw
        .get(name.len() + 1..raw.len().saturating_sub(1))
        .ok_or(Error::Syntax("invalid operand form"))?;
    ensure_balanced(inner)?;
    Ok(Some(inner))
}

fn split_key_value(raw: &str) -> Result<Option<(&str, &str)>> {
    let mut depth = 0_u32;
    for (index, ch) in raw.char_indices() {
        match ch {
            '(' => depth = depth.saturating_add(1),
            ')' => depth = depth.saturating_sub(1),
            '=' if depth == 0 => {
                let key = raw.get(..index).ok_or(Error::Syntax("invalid key"))?.trim();
                let value = raw
                    .get(index.saturating_add(1)..)
                    .ok_or(Error::Syntax("invalid value"))?
                    .trim();
                if key.is_empty() || value.is_empty() {
                    return Err(Error::Syntax("empty key-value field"));
                }
                return Ok(Some((key, value)));
            }
            _ => {}
        }
    }
    Ok(None)
}

fn split_top_level(raw: &str, delimiter: char) -> Result<Vec<&str>> {
    let mut fields = Vec::new();
    let mut depth = 0_u32;
    let mut start = 0_usize;
    for (index, ch) in raw.char_indices() {
        match ch {
            '(' => depth = depth.saturating_add(1),
            ')' => {
                if depth == 0 {
                    return Err(Error::Syntax("unmatched closing delimiter"));
                }
                depth -= 1;
            }
            _ if ch == delimiter && depth == 0 => {
                let field = raw
                    .get(start..index)
                    .ok_or(Error::Syntax("invalid field boundary"))?;
                fields.push(field);
                start = index.saturating_add(ch.len_utf8());
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(Error::Syntax("unclosed delimiter"));
    }
    let field = raw
        .get(start..)
        .ok_or(Error::Syntax("invalid trailing field"))?;
    fields.push(field);
    Ok(fields)
}

fn ensure_balanced(raw: &str) -> Result<()> {
    let mut depth = 0_u32;
    for ch in raw.chars() {
        match ch {
            '(' => depth = depth.saturating_add(1),
            ')' => {
                if depth == 0 {
                    return Err(Error::Syntax("unmatched closing delimiter"));
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    if depth == 0 {
        Ok(())
    } else {
        Err(Error::Syntax("unclosed delimiter"))
    }
}

fn parse_i128(value: &str) -> Result<i128> {
    let value = value.trim();
    if let Some(hex) = value.strip_prefix("0x") {
        i128::from_str_radix(hex, 16).map_err(|_| Error::Syntax("invalid integer"))
    } else {
        value.parse().map_err(|_| Error::Syntax("invalid integer"))
    }
}

fn parse_bool(value: &str) -> Result<bool> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(Error::Syntax("invalid boolean")),
    }
}

fn canonical_architecture_name(arch: Architecture) -> String {
    match arch {
        Architecture::Other(raw) => format!("other(0x{raw:x})"),
        known => known.name().to_string(),
    }
}

fn canonical_isa_family_name(family: stratum_asm::IsaFamily) -> String {
    match family {
        stratum_asm::IsaFamily::Other(raw) => format!("other(0x{raw:x})"),
        known => known.name().to_string(),
    }
}

fn validate_concrete_target(
    selected: &AsmTarget,
    arch: &str,
    endian: &str,
    pointer_bits: u8,
) -> Result<()> {
    let spec = selected
        .spec
        .ok_or(Error::Syntax("target directive requires a concrete target"))?;
    let selected_endian = match spec.endian {
        Endianness::Little => "little",
        Endianness::Big => "big",
    };
    if arch != canonical_architecture_name(spec.arch)
        || endian != selected_endian
        || pointer_bits != spec.ptr_width.bytes().saturating_mul(8)
    {
        return Err(Error::Syntax(
            "target directive does not match the selected target",
        ));
    }
    Ok(())
}

fn parse_u64(value: &str) -> Result<u64> {
    let value = parse_i128(value)?;
    u64::try_from(value).map_err(|_| Error::Syntax("negative integer"))
}

fn parse_i64(value: &str) -> Result<i64> {
    let value = parse_i128(value)?;
    i64::try_from(value).map_err(|_| Error::Syntax("integer out of range"))
}

fn parse_u32(value: &str) -> Result<u32> {
    let value = parse_u64(value)?;
    u32::try_from(value).map_err(|_| Error::Syntax("integer out of range"))
}

fn parse_usize(value: &str) -> Result<usize> {
    let value = parse_u64(value)?;
    usize::try_from(value)
        .ok()
        .ok_or(Error::Syntax("integer out of range"))
}

fn parse_u8(value: &str) -> Result<u8> {
    let value = parse_i128(value)?;
    u8::try_from(value).map_err(|_| Error::Syntax("byte out of range"))
}

fn parse_id_field(field: &str, prefix: &str) -> Result<u32> {
    parse_u32(
        field
            .strip_prefix(prefix)
            .ok_or(Error::Syntax("invalid id field"))?,
    )
}

fn required_field<'a>(parts: &mut impl Iterator<Item = &'a str>, prefix: &str) -> Result<&'a str> {
    parts
        .next()
        .ok_or(Error::Syntax("missing canonical field"))?
        .strip_prefix(prefix)
        .ok_or(Error::Syntax("invalid canonical field"))
}

fn ensure_no_fields<'a>(mut parts: impl Iterator<Item = &'a str>) -> Result<()> {
    if parts.next().is_some() {
        Err(Error::Syntax("unexpected canonical field"))
    } else {
        Ok(())
    }
}

fn intern_hex_name(module: &mut AsmModule, value: &str) -> Result<stratum_asm::Symbol> {
    let bytes = parse_hex_bytes(value)?;
    let name =
        core::str::from_utf8(&bytes).map_err(|_| Error::Syntax("symbol name is not UTF-8"))?;
    module.intern(name).map_err(Into::into)
}

fn parse_hex_bytes(value: &str) -> Result<Vec<u8>> {
    if !value.len().is_multiple_of(2) {
        return Err(Error::Syntax("odd-length byte encoding"));
    }
    let mut bytes = Vec::with_capacity(value.len() / 2);
    for pair in value.as_bytes().as_chunks::<2>().0 {
        let pair = core::str::from_utf8(pair)
            .map_err(|_| Error::Syntax("invalid symbol name encoding"))?;
        bytes.push(
            u8::from_str_radix(pair, 16)
                .map_err(|_| Error::Syntax("invalid symbol name encoding"))?,
        );
    }
    Ok(bytes)
}

fn decode_hex_text(value: &str) -> Result<String> {
    let bytes = parse_hex_bytes(value)?;
    String::from_utf8(bytes).map_err(|_| Error::Syntax("canonical text is not UTF-8"))
}

fn parse_instruction_encoding(value: &str) -> Result<Option<InstructionEncoding>> {
    if value == "none" {
        return Ok(None);
    }
    let (kind, bytes) = value
        .split_once(':')
        .ok_or(Error::Syntax("invalid instruction encoding"))?;
    let canonical = match kind {
        "canonical" => true,
        "noncanonical" => false,
        _ => return Err(Error::Syntax("invalid instruction encoding kind")),
    };
    Ok(Some(InstructionEncoding {
        bytes: parse_hex_bytes(bytes)?,
        canonical,
    }))
}

fn parse_section_kind(value: &str) -> Result<SectionKind> {
    match value {
        "text" => Ok(SectionKind::Text),
        "data" => Ok(SectionKind::Data),
        "rodata" => Ok(SectionKind::ReadOnlyData),
        "bss" => Ok(SectionKind::Bss),
        "debug" => Ok(SectionKind::Debug),
        "other" => Ok(SectionKind::Other),
        _ => Err(Error::Syntax("invalid section kind")),
    }
}

fn parse_object_kind(value: &str) -> Result<ObjectKind> {
    match value {
        "relocatable" => Ok(ObjectKind::Relocatable),
        "executable" => Ok(ObjectKind::Executable),
        "shared" => Ok(ObjectKind::Shared),
        "core" => Ok(ObjectKind::Core),
        _ => Err(Error::Syntax("invalid object kind")),
    }
}

fn parse_section_flags(value: &str) -> Result<SectionFlags> {
    let bytes = value.as_bytes();
    let read = match bytes.first() {
        Some(b'r') => true,
        Some(b'-') => false,
        _ => return Err(Error::Syntax("invalid section read flag")),
    };
    let write = match bytes.get(1) {
        Some(b'w') => true,
        Some(b'-') => false,
        _ => return Err(Error::Syntax("invalid section write flag")),
    };
    let execute = match bytes.get(2) {
        Some(b'x') => true,
        Some(b'-') => false,
        _ => return Err(Error::Syntax("invalid section execute flag")),
    };
    let tls = match bytes.get(3) {
        Some(b't') => true,
        None => false,
        _ => return Err(Error::Syntax("invalid section TLS flag")),
    };
    if bytes.len() != 3 + usize::from(tls) {
        return Err(Error::Syntax("invalid section flags"));
    }
    Ok(SectionFlags {
        read,
        write,
        execute,
        tls,
    })
}

fn parse_section_address(value: &str) -> Result<AddressPolicy> {
    if value == "relocatable" {
        Ok(AddressPolicy::Relocatable)
    } else {
        Ok(AddressPolicy::Fixed(parse_u64(value)?))
    }
}

fn parse_elf_identity_fields<'a>(
    parts: impl Iterator<Item = &'a str>,
) -> Result<ElfIdentityFields> {
    let mut fields = ElfIdentityFields::default();
    for field in parts {
        let (name, value) = field
            .split_once('=')
            .ok_or(Error::Syntax("invalid ELF identity field"))?;
        match name {
            "link_order_section" if fields.link_order.is_none() => {
                fields.link_order = Some(AsmSectionId::from_raw(parse_u32(value)?));
            }
            "info_link_section" if fields.info_link.is_none() => {
                fields.info_link = Some(AsmSectionId::from_raw(parse_u32(value)?));
            }
            "link_section" if fields.link.is_none() => {
                fields.link = Some(AsmSectionId::from_raw(parse_u32(value)?));
            }
            "group_symbol" if fields.group_signature.is_none() => {
                fields.group_signature = Some(AsmSymbolId::from_raw(parse_u32(value)?));
            }
            "group_owned" if fields.group_owned.is_none() => {
                fields.group_owned = Some(parse_bool(value)?);
            }
            "link_order_section" | "info_link_section" | "link_section" | "group_symbol"
            | "group_owned" => {
                return Err(Error::Syntax("duplicate ELF identity field"));
            }
            _ => return Err(Error::Syntax("unknown ELF identity field")),
        }
    }
    Ok(fields)
}

fn validate_section_identity(
    module: &AsmModule,
    expected_name: Option<stratum_asm::Symbol>,
    target: AsmSectionId,
) -> Result<()> {
    let expected_name = expected_name.ok_or(Error::Syntax(
        "ELF section identity without canonical target name",
    ))?;
    let actual_name = module
        .get_section(target)
        .ok_or(Error::Syntax("ELF identity references unknown section"))?
        .name;
    if expected_name != actual_name {
        return Err(Error::Syntax("ELF section identity/name mismatch"));
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "the arguments mirror the flat, versioned canonical section fields in source order"
)]
fn parse_elf_section_attributes(
    section_type: &str,
    flags: &str,
    processor_flags_and_entsize: (u64, u64),
    link_order: &str,
    info_link: &str,
    link: &str,
    info: u32,
    group: &str,
    module: &mut AsmModule,
) -> Result<ElfSectionAttributes> {
    let (processor_flags, entsize) = processor_flags_and_entsize;
    let section_type = match section_type {
        "none" => None,
        "progbits" => Some(ElfSectionType::ProgBits),
        "nobits" => Some(ElfSectionType::NoBits),
        "note" => Some(ElfSectionType::Note),
        "hash" => Some(ElfSectionType::Hash),
        "dynamic" => Some(ElfSectionType::Dynamic),
        "strtab" => Some(ElfSectionType::StrTab),
        "dynsym" => Some(ElfSectionType::DynSym),
        "gnu_hash" => Some(ElfSectionType::GnuHash),
        "init_array" => Some(ElfSectionType::InitArray),
        "fini_array" => Some(ElfSectionType::FiniArray),
        "preinit_array" => Some(ElfSectionType::PreInitArray),
        "llvm_addrsig" => Some(ElfSectionType::LlvmAddrsig),
        "x86_64_unwind" => Some(ElfSectionType::X8664Unwind),
        "gnu_attributes" => Some(ElfSectionType::GnuAttributes),
        "processor_attributes" => Some(ElfSectionType::ProcessorAttributes),
        "mips_reginfo" => Some(ElfSectionType::MipsRegInfo),
        "mips_abiflags" => Some(ElfSectionType::MipsAbiFlags),
        "mips_options" => Some(ElfSectionType::MipsOptions),
        "mips_dwarf" => Some(ElfSectionType::MipsDwarf),
        "arm_exidx" => Some(ElfSectionType::ArmExidx),
        "ia64_unwind" => Some(ElfSectionType::Ia64Unwind),
        "parisc_unwind" => Some(ElfSectionType::PaRiscUnwind),
        _ => return Err(Error::Syntax("invalid ELF section type")),
    };
    let bytes = flags.as_bytes();
    if bytes.len() != 5 {
        return Err(Error::Syntax("invalid ELF section flags"));
    }
    let flag = |index, expected| match bytes.get(index) {
        Some(value) if *value == expected => Ok(true),
        Some(b'-') => Ok(false),
        _ => Err(Error::Syntax("invalid ELF section flags")),
    };
    let link_order = if link_order == "none" {
        None
    } else {
        Some(module.intern(&decode_hex_text(link_order)?)?)
    };
    let info_link = if info_link == "none" {
        None
    } else {
        Some(module.intern(&decode_hex_text(info_link)?)?)
    };
    let link = if link == "none" {
        None
    } else {
        Some(module.intern(&decode_hex_text(link)?)?)
    };
    let group = if group == "none" {
        None
    } else {
        let (signature, selection) = group
            .split_once(':')
            .ok_or(Error::Syntax("invalid ELF section group"))?;
        let comdat = match selection {
            "comdat" => true,
            "regular" => false,
            _ => return Err(Error::Syntax("invalid ELF section group")),
        };
        Some(ElfSectionGroup {
            signature: module.intern(&decode_hex_text(signature)?)?,
            comdat,
        })
    };
    Ok(ElfSectionAttributes {
        section_type,
        merge: flag(0, b'm')?,
        strings: flag(1, b's')?,
        exclude: flag(2, b'x')?,
        retain: flag(3, b'r')?,
        large: flag(4, b'l')?,
        processor_flags,
        link_order,
        info_link,
        link,
        info,
        entsize,
        group,
    })
}

fn parse_symbol_kind(value: &str) -> Result<SymbolKind> {
    match value {
        "none" => Ok(SymbolKind::None),
        "function" => Ok(SymbolKind::Function),
        "indirect_function" => Ok(SymbolKind::IndirectFunction),
        "object" => Ok(SymbolKind::Object),
        "common" => Ok(SymbolKind::Common),
        "file" => Ok(SymbolKind::File),
        "section" => Ok(SymbolKind::Section),
        "tls" => Ok(SymbolKind::Tls),
        _ => Err(Error::Syntax("invalid symbol kind")),
    }
}

fn parse_symbol_binding(value: &str) -> Result<SymbolBinding> {
    match value {
        "local" => Ok(SymbolBinding::Local),
        "global" => Ok(SymbolBinding::Global),
        "weak" => Ok(SymbolBinding::Weak),
        "unique" => Ok(SymbolBinding::Unique),
        _ => Err(Error::Syntax("invalid symbol binding")),
    }
}

fn parse_reloc_kind(value: &str) -> Result<RelocKind> {
    match value {
        "abs64" => Ok(RelocKind::Absolute64),
        "abs32" => Ok(RelocKind::Absolute32),
        "rel32" => Ok(RelocKind::Relative32),
        "rel64" => Ok(RelocKind::Relative64),
        "got" => Ok(RelocKind::GotRelative),
        "plt" => Ok(RelocKind::PltRelative),
        _ => {
            let raw = value
                .strip_prefix("other(")
                .and_then(|value| value.strip_suffix(')'))
                .ok_or(Error::Syntax("invalid relocation kind"))?;
            Ok(RelocKind::Other(parse_u32(raw)?))
        }
    }
}

fn parse_symbol_flags(value: &str) -> Result<SymbolFlags> {
    if value == "none" {
        return Ok(SymbolFlags::none());
    }
    let mut flags = SymbolFlags::none();
    let mut seen_elf_other = false;
    for flag in value.split('|') {
        if let Some(raw) = flag.strip_prefix("elf-type-") {
            if flags.elf_type.is_some() {
                return Err(Error::Syntax("duplicate ELF symbol type"));
            }
            flags.elf_type = Some(parse_u8(raw)?);
            continue;
        }
        if let Some(raw) = flag.strip_prefix("elf-other-") {
            if seen_elf_other {
                return Err(Error::Syntax("duplicate ELF symbol other bits"));
            }
            flags.elf_other = parse_u8(raw)?;
            seen_elf_other = true;
            continue;
        }
        match flag {
            "undefined" if !flags.undefined => flags.undefined = true,
            "imported" if !flags.imported => flags.imported = true,
            "exported" if !flags.exported => flags.exported = true,
            "common" if !flags.common => flags.common = true,
            "signed-absolute" if !flags.signed_absolute => flags.signed_absolute = true,
            "internal" if flags.visibility == SymbolVisibility::Default => {
                flags.visibility = SymbolVisibility::Internal;
            }
            "hidden" if flags.visibility == SymbolVisibility::Default => {
                flags.visibility = SymbolVisibility::Hidden;
            }
            "protected" if flags.visibility == SymbolVisibility::Default => {
                flags.visibility = SymbolVisibility::Protected;
            }
            "undefined" | "imported" | "exported" | "common" | "signed-absolute" => {
                return Err(Error::Syntax("duplicate symbol flag"));
            }
            "internal" | "hidden" | "protected" => {
                return Err(Error::Syntax("conflicting symbol visibility"));
            }
            _ => return Err(Error::Syntax("invalid symbol flag")),
        }
    }
    Ok(flags)
}

struct ExprParser<'module, 'source> {
    module: &'module mut AsmModule,
    input: &'source str,
    pos: usize,
    work_remaining: usize,
}

const MAX_CANONICAL_EXPR_DEPTH: u16 = 256;
const MAX_CANONICAL_EXPR_WORK: usize = 1_000_000;

impl<'module, 'source> ExprParser<'module, 'source> {
    fn new(module: &'module mut AsmModule, input: &'source str) -> Self {
        Self {
            module,
            input,
            pos: 0,
            work_remaining: MAX_CANONICAL_EXPR_WORK,
        }
    }

    fn parse(mut self) -> Result<Expr> {
        let expr = self.parse_binary(1, 0)?;
        self.skip_ws();
        if self.tail().is_empty() {
            Ok(expr)
        } else {
            Err(Error::Syntax("trailing expression input"))
        }
    }

    fn parse_binary(&mut self, min_prec: u8, depth: u16) -> Result<Expr> {
        self.consume_complexity(depth)?;
        let mut lhs = self.parse_prefix(depth)?;
        loop {
            self.skip_ws();
            let Some((op, prec, len)) = self.peek_binary_op() else {
                break;
            };
            if prec < min_prec {
                break;
            }
            self.pos = self.pos.saturating_add(len);
            let rhs = self.parse_binary(prec.saturating_add(1), depth.saturating_add(1))?;
            lhs = Expr::binary(op, lhs, rhs);
        }
        Ok(lhs)
    }

    fn parse_prefix(&mut self, depth: u16) -> Result<Expr> {
        self.consume_complexity(depth)?;
        self.skip_ws();
        if self.consume_char('-') {
            return Ok(Expr::unary(
                UnaryOp::Neg,
                self.parse_prefix(depth.saturating_add(1))?,
            ));
        }
        if self.consume_char('~') {
            return Ok(Expr::unary(
                UnaryOp::BitNot,
                self.parse_prefix(depth.saturating_add(1))?,
            ));
        }
        if self.consume_char('!') {
            return Ok(Expr::unary(
                UnaryOp::LogicalNot,
                self.parse_prefix(depth.saturating_add(1))?,
            ));
        }
        if self.consume_char('(') {
            let expr = self.parse_binary(1, depth.saturating_add(1))?;
            self.skip_ws();
            if self.consume_char(')') {
                return Ok(expr);
            }
            return Err(Error::Syntax("missing closing expression delimiter"));
        }
        match self.peek_char() {
            Some(ch) if ch.is_ascii_digit() => self.parse_integer(),
            Some(ch) if is_name_start(ch) => self.parse_symbol_or_modifier(depth),
            _ => Err(Error::Syntax("expected expression")),
        }
    }

    fn parse_integer(&mut self) -> Result<Expr> {
        let start = self.pos;
        while matches!(self.peek_char(), Some(ch) if ch.is_ascii_hexdigit() || ch == 'x' || ch == 'X')
        {
            self.advance_char();
        }
        let raw = self
            .input
            .get(start..self.pos)
            .ok_or(Error::Syntax("invalid integer boundary"))?;
        Ok(Expr::Integer(parse_i128(raw)?))
    }

    fn parse_symbol_or_modifier(&mut self, depth: u16) -> Result<Expr> {
        let start = self.pos;
        self.advance_char();
        while matches!(self.peek_char(), Some(ch) if is_name_continue(ch)) {
            self.advance_char();
        }
        let name = self
            .input
            .get(start..self.pos)
            .ok_or(Error::Syntax("invalid symbol boundary"))?;
        self.skip_ws();
        if name == "__stratum_integer" && self.consume_char('(') {
            let end = self
                .tail()
                .find(')')
                .ok_or(Error::Syntax("missing canonical integer delimiter"))?;
            let value = self
                .tail()
                .get(..end)
                .ok_or(Error::Syntax("invalid canonical integer boundary"))?;
            let value = parse_i128(value)?;
            self.pos = self.pos.saturating_add(end);
            self.advance_char();
            return Ok(Expr::Integer(value));
        }
        if let Some(encoded) = name.strip_prefix("__stratum_symbol_") {
            return Ok(Expr::Symbol(intern_hex_name(self.module, encoded)?));
        }
        if name == "section_offset" && self.consume_char('(') {
            let section = self.parse_binary(1, depth.saturating_add(1))?;
            self.skip_ws();
            if !self.consume_char(',') {
                return Err(Error::Syntax("missing section-offset separator"));
            }
            let offset = self.parse_binary(1, depth.saturating_add(1))?;
            self.skip_ws();
            if !self.consume_char(')') {
                return Err(Error::Syntax("missing section-offset delimiter"));
            }
            let Expr::Integer(section) = section else {
                return Err(Error::Syntax("section id must be an integer"));
            };
            let Expr::Integer(offset) = offset else {
                return Err(Error::Syntax("section offset must be an integer"));
            };
            return Ok(Expr::SectionOffset {
                section: AsmSectionId::from_raw(
                    u32::try_from(section).map_err(|_| Error::Syntax("section id out of range"))?,
                ),
                offset: u64::try_from(offset)
                    .map_err(|_| Error::Syntax("section offset out of range"))?,
            });
        }
        let symbol = if let Some(encoded) = name.strip_prefix("__stratum_modifier_") {
            intern_hex_name(self.module, encoded)?
        } else {
            self.module.intern(name)?
        };
        if self.consume_char('(') {
            let expr = self.parse_binary(1, depth.saturating_add(1))?;
            self.skip_ws();
            if !self.consume_char(')') {
                return Err(Error::Syntax("missing relocation modifier delimiter"));
            }
            return Ok(Expr::reloc_modifier(symbol, expr));
        }
        Ok(Expr::Symbol(symbol))
    }

    fn consume_complexity(&mut self, depth: u16) -> Result<()> {
        if depth > MAX_CANONICAL_EXPR_DEPTH {
            return Err(Error::Syntax("expression nesting limit exceeded"));
        }
        self.work_remaining = self
            .work_remaining
            .checked_sub(1)
            .ok_or(Error::Syntax("expression work limit exceeded"))?;
        Ok(())
    }

    fn peek_binary_op(&self) -> Option<(BinaryOp, u8, usize)> {
        let tail = self.tail();
        if tail.starts_with("<<") {
            return Some((BinaryOp::Shl, 4, 2));
        }
        if tail.starts_with(">>") {
            return Some((BinaryOp::Shr, 4, 2));
        }
        for (text, op) in [
            ("==", BinaryOp::Eq),
            ("!=", BinaryOp::Ne),
            ("<=", BinaryOp::Le),
            (">=", BinaryOp::Ge),
        ] {
            if tail.starts_with(text) {
                return Some((op, 1, 2));
            }
        }
        let ch = tail.chars().next()?;
        match ch {
            '<' => Some((BinaryOp::Lt, 1, 1)),
            '>' => Some((BinaryOp::Gt, 1, 1)),
            '|' => Some((BinaryOp::BitOr, 1, 1)),
            '^' => Some((BinaryOp::BitXor, 2, 1)),
            '&' => Some((BinaryOp::BitAnd, 3, 1)),
            '+' => Some((BinaryOp::Add, 5, 1)),
            '-' => Some((BinaryOp::Sub, 5, 1)),
            '*' => Some((BinaryOp::Mul, 6, 1)),
            '/' => Some((BinaryOp::Div, 6, 1)),
            '%' => Some((BinaryOp::Rem, 6, 1)),
            _ => None,
        }
    }

    fn consume_char(&mut self, expected: char) -> bool {
        if self.peek_char() == Some(expected) {
            self.advance_char();
            true
        } else {
            false
        }
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek_char(), Some(ch) if ch.is_whitespace()) {
            self.advance_char();
        }
    }

    fn advance_char(&mut self) {
        if let Some(ch) = self.peek_char() {
            self.pos = self.pos.saturating_add(ch.len_utf8());
        }
    }

    fn peek_char(&self) -> Option<char> {
        self.tail().chars().next()
    }

    fn tail(&self) -> &str {
        self.input.get(self.pos..).unwrap_or_default()
    }
}

fn is_name_start(ch: char) -> bool {
    ch == '_' || ch == '.' || ch.is_ascii_alphabetic()
}

fn is_name_continue(ch: char) -> bool {
    is_name_start(ch) || ch == '$' || ch == '@' || ch.is_ascii_digit()
}

#[cfg(test)]
mod tests {
    use super::{
        ExprParser, call_args, decode_hex_text, intern_hex_name, parse,
        parse_elf_section_attributes, parse_hex_bytes, parse_i64, parse_i128,
        parse_instruction_encoding, parse_object_kind, parse_reloc_kind, parse_section_flags,
        parse_section_kind, parse_symbol_flags, split_key_value, split_mnemonic, split_top_level,
    };
    use crate::alloc_prelude::{String, Vec, format};
    use stratum_asm::{AsmItem, AsmModule, AsmSectionId, AsmTarget, Instruction, IsaFamily};
    use stratum_oir::{
        Architecture, Endianness, ObjectKind, PtrWidth, RelocKind, SectionKind, SymbolBinding,
        SymbolFlags, SymbolKind, SymbolVisibility, TargetSpec,
    };

    fn first_instruction(module: &AsmModule) -> &Instruction {
        macro_rules! some {
            ($option:expr $(,)?) => {
                match $option {
                    Some(value) => value,
                    None => std::process::abort(),
                }
            };
        }

        some!(module.items().find_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => Some(instruction),
            _ => None,
        }))
    }

    #[test]
    fn parses_sections_labels_instructions_and_data() {
        let module = parse(
            "# leading comment\n\n.text # section comment\n_start:\nnop\n.align 4 0x90\n.data\n.byte 1, 0x2\n",
            AsmTarget::from_spec(TargetSpec::x86_64()),
        )
        .unwrap();
        assert_eq!(module.section_count(), 2);
        assert_eq!(module.symbol_count(), 1);
        assert_eq!(
            module
                .items()
                .filter(|(_, item)| matches!(item, AsmItem::Instruction(_)))
                .count(),
            1
        );
        assert_eq!(first_instruction(&module).operands, []);
        let (_, symbol) = module.symbols().next().unwrap();
        assert_eq!(symbol.flags, SymbolFlags::none());
    }

    #[test]
    fn parses_module_metadata_and_rejects_ambiguous_spellings() {
        let target = AsmTarget::from_spec(TargetSpec::x86_64());
        let module = parse(
            ".object_kind shared\n.entry 0x401000\n.text\nnop\n",
            target.clone(),
        )
        .unwrap();
        assert_eq!(module.object_kind(), ObjectKind::Shared);
        assert_eq!(module.entry(), Some(0x40_1000));

        for source in [
            ".object_kind\n",
            ".object_kind invalid\n",
            ".object_kind executable extra\n",
            ".object_kind executable\n.object_kind shared\n",
            ".entry\n",
            ".entry -1\n",
            ".entry 1 extra\n",
            ".entry 1\n.entry 2\n",
            ".elf_flags\n",
            ".elf_flags -1\n",
            ".elf_flags 0x100000000\n",
            ".elf_flags 1 extra\n",
            ".elf_flags 1\n.elf_flags 2\n",
        ] {
            assert!(parse(source, target.clone()).is_err(), "{source}");
        }

        let module = parse(".elf_flags 0x1234\n", target).unwrap();
        assert_eq!(module.elf_header_flags(), 0x1234);
    }

    #[test]
    fn target_directive_asserts_the_selected_target_identity() {
        let unusual = TargetSpec::new(Architecture::Other(7), Endianness::Big, PtrWidth::W16);
        let module = parse(
            ".target arch=other(0x7) endian=big ptr=16\n",
            AsmTarget::from_spec(unusual),
        )
        .unwrap();
        assert_eq!(module.target().spec, Some(unusual));

        let aarch64 = AsmTarget::from_spec(TargetSpec::aarch64());
        for source in [
            ".target arch=x86_64 endian=little ptr=64\n",
            ".target arch=aarch64 endian=big ptr=64\n",
            ".target arch=aarch64 endian=little ptr=32\n",
            ".target arch=aarch64 endian=little ptr=64 extra=true\n",
            ".target arch=aarch64 endian=little ptr=64\n.target arch=aarch64 endian=little ptr=64\n",
            ".target arch=aarch64 endian=little\n",
        ] {
            assert!(parse(source, aarch64.clone()).is_err(), "{source}");
        }
        assert!(
            parse(
                ".target arch=aarch64 endian=little ptr=64\n",
                AsmTarget::new(IsaFamily::Aarch64)
            )
            .is_err()
        );
    }

    #[test]
    fn parses_all_symbol_metadata_values() {
        let module = parse(
            concat!(
                ".text\n\
             .symbol plain binding=local kind=none size=0 flags=none\n\
             plain:\n\
             .symbol item binding=weak kind=object size=4 flags=undefined|imported\n\
             item:\n\
             .symbol text binding=global kind=section size=8 flags=undefined|imported|exported\n\
             text:\n\
             .symbol tls_value binding=global kind=tls size=4 flags=none\n\
             tls_value:\n\
             .symbol common_value binding=global kind=object size=16 flags=common\n\
             common_value:\n",
                ".symbol resolver binding=global kind=indirect_function size=0 flags=none\n\
             resolver:\n\
             .symbol unique_value binding=unique kind=object size=4 flags=none\n\
             unique_value:\n\
             .symbol typed_common binding=global kind=common size=16 flags=common\n\
             typed_common:\n\
             .symbol source_file binding=local kind=file size=0 flags=none\n\
             source_file:\n",
            ),
            AsmTarget::from_spec(TargetSpec::x86_64()),
        )
        .unwrap();
        let mut symbols = module.symbols().map(|(_, symbol)| symbol);
        let plain = symbols.next().unwrap();
        let item = symbols.next().unwrap();
        let text = symbols.next().unwrap();
        let tls = symbols.next().unwrap();
        let common = symbols.next().unwrap();
        let resolver = symbols.next().unwrap();
        let unique = symbols.next().unwrap();
        let typed_common = symbols.next().unwrap();
        let source_file = symbols.next().unwrap();
        assert!(symbols.next().is_none());
        assert_eq!(plain.binding, SymbolBinding::Local);
        assert_eq!(plain.kind, SymbolKind::None);
        assert_eq!(plain.flags, SymbolFlags::none());
        assert_eq!(item.binding, SymbolBinding::Weak);
        assert_eq!(item.kind, SymbolKind::Object);
        assert_eq!(item.size, 4);
        assert_eq!(item.flags, SymbolFlags::imported());
        assert_eq!(text.binding, SymbolBinding::Global);
        assert_eq!(text.kind, SymbolKind::Section);
        assert_eq!(
            text.flags,
            SymbolFlags {
                undefined: true,
                imported: true,
                exported: true,
                common: false,
                signed_absolute: false,
                elf_type: None,
                elf_other: 0,
                visibility: SymbolVisibility::Default,
            }
        );
        assert_eq!(tls.kind, SymbolKind::Tls);
        assert!(common.flags.common);
        assert_eq!(resolver.kind, SymbolKind::IndirectFunction);
        assert_eq!(unique.binding, SymbolBinding::Unique);
        assert_eq!(typed_common.kind, SymbolKind::Common);
        assert_eq!(source_file.kind, SymbolKind::File);
    }

    #[test]
    fn processor_specific_elf_symbol_flags_are_strictly_parsed() {
        let flags = parse_symbol_flags("undefined|elf-type-0x0d|elf-other-0x40").unwrap();
        assert!(flags.undefined);
        assert_eq!(flags.elf_type, Some(13));
        assert_eq!(flags.elf_other, 0x40);
        for flags in [
            "elf-type-0x0d|elf-type-0x0e",
            "elf-other-0x40|elf-other-0x60",
            "elf-type-0x100",
            "elf-other-bad",
        ] {
            assert!(parse_symbol_flags(flags).is_err(), "{flags}");
        }
    }

    #[test]
    fn parses_canonical_operands() {
        let module = parse(
            ".text\nop reg(name=rax,class=gpr64,index=0), imm(label + 4), mem(base=%rax,index=reg(rcx),scale=4,disp=-8), lane(3), pred(p0), mask(k1), cc(eq), target(foo,%rax,imm(1)), opaque(raw)\n",
            AsmTarget::from_spec(TargetSpec::x86_64()),
        )
        .unwrap();
        let instruction = first_instruction(&module);
        assert_eq!(instruction.operands.len(), 9);
    }

    #[test]
    fn parses_section_data_and_expression_variants() {
        let module = parse(
            ".section .custom\n\
             .byte 1,2 3\n\
             .u16 0x1234\n\
             .u32 4\n\
             .u64 8\n\
             op imm((8 + 2) * 3 - 4 / 2 % 3), expr(got(symbol) | 3 ^ 1 & 7 << 1 >> 1)\n\
             .align 8\n\
             .zero 4\n\
             .section .bss\n\
             .rodata\n\
             .data\n\
             .bss\n",
            AsmTarget::from_spec(TargetSpec::x86_64()),
        )
        .unwrap();
        assert_eq!(module.section_count(), 5);
        assert_eq!(
            module.section(AsmSectionId::from_raw(0)).kind,
            SectionKind::Other
        );
        assert!(module.item_count() >= 6);
    }

    #[test]
    fn parses_every_elf_section_type_and_rejects_malformed_metadata() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        for (name, expected) in [
            ("none", None),
            ("progbits", Some(stratum_asm::ElfSectionType::ProgBits)),
            ("nobits", Some(stratum_asm::ElfSectionType::NoBits)),
            ("note", Some(stratum_asm::ElfSectionType::Note)),
            ("init_array", Some(stratum_asm::ElfSectionType::InitArray)),
            ("fini_array", Some(stratum_asm::ElfSectionType::FiniArray)),
            (
                "preinit_array",
                Some(stratum_asm::ElfSectionType::PreInitArray),
            ),
            (
                "llvm_addrsig",
                Some(stratum_asm::ElfSectionType::LlvmAddrsig),
            ),
            (
                "x86_64_unwind",
                Some(stratum_asm::ElfSectionType::X8664Unwind),
            ),
            (
                "gnu_attributes",
                Some(stratum_asm::ElfSectionType::GnuAttributes),
            ),
            (
                "processor_attributes",
                Some(stratum_asm::ElfSectionType::ProcessorAttributes),
            ),
            (
                "mips_reginfo",
                Some(stratum_asm::ElfSectionType::MipsRegInfo),
            ),
            (
                "mips_abiflags",
                Some(stratum_asm::ElfSectionType::MipsAbiFlags),
            ),
            (
                "mips_options",
                Some(stratum_asm::ElfSectionType::MipsOptions),
            ),
            ("mips_dwarf", Some(stratum_asm::ElfSectionType::MipsDwarf)),
            ("arm_exidx", Some(stratum_asm::ElfSectionType::ArmExidx)),
            ("ia64_unwind", Some(stratum_asm::ElfSectionType::Ia64Unwind)),
            (
                "parisc_unwind",
                Some(stratum_asm::ElfSectionType::PaRiscUnwind),
            ),
        ] {
            let attributes = parse_elf_section_attributes(
                name,
                "msxrl",
                (0x2000_0000, 8),
                "none",
                "74657874",
                "none",
                0,
                "736967:regular",
                &mut module,
            )
            .unwrap();
            assert_eq!(attributes.section_type, expected);
            assert_eq!(attributes.processor_flags, 0x2000_0000);
            assert!(attributes.info_link.is_some());
            assert!(!attributes.group.unwrap().comdat);
        }

        for (section_type, flags, group) in [
            ("unknown", "-----", "none"),
            ("progbits", "----", "none"),
            ("progbits", "?----", "none"),
            ("progbits", "-----", "736967:unknown"),
        ] {
            assert!(
                parse_elf_section_attributes(
                    section_type,
                    flags,
                    (0, 0),
                    "none",
                    "none",
                    "none",
                    0,
                    group,
                    &mut module,
                )
                .is_err()
            );
        }

        assert!(
            parse(
                ".section name=2e626164 kind=other align=1 flags=r-- address=relocatable elf_type=unknown elf_flags=----- entsize=0 link_order=none group=none\n",
                AsmTarget::from_spec(TargetSpec::x86_64()),
            )
            .is_err()
        );
    }

    #[test]
    fn processor_section_flags_accept_legacy_text_and_reject_invalid_values() {
        let target = AsmTarget::from_spec(TargetSpec::x86_64());
        let legacy = parse(
            ".section name=2e6f6c64 kind=other align=1 flags=r-- address=relocatable elf_type=progbits elf_flags=----- entsize=0 link_order=none group=none\n",
            target.clone(),
        )
        .unwrap();
        assert_eq!(legacy.sections().next().unwrap().1.elf.processor_flags, 0);
        assert!(
            parse(
                ".section name=2e626164 kind=other align=1 flags=r-- address=relocatable elf_type=progbits elf_flags=----- processor_flags=invalid entsize=0 link_order=none group=none\n",
                target.clone(),
            )
            .is_err()
        );
        assert!(
            parse(
                ".section name=2e626164 kind=other align=1 flags=r-- address=relocatable elf_type=progbits elf_flags=----- unexpected=0 entsize=0 link_order=none group=none\n",
                target,
            )
            .is_err()
        );
    }

    #[test]
    fn parses_register_positional_forms_and_nested_operands() {
        let module = parse(
            ".text\nop reg(r0,gpr,1), imm(~1), expr(!0), target(pair,target(inner,%r1),mem(base=reg(r2,gpr,2),displacement=-4))\n",
            AsmTarget::from_spec(TargetSpec::x86_64()),
        )
        .unwrap();
        let instruction = first_instruction(&module);
        assert_eq!(instruction.operands.len(), 4);
    }

    #[test]
    fn rejects_items_before_section_and_malformed_operands() {
        assert!(parse("nop\n", AsmTarget::from_spec(TargetSpec::x86_64())).is_err());
        assert!(
            parse(
                ".text\nmov mem(base=%rax\n",
                AsmTarget::from_spec(TargetSpec::x86_64())
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_malformed_directives_operands_and_expressions() {
        let target = AsmTarget::from_spec(TargetSpec::x86_64());
        for source in [
            ":\n",
            "label:\n",
            ".text\n:\n",
            ".section\n",
            ".align\n",
            ".byte\n",
            ".zero\n",
            ".text garbage\n",
            ".data garbage\n",
            ".rodata garbage\n",
            ".bss garbage\n",
            ".text\n.zero 1 garbage\n",
            ".text\n.align 4 0 extra\n",
            ".unknown\n",
            ".tls_template\n",
            ".tls_template address=0 file_size=0 memory_size=0 align=1 extra=1\n",
            ".tls_template address=0 file_size=0 memory_size=0 align=1\n.tls_template address=0 file_size=0 memory_size=0 align=1\n",
            ".text\nop reg()\n",
            ".text\nop reg(r,g,0,extra)\n",
            ".text\nop reg(name=)\n",
            ".text\nop reg(foo=bar)\n",
            ".text\nop reg(r,index=70000)\n",
            ".text\nop mem()\n",
            ".text\nop mem(%rax)\n",
            ".text\nop mem(foo=%rax)\n",
            ".text\nop mem(base=imm(1))\n",
            ".text\nop target()\n",
            ".text\nop ,\n",
            ".text\nop imm(1 2)\n",
            ".text\nop imm((1 + 2)\n",
            ".text\nop (1 + 2\n",
            ".text\nop imm(got(1)\n",
            ".text\nop got(1\n",
            ".text\nop imm())\n",
            ".text\nop lane(300)\n",
            ".text\nop unknown()\n",
        ] {
            assert!(parse(source, target.clone()).is_err(), "{source}");
        }
    }

    #[test]
    fn rejects_malformed_or_detached_symbol_metadata() {
        let target = AsmTarget::from_spec(TargetSpec::x86_64());
        for source in [
            ".symbol label binding=local kind=none size=0 flags=none\n",
            ".text\n.symbol\n",
            ".text\n.symbol label binding=local kind=none size=0 flags=none\n",
            ".text\n.symbol other binding=local kind=none size=0 flags=none\nlabel:\n",
            ".text\n.symbol label binding=local kind=none size=0 flags=none\nnop\n",
            ".text\n.symbol label kind=none size=0 flags=none\n",
            ".text\n.symbol label binding=local size=0 flags=none\n",
            ".text\n.symbol label binding=local kind=none flags=none\n",
            ".text\n.symbol label binding=local kind=none size=0\n",
            ".text\n.symbol label local kind=none size=0 flags=none\n",
            ".text\n.symbol label binding=local binding=global kind=none size=0 flags=none\n",
            ".text\n.symbol label binding=local kind=none size=0 size=1 flags=none\n",
            ".text\n.symbol label binding=local kind=none kind=object size=0 flags=none\n",
            ".text\n.symbol label binding=local kind=none size=0 flags=none flags=exported\n",
            ".text\n.symbol label binding=local kind=none size=0 flags=none extra=value\n",
            ".text\n.symbol label binding=invalid kind=none size=0 flags=none\n",
            ".text\n.symbol label binding=local kind=invalid size=0 flags=none\n",
            ".text\n.symbol label binding=local kind=none size=-1 flags=none\n",
            ".text\n.symbol label binding=local kind=none size=0 flags=\n",
            ".text\n.symbol label binding=local kind=none size=0 flags=undefined|undefined\n",
            ".text\n.symbol label binding=local kind=none size=0 flags=imported|imported\n",
            ".text\n.symbol label binding=local kind=none size=0 flags=exported|exported\n",
            ".text\n.symbol label binding=local kind=none size=0 flags=common|common\n",
            ".text\n.symbol label binding=local kind=none size=0 flags=signed-absolute|signed-absolute\n",
            ".text\n.symbol label binding=local kind=none size=0 flags=internal|hidden\n",
            ".text\n.symbol label binding=local kind=none size=0 flags=hidden|internal\n",
            ".text\n.symbol label binding=local kind=none size=0 flags=internal|protected\n",
        ] {
            assert!(parse(source, target.clone()).is_err(), "{source}");
        }
    }

    #[test]
    fn helper_splitters_report_delimiter_errors() {
        assert_eq!(split_mnemonic("nop").unwrap(), ("nop", ""));
        assert_eq!(split_mnemonic("mov %a").unwrap(), ("mov", "%a"));
        assert!(split_mnemonic("").is_err());
        assert!(call_args("immediate", "imm").unwrap().is_none());
        assert!(call_args("imm(1", "imm").is_err());
        assert!(call_args("imm((1)", "imm").is_err());
        assert!(call_args("imm(1))", "imm").is_err());
        assert_eq!(super::strip_comment("mov # comment; tail"), "mov ");
        assert_eq!(super::strip_comment("mov; comment"), "mov");
        assert!(split_key_value("=1").is_err());
        assert!(split_key_value("key=").is_err());
        assert_eq!(
            split_key_value("key(inner=value)=outer").unwrap(),
            Some(("key(inner=value)", "outer"))
        );
        assert!(split_top_level("a,(b", ',').is_err());
        assert!(split_top_level("a,b)", ',').is_err());

        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let mut parser = ExprParser::new(&mut module, "");
        parser.advance_char();
        assert!(ExprParser::new(&mut module, "(1 + 2").parse().is_err());
        assert!(ExprParser::new(&mut module, "got(1").parse().is_err());
        let deeply_nested = format!("{}1", "-".repeat(300));
        assert!(
            ExprParser::new(&mut module, &deeply_nested)
                .parse()
                .is_err()
        );
        let mut bounded = ExprParser::new(&mut module, "1+2");
        bounded.work_remaining = 1;
        assert!(bounded.parse().is_err());
    }

    #[test]
    fn rejects_malformed_canonical_state_and_references() {
        let target = AsmTarget::from_spec(TargetSpec::x86_64());
        for source in [
            ".text\n.insn opcode=0 encoding=none\nlabel:\n",
            ".text\n.insn opcode=0 encoding=none\n",
            ".text\n.item id=0\n.section .data\n",
            ".text\n.item id=0\n",
            ".symtab id=0 name=78 section=99 offset=0 size=0 binding=local kind=none flags=none\n",
            ".symtab id=1 name=78 section=none offset=0 size=0 binding=local kind=none flags=none\n",
            ".symtab wrong=0 name=78 section=none offset=0 size=0 binding=local kind=none flags=none\n",
            ".symtab id=0 name=78 section=0 offset=0 size=0 binding=local kind=none flags=none\n.section name=2e74657874 kind=text align=1 flags=r-x address=relocatable\n.section name=2e64617461 kind=data align=1 flags=rw- address=relocatable\n.label symbol=0\n",
            ".text\n.label wrong=0\n",
            ".text\n.item id=0\n.item id=1\n",
            ".text\n.item id=4294967295\n.opaque bytes=00\n",
            ".text\n.item id=0\n.opaque bytes=00\n.item id=0\n.opaque bytes=00\n",
            ".text\n.item id=0\n.dataitem invalid\n",
            ".text\n.item id=0 extra\n",
            ".text\n.item id=0\n.opaque bytes=00\n.section .data\n.fixup section=1 item=0 offset=0 width=1 target=30 symbol=none kind=abs32 addend=0\n",
            ".text\n.item id=0\n.opaque bytes=00\n.fixup section=0 item=0 offset=0 width=1 target=30 symbol=99 kind=abs32 addend=0\n",
            ".text\n.item id=0\n.opaque bytes=00\n.fixup section=0 item=0 offset=0 width=1 target=30 symbol=none kind=abs32 addend=0 explicit_addend=maybe\n",
            ".text\n.item id=0\n.opaque bytes=00\n.fixup section=0 item=0 offset=0 width=1 target=30 symbol=none kind=abs32 addend=0 explicit_addend=true explicit_addend=false\n",
            ".text\n.item id=0\n.opaque bytes=00\n.fixup section=0 item=0 offset=0 width=1 target=30 symbol=none kind=abs32 addend=0 pcrel=true\n",
            ".text\n.item id=0\n.opaque bytes=00\n.fixup section=0 item=0 offset=0 width=1 target=30 symbol=none kind=other(0x1) addend=0 unknown=true\n",
            ".text\n.fixup wrong=0 item=0 offset=0 width=1 target=30 symbol=none kind=abs32 addend=0\n",
            ".section name=78 kind=invalid align=1 flags=r-- address=relocatable\n",
        ] {
            assert!(parse(source, target.clone()).is_err(), "{source}");
        }
    }

    #[test]
    fn canonical_scalar_helpers_reject_every_invalid_spelling() {
        assert!(parse_instruction_encoding("bad").is_err());
        assert!(parse_instruction_encoding("unknown:00").is_err());
        assert!(parse_instruction_encoding("canonical:0").is_err());
        assert!(parse_section_kind("debug").is_ok());
        assert!(parse_section_kind("other").is_ok());
        assert!(parse_section_kind("invalid").is_err());
        for (spelling, expected) in [
            ("relocatable", ObjectKind::Relocatable),
            ("executable", ObjectKind::Executable),
            ("shared", ObjectKind::Shared),
            ("core", ObjectKind::Core),
        ] {
            assert_eq!(parse_object_kind(spelling).unwrap(), expected);
        }
        assert!(parse_object_kind("invalid").is_err());
        assert!(parse_section_flags("---").is_ok());
        assert!(parse_section_flags("rw-t").unwrap().tls);
        for flags in ["", "q--", "rq-", "rwq", "rwx-", "rwxq", "rw-tt"] {
            assert!(parse_section_flags(flags).is_err(), "{flags}");
        }

        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        for expression in [
            "__stratum_integer(1",
            "section_offset(1 2)",
            "section_offset(1,2",
            "section_offset(symbol,2)",
            "section_offset(1,symbol)",
            "section_offset(0x100000000,0)",
            "section_offset(0,__stratum_integer(-1))",
        ] {
            assert!(ExprParser::new(&mut module, expression).parse().is_err());
        }
        assert!(parse_i128("0xzz").is_err());
        assert!(parse_i64("0x10000000000000000").is_err());
        assert!(intern_hex_name(&mut module, "ff").is_err());
        assert!(parse_hex_bytes("€a").is_err());
        assert!(parse_hex_bytes("zz").is_err());
        assert!(decode_hex_text("ff").is_err());
        for (spelling, expected) in [
            ("abs64", RelocKind::Absolute64),
            ("abs32", RelocKind::Absolute32),
            ("rel32", RelocKind::Relative32),
            ("rel64", RelocKind::Relative64),
            ("got", RelocKind::GotRelative),
            ("plt", RelocKind::PltRelative),
        ] {
            assert_eq!(parse_reloc_kind(spelling).unwrap(), expected);
        }
        assert!(
            parse(
                ".section .text\n.section .rodata\n",
                AsmTarget::from_spec(TargetSpec::x86_64())
            )
            .is_ok()
        );
        assert!(
            parse(
                ".text\nmov reg(r0, gpr, 70000)\n",
                AsmTarget::from_spec(TargetSpec::x86_64())
            )
            .is_err()
        );
    }

    #[test]
    fn parses_individual_elf_section_identities_and_rejects_duplicates() {
        let target = AsmTarget::from_spec(TargetSpec::x86_64());
        let base_section = ".section name=2e746172676574 kind=data align=1 flags=rw- address=relocatable elf_type=progbits elf_flags=----- processor_flags=0x0 entsize=0 link_order=none info_link=none group=none\n";

        let info_only = format!(
            "{base_section}.section name=2e696e666f kind=data align=1 flags=rw- address=relocatable elf_type=progbits elf_flags=----- processor_flags=0x0 entsize=0 link_order=none info_link=2e746172676574 group=none info_link_section=0\n"
        );
        let parsed_info = parse(&info_only, target.clone()).unwrap();
        assert_eq!(
            parsed_info.elf_info_link_section(AsmSectionId::from_raw(1)),
            Some(AsmSectionId::from_raw(0))
        );

        let link_only = format!(
            "{base_section}.section name=2e6c696e6b kind=data align=1 flags=rw- address=relocatable elf_type=progbits elf_flags=----- processor_flags=0x0 entsize=0 link_order=none info_link=none link=2e746172676574 info=0 group=none link_section=0\n"
        );
        let parsed_link = parse(&link_only, target.clone()).unwrap();
        assert_eq!(
            parsed_link.elf_link_section(AsmSectionId::from_raw(1)),
            Some(AsmSectionId::from_raw(0))
        );

        for duplicate in [
            format!(
                "{base_section}.section name=2e696e666f kind=data align=1 flags=rw- address=relocatable elf_type=progbits elf_flags=----- processor_flags=0x0 entsize=0 link_order=none info_link=2e746172676574 group=none info_link_section=0 info_link_section=0\n"
            ),
            format!(
                "{base_section}.section name=2e6c696e6b kind=data align=1 flags=rw- address=relocatable elf_type=progbits elf_flags=----- processor_flags=0x0 entsize=0 link_order=none info_link=none link=2e746172676574 info=0 group=none link_section=0 link_section=0\n"
            ),
            String::from(
                ".symtab id=0 name=736967 section=none offset=0 size=0 binding=local kind=none flags=none\n.section name=2e677270 kind=data align=1 flags=rw- address=relocatable elf_type=progbits elf_flags=----- processor_flags=0x0 entsize=0 link_order=none info_link=none group=736967:comdat group_symbol=0 group_symbol=0\n",
            ),
        ] {
            assert!(parse(&duplicate, target.clone()).is_err(), "{duplicate}");
        }
    }

    #[test]
    fn parses_item_metadata_for_dot_instructions_empty_dataitems_and_expression_names() {
        let target = AsmTarget::from_spec(TargetSpec::x86_64());
        let module = parse(
            ".text\n.item id=0\n.insn opcode=7 encoding=canonical:3412\n.hword imm(0x1234)\n.item id=1\n.dataitem\nop expr(__stratum_integer), expr(section_offset), expr(.L0), expr(foo$bar@baz)\n",
            target.clone(),
        )
        .unwrap();
        assert_eq!(module.item_count(), 3);
        let insns: Vec<_> = module
            .items()
            .filter_map(|(_, item)| match item {
                AsmItem::Instruction(insn) => Some(insn),
                _ => None,
            })
            .collect();
        assert_eq!(insns.len(), 2);
        assert_eq!(insns.get(1).unwrap().operands.len(), 4);

        assert!(parse(".text\nop imm(0X10)\n", target.clone()).is_err());

        let repeated = parse(".text\nsame:\nsame:\n", target).unwrap();
        assert_eq!(repeated.symbol_count(), 1);
        assert_eq!(repeated.item_count(), 2);
    }
}
