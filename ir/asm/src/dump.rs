//! Deterministic textual rendering of an [`AsmModule`].

use crate::alloc_prelude::*;
use crate::error::{Error, Result};
use crate::expr::{BinaryOp, Expr, UnaryOp};
use crate::model::{
    AddressPolicy, Align, AsmItem, AsmItemId, AsmModule, AsmSection, AsmSectionId, AsmSegment,
    AsmSymbol, AsmSymbolId, Data, DataValue, Directive, ElfSectionAttributes, ElfSectionGroup,
    ElfSectionType, FileLine, Fixup, FixupId, Instruction, InstructionEncoding, MemoryOperand,
    Operand, Register,
};
use crate::target::{AsmTarget, IsaFamily};
use core::fmt::Write as _;
use stratum_diagnostics::{FileId, Span};
use stratum_oir::{
    Architecture, Endianness, ObjectKind, PtrWidth, RelocKind, SectionFlags, SectionKind,
    SymbolBinding, SymbolFlags, SymbolKind, SymbolVisibility, TargetSpec, TlsTemplate,
};

impl AsmModule {
    /// Renders the module to a stable, line-oriented form.
    #[must_use]
    pub fn dump(&self) -> String {
        let mut out = String::new();
        self.dump_header(&mut out);
        for (id, section) in self.sections() {
            self.dump_section(id.raw(), section, &mut out);
        }
        for (index, segment) in self.segments().iter().enumerate() {
            self.dump_segment(index, segment, &mut out);
        }
        for (id, symbol) in self.symbols() {
            self.dump_symbol(id.raw(), symbol, &mut out);
        }
        let item_sections = self.item_section_map();
        for (id, item) in self.items() {
            let section = item_sections
                .get(id.index())
                .copied()
                .unwrap_or(AsmSectionId::from_raw(0));
            self.dump_item(id.raw(), section, item, &mut out);
        }
        for (id, fixup) in self.fixups() {
            self.dump_fixup(id.raw(), fixup, &mut out);
        }
        if !self.debug().is_empty() {
            out.push_str("debug unsupported\n");
        }
        out
    }

    /// Maps each item id to the section that owns it.
    ///
    /// Every item is appended to exactly one section by `add_item`, so this is a total map.
    fn item_section_map(&self) -> Vec<AsmSectionId> {
        let mut map = vec![AsmSectionId::from_raw(0); self.item_count()];
        for (section_id, section) in self.sections() {
            for item_id in &section.items {
                if let Some(slot) = map.get_mut(item_id.index()) {
                    *slot = section_id;
                }
            }
        }
        map
    }

    #[expect(
        clippy::let_underscore_must_use,
        reason = "fmt::Write for String is infallible"
    )]
    fn dump_header(&self, out: &mut String) {
        let target = self.target();
        out.push_str("asm family=");
        match target.family {
            IsaFamily::Other(raw) => {
                let _ = write!(out, "other(0x{raw:x})");
            }
            known => out.push_str(known.name()),
        }
        let _ = write!(out, " object_kind={}", object_kind_name(self.object_kind()));
        if self.has_explicit_elf_header_flags() {
            let _ = write!(out, " elf_flags=0x{:x}", self.elf_header_flags());
        }
        match self.entry() {
            Some(entry) => {
                let _ = write!(out, " entry=0x{entry:x}");
            }
            None => out.push_str(" entry=none"),
        }
        if let Some(template) = self.tls_template() {
            let _ = write!(
                out,
                " tls=0x{:x}:0x{:x}:0x{:x}:0x{:x}",
                template.address, template.file_size, template.memory_size, template.align
            );
        }
        if let Some(spec) = target.spec {
            let endian = match spec.endian {
                Endianness::Little => "little",
                Endianness::Big => "big",
            };
            let width = u16::from(spec.ptr_width.bytes()) * 8;
            out.push_str(" object_arch=");
            match spec.arch {
                Architecture::Other(raw) => {
                    let _ = write!(out, "other(0x{raw:x})");
                }
                known => out.push_str(known.name()),
            }
            let _ = write!(out, " endian={endian} ptr={width}");
        } else {
            out.push_str(" object_arch=none");
        }
        match target.mode {
            Some(mode) => {
                let mode = self.resolve(mode).unwrap_or("<bad>");
                let _ = write!(out, " mode={}", dump_name(mode));
            }
            None => out.push_str(" mode=none"),
        }
        out.push_str(" features=");
        self.dump_symbols(&target.features, out);
        out.push('\n');
    }

    #[expect(
        clippy::let_underscore_must_use,
        reason = "fmt::Write for String is infallible"
    )]
    fn dump_section(&self, index: u32, section: &AsmSection, out: &mut String) {
        let name = dump_name(self.resolve(section.name).unwrap_or("<bad>"));
        let address = match section.address {
            AddressPolicy::Relocatable => "relocatable".to_string(),
            AddressPolicy::Fixed(addr) => format!("0x{addr:x}"),
        };
        let mut flags = [
            (section.flags.read, 'r'),
            (section.flags.write, 'w'),
            (section.flags.execute, 'x'),
        ]
        .into_iter()
        .map(|(set, ch)| if set { ch } else { '-' })
        .collect::<String>();
        if section.flags.tls {
            flags.push('t');
        }
        let elf_flags = [
            (section.elf.merge, 'm'),
            (section.elf.strings, 's'),
            (section.elf.exclude, 'x'),
            (section.elf.retain, 'r'),
            (section.elf.large, 'l'),
        ]
        .into_iter()
        .map(|(set, ch)| if set { ch } else { '-' })
        .collect::<String>();
        let link_order = section.elf.link_order.map_or_else(
            || "none".to_string(),
            |symbol| self.dump_symbol_name(symbol),
        );
        let info_link = section.elf.info_link.map_or_else(
            || "none".to_string(),
            |symbol| self.dump_symbol_name(symbol),
        );
        let group = section.elf.group.as_ref().map_or_else(
            || "none".to_string(),
            |group| {
                let signature = self.dump_symbol_name(group.signature);
                let selection = if group.comdat { "comdat" } else { "regular" };
                format!("{signature}:{selection}")
            },
        );
        let _ = write!(
            out,
            "section[{index}] {name} kind={} align={} flags={flags} address={address} elf_type={} elf_flags={elf_flags} processor_flags=0x{:x} entsize={}",
            section_kind_name(section.kind),
            section.align,
            elf_section_type_name(section.elf.section_type),
            section.elf.processor_flags,
            section.elf.entsize,
        );
        if let Some(target) = self.elf_link_order_section(AsmSectionId::from_raw(index)) {
            let _ = write!(out, " link_order_section={}", target.raw());
        }
        if let Some(target) = self.elf_info_link_section(AsmSectionId::from_raw(index)) {
            let _ = write!(out, " info_link_section={}", target.raw());
        }
        if let Some(target) = self.elf_link_section(AsmSectionId::from_raw(index)) {
            let _ = write!(out, " link_section={}", target.raw());
        }
        if let Some(signature) = self.elf_group_signature_symbol(AsmSectionId::from_raw(index)) {
            let _ = write!(out, " group_symbol={}", signature.raw());
        }
        if self.elf_group_signature_owned(AsmSectionId::from_raw(index)) {
            out.push_str(" group_owned=true");
        }
        let _ = write!(out, " link_order={link_order} info_link={info_link}");
        if section.elf.link.is_some() || section.elf.info != 0 {
            let link = section.elf.link.map_or_else(
                || "none".to_string(),
                |symbol| self.dump_symbol_name(symbol),
            );
            let _ = write!(out, " link={link} info={}", section.elf.info);
        }
        let _ = writeln!(out, " group={group} items={}", section.items.len());
    }

    #[expect(
        clippy::let_underscore_must_use,
        reason = "fmt::Write for String is infallible"
    )]
    fn dump_segment(&self, index: usize, segment: &AsmSegment, out: &mut String) {
        let name = self.dump_symbol_name(segment.name);
        let flags = section_flags_text(segment.flags);
        let _ = write!(
            out,
            "segment[{index}] {name} address=0x{:x} vm_size=0x{:x} flags={flags} sections=[",
            segment.address, segment.vm_size,
        );
        for (position, section) in segment.sections.iter().enumerate() {
            if position != 0 {
                out.push(',');
            }
            let _ = write!(out, "{}", section.raw());
        }
        out.push_str("]\n");
    }

    #[expect(
        clippy::let_underscore_must_use,
        reason = "fmt::Write for String is infallible"
    )]
    fn dump_symbol(&self, index: u32, symbol: &AsmSymbol, out: &mut String) {
        let name = self.dump_symbol_name(symbol.name);
        let section = symbol
            .section
            .map_or_else(|| "none".to_string(), |id| id.raw().to_string());
        let mut flags = [
            (symbol.flags.undefined, 'u'),
            (symbol.flags.imported, 'i'),
            (symbol.flags.exported, 'e'),
            (symbol.flags.common, 'c'),
        ]
        .into_iter()
        .map(|(set, ch)| if set { ch } else { '-' })
        .collect::<String>();
        if symbol.flags.signed_absolute {
            flags.push('s');
        }
        if let Some(visibility) = symbol_visibility_flag(symbol.flags.visibility) {
            flags.push(visibility);
        }
        if let Some(elf_type) = symbol.flags.elf_type {
            let _ = write!(flags, "T{elf_type:02x}");
        }
        if symbol.flags.elf_other != 0 {
            let _ = write!(flags, "O{:02x}", symbol.flags.elf_other);
        }
        let _ = writeln!(
            out,
            "symbol[{index}] {name} section={section} offset=0x{:x} size={} kind={} binding={} flags={flags}",
            symbol.offset,
            symbol.size,
            symbol_kind_name(symbol.kind),
            binding_name(symbol.binding)
        );
    }

    #[expect(
        clippy::let_underscore_must_use,
        reason = "fmt::Write for String is infallible"
    )]
    fn dump_item(&self, index: u32, section: AsmSectionId, item: &AsmItem, out: &mut String) {
        let _ = write!(out, "item[{index}] section={} ", section.raw());
        match item {
            AsmItem::Label(symbol) => {
                let _ = writeln!(out, "label symbol={}", symbol.raw());
            }
            AsmItem::Instruction(instruction) => {
                let mnemonic = self.dump_symbol_name(instruction.mnemonic);
                let operands = instruction
                    .operands
                    .iter()
                    .map(|operand| self.operand(operand))
                    .collect::<Vec<_>>()
                    .join(", ");
                let _ = writeln!(
                    out,
                    "insn opcode={} mnemonic={mnemonic} features={} encoding={} operands=[{operands}]",
                    instruction.opcode,
                    self.symbols_inline(&instruction.features),
                    Self::encoding(instruction.encoding.as_ref())
                );
            }
            AsmItem::Data(data) => {
                let values = data
                    .values
                    .iter()
                    .map(|value| self.data_value(value))
                    .collect::<Vec<_>>()
                    .join(", ");
                let _ = writeln!(out, "data [{values}]");
            }
            AsmItem::Align(align) => {
                let fill = align
                    .fill
                    .map_or_else(|| "none".to_string(), |byte| format!("0x{byte:02x}"));
                let _ = writeln!(out, "align bytes={} fill={fill}", align.bytes);
            }
            AsmItem::Directive(directive) => {
                let name = self.dump_symbol_name(directive.name);
                let args = directive
                    .args
                    .iter()
                    .map(|expr| self.expr(expr))
                    .collect::<Vec<_>>()
                    .join(", ");
                let _ = writeln!(out, "directive {name} [{args}]");
            }
            AsmItem::FileLine(file_line) => {
                let _ = writeln!(
                    out,
                    "file_line file={} line={} column={}",
                    file_line.file, file_line.line, file_line.column
                );
            }
            AsmItem::OpaqueBytes(bytes) => {
                let _ = writeln!(out, "opaque {}", hex(bytes));
            }
        }
    }

    #[expect(
        clippy::let_underscore_must_use,
        reason = "fmt::Write for String is infallible"
    )]
    fn dump_fixup(&self, index: u32, fixup: &Fixup, out: &mut String) {
        let _ = write!(
            out,
            "fixup[{index}] section={} item={} offset=0x{:x} width={} target={} kind={} addend={}",
            fixup.section.raw(),
            fixup.item.raw(),
            fixup.offset,
            fixup.width,
            self.expr(&fixup.target),
            reloc_kind_name(fixup.kind),
            fixup.addend
        );
        if let Some(pc_relative) = self.fixup_pc_relative(FixupId::from_raw(index)) {
            let _ = write!(out, " pcrel={pc_relative}");
        }
        if let Some(explicit_addend) = self.fixup_explicit_addend(FixupId::from_raw(index)) {
            let _ = write!(out, " explicit_addend={explicit_addend}");
        }
        if let Some(symbol) = self.fixup_symbol(FixupId::from_raw(index)) {
            let _ = write!(out, " symbol={}", symbol.raw());
        }
        out.push('\n');
    }

    fn dump_symbols(&self, symbols: &[stratum_arena::Symbol], out: &mut String) {
        out.push('[');
        out.push_str(&self.symbols_inline(symbols));
        out.push(']');
    }

    fn symbols_inline(&self, symbols: &[stratum_arena::Symbol]) -> String {
        symbols
            .iter()
            .map(|symbol| self.dump_symbol_name(*symbol))
            .collect::<Vec<_>>()
            .join(",")
    }

    fn dump_symbol_name(&self, symbol: stratum_arena::Symbol) -> String {
        dump_name(self.resolve(symbol).unwrap_or("<bad>"))
    }

    fn data_value(&self, value: &DataValue) -> String {
        match value {
            DataValue::Bytes(bytes) => format!("bytes({})", hex(bytes)),
            DataValue::Integer { value, width } => {
                format!("int{}({})", width, self.expr(value))
            }
            DataValue::ZeroFill(count) => format!("zero({count})"),
        }
    }

    fn encoding(encoding: Option<&InstructionEncoding>) -> String {
        encoding.map_or_else(
            || "none".to_string(),
            |encoding| {
                let kind = if encoding.canonical {
                    "canonical"
                } else {
                    "noncanonical"
                };
                format!("{kind}:{}", hex(&encoding.bytes))
            },
        )
    }

    fn operand(&self, operand: &Operand) -> String {
        match operand {
            Operand::Register(register) => self.register(*register),
            Operand::Immediate(expr) => format!("imm({})", self.expr(expr)),
            Operand::Expression(expr) => self.expr(expr),
            Operand::Memory(memory) => self.memory(memory),
            Operand::VectorLane(lane) => format!("lane({lane})"),
            Operand::Predicate(symbol) => format!("pred({})", self.dump_symbol_name(*symbol)),
            Operand::Mask(symbol) => format!("mask({})", self.dump_symbol_name(*symbol)),
            Operand::ConditionCode(symbol) => format!("cc({})", self.dump_symbol_name(*symbol)),
            Operand::TargetSpecific { kind, fields } => {
                let kind = self.dump_symbol_name(*kind);
                let fields = fields
                    .iter()
                    .map(|field| self.operand(field))
                    .collect::<Vec<_>>()
                    .join(",");
                format!("target({kind}:[{fields}])")
            }
            Operand::Opaque(symbol) => format!("opaque({})", self.dump_symbol_name(*symbol)),
        }
    }

    fn memory(&self, memory: &MemoryOperand) -> String {
        let base = memory
            .base
            .map_or_else(|| "none".to_string(), |register| self.register(register));
        let index = memory
            .index
            .map_or_else(|| "none".to_string(), |register| self.register(register));
        let displacement = memory
            .displacement
            .as_ref()
            .map_or_else(|| "none".to_string(), |expr| self.expr(expr));
        format!(
            "mem(base={base},index={index},scale={},disp={displacement})",
            memory.scale
        )
    }

    fn register(&self, register: Register) -> String {
        let name = self.dump_symbol_name(register.name);
        let class = register
            .class
            .map_or_else(|| "none".to_string(), |class| self.dump_symbol_name(class));
        let index = register
            .index
            .map_or_else(|| "none".to_string(), |index| index.to_string());
        format!("reg({name},class={class},index={index})")
    }

    fn expr(&self, expr: &Expr) -> String {
        match expr {
            Expr::Integer(value) => value.to_string(),
            Expr::Symbol(symbol) => self.dump_symbol_name(*symbol),
            Expr::SectionOffset { section, offset } => {
                format!("section({}:0x{offset:x})", section.raw())
            }
            Expr::Unary { op, expr } => format!("({}{})", unary_name(*op), self.expr(expr)),
            Expr::Binary { op, lhs, rhs } => {
                format!(
                    "({} {} {})",
                    self.expr(lhs),
                    binary_name(*op),
                    self.expr(rhs)
                )
            }
            Expr::RelocModifier { modifier, expr } => {
                let modifier = self.dump_symbol_name(*modifier);
                format!("{modifier}({})", self.expr(expr))
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct DumpElfIdentities {
    link_order: Option<AsmSectionId>,
    info_link: Option<AsmSectionId>,
    link: Option<AsmSectionId>,
    group_signature: Option<AsmSymbolId>,
    group_owned: Option<bool>,
}

impl DumpElfIdentities {
    const fn is_empty(self) -> bool {
        self.link_order.is_none()
            && self.info_link.is_none()
            && self.link.is_none()
            && self.group_signature.is_none()
            && self.group_owned.is_none()
    }
}

#[derive(Clone, Copy, Debug)]
struct PendingDumpElfIdentities {
    section: AsmSectionId,
    identities: DumpElfIdentities,
}

/// Parses the deterministic textual form emitted by [`AsmModule::dump`].
///
/// # Errors
///
/// Returns [`Error::Malformed`] for text that is not in the dump grammar, and propagates model
/// allocation or reference errors while rebuilding the module.
pub fn parse_dump(text: &str) -> Result<AsmModule> {
    let mut lines = text.lines();
    let header = lines
        .next()
        .ok_or(Error::Malformed("missing dump header"))?;
    let mut module = parse_header(header)?;
    let mut section_ids = Vec::new();
    let mut section_item_counts = Vec::new();
    let mut pending_elf_identities = Vec::new();

    for line in lines {
        if line.starts_with("section[") {
            let (id, section, item_count, identities) = parse_section(line, &mut module)?;
            require_next_id(id, section_ids.len(), "section id")?;
            let section = module.add_section(section)?;
            section_ids.push(section);
            section_item_counts.push(item_count);
            if !identities.is_empty() {
                pending_elf_identities.push(PendingDumpElfIdentities {
                    section,
                    identities,
                });
            }
        } else if line.starts_with("segment[") {
            let (id, segment) = parse_segment(line, &mut module)?;
            require_next_id(id, module.segments().len(), "segment id")?;
            module.add_segment(segment);
        } else if line.starts_with("symbol[") {
            let (id, symbol) = parse_symbol(line, &mut module)?;
            require_next_id(id, module.symbol_count(), "symbol id")?;
            if symbol
                .section
                .is_some_and(|section| module.get_section(section).is_none())
            {
                return Err(Error::Malformed("symbol section"));
            }
            module.add_symbol(symbol)?;
        } else if line.starts_with("item[") {
            let (id, section_index, item) = parse_item(line, &mut module)?;
            require_next_id(id, module.item_count(), "item id")?;
            if matches!(&item, AsmItem::Label(symbol) if module.get_symbol(*symbol).is_none()) {
                return Err(Error::Malformed("label symbol"));
            }
            let section =
                resolve_item_section(&section_ids, &mut section_item_counts, section_index)?;
            module.add_item(section, item, parse_span())?;
        } else if line.starts_with("fixup[") {
            let (id, fixup, symbol, pc_relative, explicit_addend) = parse_fixup(line, &mut module)?;
            require_next_id(id, module.fixup_count(), "fixup id")?;
            let section = module
                .get_section(fixup.section)
                .ok_or(Error::Malformed("fixup section"))?;
            if !section.items.contains(&fixup.item) {
                return Err(Error::Malformed("fixup item ownership"));
            }
            let fixup_id = match symbol {
                Some(symbol) => module.add_fixup_for_symbol(fixup, symbol)?,
                None => module.add_fixup(fixup)?,
            };
            if let Some(pc_relative) = pc_relative {
                module.set_fixup_pc_relative(fixup_id, pc_relative)?;
            }
            if let Some(explicit_addend) = explicit_addend {
                module.set_fixup_explicit_addend(fixup_id, explicit_addend)?;
            }
        } else {
            return Err(Error::Malformed("unknown dump line"));
        }
    }

    if section_item_counts.iter().any(|count| *count != 0) {
        return Err(Error::Malformed("section item count"));
    }
    apply_dump_elf_identities(&mut module, pending_elf_identities)?;

    Ok(module)
}

fn apply_dump_elf_identities(
    module: &mut AsmModule,
    pending: Vec<PendingDumpElfIdentities>,
) -> Result<()> {
    for pending in pending {
        let elf = module
            .get_section(pending.section)
            .ok_or(Error::Malformed("ELF identity owner section"))?
            .elf;
        if let Some(target) = pending.identities.link_order {
            module.set_elf_link_order_section(pending.section, Some(target))?;
            validate_dump_section_identity(module, elf.link_order, target)?;
        }
        if let Some(target) = pending.identities.info_link {
            module.set_elf_info_link_section(pending.section, Some(target))?;
            validate_dump_section_identity(module, elf.info_link, target)?;
        }
        if let Some(target) = pending.identities.link {
            module.set_elf_link_section(pending.section, Some(target))?;
            validate_dump_section_identity(module, elf.link, target)?;
        }
        if let Some(signature) = pending.identities.group_signature {
            module.set_elf_group_signature_symbol(pending.section, Some(signature))?;
        }
        if let Some(owned) = pending.identities.group_owned {
            module.set_elf_group_signature_owned(pending.section, owned)?;
        }
    }
    Ok(())
}

fn validate_dump_section_identity(
    module: &AsmModule,
    expected: Option<stratum_arena::Symbol>,
    target: AsmSectionId,
) -> Result<()> {
    let expected = expected.ok_or(Error::Malformed(
        "ELF section identity without canonical name",
    ))?;
    let actual = module
        .get_section(target)
        .ok_or(Error::Malformed("ELF identity target section"))?
        .name;
    if expected != actual {
        return Err(Error::Malformed("ELF section identity/name mismatch"));
    }
    Ok(())
}

fn parse_header(line: &str) -> Result<AsmModule> {
    let rest = line
        .strip_prefix("asm ")
        .ok_or(Error::Malformed("dump header"))?;
    let mut family = None;
    let mut object_kind = ObjectKind::Relocatable;
    let mut elf_header_flags = None;
    let mut entry = None;
    let mut tls_template = None;
    let mut arch = None;
    let mut endian = None;
    let mut ptr_width = None;
    let mut mode = None;
    let mut features = Vec::new();

    for part in rest.split(' ') {
        if let Some(value) = part.strip_prefix("family=") {
            family = Some(parse_family(value)?);
        } else if let Some(value) = part.strip_prefix("object_kind=") {
            object_kind = parse_object_kind(value)?;
        } else if let Some(value) = part.strip_prefix("elf_flags=") {
            elf_header_flags = Some(
                parse_hex_u64(value)?
                    .try_into()
                    .map_err(|_| Error::Malformed("ELF header flags"))?,
            );
        } else if let Some(value) = part.strip_prefix("entry=") {
            if value != "none" {
                entry = Some(parse_hex_u64(value)?);
            }
        } else if let Some(value) = part.strip_prefix("tls=") {
            tls_template = Some(parse_tls_template(value)?);
        } else if let Some(value) = part.strip_prefix("object_arch=") {
            if value != "none" {
                arch = Some(parse_architecture(value)?);
            }
        } else if let Some(value) = part.strip_prefix("endian=") {
            endian = Some(parse_endian(value)?);
        } else if let Some(value) = part.strip_prefix("ptr=") {
            ptr_width = Some(parse_ptr_width(value)?);
        } else if let Some(value) = part.strip_prefix("mode=") {
            if value != "none" {
                mode = Some(value);
            }
        } else if let Some(value) = part.strip_prefix("features=") {
            features = parse_bracketed_symbols(value)?;
        } else {
            return Err(Error::Malformed("header field"));
        }
    }

    let family = family.ok_or(Error::Malformed("header family"))?;
    let mut target = if let Some(arch) = arch {
        AsmTarget::from_spec(TargetSpec::new(
            arch,
            endian.ok_or(Error::Malformed("header endian"))?,
            ptr_width.ok_or(Error::Malformed("header pointer width"))?,
        ))
    } else {
        AsmTarget::new(family)
    };
    target.family = family;
    let mut module = AsmModule::new(target);
    module.set_object_kind(object_kind);
    if let Some(elf_header_flags) = elf_header_flags {
        module.set_elf_header_flags(elf_header_flags);
    }
    if let Some(entry) = entry {
        module.set_entry(entry);
    }
    if let Some(template) = tls_template {
        module.set_tls_template(template);
    }
    if let Some(mode) = mode {
        let mode = intern_dump_name(mode, &mut module)?;
        module.target_mut().mode = Some(mode);
    }
    for feature in features {
        let feature = intern_dump_name(feature, &mut module)?;
        module.target_mut().add_feature(feature);
    }
    Ok(module)
}

type ParsedDumpSection = (u32, AsmSection, usize, DumpElfIdentities);

fn parse_section(line: &str, module: &mut AsmModule) -> Result<ParsedDumpSection> {
    let (id, rest) = parse_indexed_line(line, "section")?;
    let (name, rest) = rest
        .split_once(" kind=")
        .ok_or(Error::Malformed("section name"))?;
    let (kind, rest) = parse_field(rest, " align=")?;
    let (align, rest) = parse_field(rest, " flags=")?;
    let (flags, rest) = parse_field(rest, " address=")?;
    let (address, elf, items, identities) = if rest.contains(" elf_type=") {
        let (address, rest) = parse_field(rest, " elf_type=")?;
        let (elf_type, rest) = parse_field(rest, " elf_flags=")?;
        let (elf_flags, processor_flags, rest) = if rest.contains(" processor_flags=") {
            let (elf_flags, rest) = parse_field(rest, " processor_flags=")?;
            let (processor_flags, rest) = parse_field(rest, " entsize=")?;
            (elf_flags, processor_flags, rest)
        } else {
            // Keep accepting dumps produced before processor-specific section flags
            // were represented. New output always emits the explicit field.
            let (elf_flags, rest) = parse_field(rest, " entsize=")?;
            (elf_flags, "0", rest)
        };
        let (entsize, rest) = parse_field(rest, " ")?;
        let (identities, rest) = parse_dump_elf_identity_prefix(rest)?;
        let rest = rest
            .strip_prefix("link_order=")
            .ok_or(Error::Malformed("section link-order field"))?;
        let (link_order, rest) = parse_field(rest, " info_link=")?;
        let (info_link, section_link, info, group, items) =
            if let Some((info_link, linked)) = rest.split_once(" link=") {
                let (section_link, rest) = parse_field(linked, " info=")?;
                let (info, rest) = parse_field(rest, " group=")?;
                let (group, items) = parse_field(rest, " items=")?;
                (info_link, section_link, info, group, items)
            } else {
                let (info_link, rest) = parse_field(rest, " group=")?;
                let (group, items) = parse_field(rest, " items=")?;
                (info_link, "none", "0", group, items)
            };
        (
            address,
            Some((
                elf_type,
                elf_flags,
                processor_flags,
                entsize,
                link_order,
                info_link,
                section_link,
                info,
                group,
            )),
            items,
            identities,
        )
    } else {
        let (address, items) = parse_field(rest, " items=")?;
        (address, None, items, DumpElfIdentities::default())
    };
    let mut section = AsmSection::new(
        intern_dump_name(name, module)?,
        parse_section_kind(kind)?,
        parse_u64(align)?,
        parse_section_flags(flags)?,
    );
    section.address = parse_address(address)?;
    if let Some((
        elf_type,
        elf_flags,
        processor_flags,
        entsize,
        link_order,
        info_link,
        section_link,
        info,
        group,
    )) = elf
    {
        section.elf = parse_elf_section_attributes(
            elf_type,
            elf_flags,
            (processor_flags, entsize),
            link_order,
            info_link,
            section_link,
            info,
            group,
            module,
        )?;
    }
    Ok((id, section, parse_usize(items)?, identities))
}

fn parse_dump_elf_identity_prefix(text: &str) -> Result<(DumpElfIdentities, &str)> {
    let mut identities = DumpElfIdentities::default();
    let mut rest = text;
    while !rest.starts_with("link_order=") {
        let (field, next) = rest
            .split_once(' ')
            .ok_or(Error::Malformed("ELF section identity fields"))?;
        let (name, value) = field
            .split_once('=')
            .ok_or(Error::Malformed("ELF section identity field"))?;
        match name {
            "link_order_section" if identities.link_order.is_none() => {
                identities.link_order = Some(AsmSectionId::from_raw(parse_u32(value)?));
            }
            "info_link_section" if identities.info_link.is_none() => {
                identities.info_link = Some(AsmSectionId::from_raw(parse_u32(value)?));
            }
            "link_section" if identities.link.is_none() => {
                identities.link = Some(AsmSectionId::from_raw(parse_u32(value)?));
            }
            "group_symbol" if identities.group_signature.is_none() => {
                identities.group_signature = Some(AsmSymbolId::from_raw(parse_u32(value)?));
            }
            "group_owned" if identities.group_owned.is_none() => {
                identities.group_owned = Some(match value {
                    "true" => true,
                    "false" => false,
                    _ => return Err(Error::Malformed("ELF group ownership field")),
                });
            }
            "link_order_section" | "info_link_section" | "link_section" | "group_symbol"
            | "group_owned" => {
                return Err(Error::Malformed("duplicate ELF section identity field"));
            }
            _ => return Err(Error::Malformed("ELF section identity field")),
        }
        rest = next;
    }
    Ok((identities, rest))
}

fn parse_segment(line: &str, module: &mut AsmModule) -> Result<(u32, AsmSegment)> {
    let (id, rest) = parse_indexed_line(line, "segment")?;
    let (name, rest) = rest
        .split_once(" address=")
        .ok_or(Error::Malformed("segment name"))?;
    let (address, rest) = parse_field(rest, " vm_size=")?;
    let (vm_size, rest) = parse_field(rest, " flags=")?;
    let (flags, sections) = parse_field(rest, " sections=")?;
    let section_values = sections
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .ok_or(Error::Malformed("segment sections"))?;
    let mut section_ids = Vec::new();
    for raw in parse_symbol_csv(section_values) {
        let section = AsmSectionId::from_raw(parse_u32(raw)?);
        if module.get_section(section).is_none() || section_ids.contains(&section) {
            return Err(Error::Malformed("segment section"));
        }
        section_ids.push(section);
    }
    Ok((
        id,
        AsmSegment {
            name: intern_dump_name(name, module)?,
            address: parse_hex_u64(address)?,
            vm_size: parse_hex_u64(vm_size)?,
            flags: parse_section_flags(flags)?,
            sections: section_ids,
        },
    ))
}

fn parse_symbol(line: &str, module: &mut AsmModule) -> Result<(u32, AsmSymbol)> {
    let (id, rest) = parse_indexed_line(line, "symbol")?;
    let (name, rest) = rest
        .split_once(" section=")
        .ok_or(Error::Malformed("symbol name"))?;
    let (section, rest) = parse_field(rest, " offset=")?;
    let (offset, rest) = parse_field(rest, " size=")?;
    let (size, rest) = parse_field(rest, " kind=")?;
    let (kind, rest) = parse_field(rest, " binding=")?;
    let (binding, flags) = parse_field(rest, " flags=")?;
    Ok((
        id,
        AsmSymbol {
            name: intern_dump_name(name, module)?,
            section: parse_optional_section_id(section)?,
            offset: parse_hex_u64(offset)?,
            size: parse_u64(size)?,
            kind: parse_symbol_kind(kind)?,
            binding: parse_binding(binding)?,
            flags: parse_symbol_flags(flags)?,
        },
    ))
}

fn parse_item(line: &str, module: &mut AsmModule) -> Result<(u32, AsmSectionId, AsmItem)> {
    let (id, rest) = parse_indexed_line(line, "item")?;
    let rest = rest
        .strip_prefix("section=")
        .ok_or(Error::Malformed("item section"))?;
    let (section, rest) = parse_field(rest, " ")?;
    let section = AsmSectionId::from_raw(parse_u32(section)?);
    let item = if let Some(rest) = rest.strip_prefix("label symbol=") {
        AsmItem::Label(AsmSymbolId::from_raw(parse_u32(rest)?))
    } else if let Some(rest) = rest.strip_prefix("insn ") {
        AsmItem::Instruction(parse_instruction(rest, module)?)
    } else if let Some(rest) = rest.strip_prefix("data [") {
        AsmItem::Data(Data {
            values: parse_data_values(strip_suffix(rest, "]")?, module)?,
        })
    } else if let Some(rest) = rest.strip_prefix("align bytes=") {
        let (bytes, fill) = parse_field(rest, " fill=")?;
        AsmItem::Align(Align {
            bytes: parse_u64(bytes)?,
            fill: parse_fill(fill)?,
        })
    } else if let Some(rest) = rest.strip_prefix("directive ") {
        AsmItem::Directive(parse_directive(rest, module)?)
    } else if let Some(rest) = rest.strip_prefix("file_line file=") {
        AsmItem::FileLine(parse_file_line(rest)?)
    } else if let Some(rest) = rest.strip_prefix("opaque ") {
        AsmItem::OpaqueBytes(parse_hex_bytes(rest)?)
    } else {
        return Err(Error::Malformed("item kind"));
    };
    Ok((id, section, item))
}

fn parse_instruction(text: &str, module: &mut AsmModule) -> Result<Instruction> {
    let text = text
        .strip_prefix("opcode=")
        .ok_or(Error::Malformed("instruction opcode"))?;
    let (opcode, rest) = parse_field(text, " mnemonic=")?;
    let (mnemonic, rest) = parse_field(rest, " features=")?;
    let (features, rest) = parse_field(rest, " encoding=")?;
    let (encoding, operands) = parse_field(rest, " operands=")?;
    let operands = operands
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .ok_or(Error::Malformed("instruction operands"))?;
    let mut instruction = Instruction::new(parse_u32(opcode)?, intern_dump_name(mnemonic, module)?);
    instruction.features = intern_symbol_csv(features, module)?;
    instruction.encoding = parse_instruction_encoding(encoding)?;
    instruction.operands = parse_operands(operands, module)?;
    Ok(instruction)
}

fn parse_directive(text: &str, module: &mut AsmModule) -> Result<Directive> {
    let (name, args) = text.split_once(" [").ok_or(Error::Malformed("directive"))?;
    Ok(Directive {
        name: intern_dump_name(name, module)?,
        args: parse_expr_list(strip_suffix(args, "]")?, module)?,
    })
}

fn parse_file_line(text: &str) -> Result<FileLine> {
    let (file, rest) = parse_field(text, " line=")?;
    let (line, column) = parse_field(rest, " column=")?;
    Ok(FileLine {
        file: parse_u32(file)?,
        line: parse_u32(line)?,
        column: parse_u32(column)?,
    })
}

type ParsedFixup = (u32, Fixup, Option<AsmSymbolId>, Option<bool>, Option<bool>);

fn parse_fixup(line: &str, module: &mut AsmModule) -> Result<ParsedFixup> {
    let (id, rest) = parse_indexed_line(line, "fixup")?;
    let rest = rest
        .strip_prefix("section=")
        .ok_or(Error::Malformed("fixup section"))?;
    let (section, rest) = parse_field(rest, " item=")?;
    let (item, rest) = parse_field(rest, " offset=")?;
    let (offset, rest) = parse_field(rest, " width=")?;
    let (width, rest) = parse_field(rest, " target=")?;
    let (target, rest) = parse_field(rest, " kind=")?;
    let (kind, addend) = parse_field(rest, " addend=")?;
    let (addend, symbol) = match addend.split_once(" symbol=") {
        Some((addend, symbol)) => (addend, Some(AsmSymbolId::from_raw(parse_u32(symbol)?))),
        None => (addend, None),
    };
    let (addend, explicit_addend) = match addend.split_once(" explicit_addend=") {
        Some((addend, "true")) => (addend, Some(true)),
        Some((addend, "false")) => (addend, Some(false)),
        Some(_) => return Err(Error::Malformed("fixup explicit-addend bit")),
        None => (addend, None),
    };
    let (addend, pc_relative) = match addend.split_once(" pcrel=") {
        Some((addend, "true")) => (addend, Some(true)),
        Some((addend, "false")) => (addend, Some(false)),
        Some(_) => return Err(Error::Malformed("fixup PC-relative bit")),
        None => (addend, None),
    };
    Ok((
        id,
        Fixup {
            section: AsmSectionId::from_raw(parse_u32(section)?),
            item: AsmItemId::from_raw(parse_u32(item)?),
            offset: parse_hex_u64(offset)?,
            width: parse_u8(width)?,
            target: parse_expr(target, module)?,
            kind: parse_reloc_kind(kind)?,
            addend: parse_i64(addend)?,
        },
        symbol,
        pc_relative,
        explicit_addend,
    ))
}

fn parse_instruction_encoding(text: &str) -> Result<Option<InstructionEncoding>> {
    if text == "none" {
        return Ok(None);
    }
    let (kind, bytes) = text
        .split_once(':')
        .ok_or(Error::Malformed("instruction encoding"))?;
    let canonical = match kind {
        "canonical" => true,
        "noncanonical" => false,
        _ => return Err(Error::Malformed("instruction encoding kind")),
    };
    Ok(Some(InstructionEncoding {
        bytes: parse_hex_bytes(bytes)?,
        canonical,
    }))
}

fn parse_data_values(text: &str, module: &mut AsmModule) -> Result<Vec<DataValue>> {
    let mut values = Vec::new();
    for value in split_top_level(text, ',') {
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        values.push(parse_data_value(value, module)?);
    }
    Ok(values)
}

fn parse_data_value(text: &str, module: &mut AsmModule) -> Result<DataValue> {
    if let Some(inner) = text
        .strip_prefix("bytes(")
        .and_then(|value| value.strip_suffix(')'))
    {
        return Ok(DataValue::Bytes(parse_hex_bytes(inner)?));
    }
    if let Some(inner) = text
        .strip_prefix("zero(")
        .and_then(|value| value.strip_suffix(')'))
    {
        return Ok(DataValue::ZeroFill(parse_u64(inner)?));
    }
    let int = text
        .strip_prefix("int")
        .ok_or(Error::Malformed("data value"))?;
    let (width, expr) = int
        .split_once('(')
        .ok_or(Error::Malformed("integer data value"))?;
    Ok(DataValue::Integer {
        value: parse_expr(strip_suffix(expr, ")")?, module)?,
        width: parse_u8(width)?,
    })
}

fn parse_operands(text: &str, module: &mut AsmModule) -> Result<Vec<Operand>> {
    let mut operands = Vec::new();
    for operand in split_top_level(text, ',') {
        let operand = operand.trim();
        if operand.is_empty() {
            continue;
        }
        operands.push(parse_operand(operand, module)?);
    }
    Ok(operands)
}

fn parse_operand(text: &str, module: &mut AsmModule) -> Result<Operand> {
    if text.starts_with("reg(") {
        return Ok(Operand::Register(parse_register(text, module)?));
    }
    if let Some(inner) = text
        .strip_prefix("imm(")
        .and_then(|value| value.strip_suffix(')'))
    {
        return Ok(Operand::Immediate(parse_expr(inner, module)?));
    }
    if text.starts_with("mem(") {
        return Ok(Operand::Memory(parse_memory(text, module)?));
    }
    if let Some(inner) = text
        .strip_prefix("lane(")
        .and_then(|value| value.strip_suffix(')'))
    {
        return Ok(Operand::VectorLane(parse_u8(inner)?));
    }
    if let Some(inner) = text
        .strip_prefix("pred(")
        .and_then(|value| value.strip_suffix(')'))
    {
        return Ok(Operand::Predicate(intern_dump_name(inner, module)?));
    }
    if let Some(inner) = text
        .strip_prefix("mask(")
        .and_then(|value| value.strip_suffix(')'))
    {
        return Ok(Operand::Mask(intern_dump_name(inner, module)?));
    }
    if let Some(inner) = text
        .strip_prefix("cc(")
        .and_then(|value| value.strip_suffix(')'))
    {
        return Ok(Operand::ConditionCode(intern_dump_name(inner, module)?));
    }
    if let Some(inner) = text
        .strip_prefix("target(")
        .and_then(|value| value.strip_suffix(')'))
    {
        return parse_target_operand(inner, module);
    }
    if let Some(inner) = text
        .strip_prefix("opaque(")
        .and_then(|value| value.strip_suffix(')'))
    {
        return Ok(Operand::Opaque(intern_dump_name(inner, module)?));
    }
    Ok(Operand::Expression(parse_expr(text, module)?))
}

fn parse_target_operand(text: &str, module: &mut AsmModule) -> Result<Operand> {
    let (kind, fields) = text
        .split_once(":[")
        .ok_or(Error::Malformed("target operand"))?;
    Ok(Operand::TargetSpecific {
        kind: intern_dump_name(kind, module)?,
        fields: parse_operands(strip_suffix(fields, "]")?, module)?,
    })
}

fn parse_memory(text: &str, module: &mut AsmModule) -> Result<MemoryOperand> {
    let inner = text
        .strip_prefix("mem(")
        .and_then(|value| value.strip_suffix(')'))
        .ok_or(Error::Malformed("memory operand"))?;
    let mut memory = MemoryOperand::new();
    for field in split_top_level(inner, ',') {
        let (key, value) = field
            .split_once('=')
            .ok_or(Error::Malformed("memory field"))?;
        match key {
            "base" => memory.base = parse_optional_register(value, module)?,
            "index" => memory.index = parse_optional_register(value, module)?,
            "scale" => memory.scale = parse_u8(value)?,
            "disp" => {
                memory.displacement = if value == "none" {
                    None
                } else {
                    Some(parse_expr(value, module)?)
                };
            }
            _ => return Err(Error::Malformed("memory field name")),
        }
    }
    Ok(memory)
}

fn parse_optional_register(text: &str, module: &mut AsmModule) -> Result<Option<Register>> {
    if text == "none" {
        Ok(None)
    } else {
        Ok(Some(parse_register(text, module)?))
    }
}

fn parse_register(text: &str, module: &mut AsmModule) -> Result<Register> {
    let inner = text
        .strip_prefix("reg(")
        .and_then(|value| value.strip_suffix(')'))
        .ok_or(Error::Malformed("register"))?;
    let mut parts = split_top_level(inner, ',');
    let name = parts.next().ok_or(Error::Malformed("register name"))?;
    let class = parts.next().ok_or(Error::Malformed("register class"))?;
    let index = parts.next().ok_or(Error::Malformed("register index"))?;
    if parts.next().is_some() {
        return Err(Error::Malformed("register fields"));
    }
    let class = class
        .strip_prefix("class=")
        .ok_or(Error::Malformed("register class"))?;
    let index = index
        .strip_prefix("index=")
        .ok_or(Error::Malformed("register index"))?;
    Ok(Register {
        name: intern_dump_name(name, module)?,
        class: parse_optional_symbol(class, module)?,
        index: parse_optional_u16(index)?,
    })
}

fn parse_expr_list(text: &str, module: &mut AsmModule) -> Result<Vec<Expr>> {
    let mut exprs = Vec::new();
    for expr in split_top_level(text, ',') {
        let expr = expr.trim();
        if expr.is_empty() {
            continue;
        }
        exprs.push(parse_expr(expr, module)?);
    }
    Ok(exprs)
}

const MAX_DUMP_EXPR_DEPTH: usize = 256;
const MAX_DUMP_EXPR_WORK: usize = 1_000_000;

fn parse_expr(text: &str, module: &mut AsmModule) -> Result<Expr> {
    let mut work = MAX_DUMP_EXPR_WORK;
    parse_expr_bounded(text, module, 0, &mut work)
}

fn parse_expr_bounded(
    text: &str,
    module: &mut AsmModule,
    depth: usize,
    work: &mut usize,
) -> Result<Expr> {
    if depth > MAX_DUMP_EXPR_DEPTH {
        return Err(Error::Malformed("dump expression depth"));
    }
    *work = work
        .checked_sub(text.len().max(1))
        .ok_or(Error::Malformed("dump expression work"))?;
    if let Ok(value) = text.parse::<i128>() {
        return Ok(Expr::Integer(value));
    }
    if let Some(inner) = text
        .strip_prefix("section(")
        .and_then(|value| value.strip_suffix(')'))
    {
        let (section, offset) = inner
            .split_once(':')
            .ok_or(Error::Malformed("section expression"))?;
        return Ok(Expr::SectionOffset {
            section: AsmSectionId::from_raw(parse_u32(section)?),
            offset: parse_hex_u64(offset)?,
        });
    }
    if let Some(inner) = text
        .strip_prefix('(')
        .and_then(|value| value.strip_suffix(')'))
    {
        if let Some((lhs, op, rhs)) = split_binary_expr(inner) {
            return Ok(Expr::binary(
                parse_binary_op(op)?,
                parse_expr_bounded(lhs, module, depth + 1, work)?,
                parse_expr_bounded(rhs, module, depth + 1, work)?,
            ));
        }
        if let Some(rest) = inner.strip_prefix('-') {
            return Ok(Expr::unary(
                UnaryOp::Neg,
                parse_expr_bounded(rest, module, depth + 1, work)?,
            ));
        }
        if let Some(rest) = inner.strip_prefix('~') {
            return Ok(Expr::unary(
                UnaryOp::BitNot,
                parse_expr_bounded(rest, module, depth + 1, work)?,
            ));
        }
        if let Some(rest) = inner.strip_prefix('!') {
            return Ok(Expr::unary(
                UnaryOp::LogicalNot,
                parse_expr_bounded(rest, module, depth + 1, work)?,
            ));
        }
        return Err(Error::Malformed("parenthesized expression"));
    }
    if let Some((modifier, expr)) = text.split_once('(') {
        let expr = strip_suffix(expr, ")")?;
        return Ok(Expr::reloc_modifier(
            intern_dump_name(modifier, module)?,
            parse_expr_bounded(expr, module, depth + 1, work)?,
        ));
    }
    Ok(Expr::Symbol(intern_dump_name(text, module)?))
}

fn split_binary_expr(text: &str) -> Option<(&str, &str, &str)> {
    let (lhs, rest) = split_top_space(text)?;
    let (op, rhs) = split_top_space(rest)?;
    Some((lhs, op, rhs))
}

fn split_top_space(text: &str) -> Option<(&str, &str)> {
    let mut paren_depth = 0_u32;
    let mut bracket_depth = 0_u32;
    for (offset, ch) in text.char_indices() {
        match ch {
            '(' => paren_depth = paren_depth.saturating_add(1),
            ')' => paren_depth = paren_depth.saturating_sub(1),
            '[' => bracket_depth = bracket_depth.saturating_add(1),
            ']' => bracket_depth = bracket_depth.saturating_sub(1),
            ' ' if paren_depth == 0 && bracket_depth == 0 => {
                let (lhs, rest) = text.split_at(offset);
                return rest.strip_prefix(' ').map(|rest| (lhs, rest));
            }
            _ => {}
        }
    }
    None
}

fn split_top_level(text: &str, delimiter: char) -> SplitTopLevel<'_> {
    SplitTopLevel {
        text,
        delimiter,
        paren_depth: 0,
        bracket_depth: 0,
    }
}

struct SplitTopLevel<'a> {
    text: &'a str,
    delimiter: char,
    paren_depth: u32,
    bracket_depth: u32,
}

impl<'a> Iterator for SplitTopLevel<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        if self.text.is_empty() {
            return None;
        }
        for (offset, ch) in self.text.char_indices() {
            match ch {
                '(' => self.paren_depth = self.paren_depth.saturating_add(1),
                ')' => self.paren_depth = self.paren_depth.saturating_sub(1),
                '[' => self.bracket_depth = self.bracket_depth.saturating_add(1),
                ']' => self.bracket_depth = self.bracket_depth.saturating_sub(1),
                ch if ch == self.delimiter && self.paren_depth == 0 && self.bracket_depth == 0 => {
                    let (item, rest) = self.text.split_at(offset);
                    self.text = rest.strip_prefix(self.delimiter).unwrap_or_default();
                    if let Some(rest) = self.text.strip_prefix(' ') {
                        self.text = rest;
                    }
                    return Some(item);
                }
                _ => {}
            }
        }
        let item = self.text;
        self.text = "";
        Some(item)
    }
}

fn resolve_item_section(
    section_ids: &[AsmSectionId],
    section_item_counts: &mut [usize],
    section_index: AsmSectionId,
) -> Result<AsmSectionId> {
    let index = section_index.index();
    let section = section_ids
        .get(index)
        .copied()
        .ok_or(Error::Malformed("item section"))?;
    let count = section_item_counts
        .get_mut(index)
        .ok_or(Error::Malformed("item section"))?;
    *count = count
        .checked_sub(1)
        .ok_or(Error::Malformed("section item count"))?;
    Ok(section)
}

fn require_next_id(id: u32, next: usize, what: &'static str) -> Result<()> {
    let next = u32::try_from(next).map_err(|_| Error::ValueOutOfRange(what))?;
    if id == next {
        Ok(())
    } else {
        Err(Error::Malformed(what))
    }
}

fn parse_indexed_line<'a>(line: &'a str, kind: &str) -> Result<(u32, &'a str)> {
    let rest = line
        .strip_prefix(kind)
        .and_then(|value| value.strip_prefix('['))
        .ok_or(Error::Malformed("indexed line"))?;
    let (id, rest) = rest
        .split_once("] ")
        .ok_or(Error::Malformed("indexed line"))?;
    Ok((parse_u32(id)?, rest))
}

fn parse_field<'a>(text: &'a str, separator: &str) -> Result<(&'a str, &'a str)> {
    text.split_once(separator)
        .ok_or(Error::Malformed("dump field"))
}

fn strip_suffix<'a>(text: &'a str, suffix: &str) -> Result<&'a str> {
    text.strip_suffix(suffix)
        .ok_or(Error::Malformed("dump suffix"))
}

fn parse_span() -> Span {
    Span::point(FileId::from_raw(0), 0)
}

fn parse_bracketed_symbols(text: &str) -> Result<Vec<&str>> {
    let inner = text
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .ok_or(Error::Malformed("symbol list"))?;
    Ok(parse_symbol_csv(inner).collect())
}

fn parse_symbol_csv(text: &str) -> impl Iterator<Item = &str> {
    text.split(',').filter(|value| !value.is_empty())
}

fn intern_symbol_csv(text: &str, module: &mut AsmModule) -> Result<Vec<stratum_arena::Symbol>> {
    let mut symbols = Vec::new();
    for value in parse_symbol_csv(text) {
        symbols.push(intern_dump_name(value, module)?);
    }
    Ok(symbols)
}

fn parse_optional_symbol(
    text: &str,
    module: &mut AsmModule,
) -> Result<Option<stratum_arena::Symbol>> {
    if text == "none" {
        Ok(None)
    } else {
        Ok(Some(intern_dump_name(text, module)?))
    }
}

fn parse_family(text: &str) -> Result<IsaFamily> {
    if let Some(raw) = text
        .strip_prefix("other(")
        .and_then(|value| value.strip_suffix(')'))
    {
        return Ok(IsaFamily::Other(parse_hex_u32(raw)?));
    }
    match text {
        "x86" => Ok(IsaFamily::X86),
        "arm" => Ok(IsaFamily::Arm),
        "aarch64" => Ok(IsaFamily::Aarch64),
        "alpha" => Ok(IsaFamily::Alpha),
        "ia64" => Ok(IsaFamily::Ia64),
        "riscv" => Ok(IsaFamily::Riscv),
        "powerpc" => Ok(IsaFamily::PowerPc),
        "parisc" => Ok(IsaFamily::PaRisc),
        "mips" => Ok(IsaFamily::Mips),
        "sparc" => Ok(IsaFamily::Sparc),
        "systemz" => Ok(IsaFamily::SystemZ),
        "loongarch" => Ok(IsaFamily::LoongArch),
        "wasm" => Ok(IsaFamily::Wasm),
        "avr" => Ok(IsaFamily::Avr),
        "bpf" => Ok(IsaFamily::Bpf),
        "csky" => Ok(IsaFamily::Csky),
        "arc" => Ok(IsaFamily::Arc),
        "bfin" => Ok(IsaFamily::Bfin),
        "cr16" => Ok(IsaFamily::Cr16),
        "cris" => Ok(IsaFamily::Cris),
        "crx" => Ok(IsaFamily::Crx),
        "d10v" => Ok(IsaFamily::D10v),
        "d30v" => Ok(IsaFamily::D30v),
        "dlx" => Ok(IsaFamily::Dlx),
        "epiphany" => Ok(IsaFamily::Epiphany),
        "fr30" => Ok(IsaFamily::Fr30),
        "frv" => Ok(IsaFamily::Frv),
        "h8300" => Ok(IsaFamily::H8300),
        "ip2k" => Ok(IsaFamily::Ip2k),
        "iq2000" => Ok(IsaFamily::Iq2000),
        "kvx" => Ok(IsaFamily::Kvx),
        "hexagon" => Ok(IsaFamily::Hexagon),
        "msp430" => Ok(IsaFamily::Msp430),
        "m6800" => Ok(IsaFamily::M6800),
        "m6805" => Ok(IsaFamily::M6805),
        "m6809" => Ok(IsaFamily::M6809),
        "m68k" => Ok(IsaFamily::M68k),
        "ft32" => Ok(IsaFamily::Ft32),
        "lm32" => Ok(IsaFamily::Lm32),
        "m32c" => Ok(IsaFamily::M32c),
        "m32r" => Ok(IsaFamily::M32r),
        "m68hc11" => Ok(IsaFamily::M68hc11),
        "mcore" => Ok(IsaFamily::Mcore),
        "mep" => Ok(IsaFamily::Mep),
        "metag" => Ok(IsaFamily::Metag),
        "microblaze" => Ok(IsaFamily::Microblaze),
        "mn10200" => Ok(IsaFamily::Mn10200),
        "mn10300" => Ok(IsaFamily::Mn10300),
        "mt" => Ok(IsaFamily::Mt),
        "mmix" => Ok(IsaFamily::Mmix),
        "moxie" => Ok(IsaFamily::Moxie),
        "pj" => Ok(IsaFamily::Pj),
        "i8085" => Ok(IsaFamily::I8085),
        "mcs48" => Ok(IsaFamily::Mcs48),
        "mcs51" => Ok(IsaFamily::Mcs51),
        "mos6502" => Ok(IsaFamily::Mos6502),
        "wdc65816" => Ok(IsaFamily::Wdc65816),
        "pdp11" => Ok(IsaFamily::Pdp11),
        "z80" => Ok(IsaFamily::Z80),
        "xtensa" => Ok(IsaFamily::Xtensa),
        "superh" => Ok(IsaFamily::SuperH),
        "nds32" => Ok(IsaFamily::Nds32),
        "nios2" => Ok(IsaFamily::Nios2),
        "ns32k" => Ok(IsaFamily::Ns32k),
        "or1k" => Ok(IsaFamily::Or1k),
        "pru" => Ok(IsaFamily::Pru),
        "rl78" => Ok(IsaFamily::Rl78),
        "rx" => Ok(IsaFamily::Rx),
        "s12z" => Ok(IsaFamily::S12z),
        "score" => Ok(IsaFamily::Score),
        "spu" => Ok(IsaFamily::Spu),
        "tic30" => Ok(IsaFamily::Tic30),
        "tic4x" => Ok(IsaFamily::Tic4x),
        "tic54x" => Ok(IsaFamily::Tic54x),
        "tic6x" => Ok(IsaFamily::Tic6x),
        "tilegx" => Ok(IsaFamily::TileGx),
        "tilepro" => Ok(IsaFamily::TilePro),
        "v850" => Ok(IsaFamily::V850),
        "vax" => Ok(IsaFamily::Vax),
        "visium" => Ok(IsaFamily::Visium),
        "xgate" => Ok(IsaFamily::Xgate),
        "xstormy16" => Ok(IsaFamily::Xstormy16),
        "z8k" => Ok(IsaFamily::Z8k),
        "other" => Ok(IsaFamily::Other(0)),
        _ => Err(Error::Malformed("ISA family")),
    }
}

fn parse_architecture(text: &str) -> Result<Architecture> {
    if let Some(raw) = text
        .strip_prefix("other(")
        .and_then(|value| value.strip_suffix(')'))
    {
        return Ok(Architecture::Other(parse_hex_u32(raw)?));
    }
    Architecture::from_name(text).ok_or(Error::Malformed("object architecture"))
}

fn parse_endian(text: &str) -> Result<Endianness> {
    match text {
        "little" => Ok(Endianness::Little),
        "big" => Ok(Endianness::Big),
        _ => Err(Error::Malformed("endianness")),
    }
}

fn parse_ptr_width(text: &str) -> Result<PtrWidth> {
    match text {
        "8" => Ok(PtrWidth::W8),
        "16" => Ok(PtrWidth::W16),
        "32" => Ok(PtrWidth::W32),
        "64" => Ok(PtrWidth::W64),
        _ => Err(Error::Malformed("pointer width")),
    }
}

fn parse_object_kind(text: &str) -> Result<ObjectKind> {
    match text {
        "relocatable" => Ok(ObjectKind::Relocatable),
        "executable" => Ok(ObjectKind::Executable),
        "shared" => Ok(ObjectKind::Shared),
        "core" => Ok(ObjectKind::Core),
        _ => Err(Error::Malformed("object kind")),
    }
}

fn parse_section_kind(text: &str) -> Result<SectionKind> {
    match text {
        "text" => Ok(SectionKind::Text),
        "data" => Ok(SectionKind::Data),
        "rodata" => Ok(SectionKind::ReadOnlyData),
        "bss" => Ok(SectionKind::Bss),
        "debug" => Ok(SectionKind::Debug),
        "other" => Ok(SectionKind::Other),
        _ => Err(Error::Malformed("section kind")),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "the arguments mirror the flat, versioned canonical dump fields in source order"
)]
fn parse_elf_section_attributes(
    section_type: &str,
    flags: &str,
    processor_flags_and_entsize: (&str, &str),
    link_order: &str,
    info_link: &str,
    link: &str,
    info: &str,
    group: &str,
    module: &mut AsmModule,
) -> Result<ElfSectionAttributes> {
    let (processor_flags, entsize) = processor_flags_and_entsize;
    let mut chars = flags.chars();
    let merge = parse_flag(chars.next(), 'm')?;
    let strings = parse_flag(chars.next(), 's')?;
    let exclude = parse_flag(chars.next(), 'x')?;
    let retain = parse_flag(chars.next(), 'r')?;
    let large = parse_flag(chars.next(), 'l')?;
    if chars.next().is_some() {
        return Err(Error::Malformed("ELF section flags"));
    }
    let link_order = parse_optional_symbol(link_order, module)?;
    let info_link = parse_optional_symbol(info_link, module)?;
    let link = parse_optional_symbol(link, module)?;
    let group = if group == "none" {
        None
    } else {
        let (signature, selection) = group
            .split_once(':')
            .ok_or(Error::Malformed("ELF section group"))?;
        let comdat = match selection {
            "comdat" => true,
            "regular" => false,
            _ => return Err(Error::Malformed("ELF section group")),
        };
        Some(ElfSectionGroup {
            signature: intern_dump_name(signature, module)?,
            comdat,
        })
    };
    Ok(ElfSectionAttributes {
        section_type: parse_elf_section_type(section_type)?,
        merge,
        strings,
        link_order,
        info_link,
        link,
        info: parse_u32(info)?,
        exclude,
        retain,
        large,
        processor_flags: parse_hex_u64(processor_flags)?,
        entsize: parse_u64(entsize)?,
        group,
    })
}

fn parse_elf_section_type(text: &str) -> Result<Option<ElfSectionType>> {
    match text {
        "none" => Ok(None),
        "progbits" => Ok(Some(ElfSectionType::ProgBits)),
        "nobits" => Ok(Some(ElfSectionType::NoBits)),
        "note" => Ok(Some(ElfSectionType::Note)),
        "hash" => Ok(Some(ElfSectionType::Hash)),
        "dynamic" => Ok(Some(ElfSectionType::Dynamic)),
        "strtab" => Ok(Some(ElfSectionType::StrTab)),
        "dynsym" => Ok(Some(ElfSectionType::DynSym)),
        "gnu_hash" => Ok(Some(ElfSectionType::GnuHash)),
        "init_array" => Ok(Some(ElfSectionType::InitArray)),
        "fini_array" => Ok(Some(ElfSectionType::FiniArray)),
        "preinit_array" => Ok(Some(ElfSectionType::PreInitArray)),
        "llvm_addrsig" => Ok(Some(ElfSectionType::LlvmAddrsig)),
        "x86_64_unwind" => Ok(Some(ElfSectionType::X8664Unwind)),
        "gnu_attributes" => Ok(Some(ElfSectionType::GnuAttributes)),
        "processor_attributes" => Ok(Some(ElfSectionType::ProcessorAttributes)),
        "mips_reginfo" => Ok(Some(ElfSectionType::MipsRegInfo)),
        "mips_abiflags" => Ok(Some(ElfSectionType::MipsAbiFlags)),
        "mips_options" => Ok(Some(ElfSectionType::MipsOptions)),
        "mips_dwarf" => Ok(Some(ElfSectionType::MipsDwarf)),
        "arm_exidx" => Ok(Some(ElfSectionType::ArmExidx)),
        "ia64_unwind" => Ok(Some(ElfSectionType::Ia64Unwind)),
        "parisc_unwind" => Ok(Some(ElfSectionType::PaRiscUnwind)),
        _ => Err(Error::Malformed("ELF section type")),
    }
}

fn parse_symbol_kind(text: &str) -> Result<SymbolKind> {
    match text {
        "function" => Ok(SymbolKind::Function),
        "indirect_function" => Ok(SymbolKind::IndirectFunction),
        "object" => Ok(SymbolKind::Object),
        "common" => Ok(SymbolKind::Common),
        "file" => Ok(SymbolKind::File),
        "section" => Ok(SymbolKind::Section),
        "tls" => Ok(SymbolKind::Tls),
        "none" => Ok(SymbolKind::None),
        _ => Err(Error::Malformed("symbol kind")),
    }
}

fn parse_binding(text: &str) -> Result<SymbolBinding> {
    match text {
        "local" => Ok(SymbolBinding::Local),
        "global" => Ok(SymbolBinding::Global),
        "weak" => Ok(SymbolBinding::Weak),
        "unique" => Ok(SymbolBinding::Unique),
        _ => Err(Error::Malformed("symbol binding")),
    }
}

fn parse_reloc_kind(text: &str) -> Result<RelocKind> {
    match text {
        "abs64" => Ok(RelocKind::Absolute64),
        "abs32" => Ok(RelocKind::Absolute32),
        "rel32" => Ok(RelocKind::Relative32),
        "rel64" => Ok(RelocKind::Relative64),
        "gotrel" => Ok(RelocKind::GotRelative),
        "pltrel" => Ok(RelocKind::PltRelative),
        _ => {
            let inner = text
                .strip_prefix("other(")
                .and_then(|value| value.strip_suffix(')'))
                .ok_or(Error::Malformed("relocation kind"))?;
            Ok(RelocKind::Other(parse_hex_u32(inner)?))
        }
    }
}

fn parse_binary_op(text: &str) -> Result<BinaryOp> {
    match text {
        "+" => Ok(BinaryOp::Add),
        "-" => Ok(BinaryOp::Sub),
        "*" => Ok(BinaryOp::Mul),
        "/" => Ok(BinaryOp::Div),
        "%" => Ok(BinaryOp::Rem),
        "&" => Ok(BinaryOp::BitAnd),
        "|" => Ok(BinaryOp::BitOr),
        "^" => Ok(BinaryOp::BitXor),
        "<<" => Ok(BinaryOp::Shl),
        ">>" => Ok(BinaryOp::Shr),
        "==" => Ok(BinaryOp::Eq),
        "!=" => Ok(BinaryOp::Ne),
        "<" => Ok(BinaryOp::Lt),
        ">" => Ok(BinaryOp::Gt),
        "<=" => Ok(BinaryOp::Le),
        ">=" => Ok(BinaryOp::Ge),
        _ => Err(Error::Malformed("binary operator")),
    }
}

fn parse_section_flags(text: &str) -> Result<SectionFlags> {
    let mut chars = text.chars();
    let read = parse_flag(chars.next(), 'r')?;
    let write = parse_flag(chars.next(), 'w')?;
    let execute = parse_flag(chars.next(), 'x')?;
    let tls = match chars.next() {
        Some('t') => true,
        None => false,
        _ => return Err(Error::Malformed("section flags")),
    };
    if chars.next().is_some() {
        return Err(Error::Malformed("section flags"));
    }
    Ok(SectionFlags {
        read,
        write,
        execute,
        tls,
    })
}

fn parse_symbol_flags(text: &str) -> Result<SymbolFlags> {
    let bytes = text.as_bytes();
    let [undefined, imported, exported, common, ..] = bytes else {
        return Err(Error::Malformed("symbol flags"));
    };
    let undefined = parse_flag(char::from(*undefined).into(), 'u')?;
    let imported = parse_flag(char::from(*imported).into(), 'i')?;
    let exported = parse_flag(char::from(*exported).into(), 'e')?;
    let common = parse_flag(char::from(*common).into(), 'c')?;
    let mut rest = text.get(4..).ok_or(Error::Malformed("symbol flags"))?;
    let signed_absolute = rest.starts_with('s');
    if signed_absolute {
        rest = rest.get(1..).ok_or(Error::Malformed("symbol flags"))?;
    }
    let visibility = match rest.chars().next() {
        Some('I') => {
            rest = rest.get(1..).ok_or(Error::Malformed("symbol flags"))?;
            SymbolVisibility::Internal
        }
        Some('H') => {
            rest = rest.get(1..).ok_or(Error::Malformed("symbol flags"))?;
            SymbolVisibility::Hidden
        }
        Some('P') => {
            rest = rest.get(1..).ok_or(Error::Malformed("symbol flags"))?;
            SymbolVisibility::Protected
        }
        _ => SymbolVisibility::Default,
    };
    let (elf_type, remaining) = parse_optional_symbol_byte(rest, 'T')?;
    let (elf_other, remaining) = parse_optional_symbol_byte(remaining, 'O')?;
    if !remaining.is_empty() {
        return Err(Error::Malformed("symbol flags"));
    }
    Ok(SymbolFlags {
        undefined,
        imported,
        exported,
        common,
        signed_absolute,
        elf_type,
        elf_other: elf_other.unwrap_or(0),
        visibility,
    })
}

fn parse_optional_symbol_byte(text: &str, marker: char) -> Result<(Option<u8>, &str)> {
    if !text.starts_with(marker) {
        return Ok((None, text));
    }
    let value = text.get(1..3).ok_or(Error::Malformed("symbol flags"))?;
    let value = u8::from_str_radix(value, 16).map_err(|_| Error::Malformed("symbol flags"))?;
    let rest = text.get(3..).ok_or(Error::Malformed("symbol flags"))?;
    Ok((Some(value), rest))
}

const fn symbol_visibility_flag(visibility: SymbolVisibility) -> Option<char> {
    match visibility {
        SymbolVisibility::Default => None,
        SymbolVisibility::Internal => Some('I'),
        SymbolVisibility::Hidden => Some('H'),
        SymbolVisibility::Protected => Some('P'),
    }
}

fn parse_flag(ch: Option<char>, set: char) -> Result<bool> {
    match ch {
        Some('-') => Ok(false),
        Some(ch) if ch == set => Ok(true),
        _ => Err(Error::Malformed("flag")),
    }
}

fn parse_address(text: &str) -> Result<AddressPolicy> {
    if text == "relocatable" {
        Ok(AddressPolicy::Relocatable)
    } else {
        Ok(AddressPolicy::Fixed(parse_hex_u64(text)?))
    }
}

fn parse_fill(text: &str) -> Result<Option<u8>> {
    if text == "none" {
        Ok(None)
    } else {
        Ok(Some(parse_hex_u8(text)?))
    }
}

fn parse_optional_section_id(text: &str) -> Result<Option<AsmSectionId>> {
    if text == "none" {
        Ok(None)
    } else {
        Ok(Some(AsmSectionId::from_raw(parse_u32(text)?)))
    }
}

fn parse_optional_u16(text: &str) -> Result<Option<u16>> {
    if text == "none" {
        Ok(None)
    } else {
        Ok(Some(parse_u16(text)?))
    }
}

fn parse_u8(text: &str) -> Result<u8> {
    text.parse()
        .map_err(|_| Error::Malformed("unsigned 8-bit integer"))
}

fn parse_u16(text: &str) -> Result<u16> {
    text.parse()
        .map_err(|_| Error::Malformed("unsigned 16-bit integer"))
}

fn parse_u32(text: &str) -> Result<u32> {
    text.parse()
        .map_err(|_| Error::Malformed("unsigned 32-bit integer"))
}

fn parse_u64(text: &str) -> Result<u64> {
    text.parse()
        .map_err(|_| Error::Malformed("unsigned 64-bit integer"))
}

fn parse_usize(text: &str) -> Result<usize> {
    text.parse()
        .map_err(|_| Error::Malformed("unsigned size integer"))
}

fn parse_i64(text: &str) -> Result<i64> {
    text.parse()
        .map_err(|_| Error::Malformed("signed 64-bit integer"))
}

fn parse_hex_u8(text: &str) -> Result<u8> {
    u8::try_from(parse_hex_u64(text)?).map_err(|_| Error::ValueOutOfRange("hex byte"))
}

fn parse_hex_u32(text: &str) -> Result<u32> {
    u32::try_from(parse_hex_u64(text)?).map_err(|_| Error::ValueOutOfRange("hex u32"))
}

fn parse_hex_u64(text: &str) -> Result<u64> {
    let text = text.strip_prefix("0x").unwrap_or(text);
    u64::from_str_radix(text, 16).map_err(|_| Error::Malformed("hex integer"))
}

fn parse_tls_template(text: &str) -> Result<TlsTemplate> {
    let mut fields = text.split(':');
    let address = parse_hex_u64(fields.next().ok_or(Error::Malformed("TLS template"))?)?;
    let file_size = parse_hex_u64(fields.next().ok_or(Error::Malformed("TLS template"))?)?;
    let memory_size = parse_hex_u64(fields.next().ok_or(Error::Malformed("TLS template"))?)?;
    let align = parse_hex_u64(fields.next().ok_or(Error::Malformed("TLS template"))?)?;
    if fields.next().is_some() {
        return Err(Error::Malformed("TLS template"));
    }
    Ok(TlsTemplate {
        address,
        file_size,
        memory_size,
        align,
    })
}

fn parse_hex_bytes(text: &str) -> Result<Vec<u8>> {
    let mut chars = text.chars();
    let mut bytes = Vec::new();
    while let Some(high) = chars.next() {
        let low = chars.next().ok_or(Error::Malformed("hex bytes"))?;
        let high = high.to_digit(16).ok_or(Error::Malformed("hex bytes"))?;
        let low = low.to_digit(16).ok_or(Error::Malformed("hex bytes"))?;
        let byte = high
            .checked_mul(16)
            .and_then(|value| value.checked_add(low))
            .ok_or(Error::ValueOutOfRange("hex byte"))?;
        bytes.push(
            u8::try_from(byte)
                .ok()
                .ok_or(Error::ValueOutOfRange("hex byte"))?,
        );
    }
    Ok(bytes)
}

fn dump_name(name: &str) -> String {
    if is_plain_dump_name(name) {
        name.to_string()
    } else {
        format!("~h{}", hex(name.as_bytes()))
    }
}

fn is_plain_dump_name(name: &str) -> bool {
    !name.is_empty()
        && name != "none"
        && name.parse::<i128>().is_err()
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'_' | b'.' | b'$' | b'@' | b'%' | b'?' | b'+' | b'-' | b'/'
                )
        })
}

fn intern_dump_name(text: &str, module: &mut AsmModule) -> Result<stratum_arena::Symbol> {
    if let Some(encoded) = text.strip_prefix("~h") {
        let bytes = parse_hex_bytes(encoded)?;
        let name = String::from_utf8(bytes).map_err(|_| Error::Malformed("dump name UTF-8"))?;
        module.intern(&name)
    } else {
        module.intern(text)
    }
}

fn section_kind_name(kind: SectionKind) -> &'static str {
    match kind {
        SectionKind::Text => "text",
        SectionKind::Data => "data",
        SectionKind::ReadOnlyData => "rodata",
        SectionKind::Bss => "bss",
        SectionKind::Debug => "debug",
        SectionKind::Other => "other",
    }
}

fn section_flags_text(flags: SectionFlags) -> String {
    let mut text = String::from(if flags.read { "r" } else { "-" });
    text.push(if flags.write { 'w' } else { '-' });
    text.push(if flags.execute { 'x' } else { '-' });
    if flags.tls {
        text.push('t');
    }
    text
}

const fn elf_section_type_name(section_type: Option<ElfSectionType>) -> &'static str {
    match section_type {
        None => "none",
        Some(ElfSectionType::ProgBits) => "progbits",
        Some(ElfSectionType::NoBits) => "nobits",
        Some(ElfSectionType::Note) => "note",
        Some(ElfSectionType::Hash) => "hash",
        Some(ElfSectionType::Dynamic) => "dynamic",
        Some(ElfSectionType::StrTab) => "strtab",
        Some(ElfSectionType::DynSym) => "dynsym",
        Some(ElfSectionType::GnuHash) => "gnu_hash",
        Some(ElfSectionType::InitArray) => "init_array",
        Some(ElfSectionType::FiniArray) => "fini_array",
        Some(ElfSectionType::PreInitArray) => "preinit_array",
        Some(ElfSectionType::LlvmAddrsig) => "llvm_addrsig",
        Some(ElfSectionType::X8664Unwind) => "x86_64_unwind",
        Some(ElfSectionType::GnuAttributes) => "gnu_attributes",
        Some(ElfSectionType::ProcessorAttributes) => "processor_attributes",
        Some(ElfSectionType::MipsRegInfo) => "mips_reginfo",
        Some(ElfSectionType::MipsAbiFlags) => "mips_abiflags",
        Some(ElfSectionType::MipsOptions) => "mips_options",
        Some(ElfSectionType::MipsDwarf) => "mips_dwarf",
        Some(ElfSectionType::ArmExidx) => "arm_exidx",
        Some(ElfSectionType::Ia64Unwind) => "ia64_unwind",
        Some(ElfSectionType::PaRiscUnwind) => "parisc_unwind",
    }
}

const fn object_kind_name(kind: ObjectKind) -> &'static str {
    match kind {
        ObjectKind::Relocatable => "relocatable",
        ObjectKind::Executable => "executable",
        ObjectKind::Shared => "shared",
        ObjectKind::Core => "core",
    }
}

fn symbol_kind_name(kind: SymbolKind) -> &'static str {
    match kind {
        SymbolKind::Function => "function",
        SymbolKind::IndirectFunction => "indirect_function",
        SymbolKind::Object => "object",
        SymbolKind::Common => "common",
        SymbolKind::File => "file",
        SymbolKind::Section => "section",
        SymbolKind::Tls => "tls",
        SymbolKind::None => "none",
    }
}

fn binding_name(binding: SymbolBinding) -> &'static str {
    match binding {
        SymbolBinding::Local => "local",
        SymbolBinding::Global => "global",
        SymbolBinding::Weak => "weak",
        SymbolBinding::Unique => "unique",
    }
}

fn reloc_kind_name(kind: RelocKind) -> String {
    match kind {
        RelocKind::Absolute64 => "abs64".to_string(),
        RelocKind::Absolute32 => "abs32".to_string(),
        RelocKind::Relative32 => "rel32".to_string(),
        RelocKind::Relative64 => "rel64".to_string(),
        RelocKind::GotRelative => "gotrel".to_string(),
        RelocKind::PltRelative => "pltrel".to_string(),
        RelocKind::Other(id) => format!("other(0x{id:x})"),
    }
}

fn unary_name(op: UnaryOp) -> &'static str {
    match op {
        UnaryOp::Neg => "-",
        UnaryOp::BitNot => "~",
        UnaryOp::LogicalNot => "!",
    }
}

fn binary_name(op: BinaryOp) -> &'static str {
    match op {
        BinaryOp::Add => "+",
        BinaryOp::Sub => "-",
        BinaryOp::Mul => "*",
        BinaryOp::Div => "/",
        BinaryOp::Rem => "%",
        BinaryOp::BitAnd => "&",
        BinaryOp::BitOr => "|",
        BinaryOp::BitXor => "^",
        BinaryOp::Shl => "<<",
        BinaryOp::Shr => ">>",
        BinaryOp::Eq => "==",
        BinaryOp::Ne => "!=",
        BinaryOp::Lt => "<",
        BinaryOp::Gt => ">",
        BinaryOp::Le => "<=",
        BinaryOp::Ge => ">=",
    }
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "fmt::Write for String is infallible"
)]
fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{
        DumpElfIdentities, MAX_DUMP_EXPR_DEPTH, MAX_DUMP_EXPR_WORK, PendingDumpElfIdentities,
        apply_dump_elf_identities, binding_name, dump_name, elf_section_type_name,
        intern_dump_name, parse_binding, parse_elf_section_attributes, parse_elf_section_type,
        parse_symbol_kind, symbol_kind_name,
    };
    use crate::alloc_prelude::{String, Vec, format, vec};
    use crate::{
        AddressPolicy, Align, AsmItem, AsmItemId, AsmModule, AsmSection, AsmSegment, AsmSymbol,
        Data, DataValue, Directive, ElfSectionAttributes, ElfSectionGroup, ElfSectionType, Expr,
        FileLine, Fixup, Instruction, InstructionEncoding, MemoryOperand, Operand, Register,
        parse_dump,
    };
    use stratum_diagnostics::{SourceMap, Span};
    use stratum_oir::{
        Architecture, Endianness, ExternalDebugFile, ObjectKind, PtrWidth, RelocKind, SectionFlags,
        SectionKind, SymbolBinding, SymbolFlags, SymbolKind, SymbolVisibility, TargetSpec,
    };

    fn span() -> Span {
        let mut map = SourceMap::new();
        let file = map.add_root("t.s", "nop").unwrap();
        Span::new(file, 0, 3)
    }

    #[test]
    fn dump_name_encoding_round_trips_reserved_and_structural_text() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        assert_eq!(dump_name("ordinary.name"), "ordinary.name");
        for name in [
            "",
            "none",
            "123",
            "x kind=y",
            "x,y",
            "x(y)",
            "x\nitem[9] injected",
            "~h6162",
            "non-ASCII-é",
        ] {
            let encoded = dump_name(name);
            let symbol = intern_dump_name(&encoded, &mut module).unwrap();
            assert_eq!(module.resolve(symbol).unwrap(), name);
        }
        assert!(intern_dump_name("~h0", &mut module).is_err());
        assert!(intern_dump_name("~hff", &mut module).is_err());
    }

    #[test]
    fn dump_escapes_names_in_every_structured_context() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let hostile_text = "x kind=y,[]():=\nitem[99] injected";
        let hostile = module.intern(hostile_text).unwrap();
        module.target_mut().mode = Some(hostile);
        module.target_mut().add_feature(hostile);

        let mut section = AsmSection::new(hostile, SectionKind::Text, 1, SectionFlags::code());
        section.elf.link_order = Some(hostile);
        section.elf.info_link = Some(hostile);
        section.elf.link = Some(hostile);
        section.elf.group = Some(ElfSectionGroup {
            signature: hostile,
            comdat: true,
        });
        let section = module.add_section(section).unwrap();
        module.add_segment(AsmSegment {
            name: hostile,
            address: 0,
            vm_size: 0,
            flags: SectionFlags::code(),
            sections: vec![section],
        });
        module
            .add_symbol(AsmSymbol {
                name: hostile,
                section: Some(section),
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();

        let register = Register {
            name: hostile,
            class: Some(hostile),
            index: Some(0),
        };
        let mut instruction = Instruction::new(7, hostile);
        instruction.features.push(hostile);
        instruction.operands = vec![
            Operand::Register(register),
            Operand::Immediate(Expr::Symbol(hostile)),
            Operand::Predicate(hostile),
            Operand::Mask(hostile),
            Operand::ConditionCode(hostile),
            Operand::TargetSpecific {
                kind: hostile,
                fields: vec![Operand::Opaque(hostile)],
            },
            Operand::Expression(Expr::reloc_modifier(hostile, Expr::Symbol(hostile))),
        ];
        module
            .add_item(section, AsmItem::Instruction(instruction), span())
            .unwrap();
        module
            .add_item(
                section,
                AsmItem::Directive(Directive {
                    name: hostile,
                    args: vec![Expr::Symbol(hostile)],
                }),
                span(),
            )
            .unwrap();

        let dump = module.dump();
        assert!(!dump.contains(hostile_text));
        assert_eq!(parse_dump(&dump).unwrap().dump(), dump);
    }

    #[test]
    fn parse_dump_bounds_nested_expression_depth_and_work() {
        let mut nested = String::from("1");
        for _ in 0..=MAX_DUMP_EXPR_DEPTH {
            nested = format!("(-{nested})");
        }
        let nested_dump = format!(
            "asm family=x86 object_arch=none mode=none features=[]\n\
             section[0] .text kind=text align=1 flags=r-x address=relocatable items=1\n\
             item[0] section=0 directive set [{nested}]\n"
        );
        assert!(parse_dump(&nested_dump).is_err());

        let expensive = "a".repeat(MAX_DUMP_EXPR_WORK + 1);
        let expensive_dump = format!(
            "asm family=x86 object_arch=none mode=none features=[]\n\
             section[0] .text kind=text align=1 flags=r-x address=relocatable items=1\n\
             item[0] section=0 directive set [{expensive}]\n"
        );
        assert!(parse_dump(&expensive_dump).is_err());
    }

    #[test]
    fn dump_marks_unrepresentable_debug_metadata_so_parse_rejects_it() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        module.debug_mut().add_external_file(ExternalDebugFile::pdb(
            "debug.pdb".into(),
            [1; 16],
            1,
        ));
        let dump = module.dump();
        assert!(dump.contains("debug unsupported"));
        assert!(parse_dump(&dump).is_err());
    }

    #[test]
    fn dump_is_stable_and_line_oriented() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let mode = module.intern("x86_64").unwrap();
        let sse2 = module.intern("sse2").unwrap();
        module.target_mut().mode = Some(mode);
        module.target_mut().add_feature(sse2);

        let text_name = module.intern(".text").unwrap();
        let section = module
            .add_section(AsmSection::new(
                text_name,
                SectionKind::Text,
                16,
                SectionFlags::code(),
            ))
            .unwrap();
        let start_name = module.intern("_start").unwrap();
        let symbol = module
            .add_symbol(AsmSymbol {
                name: start_name,
                section: Some(section),
                offset: 0,
                size: 1,
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::exported(),
            })
            .unwrap();
        module
            .add_item(section, AsmItem::Label(symbol), span())
            .unwrap();

        let nop = module.intern("nop").unwrap();
        let rax = module.intern("rax").unwrap();
        let gpr64 = module.intern("gpr64").unwrap();
        let mut instruction = Instruction::new(0, nop);
        instruction.features.push(sse2);
        instruction.operands.push(Operand::Register(Register {
            name: rax,
            class: Some(gpr64),
            index: Some(0),
        }));
        let item = module
            .add_item(section, AsmItem::Instruction(instruction), span())
            .unwrap();
        module
            .add_item(
                section,
                AsmItem::Align(Align {
                    bytes: 16,
                    fill: Some(0x90),
                }),
                span(),
            )
            .unwrap();
        module
            .add_item(
                section,
                AsmItem::Data(Data::bytes(vec![0xde, 0xad])),
                span(),
            )
            .unwrap();
        module
            .add_fixup(Fixup {
                section,
                item,
                offset: 0,
                width: 4,
                target: Expr::Symbol(start_name),
                kind: RelocKind::Relative32,
                addend: -4,
            })
            .unwrap();

        let dump = module.dump();
        assert!(dump.contains(
            "asm family=x86 object_kind=relocatable entry=none object_arch=x86_64 endian=little ptr=64 mode=x86_64 features=[sse2]\n"
        ));
        assert!(dump.contains(
            "section[0] .text kind=text align=16 flags=r-x address=relocatable elf_type=none elf_flags=----- processor_flags=0x0 entsize=0 link_order=none info_link=none group=none items=4\n"
        ));
        assert!(dump.contains(
            "symbol[0] _start section=0 offset=0x0 size=1 kind=function binding=global flags=--e-\n"
        ));
        assert!(dump.contains("item[0] section=0 label symbol=0\n"));
        assert!(dump.contains("item[1] section=0 insn opcode=0 mnemonic=nop features=sse2 encoding=none operands=[reg(rax,class=gpr64,index=0)]\n"));
        assert!(dump.contains("item[3] section=0 data [bytes(dead)]\n"));
        assert!(dump.contains(
            "fixup[0] section=0 item=1 offset=0x0 width=4 target=_start kind=rel32 addend=-4\n"
        ));
    }

    #[test]
    fn dump_round_trips_segments_and_elf_header_flags() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        module.set_elf_header_flags(0x1234);
        let first_name = module.intern(".first").unwrap();
        let first = module
            .add_section(AsmSection::new(
                first_name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let second_name = module.intern(".second").unwrap();
        let second = module
            .add_section(AsmSection::new(
                second_name,
                SectionKind::Bss,
                8,
                SectionFlags::data().with_tls(),
            ))
            .unwrap();
        let segment_name = module.intern("load").unwrap();
        module.add_segment(AsmSegment {
            name: segment_name,
            address: 0x1000,
            vm_size: 0x80,
            flags: SectionFlags::code().with_tls(),
            sections: vec![first, second],
        });

        let dump = module.dump();
        assert!(dump.contains("elf_flags=0x1234"));
        assert!(
            dump.contains("segment[0] load address=0x1000 vm_size=0x80 flags=r-xt sections=[0,1]")
        );
        assert_eq!(parse_dump(&dump).unwrap().dump(), dump);
    }

    #[test]
    fn dump_ignores_section_items_outside_the_item_arena() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let text_name = module.intern(".text").unwrap();
        let mut section = AsmSection::new(text_name, SectionKind::Text, 1, SectionFlags::code());
        section.items.push(AsmItemId::from_raw(99));

        module.add_section(section).unwrap();

        let dump = module.dump();
        assert!(dump.contains("section[0] .text"));
        assert!(!dump.contains("item[99]"));
    }

    #[test]
    fn dump_is_idempotent_through_reader() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let feature = module.intern("sse2").unwrap();
        module.target_mut().add_feature(feature);
        let text_name = module.intern(".text").unwrap();
        let section = module
            .add_section(AsmSection::new(
                text_name,
                SectionKind::Text,
                16,
                SectionFlags::code(),
            ))
            .unwrap();
        let start_name = module.intern("_start").unwrap();
        let symbol = module
            .add_symbol(AsmSymbol {
                name: start_name,
                section: Some(section),
                offset: 0,
                size: 4,
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::exported(),
            })
            .unwrap();
        module
            .add_item(section, AsmItem::Label(symbol), span())
            .unwrap();
        let mut instruction = Instruction::new(1, module.intern("mov").unwrap());
        instruction.features.push(feature);
        instruction.encoding = Some(InstructionEncoding {
            bytes: vec![0xaa],
            canonical: true,
        });
        instruction.operands.push(Operand::Immediate(Expr::binary(
            crate::BinaryOp::Add,
            Expr::Integer(2),
            Expr::Integer(3),
        )));
        let item = module
            .add_item(section, AsmItem::Instruction(instruction), span())
            .unwrap();
        module
            .add_item(
                section,
                AsmItem::Data(Data {
                    values: vec![DataValue::Integer {
                        value: Expr::Symbol(start_name),
                        width: 4,
                    }],
                }),
                span(),
            )
            .unwrap();
        let fixup = module
            .add_fixup(Fixup {
                section,
                item,
                offset: 0,
                width: 4,
                target: Expr::Symbol(start_name),
                kind: RelocKind::Other(7),
                addend: -4,
            })
            .unwrap();
        module.set_fixup_pc_relative(fixup, true).unwrap();
        module.set_fixup_explicit_addend(fixup, false).unwrap();

        let dump = module.dump();
        assert!(dump.contains("pcrel=true explicit_addend=false"));
        let parsed = parse_dump(&dump).unwrap();
        assert_eq!(parsed.dump(), dump);
    }

    #[test]
    fn dump_round_trips_elf_section_metadata() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let signature = module.intern("group_signature").unwrap();
        let link_order = module.intern("linked_target").unwrap();
        let mut section = AsmSection::new(
            module.intern(".metadata").unwrap(),
            SectionKind::Other,
            8,
            SectionFlags::read_only(),
        );
        section.elf = ElfSectionAttributes {
            section_type: Some(ElfSectionType::InitArray),
            merge: true,
            strings: true,
            link_order: Some(link_order),
            info_link: None,
            link: None,
            info: 0,
            exclude: true,
            retain: true,
            large: true,
            processor_flags: 0x2000_0000,
            entsize: 8,
            group: Some(ElfSectionGroup {
                signature,
                comdat: true,
            }),
        };
        module.add_section(section).unwrap();

        let dump = module.dump();
        assert!(dump.contains(
            "elf_type=init_array elf_flags=msxrl processor_flags=0x20000000 entsize=8 link_order=linked_target info_link=none group=group_signature:comdat"
        ));
        let parsed = parse_dump(&dump).unwrap();
        assert_eq!(parsed.dump(), dump);
        let (_, parsed_section) = parsed.sections().next().unwrap();
        assert_eq!(
            parsed_section.elf.section_type,
            Some(ElfSectionType::InitArray)
        );
        assert_eq!(parsed_section.elf.entsize, 8);
        assert_eq!(parsed_section.elf.processor_flags, 0x2000_0000);
        assert!(
            parsed_section
                .elf
                .group
                .as_ref()
                .is_some_and(|group| group.comdat)
        );
    }

    #[test]
    fn dump_round_trips_exact_elf_identities_with_duplicate_names() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let duplicate_name = module.intern(".duplicate").unwrap();
        let signature_name = module.intern("same-signature").unwrap();
        let mut owner = AsmSection::new(
            module.intern(".owner").unwrap(),
            SectionKind::Other,
            1,
            SectionFlags::read_only(),
        );
        owner.elf.link_order = Some(duplicate_name);
        owner.elf.info_link = Some(duplicate_name);
        owner.elf.link = Some(duplicate_name);
        owner.elf.group = Some(ElfSectionGroup {
            signature: signature_name,
            comdat: false,
        });
        let owner = module.add_section(owner).unwrap();
        for _ in 0..2 {
            module
                .add_section(AsmSection::new(
                    duplicate_name,
                    SectionKind::Data,
                    1,
                    SectionFlags::data(),
                ))
                .unwrap();
        }
        let exact_target = module.sections().last().unwrap().0;
        let mut signatures = Vec::new();
        for name in [
            signature_name,
            signature_name,
            module.intern("other").unwrap(),
        ] {
            signatures.push(
                module
                    .add_symbol(AsmSymbol {
                        name,
                        section: None,
                        offset: 0,
                        size: 0,
                        kind: SymbolKind::None,
                        binding: SymbolBinding::Local,
                        flags: SymbolFlags::none(),
                    })
                    .unwrap(),
            );
        }
        let exact_signature = *signatures.get(1).unwrap();
        module
            .set_elf_link_order_section(owner, Some(exact_target))
            .unwrap();
        module
            .set_elf_info_link_section(owner, Some(exact_target))
            .unwrap();
        module
            .set_elf_link_section(owner, Some(exact_target))
            .unwrap();
        module
            .set_elf_group_signature_symbol(owner, Some(exact_signature))
            .unwrap();
        module.set_elf_group_signature_owned(owner, true).unwrap();

        let dump = module.dump();
        assert!(dump.contains(
            "entsize=0 link_order_section=2 info_link_section=2 link_section=2 group_symbol=1 group_owned=true link_order=.duplicate"
        ));
        let parsed = parse_dump(&dump).unwrap();
        assert_eq!(parsed.dump(), dump);
        assert_eq!(parsed.elf_link_order_section(owner), Some(exact_target));
        assert_eq!(parsed.elf_info_link_section(owner), Some(exact_target));
        assert_eq!(parsed.elf_link_section(owner), Some(exact_target));
        assert_eq!(
            parsed.elf_group_signature_symbol(owner),
            Some(exact_signature)
        );
        assert!(parsed.elf_group_signature_owned(owner));

        for malformed in [
            dump.replace("link_order_section=2", "link_order_section=99"),
            dump.replace("link_order_section=2", "link_order_section=0"),
            dump.replace("info_link_section=2", "info_link_section=0"),
            dump.replace("link_section=2", "link_section=0"),
            dump.replace("group_symbol=1", "group_symbol=99"),
            dump.replace("group_symbol=1", "group_symbol=2"),
            dump.replacen(" group_symbol=1", "", 1),
            dump.replace("group_owned=true", "group_owned=invalid"),
            dump.replace("group_owned=true", "group_owned=true group_owned=true"),
            dump.replace(
                "link_order_section=2",
                "link_order_section=2 link_order_section=2",
            ),
            dump.replace("link_order_section=2", "unknown_section=2"),
        ] {
            assert!(parse_dump(&malformed).is_err(), "{malformed}");
        }
    }

    #[test]
    fn applies_partial_exact_elf_identities() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let target_name = module.intern(".target").unwrap();
        let signature_name = module.intern("signature").unwrap();

        let mut group_owner = AsmSection::new(
            module.intern(".group-owner").unwrap(),
            SectionKind::Other,
            1,
            SectionFlags::read_only(),
        );
        group_owner.elf.group = Some(ElfSectionGroup {
            signature: signature_name,
            comdat: false,
        });
        let group_owner = module.add_section(group_owner).unwrap();

        let mut link_order_owner = AsmSection::new(
            module.intern(".link-order-owner").unwrap(),
            SectionKind::Other,
            1,
            SectionFlags::read_only(),
        );
        link_order_owner.elf.link_order = Some(target_name);
        let link_order_owner = module.add_section(link_order_owner).unwrap();
        let target = module
            .add_section(AsmSection::new(
                target_name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let signature = module
            .add_symbol(AsmSymbol {
                name: signature_name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();

        apply_dump_elf_identities(
            &mut module,
            vec![
                PendingDumpElfIdentities {
                    section: group_owner,
                    identities: DumpElfIdentities {
                        group_signature: Some(signature),
                        group_owned: Some(true),
                        ..DumpElfIdentities::default()
                    },
                },
                PendingDumpElfIdentities {
                    section: link_order_owner,
                    identities: DumpElfIdentities {
                        link_order: Some(target),
                        ..DumpElfIdentities::default()
                    },
                },
            ],
        )
        .unwrap();

        assert_eq!(
            module.elf_group_signature_symbol(group_owner),
            Some(signature)
        );
        assert!(module.elf_group_signature_owned(group_owner));
        assert_eq!(
            module.elf_link_order_section(link_order_owner),
            Some(target)
        );
    }

    #[test]
    fn dump_round_trips_items_interleaved_across_sections() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let text_name = module.intern(".text").unwrap();
        let text = module
            .add_section(AsmSection::new(
                text_name,
                SectionKind::Text,
                16,
                SectionFlags::code(),
            ))
            .unwrap();
        let data_name = module.intern(".data").unwrap();
        let data = module
            .add_section(AsmSection::new(
                data_name,
                SectionKind::Data,
                8,
                SectionFlags::data(),
            ))
            .unwrap();

        // Append items in an order that interleaves the two sections, so reconstruction cannot
        // rely on items being grouped contiguously by section in arena order.
        module
            .add_item(text, AsmItem::Data(Data::bytes(vec![0x01])), span())
            .unwrap();
        module
            .add_item(data, AsmItem::Data(Data::bytes(vec![0x02])), span())
            .unwrap();
        module
            .add_item(text, AsmItem::Data(Data::bytes(vec![0x03])), span())
            .unwrap();
        module
            .add_item(data, AsmItem::Data(Data::bytes(vec![0x04])), span())
            .unwrap();

        let dump = module.dump();
        let parsed = parse_dump(&dump).unwrap();
        assert_eq!(parsed.dump(), dump);

        // Each interleaved item must be routed back to its original owning section rather than
        // greedily filling the first section with remaining capacity.
        let text_items: Vec<u32> = parsed
            .section(text)
            .items
            .iter()
            .map(|id| id.raw())
            .collect();
        let data_items: Vec<u32> = parsed
            .section(data)
            .items
            .iter()
            .map(|id| id.raw())
            .collect();
        assert_eq!(text_items, vec![0, 2]);
        assert_eq!(data_items, vec![1, 3]);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "fixture intentionally constructs every dumpable ASM variant in one module"
    )]
    fn dump_covers_all_structured_variants() {
        macro_rules! some {
            ($option:expr $(,)?) => {
                match $option {
                    Some(value) => value,
                    None => std::process::abort(),
                }
            };
        }

        let mut module = AsmModule::from_target_spec(TargetSpec::aarch64());
        let custom_mode = module.intern("mode").unwrap();
        module.target_mut().mode = Some(custom_mode);

        let mut sections = Vec::new();
        for (name, kind, flags) in [
            (".text", SectionKind::Text, SectionFlags::code()),
            (".data", SectionKind::Data, SectionFlags::data()),
            (
                ".rodata",
                SectionKind::ReadOnlyData,
                SectionFlags::read_only(),
            ),
            (".bss", SectionKind::Bss, SectionFlags::data()),
            (".debug", SectionKind::Debug, SectionFlags::read_only()),
            (".other", SectionKind::Other, SectionFlags::read_only()),
        ] {
            let mut section = AsmSection::new(module.intern(name).unwrap(), kind, 8, flags);
            if kind == SectionKind::Other {
                section.address = AddressPolicy::Fixed(0x1000);
            }
            sections.push(module.add_section(section).unwrap());
        }

        let text = *some!(sections.first());
        let local_name = module.intern("local").unwrap();
        let global_name = module.intern("global").unwrap();
        let weak_name = module.intern("weak").unwrap();
        let section_name = module.intern("section").unwrap();
        let local = module
            .add_symbol(AsmSymbol {
                name: local_name,
                section: Some(text),
                offset: 1,
                size: 2,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        module
            .add_symbol(AsmSymbol {
                name: global_name,
                section: None,
                offset: 3,
                size: 4,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        module
            .add_symbol(AsmSymbol {
                name: weak_name,
                section: Some(text),
                offset: 5,
                size: 6,
                kind: SymbolKind::Function,
                binding: SymbolBinding::Weak,
                flags: SymbolFlags::exported(),
            })
            .unwrap();
        module
            .add_symbol(AsmSymbol {
                name: section_name,
                section: Some(text),
                offset: 0,
                size: 0,
                kind: SymbolKind::Section,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();

        module
            .add_item(text, AsmItem::Label(local), span())
            .unwrap();
        let mut memory = MemoryOperand::new();
        memory.base = Some(Register {
            name: module.intern("x0").unwrap(),
            class: None,
            index: Some(0),
        });
        memory.index = Some(Register {
            name: module.intern("x1").unwrap(),
            class: Some(module.intern("gpr").unwrap()),
            index: Some(1),
        });
        memory.scale = 2;
        memory.displacement = Some(Expr::SectionOffset {
            section: text,
            offset: 0x20,
        });
        let mut base_only_memory = MemoryOperand::new();
        base_only_memory.base = Some(Register {
            name: module.intern("x5").unwrap(),
            class: None,
            index: None,
        });
        let mut sparse_memory = MemoryOperand::new();
        sparse_memory.index = Some(Register {
            name: module.intern("x2").unwrap(),
            class: None,
            index: None,
        });
        let modifier = module.intern("page").unwrap();
        let kind = module.intern("bundle").unwrap();
        let pred = module.intern("p0").unwrap();
        let mask = module.intern("m0").unwrap();
        let cc = module.intern("eq").unwrap();
        let opaque = module.intern("opaque").unwrap();
        let feature = module.intern("feat").unwrap();
        let mut instruction = Instruction::new(9, module.intern("insn").unwrap());
        instruction.features.push(feature);
        instruction.encoding = Some(InstructionEncoding {
            bytes: vec![0xaa, 0xbb],
            canonical: false,
        });
        instruction.operands = vec![
            Operand::Immediate(Expr::Integer(1)),
            Operand::Expression(Expr::binary(
                crate::BinaryOp::Shl,
                Expr::unary(crate::UnaryOp::Neg, Expr::Integer(2)),
                Expr::Integer(1),
            )),
            Operand::Memory(memory),
            Operand::Memory(base_only_memory),
            Operand::Memory(sparse_memory),
            Operand::Register(Register {
                name: module.intern("x3").unwrap(),
                class: Some(module.intern("gpr").unwrap()),
                index: None,
            }),
            Operand::Register(Register {
                name: module.intern("x4").unwrap(),
                class: None,
                index: Some(4),
            }),
            Operand::VectorLane(3),
            Operand::Predicate(pred),
            Operand::Mask(mask),
            Operand::ConditionCode(cc),
            Operand::TargetSpecific {
                kind,
                fields: vec![Operand::Opaque(opaque)],
            },
            Operand::Opaque(opaque),
            Operand::Expression(Expr::reloc_modifier(modifier, Expr::Symbol(local_name))),
        ];
        let item = module
            .add_item(text, AsmItem::Instruction(instruction), span())
            .unwrap();
        module
            .add_item(
                text,
                AsmItem::Data(Data {
                    values: vec![
                        DataValue::Bytes(vec![1, 2]),
                        DataValue::Integer {
                            value: Expr::Integer(0x1234),
                            width: 2,
                        },
                        DataValue::ZeroFill(2),
                    ],
                }),
                span(),
            )
            .unwrap();
        module
            .add_item(
                text,
                AsmItem::Align(Align {
                    bytes: 4,
                    fill: None,
                }),
                span(),
            )
            .unwrap();
        let set = module.intern("set").unwrap();
        module
            .add_item(
                text,
                AsmItem::Directive(Directive {
                    name: set,
                    args: vec![
                        Expr::binary(crate::BinaryOp::Sub, Expr::Integer(5), Expr::Integer(3)),
                        Expr::binary(crate::BinaryOp::Add, Expr::Integer(2), Expr::Integer(3)),
                        Expr::binary(crate::BinaryOp::Mul, Expr::Integer(2), Expr::Integer(3)),
                        Expr::binary(crate::BinaryOp::Div, Expr::Integer(8), Expr::Integer(2)),
                        Expr::binary(crate::BinaryOp::Rem, Expr::Integer(9), Expr::Integer(4)),
                        Expr::binary(crate::BinaryOp::BitAnd, Expr::Integer(3), Expr::Integer(1)),
                        Expr::binary(crate::BinaryOp::BitOr, Expr::Integer(2), Expr::Integer(1)),
                        Expr::binary(crate::BinaryOp::BitXor, Expr::Integer(3), Expr::Integer(1)),
                        Expr::binary(crate::BinaryOp::Shl, Expr::Integer(1), Expr::Integer(3)),
                        Expr::binary(crate::BinaryOp::Shr, Expr::Integer(8), Expr::Integer(1)),
                        Expr::binary(crate::BinaryOp::Eq, Expr::Integer(1), Expr::Integer(1)),
                        Expr::binary(crate::BinaryOp::Ne, Expr::Integer(1), Expr::Integer(2)),
                        Expr::binary(crate::BinaryOp::Lt, Expr::Integer(1), Expr::Integer(2)),
                        Expr::binary(crate::BinaryOp::Gt, Expr::Integer(2), Expr::Integer(1)),
                        Expr::binary(crate::BinaryOp::Le, Expr::Integer(1), Expr::Integer(1)),
                        Expr::binary(crate::BinaryOp::Ge, Expr::Integer(1), Expr::Integer(1)),
                        Expr::unary(crate::UnaryOp::BitNot, Expr::Integer(1)),
                        Expr::unary(crate::UnaryOp::LogicalNot, Expr::Integer(0)),
                    ],
                }),
                span(),
            )
            .unwrap();
        module
            .add_item(
                text,
                AsmItem::FileLine(FileLine {
                    file: 7,
                    line: 8,
                    column: 9,
                }),
                span(),
            )
            .unwrap();
        module
            .add_item(text, AsmItem::OpaqueBytes(vec![0xfe, 0xed]), span())
            .unwrap();
        for kind in [
            RelocKind::Absolute64,
            RelocKind::Absolute32,
            RelocKind::Relative64,
            RelocKind::GotRelative,
            RelocKind::PltRelative,
            RelocKind::Other(0x55),
        ] {
            module
                .add_fixup(Fixup {
                    section: text,
                    item,
                    offset: 0,
                    width: 8,
                    target: Expr::Symbol(local_name),
                    kind,
                    addend: 0,
                })
                .unwrap();
        }

        let dump = module.dump();
        assert!(dump.contains("kind=debug"));
        assert!(dump.contains("kind=other"));
        assert!(dump.contains("address=0x1000"));
        assert!(dump.contains("binding=weak"));
        assert!(dump.contains("kind=object"));
        assert!(dump.contains("kind=section"));
        assert!(dump.contains("target(bundle:[opaque(opaque)])"));
        assert!(dump.contains("file_line file=7 line=8 column=9"));
        assert!(dump.contains("opaque feed"));
        assert!(dump.contains("kind=other(0x55)"));

        let parsed = parse_dump(&dump).unwrap();
        assert_eq!(parsed.dump(), dump);
    }

    #[test]
    fn dump_header_handles_target_without_spec() {
        let mut module = AsmModule::new(crate::AsmTarget::new(crate::IsaFamily::Other(1)));
        assert!(
            module
                .dump()
                .contains("family=other(0x1) object_kind=relocatable")
        );
        assert!(module.dump().contains("object_arch=none mode=none"));
        let parsed = parse_dump(&module.dump()).unwrap();
        assert_eq!(parsed.entry(), None);
        assert_eq!(parsed.target().family, crate::IsaFamily::Other(1));
        module.set_entry(0x1234);

        for kind in [
            ObjectKind::Relocatable,
            ObjectKind::Executable,
            ObjectKind::Shared,
            ObjectKind::Core,
        ] {
            module.set_object_kind(kind);
            let dump = module.dump();
            let parsed = parse_dump(&dump).unwrap();
            assert_eq!(parsed.object_kind(), kind);
            assert_eq!(parsed.entry(), Some(0x1234));
            assert_eq!(parsed.dump(), dump);
        }

        let module = AsmModule::from_target_spec(TargetSpec::aarch64_be());
        assert!(module.dump().contains("endian=big"));
        let raw = AsmModule::from_target_spec(TargetSpec::new(
            Architecture::Other(0x42),
            Endianness::Little,
            PtrWidth::W8,
        ));
        let dump = raw.dump();
        assert!(dump.contains("object_arch=other(0x42) endian=little ptr=8"));
        assert_eq!(parse_dump(&dump).unwrap().target(), raw.target());
        let mut mixed_target = crate::AsmTarget::from_spec(TargetSpec::x86_64());
        mixed_target.family = crate::IsaFamily::Kvx;
        let mixed = AsmModule::new(mixed_target);
        assert_eq!(parse_dump(&mixed.dump()).unwrap().target(), mixed.target());
        assert_eq!(symbol_kind_name(SymbolKind::Tls), "tls");
        assert_eq!(parse_symbol_kind("tls").unwrap(), SymbolKind::Tls);
        assert_eq!(
            symbol_kind_name(SymbolKind::IndirectFunction),
            "indirect_function"
        );
        assert_eq!(
            parse_symbol_kind("indirect_function").unwrap(),
            SymbolKind::IndirectFunction
        );
        assert_eq!(symbol_kind_name(SymbolKind::Common), "common");
        assert_eq!(parse_symbol_kind("common").unwrap(), SymbolKind::Common);
        assert_eq!(symbol_kind_name(SymbolKind::File), "file");
        assert_eq!(parse_symbol_kind("file").unwrap(), SymbolKind::File);
        assert_eq!(binding_name(SymbolBinding::Unique), "unique");
        assert_eq!(parse_binding("unique").unwrap(), SymbolBinding::Unique);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the exhaustive family and architecture spelling matrices are intentionally explicit"
    )]
    fn parse_dump_accepts_all_named_target_headers() {
        for family in [
            "x86",
            "arm",
            "aarch64",
            "alpha",
            "ia64",
            "riscv",
            "powerpc",
            "parisc",
            "mips",
            "sparc",
            "systemz",
            "loongarch",
            "wasm",
            "avr",
            "bpf",
            "csky",
            "arc",
            "bfin",
            "cr16",
            "cris",
            "crx",
            "d10v",
            "d30v",
            "dlx",
            "epiphany",
            "fr30",
            "frv",
            "h8300",
            "ip2k",
            "iq2000",
            "kvx",
            "m32c",
            "m32r",
            "m68hc11",
            "mcore",
            "mep",
            "metag",
            "microblaze",
            "mn10200",
            "mn10300",
            "mt",
            "hexagon",
            "msp430",
            "m6800",
            "m6805",
            "m6809",
            "m68k",
            "ft32",
            "lm32",
            "mmix",
            "moxie",
            "pj",
            "i8085",
            "mcs48",
            "mcs51",
            "mos6502",
            "wdc65816",
            "pdp11",
            "z80",
            "xtensa",
            "superh",
            "nds32",
            "nios2",
            "ns32k",
            "or1k",
            "pru",
            "rl78",
            "rx",
            "s12z",
            "score",
            "spu",
            "tic30",
            "tic4x",
            "tic54x",
            "tic6x",
            "tilegx",
            "tilepro",
            "v850",
            "vax",
            "visium",
            "xgate",
            "xstormy16",
            "z8k",
            "other",
        ] {
            let dump = format!("asm family={family} object_arch=none mode=none features=[]\n");
            assert!(parse_dump(&dump).is_ok(), "{family}");
        }

        for (arch, endian, ptr) in [
            ("x86", "little", "32"),
            ("x86_64", "little", "64"),
            ("arm", "little", "32"),
            ("aarch64", "little", "64"),
            ("alpha", "little", "64"),
            ("ia64", "little", "64"),
            ("riscv64", "little", "64"),
            ("riscv32", "little", "32"),
            ("powerpc", "big", "32"),
            ("powerpc64", "big", "64"),
            ("parisc", "big", "32"),
            ("parisc64", "big", "64"),
            ("mips", "big", "32"),
            ("mips64", "big", "64"),
            ("s390x", "big", "64"),
            ("loongarch64", "little", "64"),
            ("loongarch32", "little", "32"),
            ("sparc", "big", "32"),
            ("sparc64", "big", "64"),
            ("wasm32", "little", "32"),
            ("wasm64", "little", "64"),
            ("avr", "little", "16"),
            ("bpf", "little", "64"),
            ("csky", "little", "32"),
            ("arc", "little", "32"),
            ("bfin", "little", "32"),
            ("cr16", "little", "32"),
            ("cris", "little", "32"),
            ("crx", "little", "32"),
            ("hexagon", "little", "32"),
            ("msp430", "little", "16"),
            ("m6800", "big", "16"),
            ("m6805", "big", "16"),
            ("m6809", "big", "16"),
            ("m68k", "big", "32"),
            ("i8085", "little", "16"),
            ("mcs48", "little", "16"),
            ("mcs51", "little", "16"),
            ("mos6502", "little", "16"),
            ("wdc65816", "little", "16"),
            ("pdp11", "little", "16"),
            ("z80", "little", "16"),
            ("xtensa", "little", "32"),
            ("superh", "little", "32"),
            ("nds32", "little", "32"),
            ("nios2", "little", "32"),
            ("ns32k", "little", "32"),
            ("or1k", "big", "32"),
            ("pru", "little", "32"),
            ("rl78", "little", "16"),
            ("rx", "little", "32"),
            ("s12z", "big", "32"),
            ("score", "big", "32"),
            ("spu", "big", "32"),
            ("tic30", "little", "32"),
            ("tic4x", "little", "32"),
            ("tic54x", "little", "16"),
            ("tic6x", "little", "32"),
            ("tilegx", "little", "64"),
            ("tilepro", "little", "32"),
            ("v850", "little", "32"),
            ("vax", "little", "32"),
            ("visium", "big", "32"),
            ("xgate", "big", "16"),
            ("xstormy16", "little", "16"),
            ("z8k", "big", "16"),
            ("other", "little", "64"),
        ] {
            let dump = format!(
                "asm family=x86 object_arch={arch} endian={endian} ptr={ptr} mode=m features=[f,g]\n"
            );
            assert!(parse_dump(&dump).is_ok(), "{arch}");
        }
    }

    #[test]
    fn parse_dump_covers_sparse_lists_and_encoding_edges() {
        let dump = concat!(
            "asm family=x86 object_arch=none mode=none features=[]\n",
            "section[0] .text kind=text align=1 flags=r-x address=relocatable items=5\n",
            "symbol[0] known section=0 offset=0x0 size=0 kind=none binding=local flags=----\n",
            "item[0] section=0 label symbol=0\n",
            "item[1] section=0 insn opcode=0 mnemonic=a features= encoding=canonical:aa operands=[imm((foo[bar] + baz[qux])), , mem(base=none,index=none,scale=1,disp=none)]\n",
            "item[2] section=0 insn opcode=1 mnemonic=b features= encoding=noncanonical:bb operands=[]\n",
            "item[3] section=0 data [bytes(00), , int1(1), zero(1)]\n",
            "item[4] section=0 directive set [1, , (foo[bar] << baz[qux])]\n",
        );
        let parsed = parse_dump(dump).unwrap();
        let redumped = parsed.dump();
        assert!(redumped.contains("encoding=canonical:aa"));
        assert!(redumped.contains("encoding=noncanonical:bb"));
        assert!(redumped.contains("mem(base=none,index=none,scale=1,disp=none)"));
    }

    #[test]
    fn dump_round_trips_every_non_default_symbol_visibility() {
        let dump = concat!(
            "asm family=x86 object_kind=relocatable entry=none object_arch=none mode=none features=[]\n",
            "symbol[0] internal section=none offset=0x0 size=0 kind=none binding=global flags=----I\n",
            "symbol[1] hidden section=none offset=0x0 size=0 kind=none binding=global flags=----H\n",
            "symbol[2] protected section=none offset=0x0 size=0 kind=none binding=global flags=----P\n",
        );
        let parsed = parse_dump(dump).unwrap();
        let visibilities: Vec<_> = parsed
            .symbols()
            .map(|(_, symbol)| symbol.flags.visibility)
            .collect();
        assert_eq!(
            visibilities,
            [
                SymbolVisibility::Internal,
                SymbolVisibility::Hidden,
                SymbolVisibility::Protected,
            ]
        );
        assert_eq!(parsed.dump(), dump);
    }

    #[test]
    fn dump_round_trips_processor_specific_elf_symbol_fields() {
        let dump = concat!(
            "asm family=sparc object_kind=relocatable entry=none object_arch=sparc64 endian=big ptr=64 mode=none features=[]\n",
            "symbol[0]  section=none offset=0x2 size=0 kind=none binding=global flags=u---T0d\n",
            "symbol[1] localentry section=none offset=0x0 size=0 kind=function binding=global flags=----O40\n",
        );
        let parsed = parse_dump(dump).unwrap();
        let flags = parsed
            .symbols()
            .map(|(_, symbol)| (symbol.flags.elf_type, symbol.flags.elf_other))
            .collect::<Vec<_>>();
        assert_eq!(flags, [(Some(13), 0), (None, 0x40)]);
        let canonical = parsed.dump();
        assert!(canonical.contains("symbol[0] ~h section=none"));
        assert_eq!(parse_dump(&canonical).unwrap().dump(), canonical);
    }

    #[test]
    fn dump_round_trips_tls_section_attribute() {
        let dump = concat!(
            "asm family=x86 object_kind=relocatable entry=none tls=0x7000:0x4:0x8:0x8 object_arch=none mode=none features=[]\n",
            "section[0] .tdata kind=data align=8 flags=rw-t address=relocatable elf_type=none elf_flags=----- entsize=0 link_order=none info_link=none group=none items=0\n",
        );
        let parsed = parse_dump(dump).unwrap();
        assert!(parsed.sections().next().unwrap().1.flags.tls);
        assert_eq!(parsed.tls_template().unwrap().address, 0x7000);
        let canonical = parsed.dump();
        assert!(canonical.contains("processor_flags=0x0"));
        assert_eq!(parse_dump(&canonical).unwrap().dump(), canonical);
    }

    #[test]
    fn elf_section_metadata_helpers_cover_every_type_group_and_flag_edge() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let regular = parse_elf_section_attributes(
            "progbits",
            "msxrl",
            ("0x20000000", "8"),
            "none",
            "none",
            "none",
            "0",
            "signature:regular",
            &mut module,
        )
        .unwrap();
        assert!(regular.merge);
        assert!(regular.strings);
        assert!(regular.exclude);
        assert!(regular.retain);
        assert!(regular.large);
        assert_eq!(regular.processor_flags, 0x2000_0000);
        assert!(!regular.group.unwrap().comdat);

        for (name, expected) in [
            ("none", None),
            ("progbits", Some(ElfSectionType::ProgBits)),
            ("nobits", Some(ElfSectionType::NoBits)),
            ("note", Some(ElfSectionType::Note)),
            ("hash", Some(ElfSectionType::Hash)),
            ("dynamic", Some(ElfSectionType::Dynamic)),
            ("strtab", Some(ElfSectionType::StrTab)),
            ("dynsym", Some(ElfSectionType::DynSym)),
            ("gnu_hash", Some(ElfSectionType::GnuHash)),
            ("init_array", Some(ElfSectionType::InitArray)),
            ("fini_array", Some(ElfSectionType::FiniArray)),
            ("preinit_array", Some(ElfSectionType::PreInitArray)),
            ("llvm_addrsig", Some(ElfSectionType::LlvmAddrsig)),
            ("x86_64_unwind", Some(ElfSectionType::X8664Unwind)),
            ("gnu_attributes", Some(ElfSectionType::GnuAttributes)),
            (
                "processor_attributes",
                Some(ElfSectionType::ProcessorAttributes),
            ),
            ("mips_reginfo", Some(ElfSectionType::MipsRegInfo)),
            ("mips_abiflags", Some(ElfSectionType::MipsAbiFlags)),
            ("mips_options", Some(ElfSectionType::MipsOptions)),
            ("mips_dwarf", Some(ElfSectionType::MipsDwarf)),
            ("arm_exidx", Some(ElfSectionType::ArmExidx)),
            ("ia64_unwind", Some(ElfSectionType::Ia64Unwind)),
            ("parisc_unwind", Some(ElfSectionType::PaRiscUnwind)),
        ] {
            assert_eq!(parse_elf_section_type(name).unwrap(), expected);
            assert_eq!(elf_section_type_name(expected), name);
        }

        assert!(parse_elf_section_type("unknown").is_err());
        assert!(
            parse_elf_section_attributes(
                "progbits",
                "------",
                ("0", "0"),
                "none",
                "none",
                "none",
                "0",
                "none",
                &mut module,
            )
            .is_err()
        );
        assert!(
            parse_elf_section_attributes(
                "progbits",
                "-----",
                ("0", "0"),
                "none",
                "none",
                "none",
                "0",
                "signature:unknown",
                &mut module,
            )
            .is_err()
        );
    }

    #[test]
    fn parse_dump_rejects_malformed_edges() {
        for dump in [
            "",
            "bad\n",
            "asm family=x86 object_arch=none mode=none features=[]\nunknown\n",
            "asm family=x86 object_arch=none mode=none features=[] extra=1\n",
            "asm family=x86 object_kind=bad object_arch=none mode=none features=[]\n",
            "asm family=x86 entry=xyz object_arch=none mode=none features=[]\n",
            "asm family=x86 elf_flags=0x100000000 object_arch=none mode=none features=[]\n",
            "asm family=bad object_arch=none mode=none features=[]\n",
            "asm object_arch=none mode=none features=[]\n",
            "asm family=x86 object_arch=bad endian=little ptr=32 mode=none features=[]\n",
            "asm family=x86 object_arch=x86 endian=middle ptr=32 mode=none features=[]\n",
            "asm family=x86 object_arch=x86 endian=little ptr=128 mode=none features=[]\n",
            "asm family=x86 object_arch=x86 endian=little mode=none features=[]\n",
            "asm family=x86 object_arch=x86 endian=little ptr=32 mode=none features=bad\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsection[1] .text kind=text align=1 flags=r-x address=relocatable items=0\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsection[0] .text kind=text align=1 flags=r-x address=relocatable items=1\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsection[0] .text kind=bad align=1 flags=r-x address=relocatable items=0\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsection[0] .text kind=text align=1 flags=rwxx address=relocatable items=0\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsection[0] .text kind=text align=1 flags=r-xtx address=relocatable items=0\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsection[0] .text kind=text align=1 flags=?-- address=relocatable items=0\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsection[0] .text kind=text align=1 flags=r-x address=relocatable elf_type=bad elf_flags=----- processor_flags=0x0 entsize=0 link_order=none info_link=none group=none items=0\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsegment[0] broken\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsegment[0] load address=0x0 vm_size=0x0 flags=r-- sections=bad\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsegment[0] load address=0x0 vm_size=0x0 flags=r-- sections=[0]\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsection[0] .text kind=text align=1 flags=r-x address=relocatable items=0\nsegment[0] load address=0x0 vm_size=0x0 flags=r-- sections=[0,0]\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsymbol[0] name section=bad offset=0x0 size=0 kind=none binding=local flags=----\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsymbol[0] name section=0 offset=0x0 size=0 kind=none binding=local flags=----\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsymbol[0] name section=none offset=0x0 size=0 kind=bad binding=local flags=----\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsymbol[0] name section=none offset=0x0 size=0 kind=none binding=bad flags=----\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsymbol[0] name section=none offset=0x0 size=0 kind=none binding=local flags=uiee\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsymbol[0] name section=none offset=0x0 size=0 kind=none binding=local flags=-----\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsymbol[0] name section=none offset=0x0 size=0 kind=none binding=local flags=---\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsymbol[0] name section=none offset=0x0 size=0 kind=none binding=local flags=----HH\n",
            "asm family=x86 object_arch=none mode=none features=[]\nitem[0] section=0 unknown\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsection[0] .text kind=text align=1 flags=r-x address=relocatable items=1\nitem[0] section=0 label symbol=99\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsection[0] .text kind=text align=1 flags=r-x address=relocatable items=1\nitem[0] section=0 insn opcode=0 mnemonic=a features= encoding=weird:00 operands=[]\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsection[0] .text kind=text align=1 flags=r-x address=relocatable items=1\nitem[0] section=0 insn opcode=0 mnemonic=a features= encoding=canonical00 operands=[]\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsection[0] .text kind=text align=1 flags=r-x address=relocatable items=1\nitem[0] section=0 insn opcode=0 mnemonic=a features= encoding=none operands=[mem(base=none,index=none,scale=1,foo=none)]\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsection[0] .text kind=text align=1 flags=r-x address=relocatable items=1\nitem[0] section=0 insn opcode=0 mnemonic=a features= encoding=none operands=[reg(r,class=none,index=1,extra)]\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsection[0] .text kind=text align=1 flags=r-x address=relocatable items=1\nitem[0] section=0 insn opcode=0 mnemonic=a features= encoding=none operands=[reg(r,bad=none,index=1)]\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsection[0] .text kind=text align=1 flags=r-x address=relocatable items=1\nitem[0] section=0 directive set [(value)]\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsection[0] .text kind=text align=1 flags=r-x address=relocatable items=1\nitem[0] section=0 directive set [(1 ? 2)]\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsection[0] .text kind=text align=1 flags=r-x address=relocatable items=1\nitem[0] section=0 align bytes=1 fill=0x100\n",
            "asm family=x86 object_arch=none mode=none features=[]\nfixup[0] section=0 item=0 offset=0x0 width=4 target=0 kind=bad addend=0\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsection[0] .text kind=text align=1 flags=r-x address=relocatable items=1\nsection[1] .data kind=data align=1 flags=rw- address=relocatable items=1\nitem[0] section=0 opaque 00\nitem[1] section=1 opaque 00\nfixup[0] section=1 item=0 offset=0x0 width=1 target=0 kind=abs32 addend=0\n",
            "asm family=x86 object_arch=none mode=none features=[]\nfixup[0] section=0 item=0 offset=0x0 width=1 target=0 kind=other(0x1) addend=0 pcrel=maybe\n",
            "asm family=x86 object_arch=none mode=none features=[]\nfixup[0] section=0 item=0 offset=0x0 width=1 target=0 kind=other(0x1) addend=0 explicit_addend=maybe\n",
            "asm family=x86 tls=0x1:0x2:0x3:0x4:0x5 object_arch=none mode=none features=[]\n",
            "asm family=x86 object_arch=none mode=none features=[]\nsymbol[0] name section=none offset=0x0 size=0 kind=none binding=local flags=----Tzz\n",
        ] {
            assert!(parse_dump(dump).is_err(), "{dump}");
        }
        assert!(super::require_next_id(0, usize::MAX, "item").is_err());
        assert!(super::parse_u8("bad").is_err());
        assert!(super::parse_u16("bad").is_err());
        assert!(super::parse_u64("bad").is_err());
        assert!(super::parse_usize("bad").is_err());
        assert!(super::parse_i64("bad").is_err());
        assert!(super::parse_hex_u32("0x100000000").is_err());

        let parsed = parse_dump(
            "asm family=x86 object_arch=x86_64 endian=little ptr=64 mode=none features=[]\n\
             section[0] .text kind=text align=1 flags=r-x address=relocatable elf_type=progbits elf_flags=----- processor_flags=0x0 entsize=0 group_symbol=0 group_owned=false link_order=none info_link=none group=sig:comdat items=1\n\
             symbol[0] sig section=none offset=0x0 size=0 kind=none binding=global flags=----\n\
             item[0] section=0 opaque 00000000\n\
             fixup[0] section=0 item=0 offset=0x0 width=4 target=sig kind=other(0x1) addend=0 pcrel=false\n",
        )
        .unwrap();
        assert!(!parsed.elf_group_signature_owned(crate::AsmSectionId::from_raw(0)));
        assert_eq!(
            parsed.fixup_pc_relative(crate::FixupId::from_raw(0)),
            Some(false)
        );
    }

    #[test]
    fn dump_and_parse_cover_section_info_identities_rel32_segments_and_delimiters() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let text_name = module.intern(".text").unwrap();
        let mut text = AsmSection::new(text_name, SectionKind::Text, 4, SectionFlags::code());
        text.elf.info = 7;
        let text_id = module.add_section(text).unwrap();
        let item_id = module
            .add_item(text_id, AsmItem::OpaqueBytes(vec![0, 0, 0, 0]), span())
            .unwrap();
        let target_sym = module.intern("target").unwrap();
        module
            .add_fixup(Fixup {
                section: text_id,
                item: item_id,
                offset: 0,
                width: 4,
                target: Expr::Symbol(target_sym),
                kind: RelocKind::Relative32,
                addend: -4,
            })
            .unwrap();
        let seg_name = module.intern("data_seg").unwrap();
        module.add_segment(AsmSegment {
            name: seg_name,
            address: 0x2000,
            vm_size: 0x100,
            flags: SectionFlags {
                read: false,
                write: true,
                execute: false,
                tls: false,
            },
            sections: vec![text_id],
        });

        let dumped = module.dump();
        assert!(dumped.contains(" link=none info=7 "));
        assert!(dumped.contains(" kind=rel32 "));
        assert!(dumped.contains(" flags=-w- "));
        assert_eq!(parse_dump(&dumped).unwrap().dump(), dumped);

        let identity_dump = "\
asm family=x86 object_arch=x86_64 endian=little ptr=64 mode=none features=[]
section[0] .text kind=text align=1 flags=r-x address=relocatable items=1
section[1] .info_only kind=other align=1 flags=--- address=relocatable elf_type=progbits elf_flags=----- processor_flags=0x0 entsize=0 info_link_section=0 link_order=none info_link=.text group=none items=0
section[2] .link_only kind=other align=1 flags=--- address=relocatable elf_type=progbits elf_flags=----- processor_flags=0x0 entsize=0 link_section=0 link_order=none info_link=none link=.text info=0 group=none items=0
item[0] section=0 directive set [((1 + 2) + 3), ([a b] + 1), [x, y]]
";
        let parsed = parse_dump(identity_dump).unwrap();
        assert_eq!(
            parsed.elf_info_link_section(crate::AsmSectionId::from_raw(1)),
            Some(crate::AsmSectionId::from_raw(0))
        );
        assert_eq!(
            parsed.elf_link_section(crate::AsmSectionId::from_raw(2)),
            Some(crate::AsmSectionId::from_raw(0))
        );

        for dup in [
            "asm family=x86 object_arch=x86_64 endian=little ptr=64 mode=none features=[]\n\
             section[0] .text kind=text align=1 flags=r-x address=relocatable items=0\n\
             section[1] .a kind=other align=1 flags=--- address=relocatable elf_type=progbits elf_flags=----- processor_flags=0x0 entsize=0 info_link_section=0 info_link_section=0 link_order=none info_link=.text group=none items=0\n",
            "asm family=x86 object_arch=x86_64 endian=little ptr=64 mode=none features=[]\n\
             section[0] .text kind=text align=1 flags=r-x address=relocatable items=0\n\
             section[1] .a kind=other align=1 flags=--- address=relocatable elf_type=progbits elf_flags=----- processor_flags=0x0 entsize=0 link_section=0 link_section=0 link_order=none info_link=none link=.text info=0 group=none items=0\n",
            "asm family=x86 object_arch=x86_64 endian=little ptr=64 mode=none features=[]\n\
             section[0] .a kind=other align=1 flags=--- address=relocatable elf_type=progbits elf_flags=----- processor_flags=0x0 entsize=0 group_symbol=0 group_symbol=0 link_order=none info_link=none group=sig:comdat items=0\n\
             symbol[0] sig section=none offset=0x0 size=0 kind=none binding=global flags=----\n",
        ] {
            assert!(parse_dump(dup).is_err(), "{dup}");
        }
    }
}
