use crate::alloc_prelude::*;
use crate::error::{Error, Result};
use core::fmt::Write as _;
use stratum_asm::{
    AddressPolicy, AsmItem, AsmItemId, AsmModule, AsmSection, AsmSectionId, BinaryOp, DataValue,
    ElfSectionType, Fixup, FixupId, InstructionEncoding, IsaFamily, MemoryOperand, Operand,
    Register, UnaryOp,
};
use stratum_oir::{
    Architecture, Endianness, ObjectKind, RelocKind, SectionFlags, SectionKind, SymbolBinding,
    SymbolFlags, SymbolKind, SymbolVisibility, TargetSpec,
};

macro_rules! push_fmt {
    ($out:expr, $($arg:tt)*) => {{
        #[expect(
            clippy::let_underscore_must_use,
            reason = "fmt::Write for String is infallible"
        )]
        let _ = write!($out, $($arg)*);
    }};
}

macro_rules! push_fmt_ln {
    ($out:expr, $($arg:tt)*) => {{
        #[expect(
            clippy::let_underscore_must_use,
            reason = "fmt::Write for String is infallible"
        )]
        let _ = writeln!($out, $($arg)*);
    }};
}

const CANONICAL_NAME_PREFIX: &str = "__stratum_name_";

/// Prints an [`AsmModule`] as canonical Stratum assembly text.
///
/// The output can be round-tripped back through [`parse`](crate::parse()) using the matching
/// [`AsmTarget`](stratum_asm::AsmTarget).
///
/// # Errors
///
/// Returns an [`Error`] if the module contains debug metadata, which canonical source cannot yet
/// represent, or a symbol from another interner.
///
/// # Examples
///
/// ```
/// use stratum_asm::AsmTarget;
/// use stratum_asm_parser::{parse, print};
/// use stratum_oir::TargetSpec;
///
/// let module = parse(".text\nnop\n", AsmTarget::from_spec(TargetSpec::x86_64())).unwrap();
/// let text = print(&module).unwrap();
/// assert!(text.contains("nop"));
/// ```
pub fn print(module: &AsmModule) -> Result<String> {
    if !module.debug().is_empty() {
        return Err(stratum_asm::Error::Unsupported("canonical assembly debug metadata").into());
    }
    let item_ids = canonical_item_ids(module)?;
    let mut out = String::new();
    print_target(module, &mut out)?;
    if module.object_kind() != ObjectKind::Relocatable {
        push_fmt_ln!(
            out,
            ".object_kind {}",
            object_kind_name(module.object_kind())
        );
    }
    if module.has_explicit_elf_header_flags() {
        push_fmt_ln!(out, ".elf_flags 0x{:x}", module.elf_header_flags());
    }
    if let Some(entry) = module.entry() {
        push_fmt_ln!(out, ".entry 0x{entry:x}");
    }
    if let Some(template) = module.tls_template() {
        push_fmt_ln!(
            out,
            ".tls_template address=0x{:x} file_size=0x{:x} memory_size=0x{:x} align=0x{:x}",
            template.address,
            template.file_size,
            template.memory_size,
            template.align
        );
    }
    for (symbol_id, symbol) in module.symbols() {
        let name = module.resolve(symbol.name)?;
        let section = symbol
            .section
            .map_or_else(|| "none".to_string(), |section| section.raw().to_string());
        push_fmt_ln!(
            out,
            ".symtab id={} name={} section={section} offset=0x{:x} size={} binding={} kind={} flags={}",
            symbol_id.raw(),
            hex_name(name),
            symbol.offset,
            symbol.size,
            symbol_binding_name(symbol.binding),
            symbol_kind_name(symbol.kind),
            symbol_flags_name(symbol.flags),
        );
    }
    for (section_id, section) in module.sections() {
        print_section(module, section_id, section, &item_ids, &mut out)?;
    }
    for segment in module.segments() {
        print_segment(module, segment, &mut out)?;
    }
    for (fixup_id, fixup) in module.fixups() {
        print_fixup(module, fixup_id, fixup, &item_ids, &mut out)?;
    }
    Ok(out)
}

fn canonical_item_ids(module: &AsmModule) -> Result<Vec<Option<u32>>> {
    let mut ids = vec![None; module.item_count()];
    let mut next = 0_usize;
    for (_, section) in module.sections() {
        for item in &section.items {
            if module.get_item(*item).is_none() {
                return Err(Error::Syntax("section references unknown item"));
            }
            let serialized = u32::try_from(next)
                .ok()
                .ok_or(Error::Syntax("too many items"))?;
            let slot = ids
                .get_mut(item.index())
                .ok_or(Error::Syntax("section references unknown item"))?;
            if slot.replace(serialized).is_some() {
                return Err(Error::Syntax("item belongs to multiple sections"));
            }
            next = next.saturating_add(1);
        }
    }
    require_complete_item_ids(ids)
}

fn require_complete_item_ids(ids: Vec<Option<u32>>) -> Result<Vec<Option<u32>>> {
    if ids.iter().any(Option::is_none) {
        return Err(Error::Syntax("item belongs to no section"));
    }
    Ok(ids)
}

fn print_target(module: &AsmModule, out: &mut String) -> Result<()> {
    let asm_target = module.target();
    let extended_target = asm_target.spec.is_none()
        || asm_target.mode.is_some()
        || !asm_target.features.is_empty()
        || asm_target.spec.is_some_and(|spec| {
            stratum_asm::AsmTarget::from_spec(spec).family != asm_target.family
        });
    if extended_target {
        push_fmt!(
            out,
            ".target family={} arch=",
            canonical_isa_family_name(asm_target.family)
        );
        if let Some(target) = asm_target.spec {
            let endian = match target.endian {
                Endianness::Little => "little",
                Endianness::Big => "big",
            };
            push_fmt!(
                out,
                "{} endian={endian} ptr={}",
                canonical_architecture_name(target.arch),
                target.ptr_width.bytes().saturating_mul(8)
            );
        } else {
            out.push_str("none");
        }
        let mode = match asm_target.mode {
            Some(mode) => hex_name(module.resolve(mode)?),
            None => String::from("none"),
        };
        push_fmt!(out, " mode={mode} features=");
        if asm_target.features.is_empty() {
            out.push_str("none");
        } else {
            for (index, feature) in asm_target.features.iter().enumerate() {
                if index != 0 {
                    out.push(',');
                }
                out.push_str(&hex_name(module.resolve(*feature)?));
            }
        }
        out.push('\n');
    } else if let Some(target) = asm_target
        .spec
        .filter(|target| *target != TargetSpec::x86_64())
    {
        let endian = match target.endian {
            Endianness::Little => "little",
            Endianness::Big => "big",
        };
        push_fmt_ln!(
            out,
            ".target arch={} endian={endian} ptr={}",
            canonical_architecture_name(target.arch),
            target.ptr_width.bytes().saturating_mul(8)
        );
    }
    Ok(())
}

fn print_section(
    module: &AsmModule,
    section_id: AsmSectionId,
    section: &AsmSection,
    item_ids: &[Option<u32>],
    out: &mut String,
) -> Result<()> {
    let address = match section.address {
        AddressPolicy::Relocatable => "relocatable".to_string(),
        AddressPolicy::Fixed(address) => format!("0x{address:x}"),
    };
    let link_order = match section.elf.link_order {
        Some(name) => hex_name(module.resolve(name)?),
        None => String::from("none"),
    };
    let info_link = match section.elf.info_link {
        Some(name) => hex_name(module.resolve(name)?),
        None => String::from("none"),
    };
    let group = match section.elf.group {
        Some(group) => format!(
            "{}:{}",
            hex_name(module.resolve(group.signature)?),
            if group.comdat { "comdat" } else { "regular" }
        ),
        None => String::from("none"),
    };
    push_fmt!(
        out,
        ".section name={} kind={} align={} flags={} address={address} elf_type={} elf_flags={} processor_flags=0x{:x} entsize={} link_order={link_order} info_link={info_link}",
        hex_name(module.resolve(section.name)?),
        section_kind_name(section.kind),
        section.align,
        section_flags_name(section.flags),
        elf_section_type_name(section.elf.section_type),
        elf_section_flags_name(&section.elf),
        section.elf.processor_flags,
        section.elf.entsize,
    );
    if section.elf.link.is_some() || section.elf.info != 0 {
        let link = match section.elf.link {
            Some(name) => hex_name(module.resolve(name)?),
            None => "none".to_string(),
        };
        push_fmt!(out, " link={link} info={}", section.elf.info);
    }
    push_fmt!(out, " group={group}");
    if let Some(target) = module.elf_link_order_section(section_id) {
        push_fmt!(out, " link_order_section={}", target.raw());
    }
    if let Some(target) = module.elf_info_link_section(section_id) {
        push_fmt!(out, " info_link_section={}", target.raw());
    }
    if let Some(target) = module.elf_link_section(section_id) {
        push_fmt!(out, " link_section={}", target.raw());
    }
    if let Some(signature) = module.elf_group_signature_symbol(section_id) {
        push_fmt!(out, " group_symbol={}", signature.raw());
    }
    if module.elf_group_signature_owned(section_id) {
        out.push_str(" group_owned=true");
    }
    out.push('\n');
    for item in &section.items {
        let serialized = item_ids
            .get(item.index())
            .copied()
            .flatten()
            .ok_or(Error::Syntax("section references unknown item"))?;
        print_item(module, *item, serialized, out)?;
    }
    Ok(())
}

fn print_segment(
    module: &AsmModule,
    segment: &stratum_asm::AsmSegment,
    out: &mut String,
) -> Result<()> {
    push_fmt!(
        out,
        ".segment name={} address=0x{:x} vm_size=0x{:x} flags={} sections=",
        hex_name(module.resolve(segment.name)?),
        segment.address,
        segment.vm_size,
        section_flags_name(segment.flags),
    );
    if segment.sections.is_empty() {
        out.push_str("none");
    } else {
        for (index, section) in segment.sections.iter().enumerate() {
            if index != 0 {
                out.push(',');
            }
            push_fmt!(out, "{}", section.raw());
        }
    }
    out.push('\n');
    Ok(())
}

fn elf_section_type_name(section_type: Option<ElfSectionType>) -> &'static str {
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

fn elf_section_flags_name(elf: &stratum_asm::ElfSectionAttributes) -> String {
    [
        (elf.merge, 'm'),
        (elf.strings, 's'),
        (elf.exclude, 'x'),
        (elf.retain, 'r'),
        (elf.large, 'l'),
    ]
    .into_iter()
    .map(|(set, flag)| if set { flag } else { '-' })
    .collect()
}

fn object_kind_name(kind: ObjectKind) -> &'static str {
    match kind {
        ObjectKind::Relocatable => "relocatable",
        ObjectKind::Executable => "executable",
        ObjectKind::Shared => "shared",
        ObjectKind::Core => "core",
    }
}

fn canonical_architecture_name(arch: Architecture) -> String {
    match arch {
        Architecture::Other(raw) => format!("other(0x{raw:x})"),
        known => known.name().to_string(),
    }
}

fn canonical_isa_family_name(family: IsaFamily) -> String {
    match family {
        IsaFamily::Other(raw) => format!("other(0x{raw:x})"),
        known => known.name().to_string(),
    }
}

fn print_item(
    module: &AsmModule,
    item: AsmItemId,
    serialized: u32,
    out: &mut String,
) -> Result<()> {
    push_fmt_ln!(out, ".item id={serialized}");
    match module.item(item) {
        AsmItem::Label(symbol) => {
            push_fmt_ln!(out, ".label symbol={}", symbol.raw());
        }
        AsmItem::Instruction(instruction) => {
            push_fmt!(
                out,
                ".insn opcode={} encoding={}",
                instruction.opcode,
                instruction_encoding(instruction.encoding.as_ref()),
            );
            for feature in &instruction.features {
                push_fmt!(out, " feature={}", hex_name(module.resolve(*feature)?));
            }
            out.push('\n');
            push_fmt!(
                out,
                "{}",
                canonical_name(module.resolve(instruction.mnemonic)?)
            );
            if !instruction.operands.is_empty() {
                out.push(' ');
                for (index, operand) in instruction.operands.iter().enumerate() {
                    if index != 0 {
                        out.push_str(", ");
                    }
                    push_fmt!(out, "{}", print_operand(module, operand)?);
                }
            }
            out.push('\n');
        }
        AsmItem::Data(data) => print_data(module, data, out)?,
        AsmItem::Align(align) => match align.fill {
            Some(fill) => {
                push_fmt_ln!(out, ".align {} 0x{fill:02x}", align.bytes);
            }
            None => {
                push_fmt_ln!(out, ".align {}", align.bytes);
            }
        },
        AsmItem::Directive(directive) => {
            push_fmt!(
                out,
                ".directive name={}",
                hex_name(module.resolve(directive.name)?),
            );
            for arg in &directive.args {
                let expression = print_expr(module, arg)?;
                push_fmt!(out, " arg={}", hex_name(&expression));
            }
            out.push('\n');
        }
        AsmItem::FileLine(file_line) => {
            push_fmt_ln!(
                out,
                ".fileline file={} line={} column={}",
                file_line.file,
                file_line.line,
                file_line.column,
            );
        }
        AsmItem::OpaqueBytes(bytes) => {
            push_fmt_ln!(out, ".opaque bytes={}", hex_bytes(bytes));
        }
    }
    Ok(())
}

fn print_fixup(
    module: &AsmModule,
    fixup_id: FixupId,
    fixup: &Fixup,
    item_ids: &[Option<u32>],
    out: &mut String,
) -> Result<()> {
    let section = module
        .get_section(fixup.section)
        .ok_or(Error::Syntax("fixup references unknown section"))?;
    if !section.items.contains(&fixup.item) {
        return Err(Error::Syntax("fixup references item outside its section"));
    }
    let item = item_ids
        .get(fixup.item.index())
        .copied()
        .flatten()
        .ok_or(Error::Syntax("fixup references unknown item"))?;
    let target = print_expr(module, &fixup.target)?;
    let symbol = module
        .fixup_symbol(fixup_id)
        .map_or_else(|| "none".to_string(), |symbol| symbol.raw().to_string());
    push_fmt!(
        out,
        ".fixup section={} item={} offset=0x{:x} width={} target={} symbol={symbol} kind={} addend={}",
        fixup.section.raw(),
        item,
        fixup.offset,
        fixup.width,
        hex_name(&target),
        reloc_kind_name(fixup.kind),
        fixup.addend,
    );
    if let Some(pc_relative) = module.fixup_pc_relative(fixup_id) {
        push_fmt!(out, " pcrel={pc_relative}");
    }
    if let Some(explicit_addend) = module.fixup_explicit_addend(fixup_id) {
        push_fmt!(out, " explicit_addend={explicit_addend}");
    }
    out.push('\n');
    Ok(())
}

fn hex_name(name: &str) -> String {
    hex_bytes(name.as_bytes())
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        push_fmt!(out, "{byte:02x}");
    }
    out
}

fn instruction_encoding(encoding: Option<&InstructionEncoding>) -> String {
    match encoding {
        Some(encoding) => format!(
            "{}:{}",
            if encoding.canonical {
                "canonical"
            } else {
                "noncanonical"
            },
            hex_bytes(&encoding.bytes),
        ),
        None => "none".to_string(),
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

fn section_flags_name(flags: SectionFlags) -> String {
    let mut rendered: String = [
        if flags.read { 'r' } else { '-' },
        if flags.write { 'w' } else { '-' },
        if flags.execute { 'x' } else { '-' },
    ]
    .into_iter()
    .collect();
    if flags.tls {
        rendered.push('t');
    }
    rendered
}

fn reloc_kind_name(kind: RelocKind) -> String {
    match kind {
        RelocKind::Absolute64 => "abs64".to_string(),
        RelocKind::Absolute32 => "abs32".to_string(),
        RelocKind::Relative32 => "rel32".to_string(),
        RelocKind::Relative64 => "rel64".to_string(),
        RelocKind::GotRelative => "got".to_string(),
        RelocKind::PltRelative => "plt".to_string(),
        RelocKind::Other(raw) => format!("other(0x{raw:x})"),
    }
}

fn symbol_binding_name(binding: SymbolBinding) -> &'static str {
    match binding {
        SymbolBinding::Local => "local",
        SymbolBinding::Global => "global",
        SymbolBinding::Weak => "weak",
        SymbolBinding::Unique => "unique",
    }
}

fn symbol_kind_name(kind: SymbolKind) -> &'static str {
    match kind {
        SymbolKind::None => "none",
        SymbolKind::Function => "function",
        SymbolKind::IndirectFunction => "indirect_function",
        SymbolKind::Object => "object",
        SymbolKind::Common => "common",
        SymbolKind::File => "file",
        SymbolKind::Section => "section",
        SymbolKind::Tls => "tls",
    }
}

fn symbol_flags_name(flags: SymbolFlags) -> String {
    let mut out = String::new();
    for (enabled, name) in [
        (flags.undefined, "undefined"),
        (flags.imported, "imported"),
        (flags.exported, "exported"),
        (flags.common, "common"),
        (flags.signed_absolute, "signed-absolute"),
    ] {
        if enabled {
            if !out.is_empty() {
                out.push('|');
            }
            out.push_str(name);
        }
    }
    let visibility = match flags.visibility {
        SymbolVisibility::Default => None,
        SymbolVisibility::Internal => Some("internal"),
        SymbolVisibility::Hidden => Some("hidden"),
        SymbolVisibility::Protected => Some("protected"),
    };
    if let Some(name) = visibility {
        if !out.is_empty() {
            out.push('|');
        }
        out.push_str(name);
    }
    if let Some(elf_type) = flags.elf_type {
        if !out.is_empty() {
            out.push('|');
        }
        push_fmt!(out, "elf-type-0x{elf_type:02x}");
    }
    if flags.elf_other != 0 {
        if !out.is_empty() {
            out.push('|');
        }
        push_fmt!(out, "elf-other-0x{:02x}", flags.elf_other);
    }
    if out.is_empty() {
        out.push_str("none");
    }
    out
}

fn print_operand(module: &AsmModule, operand: &Operand) -> Result<String> {
    match operand {
        Operand::Register(register) => print_register(module, register),
        Operand::Immediate(expr) => Ok(format!("imm({})", print_expr(module, expr)?)),
        Operand::Expression(expr) => Ok(format!("expr({})", print_expr(module, expr)?)),
        Operand::Memory(memory) => print_memory(module, memory),
        Operand::VectorLane(lane) => Ok(format!("lane({lane})")),
        Operand::Predicate(symbol) => Ok(format!(
            "pred({})",
            canonical_name(module.resolve(*symbol)?)
        )),
        Operand::Mask(symbol) => Ok(format!(
            "mask({})",
            canonical_name(module.resolve(*symbol)?)
        )),
        Operand::ConditionCode(symbol) => {
            Ok(format!("cc({})", canonical_name(module.resolve(*symbol)?)))
        }
        Operand::TargetSpecific { kind, fields } => {
            let mut out = format!("target({}", canonical_name(module.resolve(*kind)?));
            for field in fields {
                push_fmt!(out, ",{}", print_operand(module, field)?);
            }
            out.push(')');
            Ok(out)
        }
        Operand::Opaque(symbol) => Ok(format!(
            "opaque({})",
            canonical_name(module.resolve(*symbol)?)
        )),
    }
}

fn print_register(module: &AsmModule, register: &Register) -> Result<String> {
    let name = canonical_name(module.resolve(register.name)?);
    match (register.class, register.index) {
        (None, None) => Ok(format!("%{name}")),
        (class, index) => {
            let mut out = format!("reg({name}");
            if let Some(class) = class {
                out.push_str(",class=");
                out.push_str(&canonical_name(module.resolve(class)?));
            }
            if let Some(index) = index {
                out.push_str(",index=");
                out.push_str(&index.to_string());
            }
            out.push(')');
            Ok(out)
        }
    }
}

fn canonical_name(name: &str) -> String {
    if !name.is_empty()
        && !name.starts_with('.')
        && !name.starts_with(CANONICAL_NAME_PREFIX)
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'_' | b'.' | b'$' | b'@' | b'%' | b'?' | b'+' | b'-' | b'/'
                )
        })
    {
        name.to_string()
    } else {
        format!("{CANONICAL_NAME_PREFIX}{}", hex_name(name))
    }
}

fn print_memory(module: &AsmModule, memory: &MemoryOperand) -> Result<String> {
    let mut out = String::from("mem(");
    let mut needs_comma = false;
    if let Some(base) = &memory.base {
        write_field_prefix(&mut out, &mut needs_comma);
        out.push_str("base=");
        out.push_str(&print_register(module, base)?);
    }
    if let Some(index) = &memory.index {
        write_field_prefix(&mut out, &mut needs_comma);
        out.push_str("index=");
        out.push_str(&print_register(module, index)?);
    }
    if memory.scale != 1 {
        write_field_prefix(&mut out, &mut needs_comma);
        out.push_str("scale=");
        out.push_str(&memory.scale.to_string());
    }
    if let Some(displacement) = &memory.displacement {
        write_field_prefix(&mut out, &mut needs_comma);
        out.push_str("disp=");
        out.push_str(&print_expr(module, displacement)?);
    }
    out.push(')');
    Ok(out)
}

fn write_field_prefix(out: &mut String, needs_comma: &mut bool) {
    if *needs_comma {
        out.push(',');
    }
    *needs_comma = true;
}

fn print_expr(module: &AsmModule, expr: &stratum_asm::Expr) -> Result<String> {
    match expr {
        stratum_asm::Expr::Integer(value) => Ok(format!("__stratum_integer({value})")),
        stratum_asm::Expr::Symbol(symbol) => Ok(format!(
            "__stratum_symbol_{}",
            hex_name(module.resolve(*symbol)?)
        )),
        stratum_asm::Expr::SectionOffset { section, offset } => {
            Ok(format!("section_offset({},{offset})", section.raw()))
        }
        stratum_asm::Expr::Unary { op, expr } => {
            let op = match op {
                UnaryOp::Neg => "-",
                UnaryOp::BitNot => "~",
                UnaryOp::LogicalNot => "!",
            };
            Ok(format!("{op}{}", print_expr(module, expr)?))
        }
        stratum_asm::Expr::Binary { op, lhs, rhs } => Ok(format!(
            "({} {} {})",
            print_expr(module, lhs)?,
            binary_op(*op),
            print_expr(module, rhs)?
        )),
        stratum_asm::Expr::RelocModifier { modifier, expr } => Ok(format!(
            "__stratum_modifier_{}({})",
            hex_name(module.resolve(*modifier)?),
            print_expr(module, expr)?
        )),
    }
}

fn binary_op(op: BinaryOp) -> &'static str {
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

fn print_data(module: &AsmModule, data: &stratum_asm::Data, out: &mut String) -> Result<()> {
    out.push_str(".dataitem");
    for value in &data.values {
        match value {
            DataValue::Bytes(bytes) => {
                push_fmt!(out, " bytes:{}", hex_bytes(bytes));
            }
            DataValue::Integer { value, width } => {
                let expression = print_expr(module, value)?;
                push_fmt!(out, " int:{width}:{}", hex_name(&expression));
            }
            DataValue::ZeroFill(count) => {
                push_fmt!(out, " zero:{count}");
            }
        }
    }
    out.push('\n');
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{canonical_item_ids, print};
    use crate::alloc_prelude::{String, Vec, format, vec};
    use crate::parse;
    use stratum_asm::{
        AddressPolicy, Align, AsmBridge, AsmItem, AsmItemId, AsmModule, AsmSection, AsmSegment,
        AsmSymbol, BinaryOp, Data, DataValue, Directive, ElfSectionGroup, ElfSectionType, Expr,
        FileLine, Fixup, FixupId, Instruction, InstructionEncoding, IsaFamily, MemoryOperand,
        ObjectLowering, Operand, Register, UnaryOp,
    };
    use stratum_diagnostics::{FileId, Span};
    use stratum_oir::{
        Architecture, BinaryFormat, Endianness, ExternalDebugFile, ObjectKind, PtrWidth, RelocKind,
        SectionFlags, SectionKind, SymbolBinding, SymbolFlags, SymbolKind, SymbolVisibility,
        TargetSpec, TlsTemplate,
    };

    fn span() -> Span {
        Span::point(FileId::from_raw(0), 0)
    }

    #[test]
    fn canonical_printer_rejects_unrepresentable_debug_metadata() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        module.debug_mut().add_external_file(ExternalDebugFile::pdb(
            "debug.pdb".into(),
            [1; 16],
            1,
        ));
        assert!(print(&module).is_err());
    }

    #[test]
    fn canonical_item_ids_reject_unknown_and_duplicate_section_ownership() {
        let mut unknown = AsmModule::from_target_spec(TargetSpec::x86_64());
        let name = unknown.intern(".bad").unwrap();
        let mut section = AsmSection::new(name, SectionKind::Data, 1, SectionFlags::data());
        section.items.push(AsmItemId::from_raw(99));
        unknown.add_section(section).unwrap();
        assert!(canonical_item_ids(&unknown).is_err());

        let mut duplicate = AsmModule::from_target_spec(TargetSpec::x86_64());
        let first_name = duplicate.intern(".first").unwrap();
        let first = duplicate
            .add_section(AsmSection::new(
                first_name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let item = duplicate
            .add_item(first, AsmItem::OpaqueBytes(vec![0]), span())
            .unwrap();
        let second_name = duplicate.intern(".second").unwrap();
        let mut second = AsmSection::new(second_name, SectionKind::Data, 1, SectionFlags::data());
        second.items.push(item);
        duplicate.add_section(second).unwrap();
        assert!(canonical_item_ids(&duplicate).is_err());
        assert!(super::require_complete_item_ids(vec![None]).is_err());
    }

    fn reg(
        module: &mut AsmModule,
        name: &str,
        class: Option<&str>,
        index: Option<u16>,
    ) -> Register {
        Register {
            name: module.intern(name).unwrap(),
            class: class.map(|class| module.intern(class).unwrap()),
            index,
        }
    }

    #[test]
    fn prints_parseable_canonical_source() {
        let module = parse(
            ".text\n_start:\nnop\n.align 4 0x90\n.byte 1\n",
            stratum_asm::AsmTarget::from_spec(TargetSpec::x86_64()),
        )
        .unwrap();
        let printed = print(&module).unwrap();
        let reparsed = parse(
            &printed,
            stratum_asm::AsmTarget::from_spec(TargetSpec::x86_64()),
        )
        .unwrap();
        assert_eq!(reparsed.section_count(), 1);
        assert_eq!(reparsed.item_count(), module.item_count());
        assert_eq!(module.dump(), reparsed.dump());
    }

    #[test]
    fn canonical_instruction_and_operand_names_cannot_inject_source() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let section_name = module.intern(".text").unwrap();
        let section = module
            .add_section(AsmSection::new(
                section_name,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        let hostile_text = "bad mnemonic\n.inject # ;,()=";
        let hostile = module.intern(hostile_text).unwrap();
        let directive_like = module.intern(".target").unwrap();
        let reserved = module.intern("__stratum_name_61").unwrap();
        let mut instruction = Instruction::new(0, hostile);
        instruction.operands = vec![
            Operand::Register(Register {
                name: hostile,
                class: Some(reserved),
                index: Some(0),
            }),
            Operand::Predicate(hostile),
            Operand::Mask(hostile),
            Operand::ConditionCode(hostile),
            Operand::TargetSpecific {
                kind: hostile,
                fields: vec![Operand::Opaque(hostile)],
            },
        ];
        module
            .add_item(section, AsmItem::Instruction(instruction), span())
            .unwrap();
        module
            .add_item(
                section,
                AsmItem::Instruction(Instruction::new(1, directive_like)),
                span(),
            )
            .unwrap();

        let printed = print(&module).unwrap();
        assert!(!printed.contains(hostile_text));
        assert!(!printed.lines().any(|line| line == ".target"));
        let reparsed = parse(
            &printed,
            stratum_asm::AsmTarget::from_spec(TargetSpec::x86_64()),
        )
        .unwrap();
        assert_eq!(reparsed.dump(), module.dump());
    }

    #[test]
    fn prints_non_default_target_identity_and_rejects_a_mismatched_selection() {
        let target = TargetSpec::new(Architecture::Other(7), Endianness::Big, PtrWidth::W16);
        let module = AsmModule::from_target_spec(target);
        let printed = print(&module).unwrap();
        assert_eq!(printed, ".target arch=other(0x7) endian=big ptr=16\n");
        assert!(
            parse(
                &printed,
                stratum_asm::AsmTarget::from_spec(TargetSpec::x86_64())
            )
            .is_err()
        );
        assert!(
            parse(&printed, stratum_asm::AsmTarget::from_spec(target)).is_ok(),
            "matching canonical target should parse"
        );
    }

    #[test]
    fn round_trips_family_only_target_mode_and_features() {
        let mut module = AsmModule::new(stratum_asm::AsmTarget::new(IsaFamily::Kvx));
        let mode = module.intern("kv3-2").unwrap();
        let first_feature = module.intern("copro").unwrap();
        let empty_feature = module.intern("").unwrap();
        module.target_mut().mode = Some(mode);
        module.target_mut().features = vec![first_feature, empty_feature];

        let printed = print(&module).unwrap();
        assert_eq!(
            printed,
            ".target family=kvx arch=none mode=6b76332d32 features=636f70726f,\n"
        );
        let reparsed = parse(&printed, stratum_asm::AsmTarget::new(IsaFamily::Kvx)).unwrap();
        assert_eq!(reparsed.dump(), module.dump());

        assert!(parse(&printed, stratum_asm::AsmTarget::new(IsaFamily::X86)).is_err());
        for malformed in [
            ".target family=kvx arch=none mode=6b76332d32\n",
            ".target family=kvx arch=none mode=not-hex features=none\n",
            ".target family=kvx arch=none mode=none features=none extra=1\n",
        ] {
            assert!(
                parse(malformed, stratum_asm::AsmTarget::new(IsaFamily::Kvx)).is_err(),
                "{malformed}"
            );
        }
    }

    #[test]
    fn round_trips_concrete_target_mode_and_features() {
        let mut module = AsmModule::from_target_spec(TargetSpec::kvx());
        let mode = module.intern("kv3-1").unwrap();
        let feature = module.intern("base").unwrap();
        module.target_mut().mode = Some(mode);
        module.target_mut().features.push(feature);

        let printed = print(&module).unwrap();
        assert!(printed.starts_with(
            ".target family=kvx arch=kvx endian=little ptr=64 mode=6b76332d31 features=62617365\n"
        ));
        let reparsed = parse(
            &printed,
            stratum_asm::AsmTarget::from_spec(TargetSpec::kvx()),
        )
        .unwrap();
        assert_eq!(reparsed.dump(), module.dump());

        let mut mixed_target = stratum_asm::AsmTarget::from_spec(TargetSpec::x86_64());
        mixed_target.family = IsaFamily::Kvx;
        let mixed = AsmModule::new(mixed_target.clone());
        let printed = print(&mixed).unwrap();
        assert!(printed.starts_with(
            ".target family=kvx arch=x86_64 endian=little ptr=64 mode=none features=none\n"
        ));
        assert_eq!(parse(&printed, mixed_target).unwrap().dump(), mixed.dump());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the fixture exercises every remaining module-level metadata field together"
    )]
    fn round_trips_segments_exact_elf_links_and_remaining_metadata() {
        let spec = TargetSpec::new(Architecture::Other(0x44), Endianness::Big, PtrWidth::W32);
        let mut target = stratum_asm::AsmTarget::from_spec(spec);
        target.family = IsaFamily::Other(0x55);
        let mut module = AsmModule::new(target.clone());

        let signature_name = module.intern("signature").unwrap();
        let signature = module
            .add_symbol(AsmSymbol {
                name: signature_name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::IndirectFunction,
                binding: SymbolBinding::Unique,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let wrong_signature_name = module.intern("wrong-signature").unwrap();
        let wrong_signature = module
            .add_symbol(AsmSymbol {
                name: wrong_signature_name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::Common,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::common(),
            })
            .unwrap();
        let source_file_name = module.intern("source-file").unwrap();
        module
            .add_symbol(AsmSymbol {
                name: source_file_name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::File,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();

        let linked_name = module.intern(".linked").unwrap();
        let mut linked = AsmSection::new(linked_name, SectionKind::Data, 1, SectionFlags::data());
        linked.elf.section_type = Some(ElfSectionType::StrTab);
        let linked = module.add_section(linked).unwrap();

        let mut owner = AsmSection::new(
            module.intern(".owner").unwrap(),
            SectionKind::Data,
            1,
            SectionFlags::data(),
        );
        owner.elf.section_type = Some(ElfSectionType::Hash);
        owner.elf.link_order = Some(linked_name);
        owner.elf.info_link = Some(linked_name);
        owner.elf.link = Some(linked_name);
        owner.elf.info = 7;
        owner.elf.group = Some(ElfSectionGroup {
            signature: signature_name,
            comdat: true,
        });
        let owner = module.add_section(owner).unwrap();
        module
            .set_elf_link_order_section(owner, Some(linked))
            .unwrap();
        module
            .set_elf_info_link_section(owner, Some(linked))
            .unwrap();
        module.set_elf_link_section(owner, Some(linked)).unwrap();
        module
            .set_elf_group_signature_symbol(owner, Some(signature))
            .unwrap();
        module.set_elf_group_signature_owned(owner, true).unwrap();

        for (name, section_type, info) in [
            (".dynamic", ElfSectionType::Dynamic, 5),
            (".dynsym", ElfSectionType::DynSym, 0),
            (".gnu_hash", ElfSectionType::GnuHash, 0),
        ] {
            let mut section = AsmSection::new(
                module.intern(name).unwrap(),
                SectionKind::Data,
                1,
                SectionFlags::data(),
            );
            section.elf.section_type = Some(section_type);
            section.elf.info = info;
            module.add_section(section).unwrap();
        }

        let empty_segment_name = module.intern("empty-segment").unwrap();
        module.add_segment(AsmSegment {
            name: empty_segment_name,
            address: 0,
            vm_size: 0,
            flags: SectionFlags::none(),
            sections: Vec::new(),
        });
        let load_segment_name = module.intern("load-segment").unwrap();
        module.add_segment(AsmSegment {
            name: load_segment_name,
            address: 0x1000,
            vm_size: 0x2000,
            flags: SectionFlags::code(),
            sections: vec![owner, linked],
        });

        let printed = print(&module).unwrap();
        assert!(printed.starts_with(
            ".target family=other(0x55) arch=other(0x44) endian=big ptr=32 mode=none features=none\n"
        ));
        for spelling in [
            "elf_type=hash",
            "elf_type=dynamic",
            "elf_type=strtab",
            "elf_type=dynsym",
            "elf_type=gnu_hash",
            "binding=unique kind=indirect_function",
            "kind=common",
            "kind=file",
            "sections=none",
            "sections=1,0",
        ] {
            assert!(printed.contains(spelling), "{spelling}\n{printed}");
        }
        let reparsed = parse(&printed, target.clone()).unwrap();
        assert_eq!(reparsed.dump(), module.dump());

        let signature_field = format!("group_symbol={}", signature.raw());
        let wrong_signature_field = format!("group_symbol={}", wrong_signature.raw());
        assert!(
            parse(
                &printed.replace(&signature_field, &wrong_signature_field),
                target.clone(),
            )
            .is_err()
        );

        let info_link = "info_link=2e6c696e6b6564";
        let link = "link=2e6c696e6b6564";
        for malformed in [
            printed.replace(link, "unexpected_link=2e6c696e6b6564"),
            printed.replace(info_link, "unexpected_info=2e6c696e6b6564"),
            printed.replace(info_link, &format!("{info_link} {info_link}")),
            printed.replace(link, &format!("{link} {link}")),
            printed.replace("sections=1,0", "sections=1,,0"),
            printed.replace("sections=1,0", "sections=1,1"),
            printed.replace("sections=1,0", "sections=99"),
            printed.replace("group_owned=true", "group_owned=true mystery=1"),
        ] {
            assert!(parse(&malformed, target.clone()).is_err(), "{malformed}");
        }
        assert!(
            parse(
                ".target family=other(0x55) arch=none mode=none features=none\n",
                target,
            )
            .is_err()
        );
    }

    #[test]
    fn round_trips_non_default_module_metadata_without_noisy_defaults() {
        let target = stratum_asm::AsmTarget::from_spec(TargetSpec::x86_64());
        let default_module = AsmModule::new(target.clone());
        assert_eq!(print(&default_module).unwrap(), "");
        assert_eq!(
            super::object_kind_name(ObjectKind::Relocatable),
            "relocatable"
        );

        for kind in [
            ObjectKind::Relocatable,
            ObjectKind::Executable,
            ObjectKind::Shared,
            ObjectKind::Core,
        ] {
            let mut module = AsmModule::new(target.clone());
            module.set_object_kind(kind);
            module.set_entry(0x0040_1000);
            let printed = print(&module).unwrap();
            if kind == ObjectKind::Relocatable {
                assert!(!printed.contains(".object_kind"));
            } else {
                assert!(
                    printed
                        .starts_with(&format!(".object_kind {}\n", super::object_kind_name(kind)))
                );
            }
            assert!(printed.contains(".entry 0x401000\n"));
            let reparsed = parse(&printed, target.clone()).unwrap();
            assert_eq!(reparsed.object_kind(), kind);
            assert_eq!(reparsed.entry(), Some(0x0040_1000));
        }

        let mut module = AsmModule::new(target.clone());
        module.set_object_kind(ObjectKind::Executable);
        let template = TlsTemplate {
            address: 0x7000,
            file_size: 4,
            memory_size: 12,
            align: 8,
        };
        module.set_tls_template(template);
        let printed = print(&module).unwrap();
        assert_eq!(
            printed,
            ".object_kind executable\n.tls_template address=0x7000 file_size=0x4 memory_size=0xc align=0x8\n"
        );
        assert_eq!(
            parse(&printed, target).unwrap().tls_template(),
            Some(template)
        );

        let mut module = AsmModule::from_target_spec(TargetSpec::riscv64());
        module.set_elf_header_flags(0x5);
        let printed = print(&module).unwrap();
        assert_eq!(
            printed,
            ".target arch=riscv64 endian=little ptr=64\n.elf_flags 0x5\n"
        );
        let reparsed = parse(
            &printed,
            stratum_asm::AsmTarget::from_spec(TargetSpec::riscv64()),
        )
        .unwrap();
        assert_eq!(reparsed.elf_header_flags(), 0x5);
    }

    #[test]
    fn round_trips_exported_function_symbol_metadata() {
        let target = stratum_asm::AsmTarget::from_spec(TargetSpec::x86_64());
        let module = parse(
            ".text\n.symbol _start binding=global kind=function size=1 flags=exported\n_start:\nnop\n",
            target.clone(),
        )
        .unwrap();

        let printed = print(&module).unwrap();
        assert_eq!(
            printed,
            ".symtab id=0 name=5f7374617274 section=0 offset=0x0 size=1 binding=global kind=function flags=exported\n.section name=2e74657874 kind=text align=1 flags=r-x address=relocatable elf_type=none elf_flags=----- processor_flags=0x0 entsize=0 link_order=none info_link=none group=none\n.item id=0\n.label symbol=0\n.item id=1\n.insn opcode=0 encoding=none\nnop\n"
        );

        let reparsed = parse(&printed, target).unwrap();
        let (_, symbol) = reparsed.symbols().next().unwrap();
        assert!(symbol.section.is_some());
        assert_eq!(symbol.binding, SymbolBinding::Global);
        assert_eq!(symbol.kind, SymbolKind::Function);
        assert_eq!(symbol.size, 1);
        assert_eq!(symbol.flags, SymbolFlags::exported());
    }

    #[test]
    fn round_trips_signed_absolute_symbol_metadata() {
        let target = stratum_asm::AsmTarget::from_spec(TargetSpec::x86_64());
        let source = ".symtab id=0 name=6e6567 section=none offset=0xfffffffffffffffe size=9 binding=local kind=object flags=signed-absolute\n";
        let module = parse(source, target.clone()).unwrap();
        let printed = print(&module).unwrap();
        assert_eq!(printed, source);
        let reparsed = parse(&printed, target).unwrap();
        let symbol = reparsed.symbols().next().unwrap().1;
        assert!(symbol.flags.signed_absolute);
        assert_eq!(symbol.absolute_value(), Some(-2));
        assert_eq!(symbol.size, 9);
    }

    #[test]
    fn round_trips_processor_specific_elf_symbol_metadata() {
        let target = stratum_asm::AsmTarget::from_spec(TargetSpec::sparc64());
        let source = concat!(
            ".target arch=sparc64 endian=big ptr=64\n",
            ".symtab id=0 name= section=none offset=0x2 size=0 binding=global kind=none flags=undefined|elf-type-0x0d|elf-other-0x40\n",
        );
        let module = parse(source, target.clone()).unwrap();
        let printed = print(&module).unwrap();
        assert_eq!(printed, source);
        let reparsed = parse(&printed, target).unwrap();
        let symbol = reparsed.symbols().next().unwrap().1;
        assert_eq!(symbol.flags.elf_type, Some(13));
        assert_eq!(symbol.flags.elf_other, 0x40);
    }

    #[test]
    fn round_trips_every_non_default_symbol_visibility() {
        let target = stratum_asm::AsmTarget::from_spec(TargetSpec::x86_64());
        let source = ".text\n\
            .symbol internal_symbol binding=global kind=none size=0 flags=internal\n\
            internal_symbol:\n\
            .symbol hidden_symbol binding=global kind=none size=0 flags=hidden\n\
            hidden_symbol:\n\
            .symbol protected_symbol binding=global kind=none size=0 flags=protected\n\
            protected_symbol:\n";
        let module = parse(source, target.clone()).unwrap();
        let printed = print(&module).unwrap();
        for visibility in ["internal", "hidden", "protected"] {
            assert!(printed.contains(&format!("flags={visibility}")));
        }

        let reparsed = parse(&printed, target).unwrap();
        let visibilities: Vec<_> = reparsed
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

        let flags = SymbolFlags {
            exported: true,
            visibility: SymbolVisibility::Hidden,
            ..SymbolFlags::none()
        };
        assert_eq!(super::symbol_flags_name(flags), "exported|hidden");
    }

    #[test]
    fn prints_every_elf_section_type_name() {
        for (section_type, name) in [
            (None, "none"),
            (Some(ElfSectionType::ProgBits), "progbits"),
            (Some(ElfSectionType::NoBits), "nobits"),
            (Some(ElfSectionType::Note), "note"),
            (Some(ElfSectionType::InitArray), "init_array"),
            (Some(ElfSectionType::FiniArray), "fini_array"),
            (Some(ElfSectionType::PreInitArray), "preinit_array"),
            (Some(ElfSectionType::LlvmAddrsig), "llvm_addrsig"),
            (Some(ElfSectionType::X8664Unwind), "x86_64_unwind"),
            (Some(ElfSectionType::GnuAttributes), "gnu_attributes"),
            (
                Some(ElfSectionType::ProcessorAttributes),
                "processor_attributes",
            ),
            (Some(ElfSectionType::MipsRegInfo), "mips_reginfo"),
            (Some(ElfSectionType::MipsAbiFlags), "mips_abiflags"),
            (Some(ElfSectionType::MipsOptions), "mips_options"),
            (Some(ElfSectionType::MipsDwarf), "mips_dwarf"),
            (Some(ElfSectionType::ArmExidx), "arm_exidx"),
            (Some(ElfSectionType::Ia64Unwind), "ia64_unwind"),
            (Some(ElfSectionType::PaRiscUnwind), "parisc_unwind"),
        ] {
            assert_eq!(super::elf_section_type_name(section_type), name);
        }
    }

    #[test]
    fn prints_tls_symbol_kind() {
        let target = stratum_asm::AsmTarget::from_spec(TargetSpec::x86_64());
        let module = parse(
            ".section name=2e7464617461 kind=data align=8 flags=rw-t address=relocatable\n.symbol tls_value binding=global kind=tls size=4 flags=none\ntls_value:\n",
            target.clone(),
        )
        .unwrap();
        let printed = print(&module).unwrap();
        assert!(printed.contains("kind=tls"));
        assert!(printed.contains("flags=rw-t"));
        let reparsed = parse(&printed, target).unwrap();
        assert!(reparsed.sections().next().unwrap().1.flags.tls);
        assert_eq!(reparsed.symbols().next().unwrap().1.kind, SymbolKind::Tls);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "fixture distinguishes duplicate and empty symbols as exact fixup targets"
    )]
    fn round_trips_standalone_duplicate_empty_symbols_and_fixups() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let data_name = module.intern(".data").unwrap();
        let data = module
            .add_section(AsmSection::new(
                data_name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let duplicate = module.intern("duplicate").unwrap();
        let empty = module.intern("").unwrap();
        let mut symbols = Vec::new();
        for (name, section, offset, binding, kind, flags) in [
            (
                duplicate,
                None,
                0,
                SymbolBinding::Global,
                SymbolKind::Object,
                SymbolFlags::imported(),
            ),
            (
                duplicate,
                None,
                0,
                SymbolBinding::Weak,
                SymbolKind::Function,
                SymbolFlags::imported(),
            ),
            (
                empty,
                Some(data),
                0,
                SymbolBinding::Local,
                SymbolKind::Section,
                SymbolFlags::none(),
            ),
            (
                empty,
                Some(data),
                4,
                SymbolBinding::Local,
                SymbolKind::Section,
                SymbolFlags::none(),
            ),
        ] {
            symbols.push(
                module
                    .add_symbol(AsmSymbol {
                        name,
                        section,
                        offset,
                        size: 0,
                        kind,
                        binding,
                        flags,
                    })
                    .unwrap(),
            );
        }
        let second_duplicate = *symbols.get(1).unwrap();
        let first_empty = *symbols.get(2).unwrap();
        let second_empty = *symbols.get(3).unwrap();
        module
            .add_item(data, AsmItem::Label(first_empty), span())
            .unwrap();
        let item = module
            .add_item(data, AsmItem::Data(Data::bytes(vec![0; 8])), span())
            .unwrap();
        module
            .add_item(data, AsmItem::Label(second_empty), span())
            .unwrap();
        for (offset, symbol) in [(0, second_duplicate), (4, second_empty)] {
            module
                .add_fixup_for_symbol(
                    Fixup {
                        section: data,
                        item,
                        offset,
                        width: 4,
                        target: Expr::Symbol(module.symbol(symbol).name),
                        kind: RelocKind::Absolute32,
                        addend: 0,
                    },
                    symbol,
                )
                .unwrap();
        }

        let printed = print(&module).unwrap();
        assert!(printed.contains("name= section=0"));
        assert!(printed.contains("symbol=1 kind=abs32"));
        assert!(printed.contains("symbol=3 kind=abs32"));
        let reparsed = parse(
            &printed,
            stratum_asm::AsmTarget::from_spec(TargetSpec::x86_64()),
        )
        .unwrap();
        assert_eq!(reparsed.symbol_count(), 4);
        let expected_duplicate = reparsed.symbols().nth(1).unwrap().0;
        let expected_empty = reparsed.symbols().nth(3).unwrap().0;
        let identities = reparsed
            .fixups()
            .map(|(fixup, _)| reparsed.fixup_symbol(fixup))
            .collect::<Vec<_>>();
        assert_eq!(
            identities,
            vec![Some(expected_duplicate), Some(expected_empty)]
        );
    }

    #[test]
    fn round_trips_custom_section_metadata() {
        let target = stratum_asm::AsmTarget::from_spec(TargetSpec::x86_64());
        let mut module = AsmModule::new(target.clone());
        for (name, kind, align, flags, address) in [
            (
                " custom #; ro ",
                SectionKind::ReadOnlyData,
                32,
                SectionFlags::read_only(),
                AddressPolicy::Fixed(0x4000),
            ),
            (
                ".custom_code",
                SectionKind::Text,
                16,
                SectionFlags::code(),
                AddressPolicy::Relocatable,
            ),
            (
                "",
                SectionKind::Bss,
                64,
                SectionFlags::data(),
                AddressPolicy::Fixed(0x8000),
            ),
            (
                ".debug_info",
                SectionKind::Debug,
                1,
                SectionFlags::read_only(),
                AddressPolicy::Relocatable,
            ),
            (
                ".vendor",
                SectionKind::Other,
                8,
                SectionFlags::read_only(),
                AddressPolicy::Relocatable,
            ),
        ] {
            let name = module.intern(name).unwrap();
            let mut section = AsmSection::new(name, kind, align, flags);
            section.address = address;
            module.add_section(section).unwrap();
        }

        let link_order = module.intern(".linked target").unwrap();
        let signature = module.intern("group:signature").unwrap();
        let name = module.intern(".elf_metadata").unwrap();
        let mut section = AsmSection::new(
            name,
            SectionKind::ReadOnlyData,
            8,
            SectionFlags::read_only(),
        );
        section.elf.section_type = Some(ElfSectionType::InitArray);
        section.elf.merge = true;
        section.elf.strings = true;
        section.elf.link_order = Some(link_order);
        section.elf.info_link = Some(link_order);
        section.elf.exclude = true;
        section.elf.retain = true;
        section.elf.large = true;
        section.elf.processor_flags = 0x2000_0000;
        section.elf.entsize = 8;
        section.elf.group = Some(ElfSectionGroup {
            signature,
            comdat: true,
        });
        module.add_section(section).unwrap();

        let printed = print(&module).unwrap();
        let reparsed = parse(&printed, target).unwrap();
        assert_eq!(reparsed.dump(), module.dump());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the regression covers object raising, canonical text, parsing, and object lowering"
    )]
    fn object_text_object_keeps_duplicate_name_elf_identities() {
        fn data_section(module: &mut AsmModule, name: &str, byte: u8) -> stratum_asm::AsmSectionId {
            let name = module.intern(name).unwrap();
            let section = module
                .add_section(AsmSection::new(
                    name,
                    SectionKind::Data,
                    1,
                    SectionFlags::data(),
                ))
                .unwrap();
            module
                .add_item(section, AsmItem::Data(Data::bytes(vec![byte])), span())
                .unwrap();
            section
        }

        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let signature_name = module.intern("same-signature").unwrap();
        let mut signatures = Vec::new();
        for _ in 0..2 {
            signatures.push(
                module
                    .add_symbol(AsmSymbol {
                        name: signature_name,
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
        let _first_duplicate = data_section(&mut module, ".duplicate", 1);
        let second_duplicate = data_section(&mut module, ".duplicate", 2);
        let duplicate_name = module.section(second_duplicate).name;
        let mut first = AsmSection::new(
            module.intern(".first_member").unwrap(),
            SectionKind::Data,
            1,
            SectionFlags::data(),
        );
        first.elf.link_order = Some(duplicate_name);
        first.elf.group = Some(ElfSectionGroup {
            signature: signature_name,
            comdat: false,
        });
        let first_member = module.add_section(first).unwrap();
        module
            .add_item(first_member, AsmItem::Data(Data::bytes(vec![3])), span())
            .unwrap();
        let mut second = AsmSection::new(
            module.intern(".second_member").unwrap(),
            SectionKind::Data,
            1,
            SectionFlags::data(),
        );
        second.elf.group = Some(ElfSectionGroup {
            signature: signature_name,
            comdat: true,
        });
        let second_member = module.add_section(second).unwrap();
        module
            .add_item(second_member, AsmItem::Data(Data::bytes(vec![4])), span())
            .unwrap();
        module
            .set_elf_link_order_section(first_member, Some(second_duplicate))
            .unwrap();
        for (member, signature) in [
            (first_member, *signatures.first().unwrap()),
            (second_member, *signatures.last().unwrap()),
        ] {
            module
                .set_elf_group_signature_symbol(member, Some(signature))
                .unwrap();
            module.set_elf_group_signature_owned(member, true).unwrap();
        }

        let bridge = ObjectLowering::new(stratum_asm_targets::backend_for_family(IsaFamily::X86));
        let source_object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
        let raised = bridge.raise_from_oir(&source_object).unwrap();
        let printed = print(&raised).unwrap();
        assert!(printed.contains("link_order_section=1"));
        assert_eq!(printed.matches("group_symbol=").count(), 2);
        assert_eq!(printed.matches("group_owned=true").count(), 2);

        let unowned = parse(
            &printed.replacen("group_owned=true", "group_owned=false", 1),
            stratum_asm::AsmTarget::from_spec(TargetSpec::x86_64()),
        )
        .unwrap();
        assert_eq!(
            unowned
                .sections()
                .filter(|(id, section)| {
                    section.elf.group.is_some() && unowned.elf_group_signature_owned(*id)
                })
                .count(),
            1
        );
        let implicit_unowned = parse(
            &printed.replacen(" group_owned=true", "", 1),
            stratum_asm::AsmTarget::from_spec(TargetSpec::x86_64()),
        )
        .unwrap();
        assert_eq!(
            implicit_unowned
                .sections()
                .filter(|(id, section)| {
                    section.elf.group.is_some() && implicit_unowned.elf_group_signature_owned(*id)
                })
                .count(),
            1
        );

        for malformed in [
            printed.replace("link_order_section=1", "link_order_section=99"),
            printed.replace("link_order_section=1", "link_order_section=3"),
            printed.replace(
                "link_order_section=1",
                "link_order_section=1 link_order_section=1",
            ),
            printed.replacen("group_symbol=0", "group_symbol=99", 1),
            printed.replacen(" group_symbol=0", "", 1),
            printed.replacen("group_owned=true", "group_owned=invalid", 1),
            printed.replacen("group_owned=true", "group_owned=true group_owned=true", 1),
        ] {
            assert!(
                parse(
                    &malformed,
                    stratum_asm::AsmTarget::from_spec(TargetSpec::x86_64())
                )
                .is_err(),
                "{malformed}"
            );
        }

        let mut reparsed = parse(
            &printed,
            stratum_asm::AsmTarget::from_spec(TargetSpec::x86_64()),
        )
        .unwrap();
        assert_eq!(reparsed.dump(), raised.dump());
        let lowered = bridge.lower_to_oir(&reparsed, BinaryFormat::Elf).unwrap();
        let facts = lowered.elf().unwrap();
        let exact_duplicate = lowered
            .sections()
            .find_map(|(id, section)| (section.data == [2]).then_some(id))
            .unwrap();
        assert_eq!(facts.section_attributes.len(), 1);
        assert_eq!(
            facts.section_attributes.first().unwrap().link_order,
            Some(exact_duplicate)
        );

        assert_eq!(facts.section_groups.len(), 2);
        let signatures = facts
            .section_groups
            .iter()
            .map(|group| group.signature)
            .collect::<Vec<_>>();
        assert_ne!(signatures.first(), signatures.last());
        let mut member_bytes = facts
            .section_groups
            .iter()
            .map(|group| {
                assert_eq!(
                    lowered
                        .resolve(lowered.symbol(group.signature).name)
                        .unwrap(),
                    "same-signature"
                );
                assert_eq!(group.members.len(), 1);
                lowered
                    .section(*group.members.first().unwrap())
                    .data
                    .clone()
            })
            .collect::<Vec<_>>();
        member_bytes.sort();
        assert_eq!(member_bytes, vec![vec![3], vec![4]]);

        let grouped_sections = reparsed
            .sections()
            .filter_map(|(id, section)| section.elf.group.is_some().then_some(id))
            .collect::<Vec<_>>();
        for section in grouped_sections {
            reparsed
                .set_elf_group_signature_owned(section, false)
                .unwrap();
            reparsed
                .set_elf_group_signature_symbol(section, None)
                .unwrap();
        }
        assert!(
            bridge.lower_to_oir(&reparsed, BinaryFormat::Elf).is_err(),
            "same-name group signature symbols require exact identities"
        );
    }

    #[test]
    fn round_trips_instruction_form_and_cached_encoding() {
        let target = stratum_asm::AsmTarget::from_spec(TargetSpec::m32r());
        let mut module = AsmModule::new(target.clone());
        let section_name = module.intern(".text").unwrap();
        let section = module
            .add_section(AsmSection::new(
                section_name,
                SectionKind::Text,
                2,
                SectionFlags::code(),
            ))
            .unwrap();
        let mnemonic = module.intern("ld").unwrap();
        let mut instruction = Instruction::new(34, mnemonic);
        instruction.encoding = Some(InstructionEncoding {
            bytes: vec![0x21, 0xe2],
            canonical: false,
        });
        module
            .add_item(section, AsmItem::Instruction(instruction), span())
            .unwrap();
        let mut canonical = Instruction::new(35, mnemonic);
        canonical.encoding = Some(InstructionEncoding {
            bytes: vec![0x00, 0x00],
            canonical: true,
        });
        module
            .add_item(section, AsmItem::Instruction(canonical), span())
            .unwrap();

        let printed = print(&module).unwrap();
        assert!(printed.contains(".insn opcode=34 encoding=noncanonical:21e2\n"));
        assert!(printed.contains(".insn opcode=35 encoding=canonical:0000\n"));
        let reparsed = parse(&printed, target).unwrap();
        assert_eq!(reparsed.dump(), module.dump());
    }

    #[test]
    fn relocation_names_and_invalid_fixup_ownership_are_checked() {
        for (kind, expected) in [
            (RelocKind::Absolute64, "abs64"),
            (RelocKind::Absolute32, "abs32"),
            (RelocKind::Relative32, "rel32"),
            (RelocKind::Relative64, "rel64"),
            (RelocKind::GotRelative, "got"),
            (RelocKind::PltRelative, "plt"),
            (RelocKind::Other(7), "other(0x7)"),
        ] {
            assert_eq!(super::reloc_kind_name(kind), expected);
        }

        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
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
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let item = module
            .add_item(first, AsmItem::OpaqueBytes(vec![0]), span())
            .unwrap();
        let invalid = Fixup {
            section: second,
            item,
            offset: 0,
            width: 1,
            target: Expr::Integer(0),
            kind: RelocKind::Absolute32,
            addend: 0,
        };
        assert!(
            super::print_fixup(
                &module,
                FixupId::from_raw(0),
                &invalid,
                &[Some(0)],
                &mut String::new(),
            )
            .is_err()
        );
    }

    #[test]
    fn remaps_fixup_items_when_sections_regroup_allocation_order() {
        let target = stratum_asm::AsmTarget::from_spec(TargetSpec::x86_64());
        let mut module = AsmModule::new(target.clone());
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
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        module
            .add_item(first, AsmItem::Data(Data::bytes(vec![0])), span())
            .unwrap();
        module
            .add_item(second, AsmItem::Data(Data::bytes(vec![1])), span())
            .unwrap();
        let owner = module
            .add_item(first, AsmItem::OpaqueBytes(vec![2, 3]), span())
            .unwrap();
        let fixup = module
            .add_fixup(Fixup {
                section: first,
                item: owner,
                offset: 0,
                width: 2,
                target: Expr::binary(
                    BinaryOp::Add,
                    Expr::SectionOffset {
                        section: first,
                        offset: 4,
                    },
                    Expr::Integer(8),
                ),
                kind: RelocKind::Other(7),
                addend: 0,
            })
            .unwrap();
        module.set_fixup_pc_relative(fixup, true).unwrap();
        module.set_fixup_explicit_addend(fixup, false).unwrap();

        let printed = print(&module).unwrap();
        assert!(printed.contains("pcrel=true explicit_addend=false"));
        assert!(printed.contains(".fixup section=0 item=1 "));
        let reparsed = parse(&printed, target).unwrap();
        assert_eq!(print(&reparsed).unwrap(), printed);
        let (fixup_id, fixup) = reparsed.fixups().next().unwrap();
        let expected_owner = *reparsed.section(first).items.get(1).unwrap();
        assert_eq!(fixup.item, expected_owner);
        assert_eq!(
            reparsed.item(expected_owner),
            &AsmItem::OpaqueBytes(vec![2, 3])
        );
        assert!(
            reparsed
                .fixup_symbol(reparsed.fixups().next().unwrap().0)
                .is_none()
        );
        assert!(matches!(fixup.target, Expr::Binary { .. }));
        assert_eq!(reparsed.fixup_pc_relative(fixup_id), Some(true));
        assert_eq!(reparsed.fixup_explicit_addend(fixup_id), Some(false));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "print coverage builds a complete representative assembly module"
    )]
    fn prints_structured_items_operands_and_expressions() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let section_name = module.intern(".text").unwrap();
        let section = module
            .add_section(AsmSection::new(
                section_name,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();

        let label_name = module.intern("_start").unwrap();
        let label = module
            .add_symbol(AsmSymbol {
                name: label_name,
                section: Some(section),
                offset: 0,
                size: 0,
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::exported(),
            })
            .unwrap();
        module
            .add_item(section, AsmItem::Label(label), span())
            .unwrap();

        let mnemonic = module.intern("op").unwrap();
        let mut insn = Instruction::new(7, mnemonic);
        insn.features.push(module.intern("sse2").unwrap());
        insn.features.push(module.intern("").unwrap());
        let base = reg(&mut module, "rax", Some("gpr64"), Some(0));
        let index = reg(&mut module, "rcx", None, None);
        let mut memory = MemoryOperand::new();
        memory.base = Some(base);
        memory.index = Some(index);
        memory.scale = 4;
        memory.displacement = Some(Expr::Integer(-8));
        let mut base_only_memory = MemoryOperand::new();
        base_only_memory.base = Some(reg(&mut module, "r9", None, None));
        let mut sparse_memory = MemoryOperand::new();
        sparse_memory.index = Some(reg(&mut module, "r8", None, None));
        let kind = module.intern("bundle").unwrap();
        let pred = module.intern("p0").unwrap();
        let mask = module.intern("k1").unwrap();
        let cc = module.intern("eq").unwrap();
        let opaque = module.intern("raw").unwrap();
        insn.operands = vec![
            Operand::Register(reg(&mut module, "rbx", None, None)),
            Operand::Register(reg(&mut module, "rdx", Some("gpr64"), Some(2))),
            Operand::Register(reg(&mut module, "rsi", None, Some(6))),
            Operand::Register(reg(&mut module, "xmm0", Some("xmm"), None)),
            Operand::Immediate(Expr::Integer(3)),
            Operand::Expression(Expr::Symbol(label_name)),
            Operand::Memory(memory),
            Operand::Memory(base_only_memory),
            Operand::Memory(sparse_memory),
            Operand::VectorLane(1),
            Operand::Predicate(pred),
            Operand::Mask(mask),
            Operand::ConditionCode(cc),
            Operand::TargetSpecific {
                kind,
                fields: vec![Operand::Opaque(opaque)],
            },
            Operand::Opaque(opaque),
        ];
        module
            .add_item(section, AsmItem::Instruction(insn), span())
            .unwrap();
        module
            .add_item(
                section,
                AsmItem::Align(Align {
                    bytes: 8,
                    fill: None,
                }),
                span(),
            )
            .unwrap();
        let globl = module.intern("globl").unwrap();
        let directive_arg = Expr::SectionOffset { section, offset: 9 };
        module
            .add_item(
                section,
                AsmItem::Directive(Directive {
                    name: globl,
                    args: vec![directive_arg, Expr::Symbol(label_name)],
                }),
                span(),
            )
            .unwrap();
        module
            .add_item(
                section,
                AsmItem::FileLine(FileLine {
                    file: 0,
                    line: 1,
                    column: 1,
                }),
                span(),
            )
            .unwrap();
        let modifier = module.intern("got").unwrap();
        let local_symbol = module.intern("local-only-expression").unwrap();
        module
            .add_item(
                section,
                AsmItem::Data(Data {
                    values: vec![
                        DataValue::Bytes(vec![0xaa, 0xbb]),
                        DataValue::Integer {
                            value: Expr::SectionOffset {
                                section,
                                offset: 12,
                            },
                            width: 1,
                        },
                        DataValue::Integer {
                            value: Expr::unary(UnaryOp::BitNot, Expr::Integer(1)),
                            width: 2,
                        },
                        DataValue::Integer {
                            value: Expr::unary(UnaryOp::LogicalNot, Expr::Integer(0)),
                            width: 4,
                        },
                        DataValue::Integer {
                            value: Expr::unary(UnaryOp::Neg, Expr::Integer(1)),
                            width: 8,
                        },
                        DataValue::Integer {
                            value: Expr::Integer(i128::MIN),
                            width: 16,
                        },
                        DataValue::Integer {
                            value: Expr::reloc_modifier(modifier, Expr::Symbol(label_name)),
                            width: 2,
                        },
                        DataValue::Integer {
                            value: Expr::Symbol(local_symbol),
                            width: 4,
                        },
                        DataValue::ZeroFill(3),
                    ],
                }),
                span(),
            )
            .unwrap();
        for op in [
            BinaryOp::Add,
            BinaryOp::Sub,
            BinaryOp::Mul,
            BinaryOp::Div,
            BinaryOp::Rem,
            BinaryOp::BitAnd,
            BinaryOp::BitOr,
            BinaryOp::BitXor,
            BinaryOp::Shl,
            BinaryOp::Shr,
            BinaryOp::Eq,
            BinaryOp::Ne,
            BinaryOp::Lt,
            BinaryOp::Gt,
            BinaryOp::Le,
            BinaryOp::Ge,
        ] {
            module
                .add_item(
                    section,
                    AsmItem::Data(Data {
                        values: vec![DataValue::Integer {
                            value: Expr::binary(op, Expr::Integer(8), Expr::Integer(2)),
                            width: 4,
                        }],
                    }),
                    span(),
                )
                .unwrap();
        }
        let opaque_item = module
            .add_item(section, AsmItem::OpaqueBytes(vec![0xde, 0xad]), span())
            .unwrap();
        module
            .add_fixup(Fixup {
                section,
                item: opaque_item,
                offset: 0,
                width: 2,
                target: Expr::binary(
                    BinaryOp::Add,
                    Expr::SectionOffset { section, offset: 3 },
                    Expr::Integer(5),
                ),
                kind: RelocKind::Other(0x1234),
                addend: 7,
            })
            .unwrap();

        let printed = print(&module).unwrap();
        assert!(printed.contains(".label symbol=0\n"));
        assert!(printed.contains("%rbx"));
        assert!(printed.contains("reg(rdx,class=gpr64,index=2)"));
        assert!(printed.contains("reg(rsi,index=6)"));
        assert!(printed.contains("reg(xmm0,class=xmm)"));
        assert!(printed.contains(
            "mem(base=reg(rax,class=gpr64,index=0),index=%rcx,scale=4,disp=__stratum_integer(-8))"
        ));
        assert!(printed.contains("mem(base=%r9)"));
        assert!(printed.contains("mem(index=%r8)"));
        assert!(printed.contains("target(bundle,opaque(raw))"));
        assert!(printed.contains(".align 8\n"));
        assert!(printed.contains(".insn opcode=7 encoding=none feature=73736532 feature=\n"));
        assert!(printed.contains(".directive name=676c6f626c"));
        assert!(printed.contains(".fileline file=0 line=1 column=1\n"));
        assert!(printed.contains(".dataitem bytes:aabb"));
        assert!(printed.contains(" zero:3\n"));
        assert!(printed.contains(".opaque bytes=dead\n"));
        assert!(printed.contains(" symbol=none kind=other(0x1234) addend=7\n"));

        let reparsed = parse(
            &printed,
            stratum_asm::AsmTarget::from_spec(TargetSpec::x86_64()),
        )
        .unwrap();
        assert_eq!(reparsed.dump(), module.dump());

        let mut flags = SymbolFlags::none();
        flags.visibility = SymbolVisibility::Hidden;
        flags.elf_type = Some(0x0a);
        flags.elf_other = 0x20;
        assert_eq!(
            super::symbol_flags_name(flags),
            "hidden|elf-type-0x0a|elf-other-0x20"
        );
        let mut only_type = SymbolFlags::none();
        only_type.elf_type = Some(0x0a);
        assert_eq!(super::symbol_flags_name(only_type), "elf-type-0x0a");
        let mut only_other = SymbolFlags::none();
        only_other.elf_other = 0x20;
        assert_eq!(super::symbol_flags_name(only_other), "elf-other-0x20");
    }

    #[test]
    fn prints_concrete_target_with_features_and_no_mode() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let feature = module.intern("avx2").unwrap();
        module.target_mut().features.push(feature);

        let printed = print(&module).unwrap();
        assert_eq!(
            printed,
            ".target family=x86 arch=x86_64 endian=little ptr=64 mode=none features=61767832\n"
        );
        let reparsed = parse(
            &printed,
            stratum_asm::AsmTarget::from_spec(TargetSpec::x86_64()),
        )
        .unwrap();
        assert_eq!(reparsed.dump(), module.dump());
    }

    #[test]
    fn prints_empty_canonical_operand_name() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let section_name = module.intern(".text").unwrap();
        let section = module
            .add_section(AsmSection::new(
                section_name,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        let mnemonic = module.intern("op").unwrap();
        let empty = module.intern("").unwrap();
        let mut insn = Instruction::new(0, mnemonic);
        insn.operands.push(Operand::Opaque(empty));
        module
            .add_item(section, AsmItem::Instruction(insn), span())
            .unwrap();

        let printed = print(&module).unwrap();
        assert!(printed.contains("opaque(__stratum_name_)"));
        let reparsed = parse(
            &printed,
            stratum_asm::AsmTarget::from_spec(TargetSpec::x86_64()),
        )
        .unwrap();
        assert_eq!(reparsed.dump(), module.dump());
    }
}
