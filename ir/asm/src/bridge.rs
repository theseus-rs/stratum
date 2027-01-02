//! Bidirectional ASM/OIR bridge trait and generic object lowering.

use crate::alloc_prelude::*;
use crate::{
    AddressPolicy, Align, AsmItem, AsmItemId, AsmModule, AsmSection, AsmSectionId, AsmSymbol,
    AsmSymbolId, Data, DataValue, Error, Expr, Fixup, Instruction, InstructionEncoding, Result,
};
use alloc::borrow::Cow;
use alloc::collections::{BTreeMap, BTreeSet};
use stratum_oir::{
    Architecture, BinaryFormat, ELF_EF_AVR_ARCH_AVR2, ELF_EF_AVR_ARCH_AVR3, ELF_EF_AVR_ARCH_AVR5,
    ELF_EF_KVX_KV3_V1_64, ELF_EF_KVX_KV3_V2_64, ElfFacts, ElfSectionAttributesFact,
    ElfSectionGroupFact, ElfSectionTypeFact, Endianness, FormatFacts, ObjectKind, ObjectModule,
    RelocKind, Relocation, RelocationId, Section, SectionId, SectionKind, Segment, SymbolEntry,
    SymbolId, TargetSpec,
};

const MAX_MATERIALIZED_SECTION_BYTES: usize = 64 * 1024 * 1024;
const ELF_SHT_STRTAB: u32 = 3;
const ELF_SHT_HASH: u32 = 5;
const ELF_SHT_DYNAMIC: u32 = 6;
const ELF_SHT_NOTE: u32 = 7;
const ELF_SHT_DYNSYM: u32 = 11;
const ELF_SHT_INIT_ARRAY: u32 = 14;
const ELF_SHT_FINI_ARRAY: u32 = 15;
const ELF_SHT_PREINIT_ARRAY: u32 = 16;
const ELF_SHT_GROUP: u32 = 17;
const ELF_SHT_LLVM_ADDRSIG: u32 = 0x6fff_4c03;
const ELF_SHT_GNU_HASH: u32 = 0x6fff_fff6;
const ELF_SHT_GNU_ATTRIBUTES: u32 = 0x6fff_fff5;
const ELF_SHT_PROCESSOR_ATTRIBUTES: u32 = 0x7000_0003;
const ELF_SHT_MIPS_REGINFO: u32 = 0x7000_0006;
const ELF_SHT_MIPS_OPTIONS: u32 = 0x7000_000d;
const ELF_SHT_MIPS_DWARF: u32 = 0x7000_001e;
const ELF_SHT_MIPS_ABIFLAGS: u32 = 0x7000_002a;
const ELF_SHT_IA64_UNWIND: u32 = 0x7000_0001;
const ELF_SHN_LORESERVE: u16 = 0xff00;

/// Converts between neutral assembly modules ([`AsmModule`]) and neutral object modules
/// ([`ObjectModule`]).
///
/// Implementations are typically constructed by pairing [`ObjectLowering`] with a target-specific
/// [`TargetBackend`]: instruction encoding and decoding live in the target backend, while object
/// container serialization remains in `stratum_oir` codecs.
pub trait AsmBridge {
    /// Lowers assembly sections, instructions, data, symbols, and fixups into OIR.
    ///
    /// # Errors
    ///
    /// Returns an error if the target or requested relocation/section combination cannot be
    /// represented in OIR.
    fn lower_to_oir(&self, module: &AsmModule, format: BinaryFormat) -> Result<ObjectModule>;

    /// Raises OIR executable sections back into assembly where bytes are decodable.
    ///
    /// # Errors
    ///
    /// Returns an error if target-specific disassembly cannot be selected.
    fn raise_from_oir(&self, module: &ObjectModule) -> Result<AsmModule>;
}

/// Instruction-level encoder/decoder backend used by [`ObjectLowering`] to implement
/// [`AsmBridge`].
///
/// Concrete target crates typically wrap [`TableCodecBackend`](crate::TableCodecBackend),
/// [`StaticTargetBackend`](crate::StaticTargetBackend), [`RawByteTargetBackend`](crate::RawByteTargetBackend),
/// or custom encoding logic behind this trait.
pub trait TargetBackend {
    /// Encodes one instruction.
    ///
    /// # Errors
    ///
    /// Returns an error if the instruction is malformed or unsupported by this backend.
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>>;

    /// Encodes one instruction at `address` within its executable address space.
    ///
    /// The default implementation delegates to [`Self::encode_instruction`]. Backends whose
    /// instruction bytes depend on the current address (for example, because an inline table must
    /// be aligned) can override this method without imposing address handling on every backend.
    ///
    /// # Errors
    ///
    /// Returns an error if the instruction is malformed or unsupported by this backend.
    fn encode_instruction_at(
        &self,
        module: &AsmModule,
        instruction: &Instruction,
        address: u64,
    ) -> Result<Vec<u8>> {
        let _ = address;
        self.encode_instruction(module, instruction)
    }

    /// Decodes one instruction from the beginning of `bytes`.
    ///
    /// Returns `Ok(None)` when the byte prefix is not decodable by this backend. Callers should
    /// preserve the undecodable byte as opaque data and continue.
    ///
    /// # Errors
    ///
    /// Returns an error if the byte prefix is recognized but malformed.
    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>>;

    /// Decodes one instruction at `address` within its executable address space.
    ///
    /// The default implementation delegates to [`Self::decode_instruction`].
    ///
    /// # Errors
    ///
    /// Returns an error if the byte prefix is recognized but malformed.
    fn decode_instruction_at(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
        address: u64,
    ) -> Result<Option<(Instruction, usize)>> {
        let _ = address;
        self.decode_instruction(module, bytes)
    }
}

/// Generic [`AsmBridge`] implementation parameterized by a [`TargetBackend`].
///
/// `ObjectLowering` handles section layout, symbol and relocation translation, ELF metadata
/// projection, and executable-section disassembly, delegating only instruction-level encoding and
/// decoding to its [`TargetBackend`].
#[derive(Debug, Clone, Copy)]
pub struct ObjectLowering<B> {
    backend: B,
}

impl<B> ObjectLowering<B> {
    /// Creates a bridge backed by `backend`.
    #[must_use]
    pub const fn new(backend: B) -> Self {
        Self { backend }
    }

    /// Returns the target backend.
    #[must_use]
    pub const fn backend(&self) -> &B {
        &self.backend
    }
}

fn validate_lowered_elf_attributes(
    section: &AsmSection,
    format: BinaryFormat,
    arch: Architecture,
) -> Result<()> {
    let elf = &section.elf;
    if *elf == crate::ElfSectionAttributes::default() {
        return Ok(());
    }
    if format != BinaryFormat::Elf {
        return Err(Error::Unsupported("ELF section attributes require ELF"));
    }
    if matches!(elf.section_type, Some(crate::ElfSectionType::NoBits))
        && section.kind != SectionKind::Bss
        || matches!(elf.section_type, Some(crate::ElfSectionType::ProgBits))
            && section.kind == SectionKind::Bss
    {
        return Err(Error::Unsupported(
            "ELF section type conflicts with section storage kind",
        ));
    }
    validate_lowered_elf_target_section_type(section.elf.section_type, arch)?;
    if elf.processor_flags & !processor_section_flags_mask(arch) != 0
        || elf.large && arch != Architecture::X86_64
    {
        return Err(Error::Unsupported("ELF processor-specific section flags"));
    }
    if elf.strings && !elf.merge
        || elf.merge && elf.entsize == 0
        || !elf.merge && elf.entsize != 0 && !elf_section_type_allows_entry_size(elf.section_type)
        || (elf.link.is_some() || elf.info != 0)
            && !matches!(
                elf.section_type,
                Some(
                    crate::ElfSectionType::Hash
                        | crate::ElfSectionType::Dynamic
                        | crate::ElfSectionType::DynSym
                        | crate::ElfSectionType::GnuHash
                )
            )
    {
        return Err(Error::Unsupported(
            "ELF section attributes are not representable in OIR",
        ));
    }
    Ok(())
}

const fn elf_section_type_allows_entry_size(section_type: Option<crate::ElfSectionType>) -> bool {
    matches!(
        section_type,
        Some(
            crate::ElfSectionType::InitArray
                | crate::ElfSectionType::FiniArray
                | crate::ElfSectionType::PreInitArray
                | crate::ElfSectionType::MipsRegInfo
                | crate::ElfSectionType::MipsAbiFlags
                | crate::ElfSectionType::MipsOptions
                | crate::ElfSectionType::ArmExidx
                | crate::ElfSectionType::Ia64Unwind
                | crate::ElfSectionType::PaRiscUnwind
                | crate::ElfSectionType::Hash
                | crate::ElfSectionType::Dynamic
                | crate::ElfSectionType::DynSym
        )
    )
}

fn validate_lowered_elf_target_section_type(
    section_type: Option<crate::ElfSectionType>,
    arch: Architecture,
) -> Result<()> {
    if matches!(
        section_type,
        Some(
            crate::ElfSectionType::MipsRegInfo
                | crate::ElfSectionType::MipsAbiFlags
                | crate::ElfSectionType::MipsOptions
                | crate::ElfSectionType::MipsDwarf
        )
    ) && !matches!(arch, Architecture::Mips | Architecture::Mips64)
    {
        return Err(Error::Unsupported("MIPS ABI section requires MIPS"));
    }
    let wrong_unwind_target = match section_type {
        Some(crate::ElfSectionType::X8664Unwind) => arch != Architecture::X86_64,
        Some(crate::ElfSectionType::ArmExidx) => arch != Architecture::Arm,
        Some(crate::ElfSectionType::Ia64Unwind) => arch != Architecture::Ia64,
        Some(crate::ElfSectionType::PaRiscUnwind) => !is_parisc_arch(arch),
        _ => false,
    };
    if wrong_unwind_target {
        return Err(Error::Unsupported(
            "processor unwind section does not match the assembly target",
        ));
    }
    Ok(())
}

#[derive(Debug)]
struct PendingElfGroup {
    signature: stratum_arena::Symbol,
    comdat: bool,
    members: Vec<SectionId>,
    section: Option<SectionId>,
    signature_symbol: Option<SymbolId>,
    signature_owned: bool,
    inserts_or_rebinds_local_signature: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum PendingElfGroupKey {
    Exact(AsmSymbolId),
    Name(stratum_arena::Symbol),
}

fn group_signature_becomes_local(symbol: &AsmSymbol) -> bool {
    symbol.binding != stratum_oir::SymbolBinding::Local
        && symbol.section.is_none()
        && !symbol.flags.common
        && symbol.offset == 0
        && symbol.size == 0
        && symbol.kind == stratum_oir::SymbolKind::None
}

fn lowered_linked_section(
    module: &AsmModule,
    section_map: &IdMap<AsmSection, SectionId>,
    sections_by_name: &BTreeMap<stratum_arena::Symbol, Option<AsmSectionId>>,
    canonical_name: stratum_arena::Symbol,
    exact: Option<AsmSectionId>,
    error: &'static str,
) -> Result<SectionId> {
    let _ = module.resolve(canonical_name)?;
    let target = if let Some(exact) = exact {
        let section = module.get_section(exact).ok_or(Error::UnknownSection)?;
        if section.name != canonical_name {
            return Err(Error::Malformed("ELF section identity/name mismatch"));
        }
        exact
    } else {
        sections_by_name
            .get(&canonical_name)
            .copied()
            .flatten()
            .ok_or(Error::Malformed(error))?
    };
    section_map.get(target)
}

fn lowered_group_payload(
    members: &[SectionId],
    comdat: bool,
    endian: Endianness,
) -> Result<Vec<u8>> {
    let words = members
        .len()
        .checked_add(1)
        .ok_or(Error::ValueOutOfRange("ELF section group"))?;
    let mut data = Vec::new();
    data.try_reserve_exact(
        words
            .checked_mul(4)
            .ok_or(Error::ValueOutOfRange("ELF section group"))?,
    )
    .ok()
    .ok_or(Error::ValueOutOfRange("ELF section group"))?;
    append_group_word(&mut data, u32::from(comdat), endian);
    for member in members {
        append_group_word(
            &mut data,
            u32::try_from(member.index() + 1)
                .map_err(|_| Error::ValueOutOfRange("ELF section group member"))?,
            endian,
        );
    }
    Ok(data)
}

fn append_group_word(data: &mut Vec<u8>, word: u32, endian: Endianness) {
    match endian {
        Endianness::Little => data.extend_from_slice(&word.to_le_bytes()),
        Endianness::Big => data.extend_from_slice(&word.to_be_bytes()),
    }
}

impl<B: TargetBackend> AsmBridge for ObjectLowering<B> {
    #[expect(
        clippy::too_many_lines,
        reason = "lowering validates coordinated section, symbol, fixup, and format metadata"
    )]
    fn lower_to_oir(&self, module: &AsmModule, format: BinaryFormat) -> Result<ObjectModule> {
        let spec = target_spec(module)?;
        let elf_header_flags = projected_elf_header_flags(module, format, spec)?;
        for (_, symbol) in module.symbols() {
            validate_symbol_format_semantics(
                symbol.kind,
                symbol.binding,
                symbol.flags.elf_type,
                symbol.flags.elf_other,
                format,
            )?;
        }
        for (_, section) in module.sections() {
            validate_lowered_elf_attributes(section, format, spec.arch)?;
        }
        let mut object = ObjectModule::new(format, spec);
        let kind = if module.object_kind() == ObjectKind::Relocatable
            && module
                .sections()
                .any(|(_, section)| matches!(section.address, AddressPolicy::Fixed(_)))
        {
            ObjectKind::Executable
        } else {
            module.object_kind()
        };
        if kind != ObjectKind::Relocatable
            && module
                .sections()
                .any(|(_, section)| section.elf.group.is_some())
        {
            return Err(Error::Unsupported(
                "ELF section groups require a relocatable object",
            ));
        }
        object.set_kind(kind);
        if let Some(entry) = module.entry() {
            object.set_entry(entry);
        }
        if let Some(template) = module.tls_template() {
            if format != BinaryFormat::Elf {
                return Err(Error::Unsupported("TLS template metadata requires ELF"));
            }
            object.set_tls_template(template);
        }
        let mut section_map = IdMap::<AsmSection, SectionId>::new(module.section_count());
        let mut item_offsets = IdMap::<AsmItem, u64>::new(module.item_count());
        let mut item_sizes = IdMap::<AsmItem, u64>::new(module.item_count());
        let mut label_offsets = IdMap::<AsmSymbol, u64>::new(module.symbol_count());
        let mut materialization_remaining = MAX_MATERIALIZED_SECTION_BYTES;
        let mut elf_section_types = Vec::new();
        let mut elf_section_attributes = Vec::new();
        let mut have_nonempty_llvm_addrsig = false;
        let mut sections_by_name = BTreeMap::new();
        let mut symbol_name_counts = BTreeMap::new();
        let mut first_symbols_by_name = BTreeMap::new();
        let mut tls_sections = BTreeSet::new();
        let mut have_nonlocal_symbols = false;
        let mut item_memberships = BTreeSet::new();
        let lowering_fixups = LoweringFixupIndex::new(module);
        for (section_id, section) in module.sections() {
            sections_by_name
                .entry(section.name)
                .and_modify(|target| *target = None)
                .or_insert(Some(section_id));
            for item in &section.items {
                item_memberships.insert((section_id, *item));
            }
        }
        for (symbol_id, symbol) in module.symbols() {
            let count = symbol_name_counts.entry(symbol.name).or_insert(0_usize);
            *count = count.saturating_add(1);
            first_symbols_by_name
                .entry(symbol.name)
                .or_insert(symbol_id);
            have_nonlocal_symbols |= symbol.binding != stratum_oir::SymbolBinding::Local;
            if symbol.kind == stratum_oir::SymbolKind::Tls
                && let Some(section) = symbol.section
            {
                tls_sections.insert(section);
            }
        }

        for (section_id, section) in module.sections() {
            let mut state = LowerSectionState {
                fixups: &lowering_fixups,
                item_offsets: &mut item_offsets,
                item_sizes: &mut item_sizes,
                label_offsets: &mut label_offsets,
                materialization_remaining: &mut materialization_remaining,
            };
            let lowered = self.lower_section(module, section, &mut state)?;
            have_nonempty_llvm_addrsig |= section.elf.section_type
                == Some(crate::ElfSectionType::LlvmAddrsig)
                && lowered.size != 0;
            let name = object.intern(module.resolve(section.name)?)?;
            let mut flags = section.flags;
            if tls_sections.contains(&section_id) {
                flags.tls = true;
            }
            let object_section = Section {
                name,
                kind: section.kind,
                address: section_address(section.address),
                align: section.align,
                flags,
                size: lowered.size,
                data: lowered.data,
            };
            let id = object.add_section(object_section)?;
            section_map.insert(section_id, id);
            let explicit_type = lowered_elf_section_type(section.elf.section_type);
            if let Some(section_type) = explicit_type {
                elf_section_types
                    .try_reserve(1)
                    .ok()
                    .ok_or(Error::ValueOutOfRange("ELF section type facts"))?;
                elf_section_types.push(ElfSectionTypeFact {
                    section: id,
                    section_type,
                });
            }
        }

        for (section_id, section) in module.sections() {
            let elf = section.elf;
            if elf.merge
                || elf.entsize != 0
                || elf.link_order.is_some()
                || elf.info_link.is_some()
                || elf.link.is_some()
                || elf.info != 0
                || elf.exclude
                || elf.retain
                || elf.large
                || elf.processor_flags != 0
            {
                let link_order = if let Some(link_name) = elf.link_order {
                    Some(lowered_linked_section(
                        module,
                        &section_map,
                        &sections_by_name,
                        link_name,
                        module.elf_link_order_section(section_id),
                        "ELF link-order target section",
                    )?)
                } else {
                    None
                };
                let info_link = if let Some(info_name) = elf.info_link {
                    Some(lowered_linked_section(
                        module,
                        &section_map,
                        &sections_by_name,
                        info_name,
                        module.elf_info_link_section(section_id),
                        "ELF sh_info target section",
                    )?)
                } else {
                    None
                };
                let link = if let Some(link_name) = elf.link {
                    Some(lowered_linked_section(
                        module,
                        &section_map,
                        &sections_by_name,
                        link_name,
                        module.elf_link_section(section_id),
                        "ELF sh_link target section",
                    )?)
                } else {
                    None
                };
                elf_section_attributes
                    .try_reserve(1)
                    .ok()
                    .ok_or(Error::ValueOutOfRange("ELF section attribute facts"))?;
                elf_section_attributes.push(ElfSectionAttributesFact {
                    section: section_map.get(section_id)?,
                    merge: elf.merge,
                    strings: elf.strings,
                    entry_size: elf.entsize,
                    link_order,
                    info_link,
                    link,
                    info: elf.info,
                    exclude: elf.exclude,
                    retain: elf.retain,
                    large: elf.large,
                    processor_flags: elf.processor_flags,
                });
            }
        }

        for segment in module.segments() {
            let name = object.intern(module.resolve(segment.name)?)?;
            let mut sections = fallible_vec(segment.sections.len(), "segment sections")?;
            for section in &segment.sections {
                sections.push(section_map.get(*section)?);
            }
            object.add_segment(Segment {
                name,
                address: segment.address,
                vm_size: segment.vm_size,
                flags: segment.flags,
                sections,
            });
        }

        let mut pending_groups: Vec<PendingElfGroup> = Vec::new();
        let mut pending_group_positions: BTreeMap<PendingElfGroupKey, usize> = BTreeMap::new();
        for (asm_section, section) in module.sections() {
            let Some(group) = section.elf.group else {
                continue;
            };
            let member = section_map.get(asm_section)?;
            let signature_owned = module.elf_group_signature_owned(asm_section);
            let exact_signature = module.elf_group_signature_symbol(asm_section);
            if signature_owned {
                debug_assert!(exact_signature.is_some());
            }
            let key = if let Some(signature) = exact_signature {
                let symbol = module.get_symbol(signature).ok_or(Error::UnknownSymbol)?;
                debug_assert_eq!(symbol.name, group.signature);
                PendingElfGroupKey::Exact(signature)
            } else {
                if symbol_name_counts
                    .get(&group.signature)
                    .is_some_and(|count| *count > 1)
                {
                    return Err(Error::Malformed("ambiguous ELF group signature symbol"));
                }
                if let Some(symbol) = first_symbols_by_name.get(&group.signature) {
                    PendingElfGroupKey::Exact(*symbol)
                } else {
                    PendingElfGroupKey::Name(group.signature)
                }
            };
            let inserts_or_rebinds_local_signature = match key {
                PendingElfGroupKey::Exact(symbol) => {
                    signature_owned && group_signature_becomes_local(module.symbol(symbol))
                }
                PendingElfGroupKey::Name(_) => true,
            };
            if let Some(position) = pending_group_positions.get(&key).copied() {
                let existing = pending_groups
                    .get_mut(position)
                    .ok_or(Error::Malformed("ELF section group index"))?;
                if existing.comdat != group.comdat {
                    return Err(Error::Malformed("inconsistent ELF group COMDAT flag"));
                }
                if existing.signature_owned != signature_owned {
                    return Err(Error::Malformed(
                        "inconsistent ELF group signature ownership",
                    ));
                }
                existing.inserts_or_rebinds_local_signature |= inserts_or_rebinds_local_signature;
                existing
                    .members
                    .try_reserve(1)
                    .ok()
                    .ok_or(Error::ValueOutOfRange("ELF section group members"))?;
                existing.members.push(member);
                continue;
            }
            pending_groups
                .try_reserve(1)
                .ok()
                .ok_or(Error::ValueOutOfRange("ELF section groups"))?;
            let position = pending_groups.len();
            pending_groups.push(PendingElfGroup {
                signature: group.signature,
                comdat: group.comdat,
                members: vec![member],
                section: None,
                signature_symbol: None,
                signature_owned,
                inserts_or_rebinds_local_signature,
            });
            pending_group_positions.insert(key, position);
        }
        if have_nonempty_llvm_addrsig
            && pending_groups
                .iter()
                .any(|group| group.inserts_or_rebinds_local_signature)
            && have_nonlocal_symbols
        {
            return Err(Error::Unsupported(
                "synthetic ELF group signature shifts LLVM address-significance indices",
            ));
        }
        if have_nonempty_llvm_addrsig
            && have_nonlocal_symbols
            && module.fixups().any(|(fixup_id, fixup)| {
                module.fixup_symbol(fixup_id).is_none()
                    && matches!(&fixup.target, Expr::SectionOffset { .. })
            })
        {
            return Err(Error::Unsupported(
                "synthetic ELF section symbol shifts LLVM address-significance indices",
            ));
        }
        for group in &mut pending_groups {
            let data = lowered_group_payload(&group.members, group.comdat, spec.endian)?;
            let size = u64::try_from(data.len())
                .ok()
                .ok_or(Error::ValueOutOfRange("ELF section group"))?;
            let name = object.intern(".group")?;
            let group_section = object.add_section(Section {
                name,
                kind: SectionKind::Other,
                address: 0,
                align: 4,
                flags: stratum_oir::SectionFlags::none(),
                size,
                data,
            })?;
            group.section = Some(group_section);
            elf_section_types
                .try_reserve(1)
                .ok()
                .ok_or(Error::ValueOutOfRange("ELF section type facts"))?;
            elf_section_types.push(ElfSectionTypeFact {
                section: group_section,
                section_type: ELF_SHT_GROUP,
            });
        }

        let mut symbol_map = IdMap::<AsmSymbol, SymbolId>::new(module.symbol_count());
        for (symbol_id, symbol) in module.symbols() {
            let mut lowered = lower_symbol(
                module,
                &mut object,
                symbol,
                symbol_id,
                &section_map,
                &label_offsets,
            )?;
            let exact_group = pending_group_positions
                .get(&PendingElfGroupKey::Exact(symbol_id))
                .copied();
            let named_group = pending_group_positions
                .get(&PendingElfGroupKey::Name(symbol.name))
                .copied();
            let defining_group = exact_group.or(named_group);
            if let Some(position) = defining_group {
                let group = pending_groups
                    .get(position)
                    .ok_or(Error::Malformed("ELF section group index"))?;
                let group_section = group
                    .section
                    .ok_or(Error::Malformed("missing lowered ELF group section"))?;
                if group.signature_owned
                    && lowered.section.is_none()
                    && !lowered.flags.common
                    && lowered.value == 0
                    && lowered.size == 0
                    && lowered.kind == stratum_oir::SymbolKind::None
                {
                    lowered.section = Some(group_section);
                    lowered.flags.undefined = false;
                    lowered.flags.imported = false;
                    lowered.binding = stratum_oir::SymbolBinding::Local;
                } else if group.signature_owned {
                    return Err(Error::Unsupported(
                        "owned ELF group signature has noncanonical symbol metadata",
                    ));
                }
            }
            let id = object.add_symbol(lowered)?;
            for position in [exact_group, named_group].into_iter().flatten() {
                let group = pending_groups
                    .get_mut(position)
                    .ok_or(Error::Malformed("ELF section group index"))?;
                group.signature_symbol.get_or_insert(id);
            }
            symbol_map.insert(symbol_id, id);
        }
        let mut elf_section_groups = Vec::new();
        for group in &mut pending_groups {
            let group_section = group
                .section
                .ok_or(Error::Malformed("missing lowered ELF group section"))?;
            let signature = if let Some(signature) = group.signature_symbol {
                signature
            } else {
                let name = object.intern(module.resolve(group.signature)?)?;
                let signature = object.add_symbol(SymbolEntry {
                    name,
                    value: 0,
                    size: 0,
                    section: Some(group_section),
                    kind: stratum_oir::SymbolKind::None,
                    binding: stratum_oir::SymbolBinding::Local,
                    flags: stratum_oir::SymbolFlags::none(),
                })?;
                group.signature_symbol = Some(signature);
                signature
            };
            elf_section_groups
                .try_reserve(1)
                .ok()
                .ok_or(Error::ValueOutOfRange("ELF section group facts"))?;
            elf_section_groups.push(ElfSectionGroupFact {
                section: group_section,
                signature,
                members: group.members.clone(),
                comdat: group.comdat,
            });
        }
        if format == BinaryFormat::Elf
            && (module.has_explicit_elf_header_flags()
                || elf_header_flags != 0
                || !elf_section_types.is_empty()
                || !elf_section_attributes.is_empty())
        {
            object.set_format_facts(FormatFacts::Elf(ElfFacts {
                header_flags: elf_header_flags,
                section_types: elf_section_types,
                section_attributes: elf_section_attributes,
                section_groups: elf_section_groups,
            }));
        }
        let mut section_symbols = IdMap::<AsmSection, SymbolId>::new(module.section_count());
        for (symbol_id, symbol) in module.symbols() {
            if symbol.kind == stratum_oir::SymbolKind::Section
                && symbol.binding == stratum_oir::SymbolBinding::Local
                && let Some(section) = symbol.section
                && section_symbols.try_get(section).is_none()
            {
                section_symbols.insert(section, symbol_map.get(symbol_id)?);
            }
        }
        let fixup_context = LowerFixupContext {
            symbols_by_name: &first_symbols_by_name,
            symbol_map: &symbol_map,
            section_map: &section_map,
        };

        for (fixup_id, fixup) in module.fixups() {
            let section = section_map.get(fixup.section)?;
            if !item_memberships.contains(&(fixup.section, fixup.item)) {
                return Err(Error::Malformed("fixup item is not in its section"));
            }
            let item_offset = item_offsets.get(fixup.item)?;
            let item_size = item_sizes.get(fixup.item)?;
            let riscv_align = is_riscv_align_fixup(spec, format, fixup);
            let scalar_difference =
                scalar_difference_relocation_types(spec, format, fixup.kind, fixup.width);
            if fixup.width == 0 && !riscv_align {
                return Err(Error::Malformed("fixup width is zero"));
            }
            if riscv_align
                && (fixup.target != Expr::Integer(0)
                    || module.fixup_explicit_addend(fixup_id) != Some(true)
                    || module.fixup_pc_relative(fixup_id).is_some())
            {
                return Err(Error::Malformed("invalid RISC-V ALIGN fixup"));
            }
            let (relocation_kind, refined_pc_relative) =
                refine_relocation_kind(spec, format, fixup.kind, fixup.width);
            if scalar_difference.is_none()
                && relocation_kind
                    .field_width()
                    .is_some_and(|expected| fixup.width != expected)
            {
                return Err(Error::Malformed(
                    "fixup width does not match relocation kind",
                ));
            }
            let item_fixup_end = fixup
                .offset
                .checked_add(u64::from(fixup.width))
                .ok_or(Error::ValueOutOfRange("fixup range"))?;
            if item_fixup_end > item_size {
                return Err(Error::ValueOutOfRange("fixup range"));
            }
            let fixup_start = item_offset
                .checked_add(fixup.offset)
                .ok_or(Error::ValueOutOfRange("fixup range"))?;
            let fixup_end = fixup_start
                .checked_add(u64::from(fixup.width))
                .ok_or(Error::ValueOutOfRange("fixup range"))?;
            if fixup_end > object.section(section).size {
                return Err(Error::ValueOutOfRange("fixup range"));
            }
            let section_target = Expr::SectionOffset {
                section: fixup.section,
                offset: 0,
            };
            let (symbol, target_addend) = lower_fixup_symbol_indexed(
                module,
                fixup_id,
                &fixup_context,
                &mut section_symbols,
                &mut object,
                if riscv_align {
                    &section_target
                } else {
                    &fixup.target
                },
            )?;
            let effective_addend = fixup
                .addend
                .checked_add(target_addend)
                .ok_or(Error::ValueOutOfRange("fixup addend"))?;
            if riscv_align {
                let padding = u64::try_from(effective_addend)
                    .map_err(|_| Error::ValueOutOfRange("RISC-V ALIGN fixup addend"))?;
                let end = fixup_start
                    .checked_add(padding)
                    .ok_or(Error::ValueOutOfRange("RISC-V ALIGN fixup range"))?;
                if padding == 0 || end > object.section(section).size {
                    return Err(Error::Malformed("RISC-V ALIGN fixup range"));
                }
            }
            let source_explicit_addend = module.fixup_explicit_addend(fixup_id);
            let explicit_addend = compatible_explicit_addend(format, source_explicit_addend)
                .or_else(|| default_elf_explicit_addend(spec, format));
            if let Some(types) = scalar_difference {
                if explicit_addend != Some(true) {
                    return Err(Error::Unsupported(
                        "scalar symbol-difference relocations require explicit addends",
                    ));
                }
                let request = ScalarDifferenceRequest {
                    asm_section: fixup.section,
                    object_section: section,
                    offset: fixup_start,
                    width: fixup.width,
                    add: (symbol, effective_addend),
                    types,
                };
                let lowered = add_lowered_scalar_difference(
                    &fixup_context,
                    &mut section_symbols,
                    &mut object,
                    request,
                );
                lowered?;
                continue;
            }
            let mut relocation = Relocation {
                section,
                offset: fixup_start,
                symbol,
                kind: relocation_kind,
                addend: effective_addend,
            };
            if explicit_addend == Some(false) {
                materialize_implicit_addend(
                    &mut object,
                    &relocation,
                    fixup.width,
                    effective_addend,
                )?;
                relocation.addend = 0;
            }
            let pc_relative = module.fixup_pc_relative(fixup_id).or(refined_pc_relative);
            let relocation_id = if riscv_align {
                object.add_relocation(relocation)?
            } else if let Some(pc_relative) = pc_relative {
                object.add_format_relocation(relocation, fixup.width, pc_relative)?
            } else {
                object.add_relocation_with_width(relocation, fixup.width)?
            };
            if let Some(explicit_addend) = explicit_addend {
                object.set_relocation_explicit_addend(relocation_id, explicit_addend)?;
            }
        }

        *object.debug_mut() = module.debug().clone();
        Ok(object)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "raising preserves section, symbol, label, item, and relocation identity together"
    )]
    #[expect(
        clippy::renamed_function_params,
        reason = "distinguishes input ObjectModule from constructed AsmModule"
    )]
    fn raise_from_oir(&self, object: &ObjectModule) -> Result<AsmModule> {
        validate_raise_input(object)?;
        let elf_index = RaisedElfIndex::new(object);
        let mut module = AsmModule::from_target_spec(object.target());
        module.set_object_kind(object.kind());
        if let Some(facts) = object.elf() {
            module.set_elf_header_flags(facts.header_flags);
        }
        restore_raised_target_mode(&mut module, object)?;
        if let Some(entry) = object.entry() {
            module.set_entry(entry);
        }
        if let Some(template) = object.tls_template() {
            module.set_tls_template(template);
        }
        let mut section_map =
            IdMap::<Section, AsmSectionId>::try_new(object.section_count(), "raised section map")?;

        for (object_section_id, object_section) in object.sections() {
            if elf_index.is_group_section(object_section_id) {
                continue;
            }
            let name = module.intern(object.resolve(object_section.name)?)?;
            let mut section = AsmSection::new(
                name,
                object_section.kind,
                object_section.align,
                object_section.flags,
            );
            if let Some(section_type) =
                raised_elf_section_type(object, elf_index.section_type(object_section_id))
            {
                section.elf.section_type = Some(section_type);
            }
            if let Some(attributes) = elf_index.attributes(object_section_id) {
                section.elf.merge = attributes.merge;
                section.elf.strings = attributes.strings;
                section.elf.entsize = attributes.entry_size;
                section.elf.exclude = attributes.exclude;
                section.elf.retain = attributes.retain;
                section.elf.large = attributes.large;
                section.elf.processor_flags = attributes.processor_flags;
                if let Some(linked) = attributes.link_order {
                    let target = find_object_section(object, linked)
                        .ok_or(Error::Malformed("ELF link-order target section"))?;
                    section.elf.link_order = Some(module.intern(object.resolve(target.name)?)?);
                }
                if let Some(linked) = attributes.info_link {
                    let target = find_object_section(object, linked)
                        .ok_or(Error::Malformed("ELF sh_info target section"))?;
                    section.elf.info_link = Some(module.intern(object.resolve(target.name)?)?);
                }
                if let Some(linked) = attributes.link {
                    let target = find_object_section(object, linked)
                        .ok_or(Error::Malformed("ELF sh_link target section"))?;
                    section.elf.link = Some(module.intern(object.resolve(target.name)?)?);
                }
                section.elf.info = attributes.info;
            }
            if let Some(group) = elf_index.group_for_member(object_section_id) {
                let signature = object.symbol(group.signature);
                section.elf.group = Some(crate::ElfSectionGroup {
                    signature: module.intern(object.resolve(signature.name)?)?,
                    comdat: group.comdat,
                });
            }
            section.address = if object.kind() == ObjectKind::Relocatable {
                AddressPolicy::Relocatable
            } else {
                AddressPolicy::Fixed(object_section.address)
            };
            let asm_section = module.add_section(section)?;
            section_map.insert(object_section_id, asm_section);
        }

        for (object_section_id, _) in object.sections() {
            if elf_index.is_group_section(object_section_id) {
                continue;
            }
            let Some(attributes) = elf_index.attributes(object_section_id) else {
                continue;
            };
            let section = section_map.get(object_section_id)?;
            if let Some(target) = attributes.link_order {
                module.set_elf_link_order_section(section, Some(section_map.get(target)?))?;
            }
            if let Some(target) = attributes.info_link {
                module.set_elf_info_link_section(section, Some(section_map.get(target)?))?;
            }
            if let Some(target) = attributes.link {
                module.set_elf_link_section(section, Some(section_map.get(target)?))?;
            }
        }

        for segment in object.segments() {
            let name = module.intern(object.resolve(segment.name)?)?;
            let mut sections = fallible_vec(segment.sections.len(), "raised segment sections")?;
            for section in &segment.sections {
                sections.push(section_map.get(*section)?);
            }
            module.add_segment(crate::AsmSegment {
                name,
                address: segment.address,
                vm_size: segment.vm_size,
                flags: segment.flags,
                sections,
            });
        }

        let mut symbol_map =
            IdMap::<SymbolEntry, AsmSymbolId>::try_new(object.symbol_count(), "raised symbol map")?;
        let mut labels_by_section: BTreeMap<AsmSectionId, Vec<(u64, AsmSymbolId)>> =
            BTreeMap::new();
        for (object_symbol_id, symbol) in object.symbols() {
            let source_name = object.resolve(symbol.name)?;
            let name = module.intern(source_name)?;
            let section = match symbol.section {
                Some(id) if elf_index.is_group_section(id) => None,
                Some(id) => Some(section_map.get(id)?),
                None => None,
            };
            let offset = raised_symbol_offset(object, symbol)?;
            let asm_symbol = AsmSymbol {
                name,
                section,
                offset,
                size: symbol.size,
                kind: symbol.kind,
                binding: symbol.binding,
                flags: symbol.flags,
            };
            let label_offset = raised_label_offset(object, &asm_symbol);
            let symbol_id = module.add_symbol(asm_symbol)?;
            symbol_map.insert(object_symbol_id, symbol_id);
            if let Some(section) = section.filter(|_| !source_name.is_empty()) {
                let labels = labels_by_section.entry(section).or_default();
                labels
                    .try_reserve(1)
                    .ok()
                    .ok_or(Error::ValueOutOfRange("raised labels"))?;
                labels.push((label_offset, symbol_id));
            }
        }
        for labels in labels_by_section.values_mut() {
            labels.sort_by_key(|(offset, _)| *offset);
        }
        for (object_section_id, _) in object.sections() {
            if elf_index.is_group_section(object_section_id) {
                continue;
            }
            let Some(group) = elf_index.group_for_member(object_section_id) else {
                continue;
            };
            let section = section_map.get(object_section_id)?;
            let signature = symbol_map.get(group.signature)?;
            module.set_elf_group_signature_symbol(section, Some(signature))?;
            let owned = object.symbol(group.signature).section == Some(group.section);
            module.set_elf_group_signature_owned(section, owned)?;
        }

        let mut relocations_by_section: BTreeMap<SectionId, Vec<(RelocationId, &Relocation)>> =
            BTreeMap::new();
        for (relocation_id, relocation) in object.relocations() {
            let relocations = relocations_by_section
                .entry(relocation.section)
                .or_default();
            relocations
                .try_reserve(1)
                .ok()
                .ok_or(Error::ValueOutOfRange("raised relocation index"))?;
            relocations.push((relocation_id, relocation));
        }

        let mut raised_items = Vec::new();
        raised_items
            .try_reserve_exact(object.section_count())
            .ok()
            .ok_or(Error::ValueOutOfRange("raised item metadata"))?;
        for (object_section_id, object_section) in object.sections() {
            if elf_index.is_group_section(object_section_id) {
                continue;
            }
            let asm_section = section_map.get(object_section_id)?;
            let mut relocation_ranges = Vec::new();
            let section_relocations = relocations_by_section
                .get(&object_section_id)
                .map_or(&[][..], Vec::as_slice);
            for &(relocation_id, relocation) in section_relocations {
                let width = raised_relocation_width(object, relocation_id, relocation)?;
                let end = relocation
                    .offset
                    .checked_add(u64::from(width))
                    .ok_or(Error::ValueOutOfRange("relocation range"))?;
                if end > object_section.size {
                    return Err(Error::Malformed("relocation range exceeds section"));
                }
                relocation_ranges
                    .try_reserve(1)
                    .ok()
                    .ok_or(Error::ValueOutOfRange("raised relocation ranges"))?;
                relocation_ranges.push(RelocationRange {
                    start: relocation.offset,
                    end,
                });
            }
            let relocation_ranges = RelocationRangeIndex::new(relocation_ranges)?;
            let mut labels = labels_by_section.remove(&asm_section).unwrap_or_default();
            labels.retain(|(offset, _)| !relocation_ranges.contains_interior(*offset));
            let raised = self.raise_section_items(
                &mut module,
                asm_section,
                object_section,
                &labels,
                &relocation_ranges,
                &mut raised_items,
            );
            raised?;
        }

        let raised_items_by_section = index_raised_items(&raised_items)?;
        for (relocation_id, relocation) in object.relocations() {
            let section = section_map.get(relocation.section)?;
            let owner = raised_item_owner(&raised_items_by_section, section, relocation.offset)
                .ok_or(Error::Malformed("relocation is outside section items"))?;
            let width = raised_relocation_width(object, relocation_id, relocation)?;
            let owner_offset = relocation
                .offset
                .checked_sub(owner.start)
                .ok_or(Error::ValueOutOfRange("relocation offset"))?;
            let source_explicit_addend = object.relocation_explicit_addend(relocation_id);
            let addend = if source_explicit_addend == Some(false) {
                let raw = read_implicit_field(object, relocation, width)?;
                let neutral = neutral_implicit_addend(object, relocation, width, raw)?;
                if !preserves_encoded_implicit_field(object, relocation, width)? {
                    let endian = object.target().endian;
                    let mask = implicit_relocation_bit_mask(object, relocation, width, raw)?;
                    let cleared = clear_raised_relocation_field(
                        &mut module,
                        owner.item,
                        owner_offset,
                        width,
                        endian,
                        mask,
                    );
                    cleared?;
                }
                neutral
            } else {
                relocation.addend
            };
            let riscv_align = is_riscv_align_relocation(object, relocation);
            let fixup = Fixup {
                section,
                item: owner.item,
                offset: owner_offset,
                width,
                target: if riscv_align {
                    Expr::Integer(0)
                } else {
                    let symbol_id = symbol_map.get(relocation.symbol)?;
                    Expr::Symbol(module.symbol(symbol_id).name)
                },
                kind: relocation.kind,
                addend,
            };
            let added_fixup = if riscv_align {
                module.add_fixup(fixup)
            } else {
                let symbol_id = symbol_map.get(relocation.symbol)?;
                module.add_fixup_for_symbol(fixup, symbol_id)
            };
            let fixup_id = added_fixup?;
            if let Some(pc_relative) = object.relocation_pc_relative(relocation_id) {
                module.set_fixup_pc_relative(fixup_id, pc_relative)?;
            }
            if let Some(explicit_addend) = source_explicit_addend {
                module.set_fixup_explicit_addend(fixup_id, explicit_addend)?;
            }
        }

        *module.debug_mut() = object.debug().clone();
        Ok(module)
    }
}

/// Drops explicit-addend provenance when lowering into implicit-only container formats.
///
/// Keeping `Some(true)` from an ELF RELA source would make PE and Mach-O writers reject an
/// otherwise representable relocation. `None` deliberately asks those writers to materialize the
/// neutral relocation addend into the field. A source-native implicit field remains `Some(false)`
/// so lowering can rematerialize its normalized addend using the destination format's rules.
const fn compatible_explicit_addend(format: BinaryFormat, source: Option<bool>) -> Option<bool> {
    match (format, source) {
        (BinaryFormat::MachO | BinaryFormat::Pe, Some(true)) => None,
        _ => source,
    }
}

fn is_riscv_align_fixup(spec: TargetSpec, format: BinaryFormat, fixup: &Fixup) -> bool {
    format == BinaryFormat::Elf
        && matches!(spec.arch, Architecture::Riscv32 | Architecture::Riscv64)
        && matches!(fixup.kind, RelocKind::Other(43))
        && fixup.width == 0
}

fn is_riscv_align_relocation(object: &ObjectModule, relocation: &Relocation) -> bool {
    object.format() == BinaryFormat::Elf
        && matches!(
            object.target().arch,
            Architecture::Riscv32 | Architecture::Riscv64
        )
        && matches!(relocation.kind, RelocKind::Other(43))
}

const fn scalar_difference_relocation_types(
    spec: TargetSpec,
    format: BinaryFormat,
    kind: RelocKind,
    width: u8,
) -> Option<(u32, u32)> {
    if !matches!(format, BinaryFormat::Elf)
        || !matches!(
            (kind, width),
            (RelocKind::Relative32, 1 | 2 | 4) | (RelocKind::Relative64, 8)
        )
    {
        return None;
    }
    match (spec.arch, width) {
        (Architecture::Riscv32 | Architecture::Riscv64, 1) => Some((33, 37)),
        (Architecture::Riscv32 | Architecture::Riscv64, 2) => Some((34, 38)),
        (Architecture::Riscv32 | Architecture::Riscv64, 4) => Some((35, 39)),
        (Architecture::Riscv32 | Architecture::Riscv64, 8) => Some((36, 40)),
        (Architecture::LoongArch32 | Architecture::LoongArch64, 1) => Some((47, 52)),
        (Architecture::LoongArch32 | Architecture::LoongArch64, 2) => Some((48, 53)),
        (Architecture::LoongArch32 | Architecture::LoongArch64, 4) => Some((50, 55)),
        (Architecture::LoongArch32 | Architecture::LoongArch64, 8) => Some((51, 56)),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy)]
struct ScalarDifferenceRequest {
    asm_section: AsmSectionId,
    object_section: SectionId,
    offset: u64,
    width: u8,
    add: (SymbolId, i64),
    types: (u32, u32),
}

fn add_lowered_scalar_difference(
    context: &LowerFixupContext<'_>,
    section_symbols: &mut IdMap<AsmSection, SymbolId>,
    object: &mut ObjectModule,
    request: ScalarDifferenceRequest,
) -> Result<()> {
    let (place_symbol, place_addend) = lower_section_offset_symbol(
        context,
        section_symbols,
        object,
        request.asm_section,
        request.offset,
    )?;
    add_scalar_difference_relocations(
        object,
        request.object_section,
        request.offset,
        request.width,
        request.add,
        (place_symbol, place_addend),
        request.types,
    )
}

fn add_scalar_difference_relocations(
    object: &mut ObjectModule,
    section: SectionId,
    offset: u64,
    width: u8,
    add: (SymbolId, i64),
    subtract: (SymbolId, i64),
    types: (u32, u32),
) -> Result<()> {
    for ((symbol, addend), raw) in [(add, types.0), (subtract, types.1)] {
        let relocation = object.add_relocation_with_width(
            Relocation {
                section,
                offset,
                symbol,
                kind: RelocKind::Other(raw),
                addend,
            },
            width,
        )?;
        object.set_relocation_explicit_addend(relocation, true)?;
    }
    Ok(())
}

fn raised_relocation_width(
    object: &ObjectModule,
    relocation_id: RelocationId,
    relocation: &Relocation,
) -> Result<u8> {
    if let Some(width) = object.relocation_width(relocation_id) {
        return Ok(width);
    }
    if !is_riscv_align_relocation(object, relocation)
        || object.relocation_explicit_addend(relocation_id) != Some(true)
    {
        return Err(Error::Unsupported("object relocation width is unknown"));
    }
    let symbol = object.symbol(relocation.symbol);
    if symbol.section != Some(relocation.section)
        || symbol.kind != stratum_oir::SymbolKind::Section
        || symbol.binding != stratum_oir::SymbolBinding::Local
    {
        return Err(Error::Malformed("RISC-V ALIGN relocation symbol"));
    }
    let padding = u64::try_from(relocation.addend)
        .map_err(|_| Error::ValueOutOfRange("RISC-V ALIGN relocation addend"))?;
    let end = relocation
        .offset
        .checked_add(padding)
        .ok_or(Error::ValueOutOfRange("RISC-V ALIGN relocation range"))?;
    if padding == 0 || end > object.section(relocation.section).size {
        return Err(Error::Malformed("RISC-V ALIGN relocation range"));
    }
    Ok(0)
}

fn read_implicit_field(object: &ObjectModule, relocation: &Relocation, width: u8) -> Result<i64> {
    let section = object.section(relocation.section);
    let start = usize::try_from(relocation.offset)
        .ok()
        .ok_or(Error::ValueOutOfRange("implicit relocation offset"))?;
    let end = start
        .checked_add(usize::from(width))
        .ok_or(Error::ValueOutOfRange("implicit relocation field"))?;
    let field = section.data.get(start..end).ok_or(Error::Malformed(
        "implicit relocation field exceeds section data",
    ))?;
    if !matches!(width, 1 | 2 | 4 | 8) {
        return Err(Error::Unsupported("implicit relocation field width"));
    }
    let mut encoded = [0_u8; 8];
    let raw = match object.target().endian {
        Endianness::Little => {
            for (destination, source) in encoded.iter_mut().zip(field) {
                *destination = *source;
            }
            u64::from_le_bytes(encoded)
        }
        Endianness::Big => {
            for (destination, source) in encoded.iter_mut().rev().zip(field.iter().rev()) {
                *destination = *source;
            }
            u64::from_be_bytes(encoded)
        }
    };
    let shift = 64_u32 - u32::from(width) * 8;
    Ok((raw << shift).cast_signed() >> shift)
}

#[expect(
    clippy::too_many_lines,
    reason = "format-specific implicit fields keep their decode rules visibly paired with encoding"
)]
fn neutral_implicit_addend(
    object: &ObjectModule,
    relocation: &Relocation,
    width: u8,
    raw: i64,
) -> Result<i64> {
    let arch = object.target().arch;
    match (object.format(), arch, relocation.kind) {
        (BinaryFormat::Elf, Architecture::Arm, RelocKind::Other(42)) => {
            require_instruction_relocation_width(width)?;
            Ok(sign_extend_u32(implicit_word(raw)? & 0x7fff_ffff, 31))
        }
        (BinaryFormat::Elf, Architecture::Arm, RelocKind::Other(28 | 29)) => {
            require_instruction_relocation_width(width)?;
            let word = implicit_word(raw)?;
            let h = if relocation.kind == RelocKind::Other(28) && word & 0xfe00_0000 == 0xfa00_0000
            {
                (word >> 23) & 0x2
            } else {
                0
            };
            sign_extend_u32(((word & 0x00ff_ffff) << 2) | h, 26)
                .checked_add(8)
                .ok_or(Error::ValueOutOfRange("ARM branch relocation addend"))
        }
        (BinaryFormat::Elf, Architecture::Arm, RelocKind::Other(43 | 44)) => {
            require_instruction_relocation_width(width)?;
            let immediate = arm_mov_immediate(implicit_word(raw)?);
            if relocation.kind == RelocKind::Other(43) {
                Ok(sign_extend_u32(immediate, 16))
            } else {
                Ok(sign_extend_u32(immediate << 16, 32))
            }
        }
        (BinaryFormat::Elf, Architecture::Mips | Architecture::Mips64, RelocKind::Other(4)) => {
            require_instruction_relocation_width(width)?;
            let word = implicit_word(raw)?;
            Ok(sign_extend_u32((word & 0x03ff_ffff) << 2, 28))
        }
        (
            BinaryFormat::Elf,
            Architecture::Mips | Architecture::Mips64,
            RelocKind::Other(5 | 6 | 7 | 9 | 11 | 42 | 46 | 49 | 50),
        ) => {
            require_instruction_relocation_width(width)?;
            Ok(sign_extend_u32(implicit_word(raw)? & 0xffff, 16))
        }
        (BinaryFormat::Elf, Architecture::Arm, RelocKind::Other(0))
        | (BinaryFormat::Elf, Architecture::Mips | Architecture::Mips64, RelocKind::Other(37))
        | (BinaryFormat::Elf, Architecture::Bpf, RelocKind::Other(10)) => {
            require_instruction_relocation_width(width)?;
            Ok(0)
        }
        (
            BinaryFormat::Elf,
            Architecture::X86,
            RelocKind::Other(4 | 10 | 14 | 16 | 17 | 18 | 32 | 43),
        )
        | (BinaryFormat::Elf, Architecture::Arm, RelocKind::Other(96 | 104 | 106 | 107 | 108))
        | (BinaryFormat::Elf, Architecture::Mips, RelocKind::Other(39))
        | (BinaryFormat::Elf, Architecture::Bpf, RelocKind::Other(3 | 4)) => {
            require_instruction_relocation_width(width)?;
            Ok(raw)
        }
        (BinaryFormat::Elf, Architecture::Bpf, RelocKind::Other(1)) => {
            if width != 8 {
                return Err(Error::Malformed("BPF ld_imm64 relocation field width"));
            }
            Ok(0)
        }
        (BinaryFormat::Elf, Architecture::Bpf, RelocKind::Other(2)) => {
            if width != 8 {
                return Err(Error::Malformed("BPF 64-bit relocation field width"));
            }
            Ok(raw)
        }
        (
            BinaryFormat::Elf,
            _,
            RelocKind::Absolute32
            | RelocKind::Absolute64
            | RelocKind::Relative32
            | RelocKind::Relative64,
        )
        | (
            BinaryFormat::Elf,
            Architecture::X86 | Architecture::X86_64,
            RelocKind::PltRelative | RelocKind::GotRelative,
        )
        | (
            BinaryFormat::MachO | BinaryFormat::Pe,
            _,
            RelocKind::Absolute32 | RelocKind::Absolute64,
        ) => Ok(raw),
        (BinaryFormat::MachO, Architecture::X86, RelocKind::Relative32 | RelocKind::Relative64) => {
            let section = object.section(relocation.section);
            let place_address = section
                .address
                .checked_add(relocation.offset)
                .ok_or(Error::ValueOutOfRange("Mach-O relocation place"))?;
            let place = i64::try_from(place_address)
                .map_err(|_| Error::ValueOutOfRange("Mach-O relocation place"))?;
            raw.checked_add(place)
                .ok_or(Error::ValueOutOfRange("Mach-O relocation addend"))
        }
        (
            BinaryFormat::MachO,
            Architecture::X86_64,
            RelocKind::Relative32 | RelocKind::PltRelative | RelocKind::GotRelative,
        )
        | (BinaryFormat::Pe, _, RelocKind::Relative32 | RelocKind::PltRelative) => raw
            .checked_sub(i64::from(width))
            .ok_or(Error::ValueOutOfRange("implicit relocation addend")),
        _ => Err(Error::Unsupported(
            "format-specific or bitfield implicit relocation addend",
        )),
    }
}

fn materialize_implicit_addend(
    object: &mut ObjectModule,
    relocation: &Relocation,
    width: u8,
    addend: i64,
) -> Result<()> {
    let existing_raw = read_implicit_field(object, relocation, width)?;
    let existing = neutral_implicit_addend(object, relocation, width, existing_raw)?;
    if existing == addend {
        return Ok(());
    }
    let bit_mask = implicit_relocation_bit_mask(object, relocation, width, existing_raw)?;
    if bit_mask.is_none() && addend == 0 && existing_raw != 0 {
        return Ok(());
    }
    let conflicting_field = if let Some(bit_mask) = bit_mask {
        implicit_word(existing_raw)? & bit_mask != 0
    } else {
        existing_raw != 0
    };
    if conflicting_field {
        return Err(Error::Malformed(
            "materialized implicit addend conflicts with fixup addend",
        ));
    }
    let (encoded, encoded_mask) =
        encoded_implicit_addend(object, relocation, width, addend, existing_raw)?;
    debug_assert_eq!(encoded_mask, bit_mask);
    write_implicit_field(object, relocation, width, encoded, encoded_mask)
}

#[expect(
    clippy::too_many_lines,
    reason = "format-specific implicit fields keep their decode and encode rules visibly symmetric"
)]
fn encoded_implicit_addend(
    object: &ObjectModule,
    relocation: &Relocation,
    width: u8,
    addend: i64,
    existing_raw: i64,
) -> Result<(i64, Option<u32>)> {
    let arch = object.target().arch;
    match (object.format(), arch, relocation.kind) {
        (BinaryFormat::Elf, Architecture::Arm, RelocKind::Other(42)) => {
            require_instruction_relocation_width(width)?;
            encode_arm_prel31_addend(addend)
        }
        (BinaryFormat::Elf, Architecture::Arm, RelocKind::Other(28 | 29)) => {
            require_instruction_relocation_width(width)?;
            let instruction = implicit_word(existing_raw)?;
            let blx =
                relocation.kind == RelocKind::Other(28) && instruction & 0xfe00_0000 == 0xfa00_0000;
            let alignment = if blx { 2 } else { 4 };
            let abi_addend = addend
                .checked_sub(8)
                .ok_or(Error::ValueOutOfRange("ARM branch relocation addend"))?;
            if abi_addend % alignment != 0 {
                return Err(Error::ValueOutOfRange("ARM branch relocation addend"));
            }
            let displacement = u32::from_ne_bytes(
                i32::try_from(abi_addend)
                    .map_err(|_| Error::ValueOutOfRange("ARM branch relocation addend"))?
                    .to_ne_bytes(),
            );
            let mut field = (displacement >> 2) & 0x00ff_ffff;
            let mask = if blx {
                field |= (displacement & 2) << 23;
                0x01ff_ffff
            } else {
                0x00ff_ffff
            };
            let decoded = sign_extend_u32(
                ((field & 0x00ff_ffff) << 2) | if blx { (field >> 23) & 2 } else { 0 },
                26,
            );
            if decoded != abi_addend {
                return Err(Error::ValueOutOfRange("ARM branch relocation addend"));
            }
            Ok((i64::from(field), Some(mask)))
        }
        (BinaryFormat::Elf, Architecture::Arm, RelocKind::Other(43 | 44)) => {
            require_instruction_relocation_width(width)?;
            let immediate = if relocation.kind == RelocKind::Other(43) {
                let addend = i16::try_from(addend)
                    .map_err(|_| Error::ValueOutOfRange("ARM MOVW relocation addend"))?;
                u32::from(u16::from_ne_bytes(addend.to_ne_bytes()))
            } else {
                let addend = i32::try_from(addend)
                    .map_err(|_| Error::ValueOutOfRange("ARM MOVT relocation addend"))?;
                if addend & 0xffff != 0 {
                    return Err(Error::ValueOutOfRange("ARM MOVT relocation addend"));
                }
                u32::from_ne_bytes(addend.to_ne_bytes()) >> 16
            };
            let field = ((immediate & 0xf000) << 4) | (immediate & 0x0fff);
            Ok((i64::from(field), Some(0x000f_0fff)))
        }
        (BinaryFormat::Elf, Architecture::Arm, RelocKind::Other(0)) => {
            require_instruction_relocation_width(width)?;
            if addend != 0 {
                return Err(Error::ValueOutOfRange("ARM marker relocation addend"));
            }
            Ok((0, Some(0)))
        }
        (BinaryFormat::Elf, Architecture::Mips | Architecture::Mips64, RelocKind::Other(4)) => {
            require_instruction_relocation_width(width)?;
            if addend % 4 != 0 {
                return Err(Error::ValueOutOfRange("MIPS jump relocation addend"));
            }
            let displacement = u32::from_ne_bytes(
                i32::try_from(addend)
                    .map_err(|_| Error::ValueOutOfRange("MIPS jump relocation addend"))?
                    .to_ne_bytes(),
            );
            let field = (displacement >> 2) & 0x03ff_ffff;
            if sign_extend_u32(field << 2, 28) != addend {
                return Err(Error::ValueOutOfRange("MIPS jump relocation addend"));
            }
            Ok((i64::from(field), Some(0x03ff_ffff)))
        }
        (
            BinaryFormat::Elf,
            Architecture::Mips | Architecture::Mips64,
            RelocKind::Other(5 | 6 | 7 | 9 | 11 | 42 | 46 | 49 | 50),
        ) => {
            require_instruction_relocation_width(width)?;
            let addend = i16::try_from(addend)
                .map_err(|_| Error::ValueOutOfRange("MIPS 16-bit relocation addend"))?;
            let field = u16::from_ne_bytes(addend.to_ne_bytes());
            Ok((i64::from(field), Some(0xffff)))
        }
        (BinaryFormat::Elf, Architecture::Mips | Architecture::Mips64, RelocKind::Other(37)) => {
            require_instruction_relocation_width(width)?;
            if addend != 0 {
                return Err(Error::ValueOutOfRange("MIPS marker relocation addend"));
            }
            Ok((0, Some(0)))
        }
        (
            BinaryFormat::Elf,
            Architecture::X86,
            RelocKind::Other(4 | 10 | 14 | 16 | 17 | 18 | 32 | 43),
        )
        | (BinaryFormat::Elf, Architecture::Arm, RelocKind::Other(96 | 104 | 106 | 107 | 108))
        | (BinaryFormat::Elf, Architecture::Mips, RelocKind::Other(39))
        | (BinaryFormat::Elf, Architecture::Bpf, RelocKind::Other(3 | 4)) => {
            require_instruction_relocation_width(width)?;
            Ok((addend, None))
        }
        (BinaryFormat::Elf, Architecture::Bpf, RelocKind::Other(1)) => {
            if width != 8 || addend != 0 {
                return Err(Error::ValueOutOfRange("BPF ld_imm64 relocation addend"));
            }
            Ok((0, None))
        }
        (BinaryFormat::Elf, Architecture::Bpf, RelocKind::Other(10)) => {
            require_instruction_relocation_width(width)?;
            if addend != 0 {
                return Err(Error::ValueOutOfRange("BPF call relocation addend"));
            }
            Ok((0, None))
        }
        (BinaryFormat::Elf, Architecture::Bpf, RelocKind::Other(2)) => {
            if width != 8 {
                return Err(Error::Malformed("BPF 64-bit relocation field width"));
            }
            Ok((addend, None))
        }
        (
            BinaryFormat::Elf,
            _,
            RelocKind::Absolute32
            | RelocKind::Absolute64
            | RelocKind::Relative32
            | RelocKind::Relative64,
        )
        | (
            BinaryFormat::Elf,
            Architecture::X86 | Architecture::X86_64,
            RelocKind::PltRelative | RelocKind::GotRelative,
        )
        | (
            BinaryFormat::MachO | BinaryFormat::Pe,
            _,
            RelocKind::Absolute32 | RelocKind::Absolute64,
        ) => Ok((addend, None)),
        (BinaryFormat::MachO, Architecture::X86, RelocKind::Relative32 | RelocKind::Relative64) => {
            let section = object.section(relocation.section);
            let place_address = section
                .address
                .checked_add(relocation.offset)
                .ok_or(Error::ValueOutOfRange("Mach-O relocation place"))?;
            let place = i64::try_from(place_address)
                .map_err(|_| Error::ValueOutOfRange("Mach-O relocation place"))?;
            Ok((
                addend
                    .checked_sub(place)
                    .ok_or(Error::ValueOutOfRange("Mach-O relocation addend"))?,
                None,
            ))
        }
        (
            BinaryFormat::MachO,
            Architecture::X86_64,
            RelocKind::Relative32 | RelocKind::PltRelative | RelocKind::GotRelative,
        )
        | (BinaryFormat::Pe, _, RelocKind::Relative32 | RelocKind::PltRelative) => Ok((
            addend
                .checked_add(i64::from(width))
                .ok_or(Error::ValueOutOfRange("implicit relocation addend"))?,
            None,
        )),
        _ => Err(Error::Unsupported(
            "format-specific or bitfield implicit relocation addend",
        )),
    }
}

fn encode_arm_prel31_addend(addend: i64) -> Result<(i64, Option<u32>)> {
    let addend = i32::try_from(addend)
        .map_err(|_| Error::ValueOutOfRange("ARM PREL31 relocation addend"))?;
    if !(-(1 << 30)..(1 << 30)).contains(&addend) {
        return Err(Error::ValueOutOfRange("ARM PREL31 relocation addend"));
    }
    let field = u32::from_ne_bytes(addend.to_ne_bytes()) & 0x7fff_ffff;
    Ok((i64::from(field), Some(0x7fff_ffff)))
}

fn write_implicit_field(
    object: &mut ObjectModule,
    relocation: &Relocation,
    width: u8,
    value: i64,
    bit_mask: Option<u32>,
) -> Result<()> {
    let start = usize::try_from(relocation.offset)
        .ok()
        .ok_or(Error::ValueOutOfRange("implicit relocation offset"))?;
    let end = start
        .checked_add(usize::from(width))
        .ok_or(Error::ValueOutOfRange("implicit relocation field"))?;
    let endian = object.target().endian;
    let field = object
        .section_mut(relocation.section)
        .data
        .get_mut(start..end)
        .ok_or(Error::Malformed(
            "implicit relocation field exceeds section data",
        ))?;
    if let Some(bit_mask) = bit_mask {
        let current: [u8; 4] = field
            .try_into()
            .map_err(|_| Error::Malformed("instruction relocation field width"))?;
        let word = match endian {
            Endianness::Little => u32::from_le_bytes(current),
            Endianness::Big => u32::from_be_bytes(current),
        };
        let value = u32::try_from(value)
            .map_err(|_| Error::ValueOutOfRange("instruction relocation field"))?;
        let encoded = (word & !bit_mask) | (value & bit_mask);
        field.copy_from_slice(&match endian {
            Endianness::Little => encoded.to_le_bytes(),
            Endianness::Big => encoded.to_be_bytes(),
        });
        return Ok(());
    }
    if !(1..=8).contains(&width) {
        return Err(Error::ValueOutOfRange("implicit relocation field"));
    }
    let shift = 64_u32 - u32::from(width) * 8;
    if (value << shift) >> shift != value {
        return Err(Error::ValueOutOfRange("implicit relocation field"));
    }
    let encoded = match endian {
        Endianness::Little => value.to_le_bytes(),
        Endianness::Big => value.to_be_bytes(),
    };
    let encoded_start = match endian {
        Endianness::Little => 0,
        Endianness::Big => 8 - usize::from(width),
    };
    let encoded_end = encoded_start + usize::from(width);
    let source = encoded
        .get(encoded_start..encoded_end)
        .ok_or(Error::ValueOutOfRange("implicit relocation field"))?;
    field.copy_from_slice(source);
    Ok(())
}

fn require_instruction_relocation_width(width: u8) -> Result<()> {
    if width == 4 {
        Ok(())
    } else {
        Err(Error::Malformed(
            "instruction relocation field is not four bytes",
        ))
    }
}

fn implicit_word(raw: i64) -> Result<u32> {
    let signed = i32::try_from(raw)
        .map_err(|_| Error::ValueOutOfRange("implicit instruction relocation field"))?;
    Ok(u32::from_ne_bytes(signed.to_ne_bytes()))
}

const fn arm_mov_immediate(word: u32) -> u32 {
    (word & 0x0fff) | ((word >> 4) & 0xf000)
}

fn sign_extend_u32(value: u32, bits: u32) -> i64 {
    let shift = 32 - bits;
    i64::from((value << shift).cast_signed() >> shift)
}

fn implicit_relocation_bit_mask(
    object: &ObjectModule,
    relocation: &Relocation,
    width: u8,
    raw: i64,
) -> Result<Option<u32>> {
    let mask = match (object.format(), object.target().arch, relocation.kind) {
        (BinaryFormat::Elf, Architecture::Arm, RelocKind::Other(42)) => {
            require_instruction_relocation_width(width)?;
            0x7fff_ffff
        }
        (BinaryFormat::Elf, Architecture::Arm, RelocKind::Other(28)) => {
            require_instruction_relocation_width(width)?;
            let word = implicit_word(raw)?;
            if word & 0xfe00_0000 == 0xfa00_0000 {
                0x01ff_ffff
            } else {
                0x00ff_ffff
            }
        }
        (BinaryFormat::Elf, Architecture::Arm, RelocKind::Other(29)) => {
            require_instruction_relocation_width(width)?;
            0x00ff_ffff
        }
        (BinaryFormat::Elf, Architecture::Arm, RelocKind::Other(43 | 44)) => {
            require_instruction_relocation_width(width)?;
            0x000f_0fff
        }
        (BinaryFormat::Elf, Architecture::Mips | Architecture::Mips64, RelocKind::Other(4)) => {
            require_instruction_relocation_width(width)?;
            0x03ff_ffff
        }
        (
            BinaryFormat::Elf,
            Architecture::Mips | Architecture::Mips64,
            RelocKind::Other(5 | 6 | 7 | 9 | 11 | 42 | 46 | 49 | 50),
        ) => {
            require_instruction_relocation_width(width)?;
            0xffff
        }
        (BinaryFormat::Elf, Architecture::Arm, RelocKind::Other(0))
        | (BinaryFormat::Elf, Architecture::Mips | Architecture::Mips64, RelocKind::Other(37)) => {
            require_instruction_relocation_width(width)?;
            0
        }
        _ => return Ok(None),
    };
    Ok(Some(mask))
}

fn preserves_encoded_implicit_field(
    object: &ObjectModule,
    relocation: &Relocation,
    width: u8,
) -> Result<bool> {
    if object.format() == BinaryFormat::Elf && object.target().arch == Architecture::Bpf {
        let expected = match relocation.kind {
            RelocKind::Other(1) => Some(8),
            RelocKind::Other(10) => Some(4),
            _ => None,
        };
        if let Some(expected) = expected {
            if width != expected {
                return Err(Error::Malformed("BPF split relocation field width"));
            }
            return Ok(true);
        }
    }
    Ok(false)
}

fn clear_raised_relocation_field(
    module: &mut AsmModule,
    item: AsmItemId,
    offset: u64,
    width: u8,
    endian: Endianness,
    bit_mask: Option<u32>,
) -> Result<()> {
    let start = usize::try_from(offset)
        .ok()
        .ok_or(Error::ValueOutOfRange("raised relocation offset"))?;
    let end = start
        .checked_add(usize::from(width))
        .ok_or(Error::ValueOutOfRange("raised relocation field"))?;
    let bytes = match module.get_item_mut(item) {
        Some(AsmItem::Instruction(Instruction {
            encoding: Some(encoding),
            ..
        })) => &mut encoding.bytes,
        Some(AsmItem::Data(Data { values })) => match values.as_mut_slice() {
            [DataValue::Bytes(bytes)] => bytes,
            _ => return Err(Error::Unsupported("raised relocation data representation")),
        },
        Some(AsmItem::OpaqueBytes(bytes)) => bytes,
        _ => return Err(Error::Unsupported("raised relocation item representation")),
    };
    let field = bytes
        .get_mut(start..end)
        .ok_or(Error::Malformed("raised relocation field exceeds item"))?;
    if let Some(bit_mask) = bit_mask {
        let encoded: [u8; 4] = field
            .try_into()
            .map_err(|_| Error::Malformed("instruction relocation field width"))?;
        let word = match endian {
            Endianness::Little => u32::from_le_bytes(encoded),
            Endianness::Big => u32::from_be_bytes(encoded),
        } & !bit_mask;
        let encoded = match endian {
            Endianness::Little => word.to_le_bytes(),
            Endianness::Big => word.to_be_bytes(),
        };
        field.copy_from_slice(&encoded);
    } else {
        field.fill(0);
    }
    Ok(())
}

impl<B: TargetBackend> ObjectLowering<B> {
    #[expect(
        clippy::too_many_lines,
        reason = "section lowering accounts for every item kind against one shared file budget"
    )]
    fn lower_section(
        &self,
        module: &AsmModule,
        section: &AsmSection,
        state: &mut LowerSectionState<'_>,
    ) -> Result<LoweredSection> {
        let mut data = Vec::new();
        let mut vm_size = 0_u64;
        let is_bss = section.kind == SectionKind::Bss;
        for (item_index, item_id) in section.items.iter().enumerate() {
            let offset = vm_size;
            state.item_offsets.insert(*item_id, offset);
            if is_bss && state.fixups.contains_item(*item_id) {
                return Err(Error::Unsupported("relocation in bss section"));
            }
            match module.item(*item_id) {
                AsmItem::Label(symbol) => {
                    state.label_offsets.insert(*symbol, offset);
                }
                AsmItem::Directive(_) | AsmItem::FileLine(_) => {}
                AsmItem::Instruction(instruction) => {
                    let encoded: Cow<'_, [u8]> = if let Some(encoding) = &instruction.encoding {
                        Cow::Borrowed(&encoding.bytes)
                    } else {
                        let address = section_address(section.address)
                            .checked_add(offset)
                            .ok_or(Error::ValueOutOfRange("instruction address"))?;
                        Cow::Owned(self.backend.encode_instruction_at(
                            module,
                            instruction,
                            address,
                        )?)
                    };
                    if is_bss {
                        require_zero_bytes(&encoded, "instruction in bss section")?;
                        vm_size = vm_size
                            .checked_add(
                                u64::try_from(encoded.len())
                                    .ok()
                                    .ok_or(Error::ValueOutOfRange("section"))?,
                            )
                            .ok_or(Error::ValueOutOfRange("section"))?;
                    } else {
                        consume_materialization(
                            state.materialization_remaining,
                            encoded.len(),
                            "section",
                        )?;
                        reserve_materialized_bytes(&mut data, encoded.len(), "section")?;
                        data.extend_from_slice(&encoded);
                    }
                }
                AsmItem::Data(value) => {
                    if is_bss {
                        vm_size = vm_size
                            .checked_add(data_virtual_size(module, value, target_spec(module)?)?)
                            .ok_or(Error::ValueOutOfRange("section"))?;
                    } else {
                        emit_data_indexed(
                            module,
                            state.fixups,
                            *item_id,
                            value,
                            target_spec(module)?,
                            &mut data,
                            state.materialization_remaining,
                        )?;
                    }
                }
                AsmItem::Align(align) => {
                    if is_bss {
                        let aligned = aligned_virtual_len(vm_size, align.bytes)?;
                        if aligned != vm_size && align.fill.is_some_and(|fill| fill != 0) {
                            return Err(Error::Unsupported(
                                "nonzero alignment fill in bss section",
                            ));
                        }
                        vm_size = aligned;
                    } else {
                        let align_bytes = usize::try_from(align.bytes)
                            .ok()
                            .ok_or(Error::ValueOutOfRange("alignment"))?;
                        let additional = if align_bytes <= 1 {
                            0
                        } else {
                            aligned_len(data.len(), align_bytes)?
                                .map_or(0, |new_len| new_len - data.len())
                        };
                        consume_materialization(
                            state.materialization_remaining,
                            additional,
                            "alignment",
                        )?;
                        let arm_width = if section.flags.execute && align.fill.is_none() {
                            arm_alignment_width(module, section, item_index)?
                        } else {
                            None
                        };
                        self.emit_section_align(module, section, *align, arm_width, &mut data)?;
                    }
                }
                AsmItem::OpaqueBytes(bytes) => {
                    if is_bss {
                        require_zero_bytes(bytes, "nonzero opaque bytes in bss section")?;
                        vm_size = vm_size
                            .checked_add(
                                u64::try_from(bytes.len())
                                    .ok()
                                    .ok_or(Error::ValueOutOfRange("section"))?,
                            )
                            .ok_or(Error::ValueOutOfRange("section"))?;
                    } else {
                        consume_materialization(
                            state.materialization_remaining,
                            bytes.len(),
                            "section",
                        )?;
                        reserve_materialized_bytes(&mut data, bytes.len(), "section")?;
                        data.extend_from_slice(bytes);
                    }
                }
            }
            if !is_bss {
                vm_size = u64::try_from(data.len())
                    .ok()
                    .ok_or(Error::ValueOutOfRange("section"))?;
            }
            state.item_sizes.insert(
                *item_id,
                vm_size
                    .checked_sub(offset)
                    .ok_or(Error::ValueOutOfRange("item size"))?,
            );
        }
        Ok(LoweredSection {
            size: vm_size,
            data,
        })
    }

    fn emit_section_align(
        &self,
        module: &AsmModule,
        section: &AsmSection,
        align: Align,
        arm_width: Option<usize>,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let optimized_x86_nop_fill =
            module.target().family == crate::IsaFamily::X86 && align.fill == Some(0x90);
        if !section.flags.execute || align.fill.is_some() && !optimized_x86_nop_fill {
            return emit_align(align, out);
        }
        if align.bytes <= 1 {
            return Ok(());
        }
        let align_bytes = usize::try_from(align.bytes)
            .ok()
            .ok_or(Error::ValueOutOfRange("alignment"))?;
        let Some(final_len) = aligned_len(out.len(), align_bytes)? else {
            return Ok(());
        };
        let padding = final_len - out.len();
        reserve_materialized_bytes(out, padding, "alignment")?;

        if module.target().family == crate::IsaFamily::X86 {
            crate::append_x86_gnu_nops(out, padding)?;
            return Ok(());
        }

        let section_base = section_address(section.address);
        let address = section_base
            .checked_add(
                u64::try_from(out.len())
                    .ok()
                    .ok_or(Error::ValueOutOfRange("alignment"))?,
            )
            .ok_or(Error::ValueOutOfRange("alignment"))?;
        if let Some(bytes) = canonical_alignment_nop(module, arm_width) {
            return append_alignment_nop_units(out, final_len, section_base, &bytes, |_| {
                Ok(bytes.clone())
            });
        }
        let (scratch, instruction) = alignment_nop_module(module)?;
        let first = self
            .backend
            .encode_instruction_at(&scratch, &instruction, address)?;
        append_alignment_nop_units(out, final_len, section_base, &first, |address| {
            self.backend
                .encode_instruction_at(&scratch, &instruction, address)
        })
    }

    #[expect(
        clippy::too_many_lines,
        reason = "text raising coalesces opaque runs while preserving label, instruction, and relocation boundaries"
    )]
    fn raise_section_items(
        &self,
        module: &mut AsmModule,
        section: AsmSectionId,
        object_section: &Section,
        labels: &[(u64, AsmSymbolId)],
        relocation_ranges: &RelocationRangeIndex,
        raised_items: &mut Vec<RaisedItem>,
    ) -> Result<()> {
        let mut label_index = 0_usize;
        let section_data = &object_section.data;
        if object_section.kind == SectionKind::Text {
            let mut offset = 0_usize;
            let mut opaque_start = None;
            let mut mapping_mode = MappingMode::Code;
            while offset < object_section.data.len() {
                let offset_u64 = u64::try_from(offset)
                    .ok()
                    .ok_or(Error::ValueOutOfRange("decode offset"))?;
                if labels
                    .get(label_index)
                    .is_some_and(|(label_offset, _)| *label_offset == offset_u64)
                    && let Some(start) = opaque_start.take()
                {
                    push_opaque(module, raised_items, section, section_data, start, offset)?;
                }
                add_labels_at(module, section, labels, &mut label_index, offset_u64)?;
                apply_mapping_mode(module, labels, offset_u64, &mut mapping_mode)?;
                let remaining = object_section
                    .data
                    .get(offset..)
                    .ok_or(Error::ValueOutOfRange("decode offset"))?;
                let address = object_section
                    .address
                    .checked_add(
                        u64::try_from(offset)
                            .ok()
                            .ok_or(Error::ValueOutOfRange("decode address"))?,
                    )
                    .ok_or(Error::ValueOutOfRange("decode address"))?;
                let decoded = if mapping_mode == MappingMode::Data {
                    None
                } else {
                    self.backend
                        .decode_instruction_at(module, remaining, address)?
                };
                match decoded {
                    Some((mut instruction, len))
                        if len > 0
                            && len <= remaining.len()
                            && !label_splits_range(labels, label_index, offset_u64, len)?
                            && !relocation_ranges.splits_range(offset_u64, len)? =>
                    {
                        if let Some(start) = opaque_start.take() {
                            let pushed = push_opaque(
                                module,
                                raised_items,
                                section,
                                section_data,
                                start,
                                offset,
                            );
                            pushed?;
                        }
                        let bytes = copy_byte_range(remaining, 0, len, "instruction encoding")?;
                        instruction.encoding = Some(InstructionEncoding {
                            bytes,
                            canonical: false,
                        });
                        let added = add_raised_item(
                            module,
                            raised_items,
                            section,
                            AsmItem::Instruction(instruction),
                            offset_u64,
                            u64::try_from(len)
                                .ok()
                                .ok_or(Error::ValueOutOfRange("instruction length"))?,
                        );
                        added?;
                        offset = offset
                            .checked_add(len)
                            .ok_or(Error::ValueOutOfRange("decode offset"))?;
                    }
                    _ => {
                        if let Some(end) = relocation_ranges.run_end(offset_u64) {
                            if let Some(start) = opaque_start.take() {
                                let pushed = push_opaque(
                                    module,
                                    raised_items,
                                    section,
                                    section_data,
                                    start,
                                    offset,
                                );
                                pushed?;
                            }
                            let end = usize::try_from(end)
                                .ok()
                                .ok_or(Error::ValueOutOfRange("relocation range"))?;
                            push_opaque(module, raised_items, section, section_data, offset, end)?;
                            offset = end;
                        } else {
                            opaque_start.get_or_insert(offset);
                            offset = offset
                                .checked_add(1)
                                .ok_or(Error::ValueOutOfRange("decode offset"))?;
                        }
                    }
                }
            }
            if let Some(start) = opaque_start {
                push_opaque(module, raised_items, section, section_data, start, offset)?;
            }
            let data_len = u64::try_from(object_section.data.len())
                .ok()
                .ok_or(Error::ValueOutOfRange("section size"))?;
            add_labels_at(module, section, labels, &mut label_index, data_len)?;
            let raised = raise_zero_fill(
                module,
                raised_items,
                section,
                labels,
                &mut label_index,
                data_len,
                object_section.size,
            );
            raised?;
        } else {
            let raised = raise_data_section(
                module,
                raised_items,
                section,
                object_section,
                labels,
                &mut label_index,
            );
            raised?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MappingMode {
    Code,
    Data,
}

fn apply_mapping_mode(
    module: &mut AsmModule,
    labels: &[(u64, AsmSymbolId)],
    offset: u64,
    mapping_mode: &mut MappingMode,
) -> Result<()> {
    let Some(
        arch @ (Architecture::Arm
        | Architecture::Aarch64
        | Architecture::Riscv32
        | Architecture::Riscv64
        | Architecture::Csky),
    ) = module.target().spec.map(|spec| spec.arch)
    else {
        return Ok(());
    };
    let mut selected = None;
    let first = labels.partition_point(|(label_offset, _)| *label_offset < offset);
    for (_, symbol_id) in labels
        .get(first..)
        .unwrap_or_default()
        .iter()
        .take_while(|(label_offset, _)| *label_offset == offset)
    {
        let name = module.resolve(module.symbol(*symbol_id).name)?;
        let arm_mapping_name = ["$a", "$t", "$d", "$x"].into_iter().find(|candidate| {
            name == *candidate
                || name
                    .strip_prefix(candidate)
                    .is_some_and(|suffix| suffix.starts_with('.'))
        });
        match (arch, arm_mapping_name) {
            (Architecture::Arm, Some("$t")) => {
                selected = Some((MappingMode::Code, Some("thumb")));
            }
            (Architecture::Arm, Some("$a")) => {
                selected = Some((MappingMode::Code, Some("arm")));
            }
            (Architecture::Arm | Architecture::Aarch64, Some("$d")) => {
                selected = Some((MappingMode::Data, None));
            }
            (Architecture::Aarch64, Some("$x")) => {
                selected = Some((MappingMode::Code, None));
            }
            (Architecture::Riscv32 | Architecture::Riscv64 | Architecture::Csky, _)
                if name == "$d" || name.starts_with("$d.") =>
            {
                selected = Some((MappingMode::Data, None));
            }
            (Architecture::Riscv32 | Architecture::Riscv64, _)
                if name == "$x" || name.starts_with("$x.") || name.starts_with("$xrv") =>
            {
                selected = Some((MappingMode::Code, None));
            }
            (Architecture::Csky, _) if name == "$t" || name.starts_with("$t.") => {
                selected = Some((MappingMode::Code, None));
            }
            _ => {}
        }
    }
    if let Some((selected_mode, target_mode)) = selected {
        *mapping_mode = selected_mode;
        if let Some(target_mode) = target_mode {
            let target_mode = module.intern(target_mode)?;
            module.target_mut().mode = Some(target_mode);
        }
    }
    Ok(())
}

fn validate_raise_input(object: &ObjectModule) -> Result<()> {
    if !object.imports().is_empty() || !object.exports().is_empty() {
        return Err(Error::Unsupported("object linkage or segment metadata"));
    }
    for segment in object.segments() {
        let _ = object.resolve(segment.name)?;
        let mut seen = BTreeSet::new();
        for section in &segment.sections {
            if find_object_section(object, *section).is_none() || !seen.insert(*section) {
                return Err(Error::Malformed("segment references invalid section"));
            }
        }
    }
    validate_raised_format_facts(object)?;
    let mut materialization_remaining = MAX_MATERIALIZED_SECTION_BYTES;
    for (_, section) in object.sections() {
        let data_len = u64::try_from(section.data.len())
            .ok()
            .ok_or(Error::ValueOutOfRange("section data length"))?;
        if section.kind == SectionKind::Bss {
            if data_len != 0 {
                return Err(Error::Malformed("BSS section contains initialized data"));
            }
        } else if data_len != section.size {
            return Err(Error::Malformed(
                "initialized section data does not match declared size",
            ));
        } else {
            consume_materialization(
                &mut materialization_remaining,
                section.data.len(),
                "raised section data",
            )?;
        }
    }
    for (_, symbol) in object.symbols() {
        validate_symbol_format_semantics(
            symbol.kind,
            symbol.binding,
            symbol.flags.elf_type,
            symbol.flags.elf_other,
            object.format(),
        )?;
        let Some(section_id) = symbol.section else {
            continue;
        };
        let _section = find_object_section(object, section_id)
            .ok_or(Error::Malformed("symbol references missing section"))?;
        let _offset = raised_symbol_offset(object, symbol)?;
    }
    for (_, relocation) in object.relocations() {
        let section = find_object_section(object, relocation.section)
            .ok_or(Error::Malformed("relocation references missing section"))?;
        if section.kind == SectionKind::Bss {
            return Err(Error::Unsupported("relocation in BSS section"));
        }
    }
    Ok(())
}

fn validate_symbol_format_semantics(
    kind: stratum_oir::SymbolKind,
    binding: stratum_oir::SymbolBinding,
    elf_type: Option<u8>,
    elf_other: u8,
    format: BinaryFormat,
) -> Result<()> {
    if format != BinaryFormat::Elf
        && (matches!(
            kind,
            stratum_oir::SymbolKind::IndirectFunction
                | stratum_oir::SymbolKind::Common
                | stratum_oir::SymbolKind::File
        ) || binding == stratum_oir::SymbolBinding::Unique
            || elf_type.is_some()
            || elf_other != 0)
    {
        return Err(Error::Unsupported("ELF-specific symbol semantics"));
    }
    Ok(())
}

fn validate_raised_format_facts(object: &ObjectModule) -> Result<()> {
    let Some(facts) = object.format_facts() else {
        return Ok(());
    };
    let FormatFacts::Elf(facts) = facts else {
        return Err(Error::Unsupported("object format-private metadata"));
    };
    if object.format() != BinaryFormat::Elf {
        return Err(Error::Malformed("ELF facts attached to a non-ELF object"));
    }
    validate_raised_section_type_facts(object, facts)?;
    validate_raised_section_attribute_facts(object, facts)?;
    validate_raised_section_group_facts(object, facts)
}

fn validate_raised_section_type_facts(object: &ObjectModule, facts: &ElfFacts) -> Result<()> {
    let mut seen_sections = BTreeSet::new();
    for fact in &facts.section_types {
        let generic = matches!(
            fact.section_type,
            ELF_SHT_STRTAB
                | ELF_SHT_HASH
                | ELF_SHT_DYNAMIC
                | ELF_SHT_NOTE
                | ELF_SHT_DYNSYM
                | ELF_SHT_INIT_ARRAY
                | ELF_SHT_FINI_ARRAY
                | ELF_SHT_PREINIT_ARRAY
                | ELF_SHT_GROUP
                | ELF_SHT_LLVM_ADDRSIG
                | ELF_SHT_GNU_ATTRIBUTES
                | ELF_SHT_PROCESSOR_ATTRIBUTES
                | ELF_SHT_GNU_HASH
        );
        let mips_section = matches!(
            fact.section_type,
            ELF_SHT_MIPS_REGINFO
                | ELF_SHT_MIPS_OPTIONS
                | ELF_SHT_MIPS_ABIFLAGS
                | ELF_SHT_MIPS_DWARF
        ) && matches!(
            object.target().arch,
            Architecture::Mips | Architecture::Mips64
        );
        let processor_unwind = fact.section_type == ELF_SHT_IA64_UNWIND
            && is_processor_unwind_arch(object.target().arch);
        if !generic && !mips_section && !processor_unwind {
            return Err(Error::Unsupported("ELF section type fact"));
        }
        let section = find_object_section(object, fact.section).ok_or(Error::Malformed(
            "ELF section type fact references missing section",
        ))?;
        if section.kind == SectionKind::Bss {
            return Err(Error::Malformed(
                "explicit ELF section is zero-fill storage",
            ));
        }
        if !seen_sections.insert(fact.section) {
            return Err(Error::Malformed("duplicate ELF section type fact"));
        }
    }
    Ok(())
}

const fn is_processor_unwind_arch(arch: Architecture) -> bool {
    matches!(
        arch,
        Architecture::Arm
            | Architecture::X86_64
            | Architecture::Ia64
            | Architecture::PaRisc
            | Architecture::PaRisc64
    )
}

fn validate_raised_section_attribute_facts(object: &ObjectModule, facts: &ElfFacts) -> Result<()> {
    let section_types = facts
        .section_types
        .iter()
        .map(|fact| (fact.section, fact.section_type))
        .collect::<BTreeMap<_, _>>();
    let group_sections = facts
        .section_groups
        .iter()
        .map(|group| group.section)
        .collect::<BTreeSet<_>>();
    let mut seen_sections = BTreeSet::new();
    for fact in &facts.section_attributes {
        if find_object_section(object, fact.section).is_none() {
            return Err(Error::Malformed(
                "ELF section attributes reference missing section",
            ));
        }
        if fact.processor_flags & !processor_section_flags_mask(object.target().arch) != 0
            || fact.large && object.target().arch != Architecture::X86_64
            || !valid_elf_section_attributes(section_types.get(&fact.section).copied(), fact)
            || fact
                .link_order
                .is_some_and(|linked| find_object_section(object, linked).is_none())
            || fact
                .info_link
                .is_some_and(|linked| find_object_section(object, linked).is_none())
            || fact
                .link
                .is_some_and(|linked| find_object_section(object, linked).is_none())
            || group_sections.contains(&fact.section)
        {
            return Err(Error::Malformed("ELF merge/string section attributes"));
        }
        if !seen_sections.insert(fact.section) {
            return Err(Error::Malformed("duplicate ELF section attributes"));
        }
        if fact.info_link.is_some() {
            let unwind = section_types.get(&fact.section) == Some(&ELF_SHT_IA64_UNWIND);
            let valid = match object.target().arch {
                Architecture::Ia64 => unwind && fact.link_order == fact.info_link,
                Architecture::PaRisc | Architecture::PaRisc64 => {
                    unwind && fact.link_order.is_none() && fact.entry_size == 4
                }
                _ => false,
            };
            if !valid {
                return Err(Error::Malformed("ELF sh_info section metadata"));
            }
        }
        let dynamic_metadata = section_types.get(&fact.section).copied();
        if (fact.link.is_some() || fact.info != 0)
            && !matches!(
                dynamic_metadata,
                Some(ELF_SHT_HASH | ELF_SHT_DYNAMIC | ELF_SHT_DYNSYM | ELF_SHT_GNU_HASH)
            )
        {
            return Err(Error::Malformed("ELF dynamic section link metadata"));
        }
    }
    Ok(())
}

fn valid_elf_section_attributes(
    section_type: Option<u32>,
    fact: &ElfSectionAttributesFact,
) -> bool {
    let array = matches!(
        section_type,
        Some(ELF_SHT_INIT_ARRAY | ELF_SHT_FINI_ARRAY | ELF_SHT_PREINIT_ARRAY)
    );
    let processor_table = matches!(
        section_type,
        Some(
            ELF_SHT_MIPS_REGINFO
                | ELF_SHT_MIPS_OPTIONS
                | ELF_SHT_MIPS_ABIFLAGS
                | ELF_SHT_IA64_UNWIND
        )
    );
    let dynamic_table = matches!(
        section_type,
        Some(ELF_SHT_HASH | ELF_SHT_DYNAMIC | ELF_SHT_DYNSYM)
    );
    (!fact.strings || fact.merge)
        && (!fact.merge || fact.entry_size != 0)
        && (fact.merge || fact.entry_size == 0 || array || processor_table || dynamic_table)
}

const fn processor_section_flags_mask(arch: Architecture) -> u64 {
    match arch {
        Architecture::Alpha | Architecture::Hexagon | Architecture::PowerPc => 0x1000_0000,
        Architecture::Arm => 0xb000_0000,
        Architecture::Ia64 => 0x3000_0000,
        Architecture::Mips | Architecture::Mips64 => 0xff00_0000,
        Architecture::PaRisc | Architecture::PaRisc64 => 0xe000_0000,
        _ => 0,
    }
}

fn validate_raised_section_group_facts(object: &ObjectModule, facts: &ElfFacts) -> Result<()> {
    if !facts.section_groups.is_empty() && object.kind() != ObjectKind::Relocatable {
        return Err(Error::Unsupported(
            "ELF section groups require a relocatable object",
        ));
    }
    let section_types = facts
        .section_types
        .iter()
        .map(|fact| (fact.section, fact.section_type))
        .collect::<BTreeMap<_, _>>();
    let declared_group_sections = facts
        .section_groups
        .iter()
        .map(|group| group.section)
        .collect::<BTreeSet<_>>();
    let mut group_sections = BTreeSet::new();
    let mut group_signatures = BTreeSet::new();
    let mut signatures_by_group_section = BTreeMap::new();
    let mut claimed_members = BTreeSet::new();
    for group in &facts.section_groups {
        let section = find_object_section(object, group.section).ok_or(Error::Malformed(
            "ELF group references missing group section",
        ))?;
        if section.kind != SectionKind::Other
            || section.flags != stratum_oir::SectionFlags::none()
            || section.address != 0
            || section.align != 4
            || group.members.is_empty()
            || !group_sections.insert(group.section)
        {
            return Err(Error::Malformed("ELF section group metadata"));
        }
        if !group_signatures.insert(group.signature) {
            return Err(Error::Unsupported(
                "multiple ELF group sections share one signature symbol",
            ));
        }
        signatures_by_group_section.insert(group.section, group.signature);
        if section_types.get(&group.section) != Some(&ELF_SHT_GROUP) {
            return Err(Error::Malformed(
                "ELF group section lacks a GROUP type fact",
            ));
        }
        let signature = find_object_symbol(object, group.signature)
            .ok_or(Error::Malformed("ELF group signature symbol"))?;
        if signature.section == Some(group.section)
            && (signature.value != 0
                || signature.size != 0
                || signature.kind != stratum_oir::SymbolKind::None
                || signature.binding != stratum_oir::SymbolBinding::Local
                || signature.flags != stratum_oir::SymbolFlags::none())
        {
            return Err(Error::Unsupported(
                "noncanonical group-owned ELF signature symbol",
            ));
        }
        for member in &group.members {
            if *member == group.section
                || find_object_section(object, *member).is_none()
                || !claimed_members.insert(*member)
            {
                return Err(Error::Malformed("ELF section group member"));
            }
            if declared_group_sections.contains(member) {
                return Err(Error::Unsupported("ELF group section is itself a member"));
            }
        }
        let expected = lowered_group_payload(&group.members, group.comdat, object.target().endian)?;
        if section.data != expected
            || section.size
                != u64::try_from(expected.len())
                    .ok()
                    .ok_or(Error::ValueOutOfRange("ELF section group payload"))?
        {
            return Err(Error::Malformed("ELF section group payload"));
        }
    }
    validate_skipped_group_section_references(
        object,
        facts,
        &group_sections,
        &signatures_by_group_section,
    )?;
    validate_mips_options_group_projection(object, facts, &group_sections)?;
    for fact in &facts.section_types {
        if fact.section_type == ELF_SHT_GROUP && !group_sections.contains(&fact.section) {
            return Err(Error::Malformed("ELF GROUP type lacks a group fact"));
        }
    }
    Ok(())
}

fn validate_mips_options_group_projection(
    object: &ObjectModule,
    facts: &ElfFacts,
    group_sections: &BTreeSet<SectionId>,
) -> Result<()> {
    if group_sections.is_empty() {
        return Ok(());
    }
    for fact in facts
        .section_types
        .iter()
        .filter(|fact| fact.section_type == ELF_SHT_MIPS_OPTIONS)
    {
        let section = find_object_section(object, fact.section).ok_or(Error::Malformed(
            "MIPS options fact references missing section",
        ))?;
        let mut cursor = 0;
        while let Some((next, raw)) =
            next_raised_mips_option_index(&section.data, cursor, object.target().endian)?
        {
            cursor = next;
            if raw == 0 {
                continue;
            }
            if raw >= ELF_SHN_LORESERVE {
                return Err(Error::Unsupported("extended MIPS options section index"));
            }
            let target = SectionId::from_raw(u32::from(raw) - 1);
            if find_object_section(object, target).is_none() {
                return Err(Error::Malformed("MIPS option references missing section"));
            }
            if group_sections.contains(&target) {
                return Err(Error::Unsupported(
                    "MIPS option references an ELF group section",
                ));
            }
            let projected = object
                .sections()
                .take(target.index().saturating_add(1))
                .filter(|(section_id, _)| !group_sections.contains(section_id))
                .count();
            if projected != usize::from(raw) {
                return Err(Error::Unsupported(
                    "MIPS options section index changes when ELF groups are projected",
                ));
            }
        }
    }
    Ok(())
}

fn next_raised_mips_option_index(
    data: &[u8],
    cursor: usize,
    endian: Endianness,
) -> Result<Option<(usize, u16)>> {
    let tail = data
        .get(cursor..)
        .ok_or(Error::Malformed("MIPS options descriptor offset"))?;
    if tail.is_empty() || tail.iter().all(|byte| *byte == 0) {
        return Ok(None);
    }
    let header = tail
        .get(..8)
        .ok_or(Error::Malformed("truncated MIPS options descriptor"))?;
    let size = usize::from(
        *header
            .get(1)
            .ok_or(Error::Malformed("MIPS options descriptor size"))?,
    );
    if size < 8 {
        return Err(Error::Malformed("MIPS options descriptor size"));
    }
    let next = cursor
        .checked_add(size)
        .ok_or(Error::ValueOutOfRange("MIPS options descriptor end"))?;
    if next > data.len() {
        return Err(Error::Malformed("truncated MIPS options descriptor"));
    }
    let encoded = header
        .get(2..4)
        .ok_or(Error::Malformed("MIPS options section index"))?
        .try_into()
        .ok()
        .ok_or(Error::Malformed("MIPS options section index"))?;
    let section = match endian {
        Endianness::Little => u16::from_le_bytes(encoded),
        Endianness::Big => u16::from_be_bytes(encoded),
    };
    Ok(Some((next, section)))
}

fn validate_skipped_group_section_references(
    object: &ObjectModule,
    facts: &ElfFacts,
    group_sections: &BTreeSet<SectionId>,
    signatures_by_group_section: &BTreeMap<SectionId, SymbolId>,
) -> Result<()> {
    for (symbol_id, symbol) in object.symbols() {
        let Some(section) = symbol
            .section
            .filter(|section| group_sections.contains(section))
        else {
            continue;
        };
        if signatures_by_group_section.get(&section) != Some(&symbol_id) {
            return Err(Error::Unsupported(
                "non-signature symbol is defined in an ELF group section",
            ));
        }
    }
    if object
        .relocations()
        .any(|(_, relocation)| group_sections.contains(&relocation.section))
    {
        return Err(Error::Unsupported(
            "relocation is owned by an ELF group section",
        ));
    }
    if object.segments().iter().any(|segment| {
        segment
            .sections
            .iter()
            .any(|id| group_sections.contains(id))
    }) {
        return Err(Error::Unsupported(
            "loader segment references an ELF group section",
        ));
    }
    if facts.section_attributes.iter().any(|attributes| {
        [attributes.link_order, attributes.info_link, attributes.link]
            .into_iter()
            .flatten()
            .any(|linked| group_sections.contains(&linked))
    }) {
        return Err(Error::Unsupported(
            "ELF section metadata references an ELF group section",
        ));
    }
    Ok(())
}

#[derive(Debug, Default)]
struct RaisedElfIndex<'a> {
    section_types: BTreeMap<SectionId, u32>,
    attributes: BTreeMap<SectionId, &'a ElfSectionAttributesFact>,
    group_sections: BTreeSet<SectionId>,
    groups_by_member: BTreeMap<SectionId, &'a ElfSectionGroupFact>,
}

impl<'a> RaisedElfIndex<'a> {
    fn new(object: &'a ObjectModule) -> Self {
        let Some(facts) = object.elf() else {
            return Self::default();
        };
        let section_types = facts
            .section_types
            .iter()
            .map(|fact| (fact.section, fact.section_type))
            .collect();
        let attributes = facts
            .section_attributes
            .iter()
            .map(|fact| (fact.section, fact))
            .collect();
        let group_sections = facts
            .section_groups
            .iter()
            .map(|group| group.section)
            .collect();
        let mut groups_by_member = BTreeMap::new();
        for group in &facts.section_groups {
            for member in &group.members {
                groups_by_member.insert(*member, group);
            }
        }
        Self {
            section_types,
            attributes,
            group_sections,
            groups_by_member,
        }
    }

    fn is_group_section(&self, section: SectionId) -> bool {
        self.group_sections.contains(&section)
    }

    fn section_type(&self, section: SectionId) -> Option<u32> {
        self.section_types.get(&section).copied()
    }

    fn attributes(&self, section: SectionId) -> Option<&'a ElfSectionAttributesFact> {
        self.attributes.get(&section).copied()
    }

    fn group_for_member(&self, section: SectionId) -> Option<&'a ElfSectionGroupFact> {
        self.groups_by_member.get(&section).copied()
    }
}

const fn lowered_elf_section_type(section_type: Option<crate::ElfSectionType>) -> Option<u32> {
    match section_type {
        Some(crate::ElfSectionType::StrTab) => Some(ELF_SHT_STRTAB),
        Some(crate::ElfSectionType::Hash) => Some(ELF_SHT_HASH),
        Some(crate::ElfSectionType::Dynamic) => Some(ELF_SHT_DYNAMIC),
        Some(crate::ElfSectionType::Note) => Some(ELF_SHT_NOTE),
        Some(crate::ElfSectionType::DynSym) => Some(ELF_SHT_DYNSYM),
        Some(crate::ElfSectionType::GnuHash) => Some(ELF_SHT_GNU_HASH),
        Some(crate::ElfSectionType::InitArray) => Some(ELF_SHT_INIT_ARRAY),
        Some(crate::ElfSectionType::FiniArray) => Some(ELF_SHT_FINI_ARRAY),
        Some(crate::ElfSectionType::PreInitArray) => Some(ELF_SHT_PREINIT_ARRAY),
        Some(crate::ElfSectionType::GnuAttributes) => Some(ELF_SHT_GNU_ATTRIBUTES),
        Some(crate::ElfSectionType::ProcessorAttributes) => Some(ELF_SHT_PROCESSOR_ATTRIBUTES),
        Some(crate::ElfSectionType::MipsRegInfo) => Some(ELF_SHT_MIPS_REGINFO),
        Some(crate::ElfSectionType::MipsAbiFlags) => Some(ELF_SHT_MIPS_ABIFLAGS),
        Some(crate::ElfSectionType::MipsOptions) => Some(ELF_SHT_MIPS_OPTIONS),
        Some(crate::ElfSectionType::MipsDwarf) => Some(ELF_SHT_MIPS_DWARF),
        Some(crate::ElfSectionType::LlvmAddrsig) => Some(ELF_SHT_LLVM_ADDRSIG),
        Some(
            crate::ElfSectionType::X8664Unwind
            | crate::ElfSectionType::ArmExidx
            | crate::ElfSectionType::Ia64Unwind
            | crate::ElfSectionType::PaRiscUnwind,
        ) => Some(ELF_SHT_IA64_UNWIND),
        Some(crate::ElfSectionType::ProgBits | crate::ElfSectionType::NoBits) | None => None,
    }
}

fn raised_elf_section_type(
    object: &ObjectModule,
    raw: Option<u32>,
) -> Option<crate::ElfSectionType> {
    let raw = raw?;
    match raw {
        ELF_SHT_STRTAB => Some(crate::ElfSectionType::StrTab),
        ELF_SHT_HASH => Some(crate::ElfSectionType::Hash),
        ELF_SHT_DYNAMIC => Some(crate::ElfSectionType::Dynamic),
        ELF_SHT_NOTE => Some(crate::ElfSectionType::Note),
        ELF_SHT_DYNSYM => Some(crate::ElfSectionType::DynSym),
        ELF_SHT_GNU_HASH => Some(crate::ElfSectionType::GnuHash),
        ELF_SHT_INIT_ARRAY => Some(crate::ElfSectionType::InitArray),
        ELF_SHT_FINI_ARRAY => Some(crate::ElfSectionType::FiniArray),
        ELF_SHT_PREINIT_ARRAY => Some(crate::ElfSectionType::PreInitArray),
        ELF_SHT_GNU_ATTRIBUTES => Some(crate::ElfSectionType::GnuAttributes),
        ELF_SHT_PROCESSOR_ATTRIBUTES => Some(crate::ElfSectionType::ProcessorAttributes),
        ELF_SHT_MIPS_REGINFO if is_mips_arch(object.target().arch) => {
            Some(crate::ElfSectionType::MipsRegInfo)
        }
        ELF_SHT_MIPS_OPTIONS if is_mips_arch(object.target().arch) => {
            Some(crate::ElfSectionType::MipsOptions)
        }
        ELF_SHT_MIPS_ABIFLAGS if is_mips_arch(object.target().arch) => {
            Some(crate::ElfSectionType::MipsAbiFlags)
        }
        ELF_SHT_MIPS_DWARF if is_mips_arch(object.target().arch) => {
            Some(crate::ElfSectionType::MipsDwarf)
        }
        ELF_SHT_LLVM_ADDRSIG => Some(crate::ElfSectionType::LlvmAddrsig),
        ELF_SHT_IA64_UNWIND if object.target().arch == Architecture::X86_64 => {
            Some(crate::ElfSectionType::X8664Unwind)
        }
        ELF_SHT_IA64_UNWIND if object.target().arch == Architecture::Arm => {
            Some(crate::ElfSectionType::ArmExidx)
        }
        ELF_SHT_IA64_UNWIND if object.target().arch == Architecture::Ia64 => {
            Some(crate::ElfSectionType::Ia64Unwind)
        }
        ELF_SHT_IA64_UNWIND if is_parisc_arch(object.target().arch) => {
            Some(crate::ElfSectionType::PaRiscUnwind)
        }
        _ => None,
    }
}

const fn is_mips_arch(arch: Architecture) -> bool {
    matches!(arch, Architecture::Mips | Architecture::Mips64)
}

const fn is_parisc_arch(arch: Architecture) -> bool {
    matches!(arch, Architecture::PaRisc | Architecture::PaRisc64)
}

fn find_object_section(object: &ObjectModule, wanted: SectionId) -> Option<&Section> {
    object.get_section(wanted)
}

fn find_object_symbol(object: &ObjectModule, wanted: SymbolId) -> Option<&SymbolEntry> {
    object.get_symbol(wanted)
}

#[derive(Debug, Clone, Copy)]
struct RelocationRange {
    start: u64,
    end: u64,
}

#[derive(Debug, Default)]
struct RelocationRangeIndex {
    ranges: Vec<RelocationRange>,
    prefix_max_end: Vec<u64>,
}

impl RelocationRangeIndex {
    fn new(mut ranges: Vec<RelocationRange>) -> Result<Self> {
        ranges.retain(|range| range.end > range.start);
        ranges.sort_by_key(|range| (range.start, range.end));
        let mut prefix_max_end = Vec::new();
        prefix_max_end
            .try_reserve_exact(ranges.len())
            .ok()
            .ok_or(Error::ValueOutOfRange("raised relocation range index"))?;
        let mut max_end = 0_u64;
        for range in &ranges {
            max_end = max_end.max(range.end);
            prefix_max_end.push(max_end);
        }
        Ok(Self {
            ranges,
            prefix_max_end,
        })
    }

    fn contains_interior(&self, offset: u64) -> bool {
        let prior_count = self.ranges.partition_point(|range| range.start < offset);
        prior_count
            .checked_sub(1)
            .and_then(|index| self.prefix_max_end.get(index))
            .is_some_and(|end| offset < *end)
    }

    fn splits_range(&self, start: u64, len: usize) -> Result<bool> {
        let end = start
            .checked_add(
                u64::try_from(len)
                    .ok()
                    .ok_or(Error::ValueOutOfRange("instruction length"))?,
            )
            .ok_or(Error::ValueOutOfRange("instruction length"))?;
        let crosses_start = self
            .ranges
            .partition_point(|range| range.start < start)
            .checked_sub(1)
            .and_then(|index| self.prefix_max_end.get(index))
            .is_some_and(|range_end| start < *range_end);
        let crosses_end = self
            .ranges
            .partition_point(|range| range.start < end)
            .checked_sub(1)
            .and_then(|index| self.prefix_max_end.get(index))
            .is_some_and(|range_end| end < *range_end);
        Ok(crosses_start || crosses_end)
    }

    fn run_end(&self, start: u64) -> Option<u64> {
        let begin = self.ranges.partition_point(|range| range.start < start);
        let first = self
            .ranges
            .get(begin)
            .filter(|range| range.start == start)?;
        let mut end = first.end;
        for range in self.ranges.get(begin.saturating_add(1)..)? {
            if range.start >= end {
                break;
            }
            end = end.max(range.end);
        }
        Some(end)
    }
}

#[derive(Debug, Clone, Copy)]
struct RaisedItem {
    section: AsmSectionId,
    item: AsmItemId,
    start: u64,
    end: u64,
}

impl RaisedItem {
    const fn owns(self, offset: u64) -> bool {
        self.start <= offset && offset < self.end
    }
}

type RaisedItemIndex = BTreeMap<AsmSectionId, Vec<RaisedItem>>;

fn index_raised_items(items: &[RaisedItem]) -> Result<RaisedItemIndex> {
    let mut indexed = BTreeMap::<_, Vec<_>>::new();
    for item in items {
        let section_items = indexed.entry(item.section).or_default();
        section_items
            .try_reserve(1)
            .ok()
            .ok_or(Error::ValueOutOfRange("raised item index"))?;
        section_items.push(*item);
    }
    for section_items in indexed.values_mut() {
        section_items.sort_by_key(|item| (item.start, item.end));
    }
    Ok(indexed)
}

fn raised_item_owner(
    indexed: &RaisedItemIndex,
    section: AsmSectionId,
    offset: u64,
) -> Option<RaisedItem> {
    let items = indexed.get(&section)?;
    let candidates = items.partition_point(|item| item.start <= offset);
    items
        .get(..candidates)?
        .last()
        .copied()
        .filter(|item| item.owns(offset))
}

fn synthetic_span() -> stratum_diagnostics::Span {
    stratum_diagnostics::Span::point(stratum_diagnostics::FileId::from_raw(0), 0)
}

fn add_raised_item(
    module: &mut AsmModule,
    raised_items: &mut Vec<RaisedItem>,
    section: AsmSectionId,
    item: AsmItem,
    start: u64,
    size: u64,
) -> Result<()> {
    let end = start
        .checked_add(size)
        .ok_or(Error::ValueOutOfRange("raised item size"))?;
    raised_items
        .try_reserve(1)
        .ok()
        .ok_or(Error::ValueOutOfRange("raised item metadata"))?;
    let item = module.add_item(section, item, synthetic_span())?;
    raised_items.push(RaisedItem {
        section,
        item,
        start,
        end,
    });
    Ok(())
}

fn add_labels_at(
    module: &mut AsmModule,
    section: AsmSectionId,
    labels: &[(u64, AsmSymbolId)],
    label_index: &mut usize,
    offset: u64,
) -> Result<()> {
    while let Some(&(label_offset, symbol)) = labels.get(*label_index) {
        if label_offset != offset {
            break;
        }
        module.add_item(section, AsmItem::Label(symbol), synthetic_span())?;
        *label_index = (*label_index)
            .checked_add(1)
            .ok_or(Error::ValueOutOfRange("label index"))?;
    }
    Ok(())
}

fn label_splits_range(
    labels: &[(u64, AsmSymbolId)],
    label_index: usize,
    start: u64,
    len: usize,
) -> Result<bool> {
    let end = start
        .checked_add(
            u64::try_from(len)
                .ok()
                .ok_or(Error::ValueOutOfRange("instruction length"))?,
        )
        .ok_or(Error::ValueOutOfRange("instruction length"))?;
    Ok(labels
        .get(label_index)
        .is_some_and(|(offset, _)| start < *offset && *offset < end))
}

fn copy_byte_range(data: &[u8], start: usize, end: usize, what: &'static str) -> Result<Vec<u8>> {
    let source = data.get(start..end).ok_or(Error::ValueOutOfRange(what))?;
    let mut bytes = fallible_vec(source.len(), what)?;
    bytes.extend_from_slice(source);
    Ok(bytes)
}

fn fallible_vec<T>(capacity: usize, what: &'static str) -> Result<Vec<T>> {
    let mut values = Vec::new();
    reserve_exact(&mut values, capacity, what)?;
    Ok(values)
}

fn reserve_exact<T>(values: &mut Vec<T>, additional: usize, what: &'static str) -> Result<()> {
    values
        .try_reserve_exact(additional)
        .map_err(|_| Error::ValueOutOfRange(what))
}

fn push_opaque(
    module: &mut AsmModule,
    raised_items: &mut Vec<RaisedItem>,
    section: AsmSectionId,
    data: &[u8],
    start: usize,
    end: usize,
) -> Result<()> {
    let bytes = copy_byte_range(data, start, end, "opaque range")?;
    add_raised_item(
        module,
        raised_items,
        section,
        AsmItem::OpaqueBytes(bytes),
        u64::try_from(start)
            .ok()
            .ok_or(Error::ValueOutOfRange("opaque range"))?,
        u64::try_from(end.saturating_sub(start))
            .ok()
            .ok_or(Error::ValueOutOfRange("opaque range"))?,
    )
}

fn raise_data_section(
    module: &mut AsmModule,
    raised_items: &mut Vec<RaisedItem>,
    section: AsmSectionId,
    object_section: &Section,
    labels: &[(u64, AsmSymbolId)],
    label_index: &mut usize,
) -> Result<()> {
    let data_len = u64::try_from(object_section.data.len())
        .ok()
        .ok_or(Error::ValueOutOfRange("section size"))?;
    let mut offset = 0_u64;
    while offset < data_len {
        add_labels_at(module, section, labels, label_index, offset)?;
        let next_label = if let Some((label_offset, _)) = labels.get(*label_index) {
            (*label_offset).min(data_len)
        } else {
            data_len
        };
        let end = next_label.max(offset.saturating_add(1));
        let start_index = usize::try_from(offset)
            .ok()
            .ok_or(Error::ValueOutOfRange("section offset"))?;
        let end_index = usize::try_from(end)
            .ok()
            .ok_or(Error::ValueOutOfRange("section offset"))?;
        let bytes = copy_byte_range(&object_section.data, start_index, end_index, "section data")?;
        let added = add_raised_item(
            module,
            raised_items,
            section,
            AsmItem::Data(Data::bytes(bytes)),
            offset,
            end - offset,
        );
        added?;
        offset = end;
    }
    add_labels_at(module, section, labels, label_index, data_len)?;
    raise_zero_fill(
        module,
        raised_items,
        section,
        labels,
        label_index,
        data_len,
        object_section.size.max(data_len),
    )
}

fn raise_zero_fill(
    module: &mut AsmModule,
    raised_items: &mut Vec<RaisedItem>,
    section: AsmSectionId,
    labels: &[(u64, AsmSymbolId)],
    label_index: &mut usize,
    mut offset: u64,
    end: u64,
) -> Result<()> {
    while offset < end {
        add_labels_at(module, section, labels, label_index, offset)?;
        let next_label = if let Some((label_offset, _)) = labels.get(*label_index) {
            (*label_offset).min(end)
        } else {
            end
        };
        let chunk_end = next_label.max(offset.saturating_add(1));
        let count = chunk_end - offset;
        let added = add_raised_item(
            module,
            raised_items,
            section,
            AsmItem::Data(Data {
                values: vec![DataValue::ZeroFill(count)],
            }),
            offset,
            count,
        );
        added?;
        offset = chunk_end;
    }
    add_labels_at(module, section, labels, label_index, end)
}

#[derive(Debug, Clone)]
struct LoweredSection {
    size: u64,
    data: Vec<u8>,
}

struct LowerSectionState<'a> {
    fixups: &'a LoweringFixupIndex,
    item_offsets: &'a mut IdMap<AsmItem, u64>,
    item_sizes: &'a mut IdMap<AsmItem, u64>,
    label_offsets: &'a mut IdMap<AsmSymbol, u64>,
    materialization_remaining: &'a mut usize,
}

#[derive(Debug, Default)]
struct LoweringFixupIndex {
    items: BTreeSet<AsmItemId>,
    data_fields: BTreeMap<(AsmItemId, u64, u8), crate::FixupId>,
}

impl LoweringFixupIndex {
    fn new(module: &AsmModule) -> Self {
        let mut index = Self::default();
        for (fixup_id, fixup) in module.fixups() {
            index.items.insert(fixup.item);
            index
                .data_fields
                .entry((fixup.item, fixup.offset, fixup.width))
                .or_insert(fixup_id);
        }
        index
    }

    fn contains_item(&self, item: AsmItemId) -> bool {
        self.items.contains(&item)
    }

    fn data_field(&self, item: AsmItemId, offset: u64, width: u8) -> Option<crate::FixupId> {
        self.data_fields.get(&(item, offset, width)).copied()
    }
}

#[derive(Debug, Clone)]
struct IdMap<K, V> {
    items: Vec<Option<V>>,
    _marker: core::marker::PhantomData<fn() -> K>,
}

impl<K, V: Copy> IdMap<K, V> {
    fn new(len: usize) -> Self {
        Self {
            items: vec![None; len],
            _marker: core::marker::PhantomData,
        }
    }

    fn try_new(len: usize, what: &'static str) -> Result<Self> {
        let mut items = fallible_vec(len, what)?;
        items.resize(len, None);
        Ok(Self {
            items,
            _marker: core::marker::PhantomData,
        })
    }

    fn insert(&mut self, id: stratum_arena::Id<K>, value: V) {
        if let Some(slot) = self.items.get_mut(id.index()) {
            *slot = Some(value);
        }
    }

    fn get(&self, id: stratum_arena::Id<K>) -> Result<V> {
        self.try_get(id)
            .ok_or(Error::Malformed("missing id mapping"))
    }

    fn try_get(&self, id: stratum_arena::Id<K>) -> Option<V> {
        self.items.get(id.index()).copied().flatten()
    }
}

/// Refines neutral narrow relocations once both the target and container format are known.
///
/// OIR's neutral kinds intentionally imply their field widths. ELF's supported one- and two-byte
/// relocations therefore use raw type numbers plus explicit width/PC-relative sidecars instead of
/// misrepresenting the field as a 32-bit neutral relocation.
#[expect(
    clippy::match_same_arms,
    clippy::too_many_lines,
    reason = "the audited ABI table keeps equal raw numbers explicit for each target"
)]
const fn refine_relocation_kind(
    spec: TargetSpec,
    format: BinaryFormat,
    kind: RelocKind,
    width: u8,
) -> (RelocKind, Option<bool>) {
    match (format, spec.arch, kind, width) {
        (BinaryFormat::Elf, Architecture::X86, RelocKind::Absolute32, 2) => {
            (RelocKind::Other(20), Some(false))
        }
        (BinaryFormat::Elf, Architecture::X86, RelocKind::Relative32, 2) => {
            (RelocKind::Other(21), Some(true))
        }
        (BinaryFormat::Elf, Architecture::X86, RelocKind::Absolute32, 1) => {
            (RelocKind::Other(22), Some(false))
        }
        (BinaryFormat::Elf, Architecture::X86, RelocKind::Relative32, 1) => {
            (RelocKind::Other(23), Some(true))
        }
        (BinaryFormat::Elf, Architecture::X86_64, RelocKind::Absolute32, 2) => {
            (RelocKind::Other(12), Some(false))
        }
        (BinaryFormat::Elf, Architecture::X86_64, RelocKind::Relative32, 2) => {
            (RelocKind::Other(13), Some(true))
        }
        (BinaryFormat::Elf, Architecture::X86_64, RelocKind::Absolute32, 1) => {
            (RelocKind::Other(14), Some(false))
        }
        (BinaryFormat::Elf, Architecture::X86_64, RelocKind::Relative32, 1) => {
            (RelocKind::Other(15), Some(true))
        }
        (BinaryFormat::Elf, Architecture::Aarch64, RelocKind::Absolute32, 2) => {
            (RelocKind::Other(259), Some(false))
        }
        (BinaryFormat::Elf, Architecture::Aarch64, RelocKind::Relative32, 2) => {
            (RelocKind::Other(262), Some(true))
        }
        (BinaryFormat::Elf, Architecture::Arm, RelocKind::Absolute32, 2) => {
            (RelocKind::Other(5), Some(false))
        }
        (BinaryFormat::Elf, Architecture::Arm, RelocKind::Absolute32, 1) => {
            (RelocKind::Other(8), Some(false))
        }
        (
            BinaryFormat::Elf,
            Architecture::PowerPc | Architecture::PowerPc64,
            RelocKind::Absolute32,
            2,
        ) => (RelocKind::Other(3), Some(false)),
        (
            BinaryFormat::Elf,
            Architecture::Sparc | Architecture::Sparc64,
            RelocKind::Absolute32,
            1,
        ) => (RelocKind::Other(1), Some(false)),
        (
            BinaryFormat::Elf,
            Architecture::Sparc | Architecture::Sparc64,
            RelocKind::Absolute32,
            2,
        ) => (RelocKind::Other(2), Some(false)),
        (BinaryFormat::Elf, Architecture::S390x, RelocKind::Absolute32, 1) => {
            (RelocKind::Other(1), Some(false))
        }
        (BinaryFormat::Elf, Architecture::S390x, RelocKind::Absolute32, 2) => {
            (RelocKind::Other(3), Some(false))
        }
        (BinaryFormat::Elf, Architecture::Avr, RelocKind::Absolute32, 1) => {
            (RelocKind::Other(26), Some(false))
        }
        (BinaryFormat::Elf, Architecture::Avr, RelocKind::Absolute32, 2) => {
            (RelocKind::Other(4), Some(false))
        }
        (BinaryFormat::Elf, Architecture::Msp430, RelocKind::Absolute32, 1) => {
            (RelocKind::Other(3), Some(false))
        }
        (BinaryFormat::Elf, Architecture::Msp430, RelocKind::Absolute32, 2) => {
            (RelocKind::Other(2), Some(false))
        }
        (BinaryFormat::Elf, Architecture::SuperH, RelocKind::Absolute32, 1) => {
            (RelocKind::Other(34), Some(false))
        }
        (BinaryFormat::Elf, Architecture::SuperH, RelocKind::Absolute32, 2) => {
            (RelocKind::Other(33), Some(false))
        }
        (BinaryFormat::Elf, Architecture::H8300, RelocKind::Absolute32, 1) => {
            (RelocKind::Other(24), Some(false))
        }
        (BinaryFormat::Elf, Architecture::H8300, RelocKind::Absolute32, 2) => {
            (RelocKind::Other(17), Some(false))
        }
        (BinaryFormat::Elf, Architecture::Arc, RelocKind::Absolute32, 1) => {
            (RelocKind::Other(1), Some(false))
        }
        (BinaryFormat::Elf, Architecture::Arc, RelocKind::Absolute32, 2) => {
            (RelocKind::Other(2), Some(false))
        }
        (
            BinaryFormat::Elf,
            Architecture::Sparc | Architecture::Sparc64,
            RelocKind::Relative32,
            1,
        ) => (RelocKind::Other(4), Some(true)),
        (
            BinaryFormat::Elf,
            Architecture::Sparc | Architecture::Sparc64,
            RelocKind::Relative32,
            2,
        ) => (RelocKind::Other(5), Some(true)),
        (BinaryFormat::Elf, Architecture::Alpha, RelocKind::Relative32, 2) => {
            (RelocKind::Other(9), Some(true))
        }
        (
            BinaryFormat::Elf,
            Architecture::PowerPc | Architecture::PowerPc64,
            RelocKind::Relative32,
            2,
        ) => (RelocKind::Other(249), Some(true)),
        (BinaryFormat::Elf, Architecture::M68k, RelocKind::Absolute32, 2) => {
            (RelocKind::Other(2), Some(false))
        }
        (BinaryFormat::Elf, Architecture::M68k, RelocKind::Relative32, 2) => {
            (RelocKind::Other(5), Some(true))
        }
        (BinaryFormat::Elf, Architecture::M68k, RelocKind::Absolute32, 1) => {
            (RelocKind::Other(3), Some(false))
        }
        (BinaryFormat::Elf, Architecture::M68k, RelocKind::Relative32, 1) => {
            (RelocKind::Other(6), Some(true))
        }
        _ => (kind, None),
    }
}

fn target_spec(module: &AsmModule) -> Result<TargetSpec> {
    module
        .target()
        .spec
        .ok_or(Error::Unsupported("assembly target has no OIR target spec"))
}

/// Selects the native ELF addend convention for fixups without explicit provenance.
///
/// This is deliberately architecture-specific rather than ELF-class-specific. Several 32-bit
/// ABIs, including PowerPC, SPARC, AVR, and MSP430, use RELA, while BPF uses REL despite its
/// 64-bit ELF class. Fixups raised from an object retain their explicit provenance and bypass this
/// default.
const fn default_elf_explicit_addend(spec: TargetSpec, format: BinaryFormat) -> Option<bool> {
    if !matches!(format, BinaryFormat::Elf) {
        return None;
    }
    Some(!matches!(
        spec.arch,
        Architecture::X86
            | Architecture::Arm
            | Architecture::Mips
            | Architecture::Bpf
            | Architecture::D10v
            | Architecture::M68hc11
    ))
}

fn projected_elf_header_flags(
    module: &AsmModule,
    format: BinaryFormat,
    spec: TargetSpec,
) -> Result<u32> {
    let target = module.target();
    if (target.family == crate::IsaFamily::Avr) != (spec.arch == Architecture::Avr) {
        return Err(Error::Malformed("mixed AVR target architecture state"));
    }
    if (target.family == crate::IsaFamily::Kvx) != (spec.arch == Architecture::Kvx) {
        return Err(Error::Malformed("mixed KVX target architecture state"));
    }
    if format != BinaryFormat::Elf {
        if target.family == crate::IsaFamily::Kvx {
            return Err(Error::Unsupported("KVX target mode requires ELF"));
        }
        if module.elf_header_flags() != 0 {
            return Err(Error::Unsupported("ELF header flags require ELF"));
        }
        return Ok(0);
    }
    Ok(default_elf_header_flags(module)?.unwrap_or(0))
}

/// Returns the explicit or target-derived ELF header flags for an assembly module.
///
/// The result is `None` only when the target has no mandatory nonzero default. Mode-sensitive
/// targets are validated here so GAS and neutral object lowering share one ABI policy.
///
/// # Errors
///
/// Returns an error when a mode is unsupported or conflicts with explicit ELF facts or enabled
/// target features.
pub fn default_elf_header_flags(module: &AsmModule) -> Result<Option<u32>> {
    if module.target().family == crate::IsaFamily::Csky
        && let Some(mode) = module.target().mode
    {
        let _ = module.resolve(mode)?;
        return Err(Error::Unsupported(
            "coarse C-SKY analysis mode has no concrete ELF profile",
        ));
    }
    match module.target().family {
        crate::IsaFamily::Avr => avr_profile_elf_header_flags(module).map(Some),
        crate::IsaFamily::Kvx => {
            let expected = kvx_mode_elf_header_flags(module)?;
            if module.has_explicit_elf_header_flags() && module.elf_header_flags() != expected {
                return Err(Error::Malformed(
                    "KVX target mode conflicts with ELF header flags",
                ));
            }
            Ok(Some(expected))
        }
        _ if module.has_explicit_elf_header_flags() => Ok(Some(module.elf_header_flags())),
        family => Ok(module
            .target()
            .spec
            .or_else(|| fixed_default_target_spec(family))
            .and_then(TargetSpec::default_elf_header_flags)),
    }
}

fn fixed_default_target_spec(family: crate::IsaFamily) -> Option<TargetSpec> {
    Some(match family {
        crate::IsaFamily::Arm => TargetSpec::arm(),
        crate::IsaFamily::Ia64 => TargetSpec::ia64(),
        crate::IsaFamily::PaRisc => TargetSpec::parisc(),
        crate::IsaFamily::LoongArch => TargetSpec::loongarch64(),
        crate::IsaFamily::Bpf => TargetSpec::bpf(),
        crate::IsaFamily::Csky => TargetSpec::csky(),
        crate::IsaFamily::Arc => TargetSpec::arc(),
        crate::IsaFamily::Cr16 => TargetSpec::cr16(),
        crate::IsaFamily::Cris => TargetSpec::cris(),
        crate::IsaFamily::H8300 => TargetSpec::h8300(),
        crate::IsaFamily::Iq2000 => TargetSpec::iq2000(),
        crate::IsaFamily::Lm32 => TargetSpec::lm32(),
        crate::IsaFamily::M32c => TargetSpec::m32c(),
        crate::IsaFamily::M68hc11 => TargetSpec::m68hc11(),
        crate::IsaFamily::M68k => TargetSpec::m68k(),
        crate::IsaFamily::Mn10300 => TargetSpec::mn10300(),
        crate::IsaFamily::Mt => TargetSpec::mt(),
        crate::IsaFamily::Hexagon => TargetSpec::hexagon(),
        crate::IsaFamily::Msp430 => TargetSpec::msp430(),
        crate::IsaFamily::Pj => TargetSpec::pj(),
        crate::IsaFamily::SuperH => TargetSpec::superh(),
        _ => return None,
    })
}

fn avr_profile_elf_header_flags(module: &AsmModule) -> Result<u32> {
    let mode_flags = module
        .target()
        .mode
        .map(|mode| {
            Ok(match module.resolve(mode)? {
                "avr2" => ELF_EF_AVR_ARCH_AVR2,
                "avr3" => ELF_EF_AVR_ARCH_AVR3,
                "avr5" => ELF_EF_AVR_ARCH_AVR5,
                "avr" | "avre" | "avre+" | "avrxm" | "avrxt" | "avrrc" => {
                    return Err(Error::Unsupported(
                        "coarse AVR mode has no concrete ELF profile",
                    ));
                }
                _ => return Err(Error::Unsupported("AVR target mode")),
            })
        })
        .transpose()?;
    if module.has_explicit_elf_header_flags() {
        let flags = module.elf_header_flags();
        if !matches!(
            flags,
            ELF_EF_AVR_ARCH_AVR2 | ELF_EF_AVR_ARCH_AVR3 | ELF_EF_AVR_ARCH_AVR5
        ) || mode_flags.is_some_and(|expected| expected != flags)
        {
            return Err(Error::Malformed(
                "AVR target mode conflicts with ELF header flags",
            ));
        }
        Ok(flags)
    } else {
        Ok(mode_flags.unwrap_or(ELF_EF_AVR_ARCH_AVR2))
    }
}

fn kvx_mode_elf_header_flags(module: &AsmModule) -> Result<u32> {
    let mode = module
        .target()
        .mode
        .ok_or(Error::Unsupported("KVX target mode is required"))?;
    let mode = module.resolve(mode)?;
    let (flags, feature_prefix) = match mode {
        "kv3-v1" => (ELF_EF_KVX_KV3_V1_64, "kv3-v1-"),
        "kv3-v2" => (ELF_EF_KVX_KV3_V2_64, "kv3-v2-"),
        _ => return Err(Error::Unsupported("KVX target mode")),
    };
    for feature in &module.target().features {
        let feature = module.resolve(*feature)?;
        if !feature.starts_with(feature_prefix) {
            return Err(Error::Malformed("mixed KVX target mode and feature state"));
        }
    }
    Ok(flags)
}

fn restore_raised_target_mode(module: &mut AsmModule, object: &ObjectModule) -> Result<()> {
    if object.target().arch == Architecture::Avr {
        if object.format() != BinaryFormat::Elf {
            return Err(Error::Unsupported("AVR target mode requires ELF"));
        }
        let flags = object.elf().map_or(0, |facts| facts.header_flags);
        let mode = match flags {
            ELF_EF_AVR_ARCH_AVR2 => "avr2",
            ELF_EF_AVR_ARCH_AVR3 => "avr3",
            ELF_EF_AVR_ARCH_AVR5 => "avr5",
            _ => return Err(Error::Unsupported("AVR ELF header flags")),
        };
        let mode = module.intern(mode)?;
        module.target_mut().mode = Some(mode);
        return Ok(());
    }
    if object.target().arch != Architecture::Kvx {
        return Ok(());
    }
    if object.format() != BinaryFormat::Elf {
        return Err(Error::Unsupported("KVX target mode requires ELF"));
    }
    let flags = object.elf().map_or(0, |facts| facts.header_flags);
    let mode = match flags {
        ELF_EF_KVX_KV3_V1_64 => "kv3-v1",
        ELF_EF_KVX_KV3_V2_64 => "kv3-v2",
        _ => return Err(Error::Unsupported("KVX ELF header flags")),
    };
    let mode = module.intern(mode)?;
    module.target_mut().mode = Some(mode);
    Ok(())
}

const fn section_address(address: AddressPolicy) -> u64 {
    match address {
        AddressPolicy::Relocatable => 0,
        AddressPolicy::Fixed(address) => address,
    }
}

fn lower_symbol(
    asm: &AsmModule,
    object: &mut ObjectModule,
    symbol: &AsmSymbol,
    symbol_id: AsmSymbolId,
    section_map: &IdMap<AsmSection, SectionId>,
    label_offsets: &IdMap<AsmSymbol, u64>,
) -> Result<SymbolEntry> {
    let name = object.intern(asm.resolve(symbol.name)?)?;
    let section = match symbol.section {
        Some(section) => Some(section_map.get(section)?),
        None => None,
    };
    let mut offset = label_offsets.try_get(symbol_id).unwrap_or(symbol.offset);
    if object.format() == BinaryFormat::Elf
        && object.target().arch == Architecture::Arm
        && symbol.kind == stratum_oir::SymbolKind::Function
        && symbol.offset & 1 != 0
    {
        offset |= 1;
    }
    let value = lowered_symbol_value(object, section, offset, symbol.kind)?;
    Ok(SymbolEntry {
        name,
        value,
        size: symbol.size,
        section,
        kind: symbol.kind,
        binding: symbol.binding,
        flags: symbol.flags,
    })
}

fn raised_label_offset(object: &ObjectModule, symbol: &AsmSymbol) -> u64 {
    if object.format() == BinaryFormat::Elf
        && object.target().arch == Architecture::Arm
        && symbol.kind == stratum_oir::SymbolKind::Function
        && symbol.offset & 1 != 0
    {
        symbol.offset & !1
    } else {
        symbol.offset
    }
}

const fn uses_absolute_defined_symbol(
    format: BinaryFormat,
    kind: ObjectKind,
    symbol_kind: stratum_oir::SymbolKind,
) -> bool {
    !matches!(kind, ObjectKind::Relocatable)
        && match format {
            BinaryFormat::Elf => !matches!(symbol_kind, stratum_oir::SymbolKind::Tls),
            BinaryFormat::MachO => true,
            BinaryFormat::Pe | BinaryFormat::Wasm => false,
        }
}

fn lowered_symbol_value(
    object: &ObjectModule,
    section: Option<SectionId>,
    offset: u64,
    symbol_kind: stratum_oir::SymbolKind,
) -> Result<u64> {
    if object.format() == BinaryFormat::Elf
        && object.kind() != ObjectKind::Relocatable
        && symbol_kind == stratum_oir::SymbolKind::Tls
        && let Some(section) = section
    {
        return elf_tls_section_offset(object, section)?
            .checked_add(offset)
            .ok_or(Error::ValueOutOfRange("TLS symbol offset"));
    }
    if uses_absolute_defined_symbol(object.format(), object.kind(), symbol_kind)
        && let Some(section) = section
    {
        return object
            .section(section)
            .address
            .checked_add(offset)
            .ok_or(Error::ValueOutOfRange("symbol address"));
    }
    Ok(offset)
}

fn raised_symbol_offset(object: &ObjectModule, symbol: &SymbolEntry) -> Result<u64> {
    if object.format() == BinaryFormat::Elf
        && object.kind() != ObjectKind::Relocatable
        && symbol.kind == stratum_oir::SymbolKind::Tls
        && let Some(section) = symbol.section
    {
        return symbol
            .value
            .checked_sub(elf_tls_section_offset(object, section)?)
            .ok_or(Error::Malformed(
                "TLS symbol precedes its section template offset",
            ));
    }
    if uses_absolute_defined_symbol(object.format(), object.kind(), symbol.kind)
        && let Some(section) = symbol.section
    {
        return symbol
            .value
            .checked_sub(object.section(section).address)
            .ok_or(Error::Malformed("symbol address precedes section"));
    }
    Ok(symbol.value)
}

fn elf_tls_section_offset(object: &ObjectModule, section: SectionId) -> Result<u64> {
    let template_address = if let Some(template) = object.tls_template() {
        template.address
    } else {
        let mut lowest: Option<u64> = None;
        for (id, candidate) in object.sections() {
            let mut has_tls_symbol = false;
            for (_, symbol) in object.symbols() {
                if symbol.kind == stratum_oir::SymbolKind::Tls && symbol.section == Some(id) {
                    has_tls_symbol = true;
                    break;
                }
            }
            if candidate.flags.tls || has_tls_symbol {
                lowest = Some(match lowest {
                    Some(address) => address.min(candidate.address),
                    None => candidate.address,
                });
            }
        }
        lowest.ok_or(Error::Malformed("TLS symbol has no TLS template section"))?
    };
    object
        .section(section)
        .address
        .checked_sub(template_address)
        .ok_or(Error::Malformed("TLS section precedes template address"))
}

#[cfg(test)]
fn lower_fixup_symbol(
    module: &AsmModule,
    fixup: crate::FixupId,
    symbol_map: &IdMap<AsmSymbol, SymbolId>,
    section_map: &IdMap<AsmSection, SectionId>,
    section_symbols: &mut IdMap<AsmSection, SymbolId>,
    object: &mut ObjectModule,
    expr: &Expr,
) -> Result<(SymbolId, i64)> {
    let mut symbols_by_name = BTreeMap::new();
    for (symbol_id, symbol) in module.symbols() {
        symbols_by_name.entry(symbol.name).or_insert(symbol_id);
    }
    let context = LowerFixupContext {
        symbols_by_name: &symbols_by_name,
        symbol_map,
        section_map,
    };
    lower_fixup_symbol_indexed(module, fixup, &context, section_symbols, object, expr)
}

struct LowerFixupContext<'a> {
    symbols_by_name: &'a BTreeMap<stratum_arena::Symbol, AsmSymbolId>,
    symbol_map: &'a IdMap<AsmSymbol, SymbolId>,
    section_map: &'a IdMap<AsmSection, SectionId>,
}

fn lower_fixup_symbol_indexed(
    module: &AsmModule,
    fixup: crate::FixupId,
    context: &LowerFixupContext<'_>,
    section_symbols: &mut IdMap<AsmSection, SymbolId>,
    object: &mut ObjectModule,
    expr: &Expr,
) -> Result<(SymbolId, i64)> {
    if let Some(symbol) = module.fixup_symbol(fixup) {
        return Ok((context.symbol_map.get(symbol)?, 0));
    }
    match expr {
        Expr::Integer(0) => {
            // A numeric PC-relative target needs an absolute origin through object lowering.
            // The dedicated GAS ELF writer represents this with ELF's null symbol index.
            let name = object.intern("")?;
            let symbol = object.add_symbol(SymbolEntry {
                name,
                value: 0,
                size: 0,
                section: None,
                kind: stratum_oir::SymbolKind::None,
                binding: stratum_oir::SymbolBinding::Local,
                flags: stratum_oir::SymbolFlags::none(),
            })?;
            Ok((symbol, 0))
        }

        Expr::Symbol(name) => context
            .symbols_by_name
            .get(name)
            .copied()
            .ok_or(Error::UnknownSymbol)
            .and_then(|symbol| context.symbol_map.get(symbol).map(|lowered| (lowered, 0))),
        Expr::SectionOffset { section, offset } => {
            lower_section_offset_symbol(context, section_symbols, object, *section, *offset)
        }
        _ => Err(Error::Unsupported("non-symbol fixup target")),
    }
}

fn lower_section_offset_symbol(
    context: &LowerFixupContext<'_>,
    section_symbols: &mut IdMap<AsmSection, SymbolId>,
    object: &mut ObjectModule,
    section: AsmSectionId,
    offset: u64,
) -> Result<(SymbolId, i64)> {
    let addend = i64::try_from(offset)
        .map_err(|_| Error::ValueOutOfRange("section-relative fixup addend"))?;
    if let Some(symbol) = section_symbols.try_get(section) {
        return Ok((symbol, addend));
    }
    let object_section = context.section_map.get(section)?;
    let name = object.section(object_section).name;
    let value = if uses_absolute_defined_symbol(
        object.format(),
        object.kind(),
        stratum_oir::SymbolKind::Section,
    ) {
        object.section(object_section).address
    } else {
        0
    };
    let symbol = object.add_symbol(SymbolEntry {
        name,
        value,
        size: 0,
        section: Some(object_section),
        kind: stratum_oir::SymbolKind::Section,
        binding: stratum_oir::SymbolBinding::Local,
        flags: stratum_oir::SymbolFlags::none(),
    })?;
    section_symbols.insert(section, symbol);
    Ok((symbol, addend))
}

#[cfg(test)]
fn emit_data(
    module: &AsmModule,
    item: AsmItemId,
    data: &Data,
    spec: TargetSpec,
    out: &mut Vec<u8>,
    materialization_remaining: &mut usize,
) -> Result<()> {
    let fixups = LoweringFixupIndex::new(module);
    emit_data_indexed(
        module,
        &fixups,
        item,
        data,
        spec,
        out,
        materialization_remaining,
    )
}

fn emit_data_indexed(
    module: &AsmModule,
    fixups: &LoweringFixupIndex,
    item: AsmItemId,
    data: &Data,
    spec: TargetSpec,
    out: &mut Vec<u8>,
    materialization_remaining: &mut usize,
) -> Result<()> {
    let item_start = out.len();
    for value in &data.values {
        match value {
            DataValue::Bytes(bytes) => {
                consume_materialization(materialization_remaining, bytes.len(), "data")?;
                reserve_materialized_bytes(out, bytes.len(), "data")?;
                out.extend_from_slice(bytes);
            }
            DataValue::Integer { value, width } => {
                let inner = u64::try_from(out.len().saturating_sub(item_start))
                    .ok()
                    .ok_or(Error::ValueOutOfRange("data fixup offset"))?;
                let matching_fixup = fixups.data_field(item, inner, *width);
                match matching_fixup {
                    Some(fixup_id) if module.fixup_explicit_addend(fixup_id) != Some(false) => {
                        let width = relocatable_integer_width(*width)?;
                        consume_materialization(materialization_remaining, width, "data")?;
                        let new_len = reserve_materialized_bytes(out, width, "data")?;
                        out.resize(new_len, 0);
                    }
                    Some(_) => {
                        consume_materialization(
                            materialization_remaining,
                            relocatable_integer_width(*width)?,
                            "integer data",
                        )?;
                        let value = match eval_absolute(module, value) {
                            Ok(value) => value,
                            Err(Error::Unsupported("non-absolute data expression")) => 0,
                            Err(error) => return Err(error),
                        };
                        emit_integer(value, *width, spec, out)?;
                    }
                    None => {
                        let materialized_width = constant_integer_width(*width)?;
                        consume_materialization(
                            materialization_remaining,
                            materialized_width,
                            "integer data",
                        )?;
                        emit_integer(eval_absolute(module, value)?, *width, spec, out)?;
                    }
                }
            }
            DataValue::ZeroFill(count) => {
                let count_len = usize::try_from(*count)
                    .ok()
                    .ok_or(Error::ValueOutOfRange("zero fill"))?;
                consume_materialization(materialization_remaining, count_len, "zero fill")?;
                extend_zero_fill(out, *count)?;
            }
        }
    }
    Ok(())
}

fn consume_materialization(
    remaining: &mut usize,
    additional: usize,
    what: &'static str,
) -> Result<()> {
    *remaining = remaining
        .checked_sub(additional)
        .ok_or(Error::ValueOutOfRange(what))?;
    Ok(())
}

fn extend_zero_fill(out: &mut Vec<u8>, count: u64) -> Result<()> {
    let len = usize::try_from(count)
        .ok()
        .ok_or(Error::ValueOutOfRange("zero fill"))?;
    let new_len = reserve_materialized_bytes(out, len, "zero fill")?;
    out.resize(new_len, 0);
    Ok(())
}

fn reserve_materialized_bytes(
    out: &mut Vec<u8>,
    additional: usize,
    what: &'static str,
) -> Result<usize> {
    let new_len = out
        .len()
        .checked_add(additional)
        .ok_or(Error::ValueOutOfRange(what))?;
    if new_len > MAX_MATERIALIZED_SECTION_BYTES {
        return Err(Error::ValueOutOfRange(what));
    }
    reserve_exact(out, additional, what)?;
    Ok(new_len)
}

fn data_virtual_size(module: &AsmModule, data: &Data, spec: TargetSpec) -> Result<u64> {
    let mut size = 0_u64;
    for value in &data.values {
        let value_size = match value {
            DataValue::Bytes(bytes) => {
                require_zero_bytes(bytes, "nonzero data in bss section")?;
                u64::try_from(bytes.len())
                    .ok()
                    .ok_or(Error::ValueOutOfRange("data"))?
            }
            DataValue::Integer { value, width } => {
                let mut bytes = Vec::new();
                emit_integer(eval_absolute(module, value)?, *width, spec, &mut bytes)?;
                require_zero_bytes(&bytes, "nonzero integer in bss section")?;
                u64::from(*width)
            }
            DataValue::ZeroFill(count) => *count,
        };
        size = size
            .checked_add(value_size)
            .ok_or(Error::ValueOutOfRange("data size"))?;
    }
    Ok(size)
}

fn require_zero_bytes(bytes: &[u8], what: &'static str) -> Result<()> {
    if bytes.iter().any(|byte| *byte != 0) {
        Err(Error::Unsupported(what))
    } else {
        Ok(())
    }
}

fn emit_integer(value: i128, width: u8, spec: TargetSpec, out: &mut Vec<u8>) -> Result<()> {
    let take = constant_integer_width(width)?;
    let encoded = value.to_le_bytes();
    let low = encoded
        .get(..take)
        .ok_or(Error::Unsupported("integer data width"))?;
    reserve_materialized_bytes(out, take, "integer data")?;
    match spec.endian {
        Endianness::Little => out.extend_from_slice(low),
        Endianness::Big => out.extend(low.iter().rev().copied()),
    }
    Ok(())
}

fn constant_integer_width(width: u8) -> Result<usize> {
    match width {
        1 | 2 | 4 | 8 | 16 => Ok(usize::from(width)),
        _ => Err(Error::Unsupported("integer data width")),
    }
}

fn relocatable_integer_width(width: u8) -> Result<usize> {
    match width {
        1 | 2 | 4 | 8 => Ok(usize::from(width)),
        _ => Err(Error::Unsupported("relocatable integer data width")),
    }
}

fn aligned_virtual_len(len: u64, align_bytes: u64) -> Result<u64> {
    if align_bytes <= 1 {
        return Ok(len);
    }
    let remainder = len % align_bytes;
    if remainder == 0 {
        return Ok(len);
    }
    len.checked_add(align_bytes - remainder)
        .ok_or(Error::ValueOutOfRange("alignment"))
}

fn arm_alignment_width(
    module: &AsmModule,
    section: &AsmSection,
    item_index: usize,
) -> Result<Option<usize>> {
    if module.target().family != crate::IsaFamily::Arm {
        return Ok(None);
    }
    let classify = |item: &AsmItem| match item {
        AsmItem::Label(symbol) => {
            module
                .resolve(module.symbol(*symbol).name)
                .ok()
                .and_then(|name| {
                    if name == "$t" || name.starts_with("$t.") {
                        Some(2)
                    } else if name == "$a" || name.starts_with("$a.") {
                        Some(4)
                    } else {
                        None
                    }
                })
        }
        _ => None,
    };
    section
        .items
        .get(..item_index)
        .unwrap_or_default()
        .iter()
        .rev()
        .find_map(|item| module.get_item(*item).and_then(classify))
        .map(Some)
        .ok_or(Error::Malformed(
            "ARM code alignment lacks a mapping symbol",
        ))
}

fn canonical_alignment_nop(module: &AsmModule, arm_width: Option<usize>) -> Option<Vec<u8>> {
    let spec = module.target().spec?;
    if module.target().family == crate::IsaFamily::Arm && arm_width == Some(2) {
        let nop: u16 = 0xbf00;
        return Some(match spec.endian {
            Endianness::Little => nop.to_le_bytes().to_vec(),
            Endianness::Big => nop.to_be_bytes().to_vec(),
        });
    }
    let word: u32 = match module.target().family {
        crate::IsaFamily::Aarch64 => 0xd503_201f,
        crate::IsaFamily::Arm => 0xe1a0_0000,
        crate::IsaFamily::Riscv => 0x0000_0013,
        crate::IsaFamily::Mips => 0,
        _ => return None,
    };
    Some(match spec.endian {
        Endianness::Little => word.to_le_bytes().to_vec(),
        Endianness::Big => word.to_be_bytes().to_vec(),
    })
}

fn append_alignment_nop_units(
    out: &mut Vec<u8>,
    final_len: usize,
    section_base: u64,
    first: &[u8],
    mut encode: impl FnMut(u64) -> Result<Vec<u8>>,
) -> Result<()> {
    if first.is_empty() {
        return Err(Error::Unsupported("empty target alignment NOP"));
    }
    let leading = (final_len - out.len()) % first.len();
    let leading_end = out
        .len()
        .checked_add(leading)
        .ok_or(Error::ValueOutOfRange("alignment"))?;
    out.resize(leading_end, 0);
    while out.len() < final_len {
        let address = section_base
            .checked_add(
                u64::try_from(out.len())
                    .ok()
                    .ok_or(Error::ValueOutOfRange("alignment"))?,
            )
            .ok_or(Error::ValueOutOfRange("alignment"))?;
        let bytes = encode(address)?;
        if bytes.is_empty() || bytes.len() > final_len - out.len() {
            return Err(Error::Unsupported("target alignment NOP width"));
        }
        out.extend_from_slice(&bytes);
    }
    Ok(())
}

fn alignment_nop_module(module: &AsmModule) -> Result<(AsmModule, Instruction)> {
    let target = module.target();
    let mode = target
        .mode
        .map(|mode| module.resolve(mode).map(String::from))
        .transpose()?;
    let features = target
        .features
        .iter()
        .map(|feature| module.resolve(*feature).map(String::from))
        .collect::<Result<Vec<_>>>()?;
    let mut scratch = AsmModule::new(crate::AsmTarget {
        family: target.family,
        spec: target.spec,
        mode: None,
        features: Vec::new(),
    });
    let mode = match mode.as_deref() {
        Some(mode) => Some(scratch.intern(mode)?),
        None => None,
    };
    let mut interned_features = Vec::with_capacity(features.len());
    for feature in &features {
        interned_features.push(scratch.intern(feature)?);
    }
    scratch.target_mut().mode = mode;
    scratch.target_mut().features = interned_features;
    let mnemonic = scratch.intern("nop")?;
    let instruction = Instruction::new(0, mnemonic);
    Ok((scratch, instruction))
}

fn emit_align(align: Align, out: &mut Vec<u8>) -> Result<()> {
    if align.bytes <= 1 {
        return Ok(());
    }
    let align_bytes = usize::try_from(align.bytes)
        .ok()
        .ok_or(Error::ValueOutOfRange("alignment"))?;
    let Some(new_len) = aligned_len(out.len(), align_bytes)? else {
        return Ok(());
    };
    let fill = align.fill.unwrap_or(0);
    reserve_materialized_bytes(out, new_len - out.len(), "alignment")?;
    out.resize(new_len, fill);
    Ok(())
}

fn aligned_len(len: usize, align_bytes: usize) -> Result<Option<usize>> {
    let remainder = len % align_bytes;
    if remainder == 0 {
        return Ok(None);
    }
    let new_len = len
        .checked_add(align_bytes - remainder)
        .ok_or(Error::ValueOutOfRange("alignment"))?;
    if new_len > isize::MAX as usize {
        return Err(Error::ValueOutOfRange("alignment"));
    }
    Ok(Some(new_len))
}

fn eval_absolute(module: &AsmModule, expr: &Expr) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        Expr::Symbol(name) => {
            for (_, symbol) in module.symbols() {
                if symbol.name == *name
                    && let Some(value) = symbol.absolute_value()
                {
                    return Ok(value);
                }
            }
            Err(Error::Unsupported("non-absolute data expression"))
        }
        Expr::Unary { op, expr } => {
            let value = eval_absolute(module, expr)?;
            match op {
                crate::UnaryOp::Neg => value.checked_neg().ok_or(Error::ValueOutOfRange("negate")),
                crate::UnaryOp::BitNot => Ok(!value),
                crate::UnaryOp::LogicalNot => Ok(i128::from(value == 0)),
            }
        }
        Expr::Binary { op, lhs, rhs } => {
            let lhs = eval_absolute(module, lhs)?;
            let rhs = eval_absolute(module, rhs)?;
            match op {
                crate::BinaryOp::Add => lhs.checked_add(rhs).ok_or(Error::ValueOutOfRange("add")),
                crate::BinaryOp::Sub => lhs
                    .checked_sub(rhs)
                    .ok_or(Error::ValueOutOfRange("subtract")),
                crate::BinaryOp::Mul => lhs
                    .checked_mul(rhs)
                    .ok_or(Error::ValueOutOfRange("multiply")),
                crate::BinaryOp::Div => lhs
                    .checked_div(rhs)
                    .ok_or(Error::Malformed("division by zero")),
                crate::BinaryOp::Rem => lhs
                    .checked_rem(rhs)
                    .ok_or(Error::Malformed("remainder by zero")),
                crate::BinaryOp::BitAnd => Ok(lhs & rhs),
                crate::BinaryOp::BitOr => Ok(lhs | rhs),
                crate::BinaryOp::BitXor => Ok(lhs ^ rhs),
                crate::BinaryOp::Shl => checked_shift(lhs, rhs, true),
                crate::BinaryOp::Shr => checked_shift(lhs, rhs, false),
                crate::BinaryOp::Eq => Ok(if lhs == rhs { -1 } else { 0 }),
                crate::BinaryOp::Ne => Ok(if lhs == rhs { 0 } else { -1 }),
                crate::BinaryOp::Lt => Ok(if lhs < rhs { -1 } else { 0 }),
                crate::BinaryOp::Gt => Ok(if lhs > rhs { -1 } else { 0 }),
                crate::BinaryOp::Le => Ok(if lhs <= rhs { -1 } else { 0 }),
                crate::BinaryOp::Ge => Ok(if lhs >= rhs { -1 } else { 0 }),
            }
        }
        Expr::SectionOffset { .. } | Expr::RelocModifier { .. } => {
            Err(Error::Unsupported("non-absolute data expression"))
        }
    }
}

fn checked_shift(value: i128, shift: i128, left: bool) -> Result<i128> {
    let shift = u32::try_from(shift).map_err(|_| Error::ValueOutOfRange("shift"))?;
    if left {
        value
            .checked_shl(shift)
            .ok_or(Error::ValueOutOfRange("left shift"))
    } else {
        value
            .checked_shr(shift)
            .ok_or(Error::ValueOutOfRange("right shift"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AsmTarget, BinaryOp, Directive, FileLine, MemoryOperand, Operand, UnaryOp};
    use stratum_diagnostics::{FileId, Span};
    use stratum_oir::{
        BinaryFormat, PtrWidth, RelocKind, SectionFlags, SectionKind, SymbolBinding, SymbolFlags,
        SymbolId, SymbolKind, TargetSpec, TlsTemplate,
    };

    #[derive(Debug, Clone, Copy)]
    struct TestBackend;

    impl TargetBackend for TestBackend {
        fn encode_instruction(
            &self,
            module: &AsmModule,
            instruction: &Instruction,
        ) -> Result<Vec<u8>> {
            match module.resolve(instruction.mnemonic)? {
                "emit" => Ok(vec![
                    u8::try_from(instruction.opcode).unwrap_or(0xff),
                    0,
                    0,
                    0,
                ]),
                _ => Err(Error::Unsupported("test instruction")),
            }
        }

        fn decode_instruction(
            &self,
            module: &mut AsmModule,
            bytes: &[u8],
        ) -> Result<Option<(Instruction, usize)>> {
            match bytes.first().copied() {
                Some(0xcc) => {
                    let mnemonic = module.intern("trap")?;
                    let mut instruction = Instruction::new(0xcc, mnemonic);
                    instruction
                        .operands
                        .push(Operand::Memory(MemoryOperand::new()));
                    Ok(Some((instruction, 1)))
                }
                Some(0) => Ok(Some((Instruction::new(0, module.intern("zero")?), 0))),
                Some(0xdd) => Ok(Some((Instruction::new(0xdd, module.intern("over")?), 4))),
                _ => Ok(None),
            }
        }
    }

    #[derive(Debug, Clone, Copy)]
    struct AddressBackend;

    impl TargetBackend for AddressBackend {
        fn encode_instruction(
            &self,
            _module: &AsmModule,
            _instruction: &Instruction,
        ) -> Result<Vec<u8>> {
            Ok(vec![0xee])
        }

        fn encode_instruction_at(
            &self,
            _module: &AsmModule,
            _instruction: &Instruction,
            address: u64,
        ) -> Result<Vec<u8>> {
            Ok(vec![u8::try_from(address & 0xff).unwrap_or(0xff)])
        }

        fn decode_instruction(
            &self,
            _module: &mut AsmModule,
            _bytes: &[u8],
        ) -> Result<Option<(Instruction, usize)>> {
            Ok(None)
        }
    }

    #[derive(Debug, Clone, Copy)]
    struct CallBackend;

    impl TargetBackend for CallBackend {
        fn encode_instruction(
            &self,
            module: &AsmModule,
            instruction: &Instruction,
        ) -> Result<Vec<u8>> {
            if module.resolve(instruction.mnemonic)? == "call" {
                Ok(vec![0xe8, 0, 0, 0, 0])
            } else {
                Err(Error::Unsupported("test instruction"))
            }
        }

        fn decode_instruction(
            &self,
            module: &mut AsmModule,
            bytes: &[u8],
        ) -> Result<Option<(Instruction, usize)>> {
            if bytes.len() >= 5 && bytes.first() == Some(&0xe8) {
                Ok(Some((Instruction::new(0xe8, module.intern("call")?), 5)))
            } else {
                Ok(None)
            }
        }
    }

    fn span() -> Span {
        Span::point(FileId::from_raw(0), 0)
    }

    #[derive(Debug)]
    struct GroupFixture {
        object: ObjectModule,
        member: SectionId,
        group: SectionId,
        signature: SymbolId,
    }

    #[derive(Clone, Copy)]
    enum ElfIdentityCase {
        LinkOrder,
        InfoLink,
        Link,
    }

    fn group_fixture_with_signature(
        kind: SymbolKind,
        binding: SymbolBinding,
        flags: SymbolFlags,
        group_owned: bool,
    ) -> GroupFixture {
        let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        object.set_kind(ObjectKind::Relocatable);
        let member_name = object.intern(".member").unwrap();
        let member = object
            .add_section(Section {
                name: member_name,
                kind: SectionKind::Data,
                address: 0,
                align: 1,
                flags: SectionFlags::data(),
                data: vec![1],
                size: 1,
            })
            .unwrap();
        let data = lowered_group_payload(&[member], false, Endianness::Little).unwrap();
        let group_name = object.intern(".group").unwrap();
        let group = object
            .add_section(Section {
                name: group_name,
                kind: SectionKind::Other,
                address: 0,
                align: 4,
                flags: SectionFlags::none(),
                size: u64::try_from(data.len()).unwrap(),
                data,
            })
            .unwrap();
        let signature_name = object.intern("signature").unwrap();
        let signature = object
            .add_symbol(SymbolEntry {
                name: signature_name,
                value: 0,
                size: 0,
                section: Some(if group_owned { group } else { member }),
                kind,
                binding,
                flags,
            })
            .unwrap();
        object.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: group,
                section_type: ELF_SHT_GROUP,
            }],
            section_groups: vec![ElfSectionGroupFact {
                section: group,
                signature,
                members: vec![member],
                comdat: false,
            }],
            ..ElfFacts::default()
        }));
        GroupFixture {
            object,
            member,
            group,
            signature,
        }
    }

    fn single_group_fixture() -> GroupFixture {
        group_fixture_with_signature(
            SymbolKind::None,
            SymbolBinding::Local,
            SymbolFlags::none(),
            true,
        )
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the fixture constructs both physical section orders needed by the index regression"
    )]
    fn mips_options_group_fixture(
        spec: TargetSpec,
        raw_target: u16,
        group_before_member: bool,
    ) -> ObjectModule {
        let mut object = ObjectModule::new(BinaryFormat::Elf, spec);
        object.set_kind(ObjectKind::Relocatable);
        let mut options_data = vec![1, 8, 0, 0, 0, 0, 0, 0];
        let encoded_target = match spec.endian {
            Endianness::Little => raw_target.to_le_bytes(),
            Endianness::Big => raw_target.to_be_bytes(),
        };
        options_data
            .get_mut(2..4)
            .unwrap()
            .copy_from_slice(&encoded_target);
        let options_name = object.intern(".MIPS.options").unwrap();
        let options = object
            .add_section(Section {
                name: options_name,
                kind: SectionKind::Other,
                address: 0,
                align: 8,
                flags: SectionFlags::read_only(),
                size: 8,
                data: options_data,
            })
            .unwrap();
        let member_name = object.intern(".member").unwrap();
        let group_name = object.intern(".group").unwrap();
        let (group, member) = if group_before_member {
            let group = object
                .add_section(Section {
                    name: group_name,
                    kind: SectionKind::Other,
                    address: 0,
                    align: 4,
                    flags: SectionFlags::none(),
                    size: 0,
                    data: Vec::new(),
                })
                .unwrap();
            let member = object
                .add_section(Section {
                    name: member_name,
                    kind: SectionKind::Data,
                    address: 0,
                    align: 1,
                    flags: SectionFlags::data(),
                    size: 1,
                    data: vec![0x42],
                })
                .unwrap();
            let data = lowered_group_payload(&[member], false, spec.endian).unwrap();
            object.section_mut(group).size = u64::try_from(data.len()).unwrap();
            object.section_mut(group).data = data;
            (group, member)
        } else {
            let member = object
                .add_section(Section {
                    name: member_name,
                    kind: SectionKind::Data,
                    address: 0,
                    align: 1,
                    flags: SectionFlags::data(),
                    size: 1,
                    data: vec![0x42],
                })
                .unwrap();
            let data = lowered_group_payload(&[member], false, spec.endian).unwrap();
            let group = object
                .add_section(Section {
                    name: group_name,
                    kind: SectionKind::Other,
                    address: 0,
                    align: 4,
                    flags: SectionFlags::none(),
                    size: u64::try_from(data.len()).unwrap(),
                    data,
                })
                .unwrap();
            (group, member)
        };
        let signature_name = object.intern("signature").unwrap();
        let signature = object
            .add_symbol(SymbolEntry {
                name: signature_name,
                value: 0,
                size: 0,
                section: Some(group),
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        object.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![
                ElfSectionTypeFact {
                    section: options,
                    section_type: ELF_SHT_MIPS_OPTIONS,
                },
                ElfSectionTypeFact {
                    section: group,
                    section_type: ELF_SHT_GROUP,
                },
            ],
            section_groups: vec![ElfSectionGroupFact {
                section: group,
                signature,
                members: vec![member],
                comdat: false,
            }],
            ..ElfFacts::default()
        }));
        object
    }

    fn add_test_llvm_addrsig(module: &mut AsmModule, bytes: Vec<u8>) {
        let name = module.intern(".llvm_addrsig").unwrap();
        let mut section = AsmSection::new(name, SectionKind::Other, 1, SectionFlags::none());
        section.elf.section_type = Some(crate::ElfSectionType::LlvmAddrsig);
        section.elf.exclude = true;
        let section = module.add_section(section).unwrap();
        if !bytes.is_empty() {
            module
                .add_item(section, AsmItem::Data(Data::bytes(bytes)), span())
                .unwrap();
        }
    }

    #[test]
    fn mips_options_indices_cannot_go_stale_when_groups_are_projected() {
        let bridge = ObjectLowering::new(TestBackend);
        for spec in [TargetSpec::mips(), TargetSpec::mipsel()] {
            let stale = mips_options_group_fixture(spec, 3, true);
            assert!(matches!(
                bridge.raise_from_oir(&stale),
                Err(Error::Unsupported(_))
            ));

            for safe in [
                mips_options_group_fixture(spec, 0, true),
                mips_options_group_fixture(spec, 2, false),
            ] {
                let raised = bridge.raise_from_oir(&safe).unwrap();
                let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
                let options = lowered
                    .elf()
                    .unwrap()
                    .section_types
                    .iter()
                    .find(|fact| fact.section_type == ELF_SHT_MIPS_OPTIONS)
                    .unwrap()
                    .section;
                assert_eq!(
                    lowered.section(options).data,
                    safe.section(SectionId::from_raw(0)).data
                );
            }
        }
    }

    #[test]
    fn mips_abi_section_types_require_a_mips_target() {
        let bridge = ObjectLowering::new(TestBackend);
        for (asm_type, raw_type) in [
            (crate::ElfSectionType::MipsRegInfo, ELF_SHT_MIPS_REGINFO),
            (crate::ElfSectionType::MipsOptions, ELF_SHT_MIPS_OPTIONS),
            (crate::ElfSectionType::MipsAbiFlags, ELF_SHT_MIPS_ABIFLAGS),
            (crate::ElfSectionType::MipsDwarf, ELF_SHT_MIPS_DWARF),
        ] {
            let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
            let name = module.intern(".processor").unwrap();
            let mut section =
                AsmSection::new(name, SectionKind::Other, 1, SectionFlags::read_only());
            section.elf.section_type = Some(asm_type);
            module.add_section(section).unwrap();
            assert!(matches!(
                bridge.lower_to_oir(&module, BinaryFormat::Elf),
                Err(Error::Unsupported(_))
            ));

            let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
            let name = object.intern(".processor").unwrap();
            let section = object
                .add_section(Section {
                    name,
                    kind: SectionKind::Other,
                    address: 0,
                    align: 1,
                    flags: SectionFlags::read_only(),
                    size: 0,
                    data: Vec::new(),
                })
                .unwrap();
            object.set_format_facts(FormatFacts::Elf(ElfFacts {
                section_types: vec![ElfSectionTypeFact {
                    section,
                    section_type: raw_type,
                }],
                ..ElfFacts::default()
            }));
            assert!(matches!(
                bridge.raise_from_oir(&object),
                Err(Error::Unsupported(_))
            ));
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the table covers both supported ABI profiles and every rejected ambiguous state"
    )]
    fn arc_avr_and_kvx_elf_profiles_are_projected_without_ambiguity() {
        let bridge = ObjectLowering::new(TestBackend);

        let arc = AsmModule::from_target_spec(TargetSpec::arc());
        let lowered_arc = bridge.lower_to_oir(&arc, BinaryFormat::Elf).unwrap();
        assert_eq!(lowered_arc.elf().unwrap().header_flags, 6);
        let mut explicit_arc = AsmModule::from_target_spec(TargetSpec::arc());
        explicit_arc.set_elf_header_flags(0);
        assert_eq!(
            bridge
                .lower_to_oir(&explicit_arc, BinaryFormat::Elf)
                .unwrap()
                .elf()
                .unwrap()
                .header_flags,
            0
        );

        for (mode, expected, raised_mode) in [
            (None, ELF_EF_AVR_ARCH_AVR2, "avr2"),
            (Some("avr2"), ELF_EF_AVR_ARCH_AVR2, "avr2"),
            (Some("avr3"), ELF_EF_AVR_ARCH_AVR3, "avr3"),
            (Some("avr5"), ELF_EF_AVR_ARCH_AVR5, "avr5"),
        ] {
            let mut avr = AsmModule::from_target_spec(TargetSpec::avr());
            if let Some(mode) = mode {
                let mode = avr.intern(mode).unwrap();
                avr.target_mut().mode = Some(mode);
            }
            let lowered = bridge.lower_to_oir(&avr, BinaryFormat::Elf).unwrap();
            assert_eq!(lowered.elf().unwrap().header_flags, expected);
            let raised = bridge.raise_from_oir(&lowered).unwrap();
            assert_eq!(raised.elf_header_flags(), expected);
            assert_eq!(
                raised.resolve(raised.target().mode.unwrap()).unwrap(),
                raised_mode
            );
            assert_eq!(
                bridge
                    .lower_to_oir(&raised, BinaryFormat::Elf)
                    .unwrap()
                    .elf()
                    .unwrap()
                    .header_flags,
                expected
            );
        }
        let mut explicit_avr3 = AsmModule::from_target_spec(TargetSpec::avr());
        explicit_avr3.set_elf_header_flags(3);
        assert_eq!(
            bridge
                .lower_to_oir(&explicit_avr3, BinaryFormat::Elf)
                .unwrap()
                .elf()
                .unwrap()
                .header_flags,
            3
        );
        for coarse in ["avr", "avre", "avre+", "avrxm", "avrxt", "avrrc"] {
            let mut avr = AsmModule::from_target_spec(TargetSpec::avr());
            let mode = avr.intern(coarse).unwrap();
            avr.target_mut().mode = Some(mode);
            assert!(bridge.lower_to_oir(&avr, BinaryFormat::Elf).is_err());
        }
        let mut mismatched_avr = AsmModule::from_target_spec(TargetSpec::avr());
        let avr2 = mismatched_avr.intern("avr2").unwrap();
        mismatched_avr.target_mut().mode = Some(avr2);
        mismatched_avr.set_elf_header_flags(3);
        assert!(
            bridge
                .lower_to_oir(&mismatched_avr, BinaryFormat::Elf)
                .is_err()
        );

        for (mode, feature, expected) in [
            ("kv3-v1", "kv3-v1-bcu", ELF_EF_KVX_KV3_V1_64),
            ("kv3-v2", "kv3-v2-bcu", ELF_EF_KVX_KV3_V2_64),
        ] {
            let mut kvx = AsmModule::from_target_spec(TargetSpec::kvx());
            let mode = kvx.intern(mode).unwrap();
            let feature = kvx.intern(feature).unwrap();
            kvx.target_mut().mode = Some(mode);
            kvx.target_mut().features.push(feature);
            let lowered = bridge.lower_to_oir(&kvx, BinaryFormat::Elf).unwrap();
            assert_eq!(lowered.elf().unwrap().header_flags, expected);
            let raised = bridge.raise_from_oir(&lowered).unwrap();
            assert_eq!(raised.elf_header_flags(), expected);
            assert_eq!(
                raised.resolve(raised.target().mode.unwrap()).unwrap(),
                if expected == ELF_EF_KVX_KV3_V1_64 {
                    "kv3-v1"
                } else {
                    "kv3-v2"
                }
            );
            assert_eq!(
                bridge
                    .lower_to_oir(&raised, BinaryFormat::Elf)
                    .unwrap()
                    .elf()
                    .unwrap()
                    .header_flags,
                expected
            );
        }

        let missing_mode = AsmModule::from_target_spec(TargetSpec::kvx());
        assert!(
            bridge
                .lower_to_oir(&missing_mode, BinaryFormat::Elf)
                .is_err()
        );
        let mut mixed = AsmModule::from_target_spec(TargetSpec::kvx());
        let mode = mixed.intern("kv3-v1").unwrap();
        let feature = mixed.intern("kv3-v2-bcu").unwrap();
        mixed.target_mut().mode = Some(mode);
        mixed.target_mut().features.push(feature);
        assert!(bridge.lower_to_oir(&mixed, BinaryFormat::Elf).is_err());
        mixed.target_mut().features.clear();
        mixed.set_elf_header_flags(ELF_EF_KVX_KV3_V2_64);
        assert!(bridge.lower_to_oir(&mixed, BinaryFormat::Elf).is_err());
        assert!(bridge.lower_to_oir(&mixed, BinaryFormat::MachO).is_err());
    }

    #[test]
    fn shared_fixed_elf_defaults_cover_spec_less_registered_targets() {
        for (family, expected) in [
            (crate::IsaFamily::Arm, 0x0500_0000),
            (crate::IsaFamily::Ia64, 0x10),
            (crate::IsaFamily::PaRisc, 0x0000_020b),
            (crate::IsaFamily::LoongArch, 0x43),
            (crate::IsaFamily::Bpf, 0x4),
            (crate::IsaFamily::Csky, 0x2100_001f),
            (crate::IsaFamily::Arc, 6),
            (crate::IsaFamily::Cr16, 0xb1),
            (crate::IsaFamily::Cris, 0x2),
            (crate::IsaFamily::H8300, 0x0080_0000),
            (crate::IsaFamily::Iq2000, 0x1),
            (crate::IsaFamily::Lm32, 0x1),
            (crate::IsaFamily::M32c, 0x78),
            (crate::IsaFamily::M68hc11, 0x2),
            (crate::IsaFamily::M68k, 0x0100_0000),
            (crate::IsaFamily::Mn10300, 0x0081_0000),
            (crate::IsaFamily::Mt, 0x1),
            (crate::IsaFamily::Hexagon, 0x68),
            (crate::IsaFamily::Msp430, 45),
            (crate::IsaFamily::Pj, 0x2f),
            (crate::IsaFamily::SuperH, 0x9),
        ] {
            let module = AsmModule::new(AsmTarget::new(family));
            assert_eq!(default_elf_header_flags(&module).unwrap(), Some(expected));
        }

        let x86 = AsmModule::new(AsmTarget::new(crate::IsaFamily::X86));
        assert_eq!(default_elf_header_flags(&x86).unwrap(), None);
        let mut explicit = AsmModule::new(AsmTarget::new(crate::IsaFamily::Cris));
        explicit.set_elf_header_flags(0);
        assert_eq!(default_elf_header_flags(&explicit).unwrap(), Some(0));

        let mut coarse_csky = AsmModule::from_target_spec(TargetSpec::csky());
        let mode = coarse_csky.intern("cskyv2-reviewed").unwrap();
        coarse_csky.target_mut().mode = Some(mode);
        assert!(default_elf_header_flags(&coarse_csky).is_err());
        assert!(
            ObjectLowering::new(TestBackend)
                .lower_to_oir(&coarse_csky, BinaryFormat::Elf)
                .is_err()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the matrix keeps each lossy ELF metadata projection paired with its rejection"
    )]
    fn lowering_rejects_lossy_elf_metadata_and_inconsistent_exact_identities() {
        let bridge = ObjectLowering::new(TestBackend);

        let mut attributes = AsmSection::new(
            stratum_arena::Symbol::default(),
            SectionKind::Data,
            1,
            SectionFlags::data(),
        );
        attributes.elf.processor_flags = 1;
        assert!(
            validate_lowered_elf_attributes(&attributes, BinaryFormat::Elf, Architecture::X86_64,)
                .is_err()
        );
        attributes.elf.processor_flags = 0;
        attributes.elf.large = true;
        assert!(
            validate_lowered_elf_attributes(&attributes, BinaryFormat::Elf, Architecture::Arm,)
                .is_err()
        );
        attributes.elf.large = false;
        attributes.elf.strings = true;
        assert!(
            validate_lowered_elf_attributes(&attributes, BinaryFormat::Elf, Architecture::X86_64,)
                .is_err()
        );
        attributes.elf.strings = false;
        attributes.elf.merge = true;
        assert!(
            validate_lowered_elf_attributes(&attributes, BinaryFormat::Elf, Architecture::X86_64,)
                .is_err()
        );
        attributes.elf.merge = false;
        attributes.elf.entsize = 4;
        assert!(
            validate_lowered_elf_attributes(&attributes, BinaryFormat::Elf, Architecture::X86_64,)
                .is_err()
        );
        attributes.elf.entsize = 0;
        attributes.elf.link = Some(stratum_arena::Symbol::default());
        assert!(
            validate_lowered_elf_attributes(&attributes, BinaryFormat::Elf, Architecture::X86_64,)
                .is_err()
        );
        assert!(
            validate_lowered_elf_target_section_type(
                Some(crate::ElfSectionType::X8664Unwind),
                Architecture::Arm,
            )
            .is_err()
        );
        for (section_type, arch) in [
            (crate::ElfSectionType::X8664Unwind, Architecture::X86_64),
            (crate::ElfSectionType::ArmExidx, Architecture::Arm),
            (crate::ElfSectionType::Ia64Unwind, Architecture::Ia64),
            (crate::ElfSectionType::PaRiscUnwind, Architecture::PaRisc64),
        ] {
            assert!(validate_lowered_elf_target_section_type(Some(section_type), arch).is_ok());
            assert!(
                validate_lowered_elf_target_section_type(
                    Some(section_type),
                    Architecture::Aarch64,
                )
                .is_err()
            );
        }

        let mut header = AsmModule::from_target_spec(TargetSpec::x86_64());
        header.set_elf_header_flags(1);
        assert!(bridge.lower_to_oir(&header, BinaryFormat::MachO).is_err());

        for identity in [
            ElfIdentityCase::LinkOrder,
            ElfIdentityCase::InfoLink,
            ElfIdentityCase::Link,
        ] {
            let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
            let expected_name = module.intern(".expected").unwrap();
            let actual_name = module.intern(".actual").unwrap();
            let mut owner = AsmSection::new(
                module.intern(".owner").unwrap(),
                SectionKind::Other,
                1,
                SectionFlags::read_only(),
            );
            match identity {
                ElfIdentityCase::LinkOrder => owner.elf.link_order = Some(expected_name),
                ElfIdentityCase::InfoLink => owner.elf.info_link = Some(expected_name),
                ElfIdentityCase::Link => {
                    owner.elf.link = Some(expected_name);
                    owner.elf.section_type = Some(crate::ElfSectionType::Dynamic);
                }
            }
            let owner = module.add_section(owner).unwrap();
            let actual = module
                .add_section(AsmSection::new(
                    actual_name,
                    SectionKind::Data,
                    1,
                    SectionFlags::data(),
                ))
                .unwrap();
            match identity {
                ElfIdentityCase::LinkOrder => module
                    .set_elf_link_order_section(owner, Some(actual))
                    .unwrap(),
                ElfIdentityCase::InfoLink => module
                    .set_elf_info_link_section(owner, Some(actual))
                    .unwrap(),
                ElfIdentityCase::Link => module.set_elf_link_section(owner, Some(actual)).unwrap(),
            }
            assert!(bridge.lower_to_oir(&module, BinaryFormat::Elf).is_err());
        }

        let mut missing_symbol = AsmModule::from_target_spec(TargetSpec::x86_64());
        let data = section(
            &mut missing_symbol,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
        );
        let item = missing_symbol
            .add_item(data, AsmItem::OpaqueBytes(vec![0; 4]), span())
            .unwrap();
        let absent = missing_symbol.intern("absent").unwrap();
        missing_symbol
            .add_fixup(Fixup {
                section: data,
                item,
                offset: 0,
                width: 4,
                target: Expr::Symbol(absent),
                kind: RelocKind::Absolute32,
                addend: 0,
            })
            .unwrap();
        assert!(
            bridge
                .lower_to_oir(&missing_symbol, BinaryFormat::Elf)
                .is_err()
        );

        let mut group = AsmModule::from_target_spec(TargetSpec::x86_64());
        let signature_name = group.intern("signature").unwrap();
        let mut member = AsmSection::new(
            group.intern(".member").unwrap(),
            SectionKind::Data,
            1,
            SectionFlags::data(),
        );
        member.elf.group = Some(crate::ElfSectionGroup {
            signature: signature_name,
            comdat: true,
        });
        let member = group.add_section(member).unwrap();
        let signature = group
            .add_symbol(AsmSymbol {
                name: signature_name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        group
            .set_elf_group_signature_symbol(member, Some(signature))
            .unwrap();
        group.set_elf_group_signature_owned(member, true).unwrap();
        group.symbol_mut(signature).size = 1;
        assert!(bridge.lower_to_oir(&group, BinaryFormat::Elf).is_err());

        let canonical = AsmSymbol {
            name: signature_name,
            section: None,
            offset: 0,
            size: 0,
            kind: SymbolKind::None,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::none(),
        };
        assert!(group_signature_becomes_local(&canonical));
        for changed in [
            AsmSymbol {
                binding: SymbolBinding::Local,
                ..canonical.clone()
            },
            AsmSymbol {
                section: Some(member),
                ..canonical.clone()
            },
            AsmSymbol {
                offset: 1,
                ..canonical.clone()
            },
            AsmSymbol {
                size: 1,
                ..canonical.clone()
            },
            AsmSymbol {
                kind: SymbolKind::Object,
                ..canonical
            },
        ] {
            assert!(!group_signature_becomes_local(&changed));
        }
    }

    #[test]
    fn synthetic_group_signatures_cannot_shift_opaque_addrsig_indices() {
        let build = |addrsig_bytes: Vec<u8>| {
            let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
            add_test_llvm_addrsig(&mut module, addrsig_bytes);

            let member_name = module.intern(".member").unwrap();
            let signature_name = module.intern("synthetic-signature").unwrap();
            let mut member =
                AsmSection::new(member_name, SectionKind::Data, 1, SectionFlags::data());
            member.elf.group = Some(crate::ElfSectionGroup {
                signature: signature_name,
                comdat: false,
            });
            module.add_section(member).unwrap();

            let global_name = module.intern("global").unwrap();
            module
                .add_symbol(AsmSymbol {
                    name: global_name,
                    section: None,
                    offset: 0,
                    size: 0,
                    kind: SymbolKind::None,
                    binding: SymbolBinding::Global,
                    flags: SymbolFlags::imported(),
                })
                .unwrap();
            module
        };
        let bridge = ObjectLowering::new(TestBackend);
        assert!(matches!(
            bridge.lower_to_oir(&build(vec![1]), BinaryFormat::Elf),
            Err(Error::Unsupported(_))
        ));
        let mut rebound = build(vec![1]);
        let signature_name = rebound.intern("synthetic-signature").unwrap();
        rebound
            .add_symbol(AsmSymbol {
                name: signature_name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        let rebound = bridge.lower_to_oir(&rebound, BinaryFormat::Elf).unwrap();
        let signature = rebound
            .symbols()
            .find(|(_, symbol)| rebound.resolve(symbol.name).unwrap() == "synthetic-signature")
            .unwrap()
            .1;
        assert_eq!(signature.binding, SymbolBinding::Global);
        assert!(signature.flags.undefined);
        assert_eq!(signature.section, None);
        let mut executable = build(Vec::new());
        executable.set_object_kind(ObjectKind::Executable);
        assert!(matches!(
            bridge.lower_to_oir(&executable, BinaryFormat::Elf),
            Err(Error::Unsupported(_))
        ));

        let empty = bridge
            .lower_to_oir(&build(Vec::new()), BinaryFormat::Elf)
            .unwrap();
        assert!(empty.symbols().any(|(_, symbol)| {
            empty.resolve(symbol.name).unwrap() == "synthetic-signature"
                && symbol.binding == SymbolBinding::Local
        }));
    }

    #[test]
    fn synthetic_section_symbols_cannot_shift_opaque_addrsig_indices() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        add_test_llvm_addrsig(&mut module, vec![1]);
        let data = section(
            &mut module,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
        );
        let item = module
            .add_item(data, AsmItem::OpaqueBytes(vec![0; 4]), span())
            .unwrap();
        let global_name = module.intern("global").unwrap();
        module
            .add_symbol(AsmSymbol {
                name: global_name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        module
            .add_fixup(Fixup {
                section: data,
                item,
                offset: 0,
                width: 4,
                target: Expr::SectionOffset {
                    section: data,
                    offset: 0,
                },
                kind: RelocKind::Absolute32,
                addend: 0,
            })
            .unwrap();

        assert!(matches!(
            ObjectLowering::new(TestBackend).lower_to_oir(&module, BinaryFormat::Elf),
            Err(Error::Unsupported(_))
        ));
    }

    #[test]
    fn mixed_exact_group_identity_requires_consistent_group_metadata() {
        let build = |second_comdat, mismatched_ownership| {
            let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
            let signature_name = module.intern("signature").unwrap();
            let signature = module
                .add_symbol(AsmSymbol {
                    name: signature_name,
                    section: None,
                    offset: 0,
                    size: 0,
                    kind: SymbolKind::None,
                    binding: SymbolBinding::Local,
                    flags: SymbolFlags::undefined(),
                })
                .unwrap();
            let mut members = Vec::new();
            for (index, comdat) in [false, second_comdat].into_iter().enumerate() {
                let name = module.intern(&format!(".member.{index}")).unwrap();
                let mut section = AsmSection::new(name, SectionKind::Data, 1, SectionFlags::data());
                section.elf.group = Some(crate::ElfSectionGroup {
                    signature: signature_name,
                    comdat,
                });
                members.push(module.add_section(section).unwrap());
            }
            module
                .set_elf_group_signature_symbol(*members.first().unwrap(), Some(signature))
                .unwrap();
            if mismatched_ownership {
                module
                    .set_elf_group_signature_symbol(*members.last().unwrap(), Some(signature))
                    .unwrap();
                module
                    .set_elf_group_signature_owned(*members.first().unwrap(), true)
                    .unwrap();
            }
            module
        };
        let bridge = ObjectLowering::new(TestBackend);
        let merged = bridge
            .lower_to_oir(&build(false, false), BinaryFormat::Elf)
            .unwrap();
        let groups = &merged.elf().unwrap().section_groups;
        assert_eq!(groups.len(), 1);
        assert_eq!(groups.first().unwrap().members.len(), 2);
        assert!(matches!(
            bridge.lower_to_oir(&build(true, false), BinaryFormat::Elf),
            Err(Error::Malformed(_))
        ));
        assert!(matches!(
            bridge.lower_to_oir(&build(false, true), BinaryFormat::Elf),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the focused cases cover every reference that would otherwise be lost with skipped group sections"
    )]
    fn raising_rejects_unrepresentable_group_section_topologies() {
        let bridge = ObjectLowering::new(TestBackend);
        let assert_unsupported = |object: &ObjectModule| {
            assert!(matches!(
                bridge.raise_from_oir(object),
                Err(Error::Unsupported(_))
            ));
        };
        let baseline = single_group_fixture();
        let baseline_result = bridge.raise_from_oir(&baseline.object);
        assert!(
            baseline_result.is_ok(),
            "the baseline group topology must remain representable: {baseline_result:?}"
        );
        assert!(
            bridge
                .raise_from_oir(
                    &group_fixture_with_signature(
                        SymbolKind::Function,
                        SymbolBinding::Global,
                        SymbolFlags::none(),
                        false,
                    )
                    .object
                )
                .is_ok(),
            "a signature defined in a normal member retains ordinary symbol metadata"
        );
        for (kind, binding) in [
            (SymbolKind::None, SymbolBinding::Global),
            (SymbolKind::Object, SymbolBinding::Local),
        ] {
            let fixture = group_fixture_with_signature(kind, binding, SymbolFlags::none(), true);
            assert_unsupported(&fixture.object);
        }
        let mut exported = SymbolFlags::none();
        exported.exported = true;
        let fixture =
            group_fixture_with_signature(SymbolKind::None, SymbolBinding::Local, exported, true);
        assert_unsupported(&fixture.object);

        let mut fixture = single_group_fixture();
        let extra_name = fixture.object.intern("extra").unwrap();
        fixture
            .object
            .add_symbol(SymbolEntry {
                name: extra_name,
                value: 0,
                size: 0,
                section: Some(fixture.group),
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        assert_unsupported(&fixture.object);

        let mut fixture = single_group_fixture();
        fixture
            .object
            .add_relocation(Relocation {
                section: fixture.group,
                offset: 0,
                symbol: fixture.signature,
                kind: RelocKind::Absolute32,
                addend: 0,
            })
            .unwrap();
        assert_unsupported(&fixture.object);

        let mut fixture = single_group_fixture();
        let segment_name = fixture.object.intern("LOAD").unwrap();
        fixture.object.add_segment(Segment {
            name: segment_name,
            address: 0,
            vm_size: 8,
            flags: SectionFlags::read_only(),
            sections: vec![fixture.group],
        });
        assert_unsupported(&fixture.object);

        let mut fixture = single_group_fixture();
        fixture.object.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: fixture.group,
                section_type: ELF_SHT_GROUP,
            }],
            section_attributes: vec![ElfSectionAttributesFact {
                section: fixture.member,
                merge: false,
                strings: false,
                entry_size: 0,
                link_order: Some(fixture.group),
                info_link: None,
                link: None,
                info: 0,
                exclude: false,
                retain: false,
                large: false,
                processor_flags: 0,
            }],
            section_groups: vec![ElfSectionGroupFact {
                section: fixture.group,
                signature: fixture.signature,
                members: vec![fixture.member],
                comdat: false,
            }],
            ..ElfFacts::default()
        }));
        assert_unsupported(&fixture.object);

        let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        object.set_kind(ObjectKind::Relocatable);
        let member_name = object.intern(".member").unwrap();
        let mut members = Vec::new();
        for byte in [1, 2] {
            members.push(
                object
                    .add_section(Section {
                        name: member_name,
                        kind: SectionKind::Data,
                        address: 0,
                        align: 1,
                        flags: SectionFlags::data(),
                        data: vec![byte],
                        size: 1,
                    })
                    .unwrap(),
            );
        }
        let group_name = object.intern(".group").unwrap();
        let mut groups = Vec::new();
        for member in &members {
            let data = lowered_group_payload(&[*member], false, Endianness::Little).unwrap();
            groups.push(
                object
                    .add_section(Section {
                        name: group_name,
                        kind: SectionKind::Other,
                        address: 0,
                        align: 4,
                        flags: SectionFlags::none(),
                        size: u64::try_from(data.len()).unwrap(),
                        data,
                    })
                    .unwrap(),
            );
        }
        let signature_name = object.intern("same-signature").unwrap();
        let signature = object
            .add_symbol(SymbolEntry {
                name: signature_name,
                value: 0,
                size: 0,
                section: groups.first().copied(),
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        object.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: groups
                .iter()
                .map(|section| ElfSectionTypeFact {
                    section: *section,
                    section_type: ELF_SHT_GROUP,
                })
                .collect(),
            section_groups: groups
                .iter()
                .zip(&members)
                .enumerate()
                .map(|(index, (section, member))| ElfSectionGroupFact {
                    section: *section,
                    signature,
                    members: vec![*member],
                    comdat: index != 0,
                })
                .collect(),
            ..ElfFacts::default()
        }));
        assert_unsupported(&object);

        let second_signature_name = object.intern("second-signature").unwrap();
        let second_signature = object
            .add_symbol(SymbolEntry {
                name: second_signature_name,
                value: 0,
                size: 0,
                section: groups.last().copied(),
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let first_group = *groups.first().unwrap();
        let second_group = *groups.last().unwrap();
        let nested_payload =
            lowered_group_payload(&[second_group], false, Endianness::Little).unwrap();
        object.section_mut(first_group).size = u64::try_from(nested_payload.len()).unwrap();
        object.section_mut(first_group).data = nested_payload;
        object.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: groups
                .iter()
                .map(|section| ElfSectionTypeFact {
                    section: *section,
                    section_type: ELF_SHT_GROUP,
                })
                .collect(),
            section_groups: vec![
                ElfSectionGroupFact {
                    section: first_group,
                    signature,
                    members: vec![second_group],
                    comdat: false,
                },
                ElfSectionGroupFact {
                    section: second_group,
                    signature: second_signature,
                    members: vec![*members.last().unwrap()],
                    comdat: false,
                },
            ],
            ..ElfFacts::default()
        }));
        assert_unsupported(&object);
    }

    #[test]
    fn address_aware_methods_delegate_for_existing_backends() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let mnemonic = module.intern("emit").unwrap();
        let instruction = Instruction::new(0x42, mnemonic);
        assert_eq!(
            TestBackend
                .encode_instruction_at(&module, &instruction, 0x1234)
                .unwrap(),
            [0x42, 0, 0, 0]
        );

        let (decoded, consumed) = TestBackend
            .decode_instruction_at(&mut module, &[0xcc], 0x1234)
            .unwrap()
            .unwrap();
        assert_eq!(consumed, 1);
        assert_eq!(module.resolve(decoded.mnemonic).unwrap(), "trap");

        assert_eq!(
            AddressBackend
                .encode_instruction(&module, &instruction)
                .unwrap(),
            [0xee]
        );
        assert!(
            AddressBackend
                .decode_instruction(&mut module, &[0xee])
                .unwrap()
                .is_none()
        );

        let call = Instruction::new(0xe8, module.intern("call").unwrap());
        assert_eq!(
            CallBackend.encode_instruction(&module, &call).unwrap(),
            [0xe8, 0, 0, 0, 0]
        );
        let invalid = Instruction::new(0, module.intern("invalid").unwrap());
        assert!(CallBackend.encode_instruction(&module, &invalid).is_err());
        assert!(
            CallBackend
                .decode_instruction(&mut module, &[0])
                .unwrap()
                .is_none()
        );

        assert_eq!(RelocKind::Absolute64.field_width(), Some(8));
        assert_eq!(RelocKind::Relative64.field_width(), Some(8));
    }

    #[test]
    fn object_lowering_passes_fixed_section_address_and_running_offset() {
        let bridge = ObjectLowering::new(AddressBackend);
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let name = module.intern(".text").unwrap();
        let mut section = AsmSection::new(name, SectionKind::Text, 1, SectionFlags::code());
        section.address = AddressPolicy::Fixed(0x4001);
        let section = module.add_section(section).unwrap();
        let mnemonic = module.intern("address_byte").unwrap();
        for _ in 0..2 {
            module
                .add_item(
                    section,
                    AsmItem::Instruction(Instruction::new(0, mnemonic)),
                    span(),
                )
                .unwrap();
        }

        let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
        let data = &object.sections().next().unwrap().1.data;
        assert_eq!(data, &[0x01, 0x02]);
        assert_eq!(object.kind(), ObjectKind::Executable);
    }

    #[test]
    fn object_kind_survives_oir_assembly_round_trip() {
        let bridge = ObjectLowering::new(TestBackend);
        for kind in [
            ObjectKind::Relocatable,
            ObjectKind::Executable,
            ObjectKind::Shared,
            ObjectKind::Core,
        ] {
            let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
            object.set_kind(kind);
            object.set_entry(0x1234);
            let name = object.intern(".data").unwrap();
            object
                .add_section(Section {
                    name,
                    kind: SectionKind::Data,
                    address: if kind == ObjectKind::Relocatable {
                        0
                    } else {
                        0x1000
                    },
                    align: 1,
                    flags: SectionFlags::data(),
                    data: vec![0],
                    size: 1,
                })
                .unwrap();

            let raised = bridge.raise_from_oir(&object).unwrap();
            assert_eq!(raised.object_kind(), kind);
            assert_eq!(raised.entry(), Some(0x1234));
            let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
            assert_eq!(lowered.kind(), kind);
            assert_eq!(lowered.entry(), Some(0x1234));
            let (_, section) = raised.sections().next().unwrap();
            assert_eq!(
                section.address == AddressPolicy::Relocatable,
                kind == ObjectKind::Relocatable,
            );
        }
    }

    #[test]
    fn signed_absolute_metadata_survives_neutral_round_trips() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let name = module.intern("negative").unwrap();
        let mut flags = SymbolFlags::none();
        flags.signed_absolute = true;
        module
            .add_symbol(AsmSymbol {
                name,
                section: None,
                offset: u64::MAX - 1,
                size: 9,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Local,
                flags,
            })
            .unwrap();

        let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
        let object_symbol = object.symbols().next().unwrap().1;
        assert!(object_symbol.flags.signed_absolute);
        assert_eq!(object_symbol.value, u64::MAX - 1);

        let raised = bridge.raise_from_oir(&object).unwrap();
        let raised_symbol = raised.symbols().next().unwrap().1;
        assert!(raised_symbol.flags.signed_absolute);
        assert_eq!(raised_symbol.absolute_value(), Some(-2));
        assert_eq!(raised_symbol.size, 9);

        let dump = raised.dump();
        assert!(dump.contains("flags=----s"));
        let reparsed = crate::parse_dump(&dump).unwrap();
        let reparsed_symbol = reparsed.symbols().next().unwrap().1;
        assert!(reparsed_symbol.flags.signed_absolute);
        assert_eq!(reparsed_symbol.absolute_value(), Some(-2));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "regression fixture covers positive, signed-negative, and BSS absolute values"
    )]
    fn defined_absolute_symbols_materialize_in_data_and_survive_lowering() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let data = section(
            &mut module,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
        );
        let bss = section(&mut module, ".bss", SectionKind::Bss, SectionFlags::data());

        let absolute_name = module.intern("ABS").unwrap();
        module
            .add_symbol(AsmSymbol {
                name: absolute_name,
                section: None,
                offset: 42,
                size: 7,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let negative_name = module.intern("NEG").unwrap();
        let mut negative_flags = SymbolFlags::none();
        negative_flags.signed_absolute = true;
        module
            .add_symbol(AsmSymbol {
                name: negative_name,
                section: None,
                offset: u64::MAX - 1,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: negative_flags,
            })
            .unwrap();
        let zero_name = module.intern("ZERO").unwrap();
        module
            .add_symbol(AsmSymbol {
                name: zero_name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();

        module
            .add_item(
                data,
                AsmItem::Data(Data {
                    values: vec![
                        DataValue::Integer {
                            value: Expr::binary(
                                BinaryOp::Add,
                                Expr::Symbol(absolute_name),
                                Expr::Integer(1),
                            ),
                            width: 8,
                        },
                        DataValue::Integer {
                            value: Expr::Symbol(negative_name),
                            width: 8,
                        },
                    ],
                }),
                span(),
            )
            .unwrap();
        module
            .add_item(
                bss,
                AsmItem::Data(Data {
                    values: vec![DataValue::Integer {
                        value: Expr::Symbol(zero_name),
                        width: 4,
                    }],
                }),
                span(),
            )
            .unwrap();

        let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
        let (_, lowered_data) = object
            .sections()
            .find(|(_, candidate)| object.resolve(candidate.name).ok() == Some(".data"))
            .unwrap();
        assert_eq!(
            lowered_data.data,
            [
                43, 0, 0, 0, 0, 0, 0, 0, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
            ]
        );
        let (_, lowered_bss) = object
            .sections()
            .find(|(_, candidate)| candidate.kind == SectionKind::Bss)
            .unwrap();
        assert_eq!(lowered_bss.data, [] as [u8; 0]);
        assert_eq!(lowered_bss.size, 4);

        let (_, lowered_absolute) = object
            .symbols()
            .find(|(_, symbol)| object.resolve(symbol.name).ok() == Some("ABS"))
            .unwrap();
        assert_eq!(lowered_absolute.value, 42);
        assert_eq!(lowered_absolute.size, 7);
        assert_eq!(lowered_absolute.section, None);
    }

    fn fixed_symbol_module(kind: ObjectKind, address: u64) -> AsmModule {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        module.set_object_kind(kind);
        let name = module.intern(".data").unwrap();
        let mut fixed = AsmSection::new(name, SectionKind::Data, 1, SectionFlags::data());
        fixed.address = AddressPolicy::Fixed(address);
        let section = module.add_section(fixed).unwrap();
        let symbol_name = module.intern("inside").unwrap();
        let symbol = module
            .add_symbol(AsmSymbol {
                name: symbol_name,
                section: Some(section),
                offset: 99,
                size: 1,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        module
            .add_item(section, AsmItem::Data(Data::bytes(vec![0])), span())
            .unwrap();
        module
            .add_item(section, AsmItem::Label(symbol), span())
            .unwrap();
        module
            .add_item(section, AsmItem::Data(Data::bytes(vec![0])), span())
            .unwrap();
        module
    }

    #[test]
    fn fixed_image_symbol_coordinates_follow_container_contracts() {
        let bridge = ObjectLowering::new(TestBackend);
        for (format, expected) in [
            (BinaryFormat::Elf, 0x4001),
            (BinaryFormat::MachO, 0x4001),
            (BinaryFormat::Pe, 1),
            (BinaryFormat::Wasm, 1),
        ] {
            let module = fixed_symbol_module(ObjectKind::Executable, 0x4000);
            let object = bridge.lower_to_oir(&module, format).unwrap();
            assert_eq!(object.symbols().next().unwrap().1.value, expected);
            let raised = bridge.raise_from_oir(&object).unwrap();
            assert_eq!(raised.symbols().next().unwrap().1.offset, 1);
            let relowered = bridge.lower_to_oir(&raised, format).unwrap();
            assert_eq!(relowered.symbols().next().unwrap().1.value, expected);
        }

        for kind in [
            ObjectKind::Relocatable,
            ObjectKind::Executable,
            ObjectKind::Shared,
            ObjectKind::Core,
        ] {
            assert_eq!(
                uses_absolute_defined_symbol(BinaryFormat::Elf, kind, SymbolKind::Object),
                kind != ObjectKind::Relocatable
            );
            assert!(!uses_absolute_defined_symbol(
                BinaryFormat::Pe,
                kind,
                SymbolKind::Object
            ));
            assert!(!uses_absolute_defined_symbol(
                BinaryFormat::Elf,
                kind,
                SymbolKind::Tls
            ));
            assert_eq!(
                uses_absolute_defined_symbol(BinaryFormat::MachO, kind, SymbolKind::Tls),
                kind != ObjectKind::Relocatable
            );
        }
    }

    #[test]
    fn fixed_elf_tls_symbols_translate_between_template_and_section_offsets() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let template = TlsTemplate {
            address: 0x6ff0,
            file_size: 0x12,
            memory_size: 0x1018,
            align: 8,
        };
        object.set_tls_template(template);
        let section_name = object.intern(".tdata").unwrap();
        let tdata = object
            .add_section(Section {
                name: section_name,
                kind: SectionKind::Data,
                address: 0x7000,
                align: 8,
                flags: SectionFlags::data().with_tls(),
                data: vec![0, 1],
                size: 2,
            })
            .unwrap();
        let section_name = object.intern(".tbss").unwrap();
        let tbss = object
            .add_section(Section {
                name: section_name,
                kind: SectionKind::Bss,
                address: 0x8000,
                align: 8,
                flags: SectionFlags::data().with_tls(),
                data: Vec::new(),
                size: 8,
            })
            .unwrap();
        let symbol_name = object.intern("tls_value").unwrap();
        object
            .add_symbol(SymbolEntry {
                name: symbol_name,
                value: 0x11,
                size: 1,
                section: Some(tdata),
                kind: SymbolKind::Tls,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let symbol_name = object.intern("tls_bss_value").unwrap();
        object
            .add_symbol(SymbolEntry {
                name: symbol_name,
                value: 0x1013,
                size: 1,
                section: Some(tbss),
                kind: SymbolKind::Tls,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();

        let raised = bridge.raise_from_oir(&object).unwrap();
        let offsets = raised
            .symbols()
            .map(|(_, symbol)| symbol.offset)
            .collect::<Vec<_>>();
        assert_eq!(offsets, [1, 3]);
        let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
        let values = lowered
            .symbols()
            .map(|(_, symbol)| {
                assert_eq!(symbol.kind, SymbolKind::Tls);
                symbol.value
            })
            .collect::<Vec<_>>();
        assert_eq!(values, [0x11, 0x1013]);
        assert!(lowered.sections().all(|(_, section)| section.flags.tls));
        assert_eq!(lowered.tls_template(), Some(template));
    }

    #[test]
    fn explicit_nobits_tls_sections_lower_as_uninitialized_storage() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let name = module.intern(".tbss").unwrap();
        let mut section =
            AsmSection::new(name, SectionKind::Bss, 8, SectionFlags::data().with_tls());
        section.elf.section_type = Some(crate::ElfSectionType::NoBits);
        let tbss = module.add_section(section).unwrap();
        module
            .add_item(
                tbss,
                AsmItem::Data(Data {
                    values: vec![DataValue::ZeroFill(8)],
                }),
                span(),
            )
            .unwrap();

        let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
        let (_lowered_id, lowered) = object.sections().next().unwrap();
        assert_eq!(lowered.kind, SectionKind::Bss);
        assert_eq!(lowered.flags, SectionFlags::data().with_tls());
        assert_eq!(lowered.align, 8);
        assert_eq!(lowered.size, 8);
        assert_eq!(lowered.data, [] as [u8; 0]);
        assert!(object.elf().is_none());

        for (kind, section_type) in [
            (SectionKind::Data, crate::ElfSectionType::NoBits),
            (SectionKind::Bss, crate::ElfSectionType::ProgBits),
        ] {
            let mut invalid = AsmModule::from_target_spec(TargetSpec::x86_64());
            let name = invalid.intern(".conflict").unwrap();
            let mut section = AsmSection::new(name, kind, 1, SectionFlags::data());
            section.elf.section_type = Some(section_type);
            invalid.add_section(section).unwrap();
            assert!(matches!(
                bridge.lower_to_oir(&invalid, BinaryFormat::Elf),
                Err(Error::Unsupported(
                    "ELF section type conflicts with section storage kind"
                ))
            ));
        }
    }

    #[test]
    fn elf_tls_template_inference_and_invalid_metadata_are_reported() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut assembly = AsmModule::from_target_spec(TargetSpec::x86_64());
        assembly.set_tls_template(TlsTemplate {
            address: 0x7000,
            file_size: 1,
            memory_size: 8,
            align: 8,
        });
        assert!(matches!(
            bridge.lower_to_oir(&assembly, BinaryFormat::MachO),
            Err(Error::Unsupported("TLS template metadata requires ELF"))
        ));

        let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let name = object.intern(".tdata").unwrap();
        let tdata = object
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address: 0x7000,
                align: 8,
                flags: SectionFlags::data().with_tls(),
                data: vec![0],
                size: 1,
            })
            .unwrap();
        let name = object.intern(".tls-by-symbol").unwrap();
        let by_symbol = object
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address: 0x8000,
                align: 8,
                flags: SectionFlags::data(),
                data: vec![0],
                size: 1,
            })
            .unwrap();
        let name = object.intern("tls_value").unwrap();
        object
            .add_symbol(SymbolEntry {
                name,
                value: 0x1000,
                size: 1,
                section: Some(by_symbol),
                kind: SymbolKind::Tls,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();

        assert_eq!(elf_tls_section_offset(&object, tdata).unwrap(), 0);
        assert_eq!(elf_tls_section_offset(&object, by_symbol).unwrap(), 0x1000);

        let empty = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        assert!(matches!(
            elf_tls_section_offset(&empty, SectionId::from_raw(0)),
            Err(Error::Malformed("TLS symbol has no TLS template section"))
        ));

        object.set_tls_template(TlsTemplate {
            address: 0x9000,
            file_size: 0,
            memory_size: 0,
            align: 1,
        });
        assert!(matches!(
            elf_tls_section_offset(&object, tdata),
            Err(Error::Malformed("TLS section precedes template address"))
        ));
    }

    #[test]
    fn elf_specific_symbol_semantics_are_rejected_by_non_elf_bridges() {
        let bridge = ObjectLowering::new(TestBackend);
        for (kind, binding) in [
            (SymbolKind::IndirectFunction, SymbolBinding::Global),
            (SymbolKind::Common, SymbolBinding::Global),
            (SymbolKind::File, SymbolBinding::Local),
            (SymbolKind::Object, SymbolBinding::Unique),
        ] {
            let mut assembly = AsmModule::from_target_spec(TargetSpec::x86_64());
            let name = assembly.intern("special").unwrap();
            assembly
                .add_symbol(AsmSymbol {
                    name,
                    section: None,
                    offset: 0,
                    size: 0,
                    kind,
                    binding,
                    flags: SymbolFlags::none(),
                })
                .unwrap();
            assert!(bridge.lower_to_oir(&assembly, BinaryFormat::Elf).is_ok());
            for format in [BinaryFormat::MachO, BinaryFormat::Pe, BinaryFormat::Wasm] {
                assert!(bridge.lower_to_oir(&assembly, format).is_err());

                let mut object = ObjectModule::new(format, TargetSpec::x86_64());
                let name = object.intern("special").unwrap();
                object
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
                assert!(bridge.raise_from_oir(&object).is_err());
            }
        }
        for flags in [
            SymbolFlags {
                elf_type: Some(13),
                ..SymbolFlags::none()
            },
            SymbolFlags {
                elf_other: 0x40,
                ..SymbolFlags::none()
            },
        ] {
            let mut assembly = AsmModule::from_target_spec(TargetSpec::x86_64());
            let name = assembly.intern("processor_specific").unwrap();
            assembly
                .add_symbol(AsmSymbol {
                    name,
                    section: None,
                    offset: 0,
                    size: 0,
                    kind: SymbolKind::None,
                    binding: SymbolBinding::Global,
                    flags,
                })
                .unwrap();
            assert!(bridge.lower_to_oir(&assembly, BinaryFormat::Elf).is_ok());
            for format in [BinaryFormat::MachO, BinaryFormat::Pe, BinaryFormat::Wasm] {
                assert!(bridge.lower_to_oir(&assembly, format).is_err());

                let mut object = ObjectModule::new(format, TargetSpec::x86_64());
                let name = object.intern("processor_specific").unwrap();
                object
                    .add_symbol(SymbolEntry {
                        name,
                        value: 0,
                        size: 0,
                        section: None,
                        kind: SymbolKind::None,
                        binding: SymbolBinding::Global,
                        flags,
                    })
                    .unwrap();
                assert!(bridge.raise_from_oir(&object).is_err());
            }
        }
    }

    #[test]
    fn lowering_preserves_array_section_metadata_in_elf_facts() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let name = module.intern(".init_array").unwrap();
        let mut section = AsmSection::new(name, SectionKind::Other, 8, SectionFlags::read_only());
        section.elf.section_type = Some(crate::ElfSectionType::InitArray);
        section.elf.entsize = 8;
        module.add_section(section).unwrap();

        let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
        let (section_id, _) = object.sections().next().unwrap();
        let facts = object.elf().unwrap();
        assert_eq!(
            facts.section_types,
            [ElfSectionTypeFact {
                section: section_id,
                section_type: ELF_SHT_INIT_ARRAY,
            }]
        );
        assert_eq!(facts.section_attributes.first().unwrap().entry_size, 8);
        let raised = bridge.raise_from_oir(&object).unwrap();
        let (_, section) = raised.sections().next().unwrap();
        assert_eq!(
            section.elf.section_type,
            Some(crate::ElfSectionType::InitArray)
        );
        assert_eq!(section.elf.entsize, 8);
    }

    #[test]
    fn mips_dwarf_section_type_is_target_checked_and_round_trips() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut module = AsmModule::from_target_spec(TargetSpec::mipsel());
        let name = module.intern(".debug_info").unwrap();
        let mut section = AsmSection::new(
            name,
            SectionKind::Debug,
            1,
            SectionFlags {
                read: false,
                write: false,
                execute: false,
                tls: false,
            },
        );
        section.elf.section_type = Some(crate::ElfSectionType::MipsDwarf);
        let section = module.add_section(section).unwrap();
        module
            .add_item(
                section,
                AsmItem::Data(Data::bytes(vec![1, 2, 3, 4])),
                span(),
            )
            .unwrap();

        let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
        let (section_id, object_section) = object.sections().next().unwrap();
        assert_eq!(object_section.data, [1, 2, 3, 4]);
        assert_eq!(
            object.elf().unwrap().section_types,
            [ElfSectionTypeFact {
                section: section_id,
                section_type: ELF_SHT_MIPS_DWARF,
            }]
        );
        let raised = bridge.raise_from_oir(&object).unwrap();
        assert_eq!(
            raised.sections().next().unwrap().1.elf.section_type,
            Some(crate::ElfSectionType::MipsDwarf)
        );

        let mut wrong_target = AsmModule::from_target_spec(TargetSpec::x86_64());
        let name = wrong_target.intern(".debug_info").unwrap();
        let mut section = AsmSection::new(name, SectionKind::Debug, 1, SectionFlags::read_only());
        section.elf.section_type = Some(crate::ElfSectionType::MipsDwarf);
        wrong_target.add_section(section).unwrap();
        assert!(
            bridge
                .lower_to_oir(&wrong_target, BinaryFormat::Elf)
                .is_err()
        );
    }

    #[test]
    fn elf_note_section_type_round_trips_through_assembly() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        object.set_kind(ObjectKind::Relocatable);
        let name = object.intern(".note.gnu.property").unwrap();
        let note = object
            .add_section(Section {
                name,
                kind: SectionKind::ReadOnlyData,
                address: 0,
                align: 8,
                flags: SectionFlags::read_only(),
                data: vec![4, 0, 0, 0, 0, 0, 0, 0],
                size: 8,
            })
            .unwrap();
        object.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: note,
                section_type: ELF_SHT_NOTE,
            }],
            ..ElfFacts::default()
        }));

        let raised = bridge.raise_from_oir(&object).unwrap();
        let (_, raised_note) = raised.sections().next().unwrap();
        assert_eq!(
            raised_note.elf.section_type,
            Some(crate::ElfSectionType::Note)
        );
        let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
        let (lowered_id, lowered_note) = lowered.sections().next().unwrap();
        assert_eq!(lowered_note.data, object.section(note).data);
        assert_eq!(
            lowered.elf().unwrap().section_types,
            vec![ElfSectionTypeFact {
                section: lowered_id,
                section_type: ELF_SHT_NOTE,
            }]
        );

        assert!(bridge.lower_to_oir(&raised, BinaryFormat::MachO).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the regression verifies raising, exact identities, lowering, and ambiguous fallback rejection"
    )]
    fn duplicate_section_names_keep_exact_elf_link_relationships() {
        fn add_data(object: &mut ObjectModule, name: &str, byte: u8) -> SectionId {
            let name = object.intern(name).unwrap();
            object
                .add_section(Section {
                    name,
                    kind: SectionKind::Data,
                    address: 0,
                    align: 1,
                    flags: SectionFlags::data(),
                    data: vec![byte],
                    size: 1,
                })
                .unwrap()
        }

        let bridge = ObjectLowering::new(TestBackend);
        let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let _first = add_data(&mut object, ".duplicate", 1);
        let second = add_data(&mut object, ".duplicate", 2);
        let ordered = add_data(&mut object, ".ordered", 3);
        let dynamic = add_data(&mut object, ".dynamic", 4);
        object.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: dynamic,
                section_type: ELF_SHT_DYNAMIC,
            }],
            section_attributes: vec![
                ElfSectionAttributesFact {
                    section: ordered,
                    merge: false,
                    strings: false,
                    entry_size: 0,
                    link_order: Some(second),
                    info_link: None,
                    link: None,
                    info: 0,
                    exclude: false,
                    retain: false,
                    large: false,
                    processor_flags: 0,
                },
                ElfSectionAttributesFact {
                    section: dynamic,
                    merge: false,
                    strings: false,
                    entry_size: 0,
                    link_order: None,
                    info_link: None,
                    link: Some(second),
                    info: 0,
                    exclude: false,
                    retain: false,
                    large: false,
                    processor_flags: 0,
                },
            ],
            ..ElfFacts::default()
        }));

        let raised = bridge.raise_from_oir(&object).unwrap();
        let duplicate_sections = raised
            .sections()
            .filter_map(|(id, section)| {
                (raised.resolve(section.name).unwrap() == ".duplicate").then_some(id)
            })
            .collect::<Vec<_>>();
        let exact_duplicate = *duplicate_sections.last().unwrap();
        let (raised_ordered, ordered_section) = raised
            .sections()
            .find(|(_, section)| raised.resolve(section.name).unwrap() == ".ordered")
            .unwrap();
        assert_eq!(
            raised
                .resolve(ordered_section.elf.link_order.unwrap())
                .unwrap(),
            ".duplicate"
        );
        assert_eq!(
            raised.elf_link_order_section(raised_ordered),
            Some(exact_duplicate)
        );
        let (raised_dynamic, dynamic_section) = raised
            .sections()
            .find(|(_, section)| raised.resolve(section.name).unwrap() == ".dynamic")
            .unwrap();
        assert_eq!(
            raised.resolve(dynamic_section.elf.link.unwrap()).unwrap(),
            ".duplicate"
        );
        assert_eq!(
            raised.elf_link_section(raised_dynamic),
            Some(exact_duplicate)
        );

        let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
        let exact_target = lowered
            .sections()
            .find_map(|(id, section)| (section.data == [2]).then_some(id))
            .unwrap();
        let facts = lowered.elf().unwrap();
        let ordered = lowered
            .sections()
            .find_map(|(id, section)| {
                (lowered.resolve(section.name).unwrap() == ".ordered").then_some(id)
            })
            .unwrap();
        let dynamic = lowered
            .sections()
            .find_map(|(id, section)| {
                (lowered.resolve(section.name).unwrap() == ".dynamic").then_some(id)
            })
            .unwrap();
        assert_eq!(
            facts
                .section_attributes
                .iter()
                .find(|fact| fact.section == ordered)
                .unwrap()
                .link_order,
            Some(exact_target)
        );
        assert_eq!(
            facts
                .section_attributes
                .iter()
                .find(|fact| fact.section == dynamic)
                .unwrap()
                .link,
            Some(exact_target)
        );

        let mut ambiguous = raised;
        ambiguous
            .set_elf_link_order_section(raised_ordered, None)
            .unwrap();
        ambiguous
            .set_elf_link_section(raised_dynamic, None)
            .unwrap();
        assert!(
            bridge.lower_to_oir(&ambiguous, BinaryFormat::Elf).is_err(),
            "duplicate-name relationships require an exact identity"
        );
    }

    #[test]
    fn duplicate_section_names_keep_exact_elf_info_link_identity() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::ia64());
        let duplicate = object.intern(".duplicate").unwrap();
        let mut duplicates = Vec::new();
        for byte in [1, 2] {
            duplicates.push(
                object
                    .add_section(Section {
                        name: duplicate,
                        kind: SectionKind::Data,
                        address: 0,
                        align: 1,
                        flags: SectionFlags::data(),
                        data: vec![byte],
                        size: 1,
                    })
                    .unwrap(),
            );
        }
        let name = object.intern(".unwind").unwrap();
        let unwind = object
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address: 0,
                align: 8,
                flags: SectionFlags::read_only(),
                data: vec![0; 8],
                size: 8,
            })
            .unwrap();
        let target = *duplicates.last().unwrap();
        object.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: unwind,
                section_type: ELF_SHT_IA64_UNWIND,
            }],
            section_attributes: vec![ElfSectionAttributesFact {
                section: unwind,
                merge: false,
                strings: false,
                entry_size: 0,
                link_order: Some(target),
                info_link: Some(target),
                link: None,
                info: 0,
                exclude: false,
                retain: false,
                large: false,
                processor_flags: 0,
            }],
            ..ElfFacts::default()
        }));

        let raised = bridge.raise_from_oir(&object).unwrap();
        let (raised_unwind, _) = raised
            .sections()
            .find(|(_, section)| raised.resolve(section.name).unwrap() == ".unwind")
            .unwrap();
        assert_eq!(
            raised.elf_info_link_section(raised_unwind),
            raised.elf_link_order_section(raised_unwind)
        );
        let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
        let exact_target = lowered
            .sections()
            .find_map(|(id, section)| (section.data == [2]).then_some(id))
            .unwrap();
        let fact = lowered.elf().unwrap().section_attributes.first().unwrap();
        assert_eq!(
            (fact.link_order, fact.info_link),
            (Some(exact_target), Some(exact_target))
        );
    }

    #[test]
    fn raising_rejects_invalid_elf_section_type_fact_tables() {
        fn section(module: &mut ObjectModule, kind: SectionKind) -> SectionId {
            let name = module.intern(".metadata").unwrap();
            module
                .add_section(Section {
                    name,
                    kind,
                    address: 0,
                    align: 1,
                    flags: if kind == SectionKind::Bss {
                        SectionFlags::data()
                    } else {
                        SectionFlags {
                            read: false,
                            write: false,
                            execute: false,
                            tls: false,
                        }
                    },
                    data: Vec::new(),
                    size: 0,
                })
                .unwrap()
        }

        let mut wasm_facts = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        wasm_facts.set_format_facts(FormatFacts::Wasm(stratum_oir::WasmFacts::new()));
        assert!(validate_raise_input(&wasm_facts).is_err());

        let mut wrong_format = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
        wrong_format.set_format_facts(FormatFacts::Elf(ElfFacts::new()));
        assert!(validate_raise_input(&wrong_format).is_err());

        let mut wrong_type = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let metadata = section(&mut wrong_type, SectionKind::Other);
        wrong_type.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: metadata,
                section_type: 0x6000_0000,
            }],
            ..ElfFacts::default()
        }));
        assert!(validate_raise_input(&wrong_type).is_err());

        let mut missing = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        missing.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: SectionId::from_raw(99),
                section_type: ELF_SHT_NOTE,
            }],
            ..ElfFacts::default()
        }));
        assert!(validate_raise_input(&missing).is_err());

        let mut bss = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let bss_section = section(&mut bss, SectionKind::Bss);
        bss.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: bss_section,
                section_type: ELF_SHT_NOTE,
            }],
            ..ElfFacts::default()
        }));
        assert!(validate_raise_input(&bss).is_err());

        let mut duplicate = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let metadata = section(&mut duplicate, SectionKind::Other);
        let fact = ElfSectionTypeFact {
            section: metadata,
            section_type: ELF_SHT_NOTE,
        };
        duplicate.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![fact, fact],
            ..ElfFacts::default()
        }));
        assert!(validate_raise_input(&duplicate).is_err());
    }

    #[test]
    fn fixed_macho_tls_symbols_use_section_addresses() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut object = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
        let name = object.intern("__thread_data").unwrap();
        let section = object
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address: 0x4000,
                align: 8,
                flags: SectionFlags::data(),
                data: vec![0, 1],
                size: 2,
            })
            .unwrap();
        let name = object.intern("tls_value").unwrap();
        object
            .add_symbol(SymbolEntry {
                name,
                value: 0x4001,
                size: 1,
                section: Some(section),
                kind: SymbolKind::Tls,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();

        let raised = bridge.raise_from_oir(&object).unwrap();
        assert_eq!(raised.symbols().next().unwrap().1.offset, 1);
        let lowered = bridge.lower_to_oir(&raised, BinaryFormat::MachO).unwrap();
        assert_eq!(lowered.symbols().next().unwrap().1.value, 0x4001);
    }

    #[test]
    fn fixed_image_symbol_coordinate_overflow_and_underflow_are_rejected() {
        let bridge = ObjectLowering::new(TestBackend);
        let module = fixed_symbol_module(ObjectKind::Executable, u64::MAX);
        assert!(bridge.lower_to_oir(&module, BinaryFormat::Elf).is_err());

        let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let name = object.intern(".data").unwrap();
        let section = object
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address: 0x4000,
                align: 1,
                flags: SectionFlags::data(),
                data: vec![0],
                size: 1,
            })
            .unwrap();
        let symbol_name = object.intern("before").unwrap();
        object
            .add_symbol(SymbolEntry {
                name: symbol_name,
                value: 0x3fff,
                size: 1,
                section: Some(section),
                kind: SymbolKind::Object,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        assert!(bridge.raise_from_oir(&object).is_err());
    }

    #[test]
    fn eval_absolute_reports_arithmetic_overflow() {
        let module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let multiply = Expr::binary(BinaryOp::Mul, Expr::Integer(i128::MAX), Expr::Integer(2));
        assert!(matches!(
            eval_absolute(&module, &multiply),
            Err(Error::ValueOutOfRange(_))
        ));

        let negate = Expr::unary(UnaryOp::Neg, Expr::Integer(i128::MIN));
        assert!(matches!(
            eval_absolute(&module, &negate),
            Err(Error::ValueOutOfRange(_))
        ));

        let add = Expr::binary(BinaryOp::Add, Expr::Integer(2), Expr::Integer(3));
        assert_eq!(eval_absolute(&module, &add).unwrap(), 5);
    }

    fn section(
        module: &mut AsmModule,
        name: &str,
        kind: SectionKind,
        flags: SectionFlags,
    ) -> AsmSectionId {
        let name = module.intern(name).unwrap();
        module
            .add_section(AsmSection::new(name, kind, 1, flags))
            .unwrap()
    }

    fn module_with_fixup(offset: u64, width: u8, wrong_section: bool) -> AsmModule {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let data = section(
            &mut module,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
        );
        let other = section(
            &mut module,
            ".other",
            SectionKind::Data,
            SectionFlags::data(),
        );
        let item = module
            .add_item(data, AsmItem::Data(Data::bytes(vec![0])), span())
            .unwrap();
        module
            .add_item(data, AsmItem::Data(Data::bytes(vec![0; 3])), span())
            .unwrap();
        let name = module.intern("external").unwrap();
        module
            .add_symbol(AsmSymbol {
                name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        module
            .add_fixup(Fixup {
                section: if wrong_section { other } else { data },
                item,
                offset,
                width,
                target: Expr::Symbol(name),
                kind: RelocKind::Absolute32,
                addend: 0,
            })
            .unwrap();
        module
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "fixture intentionally covers lowering of every ASM item, symbol, and fixup shape"
    )]
    fn object_lowering_round_trips_sections_symbols_fixups_and_items() {
        let bridge = ObjectLowering::new(TestBackend);
        core::hint::black_box(bridge.backend());
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let text = section(
            &mut module,
            ".text",
            SectionKind::Text,
            SectionFlags::code(),
        );
        let data = section(
            &mut module,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
        );
        let bss = section(&mut module, ".bss", SectionKind::Bss, SectionFlags::data());

        let text_name = module.section(text).name;
        let mut fixed = AsmSection::new(text_name, SectionKind::Text, 4, SectionFlags::code());
        fixed.address = AddressPolicy::Fixed(0x4000);
        let fixed_text = module.add_section(fixed).unwrap();

        let label_name = module.intern("label").unwrap();
        let label = module
            .add_symbol(AsmSymbol {
                name: label_name,
                section: Some(text),
                offset: 0,
                size: 1,
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::exported(),
            })
            .unwrap();
        let abs_name = module.intern("abs").unwrap();
        module
            .add_symbol(AsmSymbol {
                name: abs_name,
                section: None,
                offset: 0x1234,
                size: 8,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Weak,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        module
            .add_item(text, AsmItem::Label(label), span())
            .unwrap();

        let mnemonic = module.intern("emit").unwrap();
        let encoded_item = module
            .add_item(
                text,
                AsmItem::Instruction(Instruction::new(0xcc, mnemonic)),
                span(),
            )
            .unwrap();
        let mut preserved = Instruction::new(0, mnemonic);
        preserved.encoding = Some(InstructionEncoding {
            bytes: vec![0xee],
            canonical: false,
        });
        module
            .add_item(text, AsmItem::Instruction(preserved), span())
            .unwrap();
        let ignored = module.intern("ignored").unwrap();
        module
            .add_item(
                text,
                AsmItem::Directive(Directive {
                    name: ignored,
                    args: Vec::new(),
                }),
                span(),
            )
            .unwrap();
        module
            .add_item(
                text,
                AsmItem::FileLine(FileLine {
                    file: 0,
                    line: 1,
                    column: 1,
                }),
                span(),
            )
            .unwrap();
        module
            .add_item(text, AsmItem::OpaqueBytes(vec![0xab]), span())
            .unwrap();
        module
            .add_fixup(Fixup {
                section: text,
                item: encoded_item,
                offset: 0,
                width: 4,
                target: Expr::Symbol(label_name),
                kind: RelocKind::Relative32,
                addend: -1,
            })
            .unwrap();

        let data_expr = Expr::binary(
            BinaryOp::Add,
            Expr::Integer(1),
            Expr::unary(UnaryOp::BitNot, Expr::Integer(0)),
        );
        module
            .add_item(
                data,
                AsmItem::Data(Data {
                    values: vec![
                        DataValue::Bytes(vec![1]),
                        DataValue::Integer {
                            value: Expr::Integer(2),
                            width: 1,
                        },
                        DataValue::Integer {
                            value: data_expr,
                            width: 2,
                        },
                        DataValue::Integer {
                            value: Expr::binary(BinaryOp::Shl, Expr::Integer(1), Expr::Integer(4)),
                            width: 4,
                        },
                        DataValue::Integer {
                            value: Expr::binary(BinaryOp::Shr, Expr::Integer(16), Expr::Integer(1)),
                            width: 8,
                        },
                        DataValue::ZeroFill(2),
                    ],
                }),
                span(),
            )
            .unwrap();
        module
            .add_item(
                data,
                AsmItem::Align(Align {
                    bytes: 8,
                    fill: Some(0xaa),
                }),
                span(),
            )
            .unwrap();
        module
            .add_item(
                bss,
                AsmItem::Data(Data {
                    values: vec![DataValue::ZeroFill(4)],
                }),
                span(),
            )
            .unwrap();
        module
            .add_item(
                fixed_text,
                AsmItem::Align(Align {
                    bytes: 1,
                    fill: None,
                }),
                span(),
            )
            .unwrap();

        let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
        assert_eq!(object.section_count(), 4);
        assert_eq!(object.symbol_count(), 2);
        assert_eq!(object.relocation_count(), 1);
        let text_section = object
            .sections()
            .map(|(_, section)| section)
            .find(|section| object.resolve(section.name).unwrap() == ".text")
            .unwrap();
        assert!(text_section.data.starts_with(&[0xcc, 0, 0, 0, 0xee, 0xab]));
        let bss_section = object
            .sections()
            .map(|(_, section)| section)
            .find(|section| section.kind == SectionKind::Bss)
            .unwrap();
        assert_eq!(bss_section.data, Vec::<u8>::new());
        assert_eq!(bss_section.size, 4);
    }

    #[test]
    fn lowering_rejects_fixups_outside_their_owning_item() {
        let bridge = ObjectLowering::new(TestBackend);
        for module in [
            module_with_fixup(1, 4, false),
            module_with_fixup(0, 4, false),
            module_with_fixup(0, 0, false),
            module_with_fixup(0, 4, true),
        ] {
            assert!(bridge.lower_to_oir(&module, BinaryFormat::Elf).is_err());
        }
    }

    #[test]
    fn riscv_align_is_the_only_supported_zero_width_fixup_shape() {
        let bridge = ObjectLowering::new(TestBackend);
        let build = |target: Expr,
                     kind: RelocKind,
                     addend: i64,
                     explicit: Option<bool>,
                     pc_relative: Option<bool>| {
            let mut module = AsmModule::from_target_spec(TargetSpec::riscv64());
            let text = section(
                &mut module,
                ".text",
                SectionKind::Text,
                SectionFlags::code(),
            );
            let item = module
                .add_item(text, AsmItem::Data(Data::bytes(vec![0; 8])), span())
                .unwrap();
            let fixup = module
                .add_fixup(Fixup {
                    section: text,
                    item,
                    offset: 0,
                    width: 0,
                    target,
                    kind,
                    addend,
                })
                .unwrap();
            if let Some(explicit) = explicit {
                module.set_fixup_explicit_addend(fixup, explicit).unwrap();
            }
            if let Some(pc_relative) = pc_relative {
                module.set_fixup_pc_relative(fixup, pc_relative).unwrap();
            }
            module
        };

        let valid = build(Expr::Integer(0), RelocKind::Other(43), 4, Some(true), None);
        let lowered = bridge.lower_to_oir(&valid, BinaryFormat::Elf).unwrap();
        let (relocation, _) = lowered.relocations().next().unwrap();
        assert_eq!(lowered.relocation_width(relocation), None);

        for invalid in [
            build(Expr::Integer(0), RelocKind::Other(43), 4, None, None),
            build(Expr::Integer(1), RelocKind::Other(43), 4, Some(true), None),
            build(
                Expr::Integer(0),
                RelocKind::Other(43),
                4,
                Some(true),
                Some(false),
            ),
            build(Expr::Integer(0), RelocKind::Other(43), 0, Some(true), None),
            build(Expr::Integer(0), RelocKind::Other(43), 9, Some(true), None),
            build(Expr::Integer(0), RelocKind::Other(44), 4, Some(true), None),
        ] {
            assert!(bridge.lower_to_oir(&invalid, BinaryFormat::Elf).is_err());
        }
        assert!(bridge.lower_to_oir(&valid, BinaryFormat::MachO).is_err());
    }

    #[test]
    fn lowering_rejects_fixups_outside_their_section_after_item_map_aliasing() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());

        let guarded_name = module.intern(".guarded").unwrap();
        let guarded = module
            .add_section(AsmSection::new(
                guarded_name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let aligned = module
            .add_item(
                guarded,
                AsmItem::Align(Align {
                    bytes: 4,
                    fill: None,
                }),
                span(),
            )
            .unwrap();

        let staging_name = module.intern(".staging").unwrap();
        let staging = module
            .add_section(AsmSection::new(
                staging_name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let prefix = module
            .add_item(staging, AsmItem::Data(Data::bytes(vec![0])), span())
            .unwrap();

        let alias_name = module.intern(".alias").unwrap();
        let mut alias = AsmSection::new(alias_name, SectionKind::Data, 1, SectionFlags::data());
        alias.items = vec![prefix, aligned];
        module.add_section(alias).unwrap();

        let target_name = module.intern("external").unwrap();
        module
            .add_symbol(AsmSymbol {
                name: target_name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        module
            .add_fixup(Fixup {
                section: guarded,
                item: aligned,
                offset: 0,
                width: 1,
                target: Expr::Symbol(target_name),
                kind: RelocKind::Other(1),
                addend: 0,
            })
            .unwrap();

        assert!(matches!(
            bridge.lower_to_oir(&module, BinaryFormat::Elf),
            Err(Error::ValueOutOfRange("fixup range"))
        ));
    }

    #[test]
    fn large_bss_is_sized_without_materializing_its_contents() {
        const LARGE_ZERO_FILL: u64 = 1 << 40;

        let bridge = ObjectLowering::new(TestBackend);
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let bss = section(&mut module, ".bss", SectionKind::Bss, SectionFlags::data());
        let mnemonic = module.intern("cached").unwrap();
        let mut instruction = Instruction::new(0, mnemonic);
        instruction.encoding = Some(InstructionEncoding {
            bytes: vec![0, 0],
            canonical: true,
        });
        module
            .add_item(bss, AsmItem::Instruction(instruction), span())
            .unwrap();
        module
            .add_item(
                bss,
                AsmItem::Data(Data {
                    values: vec![
                        DataValue::Bytes(vec![0, 0]),
                        DataValue::Integer {
                            value: Expr::Integer(0),
                            width: 4,
                        },
                        DataValue::ZeroFill(LARGE_ZERO_FILL),
                    ],
                }),
                span(),
            )
            .unwrap();
        module
            .add_item(
                bss,
                AsmItem::Align(Align {
                    bytes: 4096,
                    fill: None,
                }),
                span(),
            )
            .unwrap();
        module
            .add_item(bss, AsmItem::OpaqueBytes(vec![0, 0, 0]), span())
            .unwrap();

        let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
        let (_, bss) = object
            .sections()
            .find(|(_, section)| section.kind == SectionKind::Bss)
            .unwrap();
        assert_eq!(bss.data, [] as [u8; 0]);
        assert_eq!(bss.size, LARGE_ZERO_FILL + 4099);
        assert_eq!(object.relocation_count(), 0);
    }

    #[test]
    fn file_backed_sections_reject_unmaterializable_zero_fill_and_alignment() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let data = section(
            &mut module,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
        );
        module
            .add_item(
                data,
                AsmItem::Data(Data {
                    values: vec![DataValue::ZeroFill(u64::MAX)],
                }),
                span(),
            )
            .unwrap();

        assert!(matches!(
            bridge.lower_to_oir(&module, BinaryFormat::Elf),
            Err(Error::ValueOutOfRange("zero fill"))
        ));

        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let data = section(
            &mut module,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
        );
        module
            .add_item(data, AsmItem::Data(Data::bytes(vec![1])), span())
            .unwrap();
        module
            .add_item(
                data,
                AsmItem::Align(Align {
                    bytes: 1_u64 << 40,
                    fill: None,
                }),
                span(),
            )
            .unwrap();
        assert!(matches!(
            bridge.lower_to_oir(&module, BinaryFormat::Elf),
            Err(Error::ValueOutOfRange("alignment"))
        ));
    }

    #[test]
    fn file_backed_materialization_budget_is_cumulative_across_sections() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let half = u64::try_from(MAX_MATERIALIZED_SECTION_BYTES / 2).unwrap();
        for (index, count) in [half, half, 1].into_iter().enumerate() {
            let name = format!(".data.{index}");
            let data = section(&mut module, &name, SectionKind::Data, SectionFlags::data());
            module
                .add_item(
                    data,
                    AsmItem::Data(Data {
                        values: vec![DataValue::ZeroFill(count)],
                    }),
                    span(),
                )
                .unwrap();
        }

        assert!(matches!(
            bridge.lower_to_oir(&module, BinaryFormat::Elf),
            Err(Error::ValueOutOfRange("zero fill"))
        ));
    }

    #[test]
    fn raising_rejects_cumulative_initialized_bytes_before_cloning_sections() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let half = MAX_MATERIALIZED_SECTION_BYTES / 2;
        for (index, size) in [half, half, 1].into_iter().enumerate() {
            let name = object.intern(&format!(".data.{index}")).unwrap();
            object
                .add_section(Section {
                    name,
                    kind: SectionKind::Data,
                    address: 0,
                    align: 1,
                    flags: SectionFlags::data(),
                    data: vec![0; size],
                    size: u64::try_from(size).unwrap(),
                })
                .unwrap();
        }

        assert!(matches!(
            bridge.raise_from_oir(&object),
            Err(Error::ValueOutOfRange("raised section data"))
        ));
    }

    #[test]
    fn bss_rejects_nonzero_initializers_alignment_fill_and_relocations() {
        let bridge = ObjectLowering::new(TestBackend);
        let cached = Instruction {
            encoding: Some(InstructionEncoding {
                bytes: vec![1],
                canonical: true,
            }),
            ..Instruction::new(0, stratum_arena::Symbol::default())
        };
        for item in [
            AsmItem::Instruction(cached),
            AsmItem::Data(Data::bytes(vec![1])),
            AsmItem::Data(Data {
                values: vec![DataValue::Integer {
                    value: Expr::Integer(1),
                    width: 1,
                }],
            }),
            AsmItem::OpaqueBytes(vec![1]),
        ] {
            let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
            let bss = section(&mut module, ".bss", SectionKind::Bss, SectionFlags::data());
            module.add_item(bss, item, span()).unwrap();
            assert!(bridge.lower_to_oir(&module, BinaryFormat::Elf).is_err());
        }

        let mut filled_align = AsmModule::from_target_spec(TargetSpec::x86_64());
        let bss = section(
            &mut filled_align,
            ".bss",
            SectionKind::Bss,
            SectionFlags::data(),
        );
        filled_align
            .add_item(
                bss,
                AsmItem::Data(Data {
                    values: vec![DataValue::ZeroFill(1)],
                }),
                span(),
            )
            .unwrap();
        filled_align
            .add_item(
                bss,
                AsmItem::Align(Align {
                    bytes: 4,
                    fill: Some(1),
                }),
                span(),
            )
            .unwrap();
        assert!(
            bridge
                .lower_to_oir(&filled_align, BinaryFormat::Elf)
                .is_err()
        );

        let mut relocated = AsmModule::from_target_spec(TargetSpec::x86_64());
        let bss = section(
            &mut relocated,
            ".bss",
            SectionKind::Bss,
            SectionFlags::data(),
        );
        let item = relocated
            .add_item(bss, AsmItem::Data(Data::bytes(vec![0; 4])), span())
            .unwrap();
        let name = relocated.intern("external").unwrap();
        relocated
            .add_symbol(AsmSymbol {
                name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        relocated
            .add_fixup(Fixup {
                section: bss,
                item,
                offset: 0,
                width: 4,
                target: Expr::Symbol(name),
                kind: RelocKind::Absolute32,
                addend: 0,
            })
            .unwrap();
        assert!(bridge.lower_to_oir(&relocated, BinaryFormat::Elf).is_err());
    }

    #[test]
    fn fixed_width_integer_data_uses_low_twos_complement_bytes() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let data = section(
            &mut module,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
        );
        module
            .add_item(
                data,
                AsmItem::Data(Data {
                    values: vec![
                        DataValue::Integer {
                            value: Expr::Integer(-1),
                            width: 1,
                        },
                        DataValue::Integer {
                            value: Expr::Integer(-1),
                            width: 2,
                        },
                        DataValue::Integer {
                            value: Expr::Integer(-1),
                            width: 4,
                        },
                        DataValue::Integer {
                            value: Expr::Integer(-1),
                            width: 8,
                        },
                        DataValue::Integer {
                            value: Expr::Integer(256),
                            width: 1,
                        },
                    ],
                }),
                span(),
            )
            .unwrap();

        let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
        let (_, data) = object
            .sections()
            .find(|(_, section)| section.kind == SectionKind::Data)
            .unwrap();
        assert_eq!(
            data.data,
            [0xff; 15].into_iter().chain([0]).collect::<Vec<_>>()
        );
    }

    #[test]
    fn constant_octa_data_lowers_in_target_order_and_round_trips() {
        const VALUE: i128 = 0x0011_2233_4455_6677_8899_aabb_ccdd_eeff;
        let bridge = ObjectLowering::new(TestBackend);
        for (spec, expected) in [
            (
                TargetSpec::x86_64(),
                [
                    0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33,
                    0x22, 0x11, 0x00,
                ],
            ),
            (
                TargetSpec::aarch64_be(),
                [
                    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
                    0xdd, 0xee, 0xff,
                ],
            ),
        ] {
            let mut module = AsmModule::from_target_spec(spec);
            let data = section(
                &mut module,
                ".data",
                SectionKind::Data,
                SectionFlags::data(),
            );
            module
                .add_item(
                    data,
                    AsmItem::Data(Data {
                        values: vec![DataValue::Integer {
                            value: Expr::Integer(VALUE),
                            width: 16,
                        }],
                    }),
                    span(),
                )
                .unwrap();

            let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
            assert_eq!(
                object.sections().next().unwrap().1.data,
                expected,
                "{spec:?}"
            );
            let raised = bridge.raise_from_oir(&object).unwrap();
            let round_tripped = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
            assert_eq!(
                round_tripped.sections().next().unwrap().1.data,
                expected,
                "{spec:?}"
            );
        }
    }

    #[test]
    fn relocatable_octa_data_is_rejected_before_container_lowering() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let data = section(
            &mut module,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
        );
        let name = module.intern("external").unwrap();
        let symbol = module
            .add_symbol(AsmSymbol {
                name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        let item = module
            .add_item(
                data,
                AsmItem::Data(Data {
                    values: vec![DataValue::Integer {
                        value: Expr::Symbol(name),
                        width: 16,
                    }],
                }),
                span(),
            )
            .unwrap();
        module
            .add_fixup_for_symbol(
                Fixup {
                    section: data,
                    item,
                    offset: 0,
                    width: 16,
                    target: Expr::Symbol(name),
                    kind: RelocKind::Absolute32,
                    addend: 0,
                },
                symbol,
            )
            .unwrap();

        assert!(matches!(
            bridge.lower_to_oir(&module, BinaryFormat::Elf),
            Err(Error::Unsupported("relocatable integer data width"))
        ));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "fixture exercises text, data, BSS, symbol, and relocation raising together"
    )]
    fn raising_decodes_text_and_preserves_data_or_opaque_bytes() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let text_name = object.intern(".text").unwrap();
        let text = object
            .add_section(Section {
                name: text_name,
                kind: SectionKind::Text,
                address: 0x1000,
                align: 4,
                flags: SectionFlags::code(),
                data: vec![0xcc, 0, 0xaa],
                size: 3,
            })
            .unwrap();
        let data_name = object.intern(".data").unwrap();
        let data = object
            .add_section(Section {
                name: data_name,
                kind: SectionKind::Data,
                address: 0x2000,
                align: 1,
                flags: SectionFlags::data(),
                data: vec![1, 2, 0, 0],
                size: 4,
            })
            .unwrap();
        let bss_name = object.intern(".bss").unwrap();
        let bss = object
            .add_section(Section {
                name: bss_name,
                kind: SectionKind::Bss,
                address: 0x3000,
                align: 1,
                flags: SectionFlags::data(),
                data: Vec::new(),
                size: 8,
            })
            .unwrap();
        let text_symbol = object.intern("text_symbol").unwrap();
        object
            .add_symbol(SymbolEntry {
                name: text_symbol,
                value: 0x1000,
                size: 1,
                section: Some(text),
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::exported(),
            })
            .unwrap();
        let data_mid = object.intern("data_mid").unwrap();
        object
            .add_symbol(SymbolEntry {
                name: data_mid,
                value: 0x2001,
                size: 1,
                section: Some(data),
                kind: SymbolKind::Object,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let bss_mid = object.intern("bss_mid").unwrap();
        object
            .add_symbol(SymbolEntry {
                name: bss_mid,
                value: 0x3004,
                size: 4,
                section: Some(bss),
                kind: SymbolKind::Object,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let abs_symbol = object.intern("abs_symbol").unwrap();
        object
            .add_symbol(SymbolEntry {
                name: abs_symbol,
                value: 7,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let relocation_symbol = object.symbols().next().unwrap().0;
        object
            .add_relocation(Relocation {
                section: data,
                offset: 0,
                symbol: relocation_symbol,
                kind: RelocKind::Absolute32,
                addend: 0,
            })
            .unwrap();

        let raised = bridge.raise_from_oir(&object).unwrap();
        assert_eq!(raised.section_count(), 3);
        assert_eq!(raised.symbol_count(), 4);
        assert!(
            raised
                .items()
                .any(|(_, item)| matches!(item, AsmItem::Instruction(_)))
        );
        assert!(
            raised
                .items()
                .any(|(_, item)| item == &AsmItem::OpaqueBytes(vec![0, 0xaa]))
        );
        assert!(
            raised
                .items()
                .any(|(_, item)| matches!(item, AsmItem::Data(_)))
        );
        let text_symbol_id = raised
            .symbols()
            .find_map(|(id, symbol)| {
                (raised.resolve(symbol.name).ok() == Some("text_symbol")).then_some(id)
            })
            .unwrap();
        assert!(
            raised
                .items()
                .any(|(_, item)| item == &AsmItem::Label(text_symbol_id))
        );
        assert!(raised.sections().any(|(_, section)| {
            section.kind == SectionKind::Bss
                && section
                    .items
                    .iter()
                    .filter_map(|item| match raised.item(*item) {
                        AsmItem::Data(Data { values }) => Some(values.as_slice()),
                        _ => None,
                    })
                    .eq([&[DataValue::ZeroFill(4)][..], &[DataValue::ZeroFill(4)][..]])
        }));
        assert_eq!(raised.fixup_count(), 1);

        let round_tripped = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
        assert_eq!(round_tripped.symbol_count(), 4);
        assert_eq!(round_tripped.relocation_count(), 1);
        let round_trip_bss = round_tripped
            .sections()
            .map(|(_, section)| section)
            .find(|section| section.kind == SectionKind::Bss)
            .unwrap();
        assert_eq!(round_trip_bss.data, Vec::<u8>::new());
        assert_eq!(round_trip_bss.size, 8);
    }

    #[test]
    fn raising_coalesces_unknown_text_and_keeps_relocation_fields_owned() {
        let bridge = ObjectLowering::new(TestBackend);
        let target_spec =
            TargetSpec::new(Architecture::Other(7), Endianness::Little, PtrWidth::W64);
        let mut object = ObjectModule::new(BinaryFormat::Elf, target_spec);
        let text_name = object.intern(".text").unwrap();
        let text = object
            .add_section(Section {
                name: text_name,
                kind: SectionKind::Text,
                address: 0,
                align: 1,
                flags: SectionFlags::code(),
                data: vec![1, 2, 3, 4],
                size: 4,
            })
            .unwrap();
        let target_name = object.intern("external").unwrap();
        let target = object
            .add_symbol(SymbolEntry {
                name: target_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        object
            .add_relocation(Relocation {
                section: text,
                offset: 0,
                symbol: target,
                kind: RelocKind::Absolute32,
                addend: 0,
            })
            .unwrap();

        let raised = bridge.raise_from_oir(&object).unwrap();
        assert_eq!(raised.item_count(), 1);
        assert_eq!(
            raised.items().next().unwrap().1,
            &AsmItem::OpaqueBytes(vec![1, 2, 3, 4])
        );
        let (_, fixup) = raised.fixups().next().unwrap();
        assert_eq!(fixup.offset, 0);
        assert_eq!(fixup.width, 4);
        let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
        assert_eq!(lowered.sections().next().unwrap().1.data, [1, 2, 3, 4]);
        assert_eq!(
            lowered.relocations().next().unwrap().1.kind,
            RelocKind::Absolute32
        );

        let mut large = ObjectModule::new(BinaryFormat::Elf, target_spec);
        let text_name = large.intern(".text").unwrap();
        large
            .add_section(Section {
                name: text_name,
                kind: SectionKind::Text,
                address: 0,
                align: 1,
                flags: SectionFlags::code(),
                data: vec![0x41; 1 << 20],
                size: 1 << 20,
            })
            .unwrap();
        let raised = bridge.raise_from_oir(&large).unwrap();
        assert_eq!(raised.item_count(), 1);
    }

    #[test]
    fn raising_keeps_an_eight_byte_riscv_call_pair_under_one_fixup_owner() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::riscv64());
        let text_name = object.intern(".text").unwrap();
        let text = object
            .add_section(Section {
                name: text_name,
                kind: SectionKind::Text,
                address: 0,
                align: 4,
                flags: SectionFlags::code(),
                data: vec![0x97, 0, 0, 0, 0xe7, 0x80, 0, 0],
                size: 8,
            })
            .unwrap();
        let ext_name = object.intern("ext").unwrap();
        let ext = object
            .add_symbol(SymbolEntry {
                name: ext_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        let relocation = object
            .add_format_relocation(
                Relocation {
                    section: text,
                    offset: 0,
                    symbol: ext,
                    kind: RelocKind::Other(19),
                    addend: 0,
                },
                8,
                true,
            )
            .unwrap();
        object
            .set_relocation_explicit_addend(relocation, true)
            .unwrap();

        let raised = bridge.raise_from_oir(&object).unwrap();
        assert_eq!(raised.item_count(), 1);
        let (owner, item) = raised.items().next().unwrap();
        assert_eq!(
            item,
            &AsmItem::OpaqueBytes(vec![0x97, 0, 0, 0, 0xe7, 0x80, 0, 0])
        );
        let (_, fixup) = raised.fixups().next().unwrap();
        assert_eq!(fixup.item, owner);
        assert_eq!(fixup.offset, 0);
        assert_eq!(fixup.width, 8);
        assert_eq!(fixup.kind, RelocKind::Other(19));

        let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
        assert_eq!(
            lowered.sections().next().unwrap().1.data,
            [0x97, 0, 0, 0, 0xe7, 0x80, 0, 0]
        );
        let (relocation_id, relocation) = lowered.relocations().next().unwrap();
        assert_eq!(relocation.kind, RelocKind::Other(19));
        assert_eq!(lowered.relocation_width(relocation_id), Some(8));
    }

    #[test]
    fn raising_recreates_instruction_fixups_and_round_trips_relocations() {
        let bridge = ObjectLowering::new(CallBackend);
        let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let text_name = object.intern(".text").unwrap();
        let text = object
            .add_section(Section {
                name: text_name,
                kind: SectionKind::Text,
                address: 0,
                align: 1,
                flags: SectionFlags::code(),
                data: vec![0xe8, 0, 0, 0, 0],
                size: 5,
            })
            .unwrap();
        let ext_name = object.intern("ext").unwrap();
        let ext = object
            .add_symbol(SymbolEntry {
                name: ext_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        object
            .add_relocation(Relocation {
                section: text,
                offset: 1,
                symbol: ext,
                kind: RelocKind::PltRelative,
                addend: -4,
            })
            .unwrap();

        let raised = bridge.raise_from_oir(&object).unwrap();
        let (instruction_id, _) = raised
            .items()
            .find(|(_, item)| matches!(item, AsmItem::Instruction(_)))
            .unwrap();
        let (fixup_id, fixup) = raised.fixups().next().unwrap();
        assert_eq!(fixup.item, instruction_id);
        assert_eq!(fixup.offset, 1);
        assert_eq!(fixup.width, 4);
        assert_eq!(fixup.kind, RelocKind::PltRelative);
        assert_eq!(fixup.addend, -4);
        let ext_symbol = raised.fixup_symbol(fixup_id).unwrap();
        let ext_sym_name = raised.symbol(ext_symbol).name;
        assert_eq!(raised.resolve(ext_sym_name).unwrap(), "ext");
        assert_eq!(fixup.target, Expr::Symbol(ext_sym_name));

        let dump = raised.dump();
        assert!(dump.contains("symbol=0"));
        let reparsed = crate::parse_dump(&dump).unwrap();
        assert_eq!(reparsed.dump(), dump);
        let round_tripped = bridge.lower_to_oir(&reparsed, BinaryFormat::Elf).unwrap();
        let (_, relocation) = round_tripped.relocations().next().unwrap();
        assert_eq!(relocation.offset, 1);
        assert_eq!(relocation.kind, RelocKind::PltRelative);
        assert_eq!(relocation.addend, -4);
        assert_eq!(
            round_tripped
                .resolve(round_tripped.symbol(relocation.symbol).name)
                .unwrap(),
            "ext"
        );
    }

    #[test]
    fn lowering_symbolic_data_emits_placeholder_and_relocation() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let data = section(
            &mut module,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
        );
        let ext_name = module.intern("ext").unwrap();
        let ext = module
            .add_symbol(AsmSymbol {
                name: ext_name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        let item = module
            .add_item(
                data,
                AsmItem::Data(Data {
                    values: vec![DataValue::Integer {
                        value: Expr::Symbol(ext_name),
                        width: 8,
                    }],
                }),
                span(),
            )
            .unwrap();
        let fixup = module
            .add_fixup_for_symbol(
                Fixup {
                    section: data,
                    item,
                    offset: 0,
                    width: 8,
                    target: Expr::Symbol(ext_name),
                    kind: RelocKind::Absolute64,
                    addend: 5,
                },
                ext,
            )
            .unwrap();
        let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
        let (_, data) = object.sections().next().unwrap();
        assert_eq!(data.data, vec![0; 8]);
        let (relocation_id, relocation) = object.relocations().next().unwrap();
        assert_eq!(relocation.offset, 0);
        assert_eq!(relocation.kind, RelocKind::Absolute64);
        assert_eq!(relocation.addend, 5);
        assert_eq!(object.relocation_explicit_addend(relocation_id), Some(true));
        assert_eq!(
            object
                .resolve(object.symbol(relocation.symbol).name)
                .unwrap(),
            "ext"
        );

        module.set_fixup_explicit_addend(fixup, false).unwrap();
        let implicit = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
        assert_eq!(
            implicit.sections().next().unwrap().1.data,
            [5, 0, 0, 0, 0, 0, 0, 0]
        );
        let (relocation, record) = implicit.relocations().next().unwrap();
        assert_eq!(record.addend, 0);
        assert_eq!(implicit.relocation_explicit_addend(relocation), Some(false));
    }

    #[test]
    fn lowering_normalizes_an_implicit_addend_in_cached_instruction_bytes() {
        let bridge = ObjectLowering::new(CallBackend);
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let text = section(
            &mut module,
            ".text",
            SectionKind::Text,
            SectionFlags::code(),
        );
        let ext_name = module.intern("ext").unwrap();
        let ext = module
            .add_symbol(AsmSymbol {
                name: ext_name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        let mnemonic = module.intern("call").unwrap();
        let mut instruction = Instruction::new(0xe8, mnemonic);
        instruction.encoding = Some(InstructionEncoding {
            bytes: vec![0xe8, 4, 0, 0, 0],
            canonical: true,
        });
        let item = module
            .add_item(text, AsmItem::Instruction(instruction), span())
            .unwrap();
        let fixup = module
            .add_fixup_for_symbol(
                Fixup {
                    section: text,
                    item,
                    offset: 1,
                    width: 4,
                    target: Expr::Symbol(ext_name),
                    kind: RelocKind::Relative32,
                    addend: 4,
                },
                ext,
            )
            .unwrap();
        module.set_fixup_explicit_addend(fixup, false).unwrap();

        let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
        assert_eq!(
            object.sections().next().unwrap().1.data,
            vec![0xe8, 4, 0, 0, 0]
        );
        let (relocation, record) = object.relocations().next().unwrap();
        assert_eq!(record.addend, 0);
        assert_eq!(object.relocation_explicit_addend(relocation), Some(false));
    }

    #[test]
    fn lowering_preserves_materialized_implicit_data_addends() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let data = section(
            &mut module,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
        );
        let ext_name = module.intern("ext").unwrap();
        let ext = module
            .add_symbol(AsmSymbol {
                name: ext_name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        let item = module
            .add_item(
                data,
                AsmItem::Data(Data {
                    values: vec![DataValue::Integer {
                        value: Expr::Integer(4),
                        width: 4,
                    }],
                }),
                span(),
            )
            .unwrap();
        let fixup = module
            .add_fixup_for_symbol(
                Fixup {
                    section: data,
                    item,
                    offset: 0,
                    width: 4,
                    target: Expr::Symbol(ext_name),
                    kind: RelocKind::Absolute32,
                    addend: 0,
                },
                ext,
            )
            .unwrap();
        module.set_fixup_explicit_addend(fixup, false).unwrap();

        let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
        assert_eq!(object.sections().next().unwrap().1.data, [4, 0, 0, 0]);
        let (relocation, record) = object.relocations().next().unwrap();
        assert_eq!(record.addend, 0);
        assert_eq!(object.relocation_explicit_addend(relocation), Some(false));
    }

    #[test]
    fn lowering_refines_narrow_x86_64_elf_relocations_with_sidecars() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let data = section(
            &mut module,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
        );
        let ext_name = module.intern("ext").unwrap();
        let ext = module
            .add_symbol(AsmSymbol {
                name: ext_name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        let values = [
            (1_u8, RelocKind::Absolute32),
            (2, RelocKind::Absolute32),
            (1, RelocKind::Relative32),
            (2, RelocKind::Relative32),
        ];
        let item = module
            .add_item(
                data,
                AsmItem::Data(Data {
                    values: values
                        .iter()
                        .map(|(width, _)| DataValue::Integer {
                            value: Expr::Symbol(ext_name),
                            width: *width,
                        })
                        .collect(),
                }),
                span(),
            )
            .unwrap();
        let mut offset = 0_u64;
        for (width, kind) in values {
            module
                .add_fixup_for_symbol(
                    Fixup {
                        section: data,
                        item,
                        offset,
                        width,
                        target: Expr::Symbol(ext_name),
                        kind,
                        addend: 0,
                    },
                    ext,
                )
                .unwrap();
            offset += u64::from(width);
        }

        let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
        assert_eq!(object.sections().next().unwrap().1.data, [0; 6]);
        let actual: Vec<_> = object
            .relocations()
            .map(|(id, relocation)| {
                (
                    relocation.kind,
                    object.relocation_width(id),
                    object.relocation_pc_relative(id),
                )
            })
            .collect();
        assert_eq!(
            actual,
            [
                (RelocKind::Other(14), Some(1), Some(false)),
                (RelocKind::Other(12), Some(2), Some(false)),
                (RelocKind::Other(15), Some(1), Some(true)),
                (RelocKind::Other(13), Some(2), Some(true)),
            ]
        );
        assert!(bridge.lower_to_oir(&module, BinaryFormat::MachO).is_err());
    }

    #[test]
    fn narrow_elf_relocation_refinement_covers_supported_target_families() {
        let cases = [
            (TargetSpec::x86(), RelocKind::Absolute32, 2, 20, false),
            (TargetSpec::x86(), RelocKind::Relative32, 2, 21, true),
            (TargetSpec::x86(), RelocKind::Absolute32, 1, 22, false),
            (TargetSpec::x86(), RelocKind::Relative32, 1, 23, true),
            (TargetSpec::aarch64(), RelocKind::Absolute32, 2, 259, false),
            (TargetSpec::aarch64(), RelocKind::Relative32, 2, 262, true),
            (TargetSpec::arm(), RelocKind::Absolute32, 2, 5, false),
            (TargetSpec::arm(), RelocKind::Absolute32, 1, 8, false),
            (TargetSpec::powerpc(), RelocKind::Absolute32, 2, 3, false),
            (TargetSpec::powerpc64(), RelocKind::Absolute32, 2, 3, false),
            (TargetSpec::sparc(), RelocKind::Absolute32, 1, 1, false),
            (TargetSpec::sparc64(), RelocKind::Absolute32, 2, 2, false),
            (TargetSpec::sparc(), RelocKind::Relative32, 1, 4, true),
            (TargetSpec::sparc64(), RelocKind::Relative32, 2, 5, true),
            (TargetSpec::s390x(), RelocKind::Absolute32, 1, 1, false),
            (TargetSpec::s390x(), RelocKind::Absolute32, 2, 3, false),
            (TargetSpec::avr(), RelocKind::Absolute32, 1, 26, false),
            (TargetSpec::avr(), RelocKind::Absolute32, 2, 4, false),
            (TargetSpec::msp430(), RelocKind::Absolute32, 1, 3, false),
            (TargetSpec::msp430(), RelocKind::Absolute32, 2, 2, false),
            (TargetSpec::superh(), RelocKind::Absolute32, 1, 34, false),
            (TargetSpec::superh(), RelocKind::Absolute32, 2, 33, false),
            (TargetSpec::h8300(), RelocKind::Absolute32, 1, 24, false),
            (TargetSpec::h8300(), RelocKind::Absolute32, 2, 17, false),
            (TargetSpec::arc(), RelocKind::Absolute32, 1, 1, false),
            (TargetSpec::arc(), RelocKind::Absolute32, 2, 2, false),
            (TargetSpec::alpha(), RelocKind::Relative32, 2, 9, true),
            (TargetSpec::powerpc(), RelocKind::Relative32, 2, 249, true),
            (TargetSpec::powerpc64(), RelocKind::Relative32, 2, 249, true),
            (TargetSpec::m68k(), RelocKind::Absolute32, 2, 2, false),
            (TargetSpec::m68k(), RelocKind::Relative32, 2, 5, true),
            (TargetSpec::m68k(), RelocKind::Absolute32, 1, 3, false),
            (TargetSpec::m68k(), RelocKind::Relative32, 1, 6, true),
        ];
        for (target, kind, width, raw, pc_relative) in cases {
            assert_eq!(
                refine_relocation_kind(target, BinaryFormat::Elf, kind, width),
                (RelocKind::Other(raw), Some(pc_relative)),
                "{target:?} {kind:?} width {width}"
            );
        }

        assert_eq!(
            refine_relocation_kind(
                TargetSpec::aarch64(),
                BinaryFormat::Elf,
                RelocKind::Absolute32,
                1,
            ),
            (RelocKind::Absolute32, None)
        );
        assert_eq!(
            refine_relocation_kind(
                TargetSpec::arm(),
                BinaryFormat::Elf,
                RelocKind::Relative32,
                2,
            ),
            (RelocKind::Relative32, None)
        );
        for target in [TargetSpec::csky(), TargetSpec::alpha()] {
            assert_eq!(
                refine_relocation_kind(target, BinaryFormat::Elf, RelocKind::Absolute32, 2,),
                (RelocKind::Absolute32, None),
                "{target:?} must not invent a generic 16-bit absolute relocation"
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one matrix test keeps all four scalar widths and both paired-relocation targets under the same round-trip contract"
    )]
    fn riscv_and_loongarch_scalar_differences_lower_to_add_sub_pairs() {
        let bridge = ObjectLowering::new(TestBackend);
        for spec in [
            TargetSpec::riscv32(),
            TargetSpec::riscv64(),
            TargetSpec::loongarch32(),
            TargetSpec::loongarch64(),
        ] {
            for (width, kind) in [
                (1, RelocKind::Relative32),
                (2, RelocKind::Relative32),
                (4, RelocKind::Relative32),
                (8, RelocKind::Relative64),
            ] {
                let (add_raw, subtract_raw) =
                    scalar_difference_relocation_types(spec, BinaryFormat::Elf, kind, width)
                        .unwrap();
                let mut module = AsmModule::from_target_spec(spec);
                let data = section(
                    &mut module,
                    ".data",
                    SectionKind::Data,
                    SectionFlags::data(),
                );
                let external_name = module.intern("external").unwrap();
                let external = module
                    .add_symbol(AsmSymbol {
                        name: external_name,
                        section: None,
                        offset: 0,
                        size: 0,
                        kind: SymbolKind::Object,
                        binding: SymbolBinding::Global,
                        flags: SymbolFlags::undefined(),
                    })
                    .unwrap();
                let item = module
                    .add_item(
                        data,
                        AsmItem::Data(Data {
                            values: vec![
                                DataValue::Bytes(vec![7, 8, 9]),
                                DataValue::Integer {
                                    value: Expr::Symbol(external_name),
                                    width,
                                },
                            ],
                        }),
                        span(),
                    )
                    .unwrap();
                module
                    .add_fixup_for_symbol(
                        Fixup {
                            section: data,
                            item,
                            offset: 3,
                            width,
                            target: Expr::Symbol(external_name),
                            kind,
                            addend: 5,
                        },
                        external,
                    )
                    .unwrap();

                let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
                let relocations = object
                    .relocations()
                    .map(|(id, relocation)| {
                        (
                            relocation.kind,
                            relocation.offset,
                            relocation.addend,
                            object.relocation_width(id),
                            object.relocation_explicit_addend(id),
                            object.symbol(relocation.symbol).kind,
                        )
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    relocations,
                    [
                        (
                            RelocKind::Other(add_raw),
                            3,
                            5,
                            Some(width),
                            Some(true),
                            SymbolKind::Object,
                        ),
                        (
                            RelocKind::Other(subtract_raw),
                            3,
                            3,
                            Some(width),
                            Some(true),
                            SymbolKind::Section,
                        ),
                    ],
                    "{spec:?} width {width}"
                );

                let raised = bridge.raise_from_oir(&object).unwrap();
                assert_eq!(raised.fixup_count(), 2, "{spec:?} width {width}");
                let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
                let lowered_relocations = lowered
                    .relocations()
                    .map(|(id, relocation)| {
                        (
                            relocation.kind,
                            relocation.offset,
                            relocation.addend,
                            lowered.relocation_width(id),
                        )
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    lowered_relocations,
                    [
                        (RelocKind::Other(add_raw), 3, 5, Some(width)),
                        (RelocKind::Other(subtract_raw), 3, 3, Some(width)),
                    ],
                    "{spec:?} width {width}"
                );
            }
        }
    }

    #[test]
    fn default_elf_addend_convention_is_architecture_specific() {
        for spec in [
            TargetSpec::x86(),
            TargetSpec::arm(),
            TargetSpec::mips(),
            TargetSpec::bpf(),
            TargetSpec::d10v(),
            TargetSpec::m68hc11(),
        ] {
            assert_eq!(
                default_elf_explicit_addend(spec, BinaryFormat::Elf),
                Some(false),
                "{spec:?}"
            );
        }
        for spec in [
            TargetSpec::x86_64(),
            TargetSpec::powerpc(),
            TargetSpec::sparc(),
            TargetSpec::avr(),
            TargetSpec::msp430(),
            TargetSpec::arc(),
        ] {
            assert_eq!(
                default_elf_explicit_addend(spec, BinaryFormat::Elf),
                Some(true),
                "{spec:?}"
            );
        }
        assert_eq!(
            default_elf_explicit_addend(TargetSpec::arm(), BinaryFormat::MachO),
            None
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one round trip keeps all format-specific relocation sidecars together"
    )]
    fn format_specific_relocation_width_round_trips_without_guessing() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let data_name = object.intern(".data").unwrap();
        let data = object
            .add_section(Section {
                name: data_name,
                kind: SectionKind::Data,
                address: 0,
                align: 1,
                flags: SectionFlags::data(),
                data: vec![0; 2],
                size: 2,
            })
            .unwrap();
        let target_name = object.intern("target").unwrap();
        let target = object
            .add_symbol(SymbolEntry {
                name: target_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        let relocation = Relocation {
            section: data,
            offset: 0,
            symbol: target,
            kind: RelocKind::Other(12),
            addend: 0,
        };
        let relocation_id = object.add_format_relocation(relocation, 2, true).unwrap();
        object
            .set_relocation_explicit_addend(relocation_id, false)
            .unwrap();
        assert_eq!(object.relocation_width(relocation_id), Some(2));
        assert_eq!(object.relocation_pc_relative(relocation_id), Some(true));
        assert_eq!(
            object.relocation_explicit_addend(relocation_id),
            Some(false)
        );
        assert!(bridge.raise_from_oir(&object).is_err());
        object
            .set_relocation_explicit_addend(relocation_id, true)
            .unwrap();

        let raised = bridge.raise_from_oir(&object).unwrap();
        let (fixup_id, fixup) = raised.fixups().next().unwrap();
        assert_eq!(fixup.width, 2);
        assert_eq!(fixup.kind, RelocKind::Other(12));
        assert_eq!(raised.fixup_pc_relative(fixup_id), Some(true));
        assert_eq!(raised.fixup_explicit_addend(fixup_id), Some(true));
        let dump = raised.dump();
        assert!(dump.contains("pcrel=true"));
        assert!(dump.contains("explicit_addend=true"));
        let raised = crate::parse_dump(&dump).unwrap();

        let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
        let (relocation_id, relocation) = lowered.relocations().next().unwrap();
        assert_eq!(relocation.kind, RelocKind::Other(12));
        assert_eq!(lowered.relocation_width(relocation_id), Some(2));
        assert_eq!(lowered.relocation_pc_relative(relocation_id), Some(true));
        assert_eq!(
            lowered.relocation_explicit_addend(relocation_id),
            Some(true)
        );

        let mut unknown = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let data_name = unknown.intern(".data").unwrap();
        let data = unknown
            .add_section(Section {
                name: data_name,
                kind: SectionKind::Data,
                address: 0,
                align: 1,
                flags: SectionFlags::data(),
                data: vec![0; 2],
                size: 2,
            })
            .unwrap();
        let defined_name = unknown.intern("defined").unwrap();
        unknown
            .add_symbol(SymbolEntry {
                name: defined_name,
                value: 1,
                size: 1,
                section: Some(data),
                kind: SymbolKind::Object,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let target_name = unknown.intern("target").unwrap();
        let target = unknown
            .add_symbol(SymbolEntry {
                name: target_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        unknown
            .add_relocation(Relocation {
                section: data,
                offset: 0,
                symbol: target,
                kind: RelocKind::Other(12),
                addend: 0,
            })
            .unwrap();
        assert!(bridge.raise_from_oir(&unknown).is_err());
    }

    #[test]
    fn rela_provenance_is_normalized_for_implicit_only_object_formats() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut rela = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let data_name = rela.intern(".data").unwrap();
        let data = rela
            .add_section(Section {
                name: data_name,
                kind: SectionKind::Data,
                address: 0,
                align: 4,
                flags: SectionFlags::data(),
                data: vec![0; 4],
                size: 4,
            })
            .unwrap();
        let target_name = rela.intern("external").unwrap();
        let target = rela
            .add_symbol(SymbolEntry {
                name: target_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        let relocation = rela
            .add_relocation(Relocation {
                section: data,
                offset: 0,
                symbol: target,
                kind: RelocKind::Absolute32,
                addend: 7,
            })
            .unwrap();
        rela.set_relocation_explicit_addend(relocation, true)
            .unwrap();

        let raised = bridge.raise_from_oir(&rela).unwrap();
        let (fixup, _) = raised.fixups().next().unwrap();
        assert_eq!(raised.fixup_explicit_addend(fixup), Some(true));

        let elf = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
        let (relocation, record) = elf.relocations().next().unwrap();
        assert_eq!(record.addend, 7);
        assert_eq!(elf.relocation_explicit_addend(relocation), Some(true));

        for format in [BinaryFormat::MachO, BinaryFormat::Pe] {
            let converted = bridge.lower_to_oir(&raised, format).unwrap();
            assert_eq!(converted.sections().next().unwrap().1.data, [0; 4]);
            let (relocation, record) = converted.relocations().next().unwrap();
            assert_eq!(record.addend, 7, "{format:?}");
            assert_eq!(
                converted.relocation_explicit_addend(relocation),
                None,
                "{format:?}"
            );
        }
    }

    #[test]
    fn rel_fields_are_normalized_before_cross_format_lowering() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut rel = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let data_name = rel.intern(".data").unwrap();
        let data = rel
            .add_section(Section {
                name: data_name,
                kind: SectionKind::Data,
                address: 0,
                align: 4,
                flags: SectionFlags::data(),
                data: (-4_i32).to_le_bytes().to_vec(),
                size: 4,
            })
            .unwrap();
        let target_name = rel.intern("external").unwrap();
        let target = rel
            .add_symbol(SymbolEntry {
                name: target_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        let relocation = rel
            .add_relocation(Relocation {
                section: data,
                offset: 0,
                symbol: target,
                kind: RelocKind::Relative32,
                addend: 0,
            })
            .unwrap();
        rel.set_relocation_explicit_addend(relocation, false)
            .unwrap();

        let raised = bridge.raise_from_oir(&rel).unwrap();
        let (fixup, raised_relocation) = raised.fixups().next().unwrap();
        assert_eq!(raised_relocation.addend, -4);
        assert_eq!(raised.fixup_explicit_addend(fixup), Some(false));
        for format in [BinaryFormat::MachO, BinaryFormat::Pe] {
            let converted = bridge.lower_to_oir(&raised, format).unwrap();
            assert_eq!(
                converted.sections().next().unwrap().1.data,
                [0; 4],
                "{format:?}"
            );
            let (relocation, record) = converted.relocations().next().unwrap();
            assert_eq!(record.addend, 0);
            assert_eq!(
                converted.relocation_explicit_addend(relocation),
                Some(false),
                "{format:?}"
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "fixture distinguishes multiple duplicate and unnamed object symbols"
    )]
    fn relocation_round_trip_preserves_duplicate_and_unnamed_symbol_identity() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let data_name = object.intern(".data").unwrap();
        let data = object
            .add_section(Section {
                name: data_name,
                kind: SectionKind::Data,
                address: 0,
                align: 1,
                flags: SectionFlags::data(),
                data: vec![0; 8],
                size: 8,
            })
            .unwrap();
        let duplicate_name = object.intern("duplicate").unwrap();
        let first_duplicate = object
            .add_symbol(SymbolEntry {
                name: duplicate_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        let second_duplicate = object
            .add_symbol(SymbolEntry {
                name: duplicate_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::Function,
                binding: SymbolBinding::Weak,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        let empty_name = object.intern("").unwrap();
        let first_unnamed = object
            .add_symbol(SymbolEntry {
                name: empty_name,
                value: 0,
                size: 8,
                section: Some(data),
                kind: SymbolKind::Section,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let second_unnamed = object
            .add_symbol(SymbolEntry {
                name: empty_name,
                value: 4,
                size: 4,
                section: Some(data),
                kind: SymbolKind::Section,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        object
            .add_relocation(Relocation {
                section: data,
                offset: 0,
                symbol: second_duplicate,
                kind: RelocKind::Absolute32,
                addend: 0,
            })
            .unwrap();
        object
            .add_relocation(Relocation {
                section: data,
                offset: 4,
                symbol: second_unnamed,
                kind: RelocKind::Absolute32,
                addend: 0,
            })
            .unwrap();

        let raised = bridge.raise_from_oir(&object).unwrap();
        let mut raised_fixups = raised.fixups();
        let (first_fixup_id, _) = raised_fixups.next().unwrap();
        let (second_fixup_id, _) = raised_fixups.next().unwrap();
        assert_eq!(
            raised
                .fixup_symbol(first_fixup_id)
                .map(stratum_arena::Id::index),
            Some(second_duplicate.index())
        );
        assert_eq!(
            raised
                .fixup_symbol(second_fixup_id)
                .map(stratum_arena::Id::index),
            Some(second_unnamed.index())
        );

        let dump = raised.dump();
        assert!(dump.contains("symbol=1"));
        assert!(dump.contains("symbol=3"));
        let reparsed = crate::parse_dump(&dump).unwrap();
        assert_eq!(reparsed.dump(), dump);
        let round_tripped = bridge.lower_to_oir(&reparsed, BinaryFormat::Elf).unwrap();
        let mut relocations = round_tripped.relocations();
        assert_eq!(
            relocations.next().map(|(_, relocation)| relocation.symbol),
            Some(second_duplicate)
        );
        assert_eq!(
            relocations.next().map(|(_, relocation)| relocation.symbol),
            Some(second_unnamed)
        );
        assert_ne!(first_duplicate, second_duplicate);
        assert_ne!(first_unnamed, second_unnamed);
    }

    fn object_relocation_case(
        format: BinaryFormat,
        target: TargetSpec,
        bytes: Vec<u8>,
        address: u64,
        kind: RelocKind,
    ) -> (ObjectModule, Relocation) {
        let mut object = ObjectModule::new(format, target);
        let name = object.intern(".data").unwrap();
        let size = u64::try_from(bytes.len()).unwrap();
        let section = object
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address,
                align: 1,
                flags: SectionFlags::data(),
                data: bytes,
                size,
            })
            .unwrap();
        (
            object,
            Relocation {
                section,
                offset: 0,
                symbol: SymbolId::from_raw(0),
                kind,
                addend: 0,
            },
        )
    }

    #[test]
    fn implicit_relocation_helpers_cover_every_width_endian_and_arithmetic_rule() {
        for (target, bytes, width, expected) in [
            (TargetSpec::x86_64(), vec![0x80], 1, -128_i64),
            (TargetSpec::x86_64(), vec![0x34, 0x12], 2, 0x1234),
            (
                TargetSpec::x86_64(),
                vec![0x78, 0x56, 0x34, 0x12],
                4,
                0x1234_5678,
            ),
            (TargetSpec::x86_64(), (-2_i64).to_le_bytes().to_vec(), 8, -2),
            (TargetSpec::aarch64_be(), vec![0x12, 0x34], 2, 0x1234),
            (
                TargetSpec::aarch64_be(),
                vec![0x12, 0x34, 0x56, 0x78],
                4,
                0x1234_5678,
            ),
            (
                TargetSpec::aarch64_be(),
                (-2_i64).to_be_bytes().to_vec(),
                8,
                -2,
            ),
        ] {
            let (object, relocation) =
                object_relocation_case(BinaryFormat::Elf, target, bytes, 0, RelocKind::Absolute64);
            assert_eq!(
                read_implicit_field(&object, &relocation, width).unwrap(),
                expected
            );
        }

        let (short, relocation) = object_relocation_case(
            BinaryFormat::Elf,
            TargetSpec::x86_64(),
            vec![0],
            0,
            RelocKind::Absolute32,
        );
        assert!(read_implicit_field(&short, &relocation, 2).is_err());
        assert!(read_implicit_field(&short, &relocation, 3).is_err());

        let (plain, relocation) = object_relocation_case(
            BinaryFormat::Elf,
            TargetSpec::x86_64(),
            vec![0; 8],
            0,
            RelocKind::Absolute64,
        );
        assert_eq!(
            neutral_implicit_addend(&plain, &relocation, 8, 9).unwrap(),
            9
        );

        let (macho_x86, mut relocation) = object_relocation_case(
            BinaryFormat::MachO,
            TargetSpec::x86(),
            vec![0; 4],
            100,
            RelocKind::Relative32,
        );
        relocation.offset = 4;
        assert_eq!(
            neutral_implicit_addend(&macho_x86, &relocation, 4, -104).unwrap(),
            0
        );
        assert!(neutral_implicit_addend(&macho_x86, &relocation, 4, i64::MAX).is_err());

        let (bad_place, relocation) = object_relocation_case(
            BinaryFormat::MachO,
            TargetSpec::x86(),
            vec![0; 4],
            u64::MAX,
            RelocKind::Relative32,
        );
        assert!(neutral_implicit_addend(&bad_place, &relocation, 4, 0).is_err());

        for (format, target) in [
            (BinaryFormat::MachO, TargetSpec::x86_64()),
            (BinaryFormat::Pe, TargetSpec::x86_64()),
        ] {
            let (object, relocation) =
                object_relocation_case(format, target, vec![0; 4], 0, RelocKind::Relative32);
            assert_eq!(
                neutral_implicit_addend(&object, &relocation, 4, 4).unwrap(),
                0
            );
            assert!(neutral_implicit_addend(&object, &relocation, 4, i64::MIN).is_err());
            assert_eq!(
                encoded_implicit_addend(&object, &relocation, 4, 0, 0).unwrap(),
                (4, None)
            );
        }
        let (unsupported, relocation) = object_relocation_case(
            BinaryFormat::Elf,
            TargetSpec::x86_64(),
            vec![0; 4],
            0,
            RelocKind::Other(1),
        );
        assert!(neutral_implicit_addend(&unsupported, &relocation, 4, 0).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the matrix pairs every architecture-specific implicit relocation decoder and encoder"
    )]
    fn architecture_specific_implicit_relocation_edges_are_covered() {
        let signed_word = |word: u32| i64::from(i32::from_ne_bytes(word.to_ne_bytes()));
        for (target, kind, width, raw) in [
            (
                TargetSpec::arm(),
                RelocKind::Other(42),
                4,
                signed_word(0x7fff_fffc),
            ),
            (
                TargetSpec::arm(),
                RelocKind::Other(28),
                4,
                signed_word(0xfa00_0001),
            ),
            (
                TargetSpec::arm(),
                RelocKind::Other(28),
                4,
                signed_word(0xebff_fffe),
            ),
            (TargetSpec::arm(), RelocKind::Other(29), 4, 1),
            (TargetSpec::arm(), RelocKind::Other(43), 4, 0x000f_0fff),
            (TargetSpec::arm(), RelocKind::Other(44), 4, 0x000f_0fff),
            (TargetSpec::arm(), RelocKind::Other(0), 4, 0),
            (TargetSpec::mipsel(), RelocKind::Other(4), 4, 1),
            (TargetSpec::mipsel(), RelocKind::Other(5), 4, 0xffff),
            (TargetSpec::mipsel(), RelocKind::Other(37), 4, 0),
            (TargetSpec::x86(), RelocKind::Other(4), 4, -4),
            (TargetSpec::bpf(), RelocKind::Other(10), 4, 0),
            (TargetSpec::bpf(), RelocKind::Other(3), 4, -1),
            (TargetSpec::bpf(), RelocKind::Other(1), 8, 0),
            (TargetSpec::bpf(), RelocKind::Other(2), 8, 7),
        ] {
            let (object, relocation) =
                object_relocation_case(BinaryFormat::Elf, target, vec![0; 8], 0, kind);
            assert!(neutral_implicit_addend(&object, &relocation, width, raw).is_ok());
            assert!(implicit_relocation_bit_mask(&object, &relocation, width, raw).is_ok());
        }

        let (arm_branch, arm_branch_relocation) = object_relocation_case(
            BinaryFormat::Elf,
            TargetSpec::arm(),
            vec![0; 4],
            0,
            RelocKind::Other(28),
        );
        assert_eq!(
            implicit_relocation_bit_mask(&arm_branch, &arm_branch_relocation, 4, 0).unwrap(),
            Some(0x00ff_ffff)
        );

        let (arm, mut arm_relocation) = object_relocation_case(
            BinaryFormat::Elf,
            TargetSpec::arm(),
            vec![0; 4],
            0,
            RelocKind::Other(42),
        );
        assert!(encoded_implicit_addend(&arm, &arm_relocation, 4, 1, 0).is_ok());
        assert!(encoded_implicit_addend(&arm, &arm_relocation, 2, 1, 0).is_err());
        assert!(encode_arm_prel31_addend(1).is_ok());
        assert!(encode_arm_prel31_addend(i64::MAX).is_err());
        assert!(encode_arm_prel31_addend(1 << 30).is_err());

        arm_relocation.kind = RelocKind::Other(28);
        let blx = signed_word(0xfa00_0000);
        assert!(encoded_implicit_addend(&arm, &arm_relocation, 4, 10, blx).is_ok());
        assert!(encoded_implicit_addend(&arm, &arm_relocation, 4, 9, blx).is_err());
        assert!(encoded_implicit_addend(&arm, &arm_relocation, 4, (1 << 27) + 8, 0).is_err());
        arm_relocation.kind = RelocKind::Other(29);
        assert!(encoded_implicit_addend(&arm, &arm_relocation, 4, 12, 0).is_ok());
        arm_relocation.kind = RelocKind::Other(43);
        assert!(encoded_implicit_addend(&arm, &arm_relocation, 4, -1, 0).is_ok());
        assert!(encoded_implicit_addend(&arm, &arm_relocation, 4, i64::MAX, 0).is_err());
        arm_relocation.kind = RelocKind::Other(44);
        assert!(encoded_implicit_addend(&arm, &arm_relocation, 4, 0x10000, 0).is_ok());
        assert!(encoded_implicit_addend(&arm, &arm_relocation, 4, 1, 0).is_err());
        arm_relocation.kind = RelocKind::Other(0);
        assert!(encoded_implicit_addend(&arm, &arm_relocation, 4, 0, 0).is_ok());
        assert!(encoded_implicit_addend(&arm, &arm_relocation, 4, 1, 0).is_err());

        let (mips, mut mips_relocation) = object_relocation_case(
            BinaryFormat::Elf,
            TargetSpec::mipsel(),
            vec![0; 4],
            0,
            RelocKind::Other(4),
        );
        assert!(encoded_implicit_addend(&mips, &mips_relocation, 4, 4, 0).is_ok());
        assert!(encoded_implicit_addend(&mips, &mips_relocation, 4, 1, 0).is_err());
        assert!(encoded_implicit_addend(&mips, &mips_relocation, 4, 1 << 30, 0).is_err());
        mips_relocation.kind = RelocKind::Other(5);
        assert!(encoded_implicit_addend(&mips, &mips_relocation, 4, -1, 0).is_ok());
        assert!(encoded_implicit_addend(&mips, &mips_relocation, 4, i64::MAX, 0).is_err());
        mips_relocation.kind = RelocKind::Other(37);
        assert!(encoded_implicit_addend(&mips, &mips_relocation, 4, 0, 0).is_ok());
        assert!(encoded_implicit_addend(&mips, &mips_relocation, 4, 1, 0).is_err());

        let (bpf, mut bpf_relocation) = object_relocation_case(
            BinaryFormat::Elf,
            TargetSpec::bpf(),
            vec![0; 8],
            0,
            RelocKind::Other(1),
        );
        assert!(encoded_implicit_addend(&bpf, &bpf_relocation, 8, 0, 0).is_ok());
        assert!(encoded_implicit_addend(&bpf, &bpf_relocation, 4, 0, 0).is_err());
        assert!(encoded_implicit_addend(&bpf, &bpf_relocation, 8, 1, 0).is_err());
        assert!(neutral_implicit_addend(&bpf, &bpf_relocation, 4, 0).is_err());
        assert!(preserves_encoded_implicit_field(&bpf, &bpf_relocation, 4).is_err());
        assert!(preserves_encoded_implicit_field(&bpf, &bpf_relocation, 8).unwrap());
        bpf_relocation.kind = RelocKind::Other(10);
        assert!(encoded_implicit_addend(&bpf, &bpf_relocation, 4, 0, 0).is_ok());
        assert!(encoded_implicit_addend(&bpf, &bpf_relocation, 4, 1, 0).is_err());
        bpf_relocation.kind = RelocKind::Other(2);
        assert!(encoded_implicit_addend(&bpf, &bpf_relocation, 8, 3, 0).is_ok());
        assert!(encoded_implicit_addend(&bpf, &bpf_relocation, 4, 3, 0).is_err());
        assert!(neutral_implicit_addend(&bpf, &bpf_relocation, 4, 0).is_err());
        bpf_relocation.kind = RelocKind::Other(99);
        assert!(!preserves_encoded_implicit_field(&bpf, &bpf_relocation, 4).unwrap());
        assert!(encoded_implicit_addend(&bpf, &bpf_relocation, 4, 0, 0).is_err());

        let (mut plain, plain_relocation) = object_relocation_case(
            BinaryFormat::Elf,
            TargetSpec::x86_64(),
            vec![1, 0, 0, 0],
            0,
            RelocKind::Absolute32,
        );
        assert!(materialize_implicit_addend(&mut plain, &plain_relocation, 4, 2).is_err());
        assert!(write_implicit_field(&mut plain, &plain_relocation, 1, 128, None).is_err());
        let mut zero_width = plain_relocation;
        zero_width.offset = 0;
        assert!(write_implicit_field(&mut plain, &zero_width, 0, 0, None).is_err());
        let (three, three_relocation) = object_relocation_case(
            BinaryFormat::Elf,
            TargetSpec::x86_64(),
            vec![0; 3],
            0,
            RelocKind::Absolute32,
        );
        assert!(read_implicit_field(&three, &three_relocation, 3).is_err());
        assert!(require_instruction_relocation_width(2).is_err());

        let (macho, relocation) = object_relocation_case(
            BinaryFormat::MachO,
            TargetSpec::x86(),
            vec![0; 4],
            12,
            RelocKind::Relative32,
        );
        assert!(encoded_implicit_addend(&macho, &relocation, 4, 20, 0).is_ok());
        let (bad_place, relocation) = object_relocation_case(
            BinaryFormat::MachO,
            TargetSpec::x86(),
            vec![0; 4],
            u64::MAX,
            RelocKind::Relative32,
        );
        assert!(encoded_implicit_addend(&bad_place, &relocation, 4, 0, 0).is_err());
        let (macho64, relocation) = object_relocation_case(
            BinaryFormat::MachO,
            TargetSpec::x86_64(),
            vec![0; 4],
            0,
            RelocKind::Relative32,
        );
        assert!(encoded_implicit_addend(&macho64, &relocation, 4, i64::MAX, 0).is_err());
    }

    #[test]
    fn elf_rel_adapter_fields_survive_raise_and_lower() {
        let bridge = ObjectLowering::new(TestBackend);
        let cases = [
            (TargetSpec::x86(), 4, (-4_i32).to_le_bytes(), -4),
            (TargetSpec::x86(), 10, (-4_i32).to_le_bytes(), -4),
            (TargetSpec::x86(), 16, (-4_i32).to_le_bytes(), -4),
            (TargetSpec::x86(), 18, (-4_i32).to_le_bytes(), -4),
            (TargetSpec::x86(), 32, (-4_i32).to_le_bytes(), -4),
            (TargetSpec::x86(), 43, (-4_i32).to_le_bytes(), -4),
            (TargetSpec::arm(), 96, (-8_i32).to_le_bytes(), -8),
            (TargetSpec::arm(), 104, (-8_i32).to_le_bytes(), -8),
            (TargetSpec::arm(), 106, (-8_i32).to_le_bytes(), -8),
            (TargetSpec::arm(), 107, (-8_i32).to_le_bytes(), -8),
            (TargetSpec::arm(), 29, 0xeaff_ffff_u32.to_le_bytes(), 4),
            (TargetSpec::arm(), 43, 0xe300_0123_u32.to_le_bytes(), 0x123),
            (
                TargetSpec::arm(),
                44,
                0xe340_0123_u32.to_le_bytes(),
                0x0123_0000,
            ),
            (TargetSpec::arm(), 108, (-8_i32).to_le_bytes(), -8),
            (TargetSpec::x86(), 17, (-4_i32).to_le_bytes(), -4),
            (TargetSpec::mips(), 5, 0x3c01_fffe_u32.to_be_bytes(), -2),
            (TargetSpec::mips(), 6, 0x2421_1234_u32.to_be_bytes(), 0x1234),
            (TargetSpec::mips(), 7, 0x8f82_0004_u32.to_be_bytes(), 4),
            (TargetSpec::mips(), 9, 0x8c21_fffc_u32.to_be_bytes(), -4),
            (TargetSpec::mips(), 11, 0x0c00_0001_u32.to_be_bytes(), 1),
            (TargetSpec::mips(), 37, 0x0320_f809_u32.to_be_bytes(), 0),
            (TargetSpec::mips(), 39, (-12_i32).to_be_bytes(), -12),
            (TargetSpec::mips(), 42, 0x2784_fffc_u32.to_be_bytes(), -4),
            (TargetSpec::mips(), 49, 0x3c01_0123_u32.to_be_bytes(), 0x123),
            (TargetSpec::mips(), 50, 0x2421_fffc_u32.to_be_bytes(), -4),
            (TargetSpec::mips(), 46, 0x8c21_0008_u32.to_be_bytes(), 8),
            (TargetSpec::mipsel(), 6, 0x2421_fffc_u32.to_le_bytes(), -4),
        ];

        for (target, raw, encoded, expected_addend) in cases {
            let mut object = ObjectModule::new(BinaryFormat::Elf, target);
            let section_name = object.intern(".text").unwrap();
            let section = object
                .add_section(Section {
                    name: section_name,
                    kind: SectionKind::Text,
                    address: 0,
                    align: 4,
                    flags: SectionFlags::code(),
                    data: encoded.to_vec(),
                    size: 4,
                })
                .unwrap();
            let symbol_name = object.intern("external").unwrap();
            let symbol = object
                .add_symbol(SymbolEntry {
                    name: symbol_name,
                    value: 0,
                    size: 0,
                    section: None,
                    kind: SymbolKind::Object,
                    binding: SymbolBinding::Global,
                    flags: SymbolFlags::imported(),
                })
                .unwrap();
            let relocation = object
                .add_relocation_with_width(
                    Relocation {
                        section,
                        offset: 0,
                        symbol,
                        kind: RelocKind::Other(raw),
                        addend: 0,
                    },
                    4,
                )
                .unwrap();
            object
                .set_relocation_explicit_addend(relocation, false)
                .unwrap();

            let raised = bridge.raise_from_oir(&object).unwrap();
            let (fixup, raised_fixup) = raised.fixups().next().unwrap();
            assert_eq!(raised_fixup.addend, expected_addend, "relocation {raw}");
            assert_eq!(raised.fixup_explicit_addend(fixup), Some(false));

            let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
            assert_eq!(lowered.sections().next().unwrap().1.data, encoded, "{raw}");
            let (relocation, lowered_relocation) = lowered.relocations().next().unwrap();
            assert_eq!(lowered_relocation.kind, RelocKind::Other(raw));
            assert_eq!(lowered_relocation.addend, 0);
            assert_eq!(lowered.relocation_width(relocation), Some(4));
            assert_eq!(lowered.relocation_explicit_addend(relocation), Some(false));
        }
    }

    #[test]
    fn bpf_split_implicit_fields_survive_without_clearing_instruction_bytes() {
        let bridge = ObjectLowering::new(TestBackend);
        for (raw, width, bytes) in [
            (
                1,
                8,
                vec![0x18, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            ),
            (10, 4, vec![0x85, 0x10, 0, 0, 0xff, 0xff, 0xff, 0xff]),
        ] {
            let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::bpf());
            let section_name = object.intern(".text").unwrap();
            let size = u64::try_from(bytes.len()).unwrap();
            let section = object
                .add_section(Section {
                    name: section_name,
                    kind: SectionKind::Text,
                    address: 0,
                    align: 8,
                    flags: SectionFlags::code(),
                    data: bytes.clone(),
                    size,
                })
                .unwrap();
            let symbol_name = object.intern("external").unwrap();
            let symbol = object
                .add_symbol(SymbolEntry {
                    name: symbol_name,
                    value: 0,
                    size: 0,
                    section: None,
                    kind: SymbolKind::Function,
                    binding: SymbolBinding::Global,
                    flags: SymbolFlags::imported(),
                })
                .unwrap();
            let relocation = object
                .add_relocation_with_width(
                    Relocation {
                        section,
                        offset: 0,
                        symbol,
                        kind: RelocKind::Other(raw),
                        addend: 0,
                    },
                    width,
                )
                .unwrap();
            object
                .set_relocation_explicit_addend(relocation, false)
                .unwrap();

            let raised = bridge.raise_from_oir(&object).unwrap();
            let (fixup, record) = raised.fixups().next().unwrap();
            assert_eq!(record.addend, 0);
            assert_eq!(raised.fixup_explicit_addend(fixup), Some(false));
            let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
            assert_eq!(lowered.sections().next().unwrap().1.data, bytes);
            assert_eq!(
                lowered.relocations().next().unwrap().1.kind,
                RelocKind::Other(raw)
            );
        }
    }

    #[test]
    fn clearing_raised_fields_covers_every_item_representation() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let data = section(
            &mut module,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
        );
        let mnemonic = module.intern("cached").unwrap();
        let mut instruction = Instruction::new(0, mnemonic);
        instruction.encoding = Some(InstructionEncoding {
            bytes: vec![1, 2],
            canonical: false,
        });
        let instruction = module
            .add_item(data, AsmItem::Instruction(instruction), span())
            .unwrap();
        let bytes = module
            .add_item(data, AsmItem::Data(Data::bytes(vec![1, 2])), span())
            .unwrap();
        let opaque = module
            .add_item(data, AsmItem::OpaqueBytes(vec![1, 2]), span())
            .unwrap();
        let integer = module
            .add_item(
                data,
                AsmItem::Data(Data {
                    values: vec![DataValue::Integer {
                        value: Expr::Integer(1),
                        width: 1,
                    }],
                }),
                span(),
            )
            .unwrap();
        let directive_name = module.intern("ignored").unwrap();
        let directive = module
            .add_item(
                data,
                AsmItem::Directive(Directive {
                    name: directive_name,
                    args: Vec::new(),
                }),
                span(),
            )
            .unwrap();

        for item in [instruction, bytes, opaque] {
            clear_raised_relocation_field(&mut module, item, 0, 1, Endianness::Little, None)
                .unwrap();
        }
        assert!(
            clear_raised_relocation_field(&mut module, integer, 0, 1, Endianness::Little, None,)
                .is_err()
        );
        assert!(
            clear_raised_relocation_field(&mut module, directive, 0, 1, Endianness::Little, None,)
                .is_err()
        );
        assert!(
            clear_raised_relocation_field(&mut module, opaque, 2, 1, Endianness::Little, None,)
                .is_err()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one adversarial matrix covers independent raise-input projection invariants"
    )]
    fn raising_rejects_every_unrepresentable_object_projection() {
        let bridge = ObjectLowering::new(TestBackend);

        let mut dangling_segment = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let segment_name = dangling_segment.intern("PT_LOAD").unwrap();
        dangling_segment.add_segment(Segment {
            name: segment_name,
            address: 0,
            vm_size: 0,
            flags: SectionFlags::read_only(),
            sections: vec![SectionId::from_raw(99)],
        });
        assert!(validate_raise_input(&dangling_segment).is_err());

        let mut derived = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        derived.set_kind(ObjectKind::Shared);
        let name = derived.intern(".text").unwrap();
        let text = derived
            .add_section(Section {
                name,
                kind: SectionKind::Text,
                address: 0x1000,
                align: 16,
                flags: SectionFlags::code(),
                data: vec![0x90],
                size: 1,
            })
            .unwrap();
        let segment_name = derived.intern("PT_LOAD").unwrap();
        derived.add_segment(Segment {
            name: segment_name,
            address: 0x1000,
            vm_size: 1,
            flags: SectionFlags::code(),
            sections: vec![text],
        });
        assert!(validate_raise_input(&derived).is_ok());

        let mut initialized_bss = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let name = initialized_bss.intern(".bss").unwrap();
        initialized_bss
            .add_section(Section {
                name,
                kind: SectionKind::Bss,
                address: 0,
                align: 1,
                flags: SectionFlags::data(),
                data: vec![1],
                size: 1,
            })
            .unwrap();
        assert!(validate_raise_input(&initialized_bss).is_err());

        let mut mismatched = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let name = mismatched.intern(".data").unwrap();
        mismatched
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address: 0,
                align: 1,
                flags: SectionFlags::data(),
                data: vec![0],
                size: 2,
            })
            .unwrap();
        assert!(validate_raise_input(&mismatched).is_err());

        let mut bss_relocation = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let bss_name = bss_relocation.intern(".bss").unwrap();
        let bss = bss_relocation
            .add_section(Section {
                name: bss_name,
                kind: SectionKind::Bss,
                address: 0,
                align: 1,
                flags: SectionFlags::data(),
                data: Vec::new(),
                size: 4,
            })
            .unwrap();
        let target_name = bss_relocation.intern("external").unwrap();
        let target = bss_relocation
            .add_symbol(SymbolEntry {
                name: target_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        bss_relocation
            .add_relocation(Relocation {
                section: bss,
                offset: 0,
                symbol: target,
                kind: RelocKind::Other(1),
                addend: 0,
            })
            .unwrap();
        assert!(validate_raise_input(&bss_relocation).is_err());

        let mut oversized_relocation = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let data_name = oversized_relocation.intern(".data").unwrap();
        let data = oversized_relocation
            .add_section(Section {
                name: data_name,
                kind: SectionKind::Data,
                address: 0,
                align: 1,
                flags: SectionFlags::data(),
                data: vec![0; 4],
                size: 4,
            })
            .unwrap();
        let target_name = oversized_relocation.intern("external").unwrap();
        let target = oversized_relocation
            .add_symbol(SymbolEntry {
                name: target_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        oversized_relocation
            .add_relocation(Relocation {
                section: data,
                offset: 0,
                symbol: target,
                kind: RelocKind::Absolute32,
                addend: 0,
            })
            .unwrap();
        oversized_relocation.section_mut(data).data.truncate(1);
        oversized_relocation.section_mut(data).size = 1;
        assert!(bridge.raise_from_oir(&oversized_relocation).is_err());
    }

    #[test]
    fn raising_preserves_symbol_sizes_and_offsets_beyond_section_storage() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        object.set_kind(ObjectKind::Relocatable);

        let text_name = object.intern(".text").unwrap();
        let text = object
            .add_section(Section {
                name: text_name,
                kind: SectionKind::Text,
                address: 0,
                align: 1,
                flags: SectionFlags::code(),
                data: vec![0xcc],
                size: 1,
            })
            .unwrap();
        let empty_name = object.intern(".empty").unwrap();
        let empty = object
            .add_section(Section {
                name: empty_name,
                kind: SectionKind::Other,
                address: 0,
                align: 1,
                flags: SectionFlags {
                    read: false,
                    write: false,
                    execute: false,
                    tls: false,
                },
                data: Vec::new(),
                size: 0,
            })
            .unwrap();

        let function_name = object.intern("foo").unwrap();
        object
            .add_symbol(SymbolEntry {
                name: function_name,
                value: 0,
                size: 100,
                section: Some(text),
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let alias_name = object.intern("empty_alias").unwrap();
        object
            .add_symbol(SymbolEntry {
                name: alias_name,
                value: 100,
                size: 0,
                section: Some(empty),
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();

        let raised = bridge.raise_from_oir(&object).unwrap();
        let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
        let function = lowered
            .symbols()
            .find_map(|(_, symbol)| {
                (lowered.resolve(symbol.name).unwrap() == "foo").then_some(symbol)
            })
            .unwrap();
        assert_eq!((function.value, function.size), (0, 100));
        let alias = lowered
            .symbols()
            .find_map(|(_, symbol)| {
                (lowered.resolve(symbol.name).unwrap() == "empty_alias").then_some(symbol)
            })
            .unwrap();
        assert_eq!((alias.value, alias.size), (100, 0));
    }

    #[test]
    fn raising_flushes_opaque_runs_at_labels_instructions_and_relocations() {
        fn text_object(bytes: Vec<u8>) -> (ObjectModule, SectionId) {
            let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
            let name = object.intern(".text").unwrap();
            let size = u64::try_from(bytes.len()).unwrap();
            let section = object
                .add_section(Section {
                    name,
                    kind: SectionKind::Text,
                    address: 0,
                    align: 1,
                    flags: SectionFlags::code(),
                    data: bytes,
                    size,
                })
                .unwrap();
            (object, section)
        }

        let bridge = ObjectLowering::new(TestBackend);
        let (mut labeled, text) = text_object(vec![0xaa, 0xbb]);
        let name = labeled.intern("middle").unwrap();
        labeled
            .add_symbol(SymbolEntry {
                name,
                value: 1,
                size: 0,
                section: Some(text),
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let raised = bridge.raise_from_oir(&labeled).unwrap();
        assert_eq!(raised.item_count(), 3);

        let (decoded_after_opaque, _) = text_object(vec![0xaa, 0xcc]);
        let raised = bridge.raise_from_oir(&decoded_after_opaque).unwrap();
        assert!(
            raised
                .items()
                .any(|(_, item)| matches!(item, AsmItem::Instruction(_)))
        );

        let (mut relocated, text) = text_object(vec![0xaa, 0, 0, 0, 0]);
        let name = relocated.intern("external").unwrap();
        let target = relocated
            .add_symbol(SymbolEntry {
                name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        relocated
            .add_relocation(Relocation {
                section: text,
                offset: 1,
                symbol: target,
                kind: RelocKind::Relative32,
                addend: 0,
            })
            .unwrap();
        let raised = bridge.raise_from_oir(&relocated).unwrap();
        assert_eq!(raised.item_count(), 2);

        let ranges = RelocationRangeIndex::new(vec![
            RelocationRange { start: 0, end: 2 },
            RelocationRange { start: 1, end: 4 },
        ])
        .unwrap();
        assert_eq!(ranges.run_end(0), Some(4));
        assert_eq!(ranges.run_end(4), None);
        assert!(ranges.contains_interior(1));
        assert!(ranges.contains_interior(2));
        assert!(!ranges.contains_interior(0));
        assert!(!ranges.contains_interior(4));
        assert!(!ranges.splits_range(0, 4).unwrap());
        assert!(ranges.splits_range(0, 2).unwrap());
        assert!(ranges.splits_range(2, 2).unwrap());
    }

    #[test]
    fn arm_mapping_symbols_keep_data_ranges_opaque_until_code_resumes() {
        fn mapped_object(
            target: TargetSpec,
            data_mapping: &str,
            code_mapping: &str,
        ) -> ObjectModule {
            let mut object = ObjectModule::new(BinaryFormat::Elf, target);
            object.set_kind(ObjectKind::Relocatable);
            let text_name = object.intern(".text").unwrap();
            let text = object
                .add_section(Section {
                    name: text_name,
                    kind: SectionKind::Text,
                    address: 0,
                    align: 1,
                    flags: SectionFlags::code(),
                    data: vec![0xcc, 0xcc],
                    size: 2,
                })
                .unwrap();
            for (name, value) in [(data_mapping, 0), (code_mapping, 1)] {
                let name = object.intern(name).unwrap();
                object
                    .add_symbol(SymbolEntry {
                        name,
                        value,
                        size: 0,
                        section: Some(text),
                        kind: SymbolKind::None,
                        binding: SymbolBinding::Local,
                        flags: SymbolFlags::none(),
                    })
                    .unwrap();
            }
            object
        }

        let bridge = ObjectLowering::new(TestBackend);
        for object in [
            mapped_object(TargetSpec::arm(), "$d.0", "$a.1"),
            mapped_object(TargetSpec::aarch64(), "$d", "$x"),
        ] {
            let raised = bridge.raise_from_oir(&object).unwrap();
            assert!(
                raised
                    .items()
                    .any(|(_, item)| item == &AsmItem::OpaqueBytes(vec![0xcc]))
            );
            assert_eq!(
                raised
                    .items()
                    .filter(|(_, item)| matches!(item, AsmItem::Instruction(_)))
                    .count(),
                1
            );
        }
    }

    #[test]
    fn raising_preserves_relocation_order_duplicate_targets_and_unnamed_symbol_identity() {
        let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let data_name = object.intern(".data").unwrap();
        let data = object
            .add_section(Section {
                name: data_name,
                kind: SectionKind::Data,
                address: 0,
                align: 4,
                flags: SectionFlags::data(),
                data: vec![0; 12],
                size: 12,
            })
            .unwrap();
        let empty_name = object.intern("").unwrap();
        object
            .add_symbol(SymbolEntry {
                name: empty_name,
                value: 4,
                size: 0,
                section: Some(data),
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let duplicate_name = object.intern("duplicate_target").unwrap();
        let first = object
            .add_symbol(SymbolEntry {
                name: duplicate_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        let second = object
            .add_symbol(SymbolEntry {
                name: duplicate_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        for (offset, symbol, addend) in [(8, second, 2), (0, first, 1), (4, second, 3)] {
            object
                .add_relocation(Relocation {
                    section: data,
                    offset,
                    symbol,
                    kind: RelocKind::Absolute32,
                    addend,
                })
                .unwrap();
        }

        let raised = ObjectLowering::new(TestBackend)
            .raise_from_oir(&object)
            .unwrap();
        let duplicate_symbols = raised
            .symbols()
            .filter_map(|(id, symbol)| {
                (raised.resolve(symbol.name).unwrap() == "duplicate_target").then_some(id)
            })
            .collect::<Vec<_>>();
        assert_eq!(duplicate_symbols.len(), 2);
        let first_duplicate = *duplicate_symbols.first().unwrap();
        let second_duplicate = *duplicate_symbols.last().unwrap();
        let unnamed = raised
            .symbols()
            .find(|(_, symbol)| raised.resolve(symbol.name).unwrap().is_empty())
            .unwrap();
        assert_eq!((unnamed.1.section.is_some(), unnamed.1.offset), (true, 4));
        for (_, item) in raised.items() {
            assert!(matches!(item, AsmItem::Data(_)));
        }
        assert_eq!(
            raised
                .fixups()
                .map(|(id, fixup)| {
                    (fixup.offset, raised.fixup_symbol(id).unwrap(), fixup.addend)
                })
                .collect::<Vec<_>>(),
            [
                (8, second_duplicate, 2),
                (0, first_duplicate, 1),
                (4, second_duplicate, 3),
            ]
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the scale regression constructs both many-section and dense-relocation inputs"
    )]
    fn dense_round_trips_use_section_relocation_and_fixup_indexes() {
        const ENTRY_COUNT: usize = 4_096;
        let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let shared_label = object.intern("shared_label").unwrap();
        let mut section_types = Vec::new();
        for index in 0..ENTRY_COUNT {
            let name = object.intern(&format!(".many_{index}")).unwrap();
            let section = object
                .add_section(Section {
                    name,
                    kind: SectionKind::Data,
                    address: 0,
                    align: 1,
                    flags: SectionFlags::data(),
                    data: vec![u8::try_from(index & 0xff).unwrap()],
                    size: 1,
                })
                .unwrap();
            section_types.push(ElfSectionTypeFact {
                section,
                section_type: ELF_SHT_NOTE,
            });
            object
                .add_symbol(SymbolEntry {
                    name: shared_label,
                    value: 0,
                    size: 0,
                    section: Some(section),
                    kind: SymbolKind::None,
                    binding: SymbolBinding::Local,
                    flags: SymbolFlags::none(),
                })
                .unwrap();
        }
        object.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types,
            ..ElfFacts::default()
        }));

        let dense_name = object.intern(".dense").unwrap();
        let dense_len = ENTRY_COUNT.checked_mul(4).unwrap();
        let dense = object
            .add_section(Section {
                name: dense_name,
                kind: SectionKind::Data,
                address: 0,
                align: 4,
                flags: SectionFlags::data(),
                data: vec![0; dense_len],
                size: u64::try_from(dense_len).unwrap(),
            })
            .unwrap();
        let target_name = object.intern("dense_external").unwrap();
        let target = object
            .add_symbol(SymbolEntry {
                name: target_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        for index in 0..ENTRY_COUNT {
            let offset = u64::try_from(index.checked_mul(4).unwrap()).unwrap();
            let label_name = object.intern(&format!(".Ldense_{index}")).unwrap();
            object
                .add_symbol(SymbolEntry {
                    name: label_name,
                    value: offset,
                    size: 0,
                    section: Some(dense),
                    kind: SymbolKind::None,
                    binding: SymbolBinding::Local,
                    flags: SymbolFlags::none(),
                })
                .unwrap();
            object
                .add_relocation(Relocation {
                    section: dense,
                    offset,
                    symbol: target,
                    kind: RelocKind::Absolute32,
                    addend: i64::try_from(index).unwrap(),
                })
                .unwrap();
        }

        let bridge = ObjectLowering::new(TestBackend);
        let raised = bridge.raise_from_oir(&object).unwrap();
        assert_eq!(raised.section_count(), ENTRY_COUNT + 1);
        assert_eq!(raised.symbol_count(), ENTRY_COUNT * 2 + 1);
        assert_eq!(raised.fixup_count(), ENTRY_COUNT);
        let dense_section = raised
            .sections()
            .find_map(|(id, section)| {
                (raised.resolve(section.name).unwrap() == ".dense").then_some(id)
            })
            .unwrap();
        assert_eq!(
            raised
                .fixups()
                .filter(|(_, fixup)| fixup.section == dense_section)
                .count(),
            ENTRY_COUNT
        );
        let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
        assert_eq!(lowered.section_count(), ENTRY_COUNT + 1);
        assert_eq!(lowered.relocation_count(), ENTRY_COUNT);
    }

    #[test]
    fn section_relative_fixups_create_and_reuse_synthetic_section_symbols() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let asm_section = section(
            &mut module,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
        );
        let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        object.set_kind(ObjectKind::Relocatable);
        let name = object.intern(".data").unwrap();
        let object_section = object
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address: 0,
                align: 1,
                flags: SectionFlags::data(),
                data: vec![0; 8],
                size: 8,
            })
            .unwrap();
        let mut section_map = IdMap::<AsmSection, SectionId>::new(module.section_count());
        section_map.insert(asm_section, object_section);
        let symbol_map = IdMap::<AsmSymbol, SymbolId>::new(0);
        let mut section_symbols = IdMap::<AsmSection, SymbolId>::new(module.section_count());
        let expression = Expr::SectionOffset {
            section: asm_section,
            offset: 7,
        };
        let missing_fixup = crate::FixupId::from_raw(0);
        let first = lower_fixup_symbol(
            &module,
            missing_fixup,
            &symbol_map,
            &section_map,
            &mut section_symbols,
            &mut object,
            &expression,
        )
        .unwrap();
        let second = lower_fixup_symbol(
            &module,
            missing_fixup,
            &symbol_map,
            &section_map,
            &mut section_symbols,
            &mut object,
            &expression,
        )
        .unwrap();
        assert_eq!(first, second);
        assert_eq!(object.symbol_count(), 1);
        assert!(
            lower_fixup_symbol(
                &module,
                missing_fixup,
                &symbol_map,
                &section_map,
                &mut section_symbols,
                &mut object,
                &Expr::SectionOffset {
                    section: asm_section,
                    offset: u64::MAX,
                },
            )
            .is_err()
        );

        let mut fixed = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let fixed_name = fixed.intern(".data").unwrap();
        let fixed_section = fixed
            .add_section(Section {
                name: fixed_name,
                kind: SectionKind::Data,
                address: 0x1000,
                align: 1,
                flags: SectionFlags::data(),
                data: Vec::new(),
                size: 0,
            })
            .unwrap();
        let mut fixed_map = IdMap::<AsmSection, SectionId>::new(module.section_count());
        fixed_map.insert(asm_section, fixed_section);
        let mut fixed_symbols = IdMap::<AsmSection, SymbolId>::new(module.section_count());
        let (fixed_symbol, _) = lower_fixup_symbol(
            &module,
            missing_fixup,
            &symbol_map,
            &fixed_map,
            &mut fixed_symbols,
            &mut fixed,
            &expression,
        )
        .unwrap();
        assert_eq!(fixed.symbol(fixed_symbol).value, 0x1000);
    }

    #[test]
    fn lowering_propagates_encoder_budget_and_implicit_owner_errors() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut bad_instruction = AsmModule::from_target_spec(TargetSpec::x86_64());
        let text = section(
            &mut bad_instruction,
            ".text",
            SectionKind::Text,
            SectionFlags::code(),
        );
        let mnemonic = bad_instruction.intern("bad").unwrap();
        bad_instruction
            .add_item(
                text,
                AsmItem::Instruction(Instruction::new(0, mnemonic)),
                span(),
            )
            .unwrap();
        assert!(
            bridge
                .lower_to_oir(&bad_instruction, BinaryFormat::Elf)
                .is_err()
        );

        let mut implicit_opaque = AsmModule::from_target_spec(TargetSpec::x86_64());
        let data = section(
            &mut implicit_opaque,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
        );
        let item = implicit_opaque
            .add_item(data, AsmItem::OpaqueBytes(vec![0]), span())
            .unwrap();
        let name = implicit_opaque.intern("external").unwrap();
        let target = implicit_opaque
            .add_symbol(AsmSymbol {
                name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        let fixup = implicit_opaque
            .add_fixup_for_symbol(
                Fixup {
                    section: data,
                    item,
                    offset: 0,
                    width: 1,
                    target: Expr::Symbol(name),
                    kind: RelocKind::Other(1),
                    addend: 1,
                },
                target,
            )
            .unwrap();
        implicit_opaque
            .set_fixup_explicit_addend(fixup, false)
            .unwrap();
        assert!(
            bridge
                .lower_to_oir(&implicit_opaque, BinaryFormat::Elf)
                .is_err()
        );

        let mut remaining = 0;
        let mut out = Vec::new();
        assert!(
            emit_data(
                &implicit_opaque,
                item,
                &Data {
                    values: vec![DataValue::Integer {
                        value: Expr::Integer(0),
                        width: 1,
                    }],
                },
                TargetSpec::x86_64(),
                &mut out,
                &mut remaining,
            )
            .is_err()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the symmetry table intentionally enumerates every projected ELF section type"
    )]
    fn elf_section_type_projection_tables_are_symmetric() {
        use crate::ElfSectionType as T;

        for (section_type, raw) in [
            (T::StrTab, Some(ELF_SHT_STRTAB)),
            (T::Hash, Some(ELF_SHT_HASH)),
            (T::Dynamic, Some(ELF_SHT_DYNAMIC)),
            (T::Note, Some(ELF_SHT_NOTE)),
            (T::DynSym, Some(ELF_SHT_DYNSYM)),
            (T::GnuHash, Some(ELF_SHT_GNU_HASH)),
            (T::InitArray, Some(ELF_SHT_INIT_ARRAY)),
            (T::FiniArray, Some(ELF_SHT_FINI_ARRAY)),
            (T::PreInitArray, Some(ELF_SHT_PREINIT_ARRAY)),
            (T::GnuAttributes, Some(ELF_SHT_GNU_ATTRIBUTES)),
            (T::ProcessorAttributes, Some(ELF_SHT_PROCESSOR_ATTRIBUTES)),
            (T::MipsRegInfo, Some(ELF_SHT_MIPS_REGINFO)),
            (T::MipsAbiFlags, Some(ELF_SHT_MIPS_ABIFLAGS)),
            (T::MipsOptions, Some(ELF_SHT_MIPS_OPTIONS)),
            (T::MipsDwarf, Some(ELF_SHT_MIPS_DWARF)),
            (T::LlvmAddrsig, Some(ELF_SHT_LLVM_ADDRSIG)),
            (T::X8664Unwind, Some(ELF_SHT_IA64_UNWIND)),
            (T::ArmExidx, Some(ELF_SHT_IA64_UNWIND)),
            (T::Ia64Unwind, Some(ELF_SHT_IA64_UNWIND)),
            (T::PaRiscUnwind, Some(ELF_SHT_IA64_UNWIND)),
            (T::ProgBits, None),
            (T::NoBits, None),
        ] {
            assert_eq!(lowered_elf_section_type(Some(section_type)), raw);
        }
        assert_eq!(lowered_elf_section_type(None), None);
        for section_type in [
            T::InitArray,
            T::FiniArray,
            T::PreInitArray,
            T::MipsRegInfo,
            T::MipsAbiFlags,
            T::MipsOptions,
            T::ArmExidx,
            T::Ia64Unwind,
            T::PaRiscUnwind,
            T::Hash,
            T::Dynamic,
            T::DynSym,
        ] {
            assert!(elf_section_type_allows_entry_size(Some(section_type)));
        }
        assert!(!elf_section_type_allows_entry_size(None));

        let generic = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        for (raw, section_type) in [
            (ELF_SHT_STRTAB, T::StrTab),
            (ELF_SHT_HASH, T::Hash),
            (ELF_SHT_DYNAMIC, T::Dynamic),
            (ELF_SHT_NOTE, T::Note),
            (ELF_SHT_DYNSYM, T::DynSym),
            (ELF_SHT_GNU_HASH, T::GnuHash),
            (ELF_SHT_INIT_ARRAY, T::InitArray),
            (ELF_SHT_FINI_ARRAY, T::FiniArray),
            (ELF_SHT_PREINIT_ARRAY, T::PreInitArray),
            (ELF_SHT_GNU_ATTRIBUTES, T::GnuAttributes),
            (ELF_SHT_PROCESSOR_ATTRIBUTES, T::ProcessorAttributes),
            (ELF_SHT_LLVM_ADDRSIG, T::LlvmAddrsig),
        ] {
            assert_eq!(
                raised_elf_section_type(&generic, Some(raw)),
                Some(section_type)
            );
        }
        assert_eq!(raised_elf_section_type(&generic, None), None);
        assert_eq!(raised_elf_section_type(&generic, Some(u32::MAX)), None);
        for raw in [
            ELF_SHT_MIPS_REGINFO,
            ELF_SHT_MIPS_OPTIONS,
            ELF_SHT_MIPS_ABIFLAGS,
            ELF_SHT_MIPS_DWARF,
        ] {
            assert_eq!(raised_elf_section_type(&generic, Some(raw)), None);
        }
        let unsupported_unwind = ObjectModule::new(BinaryFormat::Elf, TargetSpec::mipsel());
        assert_eq!(
            raised_elf_section_type(&unsupported_unwind, Some(ELF_SHT_IA64_UNWIND)),
            None
        );
        assert!(is_mips_arch(Architecture::Mips));
        assert!(!is_mips_arch(Architecture::X86_64));
        assert!(is_parisc_arch(Architecture::PaRisc64));
        assert!(!is_parisc_arch(Architecture::Mips));
        assert!(is_processor_unwind_arch(Architecture::Arm));
        assert!(!is_processor_unwind_arch(Architecture::Mips));

        for (spec, raw, section_type) in [
            (TargetSpec::mipsel(), ELF_SHT_MIPS_REGINFO, T::MipsRegInfo),
            (TargetSpec::mipsel(), ELF_SHT_MIPS_OPTIONS, T::MipsOptions),
            (TargetSpec::mipsel(), ELF_SHT_MIPS_ABIFLAGS, T::MipsAbiFlags),
            (TargetSpec::mipsel(), ELF_SHT_MIPS_DWARF, T::MipsDwarf),
            (TargetSpec::x86_64(), ELF_SHT_IA64_UNWIND, T::X8664Unwind),
            (TargetSpec::arm(), ELF_SHT_IA64_UNWIND, T::ArmExidx),
            (TargetSpec::ia64(), ELF_SHT_IA64_UNWIND, T::Ia64Unwind),
            (TargetSpec::parisc(), ELF_SHT_IA64_UNWIND, T::PaRiscUnwind),
        ] {
            let object = ObjectModule::new(BinaryFormat::Elf, spec);
            assert_eq!(
                raised_elf_section_type(&object, Some(raw)),
                Some(section_type)
            );
        }
    }

    #[test]
    fn segment_arm_mapping_and_capacity_helpers_cover_valid_edges() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let data = section(
            &mut module,
            ".segment-data",
            SectionKind::Data,
            SectionFlags::data(),
        );
        module
            .add_item(data, AsmItem::Data(Data::bytes(vec![1])), span())
            .unwrap();
        let segment_name = module.intern("LOAD").unwrap();
        module.add_segment(crate::AsmSegment {
            name: segment_name,
            address: 0x1000,
            vm_size: 0x20,
            flags: SectionFlags::data(),
            sections: vec![data],
        });
        let lowered = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
        assert_eq!(lowered.segments().len(), 1);
        let raised = bridge.raise_from_oir(&lowered).unwrap();
        assert_eq!(raised.segments().len(), 1);
        assert_eq!(
            raised
                .resolve(raised.segments().first().unwrap().name)
                .unwrap(),
            "LOAD"
        );

        let mut arm = AsmModule::from_target_spec(TargetSpec::arm());
        let mut labels = Vec::new();
        for name in ["ordinary", "$t", "$a.mapping"] {
            let name = arm.intern(name).unwrap();
            let symbol = arm
                .add_symbol(AsmSymbol {
                    name,
                    section: None,
                    offset: 0,
                    size: 0,
                    kind: SymbolKind::None,
                    binding: SymbolBinding::Local,
                    flags: SymbolFlags::none(),
                })
                .unwrap();
            labels.push((0, symbol));
        }
        let mut mapping_mode = MappingMode::Code;
        apply_mapping_mode(&mut arm, &labels, 0, &mut mapping_mode).unwrap();
        assert_eq!(arm.resolve(arm.target().mode.unwrap()).unwrap(), "arm");
        assert!(fallible_vec::<u8>(1, "capacity").is_ok());
        assert!(fallible_vec::<u8>(usize::MAX, "capacity").is_err());

        let index = RelocationRangeIndex::new(vec![
            RelocationRange { start: 0, end: 2 },
            RelocationRange { start: 2, end: 4 },
        ])
        .unwrap();
        assert_eq!(index.run_end(0), Some(2));
    }

    #[test]
    fn riscv_and_csky_mapping_symbols_keep_instruction_shaped_data_opaque() {
        let bridge = ObjectLowering::new(TestBackend);
        for (spec, code_mapping) in [
            (TargetSpec::riscv32(), "$xrv32i2p1"),
            (TargetSpec::riscv64(), "$xrv64i2p1_m2p0"),
            (TargetSpec::csky(), "$t"),
        ] {
            let mut object = ObjectModule::new(BinaryFormat::Elf, spec);
            let text_name = object.intern(".text").unwrap();
            let text = object
                .add_section(Section {
                    name: text_name,
                    kind: SectionKind::Text,
                    address: 0,
                    align: 1,
                    flags: SectionFlags::code(),
                    data: vec![0xcc, 0xcc],
                    size: 2,
                })
                .unwrap();
            for (name, value) in [("$d", 0), (code_mapping, 1)] {
                let name = object.intern(name).unwrap();
                object
                    .add_symbol(SymbolEntry {
                        name,
                        value,
                        size: 0,
                        section: Some(text),
                        kind: SymbolKind::None,
                        binding: SymbolBinding::Local,
                        flags: SymbolFlags::none(),
                    })
                    .unwrap();
            }

            let raised = bridge.raise_from_oir(&object).unwrap();
            let classified = raised
                .items()
                .filter_map(|(_, item)| match item {
                    AsmItem::OpaqueBytes(bytes) => {
                        assert_eq!(bytes, &[0xcc]);
                        Some("data")
                    }
                    AsmItem::Instruction(instruction) => {
                        assert_eq!(instruction.opcode, 0xcc);
                        Some("code")
                    }
                    _ => None,
                })
                .collect::<Vec<_>>();
            assert_eq!(classified, ["data", "code"], "{spec:?}");
        }
    }

    #[test]
    fn arm_code_alignment_uses_mapping_symbols_not_instruction_width() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut module = AsmModule::from_target_spec(TargetSpec::arm());
        let text_name = module.intern(".text").unwrap();
        let text = module
            .add_section(AsmSection::new(
                text_name,
                SectionKind::Text,
                8,
                SectionFlags::code(),
            ))
            .unwrap();
        let mapping_name = module.intern("$t").unwrap();
        let mapping = module
            .add_symbol(AsmSymbol {
                name: mapping_name,
                section: Some(text),
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        module
            .add_item(text, AsmItem::Label(mapping), span())
            .unwrap();
        let mnemonic = module.intern("cached-thumb32").unwrap();
        let mut instruction = Instruction::new(0, mnemonic);
        instruction.encoding = Some(InstructionEncoding {
            bytes: vec![0x00, 0xf0, 0x00, 0xf8],
            canonical: true,
        });
        module
            .add_item(text, AsmItem::Instruction(instruction), span())
            .unwrap();
        module
            .add_item(
                text,
                AsmItem::Align(Align {
                    bytes: 8,
                    fill: None,
                }),
                span(),
            )
            .unwrap();

        let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
        assert_eq!(
            object.section(SectionId::from_raw(0)).data,
            [0x00, 0xf0, 0x00, 0xf8, 0x00, 0xbf, 0x00, 0xbf]
        );

        let mut missing_mapping = AsmModule::from_target_spec(TargetSpec::arm());
        let text_name = missing_mapping.intern(".text").unwrap();
        let text = missing_mapping
            .add_section(AsmSection::new(
                text_name,
                SectionKind::Text,
                8,
                SectionFlags::code(),
            ))
            .unwrap();
        missing_mapping
            .add_item(text, AsmItem::Data(Data::bytes(vec![0; 4])), span())
            .unwrap();
        missing_mapping
            .add_item(
                text,
                AsmItem::Align(Align {
                    bytes: 8,
                    fill: None,
                }),
                span(),
            )
            .unwrap();
        assert!(
            bridge
                .lower_to_oir(&missing_mapping, BinaryFormat::Elf)
                .is_err()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the test pairs ARM symbol normalization, TLS inference, and both budgeted item forms"
    )]
    fn arm_symbol_tls_and_materialization_edges_are_preserved() {
        let mut module = AsmModule::from_target_spec(TargetSpec::arm());
        let text = section(
            &mut module,
            ".text",
            SectionKind::Text,
            SectionFlags::code(),
        );
        let function_name = module.intern("thumb_function").unwrap();
        let function = module
            .add_symbol(AsmSymbol {
                name: function_name,
                section: Some(text),
                offset: 1,
                size: 0,
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::arm());
        object.set_kind(ObjectKind::Relocatable);
        let object_name = object.intern(".text").unwrap();
        let object_text = object
            .add_section(Section {
                name: object_name,
                kind: SectionKind::Text,
                address: 0,
                align: 1,
                flags: SectionFlags::code(),
                data: Vec::new(),
                size: 0,
            })
            .unwrap();
        let mut section_map = IdMap::<AsmSection, SectionId>::new(module.section_count());
        section_map.insert(text, object_text);
        let label_offsets = IdMap::<AsmSymbol, u64>::new(module.symbol_count());
        let lowered = lower_symbol(
            &module,
            &mut object,
            module.symbol(function),
            function,
            &section_map,
            &label_offsets,
        )
        .unwrap();
        assert_eq!(lowered.value, 1);
        assert_eq!(raised_label_offset(&object, module.symbol(function)), 0);

        let mut tls = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let ordinary_name = tls.intern(".ordinary").unwrap();
        tls.add_section(Section {
            name: ordinary_name,
            kind: SectionKind::Data,
            address: 0x80,
            align: 1,
            flags: SectionFlags::data(),
            data: Vec::new(),
            size: 0,
        })
        .unwrap();
        let mut tls_sections = Vec::new();
        for (name, address) in [(".tdata.high", 0x200), (".tdata.low", 0x100)] {
            let name = tls.intern(name).unwrap();
            tls_sections.push(
                tls.add_section(Section {
                    name,
                    kind: SectionKind::Data,
                    address,
                    align: 8,
                    flags: SectionFlags::data().with_tls(),
                    data: Vec::new(),
                    size: 0,
                })
                .unwrap(),
            );
        }
        assert_eq!(
            elf_tls_section_offset(&tls, *tls_sections.first().unwrap()).unwrap(),
            0x100
        );

        let bridge = ObjectLowering::new(TestBackend);
        for item in [
            AsmItem::Instruction({
                let mut instruction = Instruction::new(0, module.intern("cached").unwrap());
                instruction.encoding = Some(InstructionEncoding {
                    bytes: vec![1],
                    canonical: false,
                });
                instruction
            }),
            AsmItem::OpaqueBytes(vec![1]),
        ] {
            let mut guarded = AsmModule::from_target_spec(TargetSpec::x86_64());
            let data = section(
                &mut guarded,
                ".guarded",
                SectionKind::Data,
                SectionFlags::data(),
            );
            guarded.add_item(data, item, span()).unwrap();
            let fixups = LoweringFixupIndex::new(&guarded);
            let mut item_offsets = IdMap::new(guarded.item_count());
            let mut item_sizes = IdMap::new(guarded.item_count());
            let mut label_offsets = IdMap::new(guarded.symbol_count());
            let mut remaining = 0;
            let mut state = LowerSectionState {
                fixups: &fixups,
                item_offsets: &mut item_offsets,
                item_sizes: &mut item_sizes,
                label_offsets: &mut label_offsets,
                materialization_remaining: &mut remaining,
            };
            assert!(
                bridge
                    .lower_section(&guarded, guarded.section(data), &mut state)
                    .is_err()
            );
        }
    }

    #[test]
    fn mips_group_and_descriptor_validation_covers_each_boundary() {
        let bridge = ObjectLowering::new(TestBackend);
        for object in [
            mips_options_group_fixture(TargetSpec::mipsel(), ELF_SHN_LORESERVE, false),
            mips_options_group_fixture(TargetSpec::mipsel(), 99, false),
            mips_options_group_fixture(TargetSpec::mipsel(), 2, true),
        ] {
            assert!(bridge.raise_from_oir(&object).is_err());
        }
        assert!(
            next_raised_mips_option_index(&[1, 7, 0, 0, 0, 0, 0, 0], 0, Endianness::Little)
                .is_err()
        );
        assert!(
            next_raised_mips_option_index(&[1, 9, 0, 0, 0, 0, 0, 0], 0, Endianness::Little)
                .is_err()
        );
    }

    #[test]
    fn group_validation_rejects_each_structural_corruption() {
        let bridge = ObjectLowering::new(TestBackend);
        let valid = single_group_fixture();
        let raised = bridge.raise_from_oir(&valid.object).unwrap();
        assert!(bridge.lower_to_oir(&raised, BinaryFormat::Elf).is_ok());

        let mut shared = single_group_fixture();
        shared.object.set_kind(ObjectKind::Shared);
        assert!(validate_raise_input(&shared.object).is_err());

        let mut bad_metadata = single_group_fixture();
        bad_metadata.object.section_mut(bad_metadata.group).align = 1;
        assert!(validate_raise_input(&bad_metadata.object).is_err());

        let mut missing_type = single_group_fixture();
        missing_type
            .object
            .set_format_facts(FormatFacts::Elf(ElfFacts {
                section_groups: vec![ElfSectionGroupFact {
                    section: missing_type.group,
                    signature: missing_type.signature,
                    members: vec![missing_type.member],
                    comdat: false,
                }],
                ..ElfFacts::default()
            }));
        assert!(validate_raise_input(&missing_type.object).is_err());

        let mut bad_member = single_group_fixture();
        bad_member
            .object
            .set_format_facts(FormatFacts::Elf(ElfFacts {
                section_types: vec![ElfSectionTypeFact {
                    section: bad_member.group,
                    section_type: ELF_SHT_GROUP,
                }],
                section_groups: vec![ElfSectionGroupFact {
                    section: bad_member.group,
                    signature: bad_member.signature,
                    members: vec![bad_member.group],
                    comdat: false,
                }],
                ..ElfFacts::default()
            }));
        assert!(validate_raise_input(&bad_member.object).is_err());

        let mut bad_payload = single_group_fixture();
        *bad_payload
            .object
            .section_mut(bad_payload.group)
            .data
            .first_mut()
            .unwrap() ^= 1;
        assert!(validate_raise_input(&bad_payload.object).is_err());

        let mut orphan_type = single_group_fixture();
        orphan_type
            .object
            .set_format_facts(FormatFacts::Elf(ElfFacts {
                section_types: vec![ElfSectionTypeFact {
                    section: orphan_type.group,
                    section_type: ELF_SHT_GROUP,
                }],
                ..ElfFacts::default()
            }));
        assert!(validate_raise_input(&orphan_type.object).is_err());

        let mut ambiguous = AsmModule::from_target_spec(TargetSpec::x86_64());
        let signature_name = ambiguous.intern("ambiguous-signature").unwrap();
        let mut member = AsmSection::new(
            ambiguous.intern(".member").unwrap(),
            SectionKind::Data,
            1,
            SectionFlags::data(),
        );
        member.elf.group = Some(crate::ElfSectionGroup {
            signature: signature_name,
            comdat: false,
        });
        ambiguous.add_section(member).unwrap();
        for _ in 0..2 {
            ambiguous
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
        }
        assert!(bridge.lower_to_oir(&ambiguous, BinaryFormat::Elf).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "each independent ELF attribute invariant gets a minimal object fixture"
    )]
    fn raised_elf_attribute_validation_covers_architecture_rules() {
        fn add_section(object: &mut ObjectModule, name: &str, kind: SectionKind) -> SectionId {
            let name = object.intern(name).unwrap();
            object
                .add_section(Section {
                    name,
                    kind,
                    address: 0,
                    align: 4,
                    flags: if kind == SectionKind::Bss {
                        SectionFlags::data()
                    } else {
                        SectionFlags::read_only()
                    },
                    data: Vec::new(),
                    size: 0,
                })
                .unwrap()
        }

        fn attributes(section: SectionId) -> ElfSectionAttributesFact {
            ElfSectionAttributesFact {
                section,
                merge: false,
                strings: false,
                entry_size: 0,
                link_order: None,
                info_link: None,
                link: None,
                info: 0,
                exclude: false,
                retain: false,
                large: false,
                processor_flags: 0,
            }
        }

        let mut bss = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let bss_section = add_section(&mut bss, ".bss", SectionKind::Bss);
        let mut fact = attributes(bss_section);
        fact.merge = true;
        fact.entry_size = 1;
        bss.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_attributes: vec![fact],
            ..ElfFacts::default()
        }));
        assert!(validate_raise_input(&bss).is_ok());

        let mut duplicate = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let data = add_section(&mut duplicate, ".data", SectionKind::Data);
        let fact = attributes(data);
        duplicate.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_attributes: vec![fact, fact],
            ..ElfFacts::default()
        }));
        assert!(validate_raise_input(&duplicate).is_err());

        let mut ordinary_info = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let owner = add_section(&mut ordinary_info, ".owner", SectionKind::Data);
        let target = add_section(&mut ordinary_info, ".target", SectionKind::Data);
        let mut fact = attributes(owner);
        fact.info_link = Some(target);
        ordinary_info.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_attributes: vec![fact],
            ..ElfFacts::default()
        }));
        assert!(validate_raise_input(&ordinary_info).is_err());

        let mut parisc = ObjectModule::new(BinaryFormat::Elf, TargetSpec::parisc());
        let unwind = add_section(&mut parisc, ".PARISC.unwind", SectionKind::Data);
        let target = add_section(&mut parisc, ".text", SectionKind::Data);
        let mut fact = attributes(unwind);
        fact.entry_size = 4;
        fact.info_link = Some(target);
        parisc.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: unwind,
                section_type: ELF_SHT_IA64_UNWIND,
            }],
            section_attributes: vec![fact],
            ..ElfFacts::default()
        }));
        assert!(validate_raise_input(&parisc).is_ok());

        let mut dynamic = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let data = add_section(&mut dynamic, ".data", SectionKind::Data);
        let mut fact = attributes(data);
        fact.info = 1;
        dynamic.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_attributes: vec![fact],
            ..ElfFacts::default()
        }));
        assert!(validate_raise_input(&dynamic).is_err());

        for arch in [
            Architecture::Alpha,
            Architecture::Hexagon,
            Architecture::PowerPc,
        ] {
            assert_eq!(processor_section_flags_mask(arch), 0x1000_0000);
        }
        for arch in [Architecture::PaRisc, Architecture::PaRisc64] {
            assert_eq!(processor_section_flags_mask(arch), 0xe000_0000);
        }

        let mut linkage = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let name = linkage.intern("exported").unwrap();
        linkage.add_export(stratum_oir::Export {
            name,
            address: 0,
            ordinal: None,
        });
        assert!(validate_raise_input(&linkage).is_err());
    }

    #[test]
    fn implicit_data_expression_errors_are_not_silently_zeroed() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let data = section(
            &mut module,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
        );
        let overflow = Data {
            values: vec![DataValue::Integer {
                value: Expr::binary(BinaryOp::Add, Expr::Integer(i128::MAX), Expr::Integer(1)),
                width: 1,
            }],
        };
        let item = module
            .add_item(data, AsmItem::Data(overflow.clone()), span())
            .unwrap();
        let fixup = module
            .add_fixup(Fixup {
                section: data,
                item,
                offset: 0,
                width: 1,
                target: Expr::Integer(0),
                kind: RelocKind::Absolute32,
                addend: 0,
            })
            .unwrap();
        module.set_fixup_explicit_addend(fixup, false).unwrap();
        let mut remaining = 1;
        assert!(
            emit_data(
                &module,
                item,
                &overflow,
                TargetSpec::x86_64(),
                &mut Vec::new(),
                &mut remaining,
            )
            .is_err()
        );

        let invalid_width = Data {
            values: vec![DataValue::Integer {
                value: Expr::Integer(0),
                width: 3,
            }],
        };
        let invalid_item = module
            .add_item(data, AsmItem::Data(invalid_width.clone()), span())
            .unwrap();
        assert!(
            emit_data(
                &module,
                invalid_item,
                &invalid_width,
                TargetSpec::x86_64(),
                &mut Vec::new(),
                &mut remaining,
            )
            .is_err()
        );

        let exhausted = Data {
            values: vec![DataValue::Integer {
                value: Expr::Integer(0),
                width: 1,
            }],
        };
        let exhausted_item = module
            .add_item(data, AsmItem::Data(exhausted.clone()), span())
            .unwrap();
        assert!(
            emit_data(
                &module,
                exhausted_item,
                &exhausted,
                TargetSpec::x86_64(),
                &mut Vec::new(),
                &mut remaining,
            )
            .is_err()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "fixture intentionally covers helper error paths and expression evaluation cases"
    )]
    fn helper_errors_are_reported() {
        let bridge = ObjectLowering::new(TestBackend);
        let no_spec = AsmModule::new(AsmTarget::new(crate::IsaFamily::Other(0)));
        assert!(bridge.lower_to_oir(&no_spec, BinaryFormat::Elf).is_err());

        let mut bad_symbol_module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let bad_symbol_name = bad_symbol_module.intern("bad_section").unwrap();
        bad_symbol_module
            .add_symbol(AsmSymbol {
                name: bad_symbol_name,
                section: Some(AsmSectionId::from_raw(9)),
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        assert!(
            bridge
                .lower_to_oir(&bad_symbol_module, BinaryFormat::Elf)
                .is_err()
        );

        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let bad = Instruction::new(0, module.intern("bad").unwrap());
        assert!(TestBackend.encode_instruction(&module, &bad).is_err());

        let mut out = Vec::new();
        let spec = TargetSpec::aarch64_be();
        emit_integer(0x12, 1, spec, &mut out).unwrap();
        emit_integer(0x1234, 2, spec, &mut out).unwrap();
        emit_integer(0x1234_5678, 4, spec, &mut out).unwrap();
        emit_integer(0x1234_5678_9abc_def0, 8, spec, &mut out).unwrap();
        assert_eq!(out.get(..3), Some(&[0x12, 0x12, 0x34][..]));
        let mut truncated = Vec::new();
        emit_integer(256, 1, spec, &mut truncated).unwrap();
        emit_integer(-1, 2, spec, &mut truncated).unwrap();
        assert_eq!(truncated, [0, 0xff, 0xff]);
        assert!(emit_integer(0, 3, spec, &mut Vec::new()).is_err());
        assert_eq!(aligned_virtual_len(0, 0).unwrap(), 0);
        assert_eq!(aligned_virtual_len(4, 4).unwrap(), 4);
        assert!(aligned_virtual_len(u64::MAX, 2).is_err());
        let labels = [(2, AsmSymbolId::from_raw(0))];
        assert!(label_splits_range(&labels, 0, 0, 4).unwrap());
        assert!(!label_splits_range(&labels, 1, 0, 4).unwrap());

        let mut invalid_bss = AsmModule::from_target_spec(TargetSpec::x86_64());
        let bss = section(
            &mut invalid_bss,
            ".bss",
            SectionKind::Bss,
            SectionFlags::data(),
        );
        invalid_bss
            .add_item(
                bss,
                AsmItem::Data(Data {
                    values: vec![DataValue::Integer {
                        value: Expr::Integer(0),
                        width: 3,
                    }],
                }),
                span(),
            )
            .unwrap();
        assert!(
            bridge
                .lower_to_oir(&invalid_bss, BinaryFormat::Elf)
                .is_err()
        );

        for expr in [
            Expr::binary(BinaryOp::Sub, Expr::Integer(5), Expr::Integer(3)),
            Expr::binary(BinaryOp::Mul, Expr::Integer(5), Expr::Integer(3)),
            Expr::binary(BinaryOp::Div, Expr::Integer(6), Expr::Integer(3)),
            Expr::binary(BinaryOp::Rem, Expr::Integer(7), Expr::Integer(3)),
            Expr::binary(BinaryOp::BitAnd, Expr::Integer(7), Expr::Integer(3)),
            Expr::binary(BinaryOp::BitOr, Expr::Integer(4), Expr::Integer(1)),
            Expr::binary(BinaryOp::BitXor, Expr::Integer(5), Expr::Integer(1)),
            Expr::unary(UnaryOp::Neg, Expr::Integer(1)),
            Expr::unary(UnaryOp::LogicalNot, Expr::Integer(0)),
        ] {
            assert!(eval_absolute(&module, &expr).is_ok());
        }
        assert!(
            eval_absolute(
                &module,
                &Expr::binary(BinaryOp::Div, Expr::Integer(1), Expr::Integer(0))
            )
            .is_err()
        );
        assert!(
            eval_absolute(
                &module,
                &Expr::binary(BinaryOp::Rem, Expr::Integer(1), Expr::Integer(0))
            )
            .is_err()
        );
        assert!(
            eval_absolute(
                &module,
                &Expr::binary(BinaryOp::Shl, Expr::Integer(1), Expr::Integer(-1))
            )
            .is_err()
        );
        assert!(
            eval_absolute(
                &module,
                &Expr::binary(BinaryOp::Shl, Expr::Integer(1), Expr::Integer(200))
            )
            .is_err()
        );
        assert!(eval_absolute(&module, &Expr::Symbol(stratum_arena::Symbol::default())).is_err());
        assert!(
            eval_absolute(
                &module,
                &Expr::SectionOffset {
                    section: AsmSectionId::from_raw(0),
                    offset: 0,
                }
            )
            .is_err()
        );
        assert!(
            eval_absolute(
                &module,
                &Expr::reloc_modifier(stratum_arena::Symbol::default(), Expr::Integer(0))
            )
            .is_err()
        );

        let mut aligned = vec![1, 2, 3, 4];
        emit_align(
            Align {
                bytes: 4,
                fill: None,
            },
            &mut aligned,
        )
        .unwrap();
        assert_eq!(aligned.len(), 4);
        let mut padded = vec![1];
        emit_align(
            Align {
                bytes: 4,
                fill: Some(0xaa),
            },
            &mut padded,
        )
        .unwrap();
        assert_eq!(padded, vec![1, 0xaa, 0xaa, 0xaa]);
        assert!(
            emit_align(
                Align {
                    bytes: u64::MAX,
                    fill: None,
                },
                &mut aligned,
            )
            .is_err()
        );
        assert!(
            emit_align(
                Align {
                    bytes: 1_u64 << 40,
                    fill: None,
                },
                &mut vec![1],
            )
            .is_err()
        );
        assert!(aligned_len(usize::MAX, 2).is_err());
        assert!(aligned_len(isize::MAX as usize, 2).is_err());

        let mut map = IdMap::<AsmItem, u64>::new(0);
        let missing_item = AsmItemId::from_raw(0);
        map.insert(missing_item, 1);
        assert!(map.try_get(missing_item).is_none());

        let symbol_map = IdMap::<AsmSymbol, SymbolId>::new(0);
        let section_map = IdMap::<AsmSection, SectionId>::new(0);
        let mut section_symbols = IdMap::<AsmSection, SymbolId>::new(0);
        let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let missing_fixup = crate::FixupId::from_raw(0);
        assert!(
            lower_fixup_symbol(
                &module,
                missing_fixup,
                &symbol_map,
                &section_map,
                &mut section_symbols,
                &mut object,
                &Expr::Integer(1),
            )
            .is_err()
        );
        assert!(
            lower_fixup_symbol(
                &module,
                missing_fixup,
                &symbol_map,
                &section_map,
                &mut section_symbols,
                &mut object,
                &Expr::Symbol(stratum_arena::Symbol::default()),
            )
            .is_err()
        );
        let name = module.intern("mapped").unwrap();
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
            .unwrap();
        assert!(
            lower_fixup_symbol(
                &module,
                missing_fixup,
                &symbol_map,
                &section_map,
                &mut section_symbols,
                &mut object,
                &Expr::Symbol(name),
            )
            .is_err()
        );
        assert!(
            lower_fixup_symbol(
                &module,
                missing_fixup,
                &symbol_map,
                &section_map,
                &mut section_symbols,
                &mut object,
                &Expr::Symbol(stratum_arena::Symbol::default()),
            )
            .is_err()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one focused matrix covers invalid and valid paired relocation metadata"
    )]
    fn scalar_difference_and_riscv_align_reject_invalid_metadata() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut module = AsmModule::from_target_spec(TargetSpec::riscv64());
        let data = section(
            &mut module,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
        );
        let external_name = module.intern("external").unwrap();
        let external = module
            .add_symbol(AsmSymbol {
                name: external_name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        let item = module
            .add_item(
                data,
                AsmItem::Data(Data {
                    values: vec![DataValue::Integer {
                        value: Expr::Symbol(external_name),
                        width: 1,
                    }],
                }),
                span(),
            )
            .unwrap();
        let fixup = module
            .add_fixup_for_symbol(
                Fixup {
                    section: data,
                    item,
                    offset: 0,
                    width: 1,
                    target: Expr::Symbol(external_name),
                    kind: RelocKind::Relative32,
                    addend: 0,
                },
                external,
            )
            .unwrap();
        module.set_fixup_explicit_addend(fixup, false).unwrap();
        assert!(matches!(
            bridge.lower_to_oir(&module, BinaryFormat::Elf),
            Err(Error::Unsupported(_))
        ));

        let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::riscv64());
        let section_name = object.intern(".data").unwrap();
        let object_section = object
            .add_section(Section {
                name: section_name,
                kind: SectionKind::Data,
                address: 0,
                align: 1,
                flags: SectionFlags::data(),
                data: vec![0; 4],
                size: 4,
            })
            .unwrap();
        let object_name = object.intern("not_a_section").unwrap();
        let object_symbol = object
            .add_symbol(SymbolEntry {
                name: object_name,
                value: 0,
                size: 0,
                section: Some(object_section),
                kind: SymbolKind::Object,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let malformed = object
            .add_relocation(Relocation {
                section: object_section,
                offset: 0,
                symbol: object_symbol,
                kind: RelocKind::Other(43),
                addend: 1,
            })
            .unwrap();
        object
            .set_relocation_explicit_addend(malformed, true)
            .unwrap();
        let malformed_relocation = object.relocations().next().unwrap().1;
        assert!(raised_relocation_width(&object, malformed, malformed_relocation).is_err());

        let section_symbol_name = object.intern("section").unwrap();
        let section_symbol = object
            .add_symbol(SymbolEntry {
                name: section_symbol_name,
                value: 0,
                size: 0,
                section: Some(object_section),
                kind: SymbolKind::Section,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let zero_padding = object
            .add_relocation(Relocation {
                section: object_section,
                offset: 0,
                symbol: section_symbol,
                kind: RelocKind::Other(43),
                addend: 0,
            })
            .unwrap();
        object
            .set_relocation_explicit_addend(zero_padding, true)
            .unwrap();
        let zero_relocation = object
            .relocations()
            .find(|(id, _)| *id == zero_padding)
            .unwrap()
            .1;
        assert!(raised_relocation_width(&object, zero_padding, zero_relocation).is_err());

        assert!(
            add_scalar_difference_relocations(
                &mut object,
                object_section,
                0,
                1,
                (section_symbol, 0),
                (SymbolId::from_raw(99), 0),
                (33, 37),
            )
            .is_err()
        );

        let symbols_by_name = BTreeMap::new();
        let symbol_map = IdMap::<AsmSymbol, SymbolId>::new(module.symbol_count());
        let mut section_map = IdMap::<AsmSection, SectionId>::new(module.section_count());
        section_map.insert(data, object_section);
        let context = LowerFixupContext {
            symbols_by_name: &symbols_by_name,
            symbol_map: &symbol_map,
            section_map: &section_map,
        };
        let mut section_symbols = IdMap::<AsmSection, SymbolId>::new(module.section_count());
        let request = ScalarDifferenceRequest {
            asm_section: data,
            object_section,
            offset: 0,
            width: 1,
            add: (section_symbol, 0),
            types: (33, 37),
        };
        assert!(
            add_lowered_scalar_difference(
                &context,
                &mut section_symbols,
                &mut object,
                ScalarDifferenceRequest {
                    asm_section: AsmSectionId::from_raw(99),
                    ..request
                },
            )
            .is_err()
        );
        assert!(
            add_lowered_scalar_difference(
                &context,
                &mut section_symbols,
                &mut object,
                ScalarDifferenceRequest {
                    add: (SymbolId::from_raw(99), 0),
                    ..request
                },
            )
            .is_err()
        );

        let mut valid = ObjectModule::new(BinaryFormat::Elf, TargetSpec::riscv64());
        let valid_name = valid.intern(".data").unwrap();
        let valid_section = valid
            .add_section(Section {
                name: valid_name,
                kind: SectionKind::Data,
                address: 0,
                align: 1,
                flags: SectionFlags::data(),
                data: vec![0; 4],
                size: 4,
            })
            .unwrap();
        let valid_symbol_name = valid.intern("section").unwrap();
        let valid_symbol = valid
            .add_symbol(SymbolEntry {
                name: valid_symbol_name,
                value: 0,
                size: 0,
                section: Some(valid_section),
                kind: SymbolKind::Section,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let valid_align = valid
            .add_relocation(Relocation {
                section: valid_section,
                offset: 0,
                symbol: valid_symbol,
                kind: RelocKind::Other(43),
                addend: 4,
            })
            .unwrap();
        valid
            .set_relocation_explicit_addend(valid_align, true)
            .unwrap();
        let raised = bridge.raise_from_oir(&valid).unwrap();
        let (_, fixup) = raised.fixups().next().unwrap();
        assert_eq!(fixup.width, 0);
        assert_eq!(fixup.target, Expr::Integer(0));
    }

    #[test]
    fn target_header_profiles_reject_inconsistent_states() {
        let mixed_avr = AsmModule::new(AsmTarget {
            family: crate::IsaFamily::X86,
            spec: Some(TargetSpec::avr()),
            mode: None,
            features: Vec::new(),
        });
        assert!(
            projected_elf_header_flags(&mixed_avr, BinaryFormat::Elf, TargetSpec::avr()).is_err()
        );
        let mixed_kvx = AsmModule::new(AsmTarget {
            family: crate::IsaFamily::X86,
            spec: Some(TargetSpec::kvx()),
            mode: None,
            features: Vec::new(),
        });
        assert!(
            projected_elf_header_flags(&mixed_kvx, BinaryFormat::Elf, TargetSpec::kvx()).is_err()
        );

        let mut avr = AsmModule::from_target_spec(TargetSpec::avr());
        let unknown_avr = avr.intern("not-an-avr-profile").unwrap();
        avr.target_mut().mode = Some(unknown_avr);
        assert!(avr_profile_elf_header_flags(&avr).is_err());
        avr.target_mut().mode = None;
        avr.set_elf_header_flags(0xffff_ffff);
        assert!(avr_profile_elf_header_flags(&avr).is_err());

        let mut kvx = AsmModule::from_target_spec(TargetSpec::kvx());
        let unknown_kvx = kvx.intern("not-a-kvx-profile").unwrap();
        kvx.target_mut().mode = Some(unknown_kvx);
        assert!(kvx_mode_elf_header_flags(&kvx).is_err());

        let bridge = ObjectLowering::new(TestBackend);
        let mut raised = AsmModule::from_target_spec(TargetSpec::avr());
        let avr_macho = ObjectModule::new(BinaryFormat::MachO, TargetSpec::avr());
        assert!(restore_raised_target_mode(&mut raised, &avr_macho).is_err());
        let avr_bad_flags = ObjectModule::new(BinaryFormat::Elf, TargetSpec::avr());
        assert!(restore_raised_target_mode(&mut raised, &avr_bad_flags).is_err());
        assert!(bridge.raise_from_oir(&avr_bad_flags).is_err());

        let mut raised = AsmModule::from_target_spec(TargetSpec::kvx());
        let kvx_macho = ObjectModule::new(BinaryFormat::MachO, TargetSpec::kvx());
        assert!(restore_raised_target_mode(&mut raised, &kvx_macho).is_err());
        let kvx_bad_flags = ObjectModule::new(BinaryFormat::Elf, TargetSpec::kvx());
        assert!(restore_raised_target_mode(&mut raised, &kvx_bad_flags).is_err());
    }

    #[test]
    fn raised_section_attributes_reject_missing_and_invalid_facts() {
        let attributes = |section| ElfSectionAttributesFact {
            section,
            merge: false,
            strings: false,
            entry_size: 0,
            link_order: None,
            info_link: None,
            link: None,
            info: 0,
            exclude: false,
            retain: false,
            large: false,
            processor_flags: 0,
        };
        let object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let missing = ElfFacts {
            section_attributes: vec![attributes(SectionId::from_raw(99))],
            ..ElfFacts::default()
        };
        assert!(validate_raised_section_attribute_facts(&object, &missing).is_err());

        let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let name = object.intern(".rodata").unwrap();
        let section = object
            .add_section(Section {
                name,
                kind: SectionKind::ReadOnlyData,
                address: 0,
                align: 1,
                flags: SectionFlags::read_only(),
                data: Vec::new(),
                size: 0,
            })
            .unwrap();
        let mut invalid = attributes(section);
        invalid.strings = true;
        let invalid = ElfFacts {
            section_attributes: vec![invalid],
            ..ElfFacts::default()
        };
        assert!(validate_raised_section_attribute_facts(&object, &invalid).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one focused matrix exercises each architecture-specific alignment branch"
    )]
    fn alignment_helpers_cover_mapping_symbols_and_backend_fallbacks() {
        fn single_byte_nop(address: u64) -> Result<Vec<u8>> {
            u8::try_from(address)
                .map(|byte| vec![byte])
                .map_err(|_| Error::ValueOutOfRange("test alignment address"))
        }

        let bridge = ObjectLowering::new(AddressBackend);
        let aarch64 = AsmModule::from_target_spec(TargetSpec::aarch64());
        let code_section = AsmSection::new(
            stratum_arena::Symbol::default(),
            SectionKind::Text,
            1,
            SectionFlags::code(),
        );
        let mut aligned = vec![0; 4];
        bridge
            .emit_section_align(
                &aarch64,
                &code_section,
                Align {
                    bytes: 4,
                    fill: None,
                },
                None,
                &mut aligned,
            )
            .unwrap();
        assert_eq!(aligned, [0; 4]);

        let avr = AsmModule::from_target_spec(TargetSpec::avr());
        let mut fallback = vec![0xaa];
        bridge
            .emit_section_align(
                &avr,
                &code_section,
                Align {
                    bytes: 4,
                    fill: None,
                },
                None,
                &mut fallback,
            )
            .unwrap();
        assert_eq!(fallback, [0xaa, 1, 2, 3]);

        let mut arm = AsmModule::from_target_spec(TargetSpec::arm());
        let text = section(&mut arm, ".text", SectionKind::Text, SectionFlags::code());
        for name in ["$t.0", "$a"] {
            let name = arm.intern(name).unwrap();
            let symbol = arm
                .add_symbol(AsmSymbol {
                    name,
                    section: Some(text),
                    offset: 0,
                    size: 0,
                    kind: SymbolKind::None,
                    binding: SymbolBinding::Local,
                    flags: SymbolFlags::none(),
                })
                .unwrap();
            arm.add_item(text, AsmItem::Label(symbol), span()).unwrap();
        }
        assert_eq!(
            arm_alignment_width(&arm, arm.section(text), 1).unwrap(),
            Some(2)
        );
        assert_eq!(
            arm_alignment_width(&arm, arm.section(text), 2).unwrap(),
            Some(4)
        );

        let mut unmapped = AsmModule::from_target_spec(TargetSpec::arm());
        let text = section(
            &mut unmapped,
            ".text",
            SectionKind::Text,
            SectionFlags::code(),
        );
        let name = unmapped.intern("$d").unwrap();
        let symbol = unmapped
            .add_symbol(AsmSymbol {
                name,
                section: Some(text),
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        unmapped
            .add_item(text, AsmItem::Label(symbol), span())
            .unwrap();
        assert!(arm_alignment_width(&unmapped, unmapped.section(text), 1).is_err());

        let arm_be = AsmModule::from_target_spec(TargetSpec::new(
            Architecture::Arm,
            Endianness::Big,
            PtrWidth::W32,
        ));
        assert_eq!(
            canonical_alignment_nop(&arm_be, Some(2)),
            Some(vec![0xbf, 0])
        );
        assert_eq!(
            canonical_alignment_nop(&arm_be, Some(4)),
            Some(vec![0xe1, 0xa0, 0, 0])
        );
        let aarch64_be = AsmModule::from_target_spec(TargetSpec::aarch64_be());
        assert_eq!(
            canonical_alignment_nop(&aarch64_be, None),
            Some(vec![0xd5, 0x03, 0x20, 0x1f])
        );
        assert_eq!(
            canonical_alignment_nop(&aarch64, None),
            Some(vec![0x1f, 0x20, 0x03, 0xd5])
        );
        let riscv = AsmModule::from_target_spec(TargetSpec::riscv64());
        assert_eq!(
            canonical_alignment_nop(&riscv, None),
            Some(vec![0x13, 0, 0, 0])
        );
        let mips = AsmModule::from_target_spec(TargetSpec::mips());
        assert_eq!(canonical_alignment_nop(&mips, None), Some(vec![0, 0, 0, 0]));
        assert!(canonical_alignment_nop(&avr, None).is_none());

        let x86 = AsmModule::from_target_spec(TargetSpec::x86_64());
        let mut x86_aligned = vec![0xcc];
        bridge
            .emit_section_align(
                &x86,
                &code_section,
                Align {
                    bytes: 4,
                    fill: None,
                },
                None,
                &mut x86_aligned,
            )
            .unwrap();
        assert_eq!(x86_aligned.len(), 4);

        assert!(append_alignment_nop_units(&mut Vec::new(), 1, 0, &[], single_byte_nop).is_err());
        let mut repeated = Vec::new();
        append_alignment_nop_units(&mut repeated, 2, 0, &[0], single_byte_nop).unwrap();
        assert_eq!(repeated, [0, 1]);
        assert!(single_byte_nop(u64::MAX).is_err());
        assert!(
            append_alignment_nop_units(&mut Vec::new(), 2, 0, &[0], |_| Ok(vec![0; 3])).is_err()
        );

        let mut profiled = AsmModule::from_target_spec(TargetSpec::avr());
        let mode = profiled.intern("avr2").unwrap();
        let feature = profiled.intern("feature").unwrap();
        profiled.target_mut().mode = Some(mode);
        profiled.target_mut().features.push(feature);
        let (scratch, instruction) = alignment_nop_module(&profiled).unwrap();
        assert_eq!(
            scratch.resolve(scratch.target().mode.unwrap()).unwrap(),
            "avr2"
        );
        assert_eq!(
            scratch
                .resolve(*scratch.target().features.first().unwrap())
                .unwrap(),
            "feature"
        );
        assert_eq!(scratch.resolve(instruction.mnemonic).unwrap(), "nop");

        let mut one = vec![1];
        emit_align(
            Align {
                bytes: 1,
                fill: Some(0xff),
            },
            &mut one,
        )
        .unwrap();
        assert_eq!(one, [1]);
    }

    #[test]
    fn absolute_comparison_expressions_use_gnu_boolean_values() {
        let module = AsmModule::from_target_spec(TargetSpec::x86_64());
        for (op, expected) in [
            (BinaryOp::Eq, 0),
            (BinaryOp::Ne, -1),
            (BinaryOp::Lt, 0),
            (BinaryOp::Gt, -1),
            (BinaryOp::Le, 0),
            (BinaryOp::Ge, -1),
        ] {
            assert_eq!(
                eval_absolute(
                    &module,
                    &Expr::binary(op, Expr::Integer(3), Expr::Integer(2))
                )
                .unwrap(),
                expected
            );
        }
    }

    #[test]
    fn zero_width_relocations_do_not_loop_or_hide_nonzero_ranges() {
        let index = RelocationRangeIndex::new(vec![
            RelocationRange { start: 0, end: 0 },
            RelocationRange { start: 0, end: 4 },
        ])
        .unwrap();
        assert_eq!(index.run_end(0), Some(4));

        let empty_only =
            RelocationRangeIndex::new(vec![RelocationRange { start: 2, end: 2 }]).unwrap();
        assert_eq!(empty_only.run_end(2), None);

        let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::riscv64());
        object.set_kind(ObjectKind::Relocatable);
        let text_name = object.intern(".text").unwrap();
        let text = object
            .add_section(Section {
                name: text_name,
                kind: SectionKind::Text,
                address: 0,
                align: 4,
                flags: SectionFlags::code(),
                data: vec![0xaa, 0xbb, 0xcc, 0xdd],
                size: 4,
            })
            .unwrap();
        let sym_name = object.intern("").unwrap();
        let sym = object
            .add_symbol(SymbolEntry {
                name: sym_name,
                kind: SymbolKind::Section,
                binding: SymbolBinding::Local,
                section: Some(text),
                value: 0,
                size: 0,
                flags: SymbolFlags::default(),
            })
            .unwrap();
        let reloc = object
            .add_relocation(Relocation {
                section: text,
                offset: 0,
                symbol: sym,
                kind: RelocKind::Other(43), // R_RISCV_ALIGN (width 0)
                addend: 4,
            })
            .unwrap();
        object.set_relocation_explicit_addend(reloc, true).unwrap();
        let raised = ObjectLowering::new(TestBackend)
            .raise_from_oir(&object)
            .unwrap();
        assert_eq!(raised.fixup_count(), 1);
    }

    #[test]
    fn materialize_implicit_addend_writes_zero_neutral_pc_bias() {
        let (mut macho, macho_relocation) = object_relocation_case(
            BinaryFormat::MachO,
            TargetSpec::x86_64(),
            vec![0; 4],
            0,
            RelocKind::Relative32,
        );
        materialize_implicit_addend(&mut macho, &macho_relocation, 4, 0).unwrap();
        let bytes = &macho.section(macho_relocation.section).data;
        assert_eq!(bytes, &[4, 0, 0, 0]);
    }

    #[test]
    fn bridge_covers_group_member_overflow_and_riscv_align_negative() {
        assert!(
            lowered_group_payload(&[SectionId::from_raw(u32::MAX)], true, Endianness::Little)
                .is_err()
        );

        let mut riscv = AsmModule::from_target_spec(TargetSpec::riscv64());
        let text_name = riscv.intern(".text").unwrap();
        let text = riscv
            .add_section(AsmSection::new(
                text_name,
                SectionKind::Text,
                4,
                SectionFlags::code(),
            ))
            .unwrap();
        let item = riscv
            .add_item(text, AsmItem::OpaqueBytes(vec![0; 4]), span())
            .unwrap();
        let fixup_id = riscv
            .add_fixup(Fixup {
                section: text,
                item,
                offset: 0,
                width: 0,
                target: Expr::Integer(0),
                kind: RelocKind::Other(43),
                addend: -4,
            })
            .unwrap();
        riscv.set_fixup_explicit_addend(fixup_id, true).unwrap();
        assert!(
            ObjectLowering::new(TestBackend)
                .lower_to_oir(&riscv, BinaryFormat::Elf)
                .is_err()
        );

        let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::riscv64());
        object.set_kind(ObjectKind::Relocatable);
        let obj_text_name = object.intern(".text").unwrap();
        let obj_text = object
            .add_section(Section {
                name: obj_text_name,
                kind: SectionKind::Text,
                address: 0,
                align: 4,
                flags: SectionFlags::code(),
                data: vec![0; 4],
                size: 4,
            })
            .unwrap();
        let sym_name = object.intern("").unwrap();
        let sym = object
            .add_symbol(SymbolEntry {
                name: sym_name,
                kind: SymbolKind::Section,
                binding: SymbolBinding::Local,
                section: Some(obj_text),
                value: 0,
                size: 0,
                flags: SymbolFlags::default(),
            })
            .unwrap();
        let reloc = object
            .add_relocation(Relocation {
                section: obj_text,
                offset: 0,
                symbol: sym,
                kind: RelocKind::Other(43),
                addend: -4,
            })
            .unwrap();
        object.set_relocation_explicit_addend(reloc, true).unwrap();
        assert!(
            ObjectLowering::new(TestBackend)
                .raise_from_oir(&object)
                .is_err()
        );
    }

    #[test]
    fn bridge_lowers_zero_integer_fixup_target_to_null_symbol() {
        let mut zero_target = AsmModule::from_target_spec(TargetSpec::x86_64());
        let ztext_name = zero_target.intern(".text").unwrap();
        let ztext = zero_target
            .add_section(AsmSection::new(
                ztext_name,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        let zitem = zero_target
            .add_item(ztext, AsmItem::OpaqueBytes(vec![0; 4]), span())
            .unwrap();
        zero_target
            .add_fixup(Fixup {
                section: ztext,
                item: zitem,
                offset: 0,
                width: 4,
                target: Expr::Integer(0),
                kind: RelocKind::Relative32,
                addend: 0,
            })
            .unwrap();
        let lowered = ObjectLowering::new(TestBackend)
            .lower_to_oir(&zero_target, BinaryFormat::Elf)
            .unwrap();
        assert_eq!(lowered.relocation_count(), 1);
        assert_eq!(lowered.symbol_count(), 1);
    }

    #[test]
    fn bridge_covers_implicit_field_overflow_and_width_checks() {
        let (arm_branch_obj, arm_branch_rel) = object_relocation_case(
            BinaryFormat::Elf,
            TargetSpec::arm(),
            vec![0; 4],
            0,
            RelocKind::Other(28),
        );
        assert!(
            encoded_implicit_addend(
                &arm_branch_obj,
                &arm_branch_rel,
                4,
                i64::from(i32::MAX) + 9,
                0,
            )
            .is_err()
        );

        let (arm_movt_obj, arm_movt_rel) = object_relocation_case(
            BinaryFormat::Elf,
            TargetSpec::arm(),
            vec![0; 4],
            0,
            RelocKind::Other(44),
        );
        assert!(
            encoded_implicit_addend(&arm_movt_obj, &arm_movt_rel, 4, i64::from(i32::MAX) + 1, 0,)
                .is_err()
        );

        let (mips_jump_obj, mips_jump_rel) = object_relocation_case(
            BinaryFormat::Elf,
            TargetSpec::mips(),
            vec![0; 4],
            0,
            RelocKind::Other(4),
        );
        assert!(
            encoded_implicit_addend(
                &mips_jump_obj,
                &mips_jump_rel,
                4,
                i64::from(i32::MAX) + 1,
                0,
            )
            .is_err()
        );

        let (mut write_obj, write_rel) = object_relocation_case(
            BinaryFormat::Elf,
            TargetSpec::arm(),
            vec![0; 4],
            0,
            RelocKind::Other(28),
        );
        assert!(write_implicit_field(&mut write_obj, &write_rel, 2, 0, Some(0xffff)).is_err());
        assert!(write_implicit_field(&mut write_obj, &write_rel, 4, -1, Some(0xffff)).is_err());
        assert!(implicit_word(i64::MAX).is_err());
    }

    #[test]
    fn bridge_covers_clear_raised_field_width_and_alignment_nop_module_edges() {
        let mut clear_mod = AsmModule::from_target_spec(TargetSpec::arm());
        let sec_name = clear_mod.intern(".text").unwrap();
        let sec = clear_mod
            .add_section(AsmSection::new(
                sec_name,
                SectionKind::Text,
                4,
                SectionFlags::code(),
            ))
            .unwrap();
        let item = clear_mod
            .add_item(sec, AsmItem::OpaqueBytes(vec![0; 4]), span())
            .unwrap();
        assert!(
            clear_raised_relocation_field(
                &mut clear_mod,
                item,
                0,
                2,
                Endianness::Little,
                Some(0xffff),
            )
            .is_err()
        );

        let mut nop_mod = AsmModule::from_target_spec(TargetSpec::x86_64());
        assert!(alignment_nop_module(&nop_mod).is_ok());
        let mode = nop_mod.intern("64bit").unwrap();
        let feat = nop_mod.intern("sse2").unwrap();
        nop_mod.target_mut().mode = Some(mode);
        nop_mod.target_mut().features = vec![feat];
        let (scratch, _) = alignment_nop_module(&nop_mod).unwrap();
        assert!(scratch.target().mode.is_some());
        assert_eq!(scratch.target().features.len(), 1);

        let mut other = AsmModule::from_target_spec(TargetSpec::x86_64());
        let _ = other.intern("a").unwrap();
        let _ = other.intern("b").unwrap();
        let bad_sym = other.intern("c").unwrap();
        nop_mod.target_mut().mode = Some(bad_sym);
        assert!(alignment_nop_module(&nop_mod).is_err());

        nop_mod.target_mut().mode = Some(mode);
        nop_mod.target_mut().features = vec![bad_sym];
        assert!(alignment_nop_module(&nop_mod).is_err());
    }

    #[test]
    fn lowering_covers_elf_attribute_group_and_symbol_branch_edges() {
        let bridge = ObjectLowering::new(TestBackend);

        // ProgBits on Data, large on x86_64, strings+merge+entsize, Dynamic with info!=0,
        // undefined TLS symbol, non-local Section symbol, sectionless local Section symbol.
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let data_name = module.intern(".data").unwrap();
        let mut data_sec = AsmSection::new(data_name, SectionKind::Data, 1, SectionFlags::data());
        data_sec.elf.section_type = Some(crate::ElfSectionType::ProgBits);
        data_sec.elf.large = true;
        let data_id = module.add_section(data_sec).unwrap();

        let str_name = module.intern(".rodata.str").unwrap();
        let mut str_sec = AsmSection::new(
            str_name,
            SectionKind::ReadOnlyData,
            1,
            SectionFlags::read_only(),
        );
        str_sec.elf.merge = true;
        str_sec.elf.strings = true;
        str_sec.elf.entsize = 1;
        module.add_section(str_sec).unwrap();

        let dyn_name = module.intern(".dynamic").unwrap();
        let mut dyn_sec = AsmSection::new(dyn_name, SectionKind::Data, 8, SectionFlags::data());
        dyn_sec.elf.section_type = Some(crate::ElfSectionType::Dynamic);
        dyn_sec.elf.info = 3;
        module.add_section(dyn_sec).unwrap();

        let ext_tls = module.intern("ext_tls").unwrap();
        module
            .add_symbol(AsmSymbol {
                name: ext_tls,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::Tls,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        let global_sec_sym = module.intern("global_sec").unwrap();
        module
            .add_symbol(AsmSymbol {
                name: global_sec_sym,
                section: Some(data_id),
                offset: 0,
                size: 0,
                kind: SymbolKind::Section,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let detached_sec_sym = module.intern("detached_sec").unwrap();
        module
            .add_symbol(AsmSymbol {
                name: detached_sec_sym,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::Section,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        assert!(bridge.lower_to_oir(&module, BinaryFormat::Elf).is_ok());

        // Only elf.retain set, with no explicit header flags or section types (covers L475 & L754).
        let mut retain_mod = AsmModule::from_target_spec(TargetSpec::x86_64());
        let retain_name = retain_mod.intern(".retain").unwrap();
        let mut retain_sec =
            AsmSection::new(retain_name, SectionKind::Data, 1, SectionFlags::data());
        retain_sec.elf.retain = true;
        retain_mod.add_section(retain_sec).unwrap();
        assert!(bridge.lower_to_oir(&retain_mod, BinaryFormat::Elf).is_ok());

        // Only elf.processor_flags set on PowerPC (covers L477).
        let mut ppc_mod = AsmModule::from_target_spec(TargetSpec::new(
            Architecture::PowerPc,
            Endianness::Big,
            PtrWidth::W32,
        ));
        let ppc_name = ppc_mod.intern(".ppc").unwrap();
        let mut ppc_sec = AsmSection::new(ppc_name, SectionKind::Data, 1, SectionFlags::data());
        ppc_sec.elf.processor_flags = 0x1000_0000;
        ppc_mod.add_section(ppc_sec).unwrap();
        assert!(bridge.lower_to_oir(&ppc_mod, BinaryFormat::Elf).is_ok());

        // Owned ELF group signature metadata rejection cases (covers L270, L693, L694, L695, L697).
    }

    #[test]
    fn lowering_rejects_noncanonical_owned_elf_group_signatures() {
        let bridge = ObjectLowering::new(TestBackend);
        for (with_section, common, offset, kind) in [
            (true, false, 0, SymbolKind::None),
            (false, true, 0, SymbolKind::None),
            (false, false, 4, SymbolKind::None),
            (false, false, 0, SymbolKind::Object),
        ] {
            let mut gmod = AsmModule::from_target_spec(TargetSpec::x86_64());
            let sig_name = gmod.intern("sig").unwrap();
            let member_name = gmod.intern(".member").unwrap();
            let mut member =
                AsmSection::new(member_name, SectionKind::Data, 1, SectionFlags::data());
            member.elf.group = Some(crate::ElfSectionGroup {
                signature: sig_name,
                comdat: true,
            });
            let member_id = gmod.add_section(member).unwrap();
            let mut flags = SymbolFlags::none();
            flags.common = common;
            let sig_id = gmod
                .add_symbol(AsmSymbol {
                    name: sig_name,
                    section: with_section.then_some(member_id),
                    offset,
                    size: 0,
                    kind,
                    binding: SymbolBinding::Global,
                    flags,
                })
                .unwrap();
            gmod.set_elf_group_signature_symbol(member_id, Some(sig_id))
                .unwrap();
            gmod.set_elf_group_signature_owned(member_id, true).unwrap();
            assert!(bridge.lower_to_oir(&gmod, BinaryFormat::Elf).is_err());
        }
    }

    #[test]
    fn lowering_covers_addrsig_and_alignment_branch_edges() {
        let bridge = ObjectLowering::new(TestBackend);

        // Non-empty LlvmAddrsig with synthetic group signature and NO non-local symbols (L625, L632).
        let mut local_only = AsmModule::from_target_spec(TargetSpec::x86_64());
        let addrsig_name = local_only.intern(".llvm_addrsig").unwrap();
        let mut addrsig_sec =
            AsmSection::new(addrsig_name, SectionKind::Other, 1, SectionFlags::none());
        addrsig_sec.elf.section_type = Some(crate::ElfSectionType::LlvmAddrsig);
        let addrsig_id = local_only.add_section(addrsig_sec).unwrap();
        local_only
            .add_item(addrsig_id, AsmItem::OpaqueBytes(vec![0]), span())
            .unwrap();
        let sig_name = local_only.intern("local_sig").unwrap();
        let mem_name = local_only.intern(".member").unwrap();
        let mut mem_sec = AsmSection::new(mem_name, SectionKind::Data, 1, SectionFlags::data());
        mem_sec.elf.group = Some(crate::ElfSectionGroup {
            signature: sig_name,
            comdat: true,
        });
        local_only.add_section(mem_sec).unwrap();
        assert!(bridge.lower_to_oir(&local_only, BinaryFormat::Elf).is_ok());

        // Non-empty LlvmAddrsig + global symbol + fixup with explicit symbol identity (L634).
        let mut with_sym_fixup = AsmModule::from_target_spec(TargetSpec::x86_64());
        let addrsig_name = with_sym_fixup.intern(".llvm_addrsig").unwrap();
        let mut addrsig_sec =
            AsmSection::new(addrsig_name, SectionKind::Other, 1, SectionFlags::none());
        addrsig_sec.elf.section_type = Some(crate::ElfSectionType::LlvmAddrsig);
        let addrsig_id = with_sym_fixup.add_section(addrsig_sec).unwrap();
        with_sym_fixup
            .add_item(addrsig_id, AsmItem::OpaqueBytes(vec![0]), span())
            .unwrap();
        let text_name = with_sym_fixup.intern(".text").unwrap();
        let text_id = with_sym_fixup
            .add_section(AsmSection::new(
                text_name,
                SectionKind::Text,
                4,
                SectionFlags::code(),
            ))
            .unwrap();
        let item_id = with_sym_fixup
            .add_item(text_id, AsmItem::OpaqueBytes(vec![0; 4]), span())
            .unwrap();
        let ext_name = with_sym_fixup.intern("ext").unwrap();
        let ext_id = with_sym_fixup
            .add_symbol(AsmSymbol {
                name: ext_name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        with_sym_fixup
            .add_fixup_for_symbol(
                Fixup {
                    section: text_id,
                    item: item_id,
                    offset: 0,
                    width: 4,
                    target: Expr::Symbol(ext_name),
                    kind: RelocKind::Absolute32,
                    addend: 0,
                },
                ext_id,
            )
            .unwrap();
        assert!(
            bridge
                .lower_to_oir(&with_sym_fixup, BinaryFormat::Elf)
                .is_ok()
        );
    }

    #[test]
    fn lowering_covers_bss_and_x86_executable_alignment_fill_edges() {
        let bridge = ObjectLowering::new(TestBackend);
        // BSS zero-fill align (L2023) + X86 executable align with Some(0x90) and Some(0xcc) (L2044, L2101).
        let mut align_mod = AsmModule::from_target_spec(TargetSpec::x86_64());
        let bss_name = align_mod.intern(".bss").unwrap();
        let bss_id = align_mod
            .add_section(AsmSection::new(
                bss_name,
                SectionKind::Bss,
                4,
                SectionFlags::data(),
            ))
            .unwrap();
        align_mod
            .add_item(
                bss_id,
                AsmItem::Data(Data {
                    values: vec![DataValue::ZeroFill(1)],
                }),
                span(),
            )
            .unwrap();
        align_mod
            .add_item(
                bss_id,
                AsmItem::Align(Align {
                    bytes: 4,
                    fill: Some(0),
                }),
                span(),
            )
            .unwrap();
        align_mod
            .add_item(
                bss_id,
                AsmItem::Align(Align {
                    bytes: 4,
                    fill: Some(1),
                }),
                span(),
            )
            .unwrap();

        let text_name = align_mod.intern(".text").unwrap();
        let text_id = align_mod
            .add_section(AsmSection::new(
                text_name,
                SectionKind::Text,
                4,
                SectionFlags::code(),
            ))
            .unwrap();
        align_mod
            .add_item(text_id, AsmItem::OpaqueBytes(vec![0x90]), span())
            .unwrap();
        align_mod
            .add_item(
                text_id,
                AsmItem::Align(Align {
                    bytes: 4,
                    fill: Some(0x90),
                }),
                span(),
            )
            .unwrap();
        align_mod
            .add_item(text_id, AsmItem::OpaqueBytes(vec![0x90]), span())
            .unwrap();
        align_mod
            .add_item(
                text_id,
                AsmItem::Align(Align {
                    bytes: 4,
                    fill: Some(0xcc),
                }),
                span(),
            )
            .unwrap();
        let lowered = bridge.lower_to_oir(&align_mod, BinaryFormat::Elf).unwrap();
        assert_eq!(lowered.sections().next().unwrap().1.size, 4);
    }

    #[test]
    fn raising_covers_relocation_decode_mapping_and_linkage_edges() {
        let bridge = ObjectLowering::new(TestBackend);

        // Non-ELF relocation without width (L1230).
        let mut macho_bad = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
        let text_name = macho_bad.intern("__text").unwrap();
        let text_id = macho_bad
            .add_section(Section {
                name: text_name,
                kind: SectionKind::Text,
                address: 0,
                align: 1,
                flags: SectionFlags::code(),
                data: vec![0; 4],
                size: 4,
            })
            .unwrap();
        let sym_name = macho_bad.intern("sym").unwrap();
        let sym_id = macho_bad
            .add_symbol(SymbolEntry {
                name: sym_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        macho_bad
            .add_relocation(Relocation {
                section: text_id,
                offset: 0,
                symbol: sym_id,
                kind: RelocKind::Other(43),
                addend: 0,
            })
            .unwrap();
        assert!(bridge.raise_from_oir(&macho_bad).is_err());

        // Non-ELF implicit-addend relocation (L1882).
        let mut pe_obj = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        let text_name = pe_obj.intern(".text").unwrap();
        let text_id = pe_obj
            .add_section(Section {
                name: text_name,
                kind: SectionKind::Text,
                address: 0,
                align: 1,
                flags: SectionFlags::code(),
                data: vec![0; 4],
                size: 4,
            })
            .unwrap();
        let sym_name = pe_obj.intern("ext").unwrap();
        let sym_id = pe_obj
            .add_symbol(SymbolEntry {
                name: sym_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        let pe_rel = pe_obj
            .add_relocation(Relocation {
                section: text_id,
                offset: 0,
                symbol: sym_id,
                kind: RelocKind::Absolute32,
                addend: 0,
            })
            .unwrap();
        pe_obj
            .set_relocation_explicit_addend(pe_rel, false)
            .unwrap();
        assert!(bridge.raise_from_oir(&pe_obj).is_ok());

        // RISC-V ALIGN relocation error edges (L1333, L1338, L1340, L1350).
    }

    #[test]
    fn raising_rejects_invalid_riscv_align_relocations_and_split_decodes() {
        let bridge = ObjectLowering::new(TestBackend);
        for (explicit, same_section, binding, addend) in [
            (false, true, SymbolBinding::Local, 2),
            (true, false, SymbolBinding::Local, 2),
            (true, true, SymbolBinding::Global, 2),
            (true, true, SymbolBinding::Local, 16),
        ] {
            let mut rv = ObjectModule::new(BinaryFormat::Elf, TargetSpec::riscv64());
            let tname = rv.intern(".text").unwrap();
            let tsec = rv
                .add_section(Section {
                    name: tname,
                    kind: SectionKind::Text,
                    address: 0,
                    align: 4,
                    flags: SectionFlags::code(),
                    data: vec![0; 4],
                    size: 4,
                })
                .unwrap();
            let sname = rv.intern(".text").unwrap();
            let ssym = rv
                .add_symbol(SymbolEntry {
                    name: sname,
                    value: 0,
                    size: 0,
                    section: same_section.then_some(tsec),
                    kind: SymbolKind::Section,
                    binding,
                    flags: SymbolFlags::none(),
                })
                .unwrap();
            let rel = rv
                .add_relocation(Relocation {
                    section: tsec,
                    offset: 0,
                    symbol: ssym,
                    kind: RelocKind::Other(43),
                    addend,
                })
                .unwrap();
            if explicit {
                rv.set_relocation_explicit_addend(rel, true).unwrap();
            }
            assert!(bridge.raise_from_oir(&rv).is_err());
        }

        // Decoded instruction exceeding remaining bytes (L2197).
        let mut over = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let tname = over.intern(".text").unwrap();
        over.add_section(Section {
            name: tname,
            kind: SectionKind::Text,
            address: 0,
            align: 1,
            flags: SectionFlags::code(),
            data: vec![0xdd, 0x00],
            size: 2,
        })
        .unwrap();
        assert_eq!(
            bridge
                .raise_from_oir(&over)
                .unwrap()
                .items()
                .next()
                .unwrap()
                .1,
            &AsmItem::OpaqueBytes(vec![0xdd, 0x00])
        );

        // Decoded instruction split by label (L2198) and by relocation (L2199 & L4527).
        let call_bridge = ObjectLowering::new(CallBackend);
        let mut split_lbl = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let tname = split_lbl.intern(".text").unwrap();
        let tsec = split_lbl
            .add_section(Section {
                name: tname,
                kind: SectionKind::Text,
                address: 0,
                align: 1,
                flags: SectionFlags::code(),
                data: vec![0xe8, 0, 0, 0, 0],
                size: 5,
            })
            .unwrap();
        let mid_name = split_lbl.intern("mid").unwrap();
        split_lbl
            .add_symbol(SymbolEntry {
                name: mid_name,
                value: 2,
                size: 0,
                section: Some(tsec),
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let raised_lbl = call_bridge.raise_from_oir(&split_lbl).unwrap();
        assert!(
            !raised_lbl
                .items()
                .any(|(_, item)| matches!(item, AsmItem::Instruction(_)))
        );
    }

    #[test]
    fn raising_covers_relocation_split_mapping_symbols_and_linkage_rejections() {
        let bridge = ObjectLowering::new(TestBackend);
        let call_bridge = ObjectLowering::new(CallBackend);
        let mut split_rel = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let tname = split_rel.intern(".text").unwrap();
        let tsec = split_rel
            .add_section(Section {
                name: tname,
                kind: SectionKind::Text,
                address: 0,
                align: 1,
                flags: SectionFlags::code(),
                data: vec![0xe8, 0, 0, 0, 0, 0],
                size: 6,
            })
            .unwrap();
        let ext_name = split_rel.intern("ext").unwrap();
        let ext_sym = split_rel
            .add_symbol(SymbolEntry {
                name: ext_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        split_rel
            .add_relocation(Relocation {
                section: tsec,
                offset: 2,
                symbol: ext_sym,
                kind: RelocKind::Absolute32,
                addend: 0,
            })
            .unwrap();
        let raised_rel = call_bridge.raise_from_oir(&split_rel).unwrap();
        assert!(
            !raised_rel
                .items()
                .any(|(_, item)| matches!(item, AsmItem::Instruction(_)))
        );

        // RISC-V and C-SKY mapping symbol edges (L2342, L2347, L2351).
        for (spec, names) in [
            (TargetSpec::riscv64(), &["$d.1", "$x", "$x.1", "other"][..]),
            (
                TargetSpec::new(Architecture::Csky, Endianness::Little, PtrWidth::W32),
                &["$d.1", "$t.1", "other"][..],
            ),
        ] {
            let mut obj = ObjectModule::new(BinaryFormat::Elf, spec);
            let tname = obj.intern(".text").unwrap();
            let tsec = obj
                .add_section(Section {
                    name: tname,
                    kind: SectionKind::Text,
                    address: 0,
                    align: 1,
                    flags: SectionFlags::code(),
                    data: vec![0xcc; names.len()],
                    size: u64::try_from(names.len()).unwrap(),
                })
                .unwrap();
            for (idx, name) in names.iter().enumerate() {
                let sname = obj.intern(name).unwrap();
                obj.add_symbol(SymbolEntry {
                    name: sname,
                    value: u64::try_from(idx).unwrap(),
                    size: 0,
                    section: Some(tsec),
                    kind: SymbolKind::None,
                    binding: SymbolBinding::Local,
                    flags: SymbolFlags::none(),
                })
                .unwrap();
            }
            assert!(bridge.raise_from_oir(&obj).is_ok());
        }

        // Imports rejected (L2368) and duplicate segment section rejected (L2375).
    }

    #[test]
    fn raising_rejects_imports_and_duplicate_segment_sections() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut with_import = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let lib = with_import.intern("libc.so").unwrap();
        let sym = with_import.intern("puts").unwrap();
        with_import.add_import(stratum_oir::Import {
            library: lib,
            name: sym,
            ordinal: None,
            hint: None,
        });
        assert!(bridge.raise_from_oir(&with_import).is_err());

        let mut dup_seg = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let tname = dup_seg.intern(".text").unwrap();
        let tsec = dup_seg
            .add_section(Section {
                name: tname,
                kind: SectionKind::Text,
                address: 0,
                align: 1,
                flags: SectionFlags::code(),
                data: vec![0],
                size: 1,
            })
            .unwrap();
        let seg_name = dup_seg.intern("load").unwrap();
        dup_seg.add_segment(Segment {
            name: seg_name,
            address: 0,
            vm_size: 1,
            flags: SectionFlags::code(),
            sections: vec![tsec, tsec],
        });
        assert!(bridge.raise_from_oir(&dup_seg).is_err());
    }

    fn elf_with_section_attr(
        spec: TargetSpec,
        sec_type: Option<u32>,
        edit: fn(SectionId, &mut ElfSectionAttributesFact),
    ) -> ObjectModule {
        let mut obj = ObjectModule::new(BinaryFormat::Elf, spec);
        let name = obj.intern(".sec").unwrap();
        let section = obj
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address: 0,
                align: 1,
                flags: SectionFlags::data(),
                data: vec![0; 4],
                size: 4,
            })
            .unwrap();
        let mut fact = ElfSectionAttributesFact {
            section,
            merge: false,
            strings: false,
            entry_size: 0,
            link_order: None,
            info_link: None,
            link: None,
            info: 0,
            exclude: false,
            retain: false,
            large: false,
            processor_flags: 0,
        };
        edit(section, &mut fact);
        let section_types = sec_type.map_or_default(|section_type| {
            vec![ElfSectionTypeFact {
                section,
                section_type,
            }]
        });
        obj.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types,
            section_attributes: vec![fact],
            ..ElfFacts::default()
        }));
        obj
    }

    #[test]
    fn raising_covers_valid_elf_attribute_edges() {
        let bridge = ObjectLowering::new(TestBackend);
        assert!(
            bridge
                .raise_from_oir(&elf_with_section_attr(
                    TargetSpec::x86_64(),
                    None,
                    |_, fact| fact.large = true,
                ))
                .is_ok()
        );
        assert!(
            bridge
                .raise_from_oir(&elf_with_section_attr(
                    TargetSpec::x86_64(),
                    None,
                    |_, fact| {
                        fact.merge = true;
                        fact.strings = true;
                        fact.entry_size = 1;
                    },
                ))
                .is_ok()
        );
        assert!(
            bridge
                .raise_from_oir(&elf_with_section_attr(
                    TargetSpec::x86_64(),
                    Some(ELF_SHT_HASH),
                    |_, fact| fact.entry_size = 4,
                ))
                .is_ok()
        );
    }

    #[test]
    fn raising_rejects_invalid_elf_section_attribute_facts() {
        let bridge = ObjectLowering::new(TestBackend);
        for obj in [
            elf_with_section_attr(TargetSpec::x86_64(), None, |_, fact| {
                fact.processor_flags = 1;
            }),
            elf_with_section_attr(TargetSpec::arm(), None, |_, fact| fact.large = true),
            elf_with_section_attr(TargetSpec::x86_64(), None, |_, fact| {
                fact.link_order = Some(SectionId::from_raw(99));
            }),
            elf_with_section_attr(TargetSpec::x86_64(), None, |_, fact| {
                fact.info_link = Some(SectionId::from_raw(99));
            }),
            elf_with_section_attr(TargetSpec::x86_64(), None, |_, fact| {
                fact.link = Some(SectionId::from_raw(99));
            }),
            elf_with_section_attr(TargetSpec::x86_64(), None, |_, fact| {
                fact.merge = true;
                fact.entry_size = 0;
            }),
            elf_with_section_attr(TargetSpec::x86_64(), None, |_, fact| {
                fact.entry_size = 4;
            }),
            elf_with_section_attr(
                TargetSpec::new(Architecture::Ia64, Endianness::Little, PtrWidth::W64),
                None,
                |sec, fact| fact.info_link = Some(sec),
            ),
            elf_with_section_attr(
                TargetSpec::new(Architecture::PaRisc, Endianness::Big, PtrWidth::W32),
                None,
                |sec, fact| fact.info_link = Some(sec),
            ),
            elf_with_section_attr(
                TargetSpec::new(Architecture::PaRisc, Endianness::Big, PtrWidth::W32),
                Some(ELF_SHT_IA64_UNWIND),
                |sec, fact| {
                    fact.info_link = Some(sec);
                    fact.link_order = Some(sec);
                    fact.entry_size = 4;
                },
            ),
        ] {
            assert!(bridge.raise_from_oir(&obj).is_err());
        }
    }

    #[test]
    fn raising_covers_elf_group_metadata_and_attribute_rejections() {
        let bridge = ObjectLowering::new(TestBackend);
        let base_attr = |section: SectionId| ElfSectionAttributesFact {
            section,
            merge: false,
            strings: false,
            entry_size: 0,
            link_order: None,
            info_link: None,
            link: None,
            info: 0,
            exclude: false,
            retain: false,
            large: false,
            processor_flags: 0,
        };
        let mut attr_on_group = single_group_fixture();
        attr_on_group
            .object
            .set_format_facts(FormatFacts::Elf(ElfFacts {
                section_types: vec![ElfSectionTypeFact {
                    section: attr_on_group.group,
                    section_type: ELF_SHT_GROUP,
                }],
                section_attributes: vec![base_attr(attr_on_group.group)],
                section_groups: vec![ElfSectionGroupFact {
                    section: attr_on_group.group,
                    signature: attr_on_group.signature,
                    members: vec![attr_on_group.member],
                    comdat: false,
                }],
                ..ElfFacts::default()
            }));
        assert!(bridge.raise_from_oir(&attr_on_group.object).is_err());
    }

    #[test]
    fn raising_rejects_malformed_elf_group_sections_and_members() {
        let bridge = ObjectLowering::new(TestBackend);
        for mutate in [
            (|f: &mut GroupFixture| f.object.section_mut(f.group).kind = SectionKind::Data)
                as fn(&mut GroupFixture),
            |f| f.object.section_mut(f.group).flags = SectionFlags::data(),
            |f| f.object.section_mut(f.group).address = 4,
            |f| {
                f.object.set_format_facts(FormatFacts::Elf(ElfFacts {
                    section_types: vec![ElfSectionTypeFact {
                        section: f.group,
                        section_type: ELF_SHT_GROUP,
                    }],
                    section_groups: vec![ElfSectionGroupFact {
                        section: f.group,
                        signature: f.signature,
                        members: Vec::new(),
                        comdat: false,
                    }],
                    ..ElfFacts::default()
                }));
            },
            |f| {
                let g = ElfSectionGroupFact {
                    section: f.group,
                    signature: f.signature,
                    members: vec![f.member],
                    comdat: false,
                };
                f.object.set_format_facts(FormatFacts::Elf(ElfFacts {
                    section_types: vec![ElfSectionTypeFact {
                        section: f.group,
                        section_type: ELF_SHT_GROUP,
                    }],
                    section_groups: vec![g.clone(), g],
                    ..ElfFacts::default()
                }));
            },
            |f| {
                f.object.set_format_facts(FormatFacts::Elf(ElfFacts {
                    section_types: vec![ElfSectionTypeFact {
                        section: f.group,
                        section_type: ELF_SHT_GROUP,
                    }],
                    section_groups: vec![ElfSectionGroupFact {
                        section: f.group,
                        signature: f.signature,
                        members: vec![f.member, SectionId::from_raw(99)],
                        comdat: false,
                    }],
                    ..ElfFacts::default()
                }));
            },
            |f| {
                f.object.set_format_facts(FormatFacts::Elf(ElfFacts {
                    section_types: vec![ElfSectionTypeFact {
                        section: f.group,
                        section_type: ELF_SHT_GROUP,
                    }],
                    section_groups: vec![ElfSectionGroupFact {
                        section: f.group,
                        signature: f.signature,
                        members: vec![f.member, f.member],
                        comdat: false,
                    }],
                    ..ElfFacts::default()
                }));
            },
            |f| f.object.section_mut(f.group).size = 16,
        ] {
            let mut fixture = single_group_fixture();
            mutate(&mut fixture);
            assert!(bridge.raise_from_oir(&fixture.object).is_err());
        }

        // Group-owned signature non-zero value (L2671) and non-zero size (L2672).
    }

    #[test]
    fn raising_covers_group_signature_bounds_and_mips_zero_options() {
        let bridge = ObjectLowering::new(TestBackend);
        for (value, size) in [(4, 0), (0, 4)] {
            let mut obj = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
            obj.set_kind(ObjectKind::Relocatable);
            let mname = obj.intern(".member").unwrap();
            let member = obj
                .add_section(Section {
                    name: mname,
                    kind: SectionKind::Data,
                    address: 0,
                    align: 1,
                    flags: SectionFlags::data(),
                    data: vec![1],
                    size: 1,
                })
                .unwrap();
            let gdata = lowered_group_payload(&[member], false, Endianness::Little).unwrap();
            let gname = obj.intern(".group").unwrap();
            let group = obj
                .add_section(Section {
                    name: gname,
                    kind: SectionKind::Other,
                    address: 0,
                    align: 4,
                    flags: SectionFlags::none(),
                    size: u64::try_from(gdata.len()).unwrap(),
                    data: gdata,
                })
                .unwrap();
            let sname = obj.intern("sig").unwrap();
            let sig = obj
                .add_symbol(SymbolEntry {
                    name: sname,
                    value,
                    size,
                    section: Some(group),
                    kind: SymbolKind::None,
                    binding: SymbolBinding::Local,
                    flags: SymbolFlags::none(),
                })
                .unwrap();
            obj.set_format_facts(FormatFacts::Elf(ElfFacts {
                section_types: vec![ElfSectionTypeFact {
                    section: group,
                    section_type: ELF_SHT_GROUP,
                }],
                section_groups: vec![ElfSectionGroupFact {
                    section: group,
                    signature: sig,
                    members: vec![member],
                    comdat: false,
                }],
                ..ElfFacts::default()
            }));
            assert!(bridge.raise_from_oir(&obj).is_err());
        }
    }

    #[test]
    fn raising_accepts_mips_options_zero_padding_with_group() {
        let bridge = ObjectLowering::new(TestBackend);
        // MIPS options trailing zero padding with group (L2776).
        let mut mips = ObjectModule::new(BinaryFormat::Elf, TargetSpec::mipsel());
        mips.set_kind(ObjectKind::Relocatable);
        let mname = mips.intern(".member").unwrap();
        let member = mips
            .add_section(Section {
                name: mname,
                kind: SectionKind::Data,
                address: 0,
                align: 1,
                flags: SectionFlags::data(),
                data: vec![1],
                size: 1,
            })
            .unwrap();
        let oname = mips.intern(".MIPS.options").unwrap();
        let options = mips
            .add_section(Section {
                name: oname,
                kind: SectionKind::Other,
                address: 0,
                align: 8,
                flags: SectionFlags::read_only(),
                data: vec![0; 8],
                size: 8,
            })
            .unwrap();
        let gdata = lowered_group_payload(&[member], false, Endianness::Little).unwrap();
        let gname = mips.intern(".group").unwrap();
        let group = mips
            .add_section(Section {
                name: gname,
                kind: SectionKind::Other,
                address: 0,
                align: 4,
                flags: SectionFlags::none(),
                size: u64::try_from(gdata.len()).unwrap(),
                data: gdata,
            })
            .unwrap();
        let sname = mips.intern("sig").unwrap();
        let sig = mips
            .add_symbol(SymbolEntry {
                name: sname,
                value: 0,
                size: 0,
                section: Some(group),
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        mips.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![
                ElfSectionTypeFact {
                    section: options,
                    section_type: ELF_SHT_MIPS_OPTIONS,
                },
                ElfSectionTypeFact {
                    section: group,
                    section_type: ELF_SHT_GROUP,
                },
            ],
            section_groups: vec![ElfSectionGroupFact {
                section: group,
                signature: sig,
                members: vec![member],
                comdat: false,
            }],
            ..ElfFacts::default()
        }));
        assert!(bridge.raise_from_oir(&mips).is_ok());
    }

    #[test]
    fn bridge_covers_helper_arm_tls_nop_and_comparison_edges() {
        let bridge = ObjectLowering::new(TestBackend);

        // RaisedItem::owns (L3098) and label_splits_range (L3197).
        let item = RaisedItem {
            section: AsmSectionId::from_raw(0),
            item: AsmItemId::from_raw(0),
            start: 4,
            end: 8,
        };
        assert!(!item.owns(2));
        assert!(!label_splits_range(&[(2, AsmSymbolId::from_raw(0))], 0, 2, 4).unwrap());

        // ARM even-offset Function symbol (L3780, L3800) + "$a.0" alignment mapping symbol (L4217).
        let mut arm_mod = AsmModule::from_target_spec(TargetSpec::arm());
        let tname = arm_mod.intern(".text").unwrap();
        let tsec = arm_mod
            .add_section(AsmSection::new(
                tname,
                SectionKind::Text,
                4,
                SectionFlags::code(),
            ))
            .unwrap();
        let map_name = arm_mod.intern("$a.0").unwrap();
        let map_sym = arm_mod
            .add_symbol(AsmSymbol {
                name: map_name,
                section: Some(tsec),
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        arm_mod
            .add_item(tsec, AsmItem::Label(map_sym), span())
            .unwrap();
        arm_mod
            .add_item(tsec, AsmItem::OpaqueBytes(vec![0; 4]), span())
            .unwrap();
        let fn_name = arm_mod.intern("arm_fn").unwrap();
        let fn_sym = arm_mod
            .add_symbol(AsmSymbol {
                name: fn_name,
                section: Some(tsec),
                offset: 4,
                size: 4,
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        arm_mod
            .add_item(tsec, AsmItem::Label(fn_sym), span())
            .unwrap();
        arm_mod
            .add_item(tsec, AsmItem::OpaqueBytes(vec![0]), span())
            .unwrap();
        arm_mod
            .add_item(
                tsec,
                AsmItem::Align(Align {
                    bytes: 4,
                    fill: None,
                }),
                span(),
            )
            .unwrap();
        let arm_obj = bridge.lower_to_oir(&arm_mod, BinaryFormat::Elf).unwrap();
        assert!(bridge.raise_from_oir(&arm_obj).is_ok());

        // ELF Executable without tls_template: .text + .tdata + undefined TLS + defined TLS (L3830, L3852, L3880).
    }

    #[test]
    fn bridge_covers_exec_tls_nop_and_eval_comparison_edges() {
        let bridge = ObjectLowering::new(TestBackend);
        let mut exec = AsmModule::from_target_spec(TargetSpec::x86_64());
        exec.set_object_kind(ObjectKind::Executable);
        let tname = exec.intern(".text").unwrap();
        let mut tsec = AsmSection::new(tname, SectionKind::Text, 4, SectionFlags::code());
        tsec.address = AddressPolicy::Fixed(0x1000);
        let tsec_id = exec.add_section(tsec).unwrap();
        exec.add_item(tsec_id, AsmItem::OpaqueBytes(vec![0; 4]), span())
            .unwrap();
        let tls_name = exec.intern(".tdata").unwrap();
        let mut tls_sec = AsmSection::new(tls_name, SectionKind::Data, 4, SectionFlags::data());
        tls_sec.address = AddressPolicy::Fixed(0x2000);
        let tls_id = exec.add_section(tls_sec).unwrap();
        exec.add_item(tls_id, AsmItem::OpaqueBytes(vec![0; 4]), span())
            .unwrap();
        let normal_fn = exec.intern("normal_fn").unwrap();
        exec.add_symbol(AsmSymbol {
            name: normal_fn,
            section: Some(tsec_id),
            offset: 0,
            size: 4,
            kind: SymbolKind::Function,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::none(),
        })
        .unwrap();
        let def_tls = exec.intern("def_tls").unwrap();
        exec.add_symbol(AsmSymbol {
            name: def_tls,
            section: Some(tls_id),
            offset: 0,
            size: 4,
            kind: SymbolKind::Tls,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::none(),
        })
        .unwrap();
        let undef_tls = exec.intern("undef_tls").unwrap();
        exec.add_symbol(AsmSymbol {
            name: undef_tls,
            section: None,
            offset: 0,
            size: 0,
            kind: SymbolKind::Tls,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::imported(),
        })
        .unwrap();
        let exec_obj = bridge.lower_to_oir(&exec, BinaryFormat::Elf).unwrap();
        assert!(bridge.raise_from_oir(&exec_obj).is_ok());

        // append_alignment_nop_units empty encode output (L4286).
        let mut out = Vec::new();
        assert!(append_alignment_nop_units(&mut out, 4, 0, &[0x90], |_| Ok(Vec::new())).is_err());
    }

    #[test]
    fn bridge_covers_eval_absolute_comparison_branches() {
        let eval_mod = AsmModule::from_target_spec(TargetSpec::x86_64());
        assert_eq!(
            eval_absolute(
                &eval_mod,
                &Expr::binary(BinaryOp::Eq, Expr::Integer(5), Expr::Integer(5))
            )
            .unwrap(),
            -1
        );
        assert_eq!(
            eval_absolute(
                &eval_mod,
                &Expr::binary(BinaryOp::Ne, Expr::Integer(5), Expr::Integer(5))
            )
            .unwrap(),
            0
        );
        assert_eq!(
            eval_absolute(
                &eval_mod,
                &Expr::binary(BinaryOp::Lt, Expr::Integer(3), Expr::Integer(5))
            )
            .unwrap(),
            -1
        );
        assert_eq!(
            eval_absolute(
                &eval_mod,
                &Expr::binary(BinaryOp::Gt, Expr::Integer(3), Expr::Integer(5))
            )
            .unwrap(),
            0
        );
        assert_eq!(
            eval_absolute(
                &eval_mod,
                &Expr::binary(BinaryOp::Le, Expr::Integer(5), Expr::Integer(5))
            )
            .unwrap(),
            -1
        );
        assert_eq!(
            eval_absolute(
                &eval_mod,
                &Expr::binary(BinaryOp::Ge, Expr::Integer(3), Expr::Integer(5))
            )
            .unwrap(),
            0
        );
    }
}
