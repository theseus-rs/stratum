//! The two-pass layout and relaxation engine.
//!
//! Call [`lay_out`] or [`lay_out_with`] to compute a [`Layout`] without mutating the module,
//! or [`lay_out_and_apply`] to also apply materialized data values and generated [`Fixup`]s
//! back onto the [`AsmModule`]. Instruction sizing is delegated to [`InstructionSizer`] using
//! the previous pass's [`LayoutContext`].

use crate::alloc_prelude::*;
use crate::error::{Error, Result};
use crate::relocs::{LayoutOptions, folded_section_differences, generate_fixups};
use crate::size::InstructionSizer;
use stratum_asm::{
    Align, AsmItem, AsmItemId, AsmModule, AsmSectionId, AsmSymbolId, Data, DataValue, Fixup,
};

/// The maximum number of relaxation passes before layout is declared non-convergent.
const MAX_PASSES: u32 = 64;

/// The resolved value of a defined label after layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SymbolValue {
    /// Section that defines the label.
    pub section: AsmSectionId,
    /// Byte offset of the label within its section.
    pub offset: u64,
}

/// The result of laying out an [`AsmModule`].
///
/// Every section, item, and defined label is resolved to a byte offset, and every relocatable
/// data value has a generated [`Fixup`]. All maps are keyed by the module's own ids.
#[derive(Debug, Clone)]
pub struct Layout {
    /// Total byte size of each section.
    pub section_sizes: BTreeMap<AsmSectionId, u64>,
    /// Byte offset of each item within its section.
    pub item_offsets: BTreeMap<AsmItemId, u64>,
    /// Resolved value of each defined label.
    pub symbol_values: BTreeMap<AsmSymbolId, SymbolValue>,
    /// Fixups generated for relocatable data values.
    pub fixups: Vec<Fixup>,
    /// Integer data expressions folded after section-relative symbol values became known.
    ///
    /// Entries are keyed by the containing item and the value's index within that item's
    /// [`Data::values`]. Keeping these values in the immutable layout result lets object writers
    /// emit section-base-cancelling expressions without rewriting the source module.
    pub materialized_data_values: BTreeMap<(AsmItemId, usize), i128>,
}

/// Read-only view of the previous pass's layout, handed to an [`InstructionSizer`].
///
/// During the first pass the offset and symbol maps are empty; on later passes they hold the
/// offsets and label values computed by the immediately preceding pass.
#[derive(Debug)]
pub struct LayoutContext<'a> {
    module: &'a AsmModule,
    item_offsets: &'a BTreeMap<AsmItemId, u64>,
    symbol_values: &'a BTreeMap<AsmSymbolId, SymbolValue>,
    iteration: u32,
}

impl LayoutContext<'_> {
    /// The module being laid out.
    #[must_use]
    pub fn module(&self) -> &AsmModule {
        self.module
    }

    /// The zero-based index of the current relaxation pass.
    #[must_use]
    pub fn iteration(&self) -> u32 {
        self.iteration
    }

    /// The previous pass's byte offset for `item`, if it has one yet.
    #[must_use]
    pub fn item_offset(&self, item: AsmItemId) -> Option<u64> {
        self.item_offsets.get(&item).copied()
    }

    /// The previous pass's resolved value for `symbol`, if it is a defined label.
    #[must_use]
    pub fn symbol_value(&self, symbol: AsmSymbolId) -> Option<SymbolValue> {
        self.symbol_values.get(&symbol).copied()
    }
}

#[derive(Debug, Default)]
struct Pass {
    item_offsets: BTreeMap<AsmItemId, u64>,
    symbol_values: BTreeMap<AsmSymbolId, SymbolValue>,
    section_sizes: BTreeMap<AsmSectionId, u64>,
}

/// Lays out `module` using `sizer`, generating absolute fixups for relocatable data values.
///
/// # Errors
///
/// Returns [`Error::OffsetOverflow`] if an offset overflows, [`Error::NonConvergent`] if
/// relaxation never settles, [`Error::UnknownItem`] if a section references a missing item, or a
/// folding error from a malformed constant data value.
pub fn lay_out(module: &AsmModule, sizer: &dyn InstructionSizer) -> Result<Layout> {
    lay_out_with(module, sizer, LayoutOptions::default())
}

/// Lays out `module` using `sizer` and the relocation policy in `options`.
///
/// # Errors
///
/// Returns the same errors as [`lay_out`].
pub fn lay_out_with(
    module: &AsmModule,
    sizer: &dyn InstructionSizer,
    options: LayoutOptions,
) -> Result<Layout> {
    let pass = relax(module, sizer)?;
    let fixups = generate_fixups(module, &pass.item_offsets, &pass.symbol_values, options)?;
    let materialized_data_values = folded_section_differences(module, &pass.symbol_values)?
        .into_iter()
        .map(|(item, value_index, value)| ((item, value_index), value))
        .collect::<BTreeMap<_, _>>();
    Ok(Layout {
        section_sizes: pass.section_sizes,
        item_offsets: pass.item_offsets,
        symbol_values: pass.symbol_values,
        fixups,
        materialized_data_values,
    })
}

/// Lays out `module` and applies the generated fixups back into it.
///
/// # Errors
///
/// Returns the same errors as [`lay_out`], or [`Error::FixupRejected`] if the module rejects a
/// generated fixup.
pub fn lay_out_and_apply(module: &mut AsmModule, sizer: &dyn InstructionSizer) -> Result<Layout> {
    let layout = lay_out(module, sizer)?;
    apply_materialized_data_values(module, &layout)?;
    let mips32 = module
        .target()
        .spec
        .is_some_and(|spec| spec.arch == stratum_oir::Architecture::Mips);
    for fixup in &layout.fixups {
        let id = module.add_fixup(fixup.clone())?;
        if mips32 && fixup.kind == stratum_oir::RelocKind::Other(39) {
            module.set_fixup_explicit_addend(id, false)?;
        }
    }
    Ok(layout)
}

fn apply_materialized_data_values(module: &mut AsmModule, layout: &Layout) -> Result<()> {
    for (&(item_id, value_index), &value) in &layout.materialized_data_values {
        let Some(AsmItem::Data(data)) = module.get_item_mut(item_id) else {
            return Err(Error::UnknownItem);
        };
        let Some(DataValue::Integer { value: expr, .. }) = data.values.get_mut(value_index) else {
            return Err(Error::UnknownItem);
        };
        *expr = stratum_asm::Expr::Integer(value);
    }
    Ok(())
}

fn relax(module: &AsmModule, sizer: &dyn InstructionSizer) -> Result<Pass> {
    let mut previous: Option<Pass> = None;
    let mut iteration = 0;
    while iteration < MAX_PASSES {
        let pass = compute_pass(module, sizer, previous.as_ref(), iteration)?;
        if let Some(prior) = &previous
            && prior.item_offsets == pass.item_offsets
            && prior.section_sizes == pass.section_sizes
        {
            return Ok(pass);
        }
        previous = Some(pass);
        iteration += 1;
    }
    Err(Error::NonConvergent)
}

fn compute_pass(
    module: &AsmModule,
    sizer: &dyn InstructionSizer,
    previous: Option<&Pass>,
    iteration: u32,
) -> Result<Pass> {
    let empty_offsets = BTreeMap::new();
    let empty_values = BTreeMap::new();
    let (prior_offsets, prior_values) = match previous {
        Some(prior) => (&prior.item_offsets, &prior.symbol_values),
        None => (&empty_offsets, &empty_values),
    };
    let ctx = LayoutContext {
        module,
        item_offsets: prior_offsets,
        symbol_values: prior_values,
        iteration,
    };

    let mut pass = Pass::default();
    for (section_id, section) in module.sections() {
        let mut offset = 0_u64;
        for &item_id in &section.items {
            pass.item_offsets.insert(item_id, offset);
            let item = module.get_item(item_id).ok_or(Error::UnknownItem)?;
            let size = item_size(item, section_id, offset, sizer, &ctx, &mut pass)?;
            offset = offset.checked_add(size).ok_or(Error::OffsetOverflow)?;
        }
        pass.section_sizes.insert(section_id, offset);
    }
    Ok(pass)
}

fn item_size(
    item: &AsmItem,
    section_id: AsmSectionId,
    offset: u64,
    sizer: &dyn InstructionSizer,
    ctx: &LayoutContext<'_>,
    pass: &mut Pass,
) -> Result<u64> {
    let size = match item {
        AsmItem::Label(symbol) => {
            pass.symbol_values.insert(
                *symbol,
                SymbolValue {
                    section: section_id,
                    offset,
                },
            );
            0
        }
        AsmItem::Instruction(instruction) => sizer.size(instruction, ctx),
        AsmItem::Data(data) => data_size(data)?,
        AsmItem::Align(align) => align_padding(offset, *align)?,
        AsmItem::OpaqueBytes(bytes) => byte_len(bytes),
        AsmItem::Directive(_) | AsmItem::FileLine(_) => 0,
    };
    Ok(size)
}

fn data_size(data: &Data) -> Result<u64> {
    let mut total = 0_u64;
    for value in &data.values {
        let size = match value {
            DataValue::Bytes(bytes) => byte_len(bytes),
            DataValue::Integer { width, .. } => u64::from(*width),
            DataValue::ZeroFill(count) => *count,
        };
        total = total.checked_add(size).ok_or(Error::OffsetOverflow)?;
    }
    Ok(total)
}

fn align_padding(offset: u64, align: Align) -> Result<u64> {
    if align.bytes <= 1 {
        return Ok(0);
    }
    let remainder = offset
        .checked_rem(align.bytes)
        .ok_or(Error::OffsetOverflow)?;
    if remainder == 0 {
        return Ok(0);
    }
    Ok(align.bytes - remainder)
}

fn byte_len(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::{
        Error, Layout, SymbolValue, apply_materialized_data_values, lay_out, lay_out_and_apply,
        lay_out_with,
    };
    use crate::alloc_prelude::*;
    use crate::engine::LayoutContext;
    use crate::relocs::LayoutOptions;
    use crate::size::{DefaultSizer, InstructionSizer};
    use stratum_asm::{
        Align, AsmItem, AsmItemId, AsmModule, AsmSection, AsmSectionId, AsmSymbol, AsmSymbolId,
        BinaryOp, Data, DataValue, Directive, Expr, FileLine, Instruction, InstructionEncoding,
    };
    use stratum_diagnostics::{FileId, Span};
    use stratum_oir::{
        RelocKind, SectionFlags, SectionKind, SymbolBinding, SymbolFlags, SymbolKind, TargetSpec,
    };

    fn span() -> Span {
        Span::point(FileId::from_raw(0), 0)
    }

    fn new_module() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::x86_64())
    }

    fn text_section(module: &mut AsmModule) -> AsmSectionId {
        let name = module.intern(".text").unwrap();
        module
            .add_section(AsmSection::new(
                name,
                SectionKind::Text,
                16,
                SectionFlags::code(),
            ))
            .unwrap()
    }

    fn add(module: &mut AsmModule, section: AsmSectionId, item: AsmItem) -> AsmItemId {
        module.add_item(section, item, span()).unwrap()
    }

    fn label(module: &mut AsmModule, section: AsmSectionId, name: &str) -> AsmSymbolId {
        let interned = module.intern(name).unwrap();
        module
            .add_symbol(AsmSymbol {
                name: interned,
                section: Some(section),
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap()
    }

    fn encoded(module: &mut AsmModule, mnemonic: &str, bytes: Vec<u8>) -> Instruction {
        let name = module.intern(mnemonic).unwrap();
        let mut instruction = Instruction::new(0, name);
        instruction.encoding = Some(InstructionEncoding {
            bytes,
            canonical: true,
        });
        instruction
    }

    #[test]
    fn lays_out_mixed_items_with_correct_offsets_and_size() {
        let mut module = new_module();
        let section = text_section(&mut module);
        let d0 = add(
            &mut module,
            section,
            AsmItem::Data(Data::bytes(vec![0, 1, 2])),
        );
        let align = add(
            &mut module,
            section,
            AsmItem::Align(Align {
                bytes: 4,
                fill: None,
            }),
        );
        let here = label(&mut module, section, "here");
        let lbl = add(&mut module, section, AsmItem::Label(here));
        let word = add(
            &mut module,
            section,
            AsmItem::Data(Data {
                values: vec![DataValue::Integer {
                    value: Expr::Integer(0x1122),
                    width: 2,
                }],
            }),
        );
        let multi = add(
            &mut module,
            section,
            AsmItem::Data(Data {
                values: vec![
                    DataValue::Bytes(vec![0xAA]),
                    DataValue::ZeroFill(2),
                    DataValue::Integer {
                        value: Expr::Integer(5),
                        width: 1,
                    },
                ],
            }),
        );
        let inst = encoded(&mut module, "movl", vec![0xB8, 0, 0]);
        let code = add(&mut module, section, AsmItem::Instruction(inst));
        let bare_name = module.intern("nop").unwrap();
        let bare = add(
            &mut module,
            section,
            AsmItem::Instruction(Instruction::new(0, bare_name)),
        );
        let opaque = add(&mut module, section, AsmItem::OpaqueBytes(vec![0xDE, 0xAD]));
        let dir_name = module.intern(".loc").unwrap();
        let directive = add(
            &mut module,
            section,
            AsmItem::Directive(Directive {
                name: dir_name,
                args: Vec::new(),
            }),
        );
        let file_line = add(
            &mut module,
            section,
            AsmItem::FileLine(FileLine {
                file: 1,
                line: 2,
                column: 3,
            }),
        );

        let layout = lay_out(&module, &DefaultSizer).unwrap();

        assert_eq!(layout.item_offsets.get(&d0).copied(), Some(0));
        assert_eq!(layout.item_offsets.get(&align).copied(), Some(3));
        assert_eq!(layout.item_offsets.get(&lbl).copied(), Some(4));
        assert_eq!(layout.item_offsets.get(&word).copied(), Some(4));
        assert_eq!(layout.item_offsets.get(&multi).copied(), Some(6));
        assert_eq!(layout.item_offsets.get(&code).copied(), Some(10));
        assert_eq!(layout.item_offsets.get(&bare).copied(), Some(13));
        assert_eq!(layout.item_offsets.get(&opaque).copied(), Some(13));
        assert_eq!(layout.item_offsets.get(&directive).copied(), Some(15));
        assert_eq!(layout.item_offsets.get(&file_line).copied(), Some(15));
        assert_eq!(
            layout.symbol_values.get(&here).copied(),
            Some(SymbolValue { section, offset: 4 })
        );
        assert_eq!(layout.section_sizes.get(&section).copied(), Some(15));
        assert_eq!(layout.fixups, [] as [stratum_asm::Fixup; 0]);
    }

    #[test]
    fn alignment_padding_covers_all_cases() {
        let mut module = new_module();
        let section = text_section(&mut module);
        add(
            &mut module,
            section,
            AsmItem::Data(Data::bytes(vec![0, 1, 2])),
        );
        add(
            &mut module,
            section,
            AsmItem::Align(Align {
                bytes: 4,
                fill: None,
            }),
        );
        add(
            &mut module,
            section,
            AsmItem::Align(Align {
                bytes: 4,
                fill: Some(0xCC),
            }),
        );
        add(
            &mut module,
            section,
            AsmItem::Align(Align {
                bytes: 1,
                fill: None,
            }),
        );
        add(&mut module, section, AsmItem::Data(Data::bytes(vec![9])));

        let layout = lay_out(&module, &DefaultSizer).unwrap();
        assert_eq!(layout.section_sizes.get(&section).copied(), Some(5));
    }

    #[test]
    fn generates_fixups_for_unresolved_symbols() {
        let mut module = new_module();
        let section = text_section(&mut module);
        let external = module.intern("external").unwrap();
        let here_name = module.intern("here").unwrap();
        let there_name = module.intern("there").unwrap();
        let here = label(&mut module, section, "here");
        let there = label(&mut module, section, "there");
        add(&mut module, section, AsmItem::Label(here));
        let item = add(
            &mut module,
            section,
            AsmItem::Data(Data {
                values: vec![
                    DataValue::Bytes(vec![1, 2]),
                    DataValue::ZeroFill(2),
                    DataValue::Integer {
                        value: Expr::Symbol(external),
                        width: 4,
                    },
                    DataValue::Integer {
                        value: Expr::Symbol(external),
                        width: 8,
                    },
                    DataValue::Integer {
                        value: Expr::Integer(7),
                        width: 4,
                    },
                ],
            }),
        );
        add(&mut module, section, AsmItem::Label(there));
        // A same-section label difference folds to a constant and needs no fixup.
        add(
            &mut module,
            section,
            AsmItem::Data(Data {
                values: vec![DataValue::Integer {
                    value: Expr::binary(
                        BinaryOp::Sub,
                        Expr::Symbol(there_name),
                        Expr::Symbol(here_name),
                    ),
                    width: 8,
                }],
            }),
        );

        let layout = lay_out(&module, &DefaultSizer).unwrap();
        assert_eq!(layout.fixups.len(), 2);
        let first = layout.fixups.first().unwrap();
        assert_eq!(first.item, item);
        assert_eq!(first.section, section);
        assert_eq!(first.offset, 4);
        assert_eq!(first.width, 4);
        assert_eq!(first.kind, RelocKind::Absolute32);
        assert_eq!(first.target, Expr::Symbol(external));
        let second = layout.fixups.get(1).unwrap();
        assert_eq!(second.offset, 8);
        assert_eq!(second.width, 8);
        assert_eq!(second.kind, RelocKind::Absolute64);
    }

    #[test]
    fn pc_relative_option_selects_relative_kinds() {
        let mut module = new_module();
        let section = text_section(&mut module);
        let external = module.intern("external").unwrap();
        add(
            &mut module,
            section,
            AsmItem::Data(Data {
                values: vec![DataValue::Integer {
                    value: Expr::Symbol(external),
                    width: 4,
                }],
            }),
        );

        let options = LayoutOptions { pc_relative: true };
        let layout = lay_out_with(&module, &DefaultSizer, options).unwrap();
        assert_eq!(layout.fixups.len(), 1);
        assert_eq!(layout.fixups.first().unwrap().kind, RelocKind::Relative32);
    }

    #[test]
    fn applies_generated_fixups_to_the_module() {
        let mut module = new_module();
        let section = text_section(&mut module);
        let external = module.intern("external").unwrap();
        add(
            &mut module,
            section,
            AsmItem::Data(Data {
                values: vec![DataValue::Integer {
                    value: Expr::Symbol(external),
                    width: 8,
                }],
            }),
        );

        let layout = lay_out_and_apply(&mut module, &DefaultSizer).unwrap();
        assert_eq!(layout.fixups.len(), 1);
        assert_eq!(module.fixup_count(), 1);
    }

    #[test]
    fn applying_layout_materializes_same_section_differences() {
        let mut module = new_module();
        let section = text_section(&mut module);
        let start_name = module.intern("start").unwrap();
        let end_name = module.intern("end").unwrap();
        let start = label(&mut module, section, "start");
        let end = label(&mut module, section, "end");
        add(&mut module, section, AsmItem::Label(start));
        add(
            &mut module,
            section,
            AsmItem::Data(Data::bytes(vec![0; 12])),
        );
        add(&mut module, section, AsmItem::Label(end));
        let difference = add(
            &mut module,
            section,
            AsmItem::Data(Data {
                values: vec![DataValue::Integer {
                    value: Expr::binary(
                        BinaryOp::Sub,
                        Expr::Symbol(end_name),
                        Expr::Symbol(start_name),
                    ),
                    width: 8,
                }],
            }),
        );

        let layout = lay_out_and_apply(&mut module, &DefaultSizer).unwrap();
        assert_eq!(layout.fixups, [] as [stratum_asm::Fixup; 0]);
        assert!(matches!(
            module.item(difference),
            AsmItem::Data(Data { values })
                if matches!(values.first(), Some(DataValue::Integer {
                    value: Expr::Integer(12),
                    width: 8
                }))
        ));
    }

    #[test]
    fn applying_layout_normalizes_mips32_dtprel_rel_addends() {
        let mut module = AsmModule::from_target_spec(TargetSpec::mips());
        let section_name = module.intern(".data").unwrap();
        let section = module
            .add_section(AsmSection::new(
                section_name,
                SectionKind::Data,
                4,
                SectionFlags::data(),
            ))
            .unwrap();
        let target = module.intern("tls").unwrap();
        let modifier = module.intern("dtprel").unwrap();
        let item = add(
            &mut module,
            section,
            AsmItem::Data(Data {
                values: vec![DataValue::Integer {
                    value: Expr::reloc_modifier(
                        modifier,
                        Expr::binary(BinaryOp::Add, Expr::Symbol(target), Expr::Integer(4)),
                    ),
                    width: 4,
                }],
            }),
        );

        let layout = lay_out_and_apply(&mut module, &DefaultSizer).unwrap();
        assert_eq!(layout.materialized_data_values.get(&(item, 0)), None);
        assert!(matches!(
            module.item(item),
            AsmItem::Data(Data { values })
                if matches!(values.first(), Some(DataValue::Integer {
                    value: Expr::RelocModifier { .. },
                    width: 4,
                }))
        ));
        let (id, fixup) = module.fixups().next().unwrap();
        assert_eq!((fixup.kind, fixup.addend), (RelocKind::Other(39), 4));
        assert_eq!(module.fixup_explicit_addend(id), Some(false));
    }

    #[test]
    fn materialization_rejects_stale_item_and_value_references() {
        let mut module = new_module();
        let section = text_section(&mut module);
        let bytes = add(&mut module, section, AsmItem::Data(Data::bytes(vec![0])));
        let mut layout = Layout {
            section_sizes: BTreeMap::new(),
            item_offsets: BTreeMap::new(),
            symbol_values: BTreeMap::new(),
            fixups: Vec::new(),
            materialized_data_values: BTreeMap::from([((bytes, 0), 1)]),
        };
        assert_eq!(
            apply_materialized_data_values(&mut module, &layout).unwrap_err(),
            Error::UnknownItem
        );

        let opaque = add(&mut module, section, AsmItem::OpaqueBytes(vec![0]));
        layout.materialized_data_values = BTreeMap::from([((opaque, 0), 1)]);
        assert_eq!(
            apply_materialized_data_values(&mut module, &layout).unwrap_err(),
            Error::UnknownItem
        );
    }

    struct ShrinkingSizer {
        label: AsmSymbolId,
        probe: AsmItemId,
        threshold: u64,
    }

    impl InstructionSizer for ShrinkingSizer {
        fn size(&self, _instruction: &Instruction, ctx: &LayoutContext<'_>) -> u64 {
            let _module = ctx.module();
            let _iteration = ctx.iteration();
            let _probe = ctx.item_offset(self.probe);
            match ctx.symbol_value(self.label) {
                Some(value) if value.offset <= self.threshold => 2,
                _ => 8,
            }
        }
    }

    #[test]
    fn relaxation_converges_with_a_shrinking_sizer() {
        let mut module = new_module();
        let section = text_section(&mut module);
        let mnemonic = module.intern("br").unwrap();
        let branch = add(
            &mut module,
            section,
            AsmItem::Instruction(Instruction::new(0, mnemonic)),
        );
        add(&mut module, section, AsmItem::Data(Data::bytes(vec![0; 8])));
        let target = label(&mut module, section, "target");
        add(&mut module, section, AsmItem::Label(target));

        let sizer = ShrinkingSizer {
            label: target,
            probe: branch,
            threshold: 16,
        };
        let layout = lay_out(&module, &sizer).unwrap();
        // Branch shrinks 8 -> 2, so the target settles at offset 10.
        assert_eq!(
            layout.symbol_values.get(&target).copied(),
            Some(SymbolValue {
                section,
                offset: 10
            })
        );
        assert_eq!(layout.item_offsets.get(&branch).copied(), Some(0));

        // With a tighter threshold, the branch stays at its unshrunk 8-byte size.
        let non_shrinking = ShrinkingSizer {
            label: target,
            probe: branch,
            threshold: 0,
        };
        let wide_layout = lay_out(&module, &non_shrinking).unwrap();
        assert_eq!(
            wide_layout.symbol_values.get(&target).copied(),
            Some(SymbolValue {
                section,
                offset: 16
            })
        );
    }

    struct OscillatingSizer;

    impl InstructionSizer for OscillatingSizer {
        fn size(&self, _instruction: &Instruction, ctx: &LayoutContext<'_>) -> u64 {
            if ctx.iteration().is_multiple_of(2) {
                4
            } else {
                8
            }
        }
    }

    #[test]
    fn relaxation_reports_non_convergence() {
        let mut module = new_module();
        let section = text_section(&mut module);
        let mnemonic = module.intern("br").unwrap();
        add(
            &mut module,
            section,
            AsmItem::Instruction(Instruction::new(0, mnemonic)),
        );

        assert_eq!(
            lay_out(&module, &OscillatingSizer).unwrap_err(),
            Error::NonConvergent
        );
    }

    struct HugeSizer;

    impl InstructionSizer for HugeSizer {
        fn size(&self, _instruction: &Instruction, _ctx: &LayoutContext<'_>) -> u64 {
            u64::MAX
        }
    }

    #[test]
    fn detects_offset_overflow() {
        let mut module = new_module();
        let section = text_section(&mut module);
        let mnemonic = module.intern("big").unwrap();
        add(
            &mut module,
            section,
            AsmItem::Instruction(Instruction::new(0, mnemonic)),
        );
        add(
            &mut module,
            section,
            AsmItem::Instruction(Instruction::new(0, mnemonic)),
        );

        assert_eq!(
            lay_out(&module, &HugeSizer).unwrap_err(),
            Error::OffsetOverflow
        );
    }

    #[test]
    fn layout_is_cloneable_and_debuggable() {
        let mut module = new_module();
        let section = text_section(&mut module);
        add(&mut module, section, AsmItem::Data(Data::bytes(vec![1])));
        let layout: Layout = lay_out(&module, &DefaultSizer).unwrap();
        let cloned = layout.clone();
        assert_eq!(cloned.section_sizes, layout.section_sizes);
        assert_ne!(format!("{layout:?}"), "");
    }

    #[test]
    fn applying_layout_keeps_non_dtprel_mips32_fixups_unchanged() {
        let mut module = AsmModule::from_target_spec(TargetSpec::mips());
        let section_name = module.intern(".data").unwrap();
        let section = module
            .add_section(AsmSection::new(
                section_name,
                SectionKind::Data,
                4,
                SectionFlags::data(),
            ))
            .unwrap();
        let external = module.intern("external").unwrap();
        add(
            &mut module,
            section,
            AsmItem::Data(Data {
                values: vec![DataValue::Integer {
                    value: Expr::Symbol(external),
                    width: 4,
                }],
            }),
        );

        let layout = lay_out_and_apply(&mut module, &DefaultSizer).unwrap();
        assert_eq!(layout.fixups.len(), 1);
        assert_eq!(layout.fixups.first().unwrap().kind, RelocKind::Absolute32);
        assert_eq!(module.fixup_count(), 1);
    }
}
