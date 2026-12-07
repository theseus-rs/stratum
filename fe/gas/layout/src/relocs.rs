//! Relocation-kind selection and fixup generation.

use crate::alloc_prelude::*;
use crate::engine::SymbolValue;
use crate::error::{Error, Result};
use crate::fold::{RelocFold, reloc_fold};
use stratum_arena::Symbol;
use stratum_asm::{
    AsmItem, AsmItemId, AsmModule, AsmSectionId, AsmSymbolId, BinaryOp, DataValue, Expr, Fixup,
    UnaryOp,
};
use stratum_oir::{Architecture, RelocKind};

/// Policy controlling how generated fixups are classified.
#[derive(Debug, Clone, Copy, Default)]
pub struct LayoutOptions {
    /// When set, relocatable data values are treated as PC-relative references.
    pub pc_relative: bool,
}

/// Selects a neutral [`RelocKind`] from a field `width` and whether it is `pc_relative`.
///
/// Width `8` maps to a 64-bit kind and width `4` to a 32-bit kind. Any other width defaults to
/// the corresponding 32-bit kind ([`RelocKind::Relative32`] when PC-relative, otherwise
/// [`RelocKind::Absolute32`]); per-ISA encoders can refine these once they own encoding.
#[must_use]
pub fn reloc_kind(width: u8, pc_relative: bool) -> RelocKind {
    if pc_relative {
        match width {
            8 => RelocKind::Relative64,
            _ => RelocKind::Relative32,
        }
    } else {
        match width {
            8 => RelocKind::Absolute64,
            _ => RelocKind::Absolute32,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ModifiedDataRelocation {
    modifier: Symbol,
    symbol: Symbol,
    addend: i128,
}

fn specialize_data_relocation(
    module: &AsmModule,
    target: Expr,
    width: u8,
    default_kind: RelocKind,
    addend: i64,
) -> Result<(Expr, RelocKind, i64)> {
    let Some(architecture) = module.target().spec.map(|spec| spec.arch) else {
        return Ok((target, default_kind, addend));
    };
    if !matches!(
        architecture,
        Architecture::X86_64 | Architecture::Mips | Architecture::Mips64
    ) {
        return Ok((target, default_kind, addend));
    }
    let Some(relocation) = modified_data_relocation(&target)? else {
        if contains_relocation_modifier(&target) {
            return Err(Error::UnsupportedRelocation);
        }
        return Ok((target, default_kind, addend));
    };
    let modifier_name = module
        .resolve(relocation.modifier)
        .map_err(|_| Error::UnsupportedRelocation)?;
    let raw_kind = if architecture == Architecture::X86_64 {
        x86_64_data_relocation_type(modifier_name, width)
    } else {
        mips_data_relocation_type(architecture, modifier_name, width)
    }
    .ok_or(Error::UnsupportedRelocation)?;
    let modifier_addend = data_relocation_addend(module, width, relocation.addend)?;
    let addend = if width == 8
        && module
            .target()
            .spec
            .is_some_and(|spec| spec.arch == Architecture::X86_64)
    {
        addend.wrapping_add(modifier_addend)
    } else {
        addend
            .checked_add(modifier_addend)
            .ok_or(Error::OffsetOverflow)?
    };
    Ok((
        Expr::Symbol(relocation.symbol),
        RelocKind::Other(raw_kind),
        addend,
    ))
}

fn mips_data_relocation_type(architecture: Architecture, modifier: &str, width: u8) -> Option<u32> {
    if !modifier.eq_ignore_ascii_case("dtprel") {
        return None;
    }
    match (architecture, width) {
        (Architecture::Mips | Architecture::Mips64, 4) => Some(39),
        (Architecture::Mips64, 8) => Some(41),
        _ => None,
    }
}

fn data_relocation_addend(module: &AsmModule, width: u8, value: i128) -> Result<i64> {
    if width == 8
        && module
            .target()
            .spec
            .is_some_and(|spec| spec.arch == Architecture::X86_64)
    {
        let bytes = value.to_le_bytes();
        return Ok(i64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]));
    }
    i64::try_from(value).map_err(|_| Error::OffsetOverflow)
}

fn modified_data_relocation(expr: &Expr) -> Result<Option<ModifiedDataRelocation>> {
    match expr {
        Expr::RelocModifier { modifier, expr } => {
            let (symbol, addend) = symbol_with_integer_addend(expr)?;
            Ok(Some(ModifiedDataRelocation {
                modifier: *modifier,
                symbol,
                addend,
            }))
        }
        Expr::Binary {
            op: BinaryOp::Add,
            lhs,
            rhs,
        } => {
            if let Expr::Symbol(symbol) = lhs.as_ref()
                && let Some((modifier, addend)) = constant_relocation_modifier(rhs)
            {
                return Ok(Some(ModifiedDataRelocation {
                    modifier,
                    symbol: *symbol,
                    addend,
                }));
            }
            if let Expr::Symbol(symbol) = rhs.as_ref()
                && let Some((modifier, addend)) = constant_relocation_modifier(lhs)
            {
                return Ok(Some(ModifiedDataRelocation {
                    modifier,
                    symbol: *symbol,
                    addend,
                }));
            }
            if let Some(mut relocation) = modified_data_relocation(lhs)? {
                let Some(constant) = relocation_integer_constant(rhs) else {
                    return Err(Error::UnsupportedRelocation);
                };
                relocation.addend = relocation.addend.wrapping_add(constant);
                Ok(Some(relocation))
            } else if let Some(mut relocation) = modified_data_relocation(rhs)? {
                let Some(constant) = relocation_integer_constant(lhs) else {
                    return Err(Error::UnsupportedRelocation);
                };
                relocation.addend = relocation.addend.wrapping_add(constant);
                Ok(Some(relocation))
            } else {
                Ok(None)
            }
        }
        Expr::Binary {
            op: BinaryOp::Sub,
            lhs,
            rhs,
        } => {
            let Some(mut relocation) = modified_data_relocation(lhs)? else {
                return Ok(None);
            };
            let Some(constant) = relocation_integer_constant(rhs) else {
                return Err(Error::UnsupportedRelocation);
            };
            relocation.addend = relocation.addend.wrapping_sub(constant);
            Ok(Some(relocation))
        }
        _ => Ok(None),
    }
}

fn constant_relocation_modifier(expr: &Expr) -> Option<(Symbol, i128)> {
    let Expr::RelocModifier { modifier, expr } = expr else {
        return None;
    };
    Some((*modifier, relocation_integer_constant(expr)?))
}

fn symbol_with_integer_addend(expr: &Expr) -> Result<(Symbol, i128)> {
    match expr {
        Expr::Symbol(symbol) => Ok((*symbol, 0)),
        Expr::Binary {
            op: BinaryOp::Add,
            lhs,
            rhs,
        } => {
            if let Expr::Symbol(symbol) = lhs.as_ref()
                && let Some(addend) = relocation_integer_constant(rhs)
            {
                return Ok((*symbol, addend));
            }
            if let Expr::Symbol(symbol) = rhs.as_ref()
                && let Some(addend) = relocation_integer_constant(lhs)
            {
                return Ok((*symbol, addend));
            }
            Err(Error::UnsupportedRelocation)
        }
        Expr::Binary {
            op: BinaryOp::Sub,
            lhs,
            rhs,
        } => {
            if let Expr::Symbol(symbol) = lhs.as_ref()
                && let Some(addend) = relocation_integer_constant(rhs)
            {
                return Ok((*symbol, addend.wrapping_neg()));
            }
            Err(Error::UnsupportedRelocation)
        }
        _ => Err(Error::UnsupportedRelocation),
    }
}

fn relocation_integer_constant(expr: &Expr) -> Option<i128> {
    match expr {
        Expr::Integer(value) => Some(*value),
        Expr::Unary { op, expr } => {
            let value = relocation_integer_constant(expr)?;
            Some(apply_unary(*op, value))
        }
        Expr::Symbol(_)
        | Expr::SectionOffset { .. }
        | Expr::Binary { .. }
        | Expr::RelocModifier { .. } => None,
    }
}

fn contains_relocation_modifier(expr: &Expr) -> bool {
    match expr {
        Expr::RelocModifier { .. } => true,
        Expr::Unary { expr, .. } => contains_relocation_modifier(expr),
        Expr::Binary { lhs, rhs, .. } => {
            contains_relocation_modifier(lhs) || contains_relocation_modifier(rhs)
        }
        Expr::Integer(_) | Expr::Symbol(_) | Expr::SectionOffset { .. } => false,
    }
}

fn x86_64_data_relocation_type(modifier: &str, width: u8) -> Option<u32> {
    if modifier.eq_ignore_ascii_case("plt") {
        return (width == 4).then_some(4); // R_X86_64_PLT32
    }
    if modifier.eq_ignore_ascii_case("got") {
        return match width {
            4 => Some(3),  // R_X86_64_GOT32
            8 => Some(27), // R_X86_64_GOT64
            _ => None,
        };
    }
    if modifier.eq_ignore_ascii_case("gotpcrel") {
        return match width {
            4 => Some(9),  // R_X86_64_GOTPCREL
            8 => Some(28), // R_X86_64_GOTPCREL64
            _ => None,
        };
    }
    if modifier.eq_ignore_ascii_case("gotoff") {
        return (width == 8).then_some(25); // R_X86_64_GOTOFF64
    }
    if modifier.eq_ignore_ascii_case("gotplt") {
        return (width == 8).then_some(30); // R_X86_64_GOTPLT64
    }
    if modifier.eq_ignore_ascii_case("pltoff") {
        return (width == 8).then_some(31); // R_X86_64_PLTOFF64
    }
    if modifier.eq_ignore_ascii_case("tlsgd") {
        return (width == 4).then_some(19); // R_X86_64_TLSGD
    }
    if modifier.eq_ignore_ascii_case("tlsld") {
        return (width == 4).then_some(20); // R_X86_64_TLSLD
    }
    if modifier.eq_ignore_ascii_case("gottpoff") {
        return (width == 4).then_some(22); // R_X86_64_GOTTPOFF
    }
    if modifier.eq_ignore_ascii_case("dtpoff") {
        return match width {
            4 => Some(21), // R_X86_64_DTPOFF32
            8 => Some(17), // R_X86_64_DTPOFF64
            _ => None,
        };
    }
    if modifier.eq_ignore_ascii_case("tpoff") {
        return match width {
            4 => Some(23), // R_X86_64_TPOFF32
            8 => Some(18), // R_X86_64_TPOFF64
            _ => None,
        };
    }
    if modifier.eq_ignore_ascii_case("size") {
        return match width {
            4 => Some(32), // R_X86_64_SIZE32
            8 => Some(33), // R_X86_64_SIZE64
            _ => None,
        };
    }
    None
}

fn validate_data_relocation_width(module: &AsmModule, width: u8) -> Result<()> {
    if width < 4
        && module
            .target()
            .spec
            .is_some_and(|spec| matches!(spec.arch, Architecture::Mips | Architecture::Mips64))
    {
        Err(Error::UnsupportedRelocation)
    } else {
        Ok(())
    }
}

pub(crate) fn generate_fixups(
    module: &AsmModule,
    item_offsets: &BTreeMap<AsmItemId, u64>,
    symbol_values: &BTreeMap<AsmSymbolId, SymbolValue>,
    options: LayoutOptions,
) -> Result<Vec<Fixup>> {
    let absolute_names = absolute_name_values(module);
    let section_names = section_name_values(module, symbol_values);
    let resolve_absolute = |name: Symbol| absolute_names.get(&name).copied();
    let resolve_section = |name: Symbol| section_names.get(&name).copied();
    let mut fixups = Vec::new();
    for (section_id, section) in module.sections() {
        for &item_id in &section.items {
            let Some(AsmItem::Data(data)) = module.get_item(item_id) else {
                continue;
            };
            let mut inner = 0_u64;
            for value in &data.values {
                match value {
                    DataValue::Bytes(bytes) => {
                        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                        inner = inner.checked_add(len).ok_or(Error::OffsetOverflow)?;
                    }
                    DataValue::ZeroFill(count) => {
                        inner = inner.checked_add(*count).ok_or(Error::OffsetOverflow)?;
                    }
                    DataValue::Integer { value, width } => {
                        let folded_difference =
                            fold_section_difference(value, &resolve_absolute, &resolve_section)?;
                        let relocation = if matches!(value, Expr::SectionOffset { .. }) {
                            Some((value.clone(), 0_i64, options.pc_relative))
                        } else if folded_difference.is_some() {
                            None
                        } else {
                            let place = item_offsets
                                .get(&item_id)
                                .copied()
                                .ok_or(Error::UnknownItem)
                                .and_then(|base| {
                                    base.checked_add(inner).ok_or(Error::OffsetOverflow)
                                });
                            match classify_section_relocation(
                                value,
                                section_id,
                                place,
                                &resolve_absolute,
                                &resolve_section,
                            )? {
                                SectionRelocation::Absent => {
                                    match reloc_fold(value, &resolve_absolute)? {
                                        RelocFold::Const(_) => None,
                                        RelocFold::Symbol { symbol, addend } => {
                                            let addend =
                                                data_relocation_addend(module, *width, addend)?;
                                            Some((
                                                Expr::Symbol(symbol),
                                                addend,
                                                options.pc_relative,
                                            ))
                                        }
                                        RelocFold::Other if contains_relocation_modifier(value) => {
                                            Some((value.clone(), 0_i64, options.pc_relative))
                                        }
                                        RelocFold::Other => {
                                            return Err(Error::UnsupportedRelocation);
                                        }
                                    }
                                }
                                SectionRelocation::Constant => None,
                                SectionRelocation::Fixup {
                                    target,
                                    addend,
                                    pc_relative,
                                } => Some((target, addend, pc_relative)),
                                SectionRelocation::Other => {
                                    Some((value.clone(), 0_i64, options.pc_relative))
                                }
                            }
                        };
                        if let Some((target, addend, pc_relative)) = relocation {
                            validate_data_relocation_width(module, *width)?;
                            let kind = reloc_kind(*width, pc_relative);
                            let (target, kind, addend) =
                                specialize_data_relocation(module, target, *width, kind, addend)?;
                            fixups.push(Fixup {
                                section: section_id,
                                item: item_id,
                                offset: inner,
                                width: *width,
                                target,
                                kind,
                                addend,
                            });
                        }
                        inner = inner
                            .checked_add(u64::from(*width))
                            .ok_or(Error::OffsetOverflow)?;
                    }
                }
            }
        }
    }
    Ok(fixups)
}

fn absolute_name_values(module: &AsmModule) -> BTreeMap<Symbol, i128> {
    module
        .symbols()
        .filter_map(|(_, symbol)| symbol.absolute_value().map(|value| (symbol.name, value)))
        .collect()
}

fn section_name_values(
    module: &AsmModule,
    symbol_values: &BTreeMap<AsmSymbolId, SymbolValue>,
) -> BTreeMap<Symbol, SymbolValue> {
    let mut names = BTreeMap::new();
    // Section-relative `.set`/`.equ` aliases are definitions in the symbol arena but do not own
    // an `AsmItem::Label`. Seed those fixed offsets here so an expression such as `alias-.` can
    // cancel its section base. Real labels are inserted below from the computed layout and thus
    // override their provisional arena offsets after relaxation and alignment.
    for (_, symbol) in module.symbols() {
        if let Some(section) = symbol.section {
            names.insert(
                symbol.name,
                SymbolValue {
                    section,
                    offset: symbol.offset,
                },
            );
        }
    }
    for (id, value) in symbol_values {
        if let Some(symbol) = module.get_symbol(*id) {
            names.insert(symbol.name, *value);
        }
    }
    names
}

pub(crate) fn folded_section_differences(
    module: &AsmModule,
    symbol_values: &BTreeMap<AsmSymbolId, SymbolValue>,
) -> Result<Vec<(AsmItemId, usize, i128)>> {
    let absolute_names = absolute_name_values(module);
    let section_names = section_name_values(module, symbol_values);
    let resolve_absolute = |name: Symbol| absolute_names.get(&name).copied();
    let resolve_section = |name: Symbol| section_names.get(&name).copied();
    let mut folded = Vec::new();
    for (_, section) in module.sections() {
        for &item_id in &section.items {
            let Some(AsmItem::Data(data)) = module.get_item(item_id) else {
                continue;
            };
            for (value_index, value) in data.values.iter().enumerate() {
                let DataValue::Integer { value, .. } = value else {
                    continue;
                };
                if let Some(value) =
                    fold_section_difference(value, &resolve_absolute, &resolve_section)?
                {
                    folded.push((item_id, value_index, value));
                }
            }
        }
    }
    Ok(folded)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SectionFold {
    Absolute {
        value: i128,
        used_section_value: bool,
    },
    Relative {
        section: AsmSectionId,
        offset: i128,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LinearSectionExpr {
    constant: i128,
    symbol: Option<(Symbol, i128)>,
    section: Option<(AsmSectionId, i128)>,
    used_section: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SectionRelocation {
    Absent,
    Constant,
    Fixup {
        target: Expr,
        addend: i64,
        pc_relative: bool,
    },
    Other,
}

fn classify_section_relocation(
    expr: &Expr,
    current_section: AsmSectionId,
    place: Result<u64>,
    resolve_absolute: &dyn Fn(Symbol) -> Option<i128>,
    resolve_section: &dyn Fn(Symbol) -> Option<SymbolValue>,
) -> Result<SectionRelocation> {
    let Some(linear) = linearize_section_expr(expr, resolve_absolute, resolve_section) else {
        return Ok(if contains_section_offset(expr) {
            SectionRelocation::Other
        } else {
            SectionRelocation::Absent
        });
    };
    if !linear.used_section {
        return Ok(SectionRelocation::Absent);
    }
    Ok(match (linear.symbol, linear.section) {
        (None, None) => SectionRelocation::Constant,
        (None, Some((section, 1))) => SectionRelocation::Fixup {
            target: Expr::SectionOffset { section, offset: 0 },
            addend: relocation_addend(linear.constant),
            pc_relative: false,
        },
        (Some((symbol, 1)), None) => SectionRelocation::Fixup {
            target: Expr::Symbol(symbol),
            addend: relocation_addend(linear.constant),
            pc_relative: false,
        },
        (Some((symbol, 1)), Some((section, -1))) if section == current_section => {
            let place = place?;
            SectionRelocation::Fixup {
                target: Expr::Symbol(symbol),
                addend: relocation_addend(gas_add(linear.constant, i128::from(place))),
                pc_relative: true,
            }
        }
        _ => SectionRelocation::Other,
    })
}

fn relocation_addend(value: i128) -> i64 {
    gas_i64(value)
}

fn contains_section_offset(expr: &Expr) -> bool {
    match expr {
        Expr::SectionOffset { .. } => true,
        Expr::Unary { expr, .. } | Expr::RelocModifier { expr, .. } => {
            contains_section_offset(expr)
        }
        Expr::Binary { lhs, rhs, .. } => {
            contains_section_offset(lhs) || contains_section_offset(rhs)
        }
        Expr::Integer(_) | Expr::Symbol(_) => false,
    }
}

fn linearize_section_expr(
    expr: &Expr,
    resolve_absolute: &dyn Fn(Symbol) -> Option<i128>,
    resolve_section: &dyn Fn(Symbol) -> Option<SymbolValue>,
) -> Option<LinearSectionExpr> {
    linearize_section_expr_scaled(expr, 1, resolve_absolute, resolve_section)
}

/// Linearizes additive expressions while retaining positive symbol references as relocation
/// targets. A negatively used section-defined symbol is instead expanded to its section base and
/// offset, which is what turns GAS expressions such as `external - local_base` into a canonical
/// PC-relative relocation against `external`.
fn linearize_section_expr_scaled(
    expr: &Expr,
    scale: i128,
    resolve_absolute: &dyn Fn(Symbol) -> Option<i128>,
    resolve_section: &dyn Fn(Symbol) -> Option<SymbolValue>,
) -> Option<LinearSectionExpr> {
    match expr {
        Expr::Integer(value) => Some(linear_absolute(
            combine_absolute(BinaryOp::Mul, *value, scale),
            false,
        )),
        Expr::Symbol(symbol) => Some(if let Some(value) = resolve_absolute(*symbol) {
            linear_absolute(combine_absolute(BinaryOp::Mul, value, scale), false)
        } else if let Some(value) = resolve_section(*symbol) {
            if scale == 1 {
                LinearSectionExpr {
                    constant: 0,
                    symbol: Some((*symbol, 1)),
                    section: None,
                    used_section: true,
                }
            } else {
                LinearSectionExpr {
                    constant: combine_absolute(BinaryOp::Mul, i128::from(value.offset), scale),
                    symbol: None,
                    section: Some((value.section, scale)),
                    used_section: true,
                }
            }
        } else {
            LinearSectionExpr {
                constant: 0,
                symbol: Some((*symbol, scale)),
                section: None,
                used_section: false,
            }
        }),
        Expr::SectionOffset { section, offset } => Some(LinearSectionExpr {
            constant: combine_absolute(BinaryOp::Mul, i128::from(*offset), scale),
            symbol: None,
            section: Some((*section, scale)),
            used_section: true,
        }),
        Expr::RelocModifier { .. } => None,
        Expr::Unary {
            op: UnaryOp::Neg,
            expr,
        } => linearize_section_expr_scaled(
            expr,
            apply_unary(UnaryOp::Neg, scale),
            resolve_absolute,
            resolve_section,
        ),
        Expr::Unary {
            op: op @ (UnaryOp::BitNot | UnaryOp::LogicalNot),
            expr,
        } => {
            let value = linearize_section_expr_scaled(expr, 1, resolve_absolute, resolve_section)?;
            if scale == 1 && value.symbol.is_none() && value.section.is_none() {
                Some(linear_absolute(
                    apply_unary(*op, value.constant),
                    value.used_section,
                ))
            } else {
                None
            }
        }
        Expr::Binary { op, lhs, rhs } => match op {
            BinaryOp::Add | BinaryOp::Sub => {
                let left =
                    linearize_section_expr_scaled(lhs, scale, resolve_absolute, resolve_section)?;
                let right_scale = if *op == BinaryOp::Sub {
                    apply_unary(UnaryOp::Neg, scale)
                } else {
                    scale
                };
                let right = linearize_section_expr_scaled(
                    rhs,
                    right_scale,
                    resolve_absolute,
                    resolve_section,
                )?;
                merge_linear(left, right)
            }
            _ => {
                let left = linearize_section_expr(lhs, resolve_absolute, resolve_section)?;
                let right = linearize_section_expr(rhs, resolve_absolute, resolve_section)?;
                if left.symbol.is_none()
                    && left.section.is_none()
                    && right.symbol.is_none()
                    && right.section.is_none()
                {
                    Some(linear_absolute(
                        combine_absolute(
                            BinaryOp::Mul,
                            combine_absolute(*op, left.constant, right.constant),
                            scale,
                        ),
                        left.used_section || right.used_section,
                    ))
                } else {
                    None
                }
            }
        },
    }
}

const fn linear_absolute(value: i128, used_section: bool) -> LinearSectionExpr {
    LinearSectionExpr {
        constant: value,
        symbol: None,
        section: None,
        used_section,
    }
}

fn merge_linear(left: LinearSectionExpr, right: LinearSectionExpr) -> Option<LinearSectionExpr> {
    let LinearTermMerge::Merged(symbol) = merge_linear_term(left.symbol, right.symbol) else {
        return None;
    };
    let LinearTermMerge::Merged(section) = merge_linear_term(left.section, right.section) else {
        return None;
    };
    Some(LinearSectionExpr {
        constant: gas_add(left.constant, right.constant),
        symbol,
        section,
        used_section: left.used_section || right.used_section,
    })
}

enum LinearTermMerge<T> {
    Merged(Option<(T, i128)>),
    Conflict,
}

fn merge_linear_term<T: Copy + Eq>(
    left: Option<(T, i128)>,
    right: Option<(T, i128)>,
) -> LinearTermMerge<T> {
    match (left, right) {
        (None, term) | (term, None) => LinearTermMerge::Merged(term),
        (Some((left_term, left_coefficient)), Some((right_term, right_coefficient)))
            if left_term == right_term =>
        {
            let Some(coefficient) = left_coefficient.checked_add(right_coefficient) else {
                return LinearTermMerge::Conflict;
            };
            LinearTermMerge::Merged((coefficient != 0).then_some((left_term, coefficient)))
        }
        (Some(_), Some(_)) => LinearTermMerge::Conflict,
    }
}

/// Folds only expressions whose section bases provably cancel.
///
/// A section-defined symbol is not itself an absolute value in a relocatable object. Keeping it
/// as `Relative` prevents a bare `foo` (or `foo + 4`) from losing its relocation, while still
/// allowing expressions such as `end - start` when both labels belong to the same section.
fn fold_section_difference(
    expr: &Expr,
    resolve_absolute: &dyn Fn(Symbol) -> Option<i128>,
    resolve_section: &dyn Fn(Symbol) -> Option<SymbolValue>,
) -> Result<Option<i128>> {
    let Some(value) = fold_section_value(expr, resolve_absolute, resolve_section)? else {
        return Ok(None);
    };
    match value {
        SectionFold::Absolute {
            value,
            used_section_value: true,
        } => Ok(Some(value)),
        SectionFold::Absolute {
            used_section_value: false,
            ..
        }
        | SectionFold::Relative { .. } => Ok(None),
    }
}

fn fold_section_value(
    expr: &Expr,
    resolve_absolute: &dyn Fn(Symbol) -> Option<i128>,
    resolve_section: &dyn Fn(Symbol) -> Option<SymbolValue>,
) -> Result<Option<SectionFold>> {
    match expr {
        Expr::Integer(value) => Ok(Some(SectionFold::Absolute {
            value: *value,
            used_section_value: false,
        })),
        Expr::Symbol(name) => {
            if let Some(value) = resolve_absolute(*name) {
                Ok(Some(SectionFold::Absolute {
                    value,
                    used_section_value: false,
                }))
            } else {
                Ok(resolve_section(*name).map(|value| SectionFold::Relative {
                    section: value.section,
                    offset: i128::from(value.offset),
                }))
            }
        }
        Expr::SectionOffset { section, offset } => Ok(Some(SectionFold::Relative {
            section: *section,
            offset: i128::from(*offset),
        })),
        Expr::RelocModifier { .. } => Ok(None),
        Expr::Unary { op, expr } => {
            let Some(SectionFold::Absolute {
                value,
                used_section_value,
            }) = fold_section_value(expr, resolve_absolute, resolve_section)?
            else {
                return Ok(None);
            };
            Ok(Some(SectionFold::Absolute {
                value: apply_unary(*op, value),
                used_section_value,
            }))
        }
        Expr::Binary { op, lhs, rhs } => {
            let Some(left) = fold_section_value(lhs, resolve_absolute, resolve_section)? else {
                return Ok(None);
            };
            let Some(right) = fold_section_value(rhs, resolve_absolute, resolve_section)? else {
                return Ok(None);
            };
            Ok(combine_section_values(*op, left, right))
        }
    }
}

fn combine_section_values(
    op: BinaryOp,
    left: SectionFold,
    right: SectionFold,
) -> Option<SectionFold> {
    match (left, right) {
        (
            SectionFold::Absolute {
                value: left,
                used_section_value: left_used,
            },
            SectionFold::Absolute {
                value: right,
                used_section_value: right_used,
            },
        ) => Some(SectionFold::Absolute {
            value: combine_absolute(op, left, right),
            used_section_value: left_used || right_used,
        }),
        (SectionFold::Relative { section, offset }, SectionFold::Absolute { value, .. }) => {
            match op {
                BinaryOp::Add => Some(SectionFold::Relative {
                    section,
                    offset: gas_add(offset, value),
                }),
                BinaryOp::Sub => Some(SectionFold::Relative {
                    section,
                    offset: gas_sub(offset, value),
                }),
                BinaryOp::Eq => Some(SectionFold::Absolute {
                    value: 0,
                    used_section_value: true,
                }),
                BinaryOp::Ne => Some(SectionFold::Absolute {
                    value: -1,
                    used_section_value: true,
                }),
                _ => None,
            }
        }
        (SectionFold::Absolute { value, .. }, SectionFold::Relative { section, offset }) => {
            match op {
                BinaryOp::Add => Some(SectionFold::Relative {
                    section,
                    offset: gas_add(value, offset),
                }),
                BinaryOp::Eq => Some(SectionFold::Absolute {
                    value: 0,
                    used_section_value: true,
                }),
                BinaryOp::Ne => Some(SectionFold::Absolute {
                    value: -1,
                    used_section_value: true,
                }),
                _ => None,
            }
        }
        (
            SectionFold::Relative {
                section: left_section,
                offset: left_offset,
            },
            SectionFold::Relative {
                section: right_section,
                offset: right_offset,
            },
        ) => {
            if left_section != right_section {
                return None;
            }
            matches!(
                op,
                BinaryOp::Sub
                    | BinaryOp::Eq
                    | BinaryOp::Ne
                    | BinaryOp::Lt
                    | BinaryOp::Gt
                    | BinaryOp::Le
                    | BinaryOp::Ge
            )
            .then(|| SectionFold::Absolute {
                value: combine_absolute(op, left_offset, right_offset),
                used_section_value: true,
            })
        }
    }
}

fn apply_unary(op: UnaryOp, value: i128) -> i128 {
    match op {
        UnaryOp::Neg => value.wrapping_neg(),
        UnaryOp::BitNot => !value,
        UnaryOp::LogicalNot => i128::from(value == 0),
    }
}

fn combine_absolute(op: BinaryOp, left: i128, right: i128) -> i128 {
    let left = gas_i64(left);
    let right = gas_i64(right);
    match op {
        BinaryOp::Add => i128::from(left.wrapping_add(right)),
        BinaryOp::Sub => i128::from(left.wrapping_sub(right)),
        BinaryOp::Mul => i128::from(left.wrapping_mul(right)),
        BinaryOp::Div => i128::from(if right == 0 {
            left
        } else {
            left.wrapping_div(right)
        }),
        BinaryOp::Rem => i128::from(if right == 0 {
            0
        } else {
            left.wrapping_rem(right)
        }),
        BinaryOp::BitAnd => i128::from(left & right),
        BinaryOp::BitOr => i128::from(left | right),
        BinaryOp::BitXor => i128::from(left ^ right),
        BinaryOp::Shl => shift_amount(i128::from(right)).map_or(0, |amount| {
            i128::from(left.cast_unsigned().wrapping_shl(amount).cast_signed())
        }),
        BinaryOp::Shr => shift_amount(i128::from(right)).map_or(0, |amount| {
            i128::from(left.cast_unsigned().wrapping_shr(amount).cast_signed())
        }),
        BinaryOp::Eq => {
            if left == right {
                -1
            } else {
                0
            }
        }
        BinaryOp::Ne => {
            if left == right {
                0
            } else {
                -1
            }
        }
        BinaryOp::Lt => {
            if left < right {
                -1
            } else {
                0
            }
        }
        BinaryOp::Gt => {
            if left > right {
                -1
            } else {
                0
            }
        }
        BinaryOp::Le => {
            if left <= right {
                -1
            } else {
                0
            }
        }
        BinaryOp::Ge => {
            if left >= right {
                -1
            } else {
                0
            }
        }
    }
}

fn shift_amount(value: i128) -> Option<u32> {
    u32::try_from(value).ok().filter(|amount| *amount < 64)
}

fn gas_i64(value: i128) -> i64 {
    let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = value.to_le_bytes();
    i64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7])
}

fn gas_add(left: i128, right: i128) -> i128 {
    i128::from(gas_i64(left).wrapping_add(gas_i64(right)))
}

fn gas_sub(left: i128, right: i128) -> i128 {
    i128::from(gas_i64(left).wrapping_sub(gas_i64(right)))
}

#[cfg(test)]
mod tests {
    use super::{
        LayoutOptions, LinearSectionExpr, LinearTermMerge, SectionFold, SectionRelocation,
        absolute_name_values, apply_unary, classify_section_relocation, combine_absolute,
        combine_section_values, constant_relocation_modifier, contains_relocation_modifier,
        contains_section_offset, data_relocation_addend, fold_section_value, generate_fixups,
        linearize_section_expr, linearize_section_expr_scaled, merge_linear, merge_linear_term,
        mips_data_relocation_type, modified_data_relocation, reloc_kind,
        relocation_integer_constant, shift_amount, specialize_data_relocation,
        symbol_with_integer_addend, x86_64_data_relocation_type,
    };
    use crate::alloc_prelude::*;
    use stratum_asm::{
        AsmItem, AsmModule, AsmSection, AsmSectionId, AsmSymbol, AsmSymbolId, AsmTarget, BinaryOp,
        Data, DataValue, Expr, IsaFamily, UnaryOp,
    };
    use stratum_diagnostics::{FileId, Span};
    use stratum_oir::{
        Architecture, RelocKind, SectionFlags, SectionKind, SymbolBinding, SymbolFlags, SymbolKind,
        TargetSpec,
    };

    #[test]
    fn reloc_kind_covers_width_and_direction() {
        assert_eq!(reloc_kind(8, false), RelocKind::Absolute64);
        assert_eq!(reloc_kind(4, false), RelocKind::Absolute32);
        assert_eq!(reloc_kind(8, true), RelocKind::Relative64);
        assert_eq!(reloc_kind(4, true), RelocKind::Relative32);
        assert_eq!(reloc_kind(2, true), RelocKind::Relative32);
        assert_eq!(reloc_kind(1, false), RelocKind::Absolute32);
    }

    #[test]
    fn options_default_to_absolute() {
        assert!(!LayoutOptions::default().pc_relative);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the matrix deliberately exercises every private relocation-expression branch"
    )]
    fn modified_data_relocation_helpers_cover_every_expression_shape() {
        let mut symbols = AsmModule::from_target_spec(TargetSpec::x86_64());
        let symbol = symbols.intern("symbol").unwrap();
        let other = symbols.intern("other").unwrap();
        let modifier = symbols.intern("got").unwrap();

        let modified_symbol = Expr::reloc_modifier(modifier, Expr::Symbol(symbol));
        let modified_constant = Expr::reloc_modifier(modifier, Expr::Integer(9));
        assert_eq!(
            modified_data_relocation(&Expr::binary(
                BinaryOp::Add,
                modified_constant.clone(),
                Expr::Symbol(symbol),
            ))
            .unwrap()
            .unwrap()
            .addend,
            9
        );
        assert_eq!(
            modified_data_relocation(&Expr::binary(
                BinaryOp::Add,
                Expr::Symbol(symbol),
                modified_constant,
            ))
            .unwrap()
            .unwrap()
            .addend,
            9
        );
        assert_eq!(
            modified_data_relocation(&Expr::binary(
                BinaryOp::Add,
                modified_symbol.clone(),
                Expr::Integer(4),
            ))
            .unwrap()
            .unwrap()
            .addend,
            4
        );
        assert_eq!(
            modified_data_relocation(&Expr::binary(
                BinaryOp::Add,
                Expr::Integer(4),
                modified_symbol.clone(),
            ))
            .unwrap()
            .unwrap()
            .addend,
            4
        );
        assert_eq!(
            modified_data_relocation(&Expr::binary(
                BinaryOp::Sub,
                modified_symbol.clone(),
                Expr::Integer(4),
            ))
            .unwrap()
            .unwrap()
            .addend,
            -4
        );
        assert!(
            modified_data_relocation(&Expr::binary(
                BinaryOp::Add,
                Expr::Integer(1),
                Expr::Integer(2),
            ))
            .unwrap()
            .is_none()
        );
        assert!(
            modified_data_relocation(&Expr::binary(
                BinaryOp::Sub,
                Expr::Integer(1),
                Expr::Integer(2),
            ))
            .unwrap()
            .is_none()
        );
        for expression in [
            Expr::binary(BinaryOp::Add, modified_symbol.clone(), Expr::Symbol(other)),
            Expr::binary(BinaryOp::Add, Expr::Symbol(other), modified_symbol.clone()),
            Expr::binary(BinaryOp::Sub, modified_symbol.clone(), Expr::Symbol(other)),
        ] {
            assert_eq!(
                modified_data_relocation(&expression),
                Err(crate::Error::UnsupportedRelocation)
            );
        }

        assert!(constant_relocation_modifier(&Expr::Integer(1)).is_none());
        assert_eq!(
            symbol_with_integer_addend(&Expr::binary(
                BinaryOp::Add,
                Expr::Integer(3),
                Expr::Symbol(symbol),
            )),
            Ok((symbol, 3))
        );
        assert_eq!(
            symbol_with_integer_addend(&Expr::binary(
                BinaryOp::Sub,
                Expr::Symbol(symbol),
                Expr::Integer(3),
            )),
            Ok((symbol, -3))
        );
        for expression in [
            Expr::binary(BinaryOp::Add, Expr::Integer(1), Expr::Integer(2)),
            Expr::binary(BinaryOp::Sub, Expr::Integer(1), Expr::Integer(2)),
            Expr::Integer(1),
        ] {
            assert_eq!(
                symbol_with_integer_addend(&expression),
                Err(crate::Error::UnsupportedRelocation)
            );
        }
        assert_eq!(
            relocation_integer_constant(&Expr::unary(UnaryOp::Neg, Expr::Integer(7))),
            Some(-7)
        );
        assert!(relocation_integer_constant(&Expr::Symbol(symbol)).is_none());
        assert!(contains_relocation_modifier(&Expr::unary(
            UnaryOp::Neg,
            modified_symbol.clone()
        )));

        for (name, width, expected) in [
            ("plt", 4, Some(4)),
            ("got", 4, Some(3)),
            ("got", 8, Some(27)),
            ("got", 1, None),
            ("gotpcrel", 4, Some(9)),
            ("gotpcrel", 8, Some(28)),
            ("gotpcrel", 1, None),
            ("gotoff", 8, Some(25)),
            ("gotplt", 8, Some(30)),
            ("pltoff", 8, Some(31)),
            ("tlsgd", 4, Some(19)),
            ("tlsld", 4, Some(20)),
            ("gottpoff", 4, Some(22)),
            ("dtpoff", 4, Some(21)),
            ("dtpoff", 8, Some(17)),
            ("dtpoff", 1, None),
            ("tpoff", 4, Some(23)),
            ("tpoff", 8, Some(18)),
            ("tpoff", 1, None),
            ("size", 4, Some(32)),
            ("size", 8, Some(33)),
            ("size", 1, None),
            ("unknown", 8, None),
        ] {
            assert_eq!(x86_64_data_relocation_type(name, width), expected);
        }
        assert_eq!(
            mips_data_relocation_type(Architecture::Mips, "unknown", 4),
            None
        );
        assert_eq!(
            mips_data_relocation_type(Architecture::Mips, "dtprel", 8),
            None
        );
        assert_eq!(
            mips_data_relocation_type(Architecture::Mips64, "dtprel", 8),
            Some(41)
        );

        let no_spec = AsmModule::new(AsmTarget::new(IsaFamily::Other(7)));
        let plain = Expr::Integer(3);
        assert_eq!(
            specialize_data_relocation(&no_spec, plain.clone(), 4, RelocKind::Absolute32, 5),
            Ok((plain, RelocKind::Absolute32, 5))
        );
        assert_eq!(
            specialize_data_relocation(
                &symbols,
                Expr::unary(UnaryOp::Neg, modified_symbol),
                4,
                RelocKind::Absolute32,
                0,
            ),
            Err(crate::Error::UnsupportedRelocation)
        );
        assert_eq!(
            specialize_data_relocation(
                &symbols,
                Expr::reloc_modifier(modifier, Expr::Symbol(symbol)),
                8,
                RelocKind::Absolute64,
                1,
            ),
            Ok((Expr::Symbol(symbol), RelocKind::Other(27), 1))
        );
        let mut mips64 = AsmModule::from_target_spec(TargetSpec::mips64());
        let mips_symbol = mips64.intern("symbol").unwrap();
        let dtprel = mips64.intern("dtprel").unwrap();
        assert_eq!(
            specialize_data_relocation(
                &mips64,
                Expr::reloc_modifier(dtprel, Expr::Symbol(mips_symbol)),
                8,
                RelocKind::Absolute64,
                2,
            ),
            Ok((Expr::Symbol(mips_symbol), RelocKind::Other(41), 2))
        );
        assert_eq!(
            data_relocation_addend(&symbols, 8, i128::from(u64::MAX)),
            Ok(-1)
        );

        let section = AsmSectionId::from_raw(1);
        assert!(
            linearize_section_expr(
                &Expr::binary(
                    BinaryOp::Add,
                    Expr::Integer(1),
                    Expr::reloc_modifier(modifier, Expr::SectionOffset { section, offset: 0 }),
                ),
                &|_| None,
                &|_| None,
            )
            .is_none()
        );

        let mut overflow_module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let data_name = overflow_module.intern(".data").unwrap();
        let data_section = overflow_module
            .add_section(AsmSection::new(
                data_name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let item = overflow_module
            .add_item(
                data_section,
                AsmItem::Data(Data {
                    values: vec![DataValue::Integer {
                        value: Expr::binary(
                            BinaryOp::Add,
                            Expr::SectionOffset {
                                section: data_section,
                                offset: 0,
                            },
                            Expr::Integer(i128::MAX),
                        ),
                        width: 8,
                    }],
                }),
                Span::point(FileId::from_raw(0), 0),
            )
            .unwrap();
        let wrapping_fixup = generate_fixups(
            &overflow_module,
            &BTreeMap::from([(item, 0)]),
            &BTreeMap::new(),
            LayoutOptions::default(),
        )
        .unwrap();
        assert_eq!(wrapping_fixup.first().unwrap().addend, -1);
    }

    #[test]
    fn absolute_symbols_do_not_generate_fixups() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let section_name = module.intern(".data").unwrap();
        let section = module
            .add_section(AsmSection::new(
                section_name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let symbol_name = module.intern("constant").unwrap();
        module
            .add_symbol(AsmSymbol {
                name: symbol_name,
                section: None,
                offset: 7,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        module
            .add_item(
                section,
                AsmItem::Data(Data {
                    values: vec![DataValue::Integer {
                        value: Expr::Symbol(symbol_name),
                        width: 1,
                    }],
                }),
                Span::point(FileId::from_raw(0), 0),
            )
            .unwrap();
        let fixups = generate_fixups(
            &module,
            &BTreeMap::new(),
            &BTreeMap::<AsmSymbolId, _>::new(),
            LayoutOptions::default(),
        )
        .unwrap();
        assert_eq!(fixups, [] as [stratum_asm::Fixup; 0]);
    }

    #[test]
    fn mips_rejects_narrow_symbolic_data_before_object_lowering() {
        for spec in [TargetSpec::mips(), TargetSpec::mips64()] {
            for width in [1, 2] {
                let mut module = AsmModule::from_target_spec(spec);
                let section_name = module.intern(".data").unwrap();
                let section = module
                    .add_section(AsmSection::new(
                        section_name,
                        SectionKind::Data,
                        1,
                        SectionFlags::data(),
                    ))
                    .unwrap();
                let symbol_name = module.intern("external").unwrap();
                module
                    .add_symbol(AsmSymbol {
                        name: symbol_name,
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
                        section,
                        AsmItem::Data(Data {
                            values: vec![DataValue::Integer {
                                value: Expr::Symbol(symbol_name),
                                width,
                            }],
                        }),
                        Span::point(FileId::from_raw(0), 0),
                    )
                    .unwrap();
                assert_eq!(
                    generate_fixups(
                        &module,
                        &BTreeMap::from([(item, 0)]),
                        &BTreeMap::new(),
                        LayoutOptions::default(),
                    ),
                    Err(crate::Error::UnsupportedRelocation),
                    "{spec:?} width {width}"
                );
            }
        }

        let mut module = AsmModule::from_target_spec(TargetSpec::mips());
        let section_name = module.intern(".data").unwrap();
        let section = module
            .add_section(AsmSection::new(
                section_name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let item = module
            .add_item(
                section,
                AsmItem::Data(Data {
                    values: vec![DataValue::Integer {
                        value: Expr::Integer(7),
                        width: 2,
                    }],
                }),
                Span::point(FileId::from_raw(0), 0),
            )
            .unwrap();
        assert_eq!(
            generate_fixups(
                &module,
                &BTreeMap::from([(item, 0)]),
                &BTreeMap::new(),
                LayoutOptions::default(),
            )
            .unwrap(),
            [] as [stratum_asm::Fixup; 0]
        );
    }

    #[test]
    fn absolute_symbol_folding_preserves_explicit_signedness_and_size() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let negative_name = module.intern("negative").unwrap();
        let unsigned_name = module.intern("unsigned").unwrap();
        let mut signed_flags = SymbolFlags::none();
        signed_flags.signed_absolute = true;
        module
            .add_symbol(AsmSymbol {
                name: negative_name,
                section: None,
                offset: u64::MAX - 1,
                size: 9,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Local,
                flags: signed_flags,
            })
            .unwrap();
        module
            .add_symbol(AsmSymbol {
                name: unsigned_name,
                section: None,
                offset: u64::MAX - 1,
                size: 9,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();

        let values = absolute_name_values(&module);
        assert_eq!(values.get(&negative_name), Some(&-2));
        assert_eq!(values.get(&unsigned_name), Some(&i128::from(u64::MAX - 1)));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the fixture verifies symbols, section bases, addends, and folded differences together"
    )]
    fn section_symbols_relocate_but_same_section_differences_fold() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let text_name = module.intern(".text").unwrap();
        let text = module
            .add_section(AsmSection::new(
                text_name,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        let data_name = module.intern(".data").unwrap();
        let data = module
            .add_section(AsmSection::new(
                data_name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let start_name = module.intern("start").unwrap();
        let start = module
            .add_symbol(AsmSymbol {
                name: start_name,
                section: Some(text),
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let end_name = module.intern("end").unwrap();
        let end = module
            .add_symbol(AsmSymbol {
                name: end_name,
                section: Some(text),
                offset: 12,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let start_plus_four =
            Expr::binary(BinaryOp::Add, Expr::Symbol(start_name), Expr::Integer(4));
        let same_section_difference = Expr::binary(
            BinaryOp::Sub,
            Expr::binary(BinaryOp::Add, Expr::Symbol(end_name), Expr::Integer(4)),
            Expr::Symbol(start_name),
        );
        let item = module
            .add_item(
                data,
                AsmItem::Data(Data {
                    values: vec![
                        DataValue::Integer {
                            value: Expr::Symbol(start_name),
                            width: 8,
                        },
                        DataValue::Integer {
                            value: start_plus_four,
                            width: 8,
                        },
                        DataValue::Integer {
                            value: same_section_difference,
                            width: 8,
                        },
                        DataValue::Integer {
                            value: Expr::SectionOffset {
                                section: text,
                                offset: 20,
                            },
                            width: 8,
                        },
                    ],
                }),
                Span::point(FileId::from_raw(0), 0),
            )
            .unwrap();
        let symbol_values = BTreeMap::from([
            (
                start,
                crate::engine::SymbolValue {
                    section: text,
                    offset: 0,
                },
            ),
            (
                end,
                crate::engine::SymbolValue {
                    section: text,
                    offset: 12,
                },
            ),
        ]);

        let fixups = generate_fixups(
            &module,
            &BTreeMap::new(),
            &symbol_values,
            LayoutOptions::default(),
        )
        .unwrap();
        assert_eq!(fixups.len(), 3);
        let mut fixups = fixups.iter();
        let first = fixups.next().unwrap();
        assert_eq!(first.item, item);
        assert_eq!(first.offset, 0);
        assert_eq!(first.target, Expr::Symbol(start_name));
        assert_eq!(first.addend, 0);
        let second = fixups.next().unwrap();
        assert_eq!(second.offset, 8);
        assert_eq!(second.target, Expr::Symbol(start_name));
        assert_eq!(second.addend, 4);
        let third = fixups.next().unwrap();
        assert_eq!(third.offset, 24);
        assert_eq!(
            third.target,
            Expr::SectionOffset {
                section: text,
                offset: 20
            }
        );
        assert_eq!(third.addend, 0);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the regression keeps location-counter addends and relocation kinds auditable"
    )]
    fn compound_section_offsets_select_gnu_relocations_and_addends() {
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
        let text_name = module.intern(".text").unwrap();
        let text = module
            .add_section(AsmSection::new(
                text_name,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        let ext = module.intern("ext").unwrap();
        let other_name = module.intern("other").unwrap();
        let other = module
            .add_symbol(AsmSymbol {
                name: other_name,
                section: Some(text),
                offset: 3,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let local_name = module.intern("local").unwrap();
        let local = module
            .add_symbol(AsmSymbol {
                name: local_name,
                section: Some(data),
                offset: 40,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let dot = |offset| Expr::SectionOffset {
            section: data,
            offset,
        };
        let item = module
            .add_item(
                data,
                AsmItem::Data(Data {
                    values: vec![
                        DataValue::Integer {
                            value: Expr::binary(BinaryOp::Add, dot(0), Expr::Integer(4)),
                            width: 8,
                        },
                        DataValue::Integer {
                            value: Expr::binary(BinaryOp::Sub, Expr::Symbol(ext), dot(8)),
                            width: 4,
                        },
                        DataValue::Integer {
                            value: Expr::binary(BinaryOp::Add, Expr::Integer(4), dot(12)),
                            width: 8,
                        },
                        DataValue::Integer {
                            value: Expr::binary(
                                BinaryOp::Sub,
                                Expr::Symbol(ext),
                                Expr::binary(BinaryOp::Sub, dot(20), Expr::Integer(4)),
                            ),
                            width: 4,
                        },
                        DataValue::Integer {
                            value: Expr::binary(
                                BinaryOp::Sub,
                                Expr::binary(BinaryOp::Add, Expr::Symbol(ext), Expr::Integer(7)),
                                dot(24),
                            ),
                            width: 4,
                        },
                        DataValue::Integer {
                            value: Expr::binary(BinaryOp::Sub, dot(28), Expr::Integer(4)),
                            width: 8,
                        },
                        DataValue::Integer {
                            value: Expr::binary(BinaryOp::Sub, Expr::Symbol(other_name), dot(36)),
                            width: 4,
                        },
                        DataValue::Integer {
                            value: Expr::binary(BinaryOp::Sub, Expr::Symbol(local_name), dot(40)),
                            width: 4,
                        },
                    ],
                }),
                Span::point(FileId::from_raw(0), 0),
            )
            .unwrap();
        let item_offsets = BTreeMap::from([(item, 0)]);
        let symbol_values = BTreeMap::from([
            (
                other,
                crate::engine::SymbolValue {
                    section: text,
                    offset: 3,
                },
            ),
            (
                local,
                crate::engine::SymbolValue {
                    section: data,
                    offset: 40,
                },
            ),
        ]);

        let fixups = generate_fixups(
            &module,
            &item_offsets,
            &symbol_values,
            LayoutOptions::default(),
        )
        .unwrap();
        assert_eq!(fixups.len(), 7);
        let expected = [
            (0, RelocKind::Absolute64, 4),
            (8, RelocKind::Relative32, 0),
            (12, RelocKind::Absolute64, 16),
            (20, RelocKind::Relative32, 4),
            (24, RelocKind::Relative32, 7),
            (28, RelocKind::Absolute64, 24),
            (36, RelocKind::Relative32, 0),
        ];
        for (fixup, (offset, kind, addend)) in fixups.iter().zip(expected) {
            assert_eq!(
                (fixup.offset, fixup.kind, fixup.addend),
                (offset, kind, addend)
            );
        }
        assert_eq!(
            fixups.first().map(|fixup| &fixup.target),
            Some(&Expr::SectionOffset {
                section: data,
                offset: 0,
            })
        );
        assert_eq!(
            fixups.get(1).map(|fixup| &fixup.target),
            Some(&Expr::Symbol(ext))
        );
        assert_eq!(
            fixups.last().map(|fixup| &fixup.target),
            Some(&Expr::Symbol(other_name))
        );
    }

    #[test]
    fn relocatable_data_extracts_addends_and_rejects_complex_targets() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let section_name = module.intern(".data").unwrap();
        let section = module
            .add_section(AsmSection::new(
                section_name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let a = module.intern("a").unwrap();
        let b = module.intern("b").unwrap();
        // `a + 16` extracts the addend. `a + b` cannot be represented by one ELF relocation and
        // must fail during layout instead of surviving until object emission.
        let plus = Expr::binary(BinaryOp::Add, Expr::Symbol(a), Expr::Integer(16));
        let two = Expr::binary(BinaryOp::Add, Expr::Symbol(a), Expr::Symbol(b));
        module
            .add_item(
                section,
                AsmItem::Data(Data {
                    values: vec![DataValue::Integer {
                        value: plus,
                        width: 8,
                    }],
                }),
                Span::point(FileId::from_raw(0), 0),
            )
            .unwrap();
        let fixups = generate_fixups(
            &module,
            &BTreeMap::new(),
            &BTreeMap::<AsmSymbolId, _>::new(),
            LayoutOptions::default(),
        )
        .unwrap();
        let mut iter = fixups.iter();
        let first = iter.next().unwrap();
        assert_eq!(first.target, Expr::Symbol(a));
        assert_eq!(first.addend, 16);
        assert!(iter.next().is_none());

        module
            .add_item(
                section,
                AsmItem::Data(Data {
                    values: vec![DataValue::Integer {
                        value: two,
                        width: 8,
                    }],
                }),
                Span::point(FileId::from_raw(0), 0),
            )
            .unwrap();
        assert_eq!(
            generate_fixups(
                &module,
                &BTreeMap::new(),
                &BTreeMap::<AsmSymbolId, _>::new(),
                LayoutOptions::default(),
            ),
            Err(crate::Error::UnsupportedRelocation)
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the matrix keeps every section-relative expression shape auditable together"
    )]
    fn section_expression_folding_covers_all_operator_shapes() {
        let section = AsmSectionId::from_raw(3);
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let absolute = module.intern("absolute").unwrap();
        let relative = module.intern("relative").unwrap();
        let unknown = module.intern("unknown").unwrap();
        let modifier = module.intern("got").unwrap();
        let resolve_absolute = |symbol| (symbol == absolute).then_some(7);
        let resolve_section = |symbol| {
            (symbol == relative).then_some(crate::engine::SymbolValue { section, offset: 9 })
        };

        assert!(matches!(
            fold_section_value(
                &Expr::SectionOffset { section, offset: 5 },
                &resolve_absolute,
                &resolve_section
            )
            .unwrap(),
            Some(SectionFold::Relative { offset: 5, .. })
        ));
        assert!(
            fold_section_value(
                &Expr::reloc_modifier(modifier, Expr::Symbol(relative)),
                &resolve_absolute,
                &resolve_section
            )
            .unwrap()
            .is_none()
        );
        assert!(
            fold_section_value(
                &Expr::unary(UnaryOp::Neg, Expr::Symbol(relative)),
                &resolve_absolute,
                &resolve_section
            )
            .unwrap()
            .is_none()
        );
        assert!(
            fold_section_value(
                &Expr::binary(BinaryOp::Add, Expr::Integer(1), Expr::Symbol(unknown)),
                &resolve_absolute,
                &resolve_section
            )
            .unwrap()
            .is_none()
        );

        let relative_value = SectionFold::Relative { section, offset: 9 };
        let absolute_value = SectionFold::Absolute {
            value: 2,
            used_section_value: false,
        };
        assert!(matches!(
            combine_section_values(BinaryOp::Add, absolute_value, absolute_value),
            Some(SectionFold::Absolute {
                value: 4,
                used_section_value: false
            })
        ));
        assert_eq!(
            fold_section_value(
                &Expr::unary(UnaryOp::BitNot, Expr::Symbol(absolute)),
                &resolve_absolute,
                &resolve_section
            )
            .unwrap(),
            Some(SectionFold::Absolute {
                value: !7,
                used_section_value: false,
            })
        );
        assert!(matches!(
            combine_section_values(BinaryOp::Add, relative_value, absolute_value),
            Some(SectionFold::Relative { offset: 11, .. })
        ));
        assert!(matches!(
            combine_section_values(BinaryOp::Sub, relative_value, absolute_value),
            Some(SectionFold::Relative { offset: 7, .. })
        ));
        for (op, expected) in [(BinaryOp::Eq, 0), (BinaryOp::Ne, -1)] {
            assert_eq!(
                combine_section_values(op, relative_value, absolute_value),
                Some(SectionFold::Absolute {
                    value: expected,
                    used_section_value: true,
                }),
                "relative/absolute op: {op:?}"
            );
            assert_eq!(
                combine_section_values(op, absolute_value, relative_value),
                Some(SectionFold::Absolute {
                    value: expected,
                    used_section_value: true,
                }),
                "absolute/relative op: {op:?}"
            );
        }
        assert!(combine_section_values(BinaryOp::Mul, relative_value, absolute_value).is_none());
        assert!(matches!(
            combine_section_values(BinaryOp::Add, absolute_value, relative_value),
            Some(SectionFold::Relative { offset: 11, .. })
        ));
        assert!(combine_section_values(BinaryOp::Sub, absolute_value, relative_value).is_none());
        assert!(
            combine_section_values(
                BinaryOp::Sub,
                relative_value,
                SectionFold::Relative {
                    section: AsmSectionId::from_raw(4),
                    offset: 1,
                }
            )
            .is_none()
        );
        assert_eq!(
            combine_section_values(
                BinaryOp::Sub,
                relative_value,
                SectionFold::Relative { section, offset: 2 },
            ),
            Some(SectionFold::Absolute {
                value: 7,
                used_section_value: true,
            })
        );
        assert!(
            combine_section_values(
                BinaryOp::Add,
                relative_value,
                SectionFold::Relative { section, offset: 2 },
            )
            .is_none()
        );
        for (op, expected) in [
            (BinaryOp::Eq, 0),
            (BinaryOp::Ne, -1),
            (BinaryOp::Lt, 0),
            (BinaryOp::Gt, -1),
            (BinaryOp::Le, 0),
            (BinaryOp::Ge, -1),
        ] {
            assert_eq!(
                combine_section_values(
                    op,
                    relative_value,
                    SectionFold::Relative { section, offset: 2 },
                ),
                Some(SectionFold::Absolute {
                    value: expected,
                    used_section_value: true,
                }),
                "relative/relative op: {op:?}",
            );
        }

        assert_eq!(apply_unary(UnaryOp::Neg, 2), -2);
        assert_eq!(apply_unary(UnaryOp::BitNot, 2), !2);
        assert_eq!(apply_unary(UnaryOp::LogicalNot, 0), 1);
        assert_eq!(apply_unary(UnaryOp::LogicalNot, 1_i128 << 64), 0);
        for (op, expected) in [
            (BinaryOp::Add, 10),
            (BinaryOp::Sub, 4),
            (BinaryOp::Mul, 21),
            (BinaryOp::Div, 2),
            (BinaryOp::Rem, 1),
            (BinaryOp::BitAnd, 3),
            (BinaryOp::BitOr, 7),
            (BinaryOp::BitXor, 4),
            (BinaryOp::Shl, 56),
            (BinaryOp::Shr, 0),
        ] {
            assert_eq!(combine_absolute(op, 7, 3), expected);
        }
        for (op, left, right, expected) in [
            (BinaryOp::Eq, 4, 4, -1),
            (BinaryOp::Eq, 4, 5, 0),
            (BinaryOp::Ne, 4, 4, 0),
            (BinaryOp::Ne, 4, 5, -1),
            (BinaryOp::Lt, 4, 5, -1),
            (BinaryOp::Lt, 5, 4, 0),
            (BinaryOp::Gt, 5, 4, -1),
            (BinaryOp::Gt, 4, 5, 0),
            (BinaryOp::Le, 4, 4, -1),
            (BinaryOp::Le, 5, 4, 0),
            (BinaryOp::Ge, 4, 4, -1),
            (BinaryOp::Ge, 4, 5, 0),
        ] {
            assert_eq!(
                combine_absolute(op, left, right),
                expected,
                "comparison op: {op:?}"
            );
        }
        assert_eq!(combine_absolute(BinaryOp::Div, 7, 0), 7);
        assert_eq!(combine_absolute(BinaryOp::Rem, 7, 0), 0);
        assert_eq!(shift_amount(-1), None);
        assert_eq!(shift_amount(63), Some(63));
        assert_eq!(shift_amount(64), None);
        assert_eq!(combine_absolute(BinaryOp::Shr, -1, 1), i128::from(i64::MAX));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the branch matrix documents every non-canonical linear relocation shape"
    )]
    fn linear_section_relocation_helpers_cover_noncanonical_shapes() {
        let section = AsmSectionId::from_raw(3);
        let other_section = AsmSectionId::from_raw(4);
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let absolute = module.intern("absolute").unwrap();
        let relative = module.intern("relative").unwrap();
        let unknown = module.intern("unknown").unwrap();
        let modifier = module.intern("modifier").unwrap();
        let resolve_absolute = |symbol| (symbol == absolute).then_some(7);
        let resolve_section = |symbol| {
            (symbol == relative).then_some(crate::engine::SymbolValue { section, offset: 9 })
        };
        let section_offset = Expr::SectionOffset { section, offset: 5 };

        assert!(contains_section_offset(&Expr::unary(
            UnaryOp::Neg,
            section_offset.clone()
        )));
        assert!(contains_section_offset(&Expr::reloc_modifier(
            modifier,
            section_offset.clone()
        )));

        let negative_relative = linearize_section_expr_scaled(
            &Expr::Symbol(relative),
            -1,
            &resolve_absolute,
            &resolve_section,
        )
        .unwrap();
        assert_eq!(negative_relative.constant, -9);
        assert_eq!(negative_relative.section, Some((section, -1)));
        assert!(
            linearize_section_expr(
                &Expr::reloc_modifier(modifier, section_offset.clone()),
                &resolve_absolute,
                &resolve_section,
            )
            .is_none()
        );
        assert_eq!(
            linearize_section_expr(
                &Expr::unary(UnaryOp::Neg, Expr::Integer(3)),
                &resolve_absolute,
                &resolve_section,
            )
            .unwrap()
            .constant,
            -3
        );
        assert!(
            linearize_section_expr(
                &Expr::unary(
                    UnaryOp::BitNot,
                    Expr::reloc_modifier(modifier, Expr::Integer(1)),
                ),
                &resolve_absolute,
                &resolve_section,
            )
            .is_none()
        );
        assert_eq!(
            linearize_section_expr(
                &Expr::unary(UnaryOp::LogicalNot, Expr::Integer(0)),
                &resolve_absolute,
                &resolve_section,
            )
            .unwrap()
            .constant,
            1
        );
        assert!(
            linearize_section_expr_scaled(
                &Expr::unary(UnaryOp::BitNot, Expr::Integer(1)),
                2,
                &resolve_absolute,
                &resolve_section,
            )
            .is_none()
        );

        let opaque = Expr::reloc_modifier(modifier, Expr::Integer(1));
        for expression in [
            Expr::binary(BinaryOp::Add, opaque.clone(), Expr::Integer(1)),
            Expr::binary(BinaryOp::Sub, Expr::Integer(1), opaque.clone()),
            Expr::binary(BinaryOp::Mul, opaque.clone(), Expr::Integer(1)),
            Expr::binary(BinaryOp::Mul, Expr::Integer(1), opaque),
            Expr::binary(BinaryOp::Mul, Expr::Symbol(unknown), Expr::Integer(2)),
        ] {
            assert!(
                linearize_section_expr(&expression, &resolve_absolute, &resolve_section).is_none()
            );
        }
        assert_eq!(
            linearize_section_expr(
                &Expr::binary(
                    BinaryOp::Add,
                    Expr::Integer(1),
                    Expr::binary(BinaryOp::Div, Expr::Integer(1), Expr::Integer(0)),
                ),
                &resolve_absolute,
                &resolve_section,
            )
            .unwrap()
            .constant,
            2
        );

        let cancelled_section = Expr::binary(
            BinaryOp::Sub,
            section_offset.clone(),
            Expr::SectionOffset { section, offset: 2 },
        );
        let multiplied = linearize_section_expr(
            &Expr::binary(BinaryOp::Mul, cancelled_section, Expr::Integer(2)),
            &resolve_absolute,
            &resolve_section,
        )
        .unwrap();
        assert_eq!(multiplied.constant, 6);
        assert!(multiplied.used_section);

        assert_eq!(
            classify_section_relocation(
                &Expr::binary(
                    BinaryOp::Add,
                    section_offset.clone(),
                    Expr::unary(UnaryOp::Neg, section_offset.clone()),
                ),
                section,
                Ok(0),
                &resolve_absolute,
                &resolve_section,
            )
            .unwrap(),
            SectionRelocation::Constant
        );
        assert_eq!(
            classify_section_relocation(
                &Expr::reloc_modifier(modifier, section_offset.clone()),
                section,
                Ok(0),
                &resolve_absolute,
                &resolve_section,
            )
            .unwrap(),
            SectionRelocation::Other
        );
        assert_eq!(
            classify_section_relocation(
                &Expr::binary(BinaryOp::Add, section_offset.clone(), section_offset),
                section,
                Ok(0),
                &resolve_absolute,
                &resolve_section,
            )
            .unwrap(),
            SectionRelocation::Other
        );

        let ext = module.intern("ext").unwrap();
        let local_label = module.intern("base").unwrap();
        let resolve_local = |sym: stratum_arena::Symbol| {
            (sym == local_label).then_some(crate::SymbolValue { section, offset: 2 })
        };
        assert_eq!(
            classify_section_relocation(
                &Expr::binary(BinaryOp::Sub, Expr::Symbol(ext), Expr::Symbol(local_label)),
                section,
                Ok(2),
                &resolve_absolute,
                &resolve_local,
            )
            .unwrap(),
            SectionRelocation::Fixup {
                target: Expr::Symbol(ext),
                addend: 0,
                pc_relative: true,
            }
        );

        let left = LinearSectionExpr {
            constant: 0,
            symbol: None,
            section: Some((section, 1)),
            used_section: true,
        };
        let right = LinearSectionExpr {
            constant: 0,
            symbol: None,
            section: Some((other_section, 1)),
            used_section: true,
        };
        assert!(merge_linear(left, right).is_none());
        let into_merged = |merge: LinearTermMerge<AsmSectionId>| match merge {
            LinearTermMerge::Merged(term) => Some(term),
            LinearTermMerge::Conflict => None,
        };
        assert_eq!(
            into_merged(merge_linear_term(Some((section, 1)), Some((section, -1)))),
            Some(None)
        );
        assert_eq!(
            into_merged(merge_linear_term(Some((section, 1)), Some((section, 2)))),
            Some(Some((section, 3)))
        );
        assert_eq!(
            into_merged(merge_linear_term(
                Some((section, i128::MAX)),
                Some((section, 1))
            )),
            None
        );
    }

    #[test]
    fn generated_fixups_retain_opaque_and_cancelled_section_expressions() {
        // Non-x86 targets retain relocation modifiers for their target-specific lowering pass.
        // x86-64 modifiers are instead validated and specialized by `generate_fixups`.
        let mut module = AsmModule::from_target_spec(TargetSpec::riscv64());
        let section_name = module.intern(".data").unwrap();
        let modifier = module.intern("modifier").unwrap();
        let section = module
            .add_section(AsmSection::new(
                section_name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let section_offset = Expr::SectionOffset { section, offset: 5 };
        let cancelled = Expr::binary(
            BinaryOp::Add,
            section_offset.clone(),
            Expr::unary(UnaryOp::Neg, section_offset.clone()),
        );
        let opaque = Expr::reloc_modifier(modifier, section_offset);
        let item = module
            .add_item(
                section,
                AsmItem::Data(Data {
                    values: vec![
                        DataValue::Integer {
                            value: cancelled,
                            width: 8,
                        },
                        DataValue::Integer {
                            value: opaque.clone(),
                            width: 8,
                        },
                    ],
                }),
                Span::point(FileId::from_raw(0), 0),
            )
            .unwrap();
        let fixups = generate_fixups(
            &module,
            &BTreeMap::from([(item, 0)]),
            &BTreeMap::new(),
            LayoutOptions::default(),
        )
        .unwrap();
        assert_eq!(fixups.len(), 1);
        assert_eq!(fixups.first().unwrap().target, opaque);

        let wrapping = module
            .add_item(
                section,
                AsmItem::Data(Data {
                    values: vec![DataValue::Integer {
                        value: Expr::binary(
                            BinaryOp::Add,
                            Expr::SectionOffset { section, offset: 0 },
                            Expr::Integer(i128::MAX),
                        ),
                        width: 8,
                    }],
                }),
                Span::point(FileId::from_raw(0), 0),
            )
            .unwrap();
        let fixups = generate_fixups(
            &module,
            &BTreeMap::from([(item, 0), (wrapping, 16)]),
            &BTreeMap::new(),
            LayoutOptions::default(),
        )
        .unwrap();
        assert_eq!(fixups.len(), 2);
        assert_eq!(fixups.last().unwrap().addend, -1);
        assert_eq!(
            fixups.last().unwrap().target,
            Expr::SectionOffset { section, offset: 0 }
        );
    }

    #[test]
    fn dangling_modifier_and_dangling_symbol_values_are_handled() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let section_name = module.intern(".data").unwrap();
        let target = module.intern("sym").unwrap();
        let section = module
            .add_section(AsmSection::new(
                section_name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let mut other = AsmModule::from_target_spec(TargetSpec::x86_64());
        let _ = other.intern("a").unwrap();
        let _ = other.intern("b").unwrap();
        let dangling_modifier = other.intern("c").unwrap();
        let item = module
            .add_item(
                section,
                AsmItem::Data(Data {
                    values: vec![DataValue::Integer {
                        value: Expr::reloc_modifier(dangling_modifier, Expr::Symbol(target)),
                        width: 8,
                    }],
                }),
                Span::point(FileId::from_raw(0), 0),
            )
            .unwrap();
        assert_eq!(
            generate_fixups(
                &module,
                &BTreeMap::from([(item, 0)]),
                &BTreeMap::new(),
                LayoutOptions::default(),
            ),
            Err(crate::Error::UnsupportedRelocation)
        );

        let folded = super::folded_section_differences(
            &module,
            &BTreeMap::from([(
                AsmSymbolId::from_raw(9999),
                crate::SymbolValue { section, offset: 0 },
            )]),
        )
        .unwrap();
        assert_eq!(folded, []);
    }

    #[test]
    fn relocation_addend_and_width_edge_branches() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let text_name = module.intern(".text").unwrap();
        let data_name = module.intern(".data").unwrap();
        let text = module
            .add_section(AsmSection::new(
                text_name,
                SectionKind::Text,
                4,
                SectionFlags::code(),
            ))
            .unwrap();
        let data = module
            .add_section(AsmSection::new(
                data_name,
                SectionKind::Data,
                4,
                SectionFlags::data(),
            ))
            .unwrap();
        let sym_a = module.intern("sym_a").unwrap();
        let sym_b = module.intern("sym_b").unwrap();
        let rel_mod = module.intern("plt").unwrap();

        // symbol_with_integer_addend rejects non-constant addends in Add (both sides) and Sub.
        assert_eq!(
            symbol_with_integer_addend(&Expr::binary(
                BinaryOp::Add,
                Expr::Symbol(sym_a),
                Expr::Symbol(sym_b),
            )),
            Err(crate::Error::UnsupportedRelocation)
        );
        let non_const_binary = Expr::binary(BinaryOp::Add, Expr::Integer(1), Expr::Integer(2));
        assert_eq!(
            symbol_with_integer_addend(&Expr::binary(
                BinaryOp::Add,
                non_const_binary,
                Expr::Symbol(sym_a),
            )),
            Err(crate::Error::UnsupportedRelocation)
        );
        assert_eq!(
            symbol_with_integer_addend(&Expr::binary(
                BinaryOp::Sub,
                Expr::Symbol(sym_a),
                Expr::Symbol(sym_b),
            )),
            Err(crate::Error::UnsupportedRelocation)
        );

        // contains_relocation_modifier and contains_section_offset match on LHS.
        assert!(contains_relocation_modifier(&Expr::binary(
            BinaryOp::Add,
            Expr::reloc_modifier(rel_mod, Expr::Symbol(sym_a)),
            Expr::Integer(1),
        )));
        assert!(contains_section_offset(&Expr::binary(
            BinaryOp::Add,
            Expr::SectionOffset {
                section: text,
                offset: 0,
            },
            Expr::Integer(1),
        )));

        // Non-MIPS target permits narrow (< 4 byte) data relocations.
        assert_eq!(super::validate_data_relocation_width(&module, 2), Ok(()));

        // PC-relative pattern with a section offset from a different section falls through to Other.
        let no_abs = |_| None;
        let no_sec = |_| None;
        assert_eq!(
            classify_section_relocation(
                &Expr::binary(
                    BinaryOp::Sub,
                    Expr::Symbol(sym_a),
                    Expr::SectionOffset {
                        section: data,
                        offset: 0,
                    },
                ),
                text,
                Ok(0),
                &no_abs,
                &no_sec,
            )
            .unwrap(),
            SectionRelocation::Other
        );
    }

    #[test]
    fn linearization_and_section_fold_edge_branches() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let text_name = module.intern(".text").unwrap();
        let text = module
            .add_section(AsmSection::new(
                text_name,
                SectionKind::Text,
                4,
                SectionFlags::code(),
            ))
            .unwrap();
        let sym_a = module.intern("sym_a").unwrap();
        let no_abs = |_| None;
        let no_sec = |_| None;

        // linearize_section_expr rejects bitwise-not of symbolic/section terms and
        // non-additive binary ops with symbolic/section operands on either side.
        let sec_offset = Expr::SectionOffset {
            section: text,
            offset: 4,
        };
        assert!(
            linearize_section_expr(
                &Expr::unary(UnaryOp::BitNot, Expr::Symbol(sym_a)),
                &no_abs,
                &no_sec
            )
            .is_none()
        );
        assert!(
            linearize_section_expr(
                &Expr::unary(UnaryOp::BitNot, sec_offset.clone()),
                &no_abs,
                &no_sec
            )
            .is_none()
        );
        assert!(
            linearize_section_expr(
                &Expr::binary(BinaryOp::Mul, sec_offset.clone(), Expr::Integer(2)),
                &no_abs,
                &no_sec
            )
            .is_none()
        );
        assert!(
            linearize_section_expr(
                &Expr::binary(BinaryOp::Mul, Expr::Integer(2), Expr::Symbol(sym_a)),
                &no_abs,
                &no_sec
            )
            .is_none()
        );
        assert!(
            linearize_section_expr(
                &Expr::binary(BinaryOp::Mul, Expr::Integer(2), sec_offset),
                &no_abs,
                &no_sec
            )
            .is_none()
        );

        // combine_section_values propagates `used_section_value` from the LHS.
        assert_eq!(
            combine_section_values(
                BinaryOp::Add,
                SectionFold::Absolute {
                    value: 1,
                    used_section_value: true,
                },
                SectionFold::Absolute {
                    value: 2,
                    used_section_value: false,
                },
            ),
            Some(SectionFold::Absolute {
                value: 3,
                used_section_value: true,
            })
        );
    }
}
