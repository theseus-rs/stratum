//! Optimization analyses: use counts, stack-slot escape analysis, and basic alias analysis.

use crate::alloc_prelude::*;
use crate::inst::{InstKind, Terminator};
use crate::model::{FuncId, MirFunction, MirModule, StackSlotId, ValueDef, ValueId};
use core::ops::Index;
use stratum_utils::{HashMap, HashSet};

/// Basic alias query outcome between two pointer values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AliasResult {
    /// Both pointers refer to the exact same object and byte offset.
    MustAlias,
    /// The pointers cannot refer to overlapping memory objects.
    NoAlias,
    /// Aliasing cannot be disproved statically.
    MayAlias,
}

/// Root memory object identified by simple pointer tracing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PointerBase {
    /// Address of a function stack slot (possibly at a field offset).
    Slot(StackSlotId),
    /// Address of a module global variable.
    Global(crate::model::GlobalId),
}

/// Counts total SSA operand uses (across reachable and non-reachable blocks) for every value.
#[must_use]
pub fn compute_use_counts(func: &MirFunction) -> HashMap<ValueId, usize> {
    let mut counts: HashMap<ValueId, usize> = HashMap::default();
    for (_, bb) in &func.blocks {
        for &iid in &bb.insts {
            func.inst(iid).kind.for_each_use(|v| {
                *counts.entry(v).or_insert(0) += 1;
            });
        }
        if let Some(term) = &bb.terminator {
            term.for_each_use(|v| {
                *counts.entry(v).or_insert(0) += 1;
            });
        }
    }
    counts
}

/// Resolves chains of `(old, new)` value replacements (with cycle protection) and applies them
/// in a single linear pass to both IR operands and debug info bindings, returning the
/// canonicalized replacement map.
pub(crate) fn apply_value_replacements(
    module: &mut MirModule,
    fid: FuncId,
    replacements: &[(ValueId, ValueId)],
) -> HashMap<ValueId, ValueId> {
    apply_value_replacements_tracked(module, fid, replacements).0
}

/// Like [`apply_value_replacements`], also returning `true` if at least one IR operand or debug
/// binding actually changed.
pub(crate) fn apply_value_replacements_tracked(
    module: &mut MirModule,
    fid: FuncId,
    replacements: &[(ValueId, ValueId)],
) -> (HashMap<ValueId, ValueId>, bool) {
    if replacements.is_empty() {
        return (HashMap::default(), false);
    }
    let mut direct: HashMap<ValueId, ValueId> = HashMap::default();
    for &(old, new) in replacements {
        if old != new {
            direct.insert(old, new);
        }
    }
    if direct.is_empty() {
        return (HashMap::default(), false);
    }
    let mut resolved: HashMap<ValueId, ValueId> = HashMap::default();
    let mut path: Vec<ValueId> = Vec::new();
    let mut in_path: HashSet<ValueId> = HashSet::default();
    for &start in direct.keys() {
        if resolved.contains_key(&start) {
            continue;
        }
        path.clear();
        in_path.clear();
        let mut cur = start;
        let root = loop {
            if let Some(&r) = resolved.get(&cur) {
                break r;
            }
            if !in_path.insert(cur) {
                break cur;
            }
            path.push(cur);
            let Some(&next) = direct.get(&cur) else {
                break cur;
            };
            cur = next;
        };
        for &node in &path {
            resolved.insert(node, root);
        }
    }
    resolved.retain(|k, v| k != v);
    let mut applied = false;
    if !resolved.is_empty() {
        applied |= module.func_mut(fid).replace_uses_map_tracked(&resolved);
        applied |= module
            .debug_mut()
            .replace_values_map_tracked(fid, &resolved);
    }
    (resolved, applied)
}

/// Stack-slot escape and scalar-promotability analysis.
#[derive(Debug, Clone)]
pub struct EscapeAnalysis {
    /// Slots whose address escapes (passed to calls, stored into memory, cast, indexed, volatile,
    /// or atomic-accessed).
    pub escaped: HashSet<StackSlotId>,
    /// Slots whose address is ONLY used directly by plain non-volatile `Load`/`Store` of the exact
    /// slot type (safe for `mem2reg`).
    pub promotable: HashSet<StackSlotId>,
    /// Slots accessed exclusively through `FieldAddr` + non-escaping `Load`/`Store` (safe for `sroa`).
    pub sroa_candidates: HashSet<StackSlotId>,
}

impl EscapeAnalysis {
    /// Analyzes stack-slot address uses throughout `func`.
    #[must_use]
    #[expect(
        clippy::too_many_lines,
        reason = "escape analysis classifies direct, field-projected, and escaping uses of every stack slot"
    )]
    pub fn compute(func: &MirFunction, module: &MirModule) -> Self {
        let mut slot_of_val: HashMap<ValueId, StackSlotId> = HashMap::default();
        let mut field_ptr_of_val: HashMap<
            ValueId,
            (StackSlotId, crate::types::MirTypeId, Option<u32>),
        > = HashMap::default();
        let mut zero_or_undef_vals: HashSet<ValueId> = HashSet::default();
        let mut undef_vals: HashSet<ValueId> = HashSet::default();
        let mut escaped = HashSet::default();
        let mut non_direct_slot = HashSet::default();
        let mut field_used_slots = HashSet::default();
        let mut sroa_unsafe = HashSet::default();
        let mut unsafe_ptr_slot = HashSet::default();
        let mut ptr_roundtrip_safe: Option<HashSet<ValueId>> = None;

        for (_, bb) in &func.blocks {
            for &iid in &bb.insts {
                let inst = func.inst(iid);
                match (&inst.kind, inst.result) {
                    (InstKind::StackAddr(slot), Some(res)) => {
                        slot_of_val.insert(res, *slot);
                    }
                    (InstKind::Const(crate::value::ConstValue::Zero(_)), Some(res)) => {
                        zero_or_undef_vals.insert(res);
                    }
                    (InstKind::Const(crate::value::ConstValue::Undef(_)), Some(res)) => {
                        zero_or_undef_vals.insert(res);
                        undef_vals.insert(res);
                    }
                    _ => {}
                }
            }
        }
        // Identify direct FieldAddr projections of StackAddr pointers (one level).
        for (_, bb) in &func.blocks {
            for &iid in &bb.insts {
                let inst = func.inst(iid);
                if let (
                    InstKind::FieldAddr {
                        base,
                        record_ty,
                        field,
                    },
                    Some(res),
                ) = (&inst.kind, inst.result)
                    && let Some(&slot) = slot_of_val.get(base)
                    && func.slot(slot).ty == *record_ty
                    && let crate::types::MirType::Struct { fields, .. } = module.ty(*record_ty)
                {
                    let fspec = fields.index(*field);
                    field_ptr_of_val.insert(res, (slot, fspec.ty, fspec.bit_width));
                    field_used_slots.insert(slot);
                    non_direct_slot.insert(slot);
                }
            }
        }

        let slot_guaranteed_align = |slot: StackSlotId| -> u64 {
            let s = func.slot(slot);
            s.align.map_or_else(
                || module.data_layout().map_or(1, |l| l.align_of(module, s.ty)),
                u64::from,
            )
        };

        // Check every use of every slot pointer and field pointer.
        for (_, bb) in &func.blocks {
            for &iid in &bb.insts {
                let inst = func.inst(iid);
                match &inst.kind {
                    InstKind::Load { ptr, ty, flags } => {
                        if let Some(&slot) = slot_of_val.get(ptr) {
                            sroa_unsafe.insert(slot);
                            let over_aligned = flags
                                .align
                                .is_some_and(|a| u64::from(a) > slot_guaranteed_align(slot));
                            if flags.volatile || over_aligned || *ty != func.slot(slot).ty {
                                escaped.insert(slot);
                            }
                        } else if let Some(&(slot, fty, bw)) = field_ptr_of_val.get(ptr)
                            && (flags.volatile
                                || flags.align.is_some_and(|a| a > 1)
                                || *ty != fty
                                || bw.is_some())
                        {
                            escaped.insert(slot);
                        }
                    }
                    InstKind::Store { ptr, val, flags } => {
                        if let Some(&slot) = slot_of_val.get(val) {
                            escaped.insert(slot);
                        }
                        if let Some(&(slot, _, _)) = field_ptr_of_val.get(val) {
                            escaped.insert(slot);
                        }
                        if let Some(&slot) = slot_of_val.get(ptr) {
                            if !zero_or_undef_vals.contains(val) {
                                sroa_unsafe.insert(slot);
                            }
                            let over_aligned = flags
                                .align
                                .is_some_and(|a| u64::from(a) > slot_guaranteed_align(slot));
                            if flags.volatile
                                || over_aligned
                                || func.value_ty(*val) != func.slot(slot).ty
                            {
                                escaped.insert(slot);
                            } else if matches!(
                                module.ty(func.slot(slot).ty),
                                crate::types::MirType::Ptr
                            ) && !undef_vals.contains(val)
                            {
                                // `ConstValue::Undef` writes no pointer provenance (`None`), and
                                // `mem2reg` independently rejects any `ptr` slot whose `load` can
                                // observe an `undef` value (`filter_definitely_initialized_keys`).
                                let safe = ptr_roundtrip_safe.get_or_insert_with(|| {
                                    compute_ptr_roundtrip_safe(func, module)
                                });
                                if !safe.contains(val) {
                                    unsafe_ptr_slot.insert(slot);
                                }
                            }
                        } else if let Some(&(slot, fty, bw)) = field_ptr_of_val.get(ptr)
                            && (flags.volatile
                                || flags.align.is_some_and(|a| a > 1)
                                || func.value_ty(*val) != fty
                                || bw.is_some())
                        {
                            escaped.insert(slot);
                        }
                    }
                    InstKind::FieldAddr { base, .. } => {
                        if let Some(&slot) = slot_of_val.get(base)
                            && inst
                                .result
                                .is_none_or(|r| !field_ptr_of_val.contains_key(&r))
                        {
                            escaped.insert(slot);
                        }
                        if let Some(&(slot, _, _)) = field_ptr_of_val.get(base) {
                            escaped.insert(slot);
                        }
                    }
                    other => {
                        other.for_each_use(|v| {
                            if let Some(&slot) = slot_of_val.get(&v) {
                                escaped.insert(slot);
                            }
                            if let Some(&(slot, _, _)) = field_ptr_of_val.get(&v) {
                                escaped.insert(slot);
                            }
                        });
                    }
                }
            }
            bb.for_each_term_use(|v| {
                if let Some(&slot) = slot_of_val.get(&v) {
                    escaped.insert(slot);
                }
                if let Some(&(slot, _, _)) = field_ptr_of_val.get(&v) {
                    escaped.insert(slot);
                }
            });
        }

        let mut promotable = HashSet::default();
        let mut sroa_candidates = HashSet::default();
        for (sid, slot) in &func.slots {
            if escaped.contains(&sid) {
                continue;
            }
            if !non_direct_slot.contains(&sid)
                && !unsafe_ptr_slot.contains(&sid)
                && module.ty(slot.ty).is_scalar()
            {
                promotable.insert(sid);
            } else if field_used_slots.contains(&sid)
                && !sroa_unsafe.contains(&sid)
                && struct_is_sroa_eligible(module, slot.ty)
            {
                sroa_candidates.insert(sid);
            }
        }

        Self {
            escaped,
            promotable,
            sroa_candidates,
        }
    }
}

fn struct_is_sroa_eligible(module: &MirModule, struct_ty: crate::types::MirTypeId) -> bool {
    matches!(
        module.ty(struct_ty),
        crate::types::MirType::Struct { fields, .. }
            if !fields.is_empty() && fields.iter().all(|f| f.bit_width.is_none())
    )
}

/// Computes the set of [`MirType::Ptr`](crate::types::MirType::Ptr) SSA values in `func` that are
/// statically proven to preserve identical value and provenance across a `store ptr` followed by a
/// `load ptr` (never a provenance-free non-null pointer whose reload could recover newly exposed
/// provenance, and never losing provenance to narrow-pointer offset truncation).
#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "fixed-point provenance-roundtrip safety analysis over reachable SSA pointer definitions"
)]
pub(crate) fn compute_ptr_roundtrip_safe(
    func: &MirFunction,
    module: &MirModule,
) -> HashSet<ValueId> {
    let Some(entry) = func.entry else {
        return HashSet::default();
    };
    let cfg = crate::cfg::CfgAnalysis::compute(func);
    let min_ptr_bits = module.data_layout().map_or(
        crate::types::IntBits::I8,
        crate::layout::DataLayout::pointer_int_bits,
    );
    let reachable: HashSet<crate::model::BlockId> = cfg.rpo.iter().copied().collect();
    let mut all_ptrs: HashSet<ValueId> = HashSet::default();
    let mut unsafe_ptrs: HashSet<ValueId> = HashSet::default();

    for &bid in &cfg.rpo {
        let bb = func.block(bid);
        for &p in &bb.params {
            if matches!(module.ty(func.value_ty(p)), crate::types::MirType::Ptr) {
                all_ptrs.insert(p);
                if bid == entry || cfg.preds.index(&bid).is_empty() {
                    unsafe_ptrs.insert(p);
                }
            }
        }
        for &iid in &bb.insts {
            let inst = func.inst(iid);
            let Some(res) = inst.result else {
                continue;
            };
            if !matches!(module.ty(func.value_ty(res)), crate::types::MirType::Ptr) {
                continue;
            }
            all_ptrs.insert(res);
            let known_safe_root_or_prop = match &inst.kind {
                InstKind::StackAddr(_)
                | InstKind::GlobalAddr(_)
                | InstKind::FuncAddr(_)
                | InstKind::Alloca { .. }
                | InstKind::Copy(_)
                | InstKind::Select { .. }
                | InstKind::Const(
                    crate::value::ConstValue::NullPtr | crate::value::ConstValue::FuncAddr(_),
                ) => true,
                InstKind::Const(crate::value::ConstValue::Zero(ty)) => {
                    matches!(module.ty(*ty), crate::types::MirType::Ptr)
                }
                InstKind::Const(crate::value::ConstValue::GlobalAddr { offset, .. }) => {
                    #[expect(
                        clippy::cast_sign_loss,
                        reason = "two's-complement range check for signed pointer offset"
                    )]
                    let fits = min_ptr_bits.sext(*offset as u128) == i128::from(*offset);
                    fits
                }
                _ => false,
            };
            if !known_safe_root_or_prop {
                unsafe_ptrs.insert(res);
            }
        }
    }

    let is_unsafe = |v: ValueId, all: &HashSet<ValueId>, bad: &HashSet<ValueId>| {
        !all.contains(&v) || bad.contains(&v)
    };

    let mut changed = true;
    while changed {
        changed = false;
        for &bid in &cfg.rpo {
            let bb = func.block(bid);
            for &iid in &bb.insts {
                let inst = func.inst(iid);
                let Some(res) = inst.result else {
                    continue;
                };
                if !all_ptrs.contains(&res) || unsafe_ptrs.contains(&res) {
                    continue;
                }
                let tainted = match &inst.kind {
                    InstKind::Copy(src) => is_unsafe(*src, &all_ptrs, &unsafe_ptrs),
                    InstKind::Select {
                        then_val, else_val, ..
                    } => {
                        is_unsafe(*then_val, &all_ptrs, &unsafe_ptrs)
                            || is_unsafe(*else_val, &all_ptrs, &unsafe_ptrs)
                    }
                    _ => false,
                };
                if tainted {
                    unsafe_ptrs.insert(res);
                    changed = true;
                }
            }
            if let Some(term) = &bb.terminator {
                term.for_each_target(|target| {
                    if !reachable.contains(&target.block) || target.block == entry {
                        return;
                    }
                    let dst_params = &func.block(target.block).params;
                    let implicit = if matches!(term, Terminator::Invoke { .. }) {
                        dst_params.len().saturating_sub(target.args.len())
                    } else {
                        0
                    };
                    for (idx, &param) in dst_params.iter().enumerate() {
                        if !all_ptrs.contains(&param) || unsafe_ptrs.contains(&param) {
                            continue;
                        }
                        let arg_bad = idx < implicit
                            || target
                                .args
                                .get(idx - implicit)
                                .is_none_or(|&arg| is_unsafe(arg, &all_ptrs, &unsafe_ptrs));
                        if arg_bad {
                            unsafe_ptrs.insert(param);
                            changed = true;
                        }
                    }
                });
            }
        }
    }

    all_ptrs.retain(|v| !unsafe_ptrs.contains(v));
    all_ptrs
}

/// Traces a pointer SSA value back through `Copy`/`FieldAddr`/`ElemAddr` to its root object.
#[must_use]
pub fn trace_pointer_base(func: &MirFunction, mut val: ValueId) -> Option<PointerBase> {
    let mut seen = HashSet::default();
    while seen.insert(val) {
        match func.value(val).def {
            ValueDef::Inst(iid) => match &func.inst(iid).kind {
                InstKind::StackAddr(slot) => return Some(PointerBase::Slot(*slot)),
                InstKind::GlobalAddr(gid) => return Some(PointerBase::Global(*gid)),
                InstKind::Copy(src)
                | InstKind::FieldAddr { base: src, .. }
                | InstKind::ElemAddr { base: src, .. } => val = *src,
                _ => return None,
            },
            ValueDef::BlockParam { .. } => return None,
        }
    }
    None
}

/// Performs basic alias analysis between two pointer values in `func`.
#[must_use]
pub fn alias_query(func: &MirFunction, a: ValueId, b: ValueId) -> AliasResult {
    if a == b {
        return AliasResult::MustAlias;
    }
    match (trace_pointer_base(func, a), trace_pointer_base(func, b)) {
        (Some(base_a), Some(base_b)) if base_a != base_b => AliasResult::NoAlias,
        _ => AliasResult::MayAlias,
    }
}
