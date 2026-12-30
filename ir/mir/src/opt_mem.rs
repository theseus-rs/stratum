//! Memory and SSA-promotion optimization passes: `sroa`, `mem2reg`, and `dse`.

use crate::alloc_prelude::*;
use crate::cfg::CfgAnalysis;
use crate::error::Result;
use crate::inst::{Callee, CastOp, InstKind, Intrinsic, MemFlags, Terminator};
use crate::model::{
    BlockId, FuncId, InstId, MirModule, StackSlot, StackSlotId, ValueId, synthetic_span,
};
use crate::opt_analysis::{EscapeAnalysis, alias_query, apply_value_replacements};
use crate::types::{MirType, MirTypeId};
use crate::value::ConstValue;
use alloc::collections::BinaryHeap;
use core::cmp::Reverse;
use core::ops::{Index, IndexMut};
use stratum_arena::Arena;
use stratum_utils::{HashMap, HashSet};

/// Controls whether unused-slot pruning must prove the pre-pruning frame is trap-free or whether
/// the slots being removed were freshly introduced by the current pass (SROA / cold-branch
/// inlining) after the original frame was already validated.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SlotPrunePolicy {
    /// Pre-existing slots: prune only if the pre-pruning frame is proven safe under both peak
    /// resident bounds and cumulative lifetime `ALLOC_META_BYTES`.
    CheckFrameSafety,
    /// Newly created slots (split SROA fields or cloned cold-branch inline slots): pruning them
    /// cannot silence any pre-existing trap.
    NewlyCreatedSlots,
}

/// Module-level Scalar Replacement of Aggregates (`sroa`) across all functions in `module`,
/// computing [`CallGraph`] lazily at most once per pass invocation.
pub(crate) fn run_sroa_module(module: &mut MirModule) -> Result<bool> {
    let fids: Vec<FuncId> = module.funcs().map(|(id, _)| id).collect();
    let mut ignored_callees: Option<HashSet<FuncId>> = None;
    let mut call_graph: Option<CallGraph> = None;
    let mut changed = false;
    for fid in fids {
        let fn_changed =
            run_sroa_with_graph(module, fid, None, &mut ignored_callees, &mut call_graph)?;
        if fn_changed {
            changed = true;
            if let Some(ignored) = ignored_callees.as_mut() {
                record_ignored_return_callees_in_func(module, fid, ignored);
            }
        }
    }
    Ok(changed)
}

/// Scalar Replacement of Aggregates (`sroa`) for a single function `fid`.
#[cfg(test)]
pub(crate) fn run_sroa(module: &mut MirModule, fid: FuncId) -> Result<bool> {
    let mut ignored_callees: Option<HashSet<FuncId>> = None;
    run_sroa_with_graph(module, fid, None, &mut ignored_callees, &mut None)
}

/// Immediately decomposes and promotes stack slots cloned at indices `>= pre_inline_slots` by a
/// cold-branch inline site so standalone `PassId::Inline` never leaves surviving hoisted stack
/// slots on untaken paths.
pub(crate) fn eliminate_inlined_slots_with_graph(
    module: &mut MirModule,
    fid: FuncId,
    pre_inline_slots: usize,
    call_graph: &mut Option<CallGraph>,
) -> Result<bool> {
    let cloned_slots: HashSet<StackSlotId> = module
        .func(fid)
        .slots
        .iter()
        .skip(pre_inline_slots)
        .map(|(sid, _)| sid)
        .collect();
    let mut ignored_callees: Option<HashSet<FuncId>> = None;
    let mut changed = run_sroa_with_graph(
        module,
        fid,
        Some(&cloned_slots),
        &mut ignored_callees,
        call_graph,
    )?;
    let mem2reg_slots: HashSet<StackSlotId> = module
        .func(fid)
        .slots
        .iter()
        .skip(pre_inline_slots)
        .map(|(sid, _)| sid)
        .collect();
    changed |= run_mem2reg_filtered_with_graph(
        module,
        fid,
        Some(&mem2reg_slots),
        SlotPrunePolicy::NewlyCreatedSlots,
        &mut ignored_callees,
        call_graph,
    )?;
    Ok(changed)
}

/// Scalar Replacement of Aggregates (`sroa`): decomposes non-escaped struct stack slots accessed
/// exclusively through `FieldAddr` into per-field stack slots so `mem2reg` can promote them into
/// SSA values.
#[expect(
    clippy::too_many_lines,
    reason = "SROA creates per-field slots, validates whole-struct accesses, and rewrites FieldAddr and zero-stores"
)]
fn run_sroa_with_graph(
    module: &mut MirModule,
    fid: FuncId,
    only_slots: Option<&HashSet<StackSlotId>>,
    ignored_callees: &mut Option<HashSet<FuncId>>,
    call_graph: &mut Option<CallGraph>,
) -> Result<bool> {
    let Some(entry) = module.func(fid).entry else {
        return Ok(false);
    };
    let escape = EscapeAnalysis::compute(module.func(fid), module);
    if escape.sroa_candidates.is_empty() {
        return Ok(false);
    }

    let block_ids: Vec<BlockId> = module.func(fid).blocks.iter().map(|(id, _)| id).collect();
    let mut slot_of_val: HashMap<ValueId, StackSlotId> = HashMap::default();
    let mut const_of_val: HashMap<ValueId, ConstValue> = HashMap::default();
    for &bid in &block_ids {
        for &iid in &module.func(fid).block(bid).insts {
            let inst = module.func(fid).inst(iid);
            match (&inst.kind, inst.result) {
                (InstKind::StackAddr(slot), Some(res)) if escape.sroa_candidates.contains(slot) => {
                    slot_of_val.insert(res, *slot);
                }
                (InstKind::Const(c), Some(res)) => {
                    const_of_val.insert(res, c.clone());
                }
                _ => {}
            }
        }
    }

    let mut used_fields: HashSet<(StackSlotId, usize)> = HashSet::default();
    for &bid in &block_ids {
        for &iid in &module.func(fid).block(bid).insts {
            if let InstKind::FieldAddr { base, field, .. } = &module.func(fid).inst(iid).kind
                && let Some(&sid) = slot_of_val.get(base)
            {
                used_fields.insert((sid, *field));
            }
        }
    }

    let dl = module
        .data_layout()
        .unwrap_or_else(crate::layout::DataLayout::worst_case_upper_bound);
    // Pre-filter structurally eligible struct candidates BEFORE computing `sroa_promotable_fields`
    // so rejected structs (e.g., slots excluded by `only_slots`, with non-scalar used fields, or
    // failing `slot_alloc_is_proven_safe`) never pollute `slot_of_val` / `field_of_val` as benign
    // promotable loads.
    let mut candidates: Vec<StackSlotId> = escape
        .sroa_candidates
        .into_iter()
        .filter(|sid| {
            if let Some(allowed) = only_slots
                && !allowed.contains(sid)
            {
                return false;
            }
            let slot = *module.func(fid).slot(*sid);
            let fields = module.ty(slot.ty).struct_fields();
            if !slot_alloc_is_proven_safe(module, slot) {
                return false;
            }
            used_fields
                .iter()
                .filter(|&&(s, _)| s == *sid)
                .all(|&(_, field_idx)| {
                    fields
                        .get(field_idx)
                        .is_some_and(|f| module.ty(f.ty).is_scalar())
                        && dl
                            .field_offset(module, slot.ty, field_idx)
                            .and_then(|off| i64::try_from(off).ok())
                            .is_some()
                })
        })
        .collect();
    if candidates.is_empty() {
        return Ok(false);
    }
    candidates.sort_by_key(|s| s.raw());

    let cg = call_graph.get_or_insert_with(|| CallGraph::compute(module));
    let original_slots = collect_func_slots(module, fid, &HashSet::default());
    let orig_safe = if only_slots.is_none() {
        func_frame_is_proven_safe_with_graph(module, fid, &original_slots, cg)
    } else {
        func_frame_peak_is_proven_safe_with_graph(module, fid, &original_slots, cg)
    };
    if !orig_safe {
        return Ok(false);
    }

    // Recompute `sroa_promotable_fields` in a monotonic fixed-point loop whenever either
    // `unpromotable_count <= 1` filtering or the greedy `post_sroa_safe` fallback drops any
    // candidate struct, guaranteeing that `sroa_promotable_fields` and post-SROA `mem2reg`
    // analyze the exact same surviving candidate set.
    let mut valid_candidates: HashSet<StackSlotId> = candidates.iter().copied().collect();
    loop {
        slot_of_val.retain(|_, sid| valid_candidates.contains(sid));
        used_fields.retain(|&(sid, _)| valid_candidates.contains(&sid));
        let promotable_fields = sroa_promotable_fields(
            module,
            fid,
            entry,
            &slot_of_val,
            &const_of_val,
            &used_fields,
            ignored_callees,
            true,
        );
        let prev_len = candidates.len();
        candidates.retain(|sid| {
            let unpromotable_count = used_fields
                .iter()
                .filter(|&&(s, field_idx)| {
                    s == *sid && !promotable_fields.contains(&(*sid, field_idx))
                })
                .count();
            // Do not multiply net surviving stack-slot count (and cumulative `ALLOC_META_BYTES`)
            // when `mem2reg` will not eliminate the split fields.
            unpromotable_count <= 1
        });
        if candidates.is_empty() {
            return Ok(false);
        }
        if candidates.len() < prev_len {
            valid_candidates = candidates.iter().copied().collect();
            continue;
        }

        // Verify that replacing the chosen struct slots with their surviving per-field slots keeps
        // the post-SROA frame proven trap-free (preventing per-slot alignment/gap expansion from
        // introducing virtual address-space exhaustion on narrow layouts such as `avr16`).
        let post_sroa_safe = |cand_list: &[StackSlotId],
                              cand_set: &HashSet<StackSlotId>,
                              cg: &mut CallGraph|
         -> bool {
            if only_slots.is_some() {
                let proposed =
                    build_post_sroa_slots(module, fid, cand_list, cand_set, &used_fields, None);
                func_frame_peak_is_proven_safe_with_graph(module, fid, &proposed, cg)
            } else {
                let used_count = cand_list
                    .iter()
                    .map(|sid| used_fields.iter().filter(|&&(s, _)| s == *sid).count())
                    .sum::<usize>();
                let exclude_promotable =
                    (used_count > cand_list.len()).then_some(&promotable_fields);
                let proposed = build_post_sroa_slots(
                    module,
                    fid,
                    cand_list,
                    cand_set,
                    &used_fields,
                    exclude_promotable,
                );
                func_frame_is_proven_safe_with_graph(module, fid, &proposed, cg)
            }
        };
        if post_sroa_safe(&candidates, &valid_candidates, cg) {
            break;
        }
        let mut accepted: Vec<StackSlotId> = Vec::new();
        let mut accepted_set: HashSet<StackSlotId> = HashSet::default();
        for sid in candidates {
            accepted.push(sid);
            accepted_set.insert(sid);
            if !post_sroa_safe(&accepted, &accepted_set, cg) {
                let _ = accepted.pop();
                let _ = accepted_set.remove(&sid);
            }
        }
        if accepted.is_empty() {
            return Ok(false);
        }
        debug_assert!(accepted.len() < prev_len);
        candidates = accepted;
        valid_candidates = accepted_set;
    }

    let mut field_slots: HashMap<(StackSlotId, usize), StackSlotId> = HashMap::default();
    let mut added_field_slots: HashSet<StackSlotId> = HashSet::default();
    for sid in candidates {
        let slot = *module.func(fid).slot(sid);
        let fields = module.ty(slot.ty).struct_fields().to_vec();
        for (idx, field) in fields.iter().enumerate() {
            if !used_fields.contains(&(sid, idx)) {
                continue;
            }
            let new_slot = module.func_mut(fid).add_slot(StackSlot {
                name: field.name,
                ty: field.ty,
                align: None,
                span: slot.span,
            })?;
            field_slots.insert((sid, idx), new_slot);
            added_field_slots.insert(new_slot);
        }
    }

    for &bid in &block_ids {
        let old_insts = module.func(fid).block(bid).insts.clone();
        let mut new_insts = Vec::with_capacity(old_insts.len());
        for iid in old_insts {
            let inst = module.func(fid).inst(iid).clone();
            match &inst.kind {
                InstKind::StackAddr(sid) if valid_candidates.contains(sid) => {}
                InstKind::FieldAddr { base, field, .. } => {
                    if let Some(&sid) = slot_of_val.get(base) {
                        let fslot = *field_slots.index(&(sid, *field));
                        module.func_mut(fid).inst_mut(iid).kind = InstKind::StackAddr(fslot);
                    }
                    new_insts.push(iid);
                }
                InstKind::Store { ptr, val, .. } => {
                    if let Some(&sid) = slot_of_val.get(ptr) {
                        let is_undef = matches!(const_of_val.get(val), Some(ConstValue::Undef(_)));
                        let fields = module
                            .ty(module.func(fid).slot(sid).ty)
                            .struct_fields()
                            .to_vec();
                        let ptr_ty = module.ty_ptr()?;
                        for (idx, field) in fields.iter().enumerate() {
                            let Some(&fslot) = field_slots.get(&(sid, idx)) else {
                                continue;
                            };
                            let (addr_iid, ap) = alloc_detached_val(
                                module,
                                fid,
                                InstKind::StackAddr(fslot),
                                ptr_ty,
                                inst.span,
                            )?;
                            let field_cv = if is_undef {
                                ConstValue::Undef(field.ty)
                            } else {
                                ConstValue::Zero(field.ty)
                            };
                            let (const_iid, cv) = alloc_detached_val(
                                module,
                                fid,
                                InstKind::Const(field_cv),
                                field.ty,
                                inst.span,
                            )?;
                            let st_iid = alloc_detached_void(
                                module,
                                fid,
                                InstKind::Store {
                                    ptr: ap,
                                    val: cv,
                                    flags: MemFlags::default(),
                                },
                                inst.span,
                            )?;
                            new_insts.push(addr_iid);
                            new_insts.push(const_iid);
                            new_insts.push(st_iid);
                        }
                        continue;
                    }
                    new_insts.push(iid);
                }
                _ => new_insts.push(iid),
            }
        }
        module.func_mut(fid).block_mut(bid).insts = new_insts;
    }
    let replace_policy = if only_slots.is_some() {
        SlotPrunePolicy::NewlyCreatedSlots
    } else {
        SlotPrunePolicy::CheckFrameSafety
    };
    let _ = prune_unused_slots_inner_with_graph(
        module,
        fid,
        &valid_candidates,
        &added_field_slots,
        replace_policy,
        call_graph,
    )?;
    let _ = call_graph.as_mut().map(|cg| cg.refresh_func(module, fid));
    // When SROA increases the function's surviving stack-slot count, immediately promote
    // newly split scalar field slots (even when `fid` has no intra-module callers, since
    // exported entry functions can be invoked repeatedly by the host) so standalone
    // `PassId::Sroa` cannot introduce a cumulative `ALLOC_META_BYTES` budget trap.
    if only_slots.is_none() && added_field_slots.len() > valid_candidates.len() {
        let total_slots = module.func(fid).slots.len();
        let start = total_slots.saturating_sub(added_field_slots.len());
        let new_field_slots: HashSet<StackSlotId> = module
            .func(fid)
            .slots
            .iter()
            .skip(start)
            .map(|(sid, _)| sid)
            .collect();
        let _ = run_mem2reg_filtered_with_graph(
            module,
            fid,
            Some(&new_field_slots),
            SlotPrunePolicy::NewlyCreatedSlots,
            ignored_callees,
            call_graph,
        )?;
    }
    Ok(true)
}

fn build_post_sroa_slots(
    module: &MirModule,
    fid: FuncId,
    accepted: &[StackSlotId],
    accepted_set: &HashSet<StackSlotId>,
    used_fields: &HashSet<(StackSlotId, usize)>,
    exclude_promotable: Option<&HashSet<(StackSlotId, usize)>>,
) -> Vec<StackSlot> {
    let func = module.func(fid);
    let mut proposed: Vec<StackSlot> = func
        .slots
        .iter()
        .filter(|(sid, _)| !accepted_set.contains(sid))
        .map(|(_, slot)| *slot)
        .collect();
    for &sid in accepted {
        let slot = *func.slot(sid);
        let fields = module.ty(slot.ty).struct_fields();
        for (idx, field) in fields.iter().enumerate() {
            if used_fields.contains(&(sid, idx))
                && exclude_promotable.is_none_or(|p| !p.contains(&(sid, idx)))
            {
                proposed.push(StackSlot {
                    name: field.name,
                    ty: field.ty,
                    align: None,
                    span: slot.span,
                });
            }
        }
    }
    proposed
}

fn collect_func_slots(
    module: &MirModule,
    fid: FuncId,
    ignored_slots: &HashSet<StackSlotId>,
) -> Vec<StackSlot> {
    module
        .func(fid)
        .slots
        .iter()
        .filter(|(sid, _)| !ignored_slots.contains(sid))
        .map(|(_, slot)| *slot)
        .collect()
}

#[derive(Clone, Copy)]
struct FrameFootprint {
    data_bytes: u64,
    meta_bytes: u64,
    addr_span: u64,
}

impl FrameFootprint {
    const ZERO: Self = Self {
        data_bytes: 0,
        meta_bytes: 0,
        addr_span: 0,
    };

    const fn component_max(self, other: Self) -> Self {
        Self {
            data_bytes: if self.data_bytes >= other.data_bytes {
                self.data_bytes
            } else {
                other.data_bytes
            },
            meta_bytes: if self.meta_bytes >= other.meta_bytes {
                self.meta_bytes
            } else {
                other.meta_bytes
            },
            addr_span: if self.addr_span >= other.addr_span {
                self.addr_span
            } else {
                other.addr_span
            },
        }
    }

    fn saturating_add(self, other: Self) -> Self {
        Self {
            data_bytes: self.data_bytes.saturating_add(other.data_bytes),
            meta_bytes: self.meta_bytes.saturating_add(other.meta_bytes),
            addr_span: self.addr_span.saturating_add(other.addr_span),
        }
    }

    fn checked_add(self, other: Self) -> Option<Self> {
        Some(Self {
            data_bytes: self.data_bytes.checked_add(other.data_bytes)?,
            meta_bytes: self.meta_bytes.checked_add(other.meta_bytes)?,
            addr_span: self.addr_span.checked_add(other.addr_span)?,
        })
    }

    fn checked_mul(self, factor: u64) -> Option<Self> {
        Some(Self {
            data_bytes: self.data_bytes.checked_mul(factor)?,
            meta_bytes: self.meta_bytes.checked_mul(factor)?,
            addr_span: self.addr_span.checked_mul(factor)?,
        })
    }

    const fn within_host(self, max_host: u64) -> bool {
        self.data_bytes <= max_host && self.meta_bytes <= max_host
    }
}

#[derive(Clone, Copy)]
enum CachedGlobalsFootprint {
    Unknown,
    Unsafe,
    Safe {
        data_bytes: u64,
        meta_bytes: u64,
        cursor: u64,
    },
}

/// Module-level call graph used for conservative recursion detection, peak resident frame-cost
/// bounding, and cumulative lifetime `ALLOC_META_BYTES` bounding in memory and inlining passes.
pub(crate) struct CallGraph {
    callees: HashMap<FuncId, Vec<FuncId>>,
    callers: HashMap<FuncId, Vec<FuncId>>,
    direct_call_counts: HashMap<FuncId, HashMap<FuncId, u64>>,
    indirect_callers: HashSet<FuncId>,
    has_alloca: HashSet<FuncId>,
    has_cfg_loop: HashSet<FuncId>,
    has_return_call: HashSet<FuncId>,
    min_non_call_steps: HashMap<FuncId, u64>,
    calls_external: HashSet<FuncId>,
    address_taken: HashSet<FuncId>,
    address_taken_has_decl: bool,
    sig_targets: HashMap<MirTypeId, (Vec<FuncId>, bool)>,
    globals_footprint: CachedGlobalsFootprint,
    frame_costs: HashMap<FuncId, Option<FrameFootprint>>,
}

impl CallGraph {
    /// Computes the conservative direct + address-taken/signature-compatible indirect call graph
    /// for `module`.
    #[expect(
        clippy::too_many_lines,
        reason = "collects direct calls, indirect signatures, address-taken targets, alloca, and external calls in one pass"
    )]
    pub(crate) fn compute(module: &MirModule) -> Self {
        let mut address_taken: HashSet<FuncId> = HashSet::default();
        for (_, g) in module.globals() {
            if let Some(init) = &g.init {
                collect_const_func_addrs(init, &mut address_taken);
            }
        }

        let mut raw_callees: HashMap<FuncId, HashSet<FuncId>> = HashMap::default();
        let mut direct_call_counts: HashMap<FuncId, HashMap<FuncId, u64>> = HashMap::default();
        let mut indirect_callers: HashSet<FuncId> = HashSet::default();
        let mut indirect_call_sigs: HashMap<FuncId, HashSet<MirTypeId>> = HashMap::default();
        let mut has_alloca: HashSet<FuncId> = HashSet::default();
        let mut has_cfg_loop: HashSet<FuncId> = HashSet::default();
        let mut has_return_call: HashSet<FuncId> = HashSet::default();
        let mut min_non_call_steps: HashMap<FuncId, u64> = HashMap::default();
        let mut calls_external: HashSet<FuncId> = HashSet::default();

        for (fid, func) in module.funcs() {
            let Some(entry_bb) = func.entry else {
                continue;
            };
            if compute_func_has_cfg_loop(func, entry_bb) {
                has_cfg_loop.insert(fid);
            }
            min_non_call_steps.insert(fid, compute_min_non_call_steps(func, entry_bb));
            let entry = raw_callees.entry(fid).or_default();
            let direct_counts = direct_call_counts.entry(fid).or_default();
            for (_, bb) in &func.blocks {
                for &iid in &bb.insts {
                    match &func.inst(iid).kind {
                        InstKind::Const(cv) => collect_const_func_addrs(cv, &mut address_taken),
                        InstKind::FuncAddr(target) => {
                            address_taken.insert(*target);
                        }
                        InstKind::Alloca { .. } => {
                            has_alloca.insert(fid);
                        }
                        InstKind::Call { callee, .. } => match callee {
                            Callee::Direct(target) => {
                                entry.insert(*target);
                                *direct_counts.entry(*target).or_insert(0) += 1;
                                if module.func(*target).is_declaration() {
                                    calls_external.insert(fid);
                                }
                            }
                            Callee::Indirect { sig, .. } => {
                                indirect_callers.insert(fid);
                                indirect_call_sigs.entry(fid).or_default().insert(*sig);
                            }
                        },
                        _ => {}
                    }
                }
                if let Some(term) = &bb.terminator {
                    if matches!(term, Terminator::ReturnCall { .. }) {
                        has_return_call.insert(fid);
                    }
                    if let Terminator::Invoke { callee, .. }
                    | Terminator::ReturnCall { callee, .. } = term
                    {
                        match callee {
                            Callee::Direct(target) => {
                                entry.insert(*target);
                                *direct_counts.entry(*target).or_insert(0) += 1;
                                if module.func(*target).is_declaration() {
                                    calls_external.insert(fid);
                                }
                            }
                            Callee::Indirect { sig, .. } => {
                                indirect_callers.insert(fid);
                                indirect_call_sigs.entry(fid).or_default().insert(*sig);
                            }
                        }
                    }
                }
            }
        }

        let address_taken_has_decl = address_taken
            .iter()
            .any(|&target| module.func(target).is_declaration());
        let mut sig_targets: HashMap<MirTypeId, (Vec<FuncId>, bool)> = HashMap::default();
        if !indirect_callers.is_empty() {
            // Group functions by signature once in O(F) so matching indirect call signatures
            // avoids O(F * |sigs| * F) rescans.
            let mut funcs_by_sig: HashMap<&MirType, Vec<(FuncId, bool)>> = HashMap::default();
            let mut unprototyped_decls_by_ret: HashMap<MirTypeId, Vec<FuncId>> = HashMap::default();
            for (f, func) in module.funcs() {
                let is_decl = func.is_declaration();
                funcs_by_sig
                    .entry(module.ty(func.sig))
                    .or_default()
                    .push((f, is_decl));
                if is_decl {
                    let (t_params, t_ret, t_var) = module.func_sig_info(func.sig);
                    if t_params == 0 && t_var {
                        unprototyped_decls_by_ret.entry(t_ret).or_default().push(f);
                    }
                }
            }
            for (&caller, sigs) in &indirect_call_sigs {
                let entry = raw_callees.entry(caller).or_default();
                for &sig in sigs {
                    let (targets, hits_ext) = sig_targets.entry(sig).or_insert_with(|| {
                        let (_, c_ret, c_var) = module.func_sig_info(sig);
                        let mut matched: Vec<FuncId> = Vec::new();
                        let mut hits_decl = false;
                        let mut matched_defined = false;
                        if let Some(bucket) = funcs_by_sig.get(module.ty(sig)) {
                            for &(target, is_decl) in bucket {
                                matched.push(target);
                                if is_decl {
                                    hits_decl = true;
                                } else {
                                    matched_defined = true;
                                }
                            }
                        }
                        if !c_var && let Some(decls) = unprototyped_decls_by_ret.get(&c_ret) {
                            for &target in decls {
                                matched.push(target);
                                hits_decl = true;
                            }
                        }
                        matched.sort_by_key(|f| f.raw());
                        matched.dedup();
                        (matched, hits_decl || !matched_defined)
                    });
                    entry.extend(targets.iter().copied());
                    if *hits_ext {
                        calls_external.insert(caller);
                    }
                }
                // Also ensure explicitly address-taken functions are conservatively connected.
                entry.extend(address_taken.iter().copied());
                if address_taken_has_decl {
                    calls_external.insert(caller);
                }
            }
        }

        let mut forward_edges: HashMap<FuncId, Vec<FuncId>> = HashMap::default();
        let mut reverse_edges: HashMap<FuncId, Vec<FuncId>> = HashMap::default();
        for (caller, targets) in raw_callees {
            let mut list: Vec<FuncId> = targets.into_iter().collect();
            list.sort_by_key(|f| f.raw());
            for &callee in &list {
                reverse_edges.entry(callee).or_default().push(caller);
            }
            forward_edges.insert(caller, list);
        }
        for list in reverse_edges.values_mut() {
            list.sort_by_key(|f| f.raw());
        }

        // Propagate external-call reachability backwards to every transitive caller so that
        // sibling subtrees invoked by an ancestor (e.g. `main -> setup -> host_alloc` before
        // `main -> fid`) conservatively mark `main` as able to invoke external code with
        // persistent allocations in `InterpMemory`.
        let mut ext_worklist: Vec<FuncId> = calls_external.iter().copied().collect();
        while let Some(cur) = ext_worklist.pop() {
            if let Some(preds) = reverse_edges.get(&cur) {
                for &pred in preds {
                    if calls_external.insert(pred) {
                        ext_worklist.push(pred);
                    }
                }
            }
        }

        Self {
            callees: forward_edges,
            callers: reverse_edges,
            direct_call_counts,
            indirect_callers,
            has_alloca,
            has_cfg_loop,
            has_return_call,
            min_non_call_steps,
            calls_external,
            address_taken,
            address_taken_has_decl,
            sig_targets,
            globals_footprint: CachedGlobalsFootprint::Unknown,
            frame_costs: HashMap::default(),
        }
    }

    /// Invalidates the cached stack-frame cost for `fid` after its stack slots are modified.
    pub(crate) fn invalidate_func_slots(&mut self, fid: FuncId) {
        let _ = self.frame_costs.remove(&fid);
    }

    fn compute_sig_targets(module: &MirModule, sig: MirTypeId) -> (Vec<FuncId>, bool) {
        let (_, c_ret, c_var) = module.func_sig_info(sig);
        let mut matched: Vec<FuncId> = Vec::new();
        let mut hits_decl = false;
        let mut matched_defined = false;
        for (target, tf) in module.funcs() {
            let is_decl = tf.is_declaration();
            let compatible = tf.sig == sig
                || (is_decl && {
                    let (t_params, t_ret, t_var) = module.func_sig_info(tf.sig);
                    t_params == 0 && t_var && !c_var && t_ret == c_ret
                });
            if compatible {
                matched.push(target);
                if is_decl {
                    hits_decl = true;
                } else {
                    matched_defined = true;
                }
            }
        }
        matched.sort_by_key(|f| f.raw());
        (matched, hits_decl || !matched_defined)
    }

    /// Incrementally updates `fid`'s outgoing call edges, `alloca`/indirect/loop/tail-call flags,
    /// minimum non-call step count, and cached frame cost after transforming only `fid` (e.g.,
    /// inlining a callee into `fid`), avoiding a full-module rescan.
    #[expect(
        clippy::too_many_lines,
        reason = "incrementally refreshes direct/indirect call edges, CFG loop/tail-call/step flags, and external reachability for a single function"
    )]
    pub(crate) fn refresh_func(&mut self, module: &MirModule, fid: FuncId) {
        let _ = self.frame_costs.remove(&fid);
        let _ = self.direct_call_counts.remove(&fid);
        if let Some(old_callees) = self.callees.remove(&fid) {
            for old_c in old_callees {
                if let Some(preds) = self.callers.get_mut(&old_c) {
                    preds.retain(|&c| c != fid);
                }
            }
        }
        let func = module.func(fid);
        let Some(entry_bb) = func.entry else {
            let _ = self.indirect_callers.remove(&fid);
            let _ = self.has_alloca.remove(&fid);
            let _ = self.has_cfg_loop.remove(&fid);
            let _ = self.has_return_call.remove(&fid);
            let _ = self.min_non_call_steps.remove(&fid);
            return;
        };
        if compute_func_has_cfg_loop(func, entry_bb) {
            self.has_cfg_loop.insert(fid);
        } else {
            let _ = self.has_cfg_loop.remove(&fid);
        }
        self.min_non_call_steps
            .insert(fid, compute_min_non_call_steps(func, entry_bb));
        let mut new_callees: HashSet<FuncId> = HashSet::default();
        let mut new_direct_counts: HashMap<FuncId, u64> = HashMap::default();
        let mut indirect_sigs: HashSet<MirTypeId> = HashSet::default();
        let mut fid_has_alloca = false;
        let mut fid_has_return_call = false;
        let mut direct_ext = false;
        for (_, bb) in &func.blocks {
            for &iid in &bb.insts {
                match &func.inst(iid).kind {
                    InstKind::Alloca { .. } => fid_has_alloca = true,
                    InstKind::Call { callee, .. } => match callee {
                        Callee::Direct(target) => {
                            new_callees.insert(*target);
                            *new_direct_counts.entry(*target).or_insert(0) += 1;
                            if module.func(*target).is_declaration() {
                                direct_ext = true;
                            }
                        }
                        Callee::Indirect { sig, .. } => {
                            indirect_sigs.insert(*sig);
                        }
                    },
                    _ => {}
                }
            }
            if let Some(term) = &bb.terminator {
                if matches!(term, Terminator::ReturnCall { .. }) {
                    fid_has_return_call = true;
                }
                if let Terminator::Invoke { callee, .. } | Terminator::ReturnCall { callee, .. } =
                    term
                {
                    match callee {
                        Callee::Direct(target) => {
                            new_callees.insert(*target);
                            *new_direct_counts.entry(*target).or_insert(0) += 1;
                            if module.func(*target).is_declaration() {
                                direct_ext = true;
                            }
                        }
                        Callee::Indirect { sig, .. } => {
                            indirect_sigs.insert(*sig);
                        }
                    }
                }
            }
        }
        if fid_has_alloca {
            self.has_alloca.insert(fid);
        } else {
            let _ = self.has_alloca.remove(&fid);
        }
        if fid_has_return_call {
            self.has_return_call.insert(fid);
        } else {
            let _ = self.has_return_call.remove(&fid);
        }
        self.direct_call_counts.insert(fid, new_direct_counts);
        if indirect_sigs.is_empty() {
            let _ = self.indirect_callers.remove(&fid);
        } else {
            self.indirect_callers.insert(fid);
            for sig in indirect_sigs {
                let (targets, hits_ext) = self
                    .sig_targets
                    .entry(sig)
                    .or_insert_with(|| Self::compute_sig_targets(module, sig));
                new_callees.extend(targets.iter().copied());
                if *hits_ext {
                    direct_ext = true;
                }
            }
            new_callees.extend(self.address_taken.iter().copied());
            if self.address_taken_has_decl {
                direct_ext = true;
            }
        }
        let mut list: Vec<FuncId> = new_callees.into_iter().collect();
        list.sort_by_key(|f| f.raw());
        let reaches_ext = direct_ext || list.iter().any(|c| self.calls_external.contains(c));
        for &callee in &list {
            let preds = self.callers.entry(callee).or_default();
            let pos = preds.partition_point(|f| f.raw() < fid.raw());
            preds.insert(pos, fid);
        }
        self.callees.insert(fid, list);
        if reaches_ext && self.calls_external.insert(fid) {
            let mut ext_worklist = vec![fid];
            while let Some(cur) = ext_worklist.pop() {
                if let Some(preds) = self.callers.get(&cur) {
                    for &pred in preds {
                        if self.calls_external.insert(pred) {
                            ext_worklist.push(pred);
                        }
                    }
                }
            }
        }
    }

    fn direct_call_count(&self, src: FuncId, dst: FuncId) -> u64 {
        self.direct_call_counts
            .get(&src)
            .and_then(|m| m.get(&dst).copied())
            .unwrap_or(0)
    }

    fn min_non_call_steps_of(&self, fid: FuncId) -> u64 {
        self.min_non_call_steps.get(&fid).copied().unwrap_or(0)
    }

    /// Returns the set of all functions reachable during any execution that can enter `target`:
    /// `{target} ∪ ancestors(target) ∪ descendants({target} ∪ ancestors(target))`.
    fn execution_closure_of(&self, target: FuncId) -> HashSet<FuncId> {
        let mut closure = self.ancestors_of(target);
        closure.insert(target);
        let mut worklist: Vec<FuncId> = closure.iter().copied().collect();
        while let Some(cur) = worklist.pop() {
            if let Some(nexts) = self.callees.get(&cur) {
                for &n in nexts {
                    if closure.insert(n) {
                        worklist.push(n);
                    }
                }
            }
        }
        closure
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "caches module-wide global allocation footprint once per CallGraph"
    )]
    fn cached_globals_footprint(
        &mut self,
        module: &MirModule,
        dl: crate::layout::DataLayout,
        is_target_neutral: bool,
        max_host: u64,
        align_floor: u64,
        gap: u64,
        data_limit: u64,
        data_base: u64,
    ) -> Option<(u64, u64, u64)> {
        match self.globals_footprint {
            CachedGlobalsFootprint::Safe {
                data_bytes,
                meta_bytes,
                cursor,
            } => return Some((data_bytes, meta_bytes, cursor)),
            CachedGlobalsFootprint::Unsafe => return None,
            CachedGlobalsFootprint::Unknown => {}
        }
        let mut total_bytes = 0_u64;
        let mut total_meta = 0_u64;
        let mut cursor = data_base;
        let ok = seed_module_globals(
            module,
            dl,
            is_target_neutral,
            max_host,
            align_floor,
            gap,
            data_limit,
            &mut total_bytes,
            &mut total_meta,
            &mut cursor,
        );
        if ok {
            self.globals_footprint = CachedGlobalsFootprint::Safe {
                data_bytes: total_bytes,
                meta_bytes: total_meta,
                cursor,
            };
            Some((total_bytes, total_meta, cursor))
        } else {
            self.globals_footprint = CachedGlobalsFootprint::Unsafe;
            None
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "caches per-function worst-case stack frame cost across CallGraph queries"
    )]
    fn cached_frame_cost(
        &mut self,
        module: &MirModule,
        fid: FuncId,
        dl: crate::layout::DataLayout,
        is_target_neutral: bool,
        align_floor: u64,
        gap: u64,
        max_host: u64,
    ) -> Option<FrameFootprint> {
        if let Some(&cached) = self.frame_costs.get(&fid) {
            return cached;
        }
        let cost = frame_worst_case_cost(
            module,
            module.func(fid).slots.iter().map(|(_, s)| *s),
            dl,
            is_target_neutral,
            align_floor,
            gap,
            max_host,
        );
        self.frame_costs.insert(fid, cost);
        cost
    }

    /// Returns `true` if `fid` can reach itself along one or more call-graph edges (direct or
    /// mutual recursion), or if `fid` (or any function reachable from `fid`) performs an indirect
    /// call that could re-enter `fid`.
    pub(crate) fn is_func_potentially_recursive(&self, fid: FuncId) -> bool {
        if self.indirect_callers.contains(&fid) {
            return true;
        }
        let mut visited: HashSet<FuncId> = HashSet::default();
        let mut worklist: Vec<FuncId> = Vec::new();
        if let Some(nexts) = self.callees.get(&fid) {
            for &next in nexts {
                if next == fid || self.indirect_callers.contains(&next) {
                    return true;
                }
                visited.insert(next);
                worklist.push(next);
            }
        }
        while let Some(cur) = worklist.pop() {
            if let Some(nexts) = self.callees.get(&cur) {
                for &next in nexts {
                    if next == fid || self.indirect_callers.contains(&next) {
                        return true;
                    }
                    if visited.insert(next) {
                        worklist.push(next);
                    }
                }
            }
        }
        false
    }

    fn ancestors_of(&self, target: FuncId) -> HashSet<FuncId> {
        let mut ancestors: HashSet<FuncId> = HashSet::default();
        let mut worklist: Vec<FuncId> = Vec::new();
        if let Some(preds) = self.callers.get(&target) {
            ancestors.extend(preds.iter().copied());
            worklist.extend(preds.iter().copied());
        }
        while let Some(cur) = worklist.pop() {
            if let Some(preds) = self.callers.get(&cur) {
                for &p in preds {
                    if ancestors.insert(p) {
                        worklist.push(p);
                    }
                }
            }
        }
        ancestors
    }

    fn descendants_of(&self, target: FuncId) -> HashSet<FuncId> {
        let mut descendants: HashSet<FuncId> = HashSet::default();
        let mut worklist: Vec<FuncId> = Vec::new();
        if let Some(nexts) = self.callees.get(&target) {
            descendants.extend(nexts.iter().copied());
            worklist.extend(nexts.iter().copied());
        }
        while let Some(cur) = worklist.pop() {
            if let Some(nexts) = self.callees.get(&cur) {
                for &n in nexts {
                    if descendants.insert(n) {
                        worklist.push(n);
                    }
                }
            }
        }
        descendants
    }

    fn compute_sccs(&self, subset: &HashSet<FuncId>) -> (HashMap<FuncId, usize>, Vec<Vec<FuncId>>) {
        let mut nodes: Vec<FuncId> = subset.iter().copied().collect();
        nodes.sort_by_key(|f| f.raw());
        let mut visited: HashSet<FuncId> = HashSet::default();
        let mut order: Vec<FuncId> = Vec::with_capacity(nodes.len());
        let mut stack: Vec<(FuncId, usize)> = Vec::new();
        for &start in &nodes {
            if !visited.insert(start) {
                continue;
            }
            stack.push((start, 0));
            while let Some((u, next_idx)) = stack.last_mut() {
                let cur = *u;
                let nexts = self.callees.get(&cur).map_or(&[][..], Vec::as_slice);
                if let Some(&v) = nexts.get(*next_idx) {
                    *next_idx += 1;
                    if subset.contains(&v) && visited.insert(v) {
                        stack.push((v, 0));
                    }
                } else {
                    let _ = stack.pop();
                    order.push(cur);
                }
            }
        }

        let mut scc_id: HashMap<FuncId, usize> = HashMap::default();
        let mut scc_nodes: Vec<Vec<FuncId>> = Vec::new();
        for &start in order.iter().rev() {
            if scc_id.contains_key(&start) {
                continue;
            }
            let cid = scc_nodes.len();
            let mut comp = Vec::new();
            let mut stack = vec![start];
            scc_id.insert(start, cid);
            while let Some(u) = stack.pop() {
                comp.push(u);
                if let Some(preds) = self.callers.get(&u) {
                    for &p in preds {
                        if subset.contains(&p) && !scc_id.contains_key(&p) {
                            scc_id.insert(p, cid);
                            stack.push(p);
                        }
                    }
                }
            }
            scc_nodes.push(comp);
        }
        (scc_id, scc_nodes)
    }

    /// Computes a sound conservative upper bound on live stack-frame allocations (data bytes,
    /// `ALLOC_META_BYTES`, and virtual address span) that could already be resident when `target`
    /// is entered, returning `None` if an ancestor performs dynamic `alloca`, calls an external
    /// declaration, has an unsafe slot, or exceeds `max_host` / `u64` bounds.
    #[expect(
        clippy::too_many_arguments,
        reason = "bounds worst-case resident caller footprint over SCC condensation"
    )]
    fn max_caller_footprint(
        &mut self,
        module: &MirModule,
        target: FuncId,
        target_slots: &[StackSlot],
        dl: crate::layout::DataLayout,
        is_target_neutral: bool,
        pointer_bytes: u8,
        max_host: u64,
    ) -> Option<FrameFootprint> {
        let ancestors = self.ancestors_of(target);
        if ancestors.is_empty() {
            return Some(FrameFootprint {
                data_bytes: 0,
                meta_bytes: 0,
                addr_span: 0,
            });
        }
        let (_, _, align_floor, gap, _, _) = crate::interp_mem::addr_space_params(pointer_bytes);

        let mut costs: HashMap<FuncId, FrameFootprint> = HashMap::default();
        for &u in &ancestors {
            if self.has_alloca.contains(&u) {
                return None;
            }
            let cost = if u == target {
                frame_worst_case_cost(
                    module,
                    target_slots.iter().copied(),
                    dl,
                    is_target_neutral,
                    align_floor,
                    gap,
                    max_host,
                )?
            } else {
                self.cached_frame_cost(
                    module,
                    u,
                    dl,
                    is_target_neutral,
                    align_floor,
                    gap,
                    max_host,
                )?
            };
            costs.insert(u, cost);
        }

        let (scc_id, scc_nodes) = self.compute_sccs(&ancestors);
        let max_caller_depth =
            u64::try_from(crate::interp::DEFAULT_MAX_CALL_DEPTH.saturating_sub(1))
                .unwrap_or(u64::MAX);
        let mut dp = vec![FrameFootprint::ZERO; scc_nodes.len()];

        // Kosaraju produces SCCs in topological order (sources before sinks).
        for (cid, comp) in scc_nodes.iter().enumerate() {
            let is_cyclic = comp.len() > 1
                || comp
                    .first()
                    .is_some_and(|&u| self.callees.get(&u).is_some_and(|nexts| nexts.contains(&u)));
            let scc_cost = if is_cyclic {
                comp.iter()
                    .fold(FrameFootprint::ZERO, |acc, u| {
                        acc.component_max(*costs.index(u))
                    })
                    .checked_mul(max_caller_depth)?
            } else {
                *costs.index(comp.index(0))
            };

            let mut pred_cost = FrameFootprint::ZERO;
            for &u in comp {
                if let Some(preds) = self.callers.get(&u) {
                    for &p in preds {
                        let pcid = *scc_id.index(&p);
                        if pcid != cid {
                            pred_cost = pred_cost.component_max(*dp.index(pcid));
                        }
                    }
                }
            }
            let total = pred_cost.checked_add(scc_cost)?;
            if !total.within_host(max_host) {
                return None;
            }
            *dp.index_mut(cid) = total;
        }

        let mut max_fp = FrameFootprint::ZERO;
        for &p in self.callers.index(&target) {
            let pcid = *scc_id.index(&p);
            max_fp = max_fp.component_max(*dp.index(pcid));
        }
        Some(max_fp)
    }

    /// Computes a sound conservative upper bound on peak descendant stack-frame allocations (data
    /// bytes, `ALLOC_META_BYTES`, and virtual address span) that could execute while `target`'s
    /// frame is live, returning `None` if any reachable descendant performs `alloca`, has an
    /// unsafe slot, or exceeds `max_host` / `u64` bounds.
    #[expect(
        clippy::too_many_arguments,
        reason = "bounds worst-case descendant stack footprint over SCC condensation"
    )]
    fn max_descendant_footprint(
        &mut self,
        module: &MirModule,
        target: FuncId,
        target_slots: &[StackSlot],
        dl: crate::layout::DataLayout,
        is_target_neutral: bool,
        pointer_bytes: u8,
        max_host: u64,
    ) -> Option<FrameFootprint> {
        let descendants = self.descendants_of(target);
        if descendants.is_empty() {
            return Some(FrameFootprint {
                data_bytes: 0,
                meta_bytes: 0,
                addr_span: 0,
            });
        }
        let (_, _, align_floor, gap, _, _) = crate::interp_mem::addr_space_params(pointer_bytes);

        let mut costs: HashMap<FuncId, FrameFootprint> = HashMap::default();
        for &u in &descendants {
            if self.has_alloca.contains(&u) {
                return None;
            }
            let cost = if u == target {
                frame_worst_case_cost(
                    module,
                    target_slots.iter().copied(),
                    dl,
                    is_target_neutral,
                    align_floor,
                    gap,
                    max_host,
                )?
            } else {
                self.cached_frame_cost(
                    module,
                    u,
                    dl,
                    is_target_neutral,
                    align_floor,
                    gap,
                    max_host,
                )?
            };
            costs.insert(u, cost);
        }

        let (scc_id, scc_nodes) = self.compute_sccs(&descendants);
        let max_callee_depth =
            u64::try_from(crate::interp::DEFAULT_MAX_CALL_DEPTH.saturating_sub(1))
                .unwrap_or(u64::MAX);
        let mut dp = vec![FrameFootprint::ZERO; scc_nodes.len()];

        // Process SCCs in reverse topological order (sinks before sources).
        for (cid, comp) in scc_nodes.iter().enumerate().rev() {
            let is_cyclic = comp.len() > 1
                || comp
                    .first()
                    .is_some_and(|&u| self.callees.get(&u).is_some_and(|nexts| nexts.contains(&u)));
            let scc_cost = if is_cyclic {
                comp.iter()
                    .fold(FrameFootprint::ZERO, |acc, u| {
                        acc.component_max(*costs.index(u))
                    })
                    .checked_mul(max_callee_depth)?
            } else {
                *costs.index(comp.index(0))
            };

            let mut child_cost = FrameFootprint::ZERO;
            for &u in comp {
                for &v in self.callees.index(&u) {
                    let scid = *scc_id.index(&v);
                    if scid != cid {
                        child_cost = child_cost.component_max(*dp.index(scid));
                    }
                }
            }
            let total = child_cost.checked_add(scc_cost)?;
            if !total.within_host(max_host) {
                return None;
            }
            *dp.index_mut(cid) = total;
        }

        let mut max_fp = FrameFootprint::ZERO;
        for &c in self.callees.index(&target) {
            let scid = *scc_id.index(&c);
            max_fp = max_fp.component_max(*dp.index(scid));
        }
        Some(max_fp)
    }
}

/// Returns `true` if `func`'s CFG contains any reachable cycle.
fn compute_func_has_cfg_loop(func: &crate::model::MirFunction, entry: BlockId) -> bool {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Color {
        Gray,
        Black,
    }
    enum Action {
        Enter(BlockId),
        Leave(BlockId),
    }

    let mut colors: HashMap<BlockId, Color> = HashMap::default();
    let mut stack = vec![Action::Enter(entry)];
    while let Some(act) = stack.pop() {
        match act {
            Action::Enter(bid) => {
                if colors.contains_key(&bid) {
                    continue;
                }
                colors.insert(bid, Color::Gray);
                stack.push(Action::Leave(bid));
                let mut succs = Vec::new();
                func.block(bid).for_each_successor(|s| succs.push(s));
                for s in succs {
                    if colors.get(&s).copied() == Some(Color::Gray) {
                        return true;
                    }
                    if !colors.contains_key(&s) {
                        stack.push(Action::Enter(s));
                    }
                }
            }
            Action::Leave(bid) => {
                colors.insert(bid, Color::Black);
            }
        }
    }
    false
}

/// Computes a sound lower bound on the number of non-call interpreter steps executed by every
/// invocation of `func` from its entry block before it can return, unwind, trap, tail-call, or
/// invoke any callee.
fn compute_min_non_call_steps(func: &crate::model::MirFunction, entry: BlockId) -> u64 {
    let mut dist: HashMap<BlockId, u64> = HashMap::default();
    let mut heap: BinaryHeap<Reverse<(u64, u32)>> = BinaryHeap::new();
    dist.insert(entry, 0);
    heap.push(Reverse((0, entry.raw())));
    let mut best_exit = u64::MAX;
    while let Some(Reverse((base, raw_bid))) = heap.pop() {
        if base >= best_exit {
            break;
        }
        let bid = BlockId::from_raw(raw_bid);
        if dist.get(&bid).copied().unwrap_or(u64::MAX) < base {
            continue;
        }
        let bb = func.block(bid);
        if let Some(first_call) = bb
            .insts
            .iter()
            .position(|&iid| matches!(func.inst(iid).kind, InstKind::Call { .. }))
        {
            let steps = base.saturating_add(u64::try_from(first_call).unwrap_or(u64::MAX));
            if steps < best_exit {
                best_exit = steps;
            }
            continue;
        }
        let inst_steps = u64::try_from(bb.insts.len()).unwrap_or(u64::MAX);
        match bb.terminator.as_ref() {
            Some(Terminator::Invoke { .. } | Terminator::ReturnCall { .. }) => {
                let steps = base.saturating_add(inst_steps);
                if steps < best_exit {
                    best_exit = steps;
                }
            }
            Some(Terminator::Jump(_) | Terminator::Branch { .. } | Terminator::Switch { .. }) => {
                let next_cost = base.saturating_add(inst_steps).saturating_add(1);
                if next_cost < best_exit {
                    bb.for_each_successor(|succ| {
                        let prev = dist.get(&succ).copied().unwrap_or(u64::MAX);
                        if next_cost < prev {
                            dist.insert(succ, next_cost);
                            heap.push(Reverse((next_cost, succ.raw())));
                        }
                    });
                }
            }
            None
            | Some(
                Terminator::Return(_)
                | Terminator::Throw { .. }
                | Terminator::Resume { .. }
                | Terminator::Trap { .. }
                | Terminator::Unreachable,
            ) => {
                let steps = base.saturating_add(inst_steps).saturating_add(1);
                if steps < best_exit {
                    best_exit = steps;
                }
            }
        }
    }
    best_exit.min(crate::interp::DEFAULT_MAX_STEPS)
}

fn collect_const_func_addrs(cv: &ConstValue, out: &mut HashSet<FuncId>) {
    let mut stack = vec![cv];
    while let Some(cur) = stack.pop() {
        match cur {
            ConstValue::FuncAddr(fid) => {
                out.insert(*fid);
            }
            ConstValue::Aggregate { elements, .. } => {
                for e in elements {
                    stack.push(e);
                }
            }
            ConstValue::Union { value, .. } => stack.push(value),
            _ => {}
        }
    }
}

fn slot_size_and_align(
    module: &MirModule,
    dl: crate::layout::DataLayout,
    is_target_neutral: bool,
    ty: MirTypeId,
    align: Option<u32>,
) -> Option<(u64, u64)> {
    let sz = dl.checked_size_of(module, ty)?;
    let max_sz = u64::try_from(usize::MAX)
        .unwrap_or(u64::MAX)
        .min(i64::MAX.cast_unsigned());
    if sz > max_sz {
        return None;
    }
    let nat_align = dl.align_of(module, ty).max(1);
    let eff_align = align.map_or(nat_align, u64::from).max(1);
    if !eff_align.is_power_of_two() {
        return None;
    }
    if is_target_neutral && eff_align > nat_align.max(16) {
        return None;
    }
    Some((sz, eff_align))
}

fn frame_worst_case_cost(
    module: &MirModule,
    slots: impl Iterator<Item = StackSlot>,
    dl: crate::layout::DataLayout,
    is_target_neutral: bool,
    align_floor: u64,
    gap: u64,
    max_host: u64,
) -> Option<FrameFootprint> {
    let alloc_meta = u64::try_from(crate::interp_mem::ALLOC_META_BYTES).unwrap_or(u64::MAX);
    let mut data_bytes = 0_u64;
    let mut meta_bytes = 0_u64;
    let mut addr_span = 0_u64;
    for slot in slots {
        let (sz, eff_align) =
            slot_size_and_align(module, dl, is_target_neutral, slot.ty, slot.align)?;
        data_bytes = data_bytes.checked_add(sz)?;
        if data_bytes > max_host {
            return None;
        }
        meta_bytes = meta_bytes.checked_add(alloc_meta)?;
        if meta_bytes > max_host {
            return None;
        }
        let req_align = eff_align.max(align_floor);
        let pad = req_align.saturating_sub(1);
        let step = sz
            .max(1)
            .checked_add(gap)
            .and_then(|v| crate::layout::checked_align_up(v, align_floor))?;
        addr_span = addr_span.checked_add(pad)?.checked_add(step)?;
    }
    Some(FrameFootprint {
        data_bytes,
        meta_bytes,
        addr_span,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "simulates one InterpMemory::checked_alloc step with explicit data/metadata budget and address-space parameters"
)]
fn simulate_alloc_step(
    total_bytes: &mut u64,
    total_meta: &mut u64,
    cursor: &mut u64,
    sz: u64,
    eff_align: u64,
    max_host: u64,
    align_floor: u64,
    gap: u64,
    data_limit: u64,
) -> bool {
    let alloc_meta = u64::try_from(crate::interp_mem::ALLOC_META_BYTES).unwrap_or(u64::MAX);
    let Some(next_total) = total_bytes.checked_add(sz) else {
        return false;
    };
    if next_total > max_host {
        return false;
    }
    let Some(next_meta) = total_meta.checked_add(alloc_meta) else {
        return false;
    };
    if next_meta > max_host {
        return false;
    }
    *total_bytes = next_total;
    *total_meta = next_meta;

    let req_align = eff_align.max(align_floor);
    let Some(base) = crate::layout::checked_align_up(*cursor, req_align) else {
        return false;
    };
    let Some(end) = base.checked_add(sz) else {
        return false;
    };
    if end > data_limit {
        return false;
    }
    let region_end_limit = data_limit.saturating_add(1);
    let span = sz.max(1);
    let Some(min_end) = base.checked_add(span).filter(|&e| e <= region_end_limit) else {
        return false;
    };
    *cursor = base
        .checked_add(span)
        .and_then(|v| v.checked_add(gap))
        .and_then(|v| crate::layout::checked_align_up(v, align_floor))
        .filter(|&e| e <= region_end_limit)
        .unwrap_or(min_end);
    true
}

#[expect(
    clippy::too_many_arguments,
    reason = "seeds sequential InterpMemory::init_module global allocations with explicit layout parameters"
)]
fn seed_module_globals(
    module: &MirModule,
    dl: crate::layout::DataLayout,
    is_target_neutral: bool,
    max_host: u64,
    align_floor: u64,
    gap: u64,
    data_limit: u64,
    total_bytes: &mut u64,
    total_meta: &mut u64,
    cursor: &mut u64,
) -> bool {
    for (_, g) in module.globals() {
        let Some((sz, eff_align)) =
            slot_size_and_align(module, dl, is_target_neutral, g.ty, g.align)
        else {
            return false;
        };
        if !simulate_alloc_step(
            total_bytes,
            total_meta,
            cursor,
            sz,
            eff_align,
            max_host,
            align_floor,
            gap,
            data_limit,
        ) {
            return false;
        }
    }
    true
}

/// Returns `true` if allocating `slot` on function entry after all module globals is
/// conservatively proven not to trap from layout size overflow, host memory/metadata budget
/// exhaustion, or target virtual address-space exhaustion (including explicit over-alignment)
/// across valid layouts (using `pointer_bytes = 1` when target-neutral).
pub(crate) fn slot_alloc_is_proven_safe(module: &MirModule, slot: StackSlot) -> bool {
    let is_target_neutral = module.data_layout().is_none();
    let dl = module
        .data_layout()
        .unwrap_or_else(crate::layout::DataLayout::worst_case_upper_bound);
    let pointer_bytes = module
        .data_layout()
        .map_or(1, |layout| layout.pointer_bytes);
    let max_host = u64::try_from(crate::interp_mem::DEFAULT_MAX_MEMORY_BYTES).unwrap_or(u64::MAX);
    let (data_base, _, align_floor, gap, data_limit, _) =
        crate::interp_mem::addr_space_params(pointer_bytes);

    let mut total_bytes = 0_u64;
    let mut total_meta = 0_u64;
    let mut cursor = data_base;
    if !seed_module_globals(
        module,
        dl,
        is_target_neutral,
        max_host,
        align_floor,
        gap,
        data_limit,
        &mut total_bytes,
        &mut total_meta,
        &mut cursor,
    ) {
        return false;
    }
    let Some((sz, eff_align)) =
        slot_size_and_align(module, dl, is_target_neutral, slot.ty, slot.align)
    else {
        return false;
    };
    simulate_alloc_step(
        &mut total_bytes,
        &mut total_meta,
        &mut cursor,
        sz,
        eff_align,
        max_host,
        align_floor,
        gap,
        data_limit,
    )
}

/// Returns `true` if sequentially allocating `proposed_slots` for `fid` on top of all module
/// globals and any live caller/recursive frames — together with the worst-case peak stack
/// footprint (data bytes, `ALLOC_META_BYTES`, and virtual address span) of `fid`'s reachable
/// descendants — is conservatively proven not to trap (using `pointer_bytes = 1` when `module` is
/// target-neutral), and neither `fid`, its ancestors, nor its reachable descendants perform
/// `alloca`, and no defined function in the module can invoke external/unknown targets (which
/// could persist allocations in `InterpMemory` across sibling subtrees or sequential host
/// `MirInterpreter::call` entries).
pub(crate) fn func_frame_peak_is_proven_safe_with_graph(
    module: &MirModule,
    fid: FuncId,
    proposed_slots: &[StackSlot],
    call_graph: &mut CallGraph,
) -> bool {
    if call_graph.has_alloca.contains(&fid) || !call_graph.calls_external.is_empty() {
        return false;
    }
    let is_target_neutral = module.data_layout().is_none();
    let dl = module
        .data_layout()
        .unwrap_or_else(crate::layout::DataLayout::worst_case_upper_bound);
    let max_host = u64::try_from(crate::interp_mem::DEFAULT_MAX_MEMORY_BYTES).unwrap_or(u64::MAX);
    let pointer_bytes = module
        .data_layout()
        .map_or(1, |layout| layout.pointer_bytes);
    let (data_base, _, align_floor, gap, data_limit, _) =
        crate::interp_mem::addr_space_params(pointer_bytes);

    let Some((mut total_bytes, mut total_meta, mut cursor)) = call_graph.cached_globals_footprint(
        module,
        dl,
        is_target_neutral,
        max_host,
        align_floor,
        gap,
        data_limit,
        data_base,
    ) else {
        return false;
    };

    let Some(caller_fp) = call_graph.max_caller_footprint(
        module,
        fid,
        proposed_slots,
        dl,
        is_target_neutral,
        pointer_bytes,
        max_host,
    ) else {
        return false;
    };
    let next_fp = (FrameFootprint {
        data_bytes: total_bytes,
        meta_bytes: total_meta,
        addr_span: cursor,
    })
    .saturating_add(caller_fp);
    if !next_fp.within_host(max_host) || next_fp.addr_span > data_limit.saturating_add(1) {
        return false;
    }
    total_bytes = next_fp.data_bytes;
    total_meta = next_fp.meta_bytes;
    cursor = next_fp.addr_span;

    for &slot in proposed_slots {
        let Some((sz, eff_align)) =
            slot_size_and_align(module, dl, is_target_neutral, slot.ty, slot.align)
        else {
            return false;
        };
        if !simulate_alloc_step(
            &mut total_bytes,
            &mut total_meta,
            &mut cursor,
            sz,
            eff_align,
            max_host,
            align_floor,
            gap,
            data_limit,
        ) {
            return false;
        }
    }

    let Some(desc_fp) = call_graph.max_descendant_footprint(
        module,
        fid,
        proposed_slots,
        dl,
        is_target_neutral,
        pointer_bytes,
        max_host,
    ) else {
        return false;
    };
    (FrameFootprint {
        data_bytes: total_bytes,
        meta_bytes: total_meta,
        addr_span: cursor,
    })
    .checked_add(desc_fp)
    .is_some_and(|peak| {
        peak.within_host(max_host) && peak.addr_span <= data_limit.saturating_add(1)
    })
}

#[derive(Clone, Copy)]
enum SccCallBound {
    Bounded(u64),
    Unbounded,
}

fn classify_scc_call_bounds(
    call_graph: &CallGraph,
    scc_id: &HashMap<FuncId, usize>,
    scc_nodes: &[Vec<FuncId>],
) -> Vec<SccCallBound> {
    let max_steps_u64 = crate::interp::DEFAULT_MAX_STEPS;
    let max_depth_u64 = u64::try_from(crate::interp::DEFAULT_MAX_CALL_DEPTH).unwrap_or(u64::MAX);
    let mut scc_bound = vec![SccCallBound::Unbounded; scc_nodes.len()];

    // Kosaraju produces SCCs in topological order (sources before sinks).
    for (cid, comp) in scc_nodes.iter().enumerate() {
        let mut in_calls: u64 = 0;
        let mut caller_unbounded = false;
        for &u in comp {
            if let Some(preds) = call_graph.callers.get(&u) {
                for &p in preds {
                    if let Some(&pcid) = scc_id.get(&p)
                        && pcid != cid
                    {
                        match *scc_bound.index(pcid) {
                            SccCallBound::Unbounded => caller_unbounded = true,
                            SccCallBound::Bounded(_)
                                if call_graph.has_cfg_loop.contains(&p)
                                    || call_graph.indirect_callers.contains(&p) =>
                            {
                                caller_unbounded = true;
                            }
                            SccCallBound::Bounded(p_calls) => {
                                let edge_mult = call_graph.direct_call_count(p, u).max(1);
                                match p_calls
                                    .checked_mul(edge_mult)
                                    .and_then(|v| in_calls.checked_add(v))
                                {
                                    Some(next) if next <= max_steps_u64 => in_calls = next,
                                    _ => caller_unbounded = true,
                                }
                            }
                        }
                    }
                }
            }
        }
        if caller_unbounded {
            *scc_bound.index_mut(cid) = SccCallBound::Unbounded;
            continue;
        }
        let entries = in_calls.max(1);
        let is_cyclic = comp.len() > 1
            || comp.first().is_some_and(|&u| {
                call_graph
                    .callees
                    .get(&u)
                    .is_some_and(|nexts| nexts.contains(&u))
            });
        if is_cyclic {
            let linear_rec = comp.iter().all(|&u| {
                if call_graph.has_cfg_loop.contains(&u)
                    || call_graph.has_return_call.contains(&u)
                    || call_graph.indirect_callers.contains(&u)
                {
                    return false;
                }
                let internal_calls: u64 = comp
                    .iter()
                    .map(|&v| call_graph.direct_call_count(u, v))
                    .fold(0_u64, u64::saturating_add);
                internal_calls <= 1
            });
            *scc_bound.index_mut(cid) = if linear_rec {
                match entries.checked_mul(max_depth_u64) {
                    Some(total) if total <= max_steps_u64 => SccCallBound::Bounded(total),
                    _ => SccCallBound::Unbounded,
                }
            } else {
                SccCallBound::Unbounded
            };
        } else {
            *scc_bound.index_mut(cid) = SccCallBound::Bounded(entries);
        }
    }
    scc_bound
}

/// Returns `true` if cumulative lifetime `ALLOC_META_BYTES` across all globals and all stack-slot
/// allocations in any execution reaching `fid` under [`crate::interp::InterpConfig::default`]
/// (accounting for loops, `ReturnCall` cycles, branching recursion, sibling calls, and
/// `DEFAULT_MAX_STEPS`) is soundly proven to stay within `DEFAULT_MAX_MEMORY_BYTES`.
pub(crate) fn func_cumulative_meta_is_proven_safe_with_graph(
    module: &MirModule,
    fid: FuncId,
    proposed_slots: &[StackSlot],
    call_graph: &mut CallGraph,
) -> bool {
    if !call_graph.calls_external.is_empty() {
        return false;
    }
    let is_target_neutral = module.data_layout().is_none();
    let dl = module
        .data_layout()
        .unwrap_or_else(crate::layout::DataLayout::worst_case_upper_bound);
    let max_host_u64 =
        u64::try_from(crate::interp_mem::DEFAULT_MAX_MEMORY_BYTES).unwrap_or(u64::MAX);
    let pointer_bytes = module
        .data_layout()
        .map_or(1, |layout| layout.pointer_bytes);
    let (data_base, _, align_floor, gap, data_limit, _) =
        crate::interp_mem::addr_space_params(pointer_bytes);
    let Some((_, globals_meta, _)) = call_graph.cached_globals_footprint(
        module,
        dl,
        is_target_neutral,
        max_host_u64,
        align_floor,
        gap,
        data_limit,
        data_base,
    ) else {
        return false;
    };

    let closure = call_graph.execution_closure_of(fid);
    for &u in &closure {
        if call_graph.has_alloca.contains(&u) {
            return false;
        }
    }

    let (scc_id, scc_nodes) = call_graph.compute_sccs(&closure);
    let scc_bound = classify_scc_call_bounds(call_graph, &scc_id, &scc_nodes);
    let slot_count = |u: FuncId| -> u128 {
        if u == fid {
            u128::try_from(proposed_slots.len()).unwrap_or(u128::MAX)
        } else {
            u128::try_from(module.func(u).slots.len()).unwrap_or(u128::MAX)
        }
    };
    let alloc_meta = u128::try_from(crate::interp_mem::ALLOC_META_BYTES).unwrap_or(u128::MAX);
    let max_host = u128::from(max_host_u64);
    let max_steps = u128::from(crate::interp::DEFAULT_MAX_STEPS);
    let mut total_meta = u128::from(globals_meta);
    let mut max_unbounded_rate_allocs: u128 = 0;
    let mut max_unbounded_single_slots: u128 = 0;

    for (cid, comp) in scc_nodes.iter().enumerate() {
        match *scc_bound.index(cid) {
            SccCallBound::Bounded(bound) => {
                let max_slots = comp.iter().map(|&u| slot_count(u)).max().unwrap_or(0);
                total_meta = total_meta.saturating_add(
                    u128::from(bound)
                        .saturating_mul(max_slots)
                        .saturating_mul(alloc_meta),
                );
            }
            SccCallBound::Unbounded => {
                for &u in comp {
                    let slots = slot_count(u);
                    if slots == 0 {
                        continue;
                    }
                    let step_cost =
                        u128::from(call_graph.min_non_call_steps_of(u)).saturating_add(1);
                    let rate_allocs = max_steps.saturating_mul(slots).div_ceil(step_cost);
                    max_unbounded_rate_allocs = max_unbounded_rate_allocs.max(rate_allocs);
                    max_unbounded_single_slots = max_unbounded_single_slots.max(slots);
                }
            }
        }
    }
    let unbounded_allocs =
        max_unbounded_rate_allocs.saturating_add(max_unbounded_single_slots.saturating_mul(2));
    total_meta = total_meta.saturating_add(unbounded_allocs.saturating_mul(alloc_meta));
    total_meta <= max_host
}

/// Returns `true` if `fid` with `proposed_slots` is conservatively proven trap-free under both
/// peak resident frame bounds (data bytes, `ALLOC_META_BYTES`, and virtual address span) and
/// cumulative lifetime `ALLOC_META_BYTES` across loops, `ReturnCall` cycles, and multi-call
/// graphs.
pub(crate) fn func_frame_is_proven_safe_with_graph(
    module: &MirModule,
    fid: FuncId,
    proposed_slots: &[StackSlot],
    call_graph: &mut CallGraph,
) -> bool {
    func_frame_peak_is_proven_safe_with_graph(module, fid, proposed_slots, call_graph)
        && func_cumulative_meta_is_proven_safe_with_graph(module, fid, proposed_slots, call_graph)
}

/// Compacts `func.slots` by removing any slot in `removable` that has no remaining
/// [`InstKind::StackAddr`] references in any block, remapping surviving [`StackSlotId`]s in
/// instructions and debug info while preserving untouched slots and any slots whose entry
/// allocation is not proven trap-free. Reuses a lazily computed [`CallGraph`] across functions.
pub(crate) fn prune_unused_slots_with_graph(
    module: &mut MirModule,
    fid: FuncId,
    removable: &HashSet<StackSlotId>,
    call_graph: &mut Option<CallGraph>,
) -> Result<bool> {
    prune_unused_slots_inner_with_graph(
        module,
        fid,
        removable,
        &HashSet::default(),
        SlotPrunePolicy::CheckFrameSafety,
        call_graph,
    )
}

fn prune_unused_slots_inner_with_graph(
    module: &mut MirModule,
    fid: FuncId,
    removable: &HashSet<StackSlotId>,
    ignored_for_frame_check: &HashSet<StackSlotId>,
    policy: SlotPrunePolicy,
    call_graph: &mut Option<CallGraph>,
) -> Result<bool> {
    if module.func(fid).slots.is_empty() || removable.is_empty() {
        return Ok(false);
    }
    let mut used: HashSet<StackSlotId> = HashSet::default();
    for (_, bb) in &module.func(fid).blocks {
        for &iid in &bb.insts {
            if let InstKind::StackAddr(sid) = module.func(fid).inst(iid).kind {
                used.insert(sid);
            }
        }
    }
    let mut droppable: HashSet<StackSlotId> = HashSet::default();
    for (sid, slot) in &module.func(fid).slots {
        if removable.contains(&sid)
            && !used.contains(&sid)
            && (policy == SlotPrunePolicy::NewlyCreatedSlots
                || slot_alloc_is_proven_safe(module, *slot))
        {
            droppable.insert(sid);
        }
    }
    if droppable.is_empty() {
        return Ok(false);
    }
    if policy == SlotPrunePolicy::CheckFrameSafety {
        let cg = call_graph.get_or_insert_with(|| CallGraph::compute(module));
        let proposed = collect_func_slots(module, fid, ignored_for_frame_check);
        if !func_frame_is_proven_safe_with_graph(module, fid, &proposed, cg) {
            return Ok(false);
        }
    }
    let mut new_slots = Arena::new();
    let mut remap: HashMap<StackSlotId, StackSlotId> = HashMap::default();
    for (old_sid, slot) in &module.func(fid).slots {
        if !droppable.contains(&old_sid) {
            let new_sid = new_slots.alloc(*slot)?;
            remap.insert(old_sid, new_sid);
        }
    }
    let block_ids: Vec<BlockId> = module.func(fid).blocks.iter().map(|(id, _)| id).collect();
    for bid in block_ids {
        let insts = module.func(fid).block(bid).insts.clone();
        for iid in insts {
            if let InstKind::StackAddr(sid) = &mut module.func_mut(fid).inst_mut(iid).kind {
                *sid = *remap.index(sid);
            }
        }
    }
    module.func_mut(fid).slots = new_slots;
    module.debug_mut().remap_slots(fid, &remap);
    let _ = call_graph.as_mut().map(|cg| cg.invalidate_func_slots(fid));
    Ok(true)
}

/// Dominance-frontier SSA promotion (`mem2reg`) across all functions in `module`, computing
/// caller return-use information and [`CallGraph`] lazily at most once per pass invocation
/// instead of rescanning the module for every function.
pub(crate) fn run_mem2reg_module(module: &mut MirModule) -> Result<bool> {
    let fids: Vec<FuncId> = module.funcs().map(|(id, _)| id).collect();
    let mut ignored_callees: Option<HashSet<FuncId>> = None;
    let mut call_graph: Option<CallGraph> = None;
    let mut changed = false;
    for fid in fids {
        let fn_changed = run_mem2reg_filtered_with_graph(
            module,
            fid,
            None,
            SlotPrunePolicy::CheckFrameSafety,
            &mut ignored_callees,
            &mut call_graph,
        )?;
        if fn_changed {
            changed = true;
            if let Some(ignored) = ignored_callees.as_mut() {
                record_ignored_return_callees_in_func(module, fid, ignored);
            }
        }
    }
    Ok(changed)
}

#[expect(
    clippy::too_many_lines,
    reason = "Cytron-et-al dominance-frontier phi placement and renaming algorithm for block-param SSA"
)]
fn run_mem2reg_filtered_with_graph(
    module: &mut MirModule,
    fid: FuncId,
    only_slots: Option<&HashSet<StackSlotId>>,
    prune_policy: SlotPrunePolicy,
    ignored_callees: &mut Option<HashSet<FuncId>>,
    call_graph: &mut Option<CallGraph>,
) -> Result<bool> {
    let Some(entry) = module.func(fid).entry else {
        return Ok(false);
    };
    let escape = EscapeAnalysis::compute(module.func(fid), module);
    let mut promotable = escape.promotable;
    if let Some(allowed) = only_slots {
        promotable.retain(|sid| allowed.contains(sid));
    }
    if promotable.is_empty() {
        return Ok(false);
    }

    // Evaluate pre-promotion frame safety BEFORE removing `stack_addr`/`load`/`store` instructions
    // so `min_non_call_steps` reflects the pre-`mem2reg` program's execution steps.
    let pre_mem2reg_frame_safe = match prune_policy {
        SlotPrunePolicy::NewlyCreatedSlots => true,
        SlotPrunePolicy::CheckFrameSafety => {
            let cg = call_graph.get_or_insert_with(|| CallGraph::compute(module));
            let original_slots = collect_func_slots(module, fid, &HashSet::default());
            func_frame_is_proven_safe_with_graph(module, fid, &original_slots, cg)
        }
    };

    let cfg = CfgAnalysis::compute(module.func(fid));

    // Collect StackAddr -> slot mapping and all blocks containing stores per promotable slot.
    let mut slot_of_addr: HashMap<ValueId, StackSlotId> = HashMap::default();
    let mut def_blocks: HashMap<StackSlotId, HashSet<BlockId>> = HashMap::default();
    let mut used_slots: HashSet<StackSlotId> = HashSet::default();
    for &bid in &cfg.rpo {
        let insts = module.func(fid).block(bid).insts.clone();
        for iid in insts {
            let inst = module.func(fid).inst(iid);
            match &inst.kind {
                InstKind::StackAddr(slot) => {
                    if promotable.contains(slot) {
                        inst.with_result(|res| {
                            slot_of_addr.insert(res, *slot);
                        });
                    }
                }
                InstKind::Store { ptr, .. } => {
                    if let Some(&slot) = slot_of_addr.get(ptr) {
                        def_blocks.entry(slot).or_default().insert(bid);
                        used_slots.insert(slot);
                    }
                }
                InstKind::Load { ptr, .. } => {
                    if let Some(&slot) = slot_of_addr.get(ptr) {
                        used_slots.insert(slot);
                    }
                }
                _ => {}
            }
        }
    }

    let used_slots = filter_definitely_initialized_slots(
        module,
        fid,
        &cfg,
        entry,
        &slot_of_addr,
        &used_slots,
        ignored_callees,
    );
    slot_of_addr.retain(|_, s| used_slots.contains(s));
    let mut promoted_slots: Vec<StackSlotId> = used_slots.into_iter().collect();
    if promoted_slots.is_empty() {
        return Ok(false);
    }
    promoted_slots.sort_by_key(|s| s.raw());

    // `filter_definitely_initialized_slots` enforces `any_in[entry] = ∅` and rejects any slot
    // reachable from `entry` along a store-free path to a `Load`, so no promoted slot can ever
    // be live-in at `entry` or require a phi parameter on `entry`—even when `entry` has incoming
    // CFG back-edges. Avoiding an unconditional `pre_entry` split also ensures entry parameters
    // (such as large aggregates/unions overwritten on a loop back-edge) are not pinned in a
    // separate SSA slot for the lifetime of the call.
    let df = cfg.dominance_frontiers();

    // Compute slot liveness so phi placement produces pruned SSA (avoiding dead block parameters
    // and live `const undef` arguments in entry blocks for write-only or locally-consumed slots).
    let mut use_before_def: HashMap<BlockId, HashSet<StackSlotId>> = HashMap::default();
    let mut block_def: HashMap<BlockId, HashSet<StackSlotId>> = HashMap::default();
    for &bid in &cfg.rpo {
        let mut ubd = HashSet::default();
        let mut defs = HashSet::default();
        for &iid in &module.func(fid).block(bid).insts {
            match &module.func(fid).inst(iid).kind {
                InstKind::Load { ptr, .. } => {
                    if let Some(&slot) = slot_of_addr.get(ptr)
                        && !defs.contains(&slot)
                    {
                        ubd.insert(slot);
                    }
                }
                InstKind::Store { ptr, .. } => {
                    if let Some(&slot) = slot_of_addr.get(ptr) {
                        defs.insert(slot);
                    }
                }
                _ => {}
            }
        }
        use_before_def.insert(bid, ubd);
        block_def.insert(bid, defs);
    }
    let mut live_in: HashMap<BlockId, HashSet<StackSlotId>> =
        cfg.rpo.iter().map(|&b| (b, HashSet::default())).collect();
    let mut live_changed = true;
    while live_changed {
        live_changed = false;
        for &bid in cfg.rpo.iter().rev() {
            let mut next_in: HashSet<StackSlotId> = HashSet::default();
            module.func(fid).block(bid).for_each_successor(|succ| {
                next_in.extend(live_in.index(&succ).iter().copied());
            });
            let defs = block_def.index(&bid);
            next_in.retain(|s| !defs.contains(s));
            next_in.extend(use_before_def.index(&bid).iter().copied());
            if next_in != *live_in.index(&bid) {
                live_in.insert(bid, next_in);
                live_changed = true;
            }
        }
    }
    debug_assert!(
        live_in.get(&entry).is_none_or(HashSet::is_empty),
        "definitely-initialized promoted slots cannot be live-in at function entry"
    );

    // Place block parameters at iterated dominance frontiers only where the slot is live-in.
    let mut phi_params: HashMap<(BlockId, StackSlotId), ValueId> = HashMap::default();
    let mut block_phis: HashMap<BlockId, Vec<(StackSlotId, ValueId)>> = HashMap::default();

    for &slot in &promoted_slots {
        let slot_ty = module.func(fid).slot(slot).ty;
        let mut work: Vec<BlockId> = def_blocks
            .get(&slot)
            .map_or_default(|s| s.iter().copied().collect());
        let mut has_phi = HashSet::default();
        while let Some(def_bb) = work.pop() {
            for &y in df.index(&def_bb) {
                if !live_in.get(&y).is_some_and(|live| live.contains(&slot)) {
                    continue;
                }
                if !has_phi.insert(y) {
                    continue;
                }
                let param_val = module.func_mut(fid).add_block_param(y, slot_ty)?;
                phi_params.insert((y, slot), param_val);
                block_phis.entry(y).or_default().push((slot, param_val));
                work.push(y);
            }
        }
    }

    // Create one Undef fallback constant per promoted slot at the start of `entry`.
    let mut undef_vals: HashMap<StackSlotId, ValueId> = HashMap::default();
    let mut undef_inst_ids: HashMap<InstId, ValueId> = HashMap::default();
    let mut entry_undef_insts: Vec<InstId> = Vec::new();
    for &slot in &promoted_slots {
        let ty = module.func(fid).slot(slot).ty;
        let (iid, v) = alloc_detached_val(
            module,
            fid,
            InstKind::Const(ConstValue::Undef(ty)),
            ty,
            synthetic_span(),
        )?;
        undef_vals.insert(slot, v);
        undef_inst_ids.insert(iid, v);
        entry_undef_insts.push(iid);
    }
    let mut existing = module.func(fid).block(entry).insts.clone();
    entry_undef_insts.append(&mut existing);
    module.func_mut(fid).block_mut(entry).insts = entry_undef_insts;

    // Dominator-tree DFS renaming.
    let mut stacks: HashMap<StackSlotId, Vec<ValueId>> = HashMap::default();
    for &slot in &promoted_slots {
        stacks.insert(slot, vec![*undef_vals.index(&slot)]);
    }
    let mut replacements: Vec<(ValueId, ValueId)> = Vec::new();
    let mut removed_insts: HashSet<InstId> = HashSet::default();
    let mut debug_promoted: HashMap<StackSlotId, ValueId> = HashMap::default();

    rename_block(
        module,
        fid,
        entry,
        &cfg,
        &slot_of_addr,
        &block_phis,
        &mut stacks,
        &mut replacements,
        &mut removed_insts,
        &mut debug_promoted,
    );

    // Clear unreachable blocks so removing promoted `StackAddr` instructions and adding phi
    // parameters on reachable blocks never leaves dangling SSA uses or mismatched branch args.
    let all_blocks: Vec<BlockId> = module.func(fid).blocks.iter().map(|(id, _)| id).collect();
    for bid in all_blocks {
        if !cfg.is_reachable(bid) {
            let bb = module.func_mut(fid).block_mut(bid);
            bb.insts.clear();
            bb.params.clear();
            bb.terminator = Some(Terminator::Unreachable);
        }
    }

    // Apply value replacements (chasing chains cleanly).
    let resolved_map = apply_value_replacements(module, fid, &replacements);
    for (slot, val) in debug_promoted {
        let final_val = resolved_map.get(&val).copied().unwrap_or(val);
        module.debug_mut().promote_slot(fid, slot, final_val);
    }

    // Remove promoted loads, stores, and now-dead StackAddr instructions, then prune dead slots.
    let promoted_set: HashSet<StackSlotId> = promoted_slots.iter().copied().collect();
    for &bid in &cfg.rpo {
        let keep: Vec<InstId> = module
            .func(fid)
            .block(bid)
            .insts
            .iter()
            .copied()
            .filter(|iid| {
                !removed_insts.contains(iid)
                    && !matches!(
                        module.func(fid).inst(*iid).kind,
                        InstKind::StackAddr(slot) if promoted_set.contains(&slot)
                    )
            })
            .collect();
        module.func_mut(fid).block_mut(bid).insts = keep;
    }
    // Drop entry-block fallback `const undef` instructions that were never referenced after
    // renaming so standalone `mem2reg`/`sroa`/`inline` never bloat hot entry blocks with dead
    // instructions.
    let mut used_vals: HashSet<ValueId> = HashSet::default();
    let func = module.func(fid);
    for &bid in &cfg.rpo {
        let bb = func.block(bid);
        for &iid in &bb.insts {
            func.inst(iid).kind.for_each_use(|v| {
                used_vals.insert(v);
            });
        }
        bb.for_each_term_use(|v| {
            used_vals.insert(v);
        });
    }
    module.func_mut(fid).block_mut(entry).insts.retain(|iid| {
        undef_inst_ids
            .get(iid)
            .is_none_or(|v| used_vals.contains(v))
    });
    if pre_mem2reg_frame_safe {
        let _ = prune_unused_slots_inner_with_graph(
            module,
            fid,
            &promoted_set,
            &HashSet::default(),
            SlotPrunePolicy::NewlyCreatedSlots,
            call_graph,
        )?;
    }
    let _ = call_graph.as_mut().map(|cg| cg.refresh_func(module, fid));

    Ok(true)
}

fn const_contains_undef(c: &ConstValue) -> bool {
    let mut stack: Vec<&ConstValue> = vec![c];
    while let Some(cur) = stack.pop() {
        match cur {
            ConstValue::Undef(_) => return true,
            ConstValue::Aggregate { elements, .. } => {
                stack.extend(elements.iter());
            }
            ConstValue::Union { value, .. } => {
                stack.push(value);
            }
            _ => {}
        }
    }
    false
}

/// Computes SSA values in `func` that may evaluate to [`ConstValue::Undef`] (or an aggregate or
/// vector containing `Undef`), conservatively including function entry parameters, call results,
/// implicit `invoke` block parameters, non-scalar memory loads (whose uninitialized fields/lanes
/// decode to `Undef` without trapping under `trap_on_uninit_read`), and extractions from raw
/// records (`MirType::Union` or bit-field `MirType::Struct`, whose padding/inactive bytes may
/// decode to `Undef`).
pub(crate) fn compute_may_be_undef(
    module: &MirModule,
    func: &crate::model::MirFunction,
    cfg: &CfgAnalysis,
) -> HashSet<ValueId> {
    compute_may_be_undef_impl(module, func, cfg, false)
}

/// Computes SSA values in `func` that may evaluate to `Undef` conservatively treating all scalar
/// `Load`/`AtomicLoad` results as potentially `Undef` as well (required for simultaneous-promotion
/// barrier safety in [`NumericLoadUseSummary`] and conservative trap-preservation passes).
pub(crate) fn compute_may_be_undef_with_scalar_loads(
    module: &MirModule,
    func: &crate::model::MirFunction,
    cfg: &CfgAnalysis,
) -> HashSet<ValueId> {
    compute_may_be_undef_impl(module, func, cfg, true)
}

fn compute_may_be_undef_impl(
    module: &MirModule,
    func: &crate::model::MirFunction,
    cfg: &CfgAnalysis,
    include_scalar_loads: bool,
) -> HashSet<ValueId> {
    let mut undef: HashSet<ValueId> = HashSet::default();
    undef.extend(func.block(*cfg.rpo.index(0)).params.iter().copied());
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
                if undef.contains(&res) {
                    continue;
                }
                let is_undef = match &inst.kind {
                    InstKind::Const(c) => const_contains_undef(c),
                    InstKind::Call { .. }
                    | InstKind::CallIntrinsic {
                        intrinsic: Intrinsic::VaArg { .. },
                        ..
                    } => true,
                    InstKind::Load { ty, .. } => {
                        include_scalar_loads || !module.ty(*ty).is_scalar()
                    }
                    InstKind::AtomicLoad { .. } => include_scalar_loads,
                    InstKind::Copy(src) => undef.contains(src),
                    InstKind::Select {
                        then_val, else_val, ..
                    } => undef.contains(then_val) || undef.contains(else_val),
                    InstKind::ExtractValue { agg, .. } => {
                        undef.contains(agg) || module.ty(func.value_ty(*agg)).is_raw_record()
                    }
                    InstKind::InsertValue { agg, val, .. } => {
                        undef.contains(agg) || undef.contains(val)
                    }
                    InstKind::VecSplat { val, .. } => undef.contains(val),
                    InstKind::VecExtract { vec, .. } => undef.contains(vec),
                    InstKind::VecInsert { vec, val, .. } => {
                        undef.contains(vec) || undef.contains(val)
                    }
                    InstKind::VecShuffle { lhs, rhs, .. } => {
                        undef.contains(lhs) || undef.contains(rhs)
                    }
                    _ => false,
                };
                if is_undef {
                    undef.insert(res);
                    changed = true;
                }
            }
            if let Some(term) = &bb.terminator {
                term.for_each_target(|target| {
                    let dest_params = &func.block(target.block).params;
                    let implicit = if matches!(term, Terminator::Invoke { .. }) {
                        dest_params.len().saturating_sub(target.args.len())
                    } else {
                        0
                    };
                    for &param in dest_params.iter().take(implicit) {
                        if undef.insert(param) {
                            changed = true;
                        }
                    }
                    for (&param, &arg) in dest_params.iter().skip(implicit).zip(target.args.iter())
                    {
                        if undef.contains(&arg) && undef.insert(param) {
                            changed = true;
                        }
                    }
                });
            }
        }
    }
    undef
}

/// Records every callee whose return value is ignored (or only stored into a never-loaded
/// promotable stack slot) at a call or invoke site inside `caller_fid`.
#[expect(
    clippy::too_many_lines,
    reason = "tracks write-only promotable slots and SROA fields to identify callees whose return values are ignored"
)]
fn record_ignored_return_callees_in_func(
    module: &MirModule,
    caller_fid: FuncId,
    ignored: &mut HashSet<FuncId>,
) {
    let caller = module.func(caller_fid);
    if caller.is_declaration() {
        return;
    }
    let escape = EscapeAnalysis::compute(caller, module);
    let mut slot_of_addr: HashMap<ValueId, StackSlotId> = HashMap::default();
    let mut sroa_slot_of_addr: HashMap<ValueId, StackSlotId> = HashMap::default();
    let mut field_of_addr: HashMap<ValueId, (StackSlotId, usize)> = HashMap::default();
    let mut loaded_slots: HashSet<StackSlotId> = HashSet::default();
    let mut loaded_fields: HashSet<(StackSlotId, usize)> = HashSet::default();
    for (_, bb) in &caller.blocks {
        for &iid in &bb.insts {
            let inst = caller.inst(iid);
            if let (InstKind::StackAddr(slot), Some(res)) = (&inst.kind, inst.result) {
                if escape.promotable.contains(slot) {
                    slot_of_addr.insert(res, *slot);
                } else if escape.sroa_candidates.contains(slot) {
                    sroa_slot_of_addr.insert(res, *slot);
                }
            }
        }
    }
    if !sroa_slot_of_addr.is_empty() {
        for (_, bb) in &caller.blocks {
            for &iid in &bb.insts {
                let inst = caller.inst(iid);
                if let (InstKind::FieldAddr { base, field, .. }, Some(res)) =
                    (&inst.kind, inst.result)
                    && let Some(&sid) = sroa_slot_of_addr.get(base)
                {
                    field_of_addr.insert(res, (sid, *field));
                }
            }
        }
    }
    if !slot_of_addr.is_empty() || !field_of_addr.is_empty() {
        for (_, bb) in &caller.blocks {
            for &iid in &bb.insts {
                if let InstKind::Load { ptr, .. } = &caller.inst(iid).kind {
                    if let Some(&slot) = slot_of_addr.get(ptr) {
                        loaded_slots.insert(slot);
                    } else if let Some(&key) = field_of_addr.get(ptr) {
                        loaded_fields.insert(key);
                    }
                }
            }
        }
    }
    let mut uses: HashMap<ValueId, usize> = HashMap::default();
    for (_, bb) in &caller.blocks {
        for &iid in &bb.insts {
            let kind = &caller.inst(iid).kind;
            if let InstKind::Store { ptr, .. } = kind
                && (slot_of_addr
                    .get(ptr)
                    .is_some_and(|slot| !loaded_slots.contains(slot))
                    || field_of_addr
                        .get(ptr)
                        .is_some_and(|key| !loaded_fields.contains(key)))
            {
                continue;
            }
            kind.for_each_use(|v| {
                *uses.entry(v).or_insert(0) += 1;
            });
        }
        if let Some(term) = &bb.terminator {
            term.for_each_use(|v| {
                *uses.entry(v).or_insert(0) += 1;
            });
        }
    }
    let mut mark_callee = |callee: Callee| match callee {
        Callee::Direct(target_fid) => {
            ignored.insert(target_fid);
        }
        Callee::Indirect { sig, .. } => {
            for (fid, f) in module.funcs() {
                if f.sig == sig {
                    ignored.insert(fid);
                }
            }
        }
    };
    for (_, bb) in &caller.blocks {
        for &iid in &bb.insts {
            let inst = caller.inst(iid);
            if let InstKind::Call { callee, .. } = inst.kind
                && inst
                    .result
                    .is_none_or(|r| uses.get(&r).copied().unwrap_or(0) == 0)
            {
                mark_callee(callee);
            }
        }
        if let Some(Terminator::Invoke { callee, normal, .. }) = &bb.terminator {
            let sig = match *callee {
                Callee::Direct(fid) => module.func(fid).sig,
                Callee::Indirect { sig, .. } => sig,
            };
            let ret_ty = module.func_sig_info(sig).1;
            let ret_ignored = if matches!(module.ty(ret_ty), MirType::Void) {
                true
            } else {
                let r = *caller.block(normal.block).params.index(0);
                uses.get(&r).copied().unwrap_or(0) == 0
            };
            if ret_ignored {
                mark_callee(*callee);
            }
        }
    }
}

/// Computes the set of all callees in `module` that have at least one call or invoke site
/// ignoring their return value (so a `ret %v` inside such a callee could become dead after
/// inlining).
fn compute_ignored_return_callees(module: &MirModule) -> HashSet<FuncId> {
    let mut ignored = HashSet::default();
    for (caller_fid, _) in module.funcs() {
        record_ignored_return_callees_in_func(module, caller_fid, &mut ignored);
    }
    ignored
}

/// Returns `true` if `kind` materializes a numeric scalar `Undef` identically to `load`
/// (zero in default mode, trap in strict mode).
const fn inst_materializes_scalar_undef(kind: &InstKind) -> bool {
    match kind {
        InstKind::Binary { .. } | InstKind::Unary { .. } | InstKind::Cmp { .. } => true,
        InstKind::Cast { op, .. } => !matches!(op, CastOp::PtrToInt | CastOp::IntToPtr),
        _ => false,
    }
}

/// Returns `true` if `kind` is an unconditionally non-eliminable sink for its operands.
fn inst_is_non_eliminable_sink(kind: &InstKind) -> bool {
    match kind {
        InstKind::Call { .. }
        | InstKind::AtomicLoad { .. }
        | InstKind::AtomicStore { .. }
        | InstKind::AtomicRmw { .. }
        | InstKind::AtomicCmpXchg { .. }
        | InstKind::StackRestore(_)
        | InstKind::Alloca { .. } => true,
        InstKind::CallIntrinsic { intrinsic, .. } => !intrinsic.is_pure(),
        InstKind::Store { flags, .. } | InstKind::Load { flags, .. } => flags.volatile,
        _ => kind.may_trap(),
    }
}

/// Returns the single value materialized by `term` (if `term` is a `Branch` or `Switch` whose
/// condition/scrutinee is not also passed as a block argument), if any.
fn terminator_materialized_value(term: &Terminator) -> Option<ValueId> {
    match term {
        Terminator::Branch {
            cond,
            then_target,
            else_target,
        } if !then_target.args.contains(cond) && !else_target.args.contains(cond) => Some(*cond),
        Terminator::Switch {
            scrutinee,
            default,
            cases,
        } if !default.args.contains(scrutinee)
            && cases.iter().all(|(_, t)| !t.args.contains(scrutinee)) =>
        {
            Some(*scrutinee)
        }
        _ => None,
    }
}

/// Precomputed `O(N)` per-function use and barrier summary enabling `O(1)` queries for
/// `numeric_load_safely_materialized` inside `mem2reg`.
struct NumericLoadUseSummary {
    /// Values that have at least one use anywhere in `func` that does NOT materialize scalar
    /// `Undef`.
    has_non_materializing_use: HashSet<ValueId>,
    /// For each block `bid` and instruction index `pos`, the smallest `b > pos` whose instruction
    /// is a side-effecting or trapping barrier (or `bb.insts.len()` if none).
    next_barrier: HashMap<BlockId, Vec<usize>>,
    /// Earliest instruction index in `bid` that uses `val` and cannot be eliminated even when
    /// `ret` may be ignored by a caller.
    earliest_sink_no_ret: HashMap<(BlockId, ValueId), usize>,
    /// Earliest instruction index in `bid` that uses `val` and cannot be eliminated when `ret`
    /// is always used by callers.
    earliest_sink_with_ret: HashMap<(BlockId, ValueId), usize>,
    /// The single value materialized directly by `bid`'s terminator (if any).
    term_materialized: HashMap<BlockId, ValueId>,
}

impl NumericLoadUseSummary {
    #[expect(
        clippy::too_many_lines,
        reason = "single linear pass precomputes global use legality, barrier indices, and same-block sink positions"
    )]
    fn compute<K>(
        module: &MirModule,
        func: &crate::model::MirFunction,
        cfg: &CfgAnalysis,
        slot_of_addr: &HashMap<ValueId, K>,
    ) -> Self {
        let dce_may_be_undef = crate::opt_scalar::compute_dce_may_be_undef(module, func, cfg);
        let mut has_non_materializing_use: HashSet<ValueId> = HashSet::default();
        let mut next_barrier: HashMap<BlockId, Vec<usize>> = HashMap::default();
        let mut earliest_sink_no_ret: HashMap<(BlockId, ValueId), usize> = HashMap::default();
        let mut earliest_sink_with_ret: HashMap<(BlockId, ValueId), usize> = HashMap::default();
        let mut term_materialized: HashMap<BlockId, ValueId> = HashMap::default();

        for (bid, bb) in &func.blocks {
            // 1. Global use legality + terminator sink seeding.
            let mut has_later_sink_no_ret: HashSet<ValueId> = HashSet::default();
            let mut used_in_ret: HashSet<ValueId> = HashSet::default();
            if let Some(term) = &bb.terminator {
                let mat = terminator_materialized_value(term);
                if let Some(m) = mat {
                    term_materialized.insert(bid, m);
                }
                term.for_each_use(|v| {
                    if mat != Some(v) {
                        has_non_materializing_use.insert(v);
                    }
                });
                match term {
                    Terminator::Return(Some(v)) => {
                        used_in_ret.insert(*v);
                    }
                    Terminator::Branch { cond, .. } => {
                        has_later_sink_no_ret.insert(*cond);
                    }
                    Terminator::Switch { scrutinee, .. } => {
                        has_later_sink_no_ret.insert(*scrutinee);
                    }
                    Terminator::ReturnCall { callee, args }
                    | Terminator::Invoke { callee, args, .. } => {
                        if let Callee::Indirect { ptr, .. } = callee {
                            has_later_sink_no_ret.insert(*ptr);
                        }
                        for &a in args {
                            has_later_sink_no_ret.insert(a);
                        }
                    }
                    Terminator::Throw {
                        exception,
                        selector,
                    }
                    | Terminator::Resume {
                        exception,
                        selector,
                    } => {
                        has_later_sink_no_ret.insert(*exception);
                        has_later_sink_no_ret.insert(*selector);
                    }
                    _ => {}
                }
            }

            // 2. Single reverse pass over `bb.insts` computes next-barrier indices, global use
            // legality, and earliest non-eliminable same-block consumers in O(bb.insts.len()).
            let len = bb.insts.len();
            let mut barriers = vec![len; len];
            let mut cur_barrier = len;
            for pos in (0..len).rev() {
                *barriers.index_mut(pos) = cur_barrier;
                let iid = *bb.insts.index(pos);
                let inst = func.inst(iid);
                let kind = &inst.kind;
                if !inst_materializes_scalar_undef(kind) {
                    kind.for_each_use(|v| {
                        has_non_materializing_use.insert(v);
                    });
                }
                let res_ty = inst.result.map(|r| func.value_ty(r));
                let layout_trap =
                    crate::opt_scalar::inst_may_trap_layout_or_budget(module, func, kind, res_ty);
                let undef_trap = crate::opt_scalar::inst_may_trap_on_undef(kind, &dce_may_be_undef);
                // Only record `pos` as a safe materializing sink when `kind` itself materializes
                // scalar `Undef` before any arithmetic trap and cannot trap earlier on layout or
                // host materialization budgets (e.g. `bitcast` to a non-scalar aggregate).
                let can_safely_materialize = inst_materializes_scalar_undef(kind)
                    && !layout_trap
                    && !kind.has_side_effects_in(module, func);
                let cannot_elim_no_ret = kind.may_trap()
                    || inst
                        .result
                        .is_some_and(|r| has_later_sink_no_ret.contains(&r));
                let cannot_elim_with_ret =
                    cannot_elim_no_ret || inst.result.is_some_and(|r| used_in_ret.contains(&r));
                if can_safely_materialize && cannot_elim_with_ret {
                    kind.for_each_use(|v| {
                        if cannot_elim_no_ret {
                            earliest_sink_no_ret.insert((bid, v), pos);
                        }
                        earliest_sink_with_ret.insert((bid, v), pos);
                    });
                }
                if inst_is_non_eliminable_sink(kind) {
                    kind.for_each_use(|v| {
                        has_later_sink_no_ret.insert(v);
                    });
                }
                let benign_promotable_load = matches!(
                    kind,
                    InstKind::Load { ptr, flags, .. }
                        if !flags.volatile && slot_of_addr.contains_key(ptr)
                );
                if layout_trap
                    || (!benign_promotable_load
                        && (kind.has_side_effects_in(module, func)
                            || kind.may_trap()
                            || undef_trap))
                {
                    cur_barrier = pos;
                }
            }
            next_barrier.insert(bid, barriers);
        }

        Self {
            has_non_materializing_use,
            next_barrier,
            earliest_sink_no_ret,
            earliest_sink_with_ret,
            term_materialized,
        }
    }

    /// `O(1)` check returning `true` if every use of numeric-scalar load `load_val` (at `load_pos`
    /// in `bid`) materializes `Undef` identically to `load`, and at least one non-eliminable
    /// consumer executes in `bid` with no intervening side-effecting or trapping barrier.
    fn is_safely_materialized(
        &self,
        bid: BlockId,
        load_pos: usize,
        load_val: ValueId,
        ret_always_used: bool,
    ) -> bool {
        if self.has_non_materializing_use.contains(&load_val) {
            return false;
        }
        let barriers = self.next_barrier.index(&bid);
        let barrier_pos = *barriers.index(load_pos);
        let earliest = if ret_always_used {
            self.earliest_sink_with_ret.get(&(bid, load_val)).copied()
        } else {
            self.earliest_sink_no_ret.get(&(bid, load_val)).copied()
        };
        if let Some(pos) = earliest
            && pos <= barrier_pos
        {
            return true;
        }
        barrier_pos == barriers.len() && self.term_materialized.get(&bid) == Some(&load_val)
    }
}

/// Filters `candidates` to stack slots whose every reachable load is guaranteed to preserve both
/// default-mode zero reads and strict `trap_on_uninit_read` semantics after `mem2reg`:
/// either preceded on all paths by a definitely-defined (non-`Undef`) store, or (for numeric
/// scalars) preceded on all paths by a store with every potentially-`Undef` load immediately
/// materialized by a non-eliminable scalar arithmetic/comparison/branch consumer.
struct WholeSlotStores<'a, K> {
    keys: &'a HashMap<ValueId, Vec<K>>,
    consts: &'a HashMap<ValueId, ConstValue>,
}

fn filter_definitely_initialized_slots(
    module: &MirModule,
    fid: FuncId,
    cfg: &CfgAnalysis,
    entry: BlockId,
    slot_of_addr: &HashMap<ValueId, StackSlotId>,
    candidates: &HashSet<StackSlotId>,
    ignored_callees: &mut Option<HashSet<FuncId>>,
) -> HashSet<StackSlotId> {
    let func = module.func(fid);
    filter_definitely_initialized_keys(
        module,
        fid,
        cfg,
        entry,
        slot_of_addr,
        None,
        candidates,
        |slot| {
            matches!(
                module.ty(func.slot(slot).ty),
                MirType::Int(_) | MirType::Float(_)
            )
        },
        ignored_callees,
        true,
    )
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "forward must-def dataflow tracks both defined stores and any-store coverage with scalar materialization checks"
)]
fn filter_definitely_initialized_keys<K, F>(
    module: &MirModule,
    fid: FuncId,
    cfg: &CfgAnalysis,
    entry: BlockId,
    slot_of_addr: &HashMap<ValueId, K>,
    whole_slot_stores: Option<&WholeSlotStores<'_, K>>,
    candidates: &HashSet<K>,
    key_is_numeric: F,
    ignored_callees: &mut Option<HashSet<FuncId>>,
    allow_ret_used: bool,
) -> HashSet<K>
where
    K: Copy + Eq + core::hash::Hash,
    F: Fn(K) -> bool,
{
    #[derive(Clone, Copy)]
    struct ExposedLoad<K> {
        slot: K,
        pos: usize,
        result: Option<ValueId>,
    }

    let func = module.func(fid);
    let mut ret_always_used: Option<bool> = None;
    let may_be_undef = compute_may_be_undef(module, func, cfg);
    let mut use_summary: Option<NumericLoadUseSummary> = None;
    let mut gen_def: HashMap<BlockId, HashSet<K>> = HashMap::default();
    let mut kill_def: HashMap<BlockId, HashSet<K>> = HashMap::default();
    let mut gen_any: HashMap<BlockId, HashSet<K>> = HashMap::default();
    let mut uninit_loads: HashMap<BlockId, Vec<ExposedLoad<K>>> = HashMap::default();
    let mut definitely_unsafe: HashSet<K> = HashSet::default();
    for &bid in &cfg.rpo {
        let mut local_state: HashMap<K, bool> = HashMap::default();
        let mut block_any: HashSet<K> = HashSet::default();
        let mut exposed_loads = Vec::new();
        for (pos, &iid) in func.block(bid).insts.iter().enumerate() {
            let inst = func.inst(iid);
            match &inst.kind {
                InstKind::Store { ptr, val, .. } => {
                    if let Some(&slot) = slot_of_addr.get(ptr) {
                        local_state.insert(slot, !may_be_undef.contains(val));
                        block_any.insert(slot);
                    } else if let Some(whole) = whole_slot_stores
                        && let Some(keys) = whole.keys.get(ptr)
                    {
                        let is_zero = matches!(whole.consts.get(val), Some(ConstValue::Zero(_)));
                        for &k in keys {
                            local_state.insert(k, is_zero);
                            block_any.insert(k);
                        }
                    }
                }
                InstKind::Load { ptr, .. } => {
                    if let Some(&slot) = slot_of_addr.get(ptr) {
                        match local_state.get(&slot).copied() {
                            Some(true) => {}
                            Some(false) => {
                                if definitely_unsafe.contains(&slot) {
                                    continue;
                                }
                                let is_num = key_is_numeric(slot);
                                let ok = is_num
                                    && inst.result.is_some_and(|rv| {
                                        let ret_used = allow_ret_used
                                            && *ret_always_used.get_or_insert_with(|| {
                                                !ignored_callees
                                                    .get_or_insert_with(|| {
                                                        compute_ignored_return_callees(module)
                                                    })
                                                    .contains(&fid)
                                            });
                                        let summary = use_summary.get_or_insert_with(|| {
                                            NumericLoadUseSummary::compute(
                                                module,
                                                func,
                                                cfg,
                                                slot_of_addr,
                                            )
                                        });
                                        summary.is_safely_materialized(bid, pos, rv, ret_used)
                                    });
                                if !ok {
                                    definitely_unsafe.insert(slot);
                                }
                            }
                            None => {
                                exposed_loads.push(ExposedLoad {
                                    slot,
                                    pos,
                                    result: inst.result,
                                });
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        let mut block_gen = HashSet::default();
        let mut block_kill = HashSet::default();
        for (slot, defined) in local_state {
            if defined {
                block_gen.insert(slot);
            } else {
                block_kill.insert(slot);
            }
        }
        gen_def.insert(bid, block_gen);
        kill_def.insert(bid, block_kill);
        gen_any.insert(bid, block_any);
        uninit_loads.insert(bid, exposed_loads);
    }

    let mut def_in: HashMap<BlockId, HashSet<K>> = HashMap::default();
    let mut def_out: HashMap<BlockId, HashSet<K>> = HashMap::default();
    let mut any_in: HashMap<BlockId, HashSet<K>> = HashMap::default();
    let mut any_out: HashMap<BlockId, HashSet<K>> = HashMap::default();
    for &bid in &cfg.rpo {
        if bid == entry {
            def_in.insert(bid, HashSet::default());
            def_out.insert(bid, gen_def.index(&bid).clone());
            any_in.insert(bid, HashSet::default());
            any_out.insert(bid, gen_any.index(&bid).clone());
        } else {
            def_in.insert(bid, candidates.clone());
            let mut out = candidates.clone();
            for s in kill_def.index(&bid) {
                let _ = out.remove(s);
            }
            out.extend(gen_def.index(&bid).iter().copied());
            def_out.insert(bid, out);

            any_in.insert(bid, candidates.clone());
            any_out.insert(bid, candidates.clone());
        }
    }

    let mut changed = true;
    while changed {
        changed = false;
        for &bid in &cfg.rpo {
            if bid == entry {
                continue;
            }
            let mut next_def_in: Option<HashSet<K>> = None;
            let mut next_any_in: Option<HashSet<K>> = None;
            for &pred in cfg.preds.index(&bid) {
                let pred_def = def_out.index(&pred);
                match &mut next_def_in {
                    None => next_def_in = Some(pred_def.clone()),
                    Some(acc) => acc.retain(|s| pred_def.contains(s)),
                }
                let pred_any = any_out.index(&pred);
                match &mut next_any_in {
                    None => next_any_in = Some(pred_any.clone()),
                    Some(acc) => acc.retain(|s| pred_any.contains(s)),
                }
            }
            let new_def_in = next_def_in.unwrap_or_default();
            if new_def_in != *def_in.index(&bid) {
                let mut new_def_out = new_def_in.clone();
                for s in kill_def.index(&bid) {
                    let _ = new_def_out.remove(s);
                }
                new_def_out.extend(gen_def.index(&bid).iter().copied());
                def_in.insert(bid, new_def_in);
                def_out.insert(bid, new_def_out);
                changed = true;
            }

            let new_any_in = next_any_in.unwrap_or_default();
            if new_any_in != *any_in.index(&bid) {
                let mut new_any_out = new_any_in.clone();
                new_any_out.extend(gen_any.index(&bid).iter().copied());
                any_in.insert(bid, new_any_in);
                any_out.insert(bid, new_any_out);
                changed = true;
            }
        }
    }

    let mut safe = candidates.clone();
    for s in definitely_unsafe {
        let _ = safe.remove(&s);
    }
    for &bid in &cfg.rpo {
        let block_def_in = def_in.index(&bid);
        let block_any_in = any_in.index(&bid);
        for &ExposedLoad { slot, pos, result } in uninit_loads.index(&bid) {
            if !safe.contains(&slot) || block_def_in.contains(&slot) {
                continue;
            }
            let is_num = key_is_numeric(slot);
            let ok = block_any_in.contains(&slot)
                && is_num
                && result.is_some_and(|rv| {
                    let ret_used = allow_ret_used
                        && *ret_always_used.get_or_insert_with(|| {
                            !ignored_callees
                                .get_or_insert_with(|| compute_ignored_return_callees(module))
                                .contains(&fid)
                        });
                    let summary = use_summary.get_or_insert_with(|| {
                        NumericLoadUseSummary::compute(module, func, cfg, slot_of_addr)
                    });
                    summary.is_safely_materialized(bid, pos, rv, ret_used)
                });
            if !ok {
                let _ = safe.remove(&slot);
            }
        }
    }
    safe
}

/// Computes the set of candidate SROA `(slot, field_idx)` pairs that are guaranteed to be
/// promoted and eliminated by `mem2reg` immediately after `sroa` splits the parent struct slot.
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "checks scalar field type, pointer roundtrip safety, reachable access, and definite initialization"
)]
fn sroa_promotable_fields(
    module: &MirModule,
    fid: FuncId,
    entry: BlockId,
    slot_of_val: &HashMap<ValueId, StackSlotId>,
    const_of_val: &HashMap<ValueId, ConstValue>,
    used_fields: &HashSet<(StackSlotId, usize)>,
    ignored_callees: &mut Option<HashSet<FuncId>>,
    allow_ret_used: bool,
) -> HashSet<(StackSlotId, usize)> {
    let func = module.func(fid);
    let mut field_of_val: HashMap<ValueId, (StackSlotId, usize)> = HashMap::default();
    let mut any_ptr_field = false;
    for &(sid, fidx) in used_fields {
        let f = module.ty(func.slot(sid).ty).struct_fields().index(fidx);
        if *module.ty(f.ty) == MirType::Ptr {
            any_ptr_field = true;
        }
    }
    for (_, bb) in &func.blocks {
        for &iid in &bb.insts {
            let inst = func.inst(iid);
            if let (InstKind::FieldAddr { base, field, .. }, Some(res)) = (&inst.kind, inst.result)
                && let Some(&sid) = slot_of_val.get(base)
            {
                field_of_val.insert(res, (sid, *field));
            }
        }
    }
    let ptr_roundtrip_safe =
        any_ptr_field.then(|| crate::opt_analysis::compute_ptr_roundtrip_safe(func, module));
    let mut unsafe_ptr_fields: HashSet<(StackSlotId, usize)> = HashSet::default();
    if let Some(safe_ptrs) = &ptr_roundtrip_safe {
        for (_, bb) in &func.blocks {
            for &iid in &bb.insts {
                if let InstKind::Store { ptr, val, .. } = &func.inst(iid).kind
                    && let Some(&(sid, fidx)) = field_of_val.get(ptr)
                    && module
                        .ty(func.slot(sid).ty)
                        .struct_fields()
                        .get(fidx)
                        .is_some_and(|f| *module.ty(f.ty) == MirType::Ptr)
                    && !matches!(const_of_val.get(val), Some(ConstValue::Undef(_)))
                    && !safe_ptrs.contains(val)
                {
                    // Direct `ConstValue::Undef` stores (both per-field and whole-slot resets
                    // injected by inlining) write no pointer provenance, and
                    // `filter_definitely_initialized_keys` below rejects any `ptr` field whose
                    // `load` can observe an `undef` value.
                    unsafe_ptr_fields.insert((sid, fidx));
                }
            }
        }
    }
    let is_scalar_safe = |(sid, fidx): (StackSlotId, usize)| -> bool {
        !unsafe_ptr_fields.contains(&(sid, fidx))
            && module
                .ty(func.slot(sid).ty)
                .struct_fields()
                .get(fidx)
                .is_some_and(|f| module.ty(f.ty).is_scalar())
    };
    field_of_val.retain(|_, &mut key| is_scalar_safe(key));
    let mut whole_slot_keys: HashMap<ValueId, Vec<(StackSlotId, usize)>> = HashMap::default();
    for (&addr, &sid) in slot_of_val {
        let keys: Vec<(StackSlotId, usize)> = used_fields
            .iter()
            .copied()
            .filter(|&k| k.0 == sid && is_scalar_safe(k))
            .collect();
        if !keys.is_empty() {
            whole_slot_keys.insert(addr, keys);
        }
    }

    let cfg = CfgAnalysis::compute(func);
    let mut reachable_used: HashSet<(StackSlotId, usize)> = HashSet::default();
    for &bid in &cfg.rpo {
        for &iid in &func.block(bid).insts {
            match &func.inst(iid).kind {
                InstKind::Load { ptr, .. } => {
                    if let Some(&key) = field_of_val.get(ptr) {
                        reachable_used.insert(key);
                    }
                }
                InstKind::Store { ptr, val, .. } => {
                    if let Some(&key) = field_of_val.get(ptr) {
                        reachable_used.insert(key);
                    } else if let Some(keys) = whole_slot_keys.get(ptr)
                        && matches!(
                            const_of_val.get(val),
                            Some(ConstValue::Zero(_) | ConstValue::Undef(_))
                        )
                    {
                        reachable_used.extend(keys.iter().copied());
                    }
                }
                _ => {}
            }
        }
    }
    if reachable_used.is_empty() {
        return HashSet::default();
    }
    filter_definitely_initialized_keys(
        module,
        fid,
        &cfg,
        entry,
        &field_of_val,
        Some(&WholeSlotStores {
            keys: &whole_slot_keys,
            consts: const_of_val,
        }),
        &reachable_used,
        |(sid, fidx)| {
            module
                .ty(func.slot(sid).ty)
                .struct_fields()
                .get(fidx)
                .is_some_and(|f| matches!(module.ty(f.ty), MirType::Int(_) | MirType::Float(_)))
        },
        ignored_callees,
        allow_ret_used,
    )
}

/// Returns `Some(post_sroa_slots)` iff every stack slot in `fid` is provably eliminated
/// completely by post-inline `sroa` + `mem2reg` (zero surviving stack slots even if the caller
/// ignores the return value or invokes the callee on a cold branch), where `post_sroa_slots`
/// lists the exact expanded stack slots that exist after post-inline `sroa` splits struct slots.
#[expect(
    clippy::too_many_lines,
    reason = "checks definite-init promotability for both scalar slots and SROA struct slots in callee"
)]
pub(crate) fn callee_slots_all_eliminable_after_inline(
    module: &MirModule,
    fid: FuncId,
    escape: &EscapeAnalysis,
) -> Option<Vec<StackSlot>> {
    let func = module.func(fid);
    let entry = func.entry?;
    let cfg = CfgAnalysis::compute(func);

    // 1. Check all scalar promotable slots: every one must have a reachable load/store and pass
    // definite-init promotion without relying on `ret_always_used`.
    if !escape.promotable.is_empty() {
        let mut slot_of_addr: HashMap<ValueId, StackSlotId> = HashMap::default();
        let mut reachable_used: HashSet<StackSlotId> = HashSet::default();
        for &bid in &cfg.rpo {
            for &iid in &func.block(bid).insts {
                let inst = func.inst(iid);
                match (&inst.kind, inst.result) {
                    (InstKind::StackAddr(slot), Some(res)) if escape.promotable.contains(slot) => {
                        slot_of_addr.insert(res, *slot);
                    }
                    (InstKind::Load { ptr, .. } | InstKind::Store { ptr, .. }, _) => {
                        if let Some(&slot) = slot_of_addr.get(ptr) {
                            reachable_used.insert(slot);
                        }
                    }
                    _ => {}
                }
            }
        }
        if !escape.promotable.iter().all(|s| reachable_used.contains(s)) {
            return None;
        }
        let mut ignored = None;
        let promoted = filter_definitely_initialized_keys(
            module,
            fid,
            &cfg,
            entry,
            &slot_of_addr,
            None,
            &reachable_used,
            |slot| {
                matches!(
                    module.ty(func.slot(slot).ty),
                    MirType::Int(_) | MirType::Float(_)
                )
            },
            &mut ignored,
            false,
        );
        if !escape.promotable.iter().all(|s| promoted.contains(s)) {
            return None;
        }
    }

    // 2. Check all SROA struct slots: every used field must be scalar, valid, and provably
    // promoted by post-inline `sroa` + `mem2reg` (zero surviving field slots).
    let mut used_fields: HashSet<(StackSlotId, usize)> = HashSet::default();
    if !escape.sroa_candidates.is_empty() {
        let mut slot_of_val: HashMap<ValueId, StackSlotId> = HashMap::default();
        let mut const_of_val: HashMap<ValueId, ConstValue> = HashMap::default();
        for (_, bb) in &func.blocks {
            for &iid in &bb.insts {
                let inst = func.inst(iid);
                match (&inst.kind, inst.result) {
                    (InstKind::StackAddr(slot), Some(res))
                        if escape.sroa_candidates.contains(slot) =>
                    {
                        slot_of_val.insert(res, *slot);
                    }
                    (InstKind::Const(c), Some(res)) => {
                        const_of_val.insert(res, c.clone());
                    }
                    _ => {}
                }
            }
        }
        for (_, bb) in &func.blocks {
            for &iid in &bb.insts {
                if let InstKind::FieldAddr { base, field, .. } = &func.inst(iid).kind
                    && let Some(&sid) = slot_of_val.get(base)
                {
                    used_fields.insert((sid, *field));
                }
            }
        }
        for &sid in &escape.sroa_candidates {
            let slot = *func.slot(sid);
            if !slot_alloc_is_proven_safe(module, slot) {
                return None;
            }
        }
        let mut ignored_callees: Option<HashSet<FuncId>> = None;
        let promotable_fields = sroa_promotable_fields(
            module,
            fid,
            entry,
            &slot_of_val,
            &const_of_val,
            &used_fields,
            &mut ignored_callees,
            false,
        );
        if !used_fields.iter().all(|k| promotable_fields.contains(k)) {
            return None;
        }
    }

    let mut post_sroa_slots = Vec::with_capacity(func.slots.len());
    for (sid, slot) in &func.slots {
        if escape.sroa_candidates.contains(&sid) {
            let fields = module.ty(slot.ty).struct_fields();
            for (idx, field) in fields.iter().enumerate() {
                if used_fields.contains(&(sid, idx)) {
                    post_sroa_slots.push(StackSlot {
                        name: field.name,
                        ty: field.ty,
                        align: None,
                        span: slot.span,
                    });
                }
            }
        } else {
            post_sroa_slots.push(*slot);
        }
    }
    Some(post_sroa_slots)
}

enum RenameAction {
    Enter(BlockId),
    Leave(Vec<StackSlotId>),
}

#[expect(
    clippy::too_many_arguments,
    reason = "iterative dominator-tree SSA renamer threads stacks, phi tables, and rewrite sets"
)]
fn rename_block(
    module: &mut MirModule,
    fid: FuncId,
    root: BlockId,
    cfg: &CfgAnalysis,
    slot_of_addr: &HashMap<ValueId, StackSlotId>,
    block_phis: &HashMap<BlockId, Vec<(StackSlotId, ValueId)>>,
    stacks: &mut HashMap<StackSlotId, Vec<ValueId>>,
    replacements: &mut Vec<(ValueId, ValueId)>,
    removed_insts: &mut HashSet<InstId>,
    debug_promoted: &mut HashMap<StackSlotId, ValueId>,
) {
    let mut work: Vec<RenameAction> = vec![RenameAction::Enter(root)];
    while let Some(action) = work.pop() {
        match action {
            RenameAction::Enter(bid) => {
                let mut pushed: Vec<StackSlotId> = Vec::new();
                if let Some(phis) = block_phis.get(&bid) {
                    for &(slot, pval) in phis {
                        stacks.entry(slot).or_default().push(pval);
                        pushed.push(slot);
                        debug_promoted.entry(slot).or_insert(pval);
                    }
                }

                let insts = module.func(fid).block(bid).insts.clone();
                for iid in insts {
                    let inst = module.func(fid).inst(iid).clone();
                    match &inst.kind {
                        InstKind::Load { ptr, .. } => {
                            if let Some(&slot) = slot_of_addr.get(ptr) {
                                inst.with_result(|res| {
                                    let st = stacks.index(&slot);
                                    let cur = *st.index(st.len() - 1);
                                    replacements.push((res, cur));
                                    removed_insts.insert(iid);
                                });
                            }
                        }
                        InstKind::Store { ptr, val, .. } => {
                            if let Some(&slot) = slot_of_addr.get(ptr) {
                                stacks.entry(slot).or_default().push(*val);
                                pushed.push(slot);
                                debug_promoted.insert(slot, *val);
                                removed_insts.insert(iid);
                            }
                        }
                        _ => {}
                    }
                }

                // Wire outgoing CFG edges to pass each successor's newly placed block parameters.
                module
                    .func_mut(fid)
                    .block_mut(bid)
                    .for_each_term_target_mut(|target| {
                        if let Some(phis) = block_phis.get(&target.block) {
                            for &(slot, _) in phis {
                                let st = stacks.index(&slot);
                                target.args.push(*st.index(st.len() - 1));
                            }
                        }
                    });

                work.push(RenameAction::Leave(pushed));
                for &child in cfg.dom_children.index(&bid).iter().rev() {
                    work.push(RenameAction::Enter(child));
                }
            }
            RenameAction::Leave(pushed) => {
                for slot in pushed.into_iter().rev() {
                    let _ = stacks.entry(slot).or_default().pop();
                }
            }
        }
    }
}

/// Returns `true` when storing a value of type `val_ty` to `ptr` with alignment requirement
/// `req_align` is statically proven in-bounds, writable, and aligned (cannot trap at runtime).
fn store_is_proven_trap_free(
    module: &MirModule,
    fid: FuncId,
    ptr: ValueId,
    val_ty: MirTypeId,
    req_align: u32,
) -> bool {
    let func = module.func(fid);
    let crate::model::ValueDef::Inst(def_iid) = func.value(ptr).def else {
        return false;
    };
    match &func.inst(def_iid).kind {
        InstKind::StackAddr(sid) => {
            let slot = func.slot(*sid);
            slot.ty == val_ty && req_align <= slot.align.unwrap_or(1)
        }
        InstKind::GlobalAddr(gid) => {
            let g = module.global(*gid);
            !g.is_const && g.init.is_some() && g.ty == val_ty && req_align <= g.align.unwrap_or(1)
        }
        _ => false,
    }
}

/// Returns `true` if storing a non-`Undef` value of type `ty` is guaranteed to overwrite every
/// byte in `0..size_of(ty)` (i.e., `ty` has zero inter-field, tail, or vector-tail padding bytes
/// on all layouts consistent with `module.data_layout()`).
fn type_has_no_padding(
    module: &MirModule,
    root_ty: MirTypeId,
    memo: &mut HashMap<MirTypeId, bool>,
    size_memo: &mut crate::layout::LayoutSizeMemo,
) -> bool {
    if let Some(&cached) = memo.get(&root_ty) {
        return cached;
    }
    let mut visiting: HashSet<MirTypeId> = HashSet::default();
    let mut stack: Vec<(MirTypeId, bool)> = vec![(root_ty, false)];
    while let Some((ty, children_done)) = stack.pop() {
        if memo.contains_key(&ty) {
            continue;
        }
        if !children_done {
            if !visiting.insert(ty) {
                memo.insert(ty, false);
                continue;
            }
            match module.ty(ty) {
                MirType::Array { elem, len } if *len > 0 => {
                    stack.push((ty, true));
                    if !memo.contains_key(elem) {
                        stack.push((*elem, false));
                    }
                }
                MirType::Struct { fields, packed, .. }
                    if !fields.is_empty()
                        && !fields.iter().any(|f| f.bit_width.is_some())
                        && (*packed || module.data_layout().is_some()) =>
                {
                    stack.push((ty, true));
                    for f in fields.iter().rev() {
                        if !memo.contains_key(&f.ty) {
                            stack.push((f.ty, false));
                        }
                    }
                }
                _ => {
                    stack.push((ty, true));
                }
            }
            continue;
        }
        let res = match module.ty(ty) {
            MirType::Int(_) | MirType::Float(_) | MirType::Ptr | MirType::Union { .. } => true,
            MirType::Vector { elem, lanes } => {
                if let Some(dl) = module.data_layout() {
                    dl.checked_size_of_with_memo(module, *elem, size_memo)
                        .and_then(|es| es.checked_mul(u64::from(*lanes)))
                        .is_some_and(|total| {
                            dl.checked_size_of_with_memo(module, ty, size_memo) == Some(total)
                        })
                } else {
                    let elem_pow2 = match module.ty(*elem) {
                        MirType::Int(bits) => u64::from(bits.bits()).div_ceil(8).is_power_of_two(),
                        MirType::Float(_) | MirType::Ptr => true,
                        _ => false,
                    };
                    lanes.is_power_of_two() && elem_pow2
                }
            }
            MirType::Array { elem, len } => *len == 0 || memo.get(elem).copied().unwrap_or(false),
            MirType::Struct { fields, packed, .. } => {
                if fields.is_empty() || fields.iter().any(|f| f.bit_width.is_some()) {
                    true
                } else if *packed {
                    fields
                        .iter()
                        .all(|f| memo.get(&f.ty).copied().unwrap_or(false))
                } else if let Some(dl) = module.data_layout() {
                    let sl = dl.struct_layout_with_memo(module, fields, *packed, size_memo);
                    let mut cursor = 0_u64;
                    let mut ok = true;
                    for (idx, field) in fields.iter().enumerate() {
                        if sl.offsets.get(idx).copied().flatten() != Some(cursor)
                            || !memo.get(&field.ty).copied().unwrap_or(false)
                        {
                            ok = false;
                            break;
                        }
                        let Some(fsize) = dl.checked_size_of_with_memo(module, field.ty, size_memo)
                        else {
                            ok = false;
                            break;
                        };
                        let Some(next) = cursor.checked_add(fsize) else {
                            ok = false;
                            break;
                        };
                        cursor = next;
                    }
                    ok && dl.checked_size_of_with_memo(module, ty, size_memo) == Some(cursor)
                } else {
                    false
                }
            }
            MirType::Void | MirType::Func { .. } => false,
        };
        let _ = visiting.remove(&ty);
        memo.insert(ty, res);
    }
    memo.get(&root_ty).copied().unwrap_or(false)
}

/// Returns `true` if `val` is directly a [`ConstValue::Undef`] constant (storing it always clears
/// all `size_of(ty)` bytes including padding).
fn value_is_undef_const(func: &crate::model::MirFunction, val: ValueId) -> bool {
    let crate::model::ValueDef::Inst(def_iid) = func.value(val).def else {
        return false;
    };
    matches!(
        func.inst(def_iid).kind,
        InstKind::Const(ConstValue::Undef(_))
    )
}

#[derive(Clone, Copy)]
struct PendingStore {
    iid: InstId,
    ty: MirTypeId,
    unchecked_align: u32,
    trap_free: bool,
    /// `true` if this store may write/clear padding bytes (e.g., storing `Undef` into a padded
    /// struct, non-power-of-two vector, or array thereof).
    may_write_padding: bool,
}

/// Intra-block redundant load forwarding and dead store elimination (`dse`).
#[expect(
    clippy::too_many_lines,
    reason = "forward intra-block store/load state machine tracks alias, alignment, padding, and trap safety"
)]
pub(crate) fn run_dse(module: &mut MirModule, fid: FuncId) -> bool {
    if module.func(fid).is_declaration() {
        return false;
    }
    let cfg = CfgAnalysis::compute(module.func(fid));
    let may_be_undef = crate::opt_scalar::compute_dce_may_be_undef(module, module.func(fid), &cfg);
    let mut ptr_roundtrip_safe: Option<HashSet<ValueId>> = None;
    let mut no_padding_memo: HashMap<MirTypeId, bool> = HashMap::default();
    let mut layout_size_memo = crate::layout::LayoutSizeMemo::default();
    let mut changed = false;
    let mut replacements: Vec<(ValueId, ValueId)> = Vec::new();

    for bid in cfg.rpo {
        let insts = module.func(fid).block(bid).insts.clone();
        // Forward-pass: track last known stored value per exact pointer, proven alignment checks,
        // and overwriteable dead stores.
        let mut known_align: HashMap<ValueId, u32> = HashMap::default();
        let mut known_val: HashMap<ValueId, (MirTypeId, ValueId)> = HashMap::default();
        let mut pending_store: HashMap<ValueId, PendingStore> = HashMap::default();
        let mut dead_insts: HashSet<InstId> = HashSet::default();

        for iid in insts {
            let inst = module.func(fid).inst(iid).clone();
            match &inst.kind {
                InstKind::Store { ptr, val, flags } => {
                    let req_align = flags.align.unwrap_or(1);
                    let prev_proven = known_align.get(ptr).copied().unwrap_or(1);
                    if flags.volatile {
                        known_val.clear();
                        pending_store.clear();
                        known_align.insert(*ptr, prev_proven.max(req_align));
                        continue;
                    }
                    let vty = module.func(fid).value_ty(*val);
                    let trap_free = store_is_proven_trap_free(module, fid, *ptr, vty, req_align);
                    let no_padding = type_has_no_padding(
                        module,
                        vty,
                        &mut no_padding_memo,
                        &mut layout_size_memo,
                    );
                    let cur_overwrites_all =
                        no_padding || value_is_undef_const(module.func(fid), *val);
                    let cur_may_write_padding = !no_padding && may_be_undef.contains(val);
                    // Invalidate any potentially-aliasing cached values and pending stores.
                    let func_ref = module.func(fid);
                    known_val.retain(|&p, _| {
                        p != *ptr
                            && alias_query(func_ref, p, *ptr)
                                == crate::opt_analysis::AliasResult::NoAlias
                    });
                    let mut carried_unchecked = 1_u32;
                    if let Some(prev) = pending_store.remove(ptr)
                        && prev.ty == vty
                        && prev.unchecked_align <= req_align
                        && req_align <= prev_proven
                        && (!prev.may_write_padding || cur_overwrites_all)
                    {
                        dead_insts.insert(prev.iid);
                        carried_unchecked = prev.unchecked_align;
                        changed = true;
                    }
                    if trap_free {
                        pending_store.retain(|&p, prev| {
                            prev.trap_free
                                && alias_query(func_ref, p, *ptr)
                                    == crate::opt_analysis::AliasResult::NoAlias
                        });
                    } else {
                        pending_store.clear();
                    }
                    let unchecked_align = if req_align <= prev_proven {
                        1
                    } else {
                        req_align
                    }
                    .max(carried_unchecked);
                    known_align.insert(*ptr, prev_proven.max(req_align));
                    let ptr_ok = if matches!(module.ty(vty), MirType::Ptr) {
                        ptr_roundtrip_safe
                            .get_or_insert_with(|| {
                                crate::opt_analysis::compute_ptr_roundtrip_safe(
                                    module.func(fid),
                                    module,
                                )
                            })
                            .contains(val)
                    } else {
                        true
                    };
                    if !may_be_undef.contains(val) && module.ty(vty).is_scalar() && ptr_ok {
                        known_val.insert(*ptr, (vty, *val));
                    }
                    pending_store.insert(
                        *ptr,
                        PendingStore {
                            iid,
                            ty: vty,
                            unchecked_align,
                            trap_free,
                            may_write_padding: cur_may_write_padding,
                        },
                    );
                }
                InstKind::Load { ptr, ty, flags } => {
                    let req_align = flags.align.unwrap_or(1);
                    let prev_proven = known_align.get(ptr).copied().unwrap_or(1);
                    if flags.volatile {
                        known_val.clear();
                        pending_store.clear();
                        known_align.insert(*ptr, prev_proven.max(req_align));
                        continue;
                    }
                    if module.ty(*ty).is_scalar()
                        && let Some(&(cached_ty, cached_val)) = known_val.get(ptr)
                        && cached_ty == *ty
                        && req_align <= prev_proven
                    {
                        inst.with_result(|res| {
                            replacements.push((res, cached_val));
                            dead_insts.insert(iid);
                            changed = true;
                        });
                        continue;
                    }
                    // A non-forwarded load may trap or observe earlier memory writes, so preserve
                    // all pending stores across it.
                    pending_store.clear();
                    known_align.insert(*ptr, prev_proven.max(req_align));
                    // Loading any type other than `ptr` (or `void`/`func`) can expose backing byte
                    // provenance (`alloc.exposed = true` / `exposed_funcs`), which can alter what
                    // subsequent `load ptr` instructions decode from provenance-free pointer bytes.
                    if !matches!(
                        module.ty(*ty),
                        MirType::Ptr | MirType::Void | MirType::Func { .. }
                    ) {
                        known_val.retain(|_, &mut (cached_ty, _)| {
                            !matches!(module.ty(cached_ty), MirType::Ptr)
                        });
                    }
                    if module.ty(*ty).is_scalar() {
                        inst.with_result(|res| {
                            known_val.insert(*ptr, (*ty, res));
                        });
                    }
                }
                kind if kind.has_side_effects_in(module, module.func(fid)) => {
                    known_val.clear();
                    pending_store.clear();
                }
                kind if crate::opt_scalar::inst_may_trap_on_undef(kind, &may_be_undef)
                    || crate::opt_scalar::inst_may_trap_layout_or_budget(
                        module,
                        module.func(fid),
                        kind,
                        inst.result.map(|r| module.func(fid).value_ty(r)),
                    ) =>
                {
                    pending_store.clear();
                }
                _ => {}
            }
        }

        if !dead_insts.is_empty() {
            module
                .func_mut(fid)
                .block_mut(bid)
                .insts
                .retain(|iid| !dead_insts.contains(iid));
        }
    }
    if !replacements.is_empty() {
        let _ = apply_value_replacements(module, fid, &replacements);
    }
    changed
}

fn alloc_detached_val(
    module: &mut MirModule,
    fid: FuncId,
    kind: InstKind,
    result_ty: MirTypeId,
    span: stratum_diagnostics::Span,
) -> Result<(InstId, ValueId)> {
    let func = module.func_mut(fid);
    let iid = func.insts.alloc(crate::model::InstData {
        kind,
        result: None,
        span,
    })?;
    let val = func.values.alloc(crate::model::ValueData {
        ty: result_ty,
        def: crate::model::ValueDef::Inst(iid),
    })?;
    func.inst_mut(iid).result = Some(val);
    Ok((iid, val))
}

fn alloc_detached_void(
    module: &mut MirModule,
    fid: FuncId,
    kind: InstKind,
    span: stratum_diagnostics::Span,
) -> Result<InstId> {
    let func = module.func_mut(fid);
    Ok(func.insts.alloc(crate::model::InstData {
        kind,
        result: None,
        span,
    })?)
}

#[cfg(test)]
mod opt_mem_cov_tests {
    use super::*;

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises CallGraph::refresh_func and compute_sig_targets branches in a single fixture"
    )]
    fn call_graph_refresh_and_sig_targets() {
        // Exercise `CallGraph::refresh_func` + `compute_sig_targets` across:
        // - fresh indirect signature not present at `CallGraph::compute` time
        //   (matching defined func, matching decl, matching unprototyped decl `fn(...) -> i32`,
        //    non-matching decl, and unmatched sig where `matched_defined == false`)
        // - `ReturnCall` (direct decl & indirect) and `Invoke` (direct defined & indirect)
        // - `address_taken_has_decl` propagation and `calls_external` reverse worklist
        // - refreshing a declaration (`func.entry.is_none()`) and a newly added func (`old_callees == None`)
        // - `is_func_potentially_recursive` / `execution_closure_of` / `descendants_of` on a declaration
        let mut m = crate::parse::parse_module(
            "declare @ext_i32(i32) -> i32\n\
             declare @unproto(...) -> i32\n\
             declare @ext_void() -> void\n\
             func @def_i32(%x: i32) -> i32 {\n\
             bb0(%x: i32):\n\
               ret %x\n\
             }\n\
             func @addr_holder() -> ptr {\n\
             bb0:\n\
               %p = func_addr @ext_void\n\
               ret %p\n\
             }\n\
             func @top() -> i32 {\n\
             bb0:\n\
               %k = const i32 1\n\
               %r = call @mid(%k)\n\
               ret %r\n\
             }\n\
             func @mid(%x: i32) -> i32 {\n\
             bb0(%x: i32):\n\
               %r = call @leaf(%x)\n\
               ret %r\n\
             }\n\
             func @leaf(%x: i32) -> i32 {\n\
             bb0(%x: i32):\n\
               ret %x\n\
             }\n",
        )
        .unwrap_or_default();

        let ext_i32 = m.find_func("ext_i32").unwrap_or(FuncId::from_raw(0));
        let def_i32 = m.find_func("def_i32").unwrap_or(FuncId::from_raw(0));
        let top = m.find_func("top").unwrap_or(FuncId::from_raw(0));
        let mid = m.find_func("mid").unwrap_or(FuncId::from_raw(0));
        let leaf = m.find_func("leaf").unwrap_or(FuncId::from_raw(0));
        let sig_i32 = m.func(def_i32).sig;
        let i32_ty = m.ty_i32().unwrap_or(MirTypeId::from_raw(0));
        let i64_ty = m.ty_i64().unwrap_or(MirTypeId::from_raw(0));
        let ptr_ty = m.ty_ptr().unwrap_or(MirTypeId::from_raw(0));
        let sig_unmatched = m
            .intern_type(MirType::Func {
                params: vec![i64_ty],
                ret: i64_ty,
                variadic: false,
            })
            .unwrap_or(MirTypeId::from_raw(0));
        let sig_var_i32 = m
            .intern_type(MirType::Func {
                params: vec![i32_ty],
                ret: i32_ty,
                variadic: true,
            })
            .unwrap_or(MirTypeId::from_raw(0));

        let mut cg = CallGraph::compute(&m);
        // Querying a declaration hits `callees.get(&fid) == None` in helpers.
        let _ = cg.is_func_potentially_recursive(ext_i32);
        let _ = cg.descendants_of(ext_i32);
        let _ = cg.execution_closure_of(ext_i32);

        // Mutate `leaf` to add indirect calls (with brand-new sigs not in `cg.sig_targets`!)
        // and a direct ReturnCall to `ext_i32`, plus a block with `terminator: None`.
        let leaf_entry = m.func(leaf).entry.unwrap_or(BlockId::from_raw(0));
        let leaf_p0 = *m.func(leaf).block(leaf_entry).params.index(0);
        let (_, fp_opt) = m
            .func_mut(leaf)
            .append_inst(
                leaf_entry,
                InstKind::Const(ConstValue::NullPtr),
                Some(ptr_ty),
                synthetic_span(),
            )
            .unwrap_or((InstId::from_raw(0), None));
        let fp = fp_opt.unwrap_or(leaf_p0);
        let _ = m
            .func_mut(leaf)
            .append_inst(
                leaf_entry,
                InstKind::Call {
                    callee: Callee::Direct(ext_i32),
                    args: vec![leaf_p0],
                    tail: false,
                },
                Some(i32_ty),
                synthetic_span(),
            )
            .unwrap_or((InstId::from_raw(0), None));
        let _ = m
            .func_mut(leaf)
            .append_inst(
                leaf_entry,
                InstKind::Call {
                    callee: Callee::Indirect {
                        ptr: fp,
                        sig: sig_i32,
                    },
                    args: vec![leaf_p0],
                    tail: false,
                },
                Some(i32_ty),
                synthetic_span(),
            )
            .unwrap_or((InstId::from_raw(0), None));
        let _ = m
            .func_mut(leaf)
            .append_inst(
                leaf_entry,
                InstKind::Call {
                    callee: Callee::Indirect {
                        ptr: fp,
                        sig: sig_unmatched,
                    },
                    args: Vec::new(),
                    tail: false,
                },
                Some(i64_ty),
                synthetic_span(),
            )
            .unwrap_or((InstId::from_raw(0), None));
        let _ = m
            .func_mut(leaf)
            .append_inst(
                leaf_entry,
                InstKind::Call {
                    callee: Callee::Indirect {
                        ptr: fp,
                        sig: sig_var_i32,
                    },
                    args: vec![leaf_p0],
                    tail: false,
                },
                Some(i32_ty),
                synthetic_span(),
            )
            .unwrap_or((InstId::from_raw(0), None));
        m.func_mut(leaf).set_terminator(
            leaf_entry,
            Terminator::ReturnCall {
                callee: Callee::Direct(ext_i32),
                args: vec![leaf_p0],
            },
        );
        let _ = m
            .func_mut(leaf)
            .add_block(None, synthetic_span())
            .unwrap_or(BlockId::from_raw(0));
        cg.refresh_func(&m, leaf);
        let _ = cg.descendants_of(leaf);

        m.func_mut(leaf).set_terminator(
            leaf_entry,
            Terminator::ReturnCall {
                callee: Callee::Indirect {
                    ptr: fp,
                    sig: sig_i32,
                },
                args: vec![leaf_p0],
            },
        );
        cg.refresh_func(&m, leaf);
        let _ = cg.descendants_of(leaf);

        let mid_entry = m.func(mid).entry.unwrap_or(BlockId::from_raw(0));
        let mid_p0 = *m.func(mid).block(mid_entry).params.index(0);
        m.func_mut(mid).set_terminator(
            mid_entry,
            Terminator::ReturnCall {
                callee: Callee::Direct(def_i32),
                args: vec![mid_p0],
            },
        );
        cg.refresh_func(&m, mid);

        cg.refresh_func(&m, ext_i32);

        let _ = cg.callers.remove(&mid);
        cg.refresh_func(&m, top);

        let m_def_only = crate::parse::parse_module(
            "func @only_def(%x: i32) -> i32 {\nbb0(%x: i32):\n  ret %x\n}\n",
        )
        .unwrap_or_default();
        let only_def = m_def_only
            .find_func("only_def")
            .unwrap_or(FuncId::from_raw(0));
        let _ = CallGraph::compute_sig_targets(&m_def_only, m_def_only.func(only_def).sig);
    }

    #[test]
    fn alloc_simulation_and_global_bounds() {
        let mut m = MirModule::with_data_layout(crate::layout::DataLayout::lp64());
        let i32_ty = m.ty_i32().unwrap_or(MirTypeId::from_raw(0));
        let dl = crate::layout::DataLayout::lp64();
        let slot_i32 = StackSlot {
            name: None,
            ty: i32_ty,
            align: None,
            span: synthetic_span(),
        };
        let _ = frame_worst_case_cost(&m, [slot_i32].into_iter(), dl, false, 16, 16, 1);
        let _ = frame_worst_case_cost(&m, [slot_i32].into_iter(), dl, false, 16, 16, 8);

        let mut tb = u64::MAX;
        let mut tm = 0_u64;
        let mut cur = 16_u64;
        let _ = simulate_alloc_step(&mut tb, &mut tm, &mut cur, 4, 4, u64::MAX, 16, 16, u64::MAX);

        tb = 0;
        tm = u64::MAX;
        let _ = simulate_alloc_step(&mut tb, &mut tm, &mut cur, 4, 4, u64::MAX, 16, 16, u64::MAX);

        tb = 0;
        tm = 0;
        let _ = simulate_alloc_step(&mut tb, &mut tm, &mut cur, 4, 4, 8, 16, 16, 1024);

        tb = 0;
        tm = 0;
        cur = u64::MAX - 1;
        let _ = simulate_alloc_step(&mut tb, &mut tm, &mut cur, 4, 16, 1024, 16, 16, u64::MAX);

        tb = 0;
        tm = 0;
        cur = u64::MAX - 15;
        let _ = simulate_alloc_step(&mut tb, &mut tm, &mut cur, 32, 1, 1024, 1, 1, u64::MAX);

        tb = 0;
        tm = 0;
        cur = u64::MAX;
        let _ = simulate_alloc_step(&mut tb, &mut tm, &mut cur, 0, 1, 1024, 1, 1, u64::MAX);

        let mut m_bad_g = MirModule::with_data_layout(dl);
        let g_i32 = m_bad_g.ty_i32().unwrap_or(MirTypeId::from_raw(0));
        let g_sym = m_bad_g.intern("bad_align_g").unwrap_or_default();
        let _ = m_bad_g
            .add_global(crate::model::GlobalVar {
                name: g_sym,
                ty: g_i32,
                linkage: crate::model::Linkage::External,
                is_const: false,
                thread_local: false,
                align: Some(3),
                init: None,
                span: synthetic_span(),
            })
            .unwrap_or(crate::model::GlobalId::from_raw(0));
        tb = 0;
        tm = 0;
        cur = 16;
        let _ = seed_module_globals(
            &m_bad_g, dl, false, 1024, 16, 16, 1024, &mut tb, &mut tm, &mut cur,
        );
    }
}
