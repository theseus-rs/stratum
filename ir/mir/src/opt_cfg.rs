//! CFG, loop, and tail-call optimization passes: `simplify_cfg`, `licm`, `tco`, and `loop_unroll`.

use crate::alloc_prelude::*;
use crate::cfg::CfgAnalysis;
use crate::error::Result;
use crate::inst::{BinOp, BlockTarget, CmpOp, InstKind, Intrinsic, Terminator};
use crate::model::{BlockId, FuncId, InstData, MirModule, StackSlot, ValueData, ValueDef, ValueId};
use crate::opt_analysis::{EscapeAnalysis, apply_value_replacements, compute_use_counts};
use crate::value::ConstValue;
use core::ops::{Index, IndexMut};
use stratum_utils::{HashMap, HashSet};

/// Simplifies the CFG of `fid`:
/// 1. Folds constant `Branch` and `Switch` terminators to `Jump` (and empty switches to `Jump`).
/// 2. Threads jumps through pure trampoline blocks (`bb_tramp: jump bb_dst(...)`).
/// 3. Merges single-predecessor straight-line chains `A -> B` (`A` jumps unconditionally to `B`
///    and `A` is `B`'s only reachable predecessor).
/// 4. Prunes unused non-entry, non-`Invoke`-implicit block parameters and removes unreachable blocks'
///    instructions.
#[expect(
    clippy::too_many_lines,
    reason = "CFG simplification coordinates constant branch folding, trampoline threading, block merging, and param pruning"
)]
pub(crate) fn run_simplify_cfg(module: &mut MirModule, fid: FuncId) -> bool {
    let Some(entry) = module.func(fid).entry else {
        return false;
    };
    let mut changed = false;

    // Collect known constant integer values and values that may evaluate to `undef`.
    let cfg0 = CfgAnalysis::compute(module.func(fid));
    let may_be_undef = crate::opt_scalar::compute_dce_may_be_undef(module, module.func(fid), &cfg0);
    let mut const_ints: HashMap<ValueId, u128> = HashMap::default();
    for (_, bb) in &module.func(fid).blocks {
        for &iid in &bb.insts {
            let inst = module.func(fid).inst(iid);
            if let (InstKind::Const(ConstValue::Int { value, .. }), Some(res)) =
                (&inst.kind, inst.result)
            {
                const_ints.insert(res, *value);
            }
        }
    }

    // 1. Fold constant Branches / Switches and simplify identical-target branches (preserving
    //    `undef` condition reads that trap under `trap_on_uninit_read`).
    let block_ids: Vec<BlockId> = module.func(fid).blocks.iter().map(|(id, _)| id).collect();
    for &bid in &block_ids {
        let replacement = match module.func(fid).block(bid).terminator.as_ref() {
            Some(Terminator::Branch {
                cond,
                then_target,
                else_target,
            }) => {
                if let Some(&c) = const_ints.get(cond) {
                    Some(Terminator::Jump(if c != 0 {
                        then_target.clone()
                    } else {
                        else_target.clone()
                    }))
                } else if then_target == else_target && !may_be_undef.contains(cond) {
                    Some(Terminator::Jump(then_target.clone()))
                } else {
                    None
                }
            }
            Some(Terminator::Switch {
                scrutinee,
                default,
                cases,
            }) => {
                if let Some(&c) = const_ints.get(scrutinee) {
                    let chosen = cases
                        .iter()
                        .find_map(|(k, t)| (*k == c).then(|| t.clone()))
                        .unwrap_or_else(|| default.clone());
                    Some(Terminator::Jump(chosen))
                } else if cases.is_empty() && !may_be_undef.contains(scrutinee) {
                    Some(Terminator::Jump(default.clone()))
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(term) = replacement {
            module.func_mut(fid).set_terminator(bid, term);
            changed = true;
        }
    }

    // 2. Thread edges through empty, zero-param trampoline blocks (`jump dst(args)`).
    let mut trampolines: HashMap<BlockId, BlockTarget> = HashMap::default();
    for &bid in &block_ids {
        if bid == entry {
            continue;
        }
        let bb = module.func(fid).block(bid);
        if bb.params.is_empty()
            && bb.insts.is_empty()
            && let Some(Terminator::Jump(target)) = &bb.terminator
            && target.block != bid
            && target.args.is_empty()
        {
            trampolines.insert(bid, target.clone());
        }
    }
    if !trampolines.is_empty() {
        for &bid in &block_ids {
            // Skip threading Invoke targets since Invoke passes implicit params.
            if matches!(
                module.func(fid).block(bid).terminator,
                Some(Terminator::Invoke { .. })
            ) {
                continue;
            }
            module
                .func_mut(fid)
                .block_mut(bid)
                .for_each_term_target_mut(|target| {
                    if target.args.is_empty()
                        && let Some(mut next) = trampolines.get(&target.block).cloned()
                    {
                        let mut seen = HashSet::default();
                        seen.insert(target.block);
                        while seen.insert(next.block)
                            && let Some(further) = trampolines.get(&next.block).cloned()
                        {
                            next = further;
                        }
                        if next.block != target.block {
                            *target = next;
                            changed = true;
                        }
                    }
                });
        }
    }

    // 3. Merge straight-line `A -> B` where `A` jumps unconditionally to `B` and `B` has `A` as
    // its sole reachable predecessor (and `B != entry`).
    let cfg = CfgAnalysis::compute(module.func(fid));
    let mut param_replacements: Vec<(ValueId, ValueId)> = Vec::new();
    for &a in &cfg.rpo {
        let Some(Terminator::Jump(target)) = module.func(fid).block(a).terminator.clone() else {
            continue;
        };
        let b = target.block;
        if b == entry || b == a {
            continue;
        }
        let preds_of_b = cfg.preds.get(&b).map_or(&[][..], Vec::as_slice);
        if preds_of_b != [a] {
            continue;
        }
        let b_params = module.func(fid).block(b).params.clone();
        // Do not eliminate non-scalar block parameters: each block parameter holds a persistent
        // interpreter slot that retains `live_value_bytes` across loop backedges until overwritten.
        if b_params
            .iter()
            .any(|p| !module.ty(module.func(fid).value_ty(*p)).is_scalar())
        {
            continue;
        }
        if !b_params.is_empty() {
            for (&param, &arg) in b_params.iter().zip(target.args.iter()) {
                param_replacements.push((param, arg));
            }
        }
        let b_insts = core::mem::take(&mut module.func_mut(fid).block_mut(b).insts);
        let b_term = module.func_mut(fid).block_mut(b).terminator.take();
        module.func_mut(fid).block_mut(b).params.clear();
        module.func_mut(fid).block_mut(a).insts.extend(b_insts);
        module.func_mut(fid).block_mut(a).terminator = b_term;
        // Leave `b` cleanly terminated as unreachable since it is no longer reachable from entry.
        module
            .func_mut(fid)
            .set_terminator(b, Terminator::Unreachable);
        changed = true;
    }
    if !param_replacements.is_empty() {
        let _ = apply_value_replacements(module, fid, &param_replacements);
    }

    // 4. Clear body of unreachable blocks so dead uses don't keep values alive.
    let cfg = CfgAnalysis::compute(module.func(fid));
    for &bid in &block_ids {
        if !cfg.is_reachable(bid) {
            let bb = module.func_mut(fid).block_mut(bid);
            if !bb.insts.is_empty()
                || !bb.params.is_empty()
                || bb.terminator != Some(Terminator::Unreachable)
            {
                bb.insts.clear();
                bb.params.clear();
                bb.terminator = Some(Terminator::Unreachable);
                changed = true;
            }
        }
    }

    // 5. Prune unused block parameters on blocks that are never Invoke targets.
    let mut invoke_targets = HashSet::default();
    for &bid in &cfg.rpo {
        if let Some(Terminator::Invoke { normal, unwind, .. }) =
            &module.func(fid).block(bid).terminator
        {
            invoke_targets.insert(normal.block);
            invoke_targets.insert(unwind.block);
        }
    }
    let uses = compute_use_counts(module.func(fid));
    for &bid in &cfg.rpo {
        if bid == entry || invoke_targets.contains(&bid) {
            continue;
        }
        let params = module.func(fid).block(bid).params.clone();
        if params.is_empty() {
            continue;
        }
        let keep: Vec<bool> = params
            .iter()
            .map(|p| {
                uses.get(p).copied().unwrap_or(0) > 0
                    || !module.ty(module.func(fid).value_ty(*p)).is_scalar()
            })
            .collect();
        if keep.iter().all(|&k| k) {
            continue;
        }
        let mut new_params = Vec::new();
        for (idx, &p) in params.iter().enumerate() {
            if *keep.index(idx) {
                let new_idx = new_params.len();
                module.func_mut(fid).values.index_mut(p).def = ValueDef::BlockParam {
                    block: bid,
                    index: new_idx,
                };
                new_params.push(p);
            }
        }
        module.func_mut(fid).block_mut(bid).params = new_params;
        for &pred in cfg.preds.index(&bid) {
            module
                .func_mut(fid)
                .block_mut(pred)
                .for_each_term_target_mut(|t| {
                    if t.block == bid {
                        let mut filtered = Vec::new();
                        for (idx, &arg) in t.args.iter().enumerate() {
                            if *keep.index(idx) {
                                filtered.push(arg);
                            }
                        }
                        t.args = filtered;
                    }
                });
        }
        changed = true;
    }

    changed
}

/// Loop-Invariant Code Motion (`licm`): hoists pure instructions whose operands are all defined
/// outside a natural loop into the loop's unique outside preheader block.
pub(crate) fn run_licm(module: &mut MirModule, fid: FuncId) -> bool {
    if module.func(fid).is_declaration() {
        return false;
    }
    let cfg = CfgAnalysis::compute(module.func(fid));
    let loops = cfg.natural_loops(module.func(fid));
    if loops.is_empty() {
        return false;
    }
    let may_be_undef = crate::opt_scalar::compute_dce_may_be_undef(module, module.func(fid), &cfg);

    let mut changed = false;
    for lp in loops {
        // Find a unique preheader outside `lp.body` jumping directly to `lp.header`.
        let outside_preds: Vec<BlockId> = cfg.preds.get(&lp.header).map_or_default(|ps| {
            ps.iter()
                .copied()
                .filter(|p| !lp.body.contains(p))
                .collect()
        });
        if outside_preds.len() != 1 {
            continue;
        }
        let preheader = *outside_preds.index(0);
        // Require preheader to unconditionally jump to header (no other side-exits).
        if !matches!(
            &module.func(fid).block(preheader).terminator,
            Some(Terminator::Jump(_))
        ) {
            continue;
        }

        // Pre-filter loop blocks once in RPO order and collect all values defined inside `lp.body`.
        let lp_rpo: Vec<BlockId> = cfg
            .rpo
            .iter()
            .copied()
            .filter(|bb| lp.body.contains(bb))
            .collect();
        let mut loop_defs = HashSet::default();
        for &bb in &lp_rpo {
            for &p in &module.func(fid).block(bb).params {
                loop_defs.insert(p);
            }
            for &iid in &module.func(fid).block(bb).insts {
                if let Some(res) = module.func(fid).inst(iid).result {
                    loop_defs.insert(res);
                }
            }
        }

        // Iteratively hoist pure, non-trapping instructions whose uses are all outside `loop_defs`.
        loop {
            let mut hoisted_any = false;
            for &bb in &lp_rpo {
                let old_insts = module.func(fid).block(bb).insts.clone();
                let mut kept = Vec::with_capacity(old_insts.len());
                for iid in old_insts {
                    let func_ref = module.func(fid);
                    let inst = func_ref.inst(iid);
                    let res_ty = inst.result.map(|r| func_ref.value_ty(r));
                    let mut all_invariant = res_ty.is_none_or(|ty| module.ty(ty).is_scalar())
                        && inst.kind.is_pure_in(module, func_ref)
                        && !crate::opt_scalar::inst_may_trap_on_undef(&inst.kind, &may_be_undef)
                        && !crate::opt_scalar::inst_may_trap_layout_or_budget(
                            module, func_ref, &inst.kind, res_ty,
                        );
                    if all_invariant {
                        inst.kind.for_each_use(|v| {
                            if loop_defs.contains(&v) {
                                all_invariant = false;
                            }
                        });
                    }
                    if all_invariant {
                        inst.with_result(|res| {
                            let _ = loop_defs.remove(&res);
                        });
                        module.func_mut(fid).block_mut(preheader).insts.push(iid);
                        hoisted_any = true;
                        changed = true;
                    } else {
                        kept.push(iid);
                    }
                }
                module.func_mut(fid).block_mut(bb).insts = kept;
            }
            if !hoisted_any {
                break;
            }
        }
    }
    changed
}

/// Module-level Tail-Call Optimization (`tco`), sharing a lazily computed
/// [`CallGraph`](crate::opt_mem::CallGraph) across all functions in `module`: turns a trailing
/// `Call` immediately followed by `Return` of its result into a guaranteed
/// [`Terminator::ReturnCall`] when `fid` is non-variadic, holds no non-scalar reachable SSA
/// values (preventing early `live_value_bytes` release or bypassed extern-arg cloning), no local
/// stack slot has escaped, no dynamic `Alloca` exists in the function, and rewriting cannot
/// silence a frame/argument budget trap that occurs at `O0`.
pub(crate) fn run_tco_module(module: &mut MirModule) -> bool {
    let fids: Vec<FuncId> = module.funcs().map(|(id, _)| id).collect();
    let mut call_graph: Option<crate::opt_mem::CallGraph> = None;
    let mut changed = false;
    for fid in fids {
        changed |= run_tco_with_graph(module, fid, &mut call_graph);
    }
    changed
}

fn run_tco_with_graph(
    module: &mut MirModule,
    fid: FuncId,
    call_graph: &mut Option<crate::opt_mem::CallGraph>,
) -> bool {
    if module.func(fid).is_declaration() {
        return false;
    }
    if module.func_sig_info(module.func(fid).sig).2 {
        return false;
    }
    if !module.func(fid).slots.is_empty() {
        let cg = call_graph.get_or_insert_with(|| crate::opt_mem::CallGraph::compute(module));
        let slots: Vec<StackSlot> = module.func(fid).slots.iter().map(|(_, s)| *s).collect();
        if !crate::opt_mem::func_frame_peak_is_proven_safe_with_graph(module, fid, &slots, cg) {
            return false;
        }
    }
    let escape = EscapeAnalysis::compute(module.func(fid), module);
    if !escape.escaped.is_empty() {
        return false;
    }
    let cfg = CfgAnalysis::compute(module.func(fid));
    for &bid in &cfg.rpo {
        let bb = module.func(fid).block(bid);
        if bb
            .params
            .iter()
            .any(|&param| !module.ty(module.func(fid).value_ty(param)).is_scalar())
        {
            return false;
        }
        for &iid in &bb.insts {
            let inst = module.func(fid).inst(iid);
            if inst
                .result
                .is_some_and(|res| !module.ty(module.func(fid).value_ty(res)).is_scalar())
            {
                return false;
            }
            if matches!(
                inst.kind,
                InstKind::Alloca { .. }
                    | InstKind::StackSave
                    | InstKind::StackRestore(_)
                    | InstKind::CallIntrinsic {
                        intrinsic: Intrinsic::VaStart | Intrinsic::VaCopy,
                        ..
                    }
            ) {
                return false;
            }
        }
    }

    let uses = compute_use_counts(module.func(fid));
    let mut changed = false;
    for bid in cfg.rpo {
        let Some(Terminator::Return(ret_val)) = module.func(fid).block(bid).terminator.clone()
        else {
            continue;
        };
        let Some(&last_iid) = module.func(fid).block(bid).insts.last() else {
            continue;
        };
        let last_inst = module.func(fid).inst(last_iid).clone();
        let InstKind::Call { callee, args, .. } = last_inst.kind else {
            continue;
        };
        if last_inst.result != ret_val {
            continue;
        }
        if let Some(rv) = ret_val
            && uses.get(&rv).copied().unwrap_or(0) != 1
        {
            continue;
        }
        let _ = module.func_mut(fid).block_mut(bid).insts.pop();
        module
            .func_mut(fid)
            .set_terminator(bid, Terminator::ReturnCall { callee, args });
        changed = true;
    }
    changed
}

/// Bounded constant-trip loop unrolling (`loop_unroll`).
///
/// Recognizes simple canonical counted loops of the form:
/// - Single outside preheader jumping to `header(init_const, acc_init...)`
/// - `header(iv, acc...)` compares `iv < bound` (or `ult` / `ne`) and branches to `body` vs `exit`
/// - Single-block `body` computes `iv_next = iv + step` (constant `step > 0`) and jumps back to
///   `header(iv_next, acc_next...)`
/// - Exact trip count `1..=8` and `body.insts.len() <= 24`
///
/// Clones the loop body `trip_count` times into straight-line code and jumps straight to `exit`.
pub(crate) fn run_loop_unroll(module: &mut MirModule, fid: FuncId) -> Result<bool> {
    const MAX_UNROLLS_PER_FUNC: usize = 8;
    if module.func(fid).is_declaration() {
        return Ok(false);
    }
    let mut any_changed = false;
    for _ in 0..MAX_UNROLLS_PER_FUNC {
        if !run_loop_unroll_once(module, fid)? {
            break;
        }
        any_changed = true;
    }
    Ok(any_changed)
}

#[expect(
    clippy::too_many_lines,
    reason = "bounded loop unrolling validates induction pattern, computes trip count, and clones iterations"
)]
fn run_loop_unroll_once(module: &mut MirModule, fid: FuncId) -> Result<bool> {
    let cfg = CfgAnalysis::compute(module.func(fid));
    let loops = cfg.natural_loops(module.func(fid));
    if loops.is_empty() {
        return Ok(false);
    }

    // Build constant integer lookup.
    let mut const_ints: HashMap<ValueId, (crate::types::IntBits, u128)> = HashMap::default();
    for &bid in &cfg.rpo {
        for &iid in &module.func(fid).block(bid).insts {
            let inst = module.func(fid).inst(iid);
            if let (InstKind::Const(ConstValue::Int { bits, value }), Some(res)) =
                (&inst.kind, inst.result)
            {
                const_ints.insert(res, (*bits, *value));
            }
        }
    }

    let uses = compute_use_counts(module.func(fid));
    for lp in loops {
        if lp.body.len() != 2 || lp.latches.len() != 1 || lp.exits.len() != 1 {
            continue;
        }
        let header = lp.header;
        let latch = *lp.latches.index(0);
        let exit = *lp.exits.index(0);

        // Single outside preheader jumping to `header`.
        let outside_preds: Vec<BlockId> = cfg.preds.get(&header).map_or_default(|ps| {
            ps.iter()
                .copied()
                .filter(|p| !lp.body.contains(p))
                .collect()
        });
        if outside_preds.len() != 1 {
            continue;
        }
        let preheader = *outside_preds.index(0);
        let Some(Terminator::Jump(pre_target)) =
            module.func(fid).block(preheader).terminator.clone()
        else {
            continue;
        };

        // Header must have only one instruction (`cmp`) + `Branch(cond, latch, exit)`, and no
        // non-scalar block parameters (eliminating a non-scalar header parameter would release
        // `live_value_bytes` early when nested inside an outer loop).
        let hdr_bb = module.func(fid).block(header);
        if hdr_bb.insts.len() != 1
            || hdr_bb
                .params
                .iter()
                .any(|p| !module.ty(module.func(fid).value_ty(*p)).is_scalar())
        {
            continue;
        }
        let Some(Terminator::Branch {
            cond,
            then_target,
            else_target,
        }) = hdr_bb.terminator.clone()
        else {
            continue;
        };
        if then_target.block != latch || else_target.block != exit || !then_target.args.is_empty() {
            continue;
        }
        let cmp_inst = module.func(fid).inst(*hdr_bb.insts.index(0)).clone();
        if cmp_inst.result != Some(cond) || uses.get(&cond).copied().unwrap_or(0) != 1 {
            continue;
        }
        let InstKind::Cmp {
            op: cmp_op,
            lhs: cmp_lhs,
            rhs: cmp_rhs,
        } = cmp_inst.kind
        else {
            continue;
        };
        let Some(iv_idx) = hdr_bb.params.iter().position(|&p| p == cmp_lhs) else {
            continue;
        };
        let Some(&(bits, bound)) = const_ints.get(&cmp_rhs) else {
            continue;
        };
        let init_val = *pre_target.args.index(iv_idx);
        let Some(&(_, start)) = const_ints.get(&init_val) else {
            continue;
        };

        // Latch must jump back to `header` with constant step on `iv_idx` and must not produce
        // non-scalar SSA values (cloning non-scalar results across distinct unrolled `ValueId`s
        // would multiply peak `live_value_bytes` in the interpreter).
        let latch_bb = module.func(fid).block(latch);
        if latch_bb.insts.len() > 24
            || latch_bb.insts.iter().any(|&iid| {
                module
                    .func(fid)
                    .inst(iid)
                    .result
                    .is_some_and(|r| !module.ty(module.func(fid).value_ty(r)).is_scalar())
            })
        {
            continue;
        }
        let Some(Terminator::Jump(latch_target)) = latch_bb.terminator.clone() else {
            continue;
        };
        let iv_next_val = *latch_target.args.index(iv_idx);
        let ValueDef::Inst(step_iid) = module.func(fid).value(iv_next_val).def else {
            continue;
        };
        let InstKind::Binary {
            op: BinOp::Add,
            lhs: step_lhs,
            rhs: step_rhs,
        } = module.func(fid).inst(step_iid).kind
        else {
            continue;
        };
        let step_val = if step_lhs == cmp_lhs {
            step_rhs
        } else if step_rhs == cmp_lhs {
            step_lhs
        } else {
            continue;
        };
        let Some(&(_, step)) = const_ints.get(&step_val) else {
            continue;
        };
        if step == 0 {
            continue;
        }

        // Compute exact small constant trip count (<= 8).
        let Some(trip_count) = compute_trip_count(bits, cmp_op, start, bound, step, 8) else {
            continue;
        };

        // Unroll `trip_count` iterations directly into `preheader`.
        let hdr_params = module.func(fid).block(header).params.clone();
        let latch_insts = module.func(fid).block(latch).insts.clone();
        let mut current_args = pre_target.args;

        for _ in 0..trip_count {
            let mut val_map: HashMap<ValueId, ValueId> = HashMap::default();
            for (&hp, &cur) in hdr_params.iter().zip(current_args.iter()) {
                val_map.insert(hp, cur);
            }
            for &iid in &latch_insts {
                let orig = module.func(fid).inst(iid).clone();
                let mut cloned_kind = orig.kind.clone();
                cloned_kind.for_each_use_mut(|v| {
                    if let Some(&mapped) = val_map.get(v) {
                        *v = mapped;
                    }
                });
                let new_iid = module.func_mut(fid).insts.alloc(InstData {
                    kind: cloned_kind,
                    result: None,
                    span: orig.span,
                })?;
                if let Some(old_res) = orig.result {
                    let ty = module.func(fid).value_ty(old_res);
                    let new_res = module.func_mut(fid).values.alloc(ValueData {
                        ty,
                        def: ValueDef::Inst(new_iid),
                    })?;
                    module.func_mut(fid).inst_mut(new_iid).result = Some(new_res);
                    val_map.insert(old_res, new_res);
                }
                module
                    .func_mut(fid)
                    .block_mut(preheader)
                    .insts
                    .push(new_iid);
            }
            let mut next_args = Vec::with_capacity(latch_target.args.len());
            for &arg in &latch_target.args {
                next_args.push(val_map.get(&arg).copied().unwrap_or(arg));
            }
            current_args = next_args;
        }

        // Map exit edge arguments using the final header parameter values.
        let mut final_map: HashMap<ValueId, ValueId> = HashMap::default();
        for (&hp, &cur) in hdr_params.iter().zip(current_args.iter()) {
            final_map.insert(hp, cur);
        }
        let mut exit_args = Vec::with_capacity(else_target.args.len());
        for &arg in &else_target.args {
            exit_args.push(final_map.get(&arg).copied().unwrap_or(arg));
        }
        module.func_mut(fid).set_terminator(
            preheader,
            Terminator::Jump(BlockTarget::with_args(exit, exit_args)),
        );
        // Clear unreachable blocks plus now-unreachable header and latch blocks so no dead block
        // can hold dangling references to removed loop-body instructions, then remap header params.
        let all_blocks: Vec<BlockId> = module.func(fid).blocks.iter().map(|(id, _)| id).collect();
        for dead_bb in all_blocks {
            if !cfg.is_reachable(dead_bb) || dead_bb == header || dead_bb == latch {
                let bb = module.func_mut(fid).block_mut(dead_bb);
                bb.params.clear();
                bb.insts.clear();
                bb.terminator = Some(Terminator::Unreachable);
            }
        }
        module.func_mut(fid).replace_uses_map(&final_map);
        module.debug_mut().replace_values_map(fid, &final_map);
        return Ok(true);
    }
    Ok(false)
}

fn compute_trip_count(
    bits: crate::types::IntBits,
    cmp: CmpOp,
    start: u128,
    bound: u128,
    step: u128,
    max_trips: usize,
) -> Option<usize> {
    let mut cur = bits.trunc(start);
    let b = bits.trunc(bound);
    for trips in 0..=max_trips {
        let cond = match cmp {
            CmpOp::SLt => bits.sext(cur) < bits.sext(b),
            CmpOp::SLe => bits.sext(cur) <= bits.sext(b),
            CmpOp::ULt => cur < b,
            CmpOp::ULe => cur <= b,
            CmpOp::Ne => cur != b,
            _ => return None,
        };
        if !cond {
            return (trips > 0).then_some(trips);
        }
        cur = bits.trunc(cur.wrapping_add(step));
    }
    None
}
