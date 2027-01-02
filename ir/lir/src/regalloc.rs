//! Liveness analysis, parallel-copy sequentialization, linear-scan register allocation, and
//! stack-frame finalization for [`LirModule`].

use crate::alloc_prelude::*;
use crate::debug::LirDebugLocation;
use crate::error::{Error, Result};
use crate::frame::{FrameSlot, FrameSlotId, FrameSlotRole};
use crate::inst::{Allocation, LirInstData, LirInstKind, VReg};
use crate::model::{LirBlockId, LirFuncId, LirFunction, LirModule, LirStage};
use crate::target::{LirTarget, PhysReg, RegClass, RegRole};
use stratum_utils::{HashMap, HashSet};

/// Runs peephole optimization, register allocation, and stack-frame finalization on `module`,
/// advancing it from [`LirStage::Virtual`] to [`LirStage::Framed`].
///
/// # Errors
///
/// Returns an error if verification, register allocation, or frame layout fails.
pub fn compile_lir(module: &mut LirModule) -> Result<()> {
    if module.stage() == LirStage::Virtual {
        let _ = crate::peephole::peephole_optimize(module)?;
        allocate_registers(module)?;
    }
    if module.stage() == LirStage::Allocated {
        finalize_frames(module)?;
    }
    crate::verify::verify_module(module)
}

/// Lowers `ParallelCopy` instructions and assigns a concrete [`Allocation`] (physical register or
/// spill frame slot) to every virtual register in `module`, advancing [`LirStage::Virtual`] to
/// [`LirStage::Allocated`].
///
/// # Errors
///
/// Returns [`Error::RegAlloc`] if `module` is not in [`LirStage::Virtual`] or allocation fails.
pub fn allocate_registers(module: &mut LirModule) -> Result<()> {
    if module.stage() != LirStage::Virtual {
        return Err(Error::RegAlloc(format!(
            "allocate_registers requires stage virtual, found {}",
            module.stage().name()
        )));
    }
    crate::verify::verify_module(module)?;

    let target = module.target();
    let fids: Vec<LirFuncId> = module.funcs().map(|(id, _)| id).collect();
    for fid in fids {
        if module.func(fid).is_declaration() {
            continue;
        }
        allocate_function(target, module.func_mut(fid))?;
    }

    // Refine debug bindings from VReg to concrete PhysReg / FrameSlot.
    let refined: Vec<(usize, LirDebugLocation)> = module
        .debug()
        .bindings()
        .iter()
        .enumerate()
        .filter_map(|(idx, binding)| {
            let LirDebugLocation::VReg(vreg) = binding.location else {
                return None;
            };
            let var = module.debug().var(binding.var)?;
            let alloc = module.func(var.func).get_vreg(vreg)?.assigned?;
            let next = match alloc {
                Allocation::Reg(r) => LirDebugLocation::PhysReg(r),
                Allocation::Stack(s) => LirDebugLocation::FrameSlot(s),
            };
            Some((idx, next))
        })
        .collect();
    let bindings = module.debug_mut().bindings_mut();
    #[expect(
        clippy::indexing_slicing,
        reason = "indices come directly from enumerating `bindings` above"
    )]
    for (idx, loc) in refined {
        bindings[idx].location = loc;
    }

    module.set_stage(LirStage::Allocated);
    crate::verify::verify_module(module)
}

/// Computes concrete frame-pointer offsets for every stack slot and aligns total frame sizes to
/// the target ABI stack alignment, advancing [`LirStage::Allocated`] to [`LirStage::Framed`].
///
/// # Errors
///
/// Returns [`Error::RegAlloc`] if `module` is not in [`LirStage::Allocated`] or frame layout
/// overflows.
pub fn finalize_frames(module: &mut LirModule) -> Result<()> {
    if module.stage() != LirStage::Allocated {
        return Err(Error::RegAlloc(format!(
            "finalize_frames requires stage allocated, found {}",
            module.stage().name()
        )));
    }
    crate::verify::verify_module(module)?;

    let target = module.target();
    let stack_align = target.stack_align();
    let fids: Vec<LirFuncId> = module.funcs().map(|(id, _)| id).collect();
    for fid in fids {
        if module.func(fid).is_declaration() {
            continue;
        }
        let (max_out, has_non_tail_call, has_dyn_alloca) = {
            let func = module.func(fid);
            let mut max_out = func.frame.outgoing_arg_size;
            let mut has_call = false;
            let mut has_non_tail_call = false;
            let mut has_dyn_alloca = false;
            let mut track_args = |args: &[crate::CallArg]| {
                has_call = true;
                for arg in args {
                    if let crate::AbiLocation::Stack(off) = arg.loc {
                        let (sz, _) = target.stack_arg_layout(func.vreg(arg.vreg).ty);
                        let end = u32::try_from(off)
                            .unwrap_or(0)
                            .saturating_add(u32::try_from(sz).unwrap_or(0));
                        max_out = max_out.max(end);
                    }
                }
            };
            for (_, bb) in &func.blocks {
                for &iid in &bb.insts {
                    match &func.inst(iid).kind {
                        LirInstKind::Call { args, .. } => {
                            has_non_tail_call = true;
                            track_args(args);
                        }
                        LirInstKind::DynAlloca { .. } => {
                            has_dyn_alloca = true;
                        }
                        _ => {}
                    }
                }
                if let Some(crate::LirTerm::TailCall { args, .. }) = &bb.terminator {
                    track_args(args);
                }
            }
            if has_call {
                max_out = max_out.max(target.call_shadow_bytes());
            }
            (max_out, has_non_tail_call, has_dyn_alloca)
        };
        let func = module.func_mut(fid);
        func.frame.outgoing_arg_size = max_out;
        func.frame.has_calls |= has_non_tail_call;
        func.frame.has_dynamic_alloca |= has_dyn_alloca;
        let _ = func.frame.finalize(stack_align)?;
    }

    // Refine FrameSlot debug bindings into concrete FrameOffset values.
    let refined: Vec<(usize, LirDebugLocation)> = module
        .debug()
        .bindings()
        .iter()
        .enumerate()
        .filter_map(|(idx, binding)| {
            let LirDebugLocation::FrameSlot(slot) = binding.location else {
                return None;
            };
            let var = module.debug().var(binding.var)?;
            let off = module.func(var.func).frame.get_slot(slot)?.fp_offset?;
            Some((idx, LirDebugLocation::FrameOffset(off)))
        })
        .collect();
    let bindings = module.debug_mut().bindings_mut();
    #[expect(
        clippy::indexing_slicing,
        reason = "indices come directly from enumerating `bindings` above"
    )]
    for (idx, loc) in refined {
        bindings[idx].location = loc;
    }

    module.set_stage(LirStage::Framed);
    crate::verify::verify_module(module)
}

fn allocate_function(target: LirTarget, func: &mut LirFunction) -> Result<()> {
    // Step 1: Lower all ParallelCopy instructions into cycle-safe sequential Move chains.
    sequentialize_parallel_copies(func)?;

    // Step 2: Order blocks in RPO from entry (appending unreachable blocks deterministically).
    let order = rpo_block_order(func);

    // Step 3: Compute CFG liveness and per-vreg live intervals + call sites / outgoing arg regs.
    let liveness = compute_live_intervals(func, &order);

    // Step 4: Linear-scan allocate GPR and FPR register banks independently.
    let mut used_callee_saved: HashSet<PhysReg> = HashSet::default();
    allocate_bank(
        target,
        func,
        RegClass::Gpr,
        &liveness.intervals,
        &liveness.call_sites,
        &mut used_callee_saved,
    )?;
    allocate_bank(
        target,
        func,
        RegClass::Fpr,
        &liveness.intervals,
        &liveness.call_sites,
        &mut used_callee_saved,
    )?;

    // Preserve any callee-saved register overwritten by outgoing call/tail-call argument setup,
    // call return locations, or explicit call clobbers (e.g., SystemZ `r6`, which is both the
    // 5th GPR argument register and callee-saved).
    for reg in liveness
        .call_sites
        .iter()
        .flat_map(|(_, regs)| regs.iter().copied())
        .chain(liveness.tail_call_arg_regs)
    {
        if target.is_callee_saved(reg) {
            used_callee_saved.insert(reg);
        }
    }

    // Record callee-saved registers in canonical ABI order.
    func.frame.saved_regs.clear();
    for &reg in target.callee_saved_regs() {
        if used_callee_saved.contains(&reg) {
            func.frame.saved_regs.push(reg);
        }
    }

    Ok(())
}

fn sequentialize_parallel_copies(func: &mut LirFunction) -> Result<()> {
    let block_ids: Vec<LirBlockId> = func.blocks.iter().map(|(id, _)| id).collect();
    for bid in block_ids {
        let orig_insts = func.block(bid).insts.clone();
        let mut new_insts = Vec::with_capacity(orig_insts.len());
        for iid in orig_insts {
            let span = func.inst(iid).span;
            let pairs = if let LirInstKind::ParallelCopy(p) = &func.inst(iid).kind {
                p.clone()
            } else {
                new_insts.push(iid);
                continue;
            };
            let mut pending: Vec<(VReg, VReg)> =
                pairs.into_iter().filter(|(d, s)| d != s).collect();
            while !pending.is_empty() {
                // Find any destination not currently needed as a source by another pending copy.
                let free_idx = pending
                    .iter()
                    .position(|(d, _)| !pending.iter().any(|(_, s)| s == d));
                if let Some(idx) = free_idx {
                    let (dst, src) = pending.swap_remove(idx);
                    let id = func.insts.alloc(LirInstData {
                        kind: LirInstKind::Move { dst, src },
                        span,
                    })?;
                    new_insts.push(id);
                } else {
                    // Pure cycle: break by saving first destination into a fresh virtual register.
                    #[expect(
                        clippy::indexing_slicing,
                        reason = "`pending` is guaranteed non-empty by the surrounding while loop"
                    )]
                    let (cycle_dst, _) = pending[0];
                    let ty = func.vreg(cycle_dst).ty;
                    let tmp = func.add_vreg(ty, RegRole::General)?;
                    let save_id = func.insts.alloc(LirInstData {
                        kind: LirInstKind::Move {
                            dst: tmp,
                            src: cycle_dst,
                        },
                        span,
                    })?;
                    new_insts.push(save_id);
                    for (_, s) in &mut pending {
                        if *s == cycle_dst {
                            *s = tmp;
                        }
                    }
                }
            }
        }
        func.block_mut(bid).insts = new_insts;
    }
    Ok(())
}

fn rpo_block_order(func: &LirFunction) -> Vec<LirBlockId> {
    let mut visited = HashSet::default();
    let mut postorder = Vec::new();
    for &entry in func.entry.as_slice() {
        let mut stack: Vec<(LirBlockId, bool)> = vec![(entry, false)];
        while let Some((bid, expanded)) = stack.pop() {
            if expanded {
                postorder.push(bid);
                continue;
            }
            if !visited.insert(bid) {
                continue;
            }
            stack.push((bid, true));
            let mut succs = Vec::new();
            for term in func.block(bid).terminator.as_slice() {
                term.for_each_successor(|s| succs.push(s));
            }
            for s in succs.into_iter().rev() {
                if !visited.contains(&s) {
                    stack.push((s, false));
                }
            }
        }
    }
    postorder.reverse();
    for (bid, _) in &func.blocks {
        if visited.insert(bid) {
            postorder.push(bid);
        }
    }
    postorder
}

#[derive(Debug, Clone, Copy)]
struct LiveInterval {
    vreg: VReg,
    start: usize,
    end: usize,
    crosses_call: bool,
}

type CallSite = (usize, Vec<PhysReg>);

struct LivenessInfo {
    intervals: HashMap<VReg, LiveInterval>,
    call_sites: Vec<CallSite>,
    tail_call_arg_regs: Vec<PhysReg>,
}

#[expect(
    clippy::too_many_lines,
    clippy::indexing_slicing,
    reason = "computes backward dataflow liveness and linear-scan intervals; every block id is pre-seeded in liveness maps"
)]
fn compute_live_intervals(func: &LirFunction, order: &[LirBlockId]) -> LivenessInfo {
    // 1. Per-block local use (upward-exposed) and def sets.
    let mut block_use: HashMap<LirBlockId, HashSet<VReg>> = HashMap::default();
    let mut block_def: HashMap<LirBlockId, HashSet<VReg>> = HashMap::default();
    for &bid in order {
        let mut u = HashSet::default();
        let mut d = HashSet::default();
        if Some(bid) == func.entry {
            for p in &func.params {
                d.insert(p.vreg);
            }
        }
        let bb = func.block(bid);
        for &iid in &bb.insts {
            let kind = &func.inst(iid).kind;
            kind.for_each_use(|v| {
                if !d.contains(&v) {
                    u.insert(v);
                }
            });
            kind.for_each_def(|v| {
                d.insert(v);
            });
        }
        for term in bb.terminator.as_slice() {
            term.for_each_use(|v| {
                if !d.contains(&v) {
                    u.insert(v);
                }
            });
        }
        block_use.insert(bid, u);
        block_def.insert(bid, d);
    }

    // 2. Standard backward liveness fixed point.
    let mut live_in: HashMap<LirBlockId, HashSet<VReg>> = HashMap::default();
    let mut live_out: HashMap<LirBlockId, HashSet<VReg>> = HashMap::default();
    for &bid in order {
        live_in.insert(bid, HashSet::default());
        live_out.insert(bid, HashSet::default());
    }
    loop {
        let mut changed = false;
        for &bid in order.iter().rev() {
            let mut new_out = HashSet::default();
            for term in func.block(bid).terminator.as_slice() {
                term.for_each_successor(|succ| {
                    for &v in &live_in[&succ] {
                        new_out.insert(v);
                    }
                });
            }
            let mut new_in = block_use[&bid].clone();
            let defs = &block_def[&bid];
            for &v in &new_out {
                if !defs.contains(&v) {
                    new_in.insert(v);
                }
            }
            if new_out != live_out[&bid] || new_in != live_in[&bid] {
                live_out.insert(bid, new_out);
                live_in.insert(bid, new_in);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // 3. Assign monotonically increasing instruction positions and merge ranges.
    let mut ranges: HashMap<VReg, (usize, usize)> = HashMap::default();
    let mut call_sites: Vec<(usize, Vec<PhysReg>)> = Vec::new();
    let mut tail_call_arg_regs: Vec<PhysReg> = Vec::new();
    let mut pos = 0_usize;

    let mut extend = |v: VReg, s: usize, e: usize| {
        ranges
            .entry(v)
            .and_modify(|(cur_s, cur_e)| {
                if s < *cur_s {
                    *cur_s = s;
                }
                if e > *cur_e {
                    *cur_e = e;
                }
            })
            .or_insert((s, e));
    };

    for &bid in order {
        let bb_start = pos;
        if Some(bid) == func.entry {
            for p in &func.params {
                extend(p.vreg, bb_start, bb_start + 1);
            }
        }
        pos += 2;
        let bb = func.block(bid);
        for &iid in &bb.insts {
            let inst_pos = pos;
            let kind = &func.inst(iid).kind;
            if let LirInstKind::Call {
                args,
                rets,
                clobbers,
                ..
            } = kind
            {
                let mut regs: Vec<PhysReg> = args.iter().filter_map(|a| a.loc.reg_opt()).collect();
                regs.extend(rets.iter().filter_map(|r| r.loc.reg_opt()));
                regs.extend(clobbers.iter().copied());
                call_sites.push((inst_pos, regs));
            }
            kind.for_each_use(|v| extend(v, inst_pos, inst_pos));
            kind.for_each_def(|v| extend(v, inst_pos, inst_pos + 1));
            pos += 2;
        }
        let term_pos = pos;
        for term in bb.terminator.as_slice() {
            term.for_each_use(|v| extend(v, term_pos, term_pos));
            if let crate::LirTerm::TailCall { args, .. } = term {
                tail_call_arg_regs.extend(args.iter().filter_map(|a| a.loc.reg_opt()));
            }
        }
        let bb_end = pos + 1;
        pos += 2;

        for &v in &live_in[&bid] {
            extend(v, bb_start, bb_start);
        }
        for &v in &live_out[&bid] {
            extend(v, bb_start, bb_end);
        }
    }

    let mut intervals = HashMap::default();
    for (vreg, (start, end)) in ranges {
        let crosses_call = call_sites.iter().any(|(cp, _)| start < *cp && *cp < end);
        intervals.insert(
            vreg,
            LiveInterval {
                vreg,
                start,
                end,
                crosses_call,
            },
        );
    }

    LivenessInfo {
        intervals,
        call_sites,
        tail_call_arg_regs,
    }
}

fn allocate_bank(
    target: LirTarget,
    func: &mut LirFunction,
    class: RegClass,
    intervals: &HashMap<VReg, LiveInterval>,
    call_sites: &[CallSite],
    used_callee_saved: &mut HashSet<PhysReg>,
) -> Result<()> {
    let pool = match class {
        RegClass::Gpr => target.allocatable_gprs(),
        RegClass::Fpr => target.allocatable_fprs(),
    };
    #[expect(
        clippy::indexing_slicing,
        reason = "every supported target provides non-empty allocatable GPR and FPR pools"
    )]
    let default_reg = pool[0];

    let mut bank_intervals: Vec<LiveInterval> = Vec::new();
    let vreg_ids: Vec<VReg> = func.vregs.iter().map(|(id, _)| id).collect();
    for vid in vreg_ids {
        let vdata = func.vreg(vid);
        if vdata.class != class {
            continue;
        }
        if let Some(&iv) = intervals.get(&vid) {
            bank_intervals.push(iv);
        } else {
            // Unused vreg: assign deterministic fixed or default register.
            let reg = match vdata.role {
                RegRole::Fixed(p) => p,
                _ => default_reg,
            };
            func.vreg_mut(vid).assigned = Some(Allocation::Reg(reg));
        }
    }

    bank_intervals.sort_by_key(|iv| (iv.start, iv.vreg.index()));

    // Active intervals currently holding a physical register: (end, vreg, phys_reg, fixed).
    let mut active: Vec<(usize, VReg, PhysReg, bool)> = Vec::new();

    for iv in bank_intervals {
        // Expire finished intervals (allowing reuse at `end <= iv.start`).
        active.retain(|&(end, _, _, _)| end > iv.start);

        let role = func.vreg(iv.vreg).role;
        let in_use = |r: PhysReg| active.iter().any(|&(_, _, ar, _)| ar == r);
        let can_use = |r: PhysReg| -> bool {
            if !iv.crosses_call {
                return true;
            }
            target.is_callee_saved(r)
                && !call_sites
                    .iter()
                    .any(|(cp, regs)| iv.start < *cp && *cp < iv.end && regs.contains(&r))
        };

        let chosen = match role {
            RegRole::Fixed(phys) => {
                if !in_use(phys) && can_use(phys) {
                    Some(phys)
                } else {
                    None
                }
            }
            _ => pool.iter().copied().find(|&r| !in_use(r) && can_use(r)),
        };

        if let Some(reg) = chosen {
            func.vreg_mut(iv.vreg).assigned = Some(Allocation::Reg(reg));
            if target.is_callee_saved(reg) {
                used_callee_saved.insert(reg);
            }
            active.push((iv.end, iv.vreg, reg, matches!(role, RegRole::Fixed(_))));
        } else {
            // Spill either the furthest-ending non-fixed active interval or `iv` itself.
            let spill_victim = active
                .iter()
                .enumerate()
                .filter(|(_, (_, _, r, fixed))| !*fixed && can_use(*r))
                .max_by_key(|(_, (end, _, _, _))| *end)
                .map(|(idx, &item)| (idx, item));

            if let Some((victim_idx, (victim_end, victim_vreg, victim_reg, _))) = spill_victim
                && victim_end > iv.end
                && !matches!(role, RegRole::Fixed(_))
            {
                let slot = alloc_spill_slot(func, victim_vreg)?;
                func.vreg_mut(victim_vreg).assigned = Some(Allocation::Stack(slot));
                active.swap_remove(victim_idx);

                func.vreg_mut(iv.vreg).assigned = Some(Allocation::Reg(victim_reg));
                if target.is_callee_saved(victim_reg) {
                    used_callee_saved.insert(victim_reg);
                }
                active.push((iv.end, iv.vreg, victim_reg, false));
            } else {
                let slot = alloc_spill_slot(func, iv.vreg)?;
                func.vreg_mut(iv.vreg).assigned = Some(Allocation::Stack(slot));
            }
        }
    }

    Ok(())
}

fn alloc_spill_slot(func: &mut LirFunction, vreg: VReg) -> Result<FrameSlotId> {
    let size = func.vreg(vreg).ty.byte_size().max(8);
    func.frame.add_slot(FrameSlot {
        name: None,
        size,
        align: 8,
        fp_offset: None,
        role: FrameSlotRole::Spill,
        span: func.span,
    })
}
