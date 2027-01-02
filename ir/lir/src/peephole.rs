//! Machine-level peephole optimizations on [`LirModule`]: address folding, trivial copy removal,
//! and dead pure instruction elimination.

use crate::alloc_prelude::*;
use crate::error::{Error, Result};
use crate::frame::FrameSlotId;
use crate::inst::{AddrMode, IntWidth, LirInstKind, VReg};
use crate::model::{LirFunction, LirGlobalId, LirModule, LirStage};
use stratum_utils::{HashMap, HashSet};

#[derive(Debug, Clone, Copy)]
enum TrackedAddr {
    Frame { slot: FrameSlotId, offset: i64 },
    Global { global: LirGlobalId, offset: i64 },
    Base { base: VReg, offset: i64 },
}

#[derive(Debug, Clone, Copy)]
enum TrackedInt {
    Const(u64),
    Extend {
        signed: bool,
        from: IntWidth,
        src: VReg,
    },
}

/// Runs LIR peephole optimizations (address-mode folding, identity move removal, and dead pure
/// definition pruning) across all defined functions in a [`LirStage::Virtual`] `module`.
///
/// Returns `true` if at least one instruction was simplified or removed.
///
/// # Errors
///
/// Returns [`Error::Verify`] if `module` is not at [`LirStage::Virtual`] or
/// fails verification.
pub fn peephole_optimize(module: &mut LirModule) -> Result<bool> {
    if module.stage() != LirStage::Virtual {
        return Err(Error::Verify(format!(
            "peephole_optimize requires stage virtual, found {}",
            module.stage().name()
        )));
    }
    crate::verify::verify_module(module)?;
    let mut changed = false;
    let fids: Vec<_> = module.funcs().map(|(id, _)| id).collect();
    for fid in fids {
        if module.func(fid).is_declaration() {
            continue;
        }
        changed |= optimize_function(module.func_mut(fid));
    }
    Ok(changed)
}

#[expect(
    clippy::too_many_lines,
    reason = "runs intra-block address folding, move cleanup, and jump threading in one pass"
)]
fn optimize_function(func: &mut LirFunction) -> bool {
    let mut changed = false;
    let block_ids: Vec<_> = func.blocks.iter().map(|(id, _)| id).collect();

    // Pass 1: intra-block address-mode folding, trunc-of-const/extend folding, and move cleanup.
    for bid in &block_ids {
        let insts = func.block(*bid).insts.clone();
        let mut tracked: HashMap<VReg, TrackedAddr> = HashMap::default();
        let mut tracked_int: HashMap<VReg, TrackedInt> = HashMap::default();
        let mut kept = Vec::with_capacity(insts.len());

        for iid in insts {
            let mut kind = func.inst(iid).kind.clone();
            let mut drop_inst = false;

            match &mut kind {
                LirInstKind::Move { dst, src } if dst == src => {
                    drop_inst = true;
                    changed = true;
                }
                LirInstKind::ParallelCopy(pairs) => {
                    let before = pairs.len();
                    pairs.retain(|(d, s)| d != s);
                    if pairs.len() != before {
                        changed = true;
                    }
                    if pairs.is_empty() {
                        drop_inst = true;
                        changed = true;
                    }
                }
                LirInstKind::Load { addr, .. } | LirInstKind::Store { addr, .. } => {
                    if let AddrMode::BaseOffset { base, offset } = *addr
                        && let Some(&info) = tracked.get(&base)
                        && let Some(folded) = fold_addr(info, offset)
                    {
                        *addr = folded;
                        changed = true;
                    }
                }
                LirInstKind::IntTrunc { to, dst, src, .. } => {
                    if let Some(&info) = tracked_int.get(src) {
                        let dst = *dst;
                        let to = *to;
                        match info {
                            TrackedInt::Const(val) => {
                                kind = LirInstKind::ConstInt {
                                    dst,
                                    value: to.trunc(val),
                                };
                                changed = true;
                            }
                            TrackedInt::Extend {
                                signed,
                                from,
                                src: orig,
                            } => {
                                kind = if from == to {
                                    if func.vreg(dst).ty == func.vreg(orig).ty {
                                        LirInstKind::Move { dst, src: orig }
                                    } else {
                                        LirInstKind::BitCast { dst, src: orig }
                                    }
                                } else if from.bits() < to.bits() {
                                    LirInstKind::IntExtend {
                                        signed,
                                        from,
                                        to,
                                        dst,
                                        src: orig,
                                    }
                                } else {
                                    LirInstKind::IntTrunc {
                                        from,
                                        to,
                                        dst,
                                        src: orig,
                                    }
                                };
                                changed = true;
                            }
                        }
                    }
                }
                _ => {}
            }

            if drop_inst {
                continue;
            }

            // Compute any new address/integer provenance BEFORE invalidating overwritten defs so
            // self-referential updates (`dst == base`) preserve prior provenance and never
            // construct a self-referential entry.
            let new_int = match &kind {
                LirInstKind::ConstInt { dst, value } => Some((*dst, TrackedInt::Const(*value))),
                LirInstKind::Move { dst, src } => {
                    tracked_int.get(src).copied().map(|info| (*dst, info))
                }
                LirInstKind::IntExtend {
                    signed,
                    from,
                    dst,
                    src,
                    ..
                } => Some((
                    *dst,
                    TrackedInt::Extend {
                        signed: *signed,
                        from: *from,
                        src: *src,
                    },
                )),
                _ => None,
            };
            let new_tracked = match &kind {
                LirInstKind::FrameAddr { dst, slot } => Some((
                    *dst,
                    TrackedAddr::Frame {
                        slot: *slot,
                        offset: 0,
                    },
                )),
                LirInstKind::GlobalAddr { dst, global } => Some((
                    *dst,
                    TrackedAddr::Global {
                        global: *global,
                        offset: 0,
                    },
                )),
                LirInstKind::PtrAddImm { dst, base, offset } => {
                    let next = match tracked.get(base).copied() {
                        Some(TrackedAddr::Frame { slot, offset: prev }) => prev
                            .checked_add(*offset)
                            .map(|o| TrackedAddr::Frame { slot, offset: o }),
                        Some(TrackedAddr::Global {
                            global,
                            offset: prev,
                        }) => prev
                            .checked_add(*offset)
                            .map(|o| TrackedAddr::Global { global, offset: o }),
                        Some(TrackedAddr::Base {
                            base: root,
                            offset: prev,
                        }) if root != *dst => {
                            prev.checked_add(*offset).map(|o| TrackedAddr::Base {
                                base: root,
                                offset: o,
                            })
                        }
                        None if base != dst => Some(TrackedAddr::Base {
                            base: *base,
                            offset: *offset,
                        }),
                        Some(TrackedAddr::Base { .. }) | None => None,
                    };
                    next.map(|info| (*dst, info))
                }
                _ => None,
            };

            // Invalidate any tracked base/int that is overwritten by this instruction.
            let mut defs = Vec::new();
            kind.for_each_def(|d| defs.push(d));
            for d in &defs {
                tracked.remove(d);
                tracked.retain(|_, v| !matches!(v, TrackedAddr::Base { base, .. } if base == d));
                tracked_int.remove(d);
                tracked_int.retain(|_, v| !matches!(v, TrackedInt::Extend { src, .. } if src == d));
            }

            if let Some((dst, info)) = new_tracked {
                tracked.insert(dst, info);
            }
            if let Some((dst, info)) = new_int {
                tracked_int.insert(dst, info);
            }

            func.inst_mut(iid).kind = kind;
            kept.push(iid);
        }

        func.block_mut(*bid).insts = kept;
    }

    // Pass 2: remove dead pure instructions (e.g., FrameAddr/PtrAddImm folded into Load/Store).
    loop {
        let mut used = HashSet::default();
        for &bid in &block_ids {
            let bb = func.block(bid);
            for &iid in &bb.insts {
                func.inst(iid).kind.for_each_use(|v| {
                    used.insert(v);
                });
            }
            for term in bb.terminator.as_slice() {
                term.for_each_use(|v| {
                    used.insert(v);
                });
            }
        }

        let mut removed_any = false;
        for &bid in &block_ids {
            let insts = func.block(bid).insts.clone();
            let mut kept = Vec::with_capacity(insts.len());
            for iid in insts {
                if is_dead_pure(&func.inst(iid).kind, &used) {
                    removed_any = true;
                    changed = true;
                } else {
                    kept.push(iid);
                }
            }
            func.block_mut(bid).insts = kept;
        }
        if !removed_any {
            break;
        }
    }

    changed
}

fn fold_addr(info: TrackedAddr, extra: i32) -> Option<AddrMode> {
    match info {
        TrackedAddr::Frame { slot, offset } => {
            let total = offset.checked_add(i64::from(extra))?;
            let off32 = i32::try_from(total).ok()?;
            Some(AddrMode::FrameOffset {
                slot,
                offset: off32,
            })
        }
        TrackedAddr::Global { global, offset } => {
            let total = offset.checked_add(i64::from(extra))?;
            let off32 = i32::try_from(total).ok()?;
            Some(AddrMode::GlobalOffset {
                global,
                offset: off32,
            })
        }
        TrackedAddr::Base { base, offset } => {
            let total = offset.checked_add(i64::from(extra))?;
            let off32 = i32::try_from(total).ok()?;
            Some(AddrMode::BaseOffset {
                base,
                offset: off32,
            })
        }
    }
}

fn is_dead_pure(kind: &LirInstKind, used: &HashSet<VReg>) -> bool {
    match kind {
        LirInstKind::ConstInt { dst, .. }
        | LirInstKind::ConstFloat32 { dst, .. }
        | LirInstKind::ConstFloat64 { dst, .. }
        | LirInstKind::FrameAddr { dst, .. }
        | LirInstKind::GlobalAddr { dst, .. }
        | LirInstKind::FuncAddr { dst, .. }
        | LirInstKind::Move { dst, .. }
        | LirInstKind::IntExtend { dst, .. }
        | LirInstKind::IntTrunc { dst, .. }
        | LirInstKind::PtrAdd { dst, .. }
        | LirInstKind::PtrAddImm { dst, .. } => !used.contains(dst),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inst::{LirTerm, LirType, MemSize};
    use crate::model::LirFunction;
    use crate::target::{LirTarget, RegRole};
    use stratum_diagnostics::{FileId, Span};
    use stratum_mir::Linkage;

    #[test]
    fn peephole_handles_cyclic_root_redef_and_offset_overflow() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut m = LirModule::new(LirTarget::X86_64SysV);
        let fname = m.intern("f").unwrap();
        let mut f = LirFunction::new(fname, Linkage::External, sp);
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        let p0 = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let p1 = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let p2 = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let v = f.add_vreg(LirType::I64, RegRole::General).unwrap();

        f.append_inst(bb, LirInstKind::ConstInt { dst: p0, value: 0 }, sp)
            .unwrap();
        // p1 = p0 + 8 -> tracked[p1] = Base { base: p0, offset: 8 }
        f.append_inst(
            bb,
            LirInstKind::PtrAddImm {
                dst: p1,
                base: p0,
                offset: 8,
            },
            sp,
        )
        .unwrap();
        // p0 = p1 + 4 -> tracked.get(p1) has root == p0 == *dst, hits `Some(TrackedAddr::Base { .. }) => None`
        f.append_inst(
            bb,
            LirInstKind::PtrAddImm {
                dst: p0,
                base: p1,
                offset: 4,
            },
            sp,
        )
        .unwrap();
        // p2 = p0 + i32::MAX, then load [p2 + i32::MAX] -> fold_addr returns None (i32 overflow)
        f.append_inst(
            bb,
            LirInstKind::PtrAddImm {
                dst: p2,
                base: p0,
                offset: i64::from(i32::MAX),
            },
            sp,
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Load {
                dst: v,
                addr: AddrMode::BaseOffset {
                    base: p2,
                    offset: i32::MAX,
                },
                size: MemSize::B8,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        f.set_terminator(bb, LirTerm::Return(vec![]));
        m.add_func(f).unwrap();

        let _ = peephole_optimize(&mut m).unwrap();
    }
}
