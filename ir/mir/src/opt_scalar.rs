//! Scalar, dataflow, and interprocedural optimization passes:
//! `sccp`, `inst_combine`, `gvn`, `dce`, and `inline`.

use crate::alloc_prelude::*;
use crate::cfg::CfgAnalysis;
use crate::const_eval::{
    EvalOutcome, eval_binary, eval_cast, eval_cmp, eval_pure_intrinsic, eval_unary,
};
use crate::error::Result;
use crate::inst::{BinOp, BlockTarget, Callee, CmpOp, InstKind, Intrinsic, Terminator, UnOp};
use crate::model::{
    BasicBlock, BlockId, FuncId, InlineHint, InstData, InstId, MirFunction, MirModule, StackSlot,
    StackSlotId, ValueData, ValueDef, ValueId, synthetic_span,
};
use crate::opt_analysis::{
    apply_value_replacements, apply_value_replacements_tracked, compute_use_counts,
};
use crate::types::{IntBits, MirType, MirTypeId};
use crate::value::ConstValue;
use core::ops::Index;
use stratum_utils::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq)]
enum Lattice {
    Const(ConstValue),
    Overdefined,
}

fn meet_lattice(map: &mut HashMap<ValueId, Lattice>, val: ValueId, new_val: Lattice) -> bool {
    match map.get_mut(&val) {
        None => {
            map.insert(val, new_val);
            true
        }
        Some(Lattice::Overdefined) => false,
        Some(slot @ Lattice::Const(_)) => {
            if *slot == new_val {
                false
            } else {
                *slot = Lattice::Overdefined;
                true
            }
        }
    }
}

/// Sparse Conditional Constant Propagation (`sccp`).
#[expect(
    clippy::too_many_lines,
    reason = "Wegman-Zadeck sparse conditional constant propagation over SSA values and CFG edges"
)]
pub(crate) fn run_sccp(module: &mut MirModule, fid: FuncId) -> Result<bool> {
    let Some(entry) = module.func(fid).entry else {
        return Ok(false);
    };
    let layout = module.data_layout();
    let cfg = CfgAnalysis::compute(module.func(fid));
    let may_be_undef = crate::opt_mem::compute_may_be_undef(module, module.func(fid), &cfg);

    let mut lattice: HashMap<ValueId, Lattice> = HashMap::default();
    let mut exec_blocks: HashSet<BlockId> = HashSet::default();
    let mut exec_edges: HashSet<(BlockId, BlockId)> = HashSet::default();

    exec_blocks.insert(entry);
    for &p in &module.func(fid).block(entry).params {
        lattice.insert(p, Lattice::Overdefined);
    }

    // Iterate over executable blocks in deterministic RPO order until the lattice reaches a
    // fixed point. Absence from `lattice` represents `Top` (not yet evaluated).
    let mut changed_iter = true;
    while changed_iter {
        changed_iter = false;
        for &bid in &cfg.rpo {
            if !exec_blocks.contains(&bid) {
                continue;
            }
            let func = module.func(fid);
            for &iid in &func.block(bid).insts {
                let inst = func.inst(iid);
                let Some(res) = inst.result else {
                    continue;
                };
                let new_val = eval_inst_lattice(
                    module,
                    &inst.kind,
                    func.value_ty(res),
                    layout,
                    &lattice,
                    &may_be_undef,
                );
                if meet_lattice(&mut lattice, res, new_val) {
                    changed_iter = true;
                }
            }

            match func.block(bid).terminator.as_ref() {
                Some(Terminator::Jump(target)) => {
                    if propagate_edge(
                        func,
                        bid,
                        target,
                        0,
                        &mut exec_blocks,
                        &mut exec_edges,
                        &mut lattice,
                    ) {
                        changed_iter = true;
                    }
                }
                Some(Terminator::Branch {
                    cond,
                    then_target,
                    else_target,
                }) => {
                    if let Some(Lattice::Const(ConstValue::Int { value, .. })) = lattice.get(cond) {
                        let chosen = if *value != 0 {
                            then_target
                        } else {
                            else_target
                        };
                        if propagate_edge(
                            func,
                            bid,
                            chosen,
                            0,
                            &mut exec_blocks,
                            &mut exec_edges,
                            &mut lattice,
                        ) {
                            changed_iter = true;
                        }
                    } else {
                        if propagate_edge(
                            func,
                            bid,
                            then_target,
                            0,
                            &mut exec_blocks,
                            &mut exec_edges,
                            &mut lattice,
                        ) {
                            changed_iter = true;
                        }
                        if propagate_edge(
                            func,
                            bid,
                            else_target,
                            0,
                            &mut exec_blocks,
                            &mut exec_edges,
                            &mut lattice,
                        ) {
                            changed_iter = true;
                        }
                    }
                }
                Some(Terminator::Switch {
                    scrutinee,
                    default,
                    cases,
                }) => {
                    if let Some(Lattice::Const(ConstValue::Int { value, .. })) =
                        lattice.get(scrutinee)
                    {
                        let chosen = cases
                            .iter()
                            .find_map(|(k, t)| (*k == *value).then_some(t))
                            .unwrap_or(default);
                        if propagate_edge(
                            func,
                            bid,
                            chosen,
                            0,
                            &mut exec_blocks,
                            &mut exec_edges,
                            &mut lattice,
                        ) {
                            changed_iter = true;
                        }
                    } else {
                        if propagate_edge(
                            func,
                            bid,
                            default,
                            0,
                            &mut exec_blocks,
                            &mut exec_edges,
                            &mut lattice,
                        ) {
                            changed_iter = true;
                        }
                        for (_, target) in cases {
                            if propagate_edge(
                                func,
                                bid,
                                target,
                                0,
                                &mut exec_blocks,
                                &mut exec_edges,
                                &mut lattice,
                            ) {
                                changed_iter = true;
                            }
                        }
                    }
                }
                Some(Terminator::Invoke {
                    callee,
                    normal,
                    unwind,
                    ..
                }) => {
                    let sig = match callee {
                        Callee::Direct(target_fid) => module.func(*target_fid).sig,
                        Callee::Indirect { sig, .. } => *sig,
                    };
                    let (_, ret_ty, _) = module.func_sig_info(sig);
                    let normal_prefix = usize::from(!matches!(module.ty(ret_ty), MirType::Void));
                    if propagate_edge(
                        func,
                        bid,
                        normal,
                        normal_prefix,
                        &mut exec_blocks,
                        &mut exec_edges,
                        &mut lattice,
                    ) {
                        changed_iter = true;
                    }
                    if propagate_edge(
                        func,
                        bid,
                        unwind,
                        2,
                        &mut exec_blocks,
                        &mut exec_edges,
                        &mut lattice,
                    ) {
                        changed_iter = true;
                    }
                }
                _ => {}
            }
        }
    }

    // Rewrite constant-valued instructions and terminators.
    let uses = compute_use_counts(module.func(fid));
    let mut changed = false;
    let mut param_replacements: Vec<(ValueId, ValueId)> = Vec::new();
    for &bid in &cfg.rpo {
        if !exec_blocks.contains(&bid) {
            continue;
        }
        // Replace used constant-valued block parameters by inserting a Const at the start of `bid`.
        let params = module.func(fid).block(bid).params.clone();
        let mut const_param_insts = Vec::new();
        for p in params {
            if uses.get(&p).copied().unwrap_or(0) > 0
                && let Some(Lattice::Const(c)) = lattice.get(&p)
                && !const_may_trap_budget(module, c)
            {
                let pty = module.func(fid).value_ty(p);
                let iid = module.func_mut(fid).insts.alloc(InstData {
                    kind: InstKind::Const(c.clone()),
                    result: None,
                    span: synthetic_span(),
                })?;
                let new_v = module.func_mut(fid).values.alloc(ValueData {
                    ty: pty,
                    def: ValueDef::Inst(iid),
                })?;
                module.func_mut(fid).inst_mut(iid).result = Some(new_v);
                param_replacements.push((p, new_v));
                const_param_insts.push(iid);
                changed = true;
            }
        }
        if !const_param_insts.is_empty() {
            let mut rest = module.func(fid).block(bid).insts.clone();
            const_param_insts.append(&mut rest);
            module.func_mut(fid).block_mut(bid).insts = const_param_insts;
        }

        // Fold constant-valued non-Const instructions.
        let insts = module.func(fid).block(bid).insts.clone();
        for iid in insts {
            let func_ref = module.func(fid);
            let inst = func_ref.inst(iid);
            if matches!(inst.kind, InstKind::Const(_)) || !inst.kind.is_pure_in(module, func_ref) {
                continue;
            }
            let const_val = inst.result.and_then(|res| match lattice.get(&res) {
                Some(Lattice::Const(c)) if !const_may_trap_budget(module, c) => Some(c.clone()),
                _ => None,
            });
            if let Some(c) = const_val {
                module.func_mut(fid).inst_mut(iid).kind = InstKind::Const(c);
                changed = true;
            }
        }

        // Fold constant Branch / Switch terminators.
        let folded_term = match module.func(fid).block(bid).terminator.as_ref() {
            Some(Terminator::Branch {
                cond,
                then_target,
                else_target,
            }) => match lattice.get(cond) {
                Some(Lattice::Const(ConstValue::Int { value, .. })) => {
                    Some(Terminator::Jump(if *value != 0 {
                        then_target.clone()
                    } else {
                        else_target.clone()
                    }))
                }
                _ => None,
            },
            Some(Terminator::Switch {
                scrutinee,
                default,
                cases,
            }) => match lattice.get(scrutinee) {
                Some(Lattice::Const(ConstValue::Int { value, .. })) => {
                    let chosen = cases
                        .iter()
                        .find_map(|(k, t)| (*k == *value).then(|| t.clone()))
                        .unwrap_or_else(|| default.clone());
                    Some(Terminator::Jump(chosen))
                }
                _ => None,
            },
            _ => None,
        };
        if let Some(term) = folded_term {
            module.func_mut(fid).set_terminator(bid, term);
            changed = true;
        }
    }
    if !param_replacements.is_empty() {
        let _ = apply_value_replacements(module, fid, &param_replacements);
    }
    Ok(changed)
}

fn propagate_edge(
    func: &MirFunction,
    src: BlockId,
    target: &BlockTarget,
    implicit_prefix: usize,
    exec_blocks: &mut HashSet<BlockId>,
    exec_edges: &mut HashSet<(BlockId, BlockId)>,
    lattice: &mut HashMap<ValueId, Lattice>,
) -> bool {
    let edge_new = exec_edges.insert((src, target.block));
    let block_new = exec_blocks.insert(target.block);
    let mut changed = edge_new || block_new;
    let params = &func.block(target.block).params;
    for &p in params.iter().take(implicit_prefix) {
        if meet_lattice(lattice, p, Lattice::Overdefined) {
            changed = true;
        }
    }
    for (idx, &arg) in target.args.iter().enumerate() {
        let p = *params.index(implicit_prefix + idx);
        let arg_lat = lattice.get(&arg).cloned().unwrap_or(Lattice::Overdefined);
        if meet_lattice(lattice, p, arg_lat) {
            changed = true;
        }
    }
    changed
}

fn eval_inst_lattice(
    module: &MirModule,
    kind: &InstKind,
    res_ty: MirTypeId,
    layout: Option<crate::layout::DataLayout>,
    lattice: &HashMap<ValueId, Lattice>,
    may_be_undef: &HashSet<ValueId>,
) -> Lattice {
    let get = |v: ValueId| lattice.get(&v).cloned().unwrap_or(Lattice::Overdefined);
    match kind {
        InstKind::Const(c) => match c {
            ConstValue::Undef(_) => Lattice::Overdefined,
            other if const_may_trap_budget(module, other) => Lattice::Overdefined,
            other => Lattice::Const(other.clone()),
        },
        InstKind::Copy(v) => get(*v),
        InstKind::Binary { op, lhs, rhs } => match (get(*lhs), get(*rhs)) {
            (Lattice::Const(a), Lattice::Const(b)) => match eval_binary(module, *op, &a, &b) {
                EvalOutcome::Value(v) => Lattice::Const(v),
                EvalOutcome::Trap(_) | EvalOutcome::NonConstant => Lattice::Overdefined,
            },
            _ => Lattice::Overdefined,
        },
        InstKind::Unary { op, operand } => match get(*operand) {
            Lattice::Const(a) => match eval_unary(module, *op, &a) {
                EvalOutcome::Value(v) => Lattice::Const(v),
                EvalOutcome::Trap(_) | EvalOutcome::NonConstant => Lattice::Overdefined,
            },
            Lattice::Overdefined => Lattice::Overdefined,
        },
        InstKind::Cmp { op, lhs, rhs } => match (get(*lhs), get(*rhs)) {
            (Lattice::Const(a), Lattice::Const(b)) => match eval_cmp(module, *op, &a, &b, res_ty) {
                EvalOutcome::Value(v) => Lattice::Const(v),
                EvalOutcome::Trap(_) | EvalOutcome::NonConstant => Lattice::Overdefined,
            },
            _ => Lattice::Overdefined,
        },
        InstKind::Select {
            cond,
            then_val,
            else_val,
        } => {
            if let Lattice::Const(ConstValue::Int { value, .. }) = get(*cond) {
                if value != 0 {
                    get(*then_val)
                } else {
                    get(*else_val)
                }
            } else if !may_be_undef.contains(cond) {
                let t = get(*then_val);
                let e = get(*else_val);
                if t == e { t } else { Lattice::Overdefined }
            } else {
                Lattice::Overdefined
            }
        }
        InstKind::Cast { op, val, to } => match get(*val) {
            Lattice::Const(c) => match eval_cast(module, *op, &c, *to) {
                EvalOutcome::Value(v) => Lattice::Const(v),
                EvalOutcome::Trap(_) | EvalOutcome::NonConstant => Lattice::Overdefined,
            },
            Lattice::Overdefined => Lattice::Overdefined,
        },
        InstKind::SizeOf { ty, result_ty } => {
            if let (Some(dl), MirType::Int(bits)) = (layout, module.ty(*result_ty))
                && let Some(sz) = dl.checked_size_of(module, *ty)
            {
                Lattice::Const(ConstValue::int(*bits, u128::from(sz)))
            } else {
                Lattice::Overdefined
            }
        }
        InstKind::AlignOf { ty, result_ty } => {
            if let (Some(dl), MirType::Int(bits)) = (layout, module.ty(*result_ty)) {
                Lattice::Const(ConstValue::int(*bits, u128::from(dl.align_of(module, *ty))))
            } else {
                Lattice::Overdefined
            }
        }
        InstKind::CallIntrinsic { intrinsic, args } if intrinsic.is_pure() => {
            let mut cargs = Vec::with_capacity(args.len());
            for &a in args {
                match get(a) {
                    Lattice::Const(c) => cargs.push(c),
                    Lattice::Overdefined => return Lattice::Overdefined,
                }
            }
            match eval_pure_intrinsic(module, *intrinsic, &cargs, Some(res_ty)) {
                EvalOutcome::Value(v) => Lattice::Const(v),
                EvalOutcome::Trap(_) | EvalOutcome::NonConstant => Lattice::Overdefined,
            }
        }
        _ => Lattice::Overdefined,
    }
}

/// Peephole and algebraic instruction simplification (`inst_combine`).
#[expect(
    clippy::too_many_lines,
    reason = "algebraic simplification covers integer/bitwise identities, strength reduction, select, and constant folding"
)]
pub(crate) fn run_inst_combine(module: &mut MirModule, fid: FuncId) -> Result<bool> {
    if module.func(fid).is_declaration() {
        return Ok(false);
    }
    let layout = module.data_layout();
    let cfg = CfgAnalysis::compute(module.func(fid));
    let may_be_undef = crate::opt_mem::compute_may_be_undef(module, module.func(fid), &cfg);
    let mut consts: HashMap<ValueId, ConstValue> = HashMap::default();
    let mut unary_defs: HashMap<ValueId, (UnOp, ValueId)> = HashMap::default();

    for &bid in &cfg.rpo {
        for &iid in &module.func(fid).block(bid).insts {
            let inst = module.func(fid).inst(iid);
            if let Some(res) = inst.result {
                match &inst.kind {
                    InstKind::Const(c)
                        if !matches!(c, ConstValue::Undef(_))
                            && !const_may_trap_budget(module, c) =>
                    {
                        consts.insert(res, c.clone());
                    }
                    InstKind::Unary { op, operand } => {
                        unary_defs.insert(res, (*op, *operand));
                    }
                    _ => {}
                }
            }
        }
    }

    let mut changed = false;
    let mut replacements: Vec<(ValueId, ValueId)> = Vec::new();
    let mut rewrites: Vec<(InstId, InstKind)> = Vec::new();
    let mut new_shift_const: Vec<(BlockId, usize, InstId, ValueId, IntBits, u128)> = Vec::new();

    for &bid in &cfg.rpo {
        let insts = module.func(fid).block(bid).insts.clone();
        for (pos, iid) in insts.iter().enumerate() {
            let inst = module.func(fid).inst(*iid);
            let Some(res) = inst.result else {
                continue;
            };
            let res_ty = module.func(fid).value_ty(res);
            match &inst.kind {
                InstKind::Copy(src) => {
                    replacements.push((res, *src));
                }
                InstKind::Binary { op, lhs, rhs } => {
                    if let (Some(a), Some(b)) = (consts.get(lhs), consts.get(rhs))
                        && let EvalOutcome::Value(v) = eval_binary(module, *op, a, b)
                        && !const_may_trap_budget(module, &v)
                    {
                        rewrites.push((*iid, InstKind::Const(v)));
                        continue;
                    }
                    // Algebraic identities on integer operands. Operand-eliminating rewrites are
                    // gated on definedness so `undef` materialization (zero in default mode, trap
                    // under `trap_on_uninit_read`) is preserved.
                    if let MirType::Int(bits) = *module.ty(res_ty) {
                        let lc = match consts.get(lhs) {
                            Some(ConstValue::Int { value, .. }) => Some(*value),
                            _ => None,
                        };
                        let rc = match consts.get(rhs) {
                            Some(ConstValue::Int { value, .. }) => Some(*value),
                            _ => None,
                        };
                        let lhs_def = !may_be_undef.contains(lhs);
                        let rhs_def = !may_be_undef.contains(rhs);
                        match op {
                            BinOp::Add => {
                                if rc == Some(0) && lhs_def {
                                    replacements.push((res, *lhs));
                                } else if lc == Some(0) && rhs_def {
                                    replacements.push((res, *rhs));
                                }
                            }
                            BinOp::Sub => {
                                if rc == Some(0) && lhs_def {
                                    replacements.push((res, *lhs));
                                } else if lhs == rhs && lhs_def {
                                    rewrites
                                        .push((*iid, InstKind::Const(ConstValue::int(bits, 0))));
                                }
                            }
                            BinOp::Mul => {
                                if (rc == Some(0) && lhs_def) || (lc == Some(0) && rhs_def) {
                                    rewrites
                                        .push((*iid, InstKind::Const(ConstValue::int(bits, 0))));
                                } else if rc == Some(1) && lhs_def {
                                    replacements.push((res, *lhs));
                                } else if lc == Some(1) && rhs_def {
                                    replacements.push((res, *rhs));
                                } else if let Some(c) = rc
                                    && c > 1
                                    && c.is_power_of_two()
                                {
                                    new_shift_const.push((
                                        bid,
                                        pos,
                                        *iid,
                                        *lhs,
                                        bits,
                                        u128::from(c.trailing_zeros()),
                                    ));
                                } else if let Some(c) = lc
                                    && c > 1
                                    && c.is_power_of_two()
                                {
                                    new_shift_const.push((
                                        bid,
                                        pos,
                                        *iid,
                                        *rhs,
                                        bits,
                                        u128::from(c.trailing_zeros()),
                                    ));
                                }
                            }
                            BinOp::And => {
                                if (rc == Some(0) && lhs_def) || (lc == Some(0) && rhs_def) {
                                    rewrites
                                        .push((*iid, InstKind::Const(ConstValue::int(bits, 0))));
                                } else if (rc == Some(bits.mask()) || lhs == rhs) && lhs_def {
                                    replacements.push((res, *lhs));
                                } else if lc == Some(bits.mask()) && rhs_def {
                                    replacements.push((res, *rhs));
                                }
                            }
                            BinOp::Or => {
                                if (rc == Some(0) || lhs == rhs) && lhs_def {
                                    replacements.push((res, *lhs));
                                } else if lc == Some(0) && rhs_def {
                                    replacements.push((res, *rhs));
                                } else if (rc == Some(bits.mask()) && lhs_def)
                                    || (lc == Some(bits.mask()) && rhs_def)
                                {
                                    rewrites.push((
                                        *iid,
                                        InstKind::Const(ConstValue::int(bits, bits.mask())),
                                    ));
                                }
                            }
                            BinOp::Xor => {
                                if rc == Some(0) && lhs_def {
                                    replacements.push((res, *lhs));
                                } else if lc == Some(0) && rhs_def {
                                    replacements.push((res, *rhs));
                                } else if lhs == rhs && lhs_def {
                                    rewrites
                                        .push((*iid, InstKind::Const(ConstValue::int(bits, 0))));
                                }
                            }
                            BinOp::Shl | BinOp::LShr | BinOp::AShr if rc == Some(0) && lhs_def => {
                                replacements.push((res, *lhs));
                            }
                            BinOp::SDiv | BinOp::UDiv if rc == Some(1) && lhs_def => {
                                replacements.push((res, *lhs));
                            }
                            _ => {}
                        }
                    }
                }
                InstKind::Unary { op, operand } => {
                    if let Some(a) = consts.get(operand)
                        && let EvalOutcome::Value(v) = eval_unary(module, *op, a)
                        && !const_may_trap_budget(module, &v)
                    {
                        rewrites.push((*iid, InstKind::Const(v)));
                    } else if let Some(&(inner_op, orig)) = unary_defs.get(operand)
                        && inner_op == *op
                        && !may_be_undef.contains(&orig)
                    {
                        replacements.push((res, orig));
                    }
                }
                InstKind::Cmp { op, lhs, rhs } => {
                    if let (Some(a), Some(b)) = (consts.get(lhs), consts.get(rhs))
                        && let EvalOutcome::Value(v) = eval_cmp(module, *op, a, b, res_ty)
                        && !const_may_trap_budget(module, &v)
                    {
                        rewrites.push((*iid, InstKind::Const(v)));
                    } else if lhs == rhs
                        && !op.is_float()
                        && !may_be_undef.contains(lhs)
                        && module.ty(res_ty).is_scalar()
                    {
                        let known = matches!(
                            op,
                            CmpOp::Eq | CmpOp::SLe | CmpOp::SGe | CmpOp::ULe | CmpOp::UGe
                        );
                        rewrites.push((*iid, InstKind::Const(ConstValue::bool(known))));
                    }
                }
                InstKind::Select {
                    cond,
                    then_val,
                    else_val,
                } => {
                    let vec_cond_undef_val = matches!(
                        module.ty(module.func(fid).value_ty(*cond)),
                        MirType::Vector { .. }
                    ) && may_be_undef.contains(then_val);
                    if then_val == else_val && !may_be_undef.contains(cond) && !vec_cond_undef_val {
                        replacements.push((res, *then_val));
                    } else if let Some(ConstValue::Int { value, .. }) = consts.get(cond) {
                        replacements.push((res, if *value != 0 { *then_val } else { *else_val }));
                    }
                }
                InstKind::Cast { op, val, to } => {
                    if let Some(c) = consts.get(val)
                        && let EvalOutcome::Value(v) = eval_cast(module, *op, c, *to)
                        && !const_may_trap_budget(module, &v)
                    {
                        rewrites.push((*iid, InstKind::Const(v)));
                    }
                }
                InstKind::SizeOf { ty, result_ty } => {
                    if let (Some(dl), MirType::Int(bits)) = (layout, module.ty(*result_ty))
                        && let Some(sz) = dl.checked_size_of(module, *ty)
                    {
                        rewrites.push((
                            *iid,
                            InstKind::Const(ConstValue::int(*bits, u128::from(sz))),
                        ));
                    }
                }
                InstKind::AlignOf { ty, result_ty } => {
                    if let (Some(dl), MirType::Int(bits)) = (layout, module.ty(*result_ty)) {
                        let al = u128::from(dl.align_of(module, *ty));
                        rewrites.push((*iid, InstKind::Const(ConstValue::int(*bits, al))));
                    }
                }
                InstKind::CallIntrinsic { intrinsic, args } if intrinsic.is_pure() => {
                    let cargs: Option<Vec<ConstValue>> =
                        args.iter().map(|a| consts.get(a).cloned()).collect();
                    if let Some(cargs) = cargs
                        && let EvalOutcome::Value(v) =
                            eval_pure_intrinsic(module, *intrinsic, &cargs, Some(res_ty))
                        && !const_may_trap_budget(module, &v)
                    {
                        rewrites.push((*iid, InstKind::Const(v)));
                    }
                }
                _ => {}
            }
        }
    }

    for (iid, kind) in rewrites {
        module.func_mut(fid).inst_mut(iid).kind = kind;
        changed = true;
    }

    // Apply strength reduction (`x * 2^k -> x << k`), inserting shift-count constants in a single
    // O(N) pass per affected block.
    let mut insertions_by_block: HashMap<BlockId, HashMap<InstId, InstId>> = HashMap::default();
    for (bid, _pos, iid, operand, bits, shift_amt) in new_shift_const {
        let ty = module.ty_int(bits)?;
        let span = module.func(fid).inst(iid).span;
        let c_iid = module.func_mut(fid).insts.alloc(InstData {
            kind: InstKind::Const(ConstValue::int(bits, shift_amt)),
            result: None,
            span,
        })?;
        let c_val = module.func_mut(fid).values.alloc(ValueData {
            ty,
            def: ValueDef::Inst(c_iid),
        })?;
        module.func_mut(fid).inst_mut(c_iid).result = Some(c_val);
        module.func_mut(fid).inst_mut(iid).kind = InstKind::Binary {
            op: BinOp::Shl,
            lhs: operand,
            rhs: c_val,
        };
        insertions_by_block
            .entry(bid)
            .or_default()
            .insert(iid, c_iid);
        changed = true;
    }
    for (bid, insert_before) in insertions_by_block {
        let old = core::mem::take(&mut module.func_mut(fid).block_mut(bid).insts);
        let mut rebuilt = Vec::with_capacity(old.len() + insert_before.len());
        for iid in old {
            if let Some(&c_iid) = insert_before.get(&iid) {
                rebuilt.push(c_iid);
            }
            rebuilt.push(iid);
        }
        module.func_mut(fid).block_mut(bid).insts = rebuilt;
    }

    if !replacements.is_empty() {
        let (_, applied) = apply_value_replacements_tracked(module, fid, &replacements);
        changed |= applied;
    }
    Ok(changed)
}

enum GvnAction {
    Enter(BlockId),
    Leave(Vec<(InstKind, MirTypeId)>),
}

/// Dominator-tree scoped Global Value Numbering / CSE (`gvn`).
pub(crate) fn run_gvn(module: &mut MirModule, fid: FuncId) -> bool {
    let Some(entry) = module.func(fid).entry else {
        return false;
    };
    let cfg = CfgAnalysis::compute(module.func(fid));
    let mut table: HashMap<(InstKind, MirTypeId), ValueId> = HashMap::default();
    let mut replacements: Vec<(ValueId, ValueId)> = Vec::new();
    let mut removed: HashSet<InstId> = HashSet::default();

    let func = module.func(fid);
    let mut work: Vec<GvnAction> = vec![GvnAction::Enter(entry)];
    while let Some(action) = work.pop() {
        match action {
            GvnAction::Enter(bid) => {
                let mut inserted_keys = Vec::new();
                for &iid in &func.block(bid).insts {
                    let inst = func.inst(iid);
                    let Some(res) = inst.result else {
                        continue;
                    };
                    if !inst.kind.is_pure_in(module, func)
                        || matches!(inst.kind, InstKind::Const(ConstValue::Undef(_)))
                        || inst_may_trap_layout_or_budget(
                            module,
                            func,
                            &inst.kind,
                            Some(func.value_ty(res)),
                        )
                    {
                        continue;
                    }
                    let canon = canonicalize_pure_inst(&inst.kind);
                    let key = (canon, func.value_ty(res));
                    if let Some(&existing) = table.get(&key) {
                        replacements.push((res, existing));
                        removed.insert(iid);
                    } else {
                        table.insert(key.clone(), res);
                        inserted_keys.push(key);
                    }
                }
                work.push(GvnAction::Leave(inserted_keys));
                for &child in cfg.dom_children.index(&bid).iter().rev() {
                    work.push(GvnAction::Enter(child));
                }
            }
            GvnAction::Leave(keys) => {
                for key in keys {
                    let _ = table.remove(&key);
                }
            }
        }
    }

    if replacements.is_empty() {
        return false;
    }
    let _ = apply_value_replacements(module, fid, &replacements);
    for &bid in &cfg.rpo {
        module
            .func_mut(fid)
            .block_mut(bid)
            .insts
            .retain(|iid| !removed.contains(iid));
    }
    true
}

fn canonicalize_pure_inst(kind: &InstKind) -> InstKind {
    match kind {
        // Restrict operand sorting to integer commutative operations whose exact-bit results are
        // order-independent; IEEE-754 `fadd`/`fmul` can propagate operand-order-dependent NaN
        // payloads.
        InstKind::Binary { op, lhs, rhs }
            if op.is_commutative() && !op.is_float() && lhs.raw() > rhs.raw() =>
        {
            InstKind::Binary {
                op: *op,
                lhs: *rhs,
                rhs: *lhs,
            }
        }
        InstKind::Cmp { op, lhs, rhs }
            if matches!(op, CmpOp::Eq | CmpOp::Ne | CmpOp::FOEq | CmpOp::FUNe)
                && lhs.raw() > rhs.raw() =>
        {
            InstKind::Cmp {
                op: *op,
                lhs: *rhs,
                rhs: *lhs,
            }
        }
        other => other.clone(),
    }
}

/// Module-level Aggressive Dead Code Elimination (`dce`) across all functions in `module`,
/// computing [`crate::opt_mem::CallGraph`] lazily at most once per pass invocation.
pub(crate) fn run_dce_module(module: &mut MirModule) -> Result<bool> {
    let fids: Vec<FuncId> = module.funcs().map(|(id, _)| id).collect();
    let mut call_graph: Option<crate::opt_mem::CallGraph> = None;
    let mut changed = false;
    for fid in fids {
        changed |= run_dce_with_graph(module, fid, &mut call_graph)?;
    }
    Ok(changed)
}

/// Aggressive Dead Code Elimination (`dce`): keeps only instructions reachable backward from
/// terminators and side-effecting or trapping operations, removing unused pure instructions and
/// unused stack slots.
fn run_dce_with_graph(
    module: &mut MirModule,
    fid: FuncId,
    call_graph: &mut Option<crate::opt_mem::CallGraph>,
) -> Result<bool> {
    if module.func(fid).is_declaration() {
        return Ok(false);
    }
    let cfg = CfgAnalysis::compute(module.func(fid));
    let func = module.func(fid);
    let may_be_undef = compute_dce_may_be_undef(module, func, &cfg);

    let mut live_insts: HashSet<InstId> = HashSet::default();
    let mut work: Vec<ValueId> = Vec::new();
    let mut visited_vals: HashSet<ValueId> = HashSet::default();

    let mark_val = |v: ValueId, work: &mut Vec<ValueId>, visited: &mut HashSet<ValueId>| {
        if visited.insert(v) {
            work.push(v);
        }
    };

    // Seed roots: all side-effecting, trapping, undef-materializing, or layout/budget-trapping
    // instructions plus terminator uses.
    for &bid in &cfg.rpo {
        let bb = func.block(bid);
        for &iid in &bb.insts {
            let inst = func.inst(iid);
            let res_ty = inst.result.map(|r| func.value_ty(r));
            if inst.kind.has_side_effects_in(module, func)
                || inst.kind.may_trap()
                || inst_may_trap_on_undef(&inst.kind, &may_be_undef)
                || inst_may_trap_layout_or_budget(module, func, &inst.kind, res_ty)
            {
                live_insts.insert(iid);
                inst.kind
                    .for_each_use(|v| mark_val(v, &mut work, &mut visited_vals));
            }
        }
        bb.for_each_term_use(|v| mark_val(v, &mut work, &mut visited_vals));
    }

    while let Some(v) = work.pop() {
        if let ValueDef::Inst(iid) = func.value(v).def
            && live_insts.insert(iid)
        {
            func.inst(iid)
                .kind
                .for_each_use(|u| mark_val(u, &mut work, &mut visited_vals));
        }
    }

    let mut changed = false;
    let mut removed_slot_addrs: HashSet<StackSlotId> = HashSet::default();
    let all_blocks: Vec<BlockId> = module.func(fid).blocks.iter().map(|(id, _)| id).collect();
    for bid in all_blocks {
        let is_reach = cfg.is_reachable(bid);
        let old_insts = module.func(fid).block(bid).insts.clone();
        for &iid in &old_insts {
            if (!is_reach || !live_insts.contains(&iid))
                && let InstKind::StackAddr(sid) = module.func(fid).inst(iid).kind
            {
                removed_slot_addrs.insert(sid);
            }
        }
        let bb = module.func_mut(fid).block_mut(bid);
        if is_reach {
            let before = bb.insts.len();
            bb.insts.retain(|iid| live_insts.contains(iid));
            if bb.insts.len() != before {
                changed = true;
            }
        } else if !bb.insts.is_empty()
            || !bb.params.is_empty()
            || bb.terminator != Some(Terminator::Unreachable)
        {
            bb.insts.clear();
            bb.params.clear();
            bb.terminator = Some(Terminator::Unreachable);
            changed = true;
        }
    }
    if changed && let Some(cg) = call_graph.as_mut() {
        cg.refresh_func(module, fid);
    }
    changed |= crate::opt_mem::prune_unused_slots_with_graph(
        module,
        fid,
        &removed_slot_addrs,
        call_graph,
    )?;
    Ok(changed)
}

/// Computes SSA values in `func` that may hold `undef` at runtime for trap-preservation passes,
/// extending [`crate::opt_mem::compute_may_be_undef`] to conservatively include scalar loads as
/// well (required for simultaneous-promotion barriers and trap preservation).
pub(crate) fn compute_dce_may_be_undef(
    module: &MirModule,
    func: &MirFunction,
    cfg: &CfgAnalysis,
) -> HashSet<ValueId> {
    crate::opt_mem::compute_may_be_undef_with_scalar_loads(module, func, cfg)
}

/// Returns `true` if `kind` inspects or materializes an operand in `may_be_undef` in a way that
/// can trap in the default interpreter (e.g., `elem_addr` / `field_addr` / `extract_value` /
/// `insert_value` / `vec_shuffle` on `undef`) or under `trap_on_uninit_read` (scalar arithmetic,
/// comparisons, casts, `select` condition, and pure intrinsics).
pub(crate) fn inst_may_trap_on_undef(kind: &InstKind, may_be_undef: &HashSet<ValueId>) -> bool {
    match kind {
        InstKind::Binary { lhs, rhs, .. }
        | InstKind::Cmp { lhs, rhs, .. }
        | InstKind::VecShuffle { lhs, rhs, .. } => {
            may_be_undef.contains(lhs) || may_be_undef.contains(rhs)
        }
        InstKind::Unary { operand: v, .. }
        | InstKind::Cast { val: v, .. }
        | InstKind::Select { cond: v, .. }
        | InstKind::FieldAddr { base: v, .. }
        | InstKind::ExtractValue { agg: v, .. }
        | InstKind::InsertValue { agg: v, .. } => may_be_undef.contains(v),
        InstKind::ElemAddr { base, index, .. } => {
            may_be_undef.contains(base) || may_be_undef.contains(index)
        }
        InstKind::CallIntrinsic { args, .. } => args.iter().any(|a| may_be_undef.contains(a)),
        _ => false,
    }
}

fn const_may_trap_budget(module: &MirModule, cv: &ConstValue) -> bool {
    match cv {
        ConstValue::Int { .. }
        | ConstValue::Float32(_)
        | ConstValue::Float64(_)
        | ConstValue::Float128(_)
        | ConstValue::NullPtr
        | ConstValue::FuncAddr(_)
        | ConstValue::GlobalAddr { .. }
        | ConstValue::Undef(_) => false,
        ConstValue::Zero(ty) => !module.ty(*ty).is_scalar(),
        ConstValue::Bytes(_) | ConstValue::Aggregate { .. } | ConstValue::Union { .. } => true,
    }
}

/// Returns `true` if `kind` may trap in the reference interpreter due to layout size/offset/stride
/// overflow or non-scalar aggregate/vector host memory/element materialization budgets.
pub(crate) fn inst_may_trap_layout_or_budget(
    module: &MirModule,
    func: &MirFunction,
    kind: &InstKind,
    res_ty: Option<MirTypeId>,
) -> bool {
    let dl = module
        .data_layout()
        .unwrap_or_else(crate::layout::DataLayout::worst_case_upper_bound);
    match kind {
        InstKind::SizeOf { ty, .. } => dl.checked_size_of(module, *ty).is_none(),
        InstKind::ElemAddr { elem_ty, .. } => {
            crate::interp_mem::checked_layout_stride(dl, module, *elem_ty).is_err()
        }
        InstKind::FieldAddr {
            record_ty, field, ..
        } => {
            dl.checked_size_of(module, *record_ty).is_none()
                || dl
                    .field_offset(module, *record_ty, *field)
                    .and_then(|off| i64::try_from(off).ok())
                    .is_none()
        }
        InstKind::Const(cv) => const_may_trap_budget(module, cv),
        InstKind::ExtractValue { agg, .. } => {
            dl.checked_size_of(module, func.value_ty(*agg)).is_none()
                || res_ty.is_none_or(|ty| !module.ty(ty).is_scalar())
        }
        InstKind::Copy(_)
        | InstKind::InsertValue { .. }
        | InstKind::VecSplat { .. }
        | InstKind::VecShuffle { .. }
        | InstKind::Binary { .. }
        | InstKind::Unary { .. }
        | InstKind::Cmp { .. }
        | InstKind::Select { .. }
        | InstKind::CallIntrinsic { .. } => res_ty.is_some_and(|ty| !module.ty(ty).is_scalar()),
        InstKind::Cast { to, .. } => !module.ty(*to).is_scalar(),
        _ => false,
    }
}

#[derive(Clone)]
struct InlinableCallee {
    entry: BlockId,
    /// `Some(post_sroa_slots)` iff the callee has no stack slots or every stack slot is provably
    /// eliminated completely by post-inline `sroa` + `mem2reg` (zero surviving allocations even on
    /// a cold untaken branch), listing the exact slots after post-inline `sroa` expands struct
    /// candidates.
    post_sroa_slots: Option<Vec<StackSlot>>,
    /// `true` iff the callee has at least one SROA struct slot candidate.
    has_sroa_slots: bool,
}

struct InlineSite {
    call_bb: BlockId,
    call_idx: usize,
    callee_fid: FuncId,
    callee_entry: BlockId,
    args: Vec<ValueId>,
    /// `true` when inlining a callee with eliminable stack slots at a non-post-dominating site,
    /// requiring immediate targeted SROA + mem2reg cleanup of the cloned slots.
    needs_slot_cleanup: bool,
}

/// Cost-model function inlining (`inline`).
pub(crate) fn run_inline(module: &mut MirModule) -> Result<bool> {
    let fids: Vec<FuncId> = module.funcs().map(|(id, _)| id).collect();
    let mut inlinable_cache: HashMap<FuncId, Option<InlinableCallee>> = fids
        .iter()
        .map(|&fid| (fid, inlinable_entry(module, fid)))
        .collect();
    let mut call_graph: Option<crate::opt_mem::CallGraph> = None;
    let mut changed = false;

    for caller_fid in fids {
        if module.func(caller_fid).is_declaration() {
            continue;
        }
        let mut caller_modified = false;
        // Inline up to 8 sites per caller per pass invocation to prevent unbounded growth.
        for _ in 0..8 {
            let Some(site) =
                find_inline_site(module, caller_fid, &inlinable_cache, &mut call_graph)
            else {
                break;
            };
            let pre_inline_slots = module.func(caller_fid).slots.len();
            inline_call_site(
                module,
                caller_fid,
                site.call_bb,
                site.call_idx,
                site.callee_fid,
                site.callee_entry,
                &site.args,
            )?;
            if let Some(cg) = call_graph.as_mut() {
                cg.refresh_func(module, caller_fid);
            }
            if site.needs_slot_cleanup {
                let _ = crate::opt_mem::eliminate_inlined_slots_with_graph(
                    module,
                    caller_fid,
                    pre_inline_slots,
                    &mut call_graph,
                )?;
                if let Some(cg) = call_graph.as_mut() {
                    cg.refresh_func(module, caller_fid);
                }
            }
            changed = true;
            caller_modified = true;
        }
        if caller_modified {
            inlinable_cache.insert(caller_fid, inlinable_entry(module, caller_fid));
        }
    }
    Ok(changed)
}

/// Returns `true` iff every execution path from `entry` must reach `(target, call_idx)` without
/// first exiting, trapping, unwinding, diverging in a loop that bypasses `target`, or invoking an
/// external call, so hoisting a callee's non-eliminable stack slots into `func` never allocates
/// them on paths that fail to reach the call.
fn call_site_post_dominates_entry(
    module: &MirModule,
    func: &MirFunction,
    cfg: &CfgAnalysis,
    entry: BlockId,
    target: BlockId,
    call_idx: usize,
) -> bool {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum VisitColor {
        Gray,
        Black,
    }
    enum DfsAction {
        Enter(BlockId),
        Leave(BlockId),
    }

    let may_be_undef = compute_dce_may_be_undef(module, func, cfg);
    let inst_may_abort = |iid: InstId| -> bool {
        let inst = func.inst(iid);
        let res_ty = inst.result.map(|r| func.value_ty(r));
        inst.kind.may_trap()
            || inst_may_trap_on_undef(&inst.kind, &may_be_undef)
            || inst_may_trap_layout_or_budget(module, func, &inst.kind, res_ty)
    };
    if func
        .block(target)
        .insts
        .iter()
        .take(call_idx)
        .any(|&iid| inst_may_abort(iid))
    {
        return false;
    }
    if entry == target {
        return true;
    }
    let mut colors: HashMap<BlockId, VisitColor> = HashMap::default();
    let mut work = vec![DfsAction::Enter(entry)];
    while let Some(action) = work.pop() {
        match action {
            DfsAction::Enter(bid) => {
                if bid == target {
                    continue;
                }
                match colors.get(&bid).copied() {
                    Some(VisitColor::Black) => continue,
                    Some(VisitColor::Gray) => return false,
                    None => {}
                }
                let bb = func.block(bid);
                if bb.insts.iter().any(|&iid| inst_may_abort(iid)) {
                    return false;
                }
                let term_ok = match bb.terminator.as_ref() {
                    Some(Terminator::Jump(_)) => true,
                    Some(Terminator::Branch { cond, .. }) => !may_be_undef.contains(cond),
                    Some(Terminator::Switch { scrutinee, .. }) => !may_be_undef.contains(scrutinee),
                    None
                    | Some(
                        Terminator::Return(_)
                        | Terminator::ReturnCall { .. }
                        | Terminator::Invoke { .. }
                        | Terminator::Throw { .. }
                        | Terminator::Resume { .. }
                        | Terminator::Trap { .. }
                        | Terminator::Unreachable,
                    ) => false,
                };
                if !term_ok {
                    return false;
                }
                colors.insert(bid, VisitColor::Gray);
                work.push(DfsAction::Leave(bid));
                let mut succs = Vec::new();
                bb.for_each_successor(|s| succs.push(s));
                for s in succs {
                    if s != target {
                        work.push(DfsAction::Enter(s));
                    }
                }
            }
            DfsAction::Leave(bid) => {
                colors.insert(bid, VisitColor::Black);
            }
        }
    }
    true
}

fn find_inline_site(
    module: &MirModule,
    caller: FuncId,
    inlinable_cache: &HashMap<FuncId, Option<InlinableCallee>>,
    call_graph: &mut Option<crate::opt_mem::CallGraph>,
) -> Option<InlineSite> {
    let caller_fn = module.func(caller);
    let caller_entry = caller_fn.entry?;
    let cfg = CfgAnalysis::compute(caller_fn);
    let mut caller_is_recursive: Option<bool> = None;
    for &bid in &cfg.rpo {
        let insts = &caller_fn.block(bid).insts;
        for (idx, &iid) in insts.iter().enumerate() {
            if let InstKind::Call {
                callee: Callee::Direct(callee_fid),
                args,
                ..
            } = &caller_fn.inst(iid).kind
                && *callee_fid != caller
                && let Some(Some(info)) = inlinable_cache.get(callee_fid)
            {
                let mut needs_slot_cleanup = false;
                if !module.func(*callee_fid).slots.is_empty() {
                    let cg = call_graph
                        .get_or_insert_with(|| crate::opt_mem::CallGraph::compute(module));
                    let is_rec = *caller_is_recursive
                        .get_or_insert_with(|| cg.is_func_potentially_recursive(caller));
                    if is_rec {
                        continue;
                    }
                    let post_dom = call_site_post_dominates_entry(
                        module,
                        caller_fn,
                        &cfg,
                        caller_entry,
                        bid,
                        idx,
                    );
                    if !post_dom && info.post_sroa_slots.is_none() {
                        continue;
                    }
                    let callee_slots: Vec<StackSlot> = module
                        .func(*callee_fid)
                        .slots
                        .iter()
                        .map(|(_, s)| *s)
                        .collect();
                    if !crate::opt_mem::func_cumulative_meta_is_proven_safe_with_graph(
                        module,
                        *callee_fid,
                        &callee_slots,
                        cg,
                    ) {
                        continue;
                    }
                    let combined_slots: Vec<StackSlot> = caller_fn
                        .slots
                        .iter()
                        .map(|(_, s)| *s)
                        .chain(callee_slots.iter().copied())
                        .collect();
                    if !crate::opt_mem::func_frame_peak_is_proven_safe_with_graph(
                        module,
                        caller,
                        &combined_slots,
                        cg,
                    ) {
                        continue;
                    }
                    if !post_dom {
                        let Some(post_sroa) = &info.post_sroa_slots else {
                            continue;
                        };
                        if info.has_sroa_slots {
                            let combined_post_sroa: Vec<StackSlot> = caller_fn
                                .slots
                                .iter()
                                .map(|(_, s)| *s)
                                .chain(post_sroa.iter().copied())
                                .collect();
                            if !crate::opt_mem::func_frame_peak_is_proven_safe_with_graph(
                                module,
                                caller,
                                &combined_post_sroa,
                                cg,
                            ) {
                                continue;
                            }
                        }
                        needs_slot_cleanup = true;
                    }
                }
                return Some(InlineSite {
                    call_bb: bid,
                    call_idx: idx,
                    callee_fid: *callee_fid,
                    callee_entry: info.entry,
                    args: args.clone(),
                    needs_slot_cleanup,
                });
            }
        }
    }
    None
}

/// Maximum total byte footprint of stack slots permitted when inlining a callee so conditional
/// or standalone inlining cannot hoist huge or over-aligned allocations into a caller's frame.
const MAX_INLINED_SLOT_BYTES: u64 = 256;

/// Maximum explicit stack-slot alignment (in bytes) permitted when inlining a callee.
const MAX_INLINED_SLOT_ALIGN: u64 = 16;

#[expect(
    clippy::too_many_lines,
    reason = "enforces linkage, attribute, stack-slot budget, non-scalar parameter/result, and terminator inlining invariants"
)]
fn inlinable_entry(module: &MirModule, fid: FuncId) -> Option<InlinableCallee> {
    let func = module.func(fid);
    let entry = func.entry?;
    if matches!(
        func.linkage,
        crate::model::Linkage::Weak | crate::model::Linkage::Common
    ) {
        return None;
    }
    let max_insts = match func.attrs.inline {
        InlineHint::Always => 128,
        InlineHint::Hint => 48,
        InlineHint::Default => 24,
        InlineHint::Never => return None,
    };
    let (_, _, variadic) = module.func_sig_info(func.sig);
    if variadic {
        return None;
    }
    let (post_sroa_slots, has_sroa_slots) = if func.slots.is_empty() {
        (Some(Vec::new()), false)
    } else {
        let escape = crate::opt_analysis::EscapeAnalysis::compute(func, module);
        if !escape.escaped.is_empty() {
            return None;
        }
        let dl = module
            .data_layout()
            .unwrap_or_else(crate::layout::DataLayout::worst_case_upper_bound);
        let mut total_slot_bytes: u64 = 0;
        for (sid, slot) in &func.slots {
            let nat_align = dl.align_of(module, slot.ty);
            let max_align = nat_align.max(MAX_INLINED_SLOT_ALIGN);
            let eff_align = if let Some(explicit_align) = slot.align {
                let explicit = u64::from(explicit_align);
                if explicit > max_align {
                    return None;
                }
                explicit
            } else {
                nat_align
            };
            let sz = dl.checked_size_of(module, slot.ty)?;
            total_slot_bytes = total_slot_bytes.checked_add(sz.max(eff_align))?;
            if total_slot_bytes > MAX_INLINED_SLOT_BYTES {
                return None;
            }
            if escape.promotable.contains(&sid) {
                continue;
            }
            if !escape.sroa_candidates.contains(&sid) {
                return None;
            }
            // Only inline non-scalar SROA slots whose fields are all scalar (so post-inline
            // SROA + mem2reg can eliminate them completely).
            let fields = module.ty(slot.ty).struct_fields();
            if fields.is_empty() || !fields.iter().all(|f| module.ty(f.ty).is_scalar()) {
                return None;
            }
        }
        let has_sroa = !escape.sroa_candidates.is_empty();
        (
            crate::opt_mem::callee_slots_all_eliminable_after_inline(module, fid, &escape),
            has_sroa,
        )
    };
    let mut inst_count = 0_usize;
    for (_, bb) in &func.blocks {
        if bb
            .params
            .iter()
            .any(|&p| !module.ty(func.value_ty(p)).is_scalar())
        {
            return None;
        }
        inst_count += bb.insts.len();
        for &iid in &bb.insts {
            let inst = func.inst(iid);
            if inst
                .result
                .is_some_and(|res| !module.ty(func.value_ty(res)).is_scalar())
            {
                return None;
            }
            match &inst.kind {
                InstKind::Alloca { .. }
                | InstKind::StackSave
                | InstKind::StackRestore(_)
                | InstKind::CallIntrinsic {
                    intrinsic:
                        Intrinsic::VaStart
                        | Intrinsic::VaArg { .. }
                        | Intrinsic::VaEnd
                        | Intrinsic::VaCopy,
                    ..
                } => return None,
                InstKind::Call {
                    callee: Callee::Direct(target),
                    ..
                } if *target == fid => return None,
                _ => {}
            }
        }
        if matches!(
            bb.terminator,
            Some(
                Terminator::Invoke { .. }
                    | Terminator::Resume { .. }
                    | Terminator::Throw { .. }
                    | Terminator::ReturnCall { .. }
            )
        ) {
            return None;
        }
    }
    (inst_count <= max_insts && func.blocks.len() <= 8).then_some(InlinableCallee {
        entry,
        post_sroa_slots,
        has_sroa_slots,
    })
}

#[expect(
    clippy::too_many_lines,
    reason = "clones callee CFG cleanly into caller and splices return edges into continuation block"
)]
fn inline_call_site(
    module: &mut MirModule,
    dst_fid: FuncId,
    call_bb: BlockId,
    call_idx: usize,
    src_fid: FuncId,
    callee_entry: BlockId,
    args: &[ValueId],
) -> Result<()> {
    let call_iid = *module.func(dst_fid).block(call_bb).insts.index(call_idx);
    let call_inst = module.func(dst_fid).inst(call_iid);
    let call_result = call_inst.result;
    let call_span = call_inst.span;

    // Snapshot callee structure (blocks, slots, values, instructions) before mutating caller.
    let callee = module.func(src_fid);
    let callee_slots: Vec<(StackSlotId, StackSlot)> =
        callee.slots.iter().map(|(id, s)| (id, *s)).collect();
    let callee_blocks: Vec<(BlockId, BasicBlock)> = callee
        .blocks
        .iter()
        .map(|(id, bb)| (id, bb.clone()))
        .collect();
    let callee_val_tys: HashMap<ValueId, MirTypeId> =
        callee.values.iter().map(|(id, v)| (id, v.ty)).collect();
    let callee_insts: HashMap<InstId, InstData> =
        callee.insts.iter().map(|(id, i)| (id, i.clone())).collect();

    // 1. Split `call_bb` into prefix (0..call_idx) and continuation block (`call_idx+1..`).
    let cont_bb = module.func_mut(dst_fid).add_block(None, call_span)?;
    let cont_param = if let Some(res) = call_result {
        let rty = module.func(dst_fid).value_ty(res);
        Some(module.func_mut(dst_fid).add_block_param(cont_bb, rty)?)
    } else {
        None
    };
    let tail_insts: Vec<InstId> = module
        .func_mut(dst_fid)
        .block_mut(call_bb)
        .insts
        .split_off(call_idx);
    let tail_term = module
        .func_mut(dst_fid)
        .block_mut(call_bb)
        .terminator
        .take();
    // Drop the call instruction itself (`tail_insts[0]`), keep remaining instructions in `cont_bb`.
    module
        .func_mut(dst_fid)
        .block_mut(cont_bb)
        .insts
        .extend(tail_insts.into_iter().skip(1));
    module.func_mut(dst_fid).block_mut(cont_bb).terminator = tail_term;

    // 2. Clone callee stack slots and record them for per-invocation initialization reset.
    let mut slot_map: HashMap<StackSlotId, StackSlotId> = HashMap::default();
    let mut cloned_slot_resets: Vec<(StackSlotId, MirTypeId)> =
        Vec::with_capacity(callee_slots.len());
    for (old_sid, slot) in callee_slots {
        let new_sid = module.func_mut(dst_fid).add_slot(slot)?;
        slot_map.insert(old_sid, new_sid);
        cloned_slot_resets.push((new_sid, slot.ty));
    }

    // 3. Allocate cloned blocks and block parameters (including `callee_entry`, so entry-block
    // loops remain valid SSA when `call_bb` passes `args` on the entry edge).
    let mut block_map: HashMap<BlockId, BlockId> = HashMap::default();
    let mut val_map: HashMap<ValueId, ValueId> = HashMap::default();
    for (old_bid, old_bb) in &callee_blocks {
        let cloned_bb = module
            .func_mut(dst_fid)
            .add_block(old_bb.name, old_bb.span)?;
        block_map.insert(*old_bid, cloned_bb);
        for &old_param in &old_bb.params {
            let pty = *callee_val_tys.index(&old_param);
            let new_param = module.func_mut(dst_fid).add_block_param(cloned_bb, pty)?;
            val_map.insert(old_param, new_param);
        }
    }

    // 4. Clone instructions in RPO / allocation order (allocate all result ValueIds first so
    // non-linear block orders resolve cleanly).
    let mut cloned_inst_ids: HashMap<InstId, InstId> = HashMap::default();
    for (old_bid, old_bb) in &callee_blocks {
        let cloned_bb = *block_map.index(old_bid);
        for &old_iid in &old_bb.insts {
            let old_inst = callee_insts.index(&old_iid);
            let cloned_inst = module.func_mut(dst_fid).insts.alloc(InstData {
                kind: old_inst.kind.clone(),
                result: None,
                span: old_inst.span,
            })?;
            if let Some(old_res) = old_inst.result {
                let rty = *callee_val_tys.index(&old_res);
                let new_res = module.func_mut(dst_fid).values.alloc(ValueData {
                    ty: rty,
                    def: ValueDef::Inst(cloned_inst),
                })?;
                module.func_mut(dst_fid).inst_mut(cloned_inst).result = Some(new_res);
                val_map.insert(old_res, new_res);
            }
            cloned_inst_ids.insert(old_iid, cloned_inst);
            module
                .func_mut(dst_fid)
                .block_mut(cloned_bb)
                .insts
                .push(cloned_inst);
        }
    }

    // Rewrite operand ValueIds and StackSlotIds in all cloned instructions.
    for (_, cloned_inst) in cloned_inst_ids {
        let kind = &mut module.func_mut(dst_fid).inst_mut(cloned_inst).kind;
        if let InstKind::StackAddr(slot) = kind {
            *slot = *slot_map.index(slot);
        }
        kind.for_each_use_mut(|v| {
            *v = *val_map.index(v);
        });
    }

    // 5. Rewrite cloned terminators (callee Return -> Jump(cont_bb, ret_val)).
    for (old_bid, old_bb) in &callee_blocks {
        let cloned_bb = *block_map.index(old_bid);
        let final_term = old_bb.terminator.clone().map(|mut term| {
            term.for_each_use_mut(|v| {
                *v = *val_map.index(v);
            });
            match term {
                Terminator::Return(ret_v) => {
                    let jump_args = match ret_v {
                        Some(v) => vec![v],
                        None => Vec::new(),
                    };
                    Terminator::Jump(BlockTarget::with_args(cont_bb, jump_args))
                }
                mut other => {
                    other.for_each_target_mut(|t| {
                        t.block = *block_map.index(&t.block);
                    });
                    other
                }
            }
        });
        module.func_mut(dst_fid).block_mut(cloned_bb).terminator = final_term;
    }

    // 6. Reset cloned callee slots before each inlined invocation so repeated calls inside loops
    // observe fresh uninitialized stack memory, then wire `call_bb` -> cloned `callee_entry`.
    if !cloned_slot_resets.is_empty() {
        let ptr_ty = module.ty_ptr()?;
        for (new_sid, slot_ty) in cloned_slot_resets {
            let addr_iid = module.func_mut(dst_fid).insts.alloc(InstData {
                kind: InstKind::StackAddr(new_sid),
                result: None,
                span: call_span,
            })?;
            let addr_val = module.func_mut(dst_fid).values.alloc(ValueData {
                ty: ptr_ty,
                def: ValueDef::Inst(addr_iid),
            })?;
            module.func_mut(dst_fid).inst_mut(addr_iid).result = Some(addr_val);

            let undef_iid = module.func_mut(dst_fid).insts.alloc(InstData {
                kind: InstKind::Const(ConstValue::Undef(slot_ty)),
                result: None,
                span: call_span,
            })?;
            let undef_val = module.func_mut(dst_fid).values.alloc(ValueData {
                ty: slot_ty,
                def: ValueDef::Inst(undef_iid),
            })?;
            module.func_mut(dst_fid).inst_mut(undef_iid).result = Some(undef_val);

            let store_iid = module.func_mut(dst_fid).insts.alloc(InstData {
                kind: InstKind::Store {
                    ptr: addr_val,
                    val: undef_val,
                    flags: crate::inst::MemFlags::default(),
                },
                result: None,
                span: call_span,
            })?;
            let call_insts = &mut module.func_mut(dst_fid).block_mut(call_bb).insts;
            call_insts.push(addr_iid);
            call_insts.push(undef_iid);
            call_insts.push(store_iid);
        }
    }

    let mapped_entry = *block_map.index(&callee_entry);
    module.func_mut(dst_fid).set_terminator(
        call_bb,
        Terminator::Jump(BlockTarget::with_args(mapped_entry, args.to_vec())),
    );
    if let (Some(old_res), Some(new_res)) = (call_result, cont_param) {
        module.func_mut(dst_fid).replace_all_uses(old_res, new_res);
        module.debug_mut().replace_value(dst_fid, old_res, new_res);
    }
    Ok(())
}
