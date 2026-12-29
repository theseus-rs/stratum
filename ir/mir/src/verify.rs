//! Strict structural, type, CFG, and SSA dominance verifier for [`MirModule`].

use crate::alloc_prelude::*;
use crate::cfg::CfgAnalysis;
use crate::debug::{DebugLocation, ScopeId, SourceTypeHint};
use crate::error::{Error, Result};
use crate::inst::{
    AtomicOrdering, AtomicRmwOp, BlockTarget, Callee, CastOp, InstKind, Intrinsic, Terminator,
};
use crate::model::{BlockId, FuncId, InstId, MirFunction, MirModule, ValueDef, ValueId};
use crate::types::{FloatKind, IntBits, MirType, MirTypeId};
use crate::value::ConstValue;
use core::ops::{Index, IndexMut};
use stratum_arena::Symbol;
use stratum_utils::{HashMap, HashSet};

/// Verifies every type, global, function, CFG edge, instruction, SSA dominance invariant, and
/// debug provenance table in `module`.
///
/// # Errors
///
/// Returns [`Error::Verify`] describing the first structural or semantic violation encountered.
pub fn verify_module(module: &MirModule) -> Result<()> {
    if let Some(dl) = module.data_layout()
        && !dl.is_valid()
    {
        return Err(Error::Verify("invalid module DataLayout".to_string()));
    }
    verify_module_types(module)?;

    let mut global_names = HashSet::default();
    for (gid, global) in module.globals() {
        let gname = require_sym(module, global.name, &format!("global #{gid:?} name"))?;
        if !global_names.insert(global.name) {
            return Err(Error::Verify(format!("duplicate global name `{gname}`")));
        }
        let gty = require_ty(module, global.ty, "global")?;
        if !gty.is_value_type() {
            return Err(Error::Verify(format!(
                "global `{gname}` cannot have void or function type"
            )));
        }
        if let Some(align) = global.align
            && !align.is_power_of_two()
        {
            return Err(Error::Verify(format!(
                "global `{gname}` alignment {align} must be a power of two"
            )));
        }
        if let Some(init) = &global.init {
            verify_const(module, init, global.ty)?;
        }
    }

    let mut func_names = HashSet::default();
    for (fid, func) in module.funcs() {
        let fname = require_sym(module, func.name, &format!("function #{fid:?} name"))?;
        if !func_names.insert(func.name) {
            return Err(Error::Verify(format!("duplicate function name `{fname}`")));
        }
        if global_names.contains(&func.name) {
            return Err(Error::Verify(format!(
                "symbol `{fname}` declared as both global and function"
            )));
        }
        verify_function_checked(module, fid, func)?;
    }
    verify_debug_info(module)?;
    Ok(())
}

fn verify_module_types(module: &MirModule) -> Result<()> {
    let mut type_count = 0_usize;
    for (tid, ty) in module.types() {
        verify_type(module, tid, ty)?;
        type_count += 1;
    }
    verify_type_acyclic(module, type_count)
}

/// Verifies a single [`MirFunction`] in the context of `module`.
///
/// Validates module types and acyclicity before checking `func` so direct standalone calls
/// cannot panic or recurse infinitely on malformed or cyclic types.
///
/// # Errors
///
/// Returns [`Error::Verify`] on any invalid block, instruction, terminator, type, or SSA use.
pub fn verify_function(module: &MirModule, fid: FuncId, func: &MirFunction) -> Result<()> {
    verify_module_types(module)?;
    verify_function_checked(module, fid, func)
}

#[expect(
    clippy::too_many_lines,
    reason = "function verification validates signature, slots, SSA defs, dominance, and terminators cohesively"
)]
fn verify_function_checked(module: &MirModule, fid: FuncId, func: &MirFunction) -> Result<()> {
    let fname = require_sym(module, func.name, &format!("function #{fid:?} name"))?;
    let sig_ty = require_ty(module, func.sig, "function signature")?;
    let MirType::Func {
        params: sig_params,
        ret: sig_ret,
        variadic: sig_variadic,
    } = sig_ty
    else {
        return Err(Error::Verify(format!(
            "function `{fname}` signature must be MirType::Func"
        )));
    };
    let sig_params = sig_params.clone();
    let sig_ret = *sig_ret;
    let sig_variadic = *sig_variadic;

    for (sid, slot) in &func.slots {
        if let Some(sname) = slot.name {
            let _ = require_sym(module, sname, &format!("stack slot #{sid:?} name"))?;
        }
        let sty = require_ty(module, slot.ty, "stack slot")?;
        if !sty.is_value_type() {
            return Err(Error::Verify(format!(
                "stack slot #{sid:?} in `{fname}` must have a value type"
            )));
        }
        if let Some(align) = slot.align
            && !align.is_power_of_two()
        {
            return Err(Error::Verify(format!(
                "stack slot #{sid:?} in `{fname}` alignment {align} must be a power of two"
            )));
        }
    }

    let Some(entry) = func.entry else {
        if !func.blocks.is_empty()
            || !func.slots.is_empty()
            || !func.values.is_empty()
            || !func.insts.is_empty()
        {
            return Err(Error::Verify(format!(
                "declaration `{fname}` has no entry block but owns body state"
            )));
        }
        return Ok(());
    };
    let Some(entry_bb) = func.blocks.get(entry) else {
        return Err(Error::Verify(format!(
            "function `{fname}` entry block is out of bounds"
        )));
    };
    if entry_bb.params.len() != sig_params.len() {
        return Err(Error::Verify(format!(
            "function `{fname}` entry block param count ({}) differs from signature ({})",
            entry_bb.params.len(),
            sig_params.len()
        )));
    }
    for (idx, (&pval, &expected_ty)) in entry_bb.params.iter().zip(sig_params.iter()).enumerate() {
        let actual_ty = require_val(func, pval, fname)?.ty;
        if actual_ty != expected_ty {
            return Err(Error::Verify(format!(
                "function `{fname}` entry param {idx} type mismatch"
            )));
        }
    }

    // Verify every value arena entry (including unreferenced dead entries left by append-only
    // optimization passes) references a valid first-class value type.
    for (vid, vdata) in &func.values {
        if !require_ty(module, vdata.ty, &format!("value {vid:?} in `{fname}`"))?.is_value_type() {
            return Err(Error::Verify(format!(
                "value {vid:?} in `{fname}` cannot have void/function type"
            )));
        }
    }

    // Track single definition and defining location (block, position) for every SSA value.
    // Position 0 represents a block parameter; instruction index `i` gets position `i + 1`.
    let mut def_loc: Vec<Option<(BlockId, usize)>> = vec![None; func.values.len()];
    let mut seen_insts: Vec<bool> = vec![false; func.insts.len()];
    let mut block_terms: Vec<(BlockId, &Terminator)> = Vec::with_capacity(func.blocks.len());
    for (bid, bb) in &func.blocks {
        if let Some(bname) = bb.name {
            let _ = require_sym(module, bname, &format!("block {bid:?} name"))?;
        }
        for (pidx, &pval) in bb.params.iter().enumerate() {
            let vdata = require_val(func, pval, fname)?;
            if !require_ty(module, vdata.ty, "block param")?.is_value_type() {
                return Err(Error::Verify(format!(
                    "block param in `{fname}` cannot have void/function type"
                )));
            }
            if vdata.def
                != (ValueDef::BlockParam {
                    block: bid,
                    index: pidx,
                })
            {
                return Err(Error::Verify(format!(
                    "block param ValueDef mismatch in `{fname}`"
                )));
            }
            *def_loc.index_mut(pval.index()) = Some((bid, 0));
        }
        for (iidx, &iid) in bb.insts.iter().enumerate() {
            let inst = func.insts.get(iid).ok_or_else(|| {
                Error::Verify(format!("instruction {iid:?} out of bounds in `{fname}`"))
            })?;
            let seen = seen_insts.index_mut(iid.index());
            if *seen {
                return Err(Error::Verify(format!(
                    "instruction {iid:?} appears multiple times in `{fname}`"
                )));
            }
            *seen = true;
            if let Some(res) = inst.result {
                let vdata = require_val(func, res, fname)?;
                if !require_ty(module, vdata.ty, "instruction result")?.is_value_type() {
                    return Err(Error::Verify(format!(
                        "instruction result in `{fname}` cannot have void/function type"
                    )));
                }
                if vdata.def != ValueDef::Inst(iid) {
                    return Err(Error::Verify(format!(
                        "instruction result ValueDef mismatch in `{fname}`"
                    )));
                }
                *def_loc.index_mut(res.index()) = Some((bid, iidx + 1));
            }
        }
        let Some(term) = &bb.terminator else {
            return Err(Error::Verify(format!(
                "block {bid:?} in `{fname}` is missing a terminator"
            )));
        };
        let mut bad_succ = None;
        term.for_each_target(|t| {
            if bad_succ.is_none() && func.blocks.get(t.block).is_none() {
                bad_succ = Some(t.block);
            }
        });
        if let Some(succ) = bad_succ {
            return Err(Error::Verify(format!(
                "terminator target {succ:?} out of bounds in `{fname}`"
            )));
        }
        block_terms.push((bid, term));
    }

    let cfg = CfgAnalysis::compute(func);
    let mut uses = Vec::new();
    for (bid, term) in block_terms {
        let bb = func.block(bid);
        let reachable = cfg.is_reachable(bid);
        for (iidx, &iid) in bb.insts.iter().enumerate() {
            let inst = func.inst(iid);
            uses.clear();
            inst.kind.for_each_use(|val| uses.push(val));
            for &val in &uses {
                verify_use(func, &cfg, &def_loc, bid, iidx + 1, reachable, val, fname)?;
            }
            verify_inst(module, func, sig_variadic, inst.result, &inst.kind, fname)?;
        }
        let term_pos = bb.insts.len() + 1;
        uses.clear();
        term.for_each_use(|val| uses.push(val));
        for &val in &uses {
            verify_use(func, &cfg, &def_loc, bid, term_pos, reachable, val, fname)?;
        }
        verify_terminator(module, func, sig_ret, term, fname)?;
    }
    if cfg.rpo.len() < func.blocks.len() {
        verify_unreachable_acyclic(func, &cfg, &def_loc, fname)?;
    }
    Ok(())
}

fn require_sym<'a>(module: &'a MirModule, sym: Symbol, what: &str) -> Result<&'a str> {
    module
        .resolve(sym)
        .map_err(|_| Error::Verify(format!("{what} has invalid symbol")))
}

fn verify_type_acyclic(module: &MirModule, type_count: usize) -> Result<()> {
    let mut color = vec![0_u8; type_count];
    let mut stack: Vec<(MirTypeId, usize)> = Vec::new();
    for (root, _) in module.types() {
        if *color.index(root.index()) != 0 {
            continue;
        }
        *color.index_mut(root.index()) = 1;
        stack.push((root, 0));
        while let Some((tid, idx)) = stack.last_mut() {
            let next_child = match module.ty(*tid) {
                MirType::Array { elem, .. } if *idx == 0 => {
                    *idx = 1;
                    Some(*elem)
                }
                MirType::Struct { fields, .. } | MirType::Union { fields, .. }
                    if *idx < fields.len() =>
                {
                    let c = fields.index(*idx).ty;
                    *idx += 1;
                    Some(c)
                }
                _ => None,
            };
            if let Some(child) = next_child {
                match *color.index(child.index()) {
                    1 => {
                        return Err(Error::Verify(format!(
                            "cyclic composite type involving {child:?}"
                        )));
                    }
                    0 => {
                        *color.index_mut(child.index()) = 1;
                        stack.push((child, 0));
                    }
                    _ => {}
                }
            } else {
                let done = *tid;
                let _ = stack.pop();
                *color.index_mut(done.index()) = 2;
            }
        }
    }
    Ok(())
}

fn verify_unreachable_acyclic(
    func: &MirFunction,
    cfg: &CfgAnalysis,
    def_loc: &[Option<(BlockId, usize)>],
    fname: &str,
) -> Result<()> {
    let mut inst_loc: Vec<Option<(BlockId, usize)>> = vec![None; func.insts.len()];
    let mut unreachable_insts: Vec<InstId> = Vec::new();
    for (bid, bb) in &func.blocks {
        if cfg.is_reachable(bid) {
            continue;
        }
        for (pos, &iid) in bb.insts.iter().enumerate() {
            *inst_loc.index_mut(iid.index()) = Some((bid, pos));
            unreachable_insts.push(iid);
        }
    }
    if unreachable_insts.is_empty() {
        return Ok(());
    }

    let collect_deps = |iid: InstId| -> Vec<InstId> {
        let mut deps = Vec::new();
        if let Some((bid, pos)) = *inst_loc.index(iid.index())
            && pos > 0
        {
            deps.push(*func.block(bid).insts.index(pos - 1));
        }
        func.inst(iid).kind.for_each_use(|u| {
            if let ValueDef::Inst(dep_iid) = func.value(u).def
                && let Some((dep_bb, _)) = *def_loc.index(u.index())
                && !cfg.is_reachable(dep_bb)
            {
                deps.push(dep_iid);
            }
        });
        deps
    };

    let mut color = vec![0_u8; func.insts.len()];
    let mut stack: Vec<(InstId, Vec<InstId>, usize)> = Vec::new();
    for root in unreachable_insts {
        if *color.index(root.index()) != 0 {
            continue;
        }
        *color.index_mut(root.index()) = 1;
        stack.push((root, collect_deps(root), 0));
        while let Some((cur, deps, idx)) = stack.last_mut() {
            if *idx < deps.len() {
                let dep = *deps.index(*idx);
                *idx += 1;
                match *color.index(dep.index()) {
                    1 => {
                        return Err(Error::Verify(format!(
                            "cyclic SSA instruction dependency in unreachable block of `{fname}`"
                        )));
                    }
                    0 => {
                        *color.index_mut(dep.index()) = 1;
                        stack.push((dep, collect_deps(dep), 0));
                    }
                    _ => {}
                }
            } else {
                let done = *cur;
                let _ = stack.pop();
                *color.index_mut(done.index()) = 2;
            }
        }
    }
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "verifies debug scopes, variables, bindings, and cached per-function value definitions"
)]
fn verify_debug_info(module: &MirModule) -> Result<()> {
    let dbg = module.debug();
    // O(S) 3-color cycle and bounds check over debug scope parent chains:
    // 0/absent = unvisited, 1 = on current path, 2 = verified acyclic.
    let mut scope_state: HashMap<ScopeId, u8> = HashMap::default();
    let mut chain: Vec<ScopeId> = Vec::new();
    for (sid, _) in dbg.scopes() {
        if scope_state.get(&sid).copied() == Some(2) {
            continue;
        }
        chain.clear();
        let mut cur = Some(sid);
        while let Some(cid) = cur {
            match scope_state.get(&cid).copied() {
                Some(2) => break,
                Some(1) => {
                    return Err(Error::Verify(format!(
                        "cyclic debug scope chain involving {sid:?}"
                    )));
                }
                _ => {
                    let scope = dbg.scope(cid).ok_or_else(|| {
                        Error::Verify(format!(
                            "debug scope {sid:?} references out-of-bounds parent {cid:?}"
                        ))
                    })?;
                    scope_state.insert(cid, 1);
                    chain.push(cid);
                    cur = scope.parent;
                }
            }
        }
        for &visited in &chain {
            scope_state.insert(visited, 2);
        }
    }
    for (vid, var) in dbg.vars() {
        let _ = require_sym(module, var.name, &format!("debug var {vid:?} name"))?;
        if module.get_func(var.func).is_none() {
            return Err(Error::Verify(format!(
                "debug var {vid:?} references out-of-bounds function {:?}",
                var.func
            )));
        }
        if let Some(sid) = var.scope
            && dbg.scope(sid).is_none()
        {
            return Err(Error::Verify(format!(
                "debug var {vid:?} references out-of-bounds scope {sid:?}"
            )));
        }
        if let Some(hint) = &var.type_hint {
            verify_type_hint(module, hint)?;
        }
    }
    // Lazily cache each referenced function's defined SSA values once so verifying `V` value
    // bindings is O(I + V) rather than O(V * I).
    let mut defined_values_by_func: HashMap<FuncId, HashSet<ValueId>> = HashMap::default();
    for binding in dbg.bindings() {
        let var = dbg.var(binding.var).ok_or_else(|| {
            Error::Verify(format!(
                "debug binding references out-of-bounds var {:?}",
                binding.var
            ))
        })?;
        let func = module.func(var.func);
        match binding.location {
            DebugLocation::Slot(sid) => {
                if func.slots.get(sid).is_none() {
                    return Err(Error::Verify(format!(
                        "debug binding references out-of-bounds slot {sid:?}"
                    )));
                }
            }
            DebugLocation::Value(vid) => {
                let defined = defined_values_by_func
                    .entry(var.func)
                    .or_insert_with(|| collect_func_defined_values(func));
                if func.values.get(vid).is_none() || !defined.contains(&vid) {
                    return Err(Error::Verify(format!(
                        "debug binding references out-of-bounds or undefined value {vid:?}"
                    )));
                }
            }
        }
    }
    for (fid, hints) in dbg.all_func_param_hints() {
        let func = module.get_func(fid).ok_or_else(|| {
            Error::Verify(format!(
                "func_param_hints references out-of-bounds function {fid:?}"
            ))
        })?;
        let expected_len = module.func_sig_params(func.sig).len();
        if hints.len() != expected_len {
            return Err(Error::Verify(format!(
                "func_param_hints count ({}) does not match signature ({expected_len})",
                hints.len()
            )));
        }
        for hint in hints.iter().flatten() {
            verify_type_hint(module, hint)?;
        }
    }
    for (fid, hint) in dbg.all_func_ret_hints() {
        if module.get_func(fid).is_none() {
            return Err(Error::Verify(format!(
                "func_ret_hint references out-of-bounds function {fid:?}"
            )));
        }
        verify_type_hint(module, hint)?;
    }
    for (gid, hint) in dbg.all_global_hints() {
        if module.get_global(gid).is_none() {
            return Err(Error::Verify(format!(
                "global_hint references out-of-bounds global {gid:?}"
            )));
        }
        verify_type_hint(module, hint)?;
    }
    Ok(())
}

fn collect_func_defined_values(func: &MirFunction) -> HashSet<ValueId> {
    let mut defined = HashSet::default();
    for (_, bb) in &func.blocks {
        defined.extend(bb.params.iter().copied());
        for &iid in &bb.insts {
            if let Some(res) = func.inst(iid).result {
                defined.insert(res);
            }
        }
    }
    defined
}

fn verify_type_hint(module: &MirModule, hint: &SourceTypeHint) -> Result<()> {
    let mut stack = vec![hint];
    while let Some(cur) = stack.pop() {
        match cur {
            SourceTypeHint::Void | SourceTypeHint::Bool => {}
            SourceTypeHint::SignedInt(w) | SourceTypeHint::UnsignedInt(w) => {
                if IntBits::new(*w).is_none() {
                    return Err(Error::Verify(format!(
                        "source type hint integer width {w} out of range (expected 1..=128)"
                    )));
                }
            }
            SourceTypeHint::Float(bits) => {
                if !matches!(*bits, 32 | 64 | 128) {
                    return Err(Error::Verify(format!(
                        "source type hint float width {bits} unsupported (expected 32, 64, or 128)"
                    )));
                }
            }
            SourceTypeHint::Pointer(inner) => stack.push(inner),
            SourceTypeHint::Array { element, .. } => stack.push(element),
            SourceTypeHint::Struct(name)
            | SourceTypeHint::Union(name)
            | SourceTypeHint::Enum(name) => {
                if let Some(sym) = name {
                    let _ = require_sym(module, *sym, "source type hint tag")?;
                }
            }
            SourceTypeHint::Func { params, ret, .. } => {
                stack.push(ret);
                for p in params {
                    stack.push(p);
                }
            }
        }
    }
    Ok(())
}

fn require_ty<'a>(module: &'a MirModule, id: MirTypeId, what: &str) -> Result<&'a MirType> {
    module
        .get_ty(id)
        .ok_or_else(|| Error::Verify(format!("{what} references out-of-bounds type {id:?}")))
}

fn require_val<'a>(
    func: &'a MirFunction,
    id: ValueId,
    fname: &str,
) -> Result<&'a crate::model::ValueData> {
    func.values
        .get(id)
        .ok_or_else(|| Error::Verify(format!("value {id:?} out of bounds in `{fname}`")))
}

fn verify_type(module: &MirModule, _tid: MirTypeId, ty: &MirType) -> Result<()> {
    match ty {
        MirType::Void | MirType::Ptr | MirType::Int(_) | MirType::Float(_) => Ok(()),
        MirType::Vector { elem, lanes } => {
            if *lanes < 2 {
                return Err(Error::Verify(
                    "vector type must have at least 2 lanes".to_string(),
                ));
            }
            let elem_ty = require_ty(module, *elem, "vector element")?;
            if !elem_ty.is_scalar() {
                return Err(Error::Verify(
                    "vector element must be a scalar type".to_string(),
                ));
            }
            Ok(())
        }
        MirType::Array { elem, .. } => {
            let elem_ty = require_ty(module, *elem, "array element")?;
            if !elem_ty.is_value_type() {
                return Err(Error::Verify(
                    "array element must be a value type".to_string(),
                ));
            }
            Ok(())
        }
        MirType::Struct { name, fields, .. } | MirType::Union { name, fields } => {
            if let Some(sym) = name {
                let _ = require_sym(module, *sym, "record name")?;
            }
            for field in fields {
                if let Some(sym) = field.name {
                    let _ = require_sym(module, sym, "record field name")?;
                }
                let fty = require_ty(module, field.ty, "record field")?;
                if !fty.is_value_type() {
                    return Err(Error::Verify(
                        "record field must be a value type".to_string(),
                    ));
                }
                if let Some(bw) = field.bit_width {
                    let MirType::Int(bits) = fty else {
                        return Err(Error::Verify(
                            "bit-field must have integer type".to_string(),
                        ));
                    };
                    if bw > u32::from(bits.bits()) {
                        return Err(Error::Verify(
                            "bit-field width exceeds underlying integer width".to_string(),
                        ));
                    }
                    if bw == 0 && field.name.is_some() {
                        return Err(Error::Verify(
                            "zero-width bit-field must be unnamed".to_string(),
                        ));
                    }
                }
            }
            Ok(())
        }
        MirType::Func { params, ret, .. } => {
            for &p in params {
                let pty = require_ty(module, p, "function param")?;
                if !pty.is_value_type() {
                    return Err(Error::Verify(
                        "function parameter must be a value type".to_string(),
                    ));
                }
            }
            let rty = require_ty(module, *ret, "function return")?;
            if matches!(rty, MirType::Func { .. }) {
                return Err(Error::Verify(
                    "function return type cannot be a raw function type".to_string(),
                ));
            }
            Ok(())
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "verifies all ConstValue variants against expected MIR types in one dispatch"
)]
pub(crate) fn verify_const(
    module: &MirModule,
    val: &ConstValue,
    expected_ty: MirTypeId,
) -> Result<()> {
    let mut stack: Vec<(&ConstValue, MirTypeId, bool)> = vec![(val, expected_ty, false)];
    while let Some((cur_val, cur_expected_ty, from_union_agg)) = stack.pop() {
        let check = (|| -> Result<()> {
            let expected = require_ty(module, cur_expected_ty, "constant")?;
            match cur_val {
                ConstValue::Int { bits, value } => {
                    if *expected != MirType::Int(*bits) {
                        return Err(Error::Verify("integer constant width mismatch".to_string()));
                    }
                    if *value != bits.trunc(*value) {
                        return Err(Error::Verify(
                            "integer constant has non-zero bits above width".to_string(),
                        ));
                    }
                }
                ConstValue::Float32(_) => {
                    if *expected != MirType::Float(FloatKind::F32) {
                        return Err(Error::Verify("f32 constant type mismatch".to_string()));
                    }
                }
                ConstValue::Float64(_) => {
                    if *expected != MirType::Float(FloatKind::F64) {
                        return Err(Error::Verify("f64 constant type mismatch".to_string()));
                    }
                }
                ConstValue::Float128(_) => {
                    if *expected != MirType::Float(FloatKind::F128) {
                        return Err(Error::Verify("f128 constant type mismatch".to_string()));
                    }
                }
                ConstValue::NullPtr => {
                    if *expected != MirType::Ptr {
                        return Err(Error::Verify("null constant requires ptr type".to_string()));
                    }
                }
                ConstValue::FuncAddr(fid) => {
                    if *expected != MirType::Ptr || module.get_func(*fid).is_none() {
                        return Err(Error::Verify(
                            "func_addr constant requires ptr type and valid FuncId".to_string(),
                        ));
                    }
                }
                ConstValue::GlobalAddr { global, .. } => {
                    if *expected != MirType::Ptr || module.get_global(*global).is_none() {
                        return Err(Error::Verify(
                            "global_addr constant requires ptr type and valid GlobalId".to_string(),
                        ));
                    }
                }
                ConstValue::Zero(ty) | ConstValue::Undef(ty) => {
                    if *ty != cur_expected_ty {
                        return Err(Error::Verify(
                            "zero/undef constant type mismatch".to_string(),
                        ));
                    }
                }
                ConstValue::Aggregate { ty, elements } => {
                    if *ty != cur_expected_ty {
                        return Err(Error::Verify(
                            "aggregate constant type mismatch".to_string(),
                        ));
                    }
                    match expected {
                        MirType::Array { elem, len } => {
                            if u64::try_from(elements.len()).ok() != Some(*len) {
                                return Err(Error::Verify(
                                    "array constant length mismatch".to_string(),
                                ));
                            }
                            for item in elements.iter().rev() {
                                stack.push((item, *elem, from_union_agg));
                            }
                        }
                        MirType::Vector { elem, lanes } => {
                            if elements.len() != usize::from(*lanes) {
                                return Err(Error::Verify(
                                    "vector constant lane count mismatch".to_string(),
                                ));
                            }
                            for item in elements.iter().rev() {
                                stack.push((item, *elem, from_union_agg));
                            }
                        }
                        MirType::Struct { fields, .. } => {
                            if elements.len() != fields.len() {
                                return Err(Error::Verify(
                                    "struct constant field count mismatch".to_string(),
                                ));
                            }
                            for (item, field) in elements.iter().zip(fields.iter()).rev() {
                                stack.push((item, field.ty, from_union_agg));
                            }
                        }
                        MirType::Union { fields, .. } => {
                            if elements.len() != 1 || fields.is_empty() {
                                return Err(Error::Verify(
                                    "union constant must provide exactly one field value"
                                        .to_string(),
                                ));
                            }
                            let first = fields.index(0);
                            if first.bit_width == Some(0) {
                                return Err(Error::Verify(
                                    "union constant cannot initialize zero-width bit-field"
                                        .to_string(),
                                ));
                            }
                            let elem = elements.index(0);
                            stack.push((elem, first.ty, true));
                        }
                        _ => {
                            return Err(Error::Verify(
                                "aggregate constant requires array, vector, struct, or union type"
                                    .to_string(),
                            ));
                        }
                    }
                }
                ConstValue::Union { ty, field, value } => {
                    if *ty != cur_expected_ty {
                        return Err(Error::Verify("union constant type mismatch".to_string()));
                    }
                    let MirType::Union { fields, .. } = expected else {
                        return Err(Error::Verify(
                            "union constant requires union type".to_string(),
                        ));
                    };
                    let Some(fspec) = fields.get(*field) else {
                        return Err(Error::Verify(
                            "union constant field index out of bounds".to_string(),
                        ));
                    };
                    if fspec.bit_width == Some(0) {
                        return Err(Error::Verify(
                            "union constant cannot initialize zero-width bit-field".to_string(),
                        ));
                    }
                    stack.push((value, fspec.ty, from_union_agg));
                }
                ConstValue::Bytes(bytes) => {
                    let MirType::Array { elem, len } = expected else {
                        return Err(Error::Verify(
                            "bytes constant requires [i8; N] array type".to_string(),
                        ));
                    };
                    if *module.ty(*elem) != MirType::Int(IntBits::I8)
                        || u64::try_from(bytes.len()).ok() != Some(*len)
                    {
                        return Err(Error::Verify(
                            "bytes constant length or element type mismatch".to_string(),
                        ));
                    }
                }
            }
            Ok(())
        })();
        if let Err(err) = check {
            if from_union_agg {
                return Err(Error::Verify(
                    "union aggregate constant value must match field 0 (use ConstValue::Union for other fields)".to_string(),
                ));
            }
            return Err(err);
        }
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "SSA dominance check needs function, CFG, definition map, use site, and value"
)]
fn verify_use(
    func: &MirFunction,
    cfg: &CfgAnalysis,
    def_loc: &[Option<(BlockId, usize)>],
    use_block: BlockId,
    use_pos: usize,
    reachable: bool,
    val: ValueId,
    fname: &str,
) -> Result<()> {
    let _ = require_val(func, val, fname)?;
    let Some((def_block, def_pos)) = *def_loc.index(val.index()) else {
        return Err(Error::Verify(format!(
            "SSA value {val:?} used in `{fname}` has no definition in any block"
        )));
    };
    if def_block == use_block {
        if def_pos >= use_pos {
            return Err(Error::Verify(format!(
                "SSA dominance violation in `{fname}`: {val:?} used before definition in {use_block:?}"
            )));
        }
        return Ok(());
    }
    if reachable && !cfg.strictly_dominates(def_block, use_block) {
        return Err(Error::Verify(format!(
            "SSA dominance violation in `{fname}`: {val:?} defined in {def_block:?} does not dominate use in {use_block:?}"
        )));
    }
    Ok(())
}

fn require_result(
    result: Option<ValueId>,
    func: &MirFunction,
    op: &str,
    fname: &str,
) -> Result<MirTypeId> {
    let val = result
        .ok_or_else(|| Error::Verify(format!("`{op}` in `{fname}` must produce an SSA value")))?;
    Ok(func.value_ty(val))
}

fn require_void(result: Option<ValueId>, op: &str, fname: &str) -> Result<()> {
    if result.is_some() {
        return Err(Error::Verify(format!(
            "`{op}` in `{fname}` must not produce a result value"
        )));
    }
    Ok(())
}

fn lane_scalar(module: &MirModule, ty: MirTypeId) -> (&MirType, Option<u16>) {
    match module.ty(ty) {
        MirType::Vector { elem, lanes } => (module.ty(*elem), Some(*lanes)),
        other => (other, None),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "central instruction verification dispatch covers every MIR instruction variant"
)]
fn verify_inst(
    module: &MirModule,
    func: &MirFunction,
    sig_variadic: bool,
    result: Option<ValueId>,
    kind: &InstKind,
    fname: &str,
) -> Result<()> {
    match kind {
        InstKind::Const(c) => {
            let rty = require_result(result, func, "const", fname)?;
            verify_const(module, c, rty)
        }
        InstKind::Copy(src) => {
            let rty = require_result(result, func, "copy", fname)?;
            if func.value_ty(*src) != rty {
                return Err(Error::Verify(format!("copy type mismatch in `{fname}`")));
            }
            Ok(())
        }
        InstKind::Binary { op, lhs, rhs } => {
            let rty = require_result(result, func, op.name(), fname)?;
            let lty = func.value_ty(*lhs);
            if lty != func.value_ty(*rhs) || lty != rty {
                return Err(Error::Verify(format!(
                    "binary `{}` operand/result type mismatch in `{fname}`",
                    op.name()
                )));
            }
            let (scalar, _) = lane_scalar(module, lty);
            let ok = if op.is_float() {
                matches!(scalar, MirType::Float(_))
            } else {
                matches!(scalar, MirType::Int(_))
            };
            if !ok {
                return Err(Error::Verify(format!(
                    "binary `{}` invalid operand type in `{fname}`",
                    op.name()
                )));
            }
            Ok(())
        }
        InstKind::Unary { op, operand } => {
            let rty = require_result(result, func, op.name(), fname)?;
            let oty = func.value_ty(*operand);
            if oty != rty {
                return Err(Error::Verify(format!(
                    "unary `{}` result type mismatch in `{fname}`",
                    op.name()
                )));
            }
            let (scalar, _) = lane_scalar(module, oty);
            let ok = if op.is_float() {
                matches!(scalar, MirType::Float(_))
            } else {
                matches!(scalar, MirType::Int(_))
            };
            if !ok {
                return Err(Error::Verify(format!(
                    "unary `{}` invalid operand type in `{fname}`",
                    op.name()
                )));
            }
            Ok(())
        }
        InstKind::Cmp { op, lhs, rhs } => {
            let rty = require_result(result, func, op.name(), fname)?;
            let lty = func.value_ty(*lhs);
            if lty != func.value_ty(*rhs) {
                return Err(Error::Verify(format!(
                    "cmp `{}` operand type mismatch in `{fname}`",
                    op.name()
                )));
            }
            let (scalar, lanes) = lane_scalar(module, lty);
            let valid_operand = if op.is_float() {
                matches!(scalar, MirType::Float(_))
            } else if matches!(scalar, MirType::Ptr) {
                op.supports_ptr()
            } else {
                matches!(scalar, MirType::Int(_))
            };
            if !valid_operand {
                return Err(Error::Verify(format!(
                    "cmp `{}` invalid operand type in `{fname}`",
                    op.name()
                )));
            }
            let (res_scalar, res_lanes) = lane_scalar(module, rty);
            if *res_scalar != MirType::Int(IntBits::I1) || res_lanes != lanes {
                return Err(Error::Verify(format!(
                    "cmp `{}` must return i1 (or matching i1 vector) in `{fname}`",
                    op.name()
                )));
            }
            Ok(())
        }
        InstKind::Select {
            cond,
            then_val,
            else_val,
        } => {
            let rty = require_result(result, func, "select", fname)?;
            let tty = func.value_ty(*then_val);
            if tty != func.value_ty(*else_val) || tty != rty {
                return Err(Error::Verify(format!(
                    "select branch type mismatch in `{fname}`"
                )));
            }
            let (cscalar, clanes) = lane_scalar(module, func.value_ty(*cond));
            let (_, vlanes) = lane_scalar(module, tty);
            let valid_cond =
                *cscalar == MirType::Int(IntBits::I1) && (clanes.is_none() || clanes == vlanes);
            if !valid_cond {
                return Err(Error::Verify(format!(
                    "select condition must be i1 or matching i1 vector in `{fname}`"
                )));
            }
            Ok(())
        }
        InstKind::Cast { op, val, to } => {
            let rty = require_result(result, func, op.name(), fname)?;
            if rty != *to {
                return Err(Error::Verify(format!(
                    "cast result type mismatch in `{fname}`"
                )));
            }
            verify_cast(module, *op, func.value_ty(*val), *to, fname)
        }
        InstKind::SizeOf { ty, result_ty } | InstKind::AlignOf { ty, result_ty } => {
            let rty = require_result(result, func, "sizeof/alignof", fname)?;
            let target_ty = require_ty(module, *ty, "sizeof/alignof target")?;
            if !target_ty.is_value_type() {
                return Err(Error::Verify(format!(
                    "sizeof/alignof target must be a value type in `{fname}`"
                )));
            }
            if rty != *result_ty || !matches!(module.ty(rty), MirType::Int(_)) {
                return Err(Error::Verify(format!(
                    "sizeof/alignof must return an integer type matching result_ty in `{fname}`"
                )));
            }
            Ok(())
        }
        InstKind::StackAddr(slot) => {
            let rty = require_result(result, func, "stack_addr", fname)?;
            if *module.ty(rty) != MirType::Ptr || func.slots.get(*slot).is_none() {
                return Err(Error::Verify(format!(
                    "stack_addr requires ptr result and valid StackSlotId in `{fname}`"
                )));
            }
            Ok(())
        }
        InstKind::GlobalAddr(gid) => {
            let rty = require_result(result, func, "global_addr", fname)?;
            if *module.ty(rty) != MirType::Ptr || module.get_global(*gid).is_none() {
                return Err(Error::Verify(format!(
                    "global_addr requires ptr result and valid GlobalId in `{fname}`"
                )));
            }
            Ok(())
        }
        InstKind::FuncAddr(fid) => {
            let rty = require_result(result, func, "func_addr", fname)?;
            if *module.ty(rty) != MirType::Ptr || module.get_func(*fid).is_none() {
                return Err(Error::Verify(format!(
                    "func_addr requires ptr result and valid FuncId in `{fname}`"
                )));
            }
            Ok(())
        }
        InstKind::Alloca { ty, count, align } => {
            let rty = require_result(result, func, "alloca", fname)?;
            if *module.ty(rty) != MirType::Ptr
                || !require_ty(module, *ty, "alloca")?.is_value_type()
                || !matches!(module.ty(func.value_ty(*count)), MirType::Int(_))
                || align.is_some_and(|a| !a.is_power_of_two())
            {
                return Err(Error::Verify(format!("invalid alloca in `{fname}`")));
            }
            Ok(())
        }
        InstKind::StackSave => {
            let rty = require_result(result, func, "stack_save", fname)?;
            if *module.ty(rty) != MirType::Ptr {
                return Err(Error::Verify(format!(
                    "stack_save must return ptr in `{fname}`"
                )));
            }
            Ok(())
        }
        InstKind::StackRestore(ptr) => {
            require_void(result, "stack_restore", fname)?;
            if *module.ty(func.value_ty(*ptr)) != MirType::Ptr {
                return Err(Error::Verify(format!(
                    "stack_restore operand must be ptr in `{fname}`"
                )));
            }
            Ok(())
        }
        InstKind::FieldAddr {
            base,
            record_ty,
            field,
        } => {
            let rty = require_result(result, func, "field_addr", fname)?;
            if *module.ty(rty) != MirType::Ptr || *module.ty(func.value_ty(*base)) != MirType::Ptr {
                return Err(Error::Verify(format!(
                    "field_addr requires ptr base and ptr result in `{fname}`"
                )));
            }
            let rec = require_ty(module, *record_ty, "field_addr record")?;
            let len = match rec {
                MirType::Struct { fields, .. } | MirType::Union { fields, .. } => fields.len(),
                _ => {
                    return Err(Error::Verify(format!(
                        "field_addr record_ty must be struct or union in `{fname}`"
                    )));
                }
            };
            if *field >= len {
                return Err(Error::Verify(format!(
                    "field_addr index {field} out of bounds in `{fname}`"
                )));
            }
            Ok(())
        }
        InstKind::ElemAddr {
            base,
            elem_ty,
            index,
        } => {
            let rty = require_result(result, func, "elem_addr", fname)?;
            if *module.ty(rty) != MirType::Ptr
                || *module.ty(func.value_ty(*base)) != MirType::Ptr
                || !require_ty(module, *elem_ty, "elem_addr")?.is_value_type()
                || !matches!(module.ty(func.value_ty(*index)), MirType::Int(_))
            {
                return Err(Error::Verify(format!("invalid elem_addr in `{fname}`")));
            }
            Ok(())
        }
        InstKind::Load { ptr, ty, flags } => {
            let rty = require_result(result, func, "load", fname)?;
            if rty != *ty
                || *module.ty(func.value_ty(*ptr)) != MirType::Ptr
                || flags.align.is_some_and(|a| !a.is_power_of_two())
            {
                return Err(Error::Verify(format!("invalid load in `{fname}`")));
            }
            Ok(())
        }
        InstKind::Store { ptr, flags, .. } => {
            require_void(result, "store", fname)?;
            if *module.ty(func.value_ty(*ptr)) != MirType::Ptr
                || flags.align.is_some_and(|a| !a.is_power_of_two())
            {
                return Err(Error::Verify(format!("invalid store in `{fname}`")));
            }
            Ok(())
        }
        InstKind::AtomicLoad { ptr, ty, ordering } => {
            let rty = require_result(result, func, "atomic_load", fname)?;
            if rty != *ty
                || *module.ty(func.value_ty(*ptr)) != MirType::Ptr
                || !module.ty(*ty).is_scalar()
                || matches!(ordering, AtomicOrdering::Release | AtomicOrdering::AcqRel)
            {
                return Err(Error::Verify(format!("invalid atomic_load in `{fname}`")));
            }
            Ok(())
        }
        InstKind::AtomicStore { ptr, val, ordering } => {
            require_void(result, "atomic_store", fname)?;
            if *module.ty(func.value_ty(*ptr)) != MirType::Ptr
                || !module.ty(func.value_ty(*val)).is_scalar()
                || matches!(ordering, AtomicOrdering::Acquire | AtomicOrdering::AcqRel)
            {
                return Err(Error::Verify(format!("invalid atomic_store in `{fname}`")));
            }
            Ok(())
        }
        InstKind::AtomicRmw { op, ptr, val, .. } => {
            let rty = require_result(result, func, "atomic_rmw", fname)?;
            let vty = func.value_ty(*val);
            let valid_val = match module.ty(vty) {
                MirType::Int(_) => true,
                MirType::Ptr => matches!(op, AtomicRmwOp::Xchg),
                _ => false,
            };
            if rty != vty || *module.ty(func.value_ty(*ptr)) != MirType::Ptr || !valid_val {
                return Err(Error::Verify(format!("invalid atomic_rmw in `{fname}`")));
            }
            Ok(())
        }
        InstKind::AtomicCmpXchg {
            ptr,
            expected,
            desired,
            success,
            failure,
            ..
        } => {
            let rty = require_result(result, func, "atomic_cmpxchg", fname)?;
            let ety = func.value_ty(*expected);
            let valid_failure = match success {
                AtomicOrdering::Relaxed | AtomicOrdering::Release => {
                    matches!(failure, AtomicOrdering::Relaxed)
                }
                AtomicOrdering::Acquire | AtomicOrdering::AcqRel => {
                    matches!(failure, AtomicOrdering::Relaxed | AtomicOrdering::Acquire)
                }
                AtomicOrdering::SeqCst => matches!(
                    failure,
                    AtomicOrdering::Relaxed | AtomicOrdering::Acquire | AtomicOrdering::SeqCst
                ),
            };
            if *module.ty(func.value_ty(*ptr)) != MirType::Ptr
                || ety != func.value_ty(*desired)
                || !module.ty(ety).is_scalar()
                || !valid_failure
            {
                return Err(Error::Verify(format!(
                    "invalid atomic_cmpxchg in `{fname}`"
                )));
            }
            verify_pair_result(module, rty, ety, "atomic_cmpxchg", fname)
        }
        InstKind::Fence { .. } => require_void(result, "fence", fname),
        InstKind::ExtractValue { agg, index } => {
            let rty = require_result(result, func, "extract_value", fname)?;
            let expected = aggregate_elem_type(module, func.value_ty(*agg), *index, fname)?;
            if rty != expected {
                return Err(Error::Verify(format!(
                    "extract_value result type mismatch in `{fname}`"
                )));
            }
            Ok(())
        }
        InstKind::InsertValue { agg, val, index } => {
            let rty = require_result(result, func, "insert_value", fname)?;
            let aty = func.value_ty(*agg);
            let expected = aggregate_elem_type(module, aty, *index, fname)?;
            if rty != aty || func.value_ty(*val) != expected {
                return Err(Error::Verify(format!(
                    "insert_value operand/result type mismatch in `{fname}`"
                )));
            }
            Ok(())
        }
        InstKind::VecSplat { val, lanes } => {
            let rty = require_result(result, func, "vec_splat", fname)?;
            let vty = func.value_ty(*val);
            if *lanes < 2
                || *module.ty(rty)
                    != (MirType::Vector {
                        elem: vty,
                        lanes: *lanes,
                    })
            {
                return Err(Error::Verify(format!("invalid vec_splat in `{fname}`")));
            }
            Ok(())
        }
        InstKind::VecExtract { vec, lane } => {
            let rty = require_result(result, func, "vec_extract", fname)?;
            let MirType::Vector { elem, .. } = module.ty(func.value_ty(*vec)) else {
                return Err(Error::Verify(format!(
                    "vec_extract operand must be a vector in `{fname}`"
                )));
            };
            if rty != *elem || !matches!(module.ty(func.value_ty(*lane)), MirType::Int(_)) {
                return Err(Error::Verify(format!("invalid vec_extract in `{fname}`")));
            }
            Ok(())
        }
        InstKind::VecInsert { vec, val, lane } => {
            let rty = require_result(result, func, "vec_insert", fname)?;
            let vty = func.value_ty(*vec);
            let MirType::Vector { elem, .. } = module.ty(vty) else {
                return Err(Error::Verify(format!(
                    "vec_insert operand must be a vector in `{fname}`"
                )));
            };
            if rty != vty
                || func.value_ty(*val) != *elem
                || !matches!(module.ty(func.value_ty(*lane)), MirType::Int(_))
            {
                return Err(Error::Verify(format!("invalid vec_insert in `{fname}`")));
            }
            Ok(())
        }
        InstKind::VecShuffle { lhs, rhs, mask } => {
            let rty = require_result(result, func, "vec_shuffle", fname)?;
            let lty = func.value_ty(*lhs);
            if lty != func.value_ty(*rhs) {
                return Err(Error::Verify(format!(
                    "vec_shuffle operands must match in `{fname}`"
                )));
            }
            let MirType::Vector { elem, lanes } = *module.ty(lty) else {
                return Err(Error::Verify(format!(
                    "vec_shuffle requires vector operands in `{fname}`"
                )));
            };
            let out_lanes = u16::try_from(mask.len()).unwrap_or(0);
            let limit = u32::from(lanes) * 2;
            if out_lanes < 2
                || mask.iter().any(|&idx| u32::from(idx) >= limit)
                || *module.ty(rty)
                    != (MirType::Vector {
                        elem,
                        lanes: out_lanes,
                    })
            {
                return Err(Error::Verify(format!(
                    "invalid vec_shuffle mask/type in `{fname}`"
                )));
            }
            Ok(())
        }
        InstKind::Call { callee, args, .. } => {
            let ret_ty = verify_callee_args(module, func, *callee, args, fname)?;
            if matches!(module.ty(ret_ty), MirType::Void) {
                require_void(result, "call", fname)
            } else {
                let rty = require_result(result, func, "call", fname)?;
                if rty != ret_ty {
                    return Err(Error::Verify(format!(
                        "call return type mismatch in `{fname}`"
                    )));
                }
                Ok(())
            }
        }
        InstKind::CallIntrinsic { intrinsic, args } => {
            verify_intrinsic(module, func, sig_variadic, *intrinsic, args, result, fname)
        }
    }
}

fn verify_pair_result(
    module: &MirModule,
    rty: MirTypeId,
    first_ty: MirTypeId,
    op: &str,
    fname: &str,
) -> Result<()> {
    let MirType::Struct {
        name,
        fields,
        packed,
    } = module.ty(rty)
    else {
        return Err(Error::Verify(format!(
            "`{op}` must return a 2-field struct `{{ T, i1 }}` in `{fname}`"
        )));
    };
    if name.is_some()
        || *packed
        || fields.len() != 2
        || fields.index(0).ty != first_ty
        || fields.index(0).name.is_some()
        || fields.index(0).bit_width.is_some()
        || *module.ty(fields.index(1).ty) != MirType::Int(IntBits::I1)
        || fields.index(1).name.is_some()
        || fields.index(1).bit_width.is_some()
    {
        return Err(Error::Verify(format!(
            "`{op}` return struct must be `{{ T, i1 }}` in `{fname}`"
        )));
    }
    Ok(())
}

fn verify_cast(
    module: &MirModule,
    op: CastOp,
    from: MirTypeId,
    to: MirTypeId,
    fname: &str,
) -> Result<()> {
    let (fs, fl) = lane_scalar(module, from);
    let (ts, tl) = lane_scalar(module, to);
    let same_lanes = fl == tl;
    let ok = match op {
        CastOp::Trunc => {
            same_lanes
                && matches!((fs, ts), (MirType::Int(a), MirType::Int(b)) if a.bits() > b.bits())
        }
        CastOp::ZExt | CastOp::SExt => {
            same_lanes
                && matches!((fs, ts), (MirType::Int(a), MirType::Int(b)) if a.bits() < b.bits())
        }
        CastOp::FpTrunc => {
            same_lanes
                && matches!((fs, ts), (MirType::Float(a), MirType::Float(b)) if a.bits() > b.bits())
        }
        CastOp::FpExt => {
            same_lanes
                && matches!((fs, ts), (MirType::Float(a), MirType::Float(b)) if a.bits() < b.bits())
        }
        CastOp::SiToFp | CastOp::UiToFp => {
            same_lanes && matches!((fs, ts), (MirType::Int(_), MirType::Float(_)))
        }
        CastOp::FpToSi | CastOp::FpToUi => {
            same_lanes && matches!((fs, ts), (MirType::Float(_), MirType::Int(_)))
        }
        CastOp::PtrToInt => same_lanes && matches!((fs, ts), (MirType::Ptr, MirType::Int(_))),
        CastOp::IntToPtr => same_lanes && matches!((fs, ts), (MirType::Int(_), MirType::Ptr)),
        CastOp::BitCast => {
            let from_bits = fixed_bit_width(module, from);
            let to_bits = fixed_bit_width(module, to);
            from_bits.is_some() && from_bits == to_bits
        }
    };
    if !ok {
        return Err(Error::Verify(format!(
            "invalid cast `{}` in `{fname}`",
            op.name()
        )));
    }
    Ok(())
}

fn fixed_bit_width(module: &MirModule, ty: MirTypeId) -> Option<u32> {
    match module.ty(ty) {
        MirType::Int(bits) => Some(u32::from(bits.bits())),
        MirType::Float(kind) => Some(kind.bits()),
        MirType::Vector { elem, lanes } => {
            fixed_bit_width(module, *elem)?.checked_mul(u32::from(*lanes))
        }
        _ => None,
    }
}

fn aggregate_elem_type(
    module: &MirModule,
    agg_ty: MirTypeId,
    index: usize,
    fname: &str,
) -> Result<MirTypeId> {
    match module.ty(agg_ty) {
        MirType::Struct { fields, .. } | MirType::Union { fields, .. } => {
            let field = fields.get(index).ok_or_else(|| {
                Error::Verify(format!(
                    "aggregate index {index} out of bounds in `{fname}`"
                ))
            })?;
            if field.bit_width == Some(0) {
                return Err(Error::Verify(format!(
                    "cannot access zero-width bit-field at index {index} in `{fname}`"
                )));
            }
            Ok(field.ty)
        }
        MirType::Array { elem, len } => {
            if u64::try_from(index).is_ok_and(|i| i < *len) {
                Ok(*elem)
            } else {
                Err(Error::Verify(format!(
                    "array aggregate index {index} out of bounds in `{fname}`"
                )))
            }
        }
        _ => Err(Error::Verify(format!(
            "extract/insert requires struct, union, or array in `{fname}`"
        ))),
    }
}

fn verify_callee_args(
    module: &MirModule,
    func: &MirFunction,
    callee: Callee,
    args: &[ValueId],
    fname: &str,
) -> Result<MirTypeId> {
    let sig_id = match callee {
        Callee::Direct(fid) => {
            module
                .get_func(fid)
                .ok_or_else(|| {
                    Error::Verify(format!("call references unknown FuncId in `{fname}`"))
                })?
                .sig
        }
        Callee::Indirect { ptr, sig } => {
            if *module.ty(func.value_ty(ptr)) != MirType::Ptr {
                return Err(Error::Verify(format!(
                    "indirect callee must be ptr in `{fname}`"
                )));
            }
            sig
        }
    };
    let MirType::Func {
        params,
        ret,
        variadic,
    } = require_ty(module, sig_id, "callee signature")?
    else {
        return Err(Error::Verify(format!(
            "callee signature must be MirType::Func in `{fname}`"
        )));
    };
    let count_ok = if *variadic {
        args.len() >= params.len()
    } else {
        args.len() == params.len()
    };
    if !count_ok {
        return Err(Error::Verify(format!(
            "call argument count mismatch in `{fname}`"
        )));
    }
    for (idx, (&arg, &pty)) in args.iter().zip(params.iter()).enumerate() {
        if func.value_ty(arg) != pty {
            return Err(Error::Verify(format!(
                "call argument {idx} type mismatch in `{fname}`"
            )));
        }
    }
    Ok(*ret)
}

#[expect(
    clippy::too_many_lines,
    reason = "intrinsic verifier dispatches every built-in MIR intrinsic signature in one place"
)]
fn verify_intrinsic(
    module: &MirModule,
    func: &MirFunction,
    sig_variadic: bool,
    intrinsic: Intrinsic,
    args: &[ValueId],
    result: Option<ValueId>,
    fname: &str,
) -> Result<()> {
    let name = intrinsic.name();
    match intrinsic {
        Intrinsic::MemCopy { .. } | Intrinsic::MemMove { .. } => {
            require_void(result, name, fname)?;
            if args.len() != 3
                || *module.ty(func.value_ty(*args.index(0))) != MirType::Ptr
                || *module.ty(func.value_ty(*args.index(1))) != MirType::Ptr
                || !matches!(module.ty(func.value_ty(*args.index(2))), MirType::Int(_))
            {
                return Err(Error::Verify(format!("invalid `{name}` args in `{fname}`")));
            }
        }
        Intrinsic::MemSet { .. } => {
            require_void(result, name, fname)?;
            if args.len() != 3
                || *module.ty(func.value_ty(*args.index(0))) != MirType::Ptr
                || *module.ty(func.value_ty(*args.index(1))) != MirType::Int(IntBits::I8)
                || !matches!(module.ty(func.value_ty(*args.index(2))), MirType::Int(_))
            {
                return Err(Error::Verify(format!("invalid `{name}` args in `{fname}`")));
            }
        }
        Intrinsic::VaStart => {
            require_void(result, name, fname)?;
            if !sig_variadic
                || args.len() != 1
                || *module.ty(func.value_ty(*args.index(0))) != MirType::Ptr
            {
                return Err(Error::Verify(format!("invalid `{name}` args in `{fname}`")));
            }
        }
        Intrinsic::VaEnd => {
            require_void(result, name, fname)?;
            if args.len() != 1 || *module.ty(func.value_ty(*args.index(0))) != MirType::Ptr {
                return Err(Error::Verify(format!("invalid `{name}` args in `{fname}`")));
            }
        }
        Intrinsic::VaCopy => {
            require_void(result, name, fname)?;
            if args.len() != 2
                || *module.ty(func.value_ty(*args.index(0))) != MirType::Ptr
                || *module.ty(func.value_ty(*args.index(1))) != MirType::Ptr
            {
                return Err(Error::Verify(format!("invalid `{name}` args in `{fname}`")));
            }
        }
        Intrinsic::VaArg { ty } => {
            let rty = require_result(result, func, name, fname)?;
            if args.len() != 1
                || *module.ty(func.value_ty(*args.index(0))) != MirType::Ptr
                || rty != ty
            {
                return Err(Error::Verify(format!("invalid `va_arg` in `{fname}`")));
            }
        }
        Intrinsic::BitFieldLoad {
            record_ty, field, ..
        } => {
            let rty = require_result(result, func, name, fname)?;
            let fspec = module
                .get_ty(record_ty)
                .and_then(|t| t.record_fields().get(field))
                .ok_or_else(|| {
                    Error::Verify(format!("invalid `{name}` record/field in `{fname}`"))
                })?;
            if fspec.bit_width.is_none_or(|bw| bw == 0)
                || !matches!(module.ty(fspec.ty), MirType::Int(_))
                || args.len() != 1
                || *module.ty(func.value_ty(*args.index(0))) != MirType::Ptr
                || rty != fspec.ty
            {
                return Err(Error::Verify(format!("invalid `{name}` in `{fname}`")));
            }
        }
        Intrinsic::BitFieldStore {
            record_ty, field, ..
        } => {
            require_void(result, name, fname)?;
            let fspec = module
                .get_ty(record_ty)
                .and_then(|t| t.record_fields().get(field))
                .ok_or_else(|| {
                    Error::Verify(format!("invalid `{name}` record/field in `{fname}`"))
                })?;
            if fspec.bit_width.is_none_or(|bw| bw == 0)
                || !matches!(module.ty(fspec.ty), MirType::Int(_))
                || args.len() != 2
                || *module.ty(func.value_ty(*args.index(0))) != MirType::Ptr
                || func.value_ty(*args.index(1)) != fspec.ty
            {
                return Err(Error::Verify(format!("invalid `{name}` in `{fname}`")));
            }
        }
        Intrinsic::Clz | Intrinsic::Ctz | Intrinsic::Popcnt | Intrinsic::BitReverse => {
            let rty = require_result(result, func, name, fname)?;
            if args.len() != 1
                || func.value_ty(*args.index(0)) != rty
                || !matches!(lane_scalar(module, rty).0, MirType::Int(_))
            {
                return Err(Error::Verify(format!("invalid `{name}` in `{fname}`")));
            }
        }
        Intrinsic::Bswap => {
            let rty = require_result(result, func, name, fname)?;
            let valid = args.len() == 1
                && func.value_ty(*args.index(0)) == rty
                && matches!(lane_scalar(module, rty).0, MirType::Int(b) if b.bits() % 8 == 0 && b.bits() >= 16);
            if !valid {
                return Err(Error::Verify(format!("invalid `bswap` in `{fname}`")));
            }
        }
        Intrinsic::Rotl | Intrinsic::Rotr => {
            let rty = require_result(result, func, name, fname)?;
            if args.len() != 2
                || func.value_ty(*args.index(0)) != rty
                || func.value_ty(*args.index(1)) != rty
                || !matches!(lane_scalar(module, rty).0, MirType::Int(_))
            {
                return Err(Error::Verify(format!("invalid `{name}` in `{fname}`")));
            }
        }
        Intrinsic::SAddOverflow
        | Intrinsic::UAddOverflow
        | Intrinsic::SSubOverflow
        | Intrinsic::USubOverflow
        | Intrinsic::SMulOverflow
        | Intrinsic::UMulOverflow => {
            let rty = require_result(result, func, name, fname)?;
            if args.len() != 2 {
                return Err(Error::Verify(format!(
                    "`{name}` requires 2 args in `{fname}`"
                )));
            }
            let aty = func.value_ty(*args.index(0));
            if aty != func.value_ty(*args.index(1)) || !matches!(module.ty(aty), MirType::Int(_)) {
                return Err(Error::Verify(format!(
                    "`{name}` requires matching integer operands in `{fname}`"
                )));
            }
            verify_pair_result(module, rty, aty, name, fname)?;
        }
        Intrinsic::FAbs
        | Intrinsic::FSqrt
        | Intrinsic::FFloor
        | Intrinsic::FCeil
        | Intrinsic::FTrunc
        | Intrinsic::FRound => {
            let rty = require_result(result, func, name, fname)?;
            if args.len() != 1
                || func.value_ty(*args.index(0)) != rty
                || !matches!(lane_scalar(module, rty).0, MirType::Float(_))
            {
                return Err(Error::Verify(format!("invalid `{name}` in `{fname}`")));
            }
        }
        Intrinsic::FMin | Intrinsic::FMax => {
            let rty = require_result(result, func, name, fname)?;
            if args.len() != 2
                || func.value_ty(*args.index(0)) != rty
                || func.value_ty(*args.index(1)) != rty
                || !matches!(lane_scalar(module, rty).0, MirType::Float(_))
            {
                return Err(Error::Verify(format!("invalid `{name}` in `{fname}`")));
            }
        }
        Intrinsic::Fma => {
            let rty = require_result(result, func, name, fname)?;
            if args.len() != 3
                || func.value_ty(*args.index(0)) != rty
                || func.value_ty(*args.index(1)) != rty
                || func.value_ty(*args.index(2)) != rty
                || !matches!(lane_scalar(module, rty).0, MirType::Float(_))
            {
                return Err(Error::Verify(format!("invalid `fma` in `{fname}`")));
            }
        }
    }
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "terminator verifier dispatches all control-flow and unwinding terminators cohesively"
)]
fn verify_terminator(
    module: &MirModule,
    func: &MirFunction,
    sig_ret: MirTypeId,
    term: &Terminator,
    fname: &str,
) -> Result<()> {
    match term {
        Terminator::Jump(target) => verify_target(func, target, &[], fname),
        Terminator::Branch {
            cond,
            then_target,
            else_target,
        } => {
            if *module.ty(func.value_ty(*cond)) != MirType::Int(IntBits::I1) {
                return Err(Error::Verify(format!(
                    "branch condition must be i1 in `{fname}`"
                )));
            }
            verify_target(func, then_target, &[], fname)?;
            verify_target(func, else_target, &[], fname)
        }
        Terminator::Switch {
            scrutinee,
            default,
            cases,
        } => {
            let MirType::Int(bits) = *module.ty(func.value_ty(*scrutinee)) else {
                return Err(Error::Verify(format!(
                    "switch scrutinee must be an integer in `{fname}`"
                )));
            };
            verify_target(func, default, &[], fname)?;
            let mut seen = HashSet::default();
            for (key, target) in cases {
                if *key != bits.trunc(*key) {
                    return Err(Error::Verify(format!(
                        "switch case key {key} exceeds scrutinee width {bits} in `{fname}`"
                    )));
                }
                if !seen.insert(*key) {
                    return Err(Error::Verify(format!(
                        "duplicate switch case key {key} in `{fname}`"
                    )));
                }
                verify_target(func, target, &[], fname)?;
            }
            Ok(())
        }
        Terminator::Return(val) => match (module.ty(sig_ret), val) {
            (MirType::Void, None) => Ok(()),
            (MirType::Void, Some(_)) => Err(Error::Verify(format!(
                "void function `{fname}` cannot return a value"
            ))),
            (_, None) => Err(Error::Verify(format!(
                "non-void function `{fname}` must return a value"
            ))),
            (_, Some(v)) => {
                if func.value_ty(*v) != sig_ret {
                    return Err(Error::Verify(format!(
                        "return value type mismatch in `{fname}`"
                    )));
                }
                Ok(())
            }
        },
        Terminator::ReturnCall { callee, args } => {
            let ret_ty = verify_callee_args(module, func, *callee, args, fname)?;
            if ret_ty != sig_ret {
                return Err(Error::Verify(format!(
                    "return_call callee return type does not match caller in `{fname}`"
                )));
            }
            Ok(())
        }
        Terminator::Invoke {
            callee,
            args,
            normal,
            unwind,
        } => {
            let ret_ty = verify_callee_args(module, func, *callee, args, fname)?;
            if matches!(module.ty(ret_ty), MirType::Void) {
                verify_target(func, normal, &[], fname)?;
            } else {
                verify_target(func, normal, &[ret_ty], fname)?;
            }
            verify_unwind_target(module, func, unwind, fname)
        }
        Terminator::Resume {
            exception,
            selector,
        }
        | Terminator::Throw {
            exception,
            selector,
        } => {
            if *module.ty(func.value_ty(*exception)) != MirType::Ptr
                || *module.ty(func.value_ty(*selector)) != MirType::Int(IntBits::I32)
            {
                return Err(Error::Verify(format!(
                    "resume/throw requires (ptr, i32) operands in `{fname}`"
                )));
            }
            Ok(())
        }
        Terminator::Trap { .. } | Terminator::Unreachable => Ok(()),
    }
}

fn verify_target(
    func: &MirFunction,
    target: &BlockTarget,
    implicit_prefix: &[MirTypeId],
    fname: &str,
) -> Result<()> {
    let bb = func.block(target.block);
    let expected_total = implicit_prefix.len() + target.args.len();
    if bb.params.len() != expected_total {
        return Err(Error::Verify(format!(
            "edge to {:?} in `{fname}` passes {expected_total} args but block expects {}",
            target.block,
            bb.params.len()
        )));
    }
    for (idx, &imp_ty) in implicit_prefix.iter().enumerate() {
        let pty = func.value_ty(*bb.params.index(idx));
        if pty != imp_ty {
            return Err(Error::Verify(format!(
                "implicit block param {idx} type mismatch on edge to {:?} in `{fname}`",
                target.block
            )));
        }
    }
    for (idx, &arg) in target.args.iter().enumerate() {
        let pty = func.value_ty(*bb.params.index(implicit_prefix.len() + idx));
        if func.value_ty(arg) != pty {
            return Err(Error::Verify(format!(
                "block arg {idx} type mismatch on edge to {:?} in `{fname}`",
                target.block
            )));
        }
    }
    Ok(())
}

fn verify_unwind_target(
    module: &MirModule,
    func: &MirFunction,
    unwind: &BlockTarget,
    fname: &str,
) -> Result<()> {
    let bb = func.block(unwind.block);
    let expected_total = 2 + unwind.args.len();
    if bb.params.len() != expected_total {
        return Err(Error::Verify(format!(
            "invoke unwind edge to {:?} in `{fname}` requires (ptr, i32) plus {} args, got {} params",
            unwind.block,
            unwind.args.len(),
            bb.params.len()
        )));
    }
    if *module.ty(func.value_ty(*bb.params.index(0))) != MirType::Ptr
        || *module.ty(func.value_ty(*bb.params.index(1))) != MirType::Int(IntBits::I32)
    {
        return Err(Error::Verify(format!(
            "invoke unwind block {:?} in `{fname}` must begin with (ptr, i32) parameters",
            unwind.block
        )));
    }
    for (idx, &arg) in unwind.args.iter().enumerate() {
        let pty = func.value_ty(*bb.params.index(2 + idx));
        if func.value_ty(arg) != pty {
            return Err(Error::Verify(format!(
                "invoke unwind extra arg {idx} type mismatch in `{fname}`"
            )));
        }
    }
    Ok(())
}
