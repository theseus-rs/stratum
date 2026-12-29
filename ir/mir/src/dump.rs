//! Deterministic, lossless textual rendering for [`MirModule`].
//!
//! [`MirModule::dump`] emits a canonical Cranelift/LLVM-inspired SSA representation that preserves
//! all types, globals, functions, attributes, spans (when non-synthetic), and structured debug
//! metadata so that [`parse_module`](crate::parse_module) round-trips losslessly.
//! [`MirModule::dump_compact`] omits spans and debug metadata for human inspection.

use crate::alloc_prelude::*;
use crate::cfg::CfgAnalysis;
use crate::debug::{DebugLocation, DebugScope, MirDebugInfo, ScopeId, SourceTypeHint};
use crate::inst::{BlockTarget, Callee, InstKind, Intrinsic, Terminator};
use crate::model::{
    BlockId, FuncAttrs, FuncId, GlobalVar, InlineHint, MirFunction, MirModule, ValueId,
    synthetic_span,
};
use crate::types::{MirType, MirTypeId};
use crate::value::ConstValue;
use alloc::collections::BTreeSet;
use core::fmt::Write as _;
use core::ops::{Index, IndexMut};
use stratum_diagnostics::Span;
use stratum_utils::{HashMap, HashSet};

fn block_dump_order(func: &MirFunction) -> Vec<BlockId> {
    let mut order = Vec::with_capacity(func.blocks.len());
    let mut seen = HashSet::default();
    if func.entry.is_some() {
        let cfg = CfgAnalysis::compute(func);
        for bb in cfg.rpo {
            seen.insert(bb);
            order.push(bb);
        }
    }
    let unreach: Vec<BlockId> = func
        .blocks
        .iter()
        .map(|(bid, _)| bid)
        .filter(|bid| !seen.contains(bid))
        .collect();
    if unreach.len() <= 1 {
        order.extend(unreach);
        return order;
    }

    order_unreachable_blocks(func, &unreach, &mut order);
    order
}

/// Orders unreachable blocks topologically by cross-block SSA def -> use dependencies (with CFG
/// edges as secondary tie-breaker and arena order for determinism) in `O((N + E) log N)` time.
fn order_unreachable_blocks(func: &MirFunction, unreach: &[BlockId], order: &mut Vec<BlockId>) {
    let mut idx_of: HashMap<BlockId, usize> = HashMap::default();
    let mut val_def_idx: HashMap<ValueId, usize> = HashMap::default();
    for (idx, &bid) in unreach.iter().enumerate() {
        idx_of.insert(bid, idx);
        let bb = func.block(bid);
        for &p in &bb.params {
            val_def_idx.insert(p, idx);
        }
        for &iid in &bb.insts {
            if let Some(res) = func.inst(iid).result {
                val_def_idx.insert(res, idx);
            }
        }
    }

    let n = unreach.len();
    let mut ssa_succs: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut ssa_in_deg = vec![0_usize; n];
    let mut ssa_edge_seen: HashSet<(usize, usize)> = HashSet::default();
    let mut cfg_succs: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut cfg_in_deg = vec![0_usize; n];
    let mut cfg_edge_seen: HashSet<(usize, usize)> = HashSet::default();

    for (u_idx, &bid) in unreach.iter().enumerate() {
        let bb = func.block(bid);
        for &iid in &bb.insts {
            func.inst(iid).kind.for_each_use(|v| {
                if let Some(&d_idx) = val_def_idx.get(&v)
                    && d_idx != u_idx
                    && ssa_edge_seen.insert((d_idx, u_idx))
                {
                    ssa_succs.index_mut(d_idx).push(u_idx);
                    *ssa_in_deg.index_mut(u_idx) += 1;
                }
            });
        }
        bb.for_each_term_use(|v| {
            if let Some(&d_idx) = val_def_idx.get(&v)
                && d_idx != u_idx
                && ssa_edge_seen.insert((d_idx, u_idx))
            {
                ssa_succs.index_mut(d_idx).push(u_idx);
                *ssa_in_deg.index_mut(u_idx) += 1;
            }
        });
        bb.for_each_successor(|succ| {
            if let Some(&s_idx) = idx_of.get(&succ)
                && s_idx != u_idx
                && cfg_edge_seen.insert((u_idx, s_idx))
            {
                cfg_succs.index_mut(u_idx).push(s_idx);
                *cfg_in_deg.index_mut(s_idx) += 1;
            }
        });
    }

    let tier_for = |ssa_deg: usize, cfg_deg: usize| -> usize {
        match (ssa_deg == 0, cfg_deg == 0) {
            (true, true) => 0,
            (true, false) => 1,
            (false, true) => 2,
            (false, false) => 3,
        }
    };
    let mut tiers: [BTreeSet<usize>; 4] = [
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
    ];
    for i in 0..n {
        let t = tier_for(*ssa_in_deg.index(i), *cfg_in_deg.index(i));
        tiers.index_mut(t).insert(i);
    }

    let mut emitted = vec![false; n];
    for _ in 0..n {
        let Some(chosen) = tiers.iter_mut().find_map(BTreeSet::pop_first) else {
            break;
        };
        *emitted.index_mut(chosen) = true;
        order.push(*unreach.index(chosen));
        for &succ in ssa_succs.index(chosen) {
            if !*emitted.index(succ) {
                decrement_tier(succ, &mut ssa_in_deg, &cfg_in_deg, &mut tiers, &tier_for);
            }
        }
        for &succ in cfg_succs.index(chosen) {
            if !*emitted.index(succ) {
                decrement_tier(
                    succ,
                    &mut cfg_in_deg,
                    &ssa_in_deg,
                    &mut tiers,
                    &|cfg_d, ssa_d| tier_for(ssa_d, cfg_d),
                );
            }
        }
    }
}

fn decrement_tier(
    succ: usize,
    primary_deg: &mut [usize],
    other_deg: &[usize],
    tiers: &mut [BTreeSet<usize>; 4],
    tier_fn: &impl Fn(usize, usize) -> usize,
) {
    let old_t = tier_fn(*primary_deg.index(succ), *other_deg.index(succ));
    let _ = tiers.index_mut(old_t).remove(&succ);
    let deg = primary_deg.index_mut(succ);
    *deg = deg.saturating_sub(1);
    let new_t = tier_fn(*deg, *other_deg.index(succ));
    tiers.index_mut(new_t).insert(succ);
}

struct FuncNumbering {
    blocks: HashMap<BlockId, usize>,
    vals: HashMap<ValueId, usize>,
}

impl FuncNumbering {
    fn compute(func: &MirFunction, order: &[BlockId]) -> Self {
        let mut blocks = HashMap::default();
        let mut vals = HashMap::default();
        let mut next = 0_usize;
        for (bidx, &bid) in order.iter().enumerate() {
            blocks.insert(bid, bidx);
            let bb = func.block(bid);
            for &vid in &bb.params {
                vals.insert(vid, next);
                next += 1;
            }
            for &iid in &bb.insts {
                if let Some(res) = func.inst(iid).result {
                    vals.insert(res, next);
                    next += 1;
                }
            }
        }
        Self { blocks, vals }
    }

    fn block(&self, b: BlockId) -> usize {
        let fallback = b.raw() as usize;
        self.blocks.get(&b).copied().unwrap_or(fallback)
    }

    fn val(&self, v: ValueId) -> usize {
        let fallback = v.raw() as usize;
        self.vals.get(&v).copied().unwrap_or(fallback)
    }

    fn has_val(&self, v: ValueId) -> bool {
        self.vals.contains_key(&v)
    }
}

impl MirModule {
    /// Renders this module to its canonical, lossless textual MIR format.
    #[must_use]
    pub fn dump(&self) -> String {
        let mut out = String::new();
        dump_module_with_options(self, true, &mut out);
        out
    }

    /// Renders this module in compact textual MIR format, omitting `!span` and `!dbg` provenance.
    #[must_use]
    pub fn dump_compact(&self) -> String {
        let mut out = String::new();
        dump_module_with_options(self, false, &mut out);
        out
    }

    /// Formats a [`MirTypeId`] as a canonical single-line type string.
    #[must_use]
    #[expect(
        clippy::let_underscore_must_use,
        reason = "fmt::Write for String is infallible"
    )]
    pub fn type_to_string(&self, id: MirTypeId) -> String {
        let plan = TypeAliasPlan::build(self, [id]);
        let mut out = String::new();
        for (idx, &tid) in plan.ordered().iter().enumerate() {
            let _ = write!(out, "type %t{idx} = ");
            write_type_inner(self, tid, Some(&plan), true, &mut out);
            out.push_str("; ");
        }
        write_type_inner(
            self,
            id,
            (!plan.is_empty()).then_some(&plan),
            false,
            &mut out,
        );
        out
    }
}

const fn is_composite_type(ty: &MirType) -> bool {
    matches!(
        ty,
        MirType::Vector { .. }
            | MirType::Array { .. }
            | MirType::Struct { .. }
            | MirType::Union { .. }
            | MirType::Func { .. }
    )
}

fn nth_type_child(module: &MirModule, tid: MirTypeId, idx: usize) -> Option<MirTypeId> {
    match module.get_ty(tid)? {
        MirType::Void | MirType::Ptr | MirType::Int(_) | MirType::Float(_) => None,
        MirType::Vector { elem, .. } | MirType::Array { elem, .. } => (idx == 0).then_some(*elem),
        MirType::Struct { fields, .. } | MirType::Union { fields, .. } => {
            fields.get(idx).map(|f| f.ty)
        }
        MirType::Func { params, ret, .. } => match idx.cmp(&params.len()) {
            core::cmp::Ordering::Less => Some(*params.index(idx)),
            core::cmp::Ordering::Equal => Some(*ret),
            core::cmp::Ordering::Greater => None,
        },
    }
}

struct TypeAliasPlan {
    ordered: Vec<MirTypeId>,
    alias_idx: HashMap<MirTypeId, usize>,
}

impl TypeAliasPlan {
    fn build(module: &MirModule, roots: impl IntoIterator<Item = MirTypeId>) -> Self {
        let mut use_count: HashMap<MirTypeId, usize> = HashMap::default();
        let mut color: HashMap<MirTypeId, u8> = HashMap::default();
        let mut post_order: Vec<MirTypeId> = Vec::new();
        let mut stack: Vec<(MirTypeId, usize)> = Vec::new();

        for root in roots {
            *use_count.entry(root).or_insert(0) += 1;
            if color.get(&root).copied().unwrap_or(0) != 0 {
                continue;
            }
            color.insert(root, 1);
            stack.push((root, 0));
            while let Some((tid, idx)) = stack.last_mut() {
                if let Some(child) = nth_type_child(module, *tid, *idx) {
                    *idx += 1;
                    *use_count.entry(child).or_insert(0) += 1;
                    if color.get(&child).copied().unwrap_or(0) == 0 {
                        color.insert(child, 1);
                        stack.push((child, 0));
                    }
                } else {
                    let done = *tid;
                    let _ = stack.pop();
                    color.insert(done, 2);
                    post_order.push(done);
                }
            }
        }

        let mut ordered = Vec::new();
        let mut alias_idx = HashMap::default();
        for tid in post_order {
            if use_count.get(&tid).copied().unwrap_or(0) >= 2
                && module.get_ty(tid).is_some_and(is_composite_type)
            {
                let idx = ordered.len();
                ordered.push(tid);
                alias_idx.insert(tid, idx);
            }
        }
        Self { ordered, alias_idx }
    }

    fn is_empty(&self) -> bool {
        self.ordered.is_empty()
    }

    fn ordered(&self) -> &[MirTypeId] {
        &self.ordered
    }

    fn alias_of(&self, tid: MirTypeId) -> Option<usize> {
        self.alias_idx.get(&tid).copied()
    }
}

fn collect_const_types(val: &ConstValue, roots: &mut Vec<MirTypeId>) {
    let mut stack: Vec<&ConstValue> = vec![val];
    while let Some(cv) = stack.pop() {
        match cv {
            ConstValue::Zero(ty) | ConstValue::Undef(ty) => roots.push(*ty),
            ConstValue::Aggregate { ty, elements } => {
                roots.push(*ty);
                for elem in elements.iter().rev() {
                    stack.push(elem);
                }
            }
            ConstValue::Union { ty, value, .. } => {
                roots.push(*ty);
                stack.push(value);
            }
            ConstValue::Int { .. }
            | ConstValue::Float32(_)
            | ConstValue::Float64(_)
            | ConstValue::Float128(_)
            | ConstValue::NullPtr
            | ConstValue::FuncAddr(_)
            | ConstValue::GlobalAddr { .. }
            | ConstValue::Bytes(_) => {}
        }
    }
}

fn collect_inst_types(
    func: &MirFunction,
    kind: &InstKind,
    result: Option<ValueId>,
    roots: &mut Vec<MirTypeId>,
) {
    match kind {
        InstKind::Const(c) => collect_const_types(c, roots),
        InstKind::Binary { lhs, .. } | InstKind::Cmp { lhs, .. } => {
            roots.push(func.value_ty(*lhs));
        }
        InstKind::Unary { operand, .. } => roots.push(func.value_ty(*operand)),
        InstKind::Select { then_val, .. } => roots.push(func.value_ty(*then_val)),
        InstKind::Cast { to, .. } => roots.push(*to),
        InstKind::SizeOf { ty, result_ty } | InstKind::AlignOf { ty, result_ty } => {
            roots.push(*ty);
            roots.push(*result_ty);
        }
        InstKind::Alloca { ty, .. }
        | InstKind::Load { ty, .. }
        | InstKind::AtomicLoad { ty, .. } => roots.push(*ty),
        InstKind::FieldAddr { record_ty, .. } => roots.push(*record_ty),
        InstKind::ElemAddr { elem_ty, .. } => roots.push(*elem_ty),
        InstKind::Store { val, .. }
        | InstKind::AtomicStore { val, .. }
        | InstKind::AtomicRmw { val, .. } => roots.push(func.value_ty(*val)),
        InstKind::AtomicCmpXchg { expected, .. } => roots.push(func.value_ty(*expected)),
        InstKind::Call {
            callee: Callee::Indirect { sig, .. },
            ..
        } => roots.push(*sig),
        InstKind::CallIntrinsic { intrinsic, .. } => {
            match intrinsic {
                Intrinsic::VaArg { ty } => roots.push(*ty),
                Intrinsic::BitFieldLoad { record_ty, .. }
                | Intrinsic::BitFieldStore { record_ty, .. } => roots.push(*record_ty),
                _ => {}
            }
            if let Some(res) = result {
                roots.push(func.value_ty(res));
            }
        }
        InstKind::Copy(_)
        | InstKind::StackAddr(_)
        | InstKind::GlobalAddr(_)
        | InstKind::FuncAddr(_)
        | InstKind::StackSave
        | InstKind::StackRestore(_)
        | InstKind::Fence { .. }
        | InstKind::ExtractValue { .. }
        | InstKind::InsertValue { .. }
        | InstKind::VecSplat { .. }
        | InstKind::VecExtract { .. }
        | InstKind::VecInsert { .. }
        | InstKind::VecShuffle { .. }
        | InstKind::Call {
            callee: Callee::Direct(_),
            ..
        } => {}
    }
}

fn collect_module_root_types(
    module: &MirModule,
    func_orders: &[(FuncId, Vec<BlockId>)],
) -> Vec<MirTypeId> {
    let mut roots = Vec::new();
    for (_, global) in module.globals() {
        roots.push(global.ty);
        if let Some(init) = &global.init {
            collect_const_types(init, &mut roots);
        }
    }
    for (fid, order) in func_orders {
        let func = module.func(*fid);
        match module.get_ty(func.sig) {
            Some(MirType::Func { params, ret, .. }) => {
                roots.extend(params.iter().copied());
                roots.push(*ret);
            }
            _ => roots.push(func.sig),
        }
        if func.is_declaration() {
            continue;
        }
        for (_, slot) in &func.slots {
            roots.push(slot.ty);
        }
        for &bid in order {
            let bb = func.block(bid);
            for &vid in &bb.params {
                roots.push(func.value_ty(vid));
            }
            for &iid in &bb.insts {
                let inst = func.inst(iid);
                collect_inst_types(func, &inst.kind, inst.result, &mut roots);
            }
            if let Some(
                Terminator::ReturnCall {
                    callee: Callee::Indirect { sig, .. },
                    ..
                }
                | Terminator::Invoke {
                    callee: Callee::Indirect { sig, .. },
                    ..
                },
            ) = &bb.terminator
            {
                roots.push(*sig);
            }
        }
    }
    roots
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "fmt::Write for String is infallible"
)]
fn dump_module_with_options(module: &MirModule, include_provenance: bool, out: &mut String) {
    if let Some(layout) = module.data_layout() {
        let _ = writeln!(
            out,
            "layout {} ptr={}/{} int={} f128={}",
            layout.endian.name(),
            layout.pointer_bytes,
            layout.pointer_align,
            layout.max_int_align,
            layout.f128_align
        );
    }

    let func_orders: Vec<(FuncId, Vec<BlockId>)> = module
        .funcs()
        .map(|(fid, func)| (fid, block_dump_order(func)))
        .collect();
    let roots = collect_module_root_types(module, &func_orders);
    let aliases = TypeAliasPlan::build(module, roots);
    for (idx, &tid) in aliases.ordered().iter().enumerate() {
        let _ = write!(out, "type %t{idx} = ");
        write_type_inner(module, tid, Some(&aliases), true, out);
        out.push('\n');
    }

    for (_, global) in module.globals() {
        write_global(module, &aliases, global, include_provenance, out);
    }

    let need_debug = include_provenance && !module.debug().is_empty();
    let mut func_nums: HashMap<FuncId, FuncNumbering> = HashMap::default();
    for (fid, order) in &func_orders {
        let func = module.func(*fid);
        let num = FuncNumbering::compute(func, order);
        write_function(module, &aliases, func, order, &num, include_provenance, out);
        if need_debug {
            func_nums.insert(*fid, num);
        }
    }

    if need_debug {
        write_debug_info(module, &func_nums, out);
    }
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "fmt::Write for String is infallible"
)]
fn write_global(
    module: &MirModule,
    aliases: &TypeAliasPlan,
    global: &GlobalVar,
    prov: bool,
    out: &mut String,
) {
    let name = module.resolve(global.name).unwrap_or("<invalid>");
    let _ = write!(out, "global {}", global.linkage.name());
    if global.is_const {
        out.push_str(" const");
    }
    if global.thread_local {
        out.push_str(" tls");
    }
    if let Some(align) = global.align {
        let _ = write!(out, " align {align}");
    }
    out.push(' ');
    write_global_name(name, out);
    out.push_str(": ");
    write_type(module, aliases, global.ty, out);
    if let Some(init) = &global.init {
        out.push_str(" = ");
        write_const(module, aliases, init, out);
    }
    if prov {
        write_span_suffix(global.span, out);
    }
    out.push('\n');
}

#[expect(
    clippy::let_underscore_must_use,
    clippy::too_many_lines,
    reason = "fmt::Write for String is infallible; writes complete function signature, slots, and blocks"
)]
fn write_function(
    module: &MirModule,
    aliases: &TypeAliasPlan,
    func: &MirFunction,
    order: &[BlockId],
    num: &FuncNumbering,
    prov: bool,
    out: &mut String,
) {
    let name = module.resolve(func.name).unwrap_or("<invalid>");
    let (params, ret, variadic) = match module.get_ty(func.sig) {
        Some(MirType::Func {
            params,
            ret,
            variadic,
        }) => (params.as_slice(), *ret, *variadic),
        _ => (&[][..], func.sig, false),
    };
    let kw = if func.is_declaration() {
        "declare"
    } else {
        "func"
    };
    let _ = write!(out, "{kw} {} ", func.linkage.name());
    write_global_name(name, out);
    out.push('(');
    let entry_params = func.entry.map(|bb| func.block(bb).params.as_slice());
    for (idx, &pty) in params.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        if let Some(ep) = entry_params
            && let Some(&vid) = ep.get(idx)
        {
            let _ = write!(out, "%v{}: ", num.val(vid));
        }
        write_type(module, aliases, pty, out);
    }
    if variadic {
        if !params.is_empty() {
            out.push_str(", ");
        }
        out.push_str("...");
    }
    out.push_str(") -> ");
    write_type(module, aliases, ret, out);
    write_func_attrs(func.attrs, out);
    if prov {
        write_span_suffix(func.span, out);
    }
    if func.is_declaration() {
        out.push('\n');
        return;
    }
    out.push_str(" {\n");
    for (sid, slot) in &func.slots {
        let _ = write!(out, "  slot %s{}: ", sid.raw());
        write_type(module, aliases, slot.ty, out);
        if let Some(align) = slot.align {
            let _ = write!(out, ", align {align}");
        }
        if let Some(sname) = slot.name {
            out.push_str(" name=");
            write_escaped_string(module.resolve(sname).unwrap_or(""), out);
        }
        if prov {
            write_span_suffix(slot.span, out);
        }
        out.push('\n');
    }
    for &bid in order {
        let bb = func.block(bid);
        let _ = write!(out, "bb{}", num.block(bid));
        if !bb.params.is_empty() {
            out.push('(');
            for (idx, &vid) in bb.params.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                let _ = write!(out, "%v{}: ", num.val(vid));
                write_type(module, aliases, func.value_ty(vid), out);
            }
            out.push(')');
        }
        out.push(':');
        if let Some(bname) = bb.name {
            out.push_str(" name=");
            write_escaped_string(module.resolve(bname).unwrap_or(""), out);
        }
        if prov {
            write_span_suffix(bb.span, out);
        }
        out.push('\n');
        for &iid in &bb.insts {
            let inst = func.inst(iid);
            out.push_str("  ");
            if let Some(res) = inst.result {
                let _ = write!(out, "%v{} = ", num.val(res));
            }
            write_inst(module, aliases, func, num, &inst.kind, inst.result, out);
            if prov {
                write_span_suffix(inst.span, out);
            }
            out.push('\n');
        }
        if let Some(term) = &bb.terminator {
            out.push_str("  ");
            write_terminator(module, aliases, num, term, out);
            out.push('\n');
        }
    }
    out.push_str("}\n");
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "fmt::Write for String is infallible"
)]
fn write_func_attrs(attrs: FuncAttrs, out: &mut String) {
    let mut items: Vec<&str> = Vec::new();
    match attrs.inline {
        InlineHint::Default => {}
        InlineHint::Hint => items.push("inline=hint"),
        InlineHint::Always => items.push("inline=always"),
        InlineHint::Never => items.push("inline=never"),
    }
    if attrs.noreturn {
        items.push("noreturn");
    }
    if attrs.nounwind {
        items.push("nounwind");
    }
    if !items.is_empty() {
        let _ = write!(out, " !attrs({})", items.join(", "));
    }
}

#[expect(
    clippy::let_underscore_must_use,
    clippy::too_many_lines,
    reason = "renders every MIR instruction variant canonically"
)]
fn write_inst(
    module: &MirModule,
    aliases: &TypeAliasPlan,
    func: &MirFunction,
    num: &FuncNumbering,
    kind: &InstKind,
    result: Option<ValueId>,
    out: &mut String,
) {
    match kind {
        InstKind::Const(c) => {
            out.push_str("const ");
            write_const(module, aliases, c, out);
        }
        InstKind::Copy(v) => {
            let _ = write!(out, "copy %v{}", num.val(*v));
        }
        InstKind::Binary { op, lhs, rhs } => {
            let _ = write!(out, "{} ", op.name());
            write_type(module, aliases, func.value_ty(*lhs), out);
            let _ = write!(out, " %v{}, %v{}", num.val(*lhs), num.val(*rhs));
        }
        InstKind::Unary { op, operand } => {
            let _ = write!(out, "{} ", op.name());
            write_type(module, aliases, func.value_ty(*operand), out);
            let _ = write!(out, " %v{}", num.val(*operand));
        }
        InstKind::Cmp { op, lhs, rhs } => {
            let _ = write!(out, "cmp.{} ", op.name());
            write_type(module, aliases, func.value_ty(*lhs), out);
            let _ = write!(out, " %v{}, %v{}", num.val(*lhs), num.val(*rhs));
        }
        InstKind::Select {
            cond,
            then_val,
            else_val,
        } => {
            out.push_str("select ");
            write_type(module, aliases, func.value_ty(*then_val), out);
            let _ = write!(
                out,
                " %v{}, %v{}, %v{}",
                num.val(*cond),
                num.val(*then_val),
                num.val(*else_val)
            );
        }
        InstKind::Cast { op, val, to } => {
            let _ = write!(out, "{} %v{} to ", op.name(), num.val(*val));
            write_type(module, aliases, *to, out);
        }
        InstKind::SizeOf { ty, result_ty } => {
            out.push_str("sizeof ");
            write_type(module, aliases, *ty, out);
            out.push_str(" as ");
            write_type(module, aliases, *result_ty, out);
        }
        InstKind::AlignOf { ty, result_ty } => {
            out.push_str("alignof ");
            write_type(module, aliases, *ty, out);
            out.push_str(" as ");
            write_type(module, aliases, *result_ty, out);
        }
        InstKind::StackAddr(slot) => {
            let _ = write!(out, "stack_addr %s{}", slot.raw());
        }
        InstKind::GlobalAddr(gid) => {
            let name = module
                .resolve(module.global(*gid).name)
                .unwrap_or("<invalid>");
            out.push_str("global_addr ");
            write_global_name(name, out);
        }
        InstKind::FuncAddr(fid) => {
            let name = module
                .resolve(module.func(*fid).name)
                .unwrap_or("<invalid>");
            out.push_str("func_addr ");
            write_global_name(name, out);
        }
        InstKind::Alloca { ty, count, align } => {
            out.push_str("alloca ");
            write_type(module, aliases, *ty, out);
            let _ = write!(out, ", %v{}", num.val(*count));
            if let Some(a) = align {
                let _ = write!(out, ", align {a}");
            }
        }
        InstKind::StackSave => out.push_str("stack_save"),
        InstKind::StackRestore(ptr) => {
            let _ = write!(out, "stack_restore %v{}", num.val(*ptr));
        }
        InstKind::FieldAddr {
            base,
            record_ty,
            field,
        } => {
            let _ = write!(out, "field_addr %v{}, ", num.val(*base));
            write_type(module, aliases, *record_ty, out);
            let _ = write!(out, ", {field}");
        }
        InstKind::ElemAddr {
            base,
            elem_ty,
            index,
        } => {
            let _ = write!(out, "elem_addr %v{}, ", num.val(*base));
            write_type(module, aliases, *elem_ty, out);
            let _ = write!(out, ", %v{}", num.val(*index));
        }
        InstKind::Load { ptr, ty, flags } => {
            out.push_str("load ");
            write_type(module, aliases, *ty, out);
            let _ = write!(out, ", %v{}", num.val(*ptr));
            if flags.volatile {
                out.push_str(", volatile");
            }
            if let Some(a) = flags.align {
                let _ = write!(out, ", align {a}");
            }
        }
        InstKind::Store { ptr, val, flags } => {
            out.push_str("store ");
            write_type(module, aliases, func.value_ty(*val), out);
            let _ = write!(out, " %v{}, %v{}", num.val(*val), num.val(*ptr));
            if flags.volatile {
                out.push_str(", volatile");
            }
            if let Some(a) = flags.align {
                let _ = write!(out, ", align {a}");
            }
        }
        InstKind::AtomicLoad { ptr, ty, ordering } => {
            let _ = write!(out, "atomic_load {} ", ordering.name());
            write_type(module, aliases, *ty, out);
            let _ = write!(out, ", %v{}", num.val(*ptr));
        }
        InstKind::AtomicStore { ptr, val, ordering } => {
            let _ = write!(out, "atomic_store {} ", ordering.name());
            write_type(module, aliases, func.value_ty(*val), out);
            let _ = write!(out, " %v{}, %v{}", num.val(*val), num.val(*ptr));
        }
        InstKind::AtomicRmw {
            op,
            ptr,
            val,
            ordering,
        } => {
            let _ = write!(out, "atomic_rmw {} {} ", op.name(), ordering.name());
            write_type(module, aliases, func.value_ty(*val), out);
            let _ = write!(out, " %v{}, %v{}", num.val(*ptr), num.val(*val));
        }
        InstKind::AtomicCmpXchg {
            ptr,
            expected,
            desired,
            success,
            failure,
            weak,
        } => {
            out.push_str("atomic_cmpxchg ");
            if *weak {
                out.push_str("weak ");
            }
            let _ = write!(out, "{} {} ", success.name(), failure.name());
            write_type(module, aliases, func.value_ty(*expected), out);
            let _ = write!(
                out,
                " %v{}, %v{}, %v{}",
                num.val(*ptr),
                num.val(*expected),
                num.val(*desired)
            );
        }
        InstKind::Fence { ordering } => {
            let _ = write!(out, "fence {}", ordering.name());
        }
        InstKind::ExtractValue { agg, index } => {
            let _ = write!(out, "extract_value %v{}, {index}", num.val(*agg));
        }
        InstKind::InsertValue { agg, val, index } => {
            let _ = write!(
                out,
                "insert_value %v{}, %v{}, {index}",
                num.val(*agg),
                num.val(*val)
            );
        }
        InstKind::VecSplat { val, lanes } => {
            let _ = write!(out, "vec_splat %v{}, {lanes}", num.val(*val));
        }
        InstKind::VecExtract { vec, lane } => {
            let _ = write!(out, "vec_extract %v{}, %v{}", num.val(*vec), num.val(*lane));
        }
        InstKind::VecInsert { vec, val, lane } => {
            let _ = write!(
                out,
                "vec_insert %v{}, %v{}, %v{}",
                num.val(*vec),
                num.val(*val),
                num.val(*lane)
            );
        }
        InstKind::VecShuffle { lhs, rhs, mask } => {
            let _ = write!(
                out,
                "vec_shuffle %v{}, %v{}, [",
                num.val(*lhs),
                num.val(*rhs)
            );
            for (idx, lane) in mask.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                let _ = write!(out, "{lane}");
            }
            out.push(']');
        }
        InstKind::Call { callee, args, tail } => {
            if *tail {
                out.push_str("tail ");
            }
            write_callee(module, aliases, num, "call", *callee, args, out);
        }
        InstKind::CallIntrinsic { intrinsic, args } => {
            out.push_str("intrinsic @mir.");
            out.push_str(intrinsic.name());
            match intrinsic {
                Intrinsic::VaArg { ty } => {
                    out.push('<');
                    write_type(module, aliases, *ty, out);
                    out.push('>');
                }
                Intrinsic::BitFieldLoad {
                    record_ty, field, ..
                }
                | Intrinsic::BitFieldStore {
                    record_ty, field, ..
                } => {
                    out.push('<');
                    write_type(module, aliases, *record_ty, out);
                    let _ = write!(out, ", {field}>");
                }
                _ => {}
            }
            write_val_args(num, args, out);
            if let Some(res) = result {
                out.push_str(" -> ");
                write_type(module, aliases, func.value_ty(res), out);
            }
        }
    }
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "fmt::Write for String is infallible"
)]
fn write_callee(
    module: &MirModule,
    aliases: &TypeAliasPlan,
    num: &FuncNumbering,
    kw: &str,
    callee: Callee,
    args: &[ValueId],
    out: &mut String,
) {
    match callee {
        Callee::Direct(fid) => {
            let name = module.resolve(module.func(fid).name).unwrap_or("<invalid>");
            let _ = write!(out, "{kw} ");
            write_global_name(name, out);
            write_val_args(num, args, out);
        }
        Callee::Indirect { ptr, sig } => {
            let _ = write!(out, "{kw}_indirect %v{} : ", num.val(ptr));
            write_type(module, aliases, sig, out);
            write_val_args(num, args, out);
        }
    }
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "fmt::Write for String is infallible"
)]
fn write_val_args(num: &FuncNumbering, args: &[ValueId], out: &mut String) {
    out.push('(');
    for (idx, &v) in args.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "%v{}", num.val(v));
    }
    out.push(')');
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "fmt::Write for String is infallible"
)]
fn write_target(num: &FuncNumbering, target: &BlockTarget, out: &mut String) {
    let _ = write!(out, "bb{}", num.block(target.block));
    if !target.args.is_empty() {
        write_val_args(num, &target.args, out);
    }
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "fmt::Write for String is infallible"
)]
fn write_terminator(
    module: &MirModule,
    aliases: &TypeAliasPlan,
    num: &FuncNumbering,
    term: &Terminator,
    out: &mut String,
) {
    match term {
        Terminator::Jump(target) => {
            out.push_str("jump ");
            write_target(num, target, out);
        }
        Terminator::Branch {
            cond,
            then_target,
            else_target,
        } => {
            let _ = write!(out, "br %v{}, ", num.val(*cond));
            write_target(num, then_target, out);
            out.push_str(", ");
            write_target(num, else_target, out);
        }
        Terminator::Switch {
            scrutinee,
            default,
            cases,
        } => {
            let _ = write!(out, "switch %v{}, default ", num.val(*scrutinee));
            write_target(num, default, out);
            out.push_str(", [");
            for (idx, (key, target)) in cases.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                let _ = write!(out, "{key} => ");
                write_target(num, target, out);
            }
            out.push(']');
        }
        Terminator::Return(None) => out.push_str("ret"),
        Terminator::Return(Some(val)) => {
            let _ = write!(out, "ret %v{}", num.val(*val));
        }
        Terminator::ReturnCall { callee, args } => {
            write_callee(module, aliases, num, "return_call", *callee, args, out);
        }
        Terminator::Invoke {
            callee,
            args,
            normal,
            unwind,
        } => {
            write_callee(module, aliases, num, "invoke", *callee, args, out);
            out.push_str(" -> ");
            write_target(num, normal, out);
            out.push_str(" unwind ");
            write_target(num, unwind, out);
        }
        Terminator::Resume {
            exception,
            selector,
        } => {
            let _ = write!(
                out,
                "resume %v{}, %v{}",
                num.val(*exception),
                num.val(*selector)
            );
        }
        Terminator::Throw {
            exception,
            selector,
        } => {
            let _ = write!(
                out,
                "throw %v{}, %v{}",
                num.val(*exception),
                num.val(*selector)
            );
        }
        Terminator::Trap { code } => {
            let _ = write!(out, "trap {code}");
        }
        Terminator::Unreachable => out.push_str("unreachable"),
    }
}

fn write_type(module: &MirModule, aliases: &TypeAliasPlan, id: MirTypeId, out: &mut String) {
    write_type_inner(module, id, Some(aliases), false, out);
}

#[expect(
    clippy::let_underscore_must_use,
    clippy::too_many_lines,
    reason = "fmt::Write for String is infallible; iterative explicit-stack type emitter covers all MirType variants with alias and cycle guards"
)]
fn write_type_inner(
    module: &MirModule,
    id: MirTypeId,
    aliases: Option<&TypeAliasPlan>,
    expand_root_alias: bool,
    out: &mut String,
) {
    enum TypeEmit {
        Type { id: MirTypeId, allow_alias: bool },
        LeaveType(MirTypeId),
        Str(&'static str),
        ArraySuffix(u64),
        FieldName(stratum_arena::Symbol),
        BitWidth(u32),
    }

    let mut active: HashSet<MirTypeId> = HashSet::default();
    let mut stack: Vec<TypeEmit> = vec![TypeEmit::Type {
        id,
        allow_alias: !expand_root_alias,
    }];
    while let Some(item) = stack.pop() {
        match item {
            TypeEmit::Str(s) => out.push_str(s),
            TypeEmit::ArraySuffix(len) => {
                let _ = write!(out, "; {len}]");
            }
            TypeEmit::FieldName(fname) => {
                write_escaped_string(module.resolve(fname).unwrap_or(""), out);
                out.push_str(": ");
            }
            TypeEmit::BitWidth(bw) => {
                let _ = write!(out, " : {bw}");
            }
            TypeEmit::LeaveType(tid) => {
                let _ = active.remove(&tid);
            }
            TypeEmit::Type {
                id: tid,
                allow_alias,
            } => {
                if !active.insert(tid) {
                    let _ = write!(out, "<cycle type #{}>", tid.raw());
                    continue;
                }
                if allow_alias
                    && let Some(plan) = aliases
                    && let Some(alias_idx) = plan.alias_of(tid)
                {
                    let _ = active.remove(&tid);
                    let _ = write!(out, "%t{alias_idx}");
                    continue;
                }
                stack.push(TypeEmit::LeaveType(tid));
                let Some(ty) = module.get_ty(tid) else {
                    let _ = write!(out, "<invalid type #{}>", tid.raw());
                    continue;
                };
                match ty {
                    MirType::Void => out.push_str("void"),
                    MirType::Ptr => out.push_str("ptr"),
                    MirType::Int(bits) => {
                        let _ = write!(out, "{bits}");
                    }
                    MirType::Float(kind) => out.push_str(kind.name()),
                    MirType::Vector { elem, lanes } => {
                        let _ = write!(out, "vec<{lanes} x ");
                        stack.push(TypeEmit::Str(">"));
                        stack.push(TypeEmit::Type {
                            id: *elem,
                            allow_alias: true,
                        });
                    }
                    MirType::Array { elem, len } => {
                        out.push('[');
                        stack.push(TypeEmit::ArraySuffix(*len));
                        stack.push(TypeEmit::Type {
                            id: *elem,
                            allow_alias: true,
                        });
                    }
                    MirType::Struct {
                        name,
                        fields,
                        packed,
                    } => {
                        if *packed {
                            out.push_str("packed ");
                        }
                        out.push_str("struct");
                        if let Some(n) = name {
                            out.push(' ');
                            write_escaped_string(module.resolve(*n).unwrap_or(""), out);
                        }
                        out.push_str(" { ");
                        stack.push(TypeEmit::Str(" }"));
                        for (idx, f) in fields.iter().enumerate().rev() {
                            if let Some(bw) = f.bit_width {
                                stack.push(TypeEmit::BitWidth(bw));
                            }
                            stack.push(TypeEmit::Type {
                                id: f.ty,
                                allow_alias: true,
                            });
                            if let Some(fname) = f.name {
                                stack.push(TypeEmit::FieldName(fname));
                            }
                            if idx > 0 {
                                stack.push(TypeEmit::Str(", "));
                            }
                        }
                    }
                    MirType::Union { name, fields } => {
                        out.push_str("union");
                        if let Some(n) = name {
                            out.push(' ');
                            write_escaped_string(module.resolve(*n).unwrap_or(""), out);
                        }
                        out.push_str(" { ");
                        stack.push(TypeEmit::Str(" }"));
                        for (idx, f) in fields.iter().enumerate().rev() {
                            if let Some(bw) = f.bit_width {
                                stack.push(TypeEmit::BitWidth(bw));
                            }
                            stack.push(TypeEmit::Type {
                                id: f.ty,
                                allow_alias: true,
                            });
                            if let Some(fname) = f.name {
                                stack.push(TypeEmit::FieldName(fname));
                            }
                            if idx > 0 {
                                stack.push(TypeEmit::Str(", "));
                            }
                        }
                    }
                    MirType::Func {
                        params,
                        ret,
                        variadic,
                    } => {
                        out.push_str("fn(");
                        stack.push(TypeEmit::Type {
                            id: *ret,
                            allow_alias: true,
                        });
                        stack.push(TypeEmit::Str(") -> "));
                        if *variadic {
                            stack.push(TypeEmit::Str("..."));
                            if !params.is_empty() {
                                stack.push(TypeEmit::Str(", "));
                            }
                        }
                        for (idx, &p) in params.iter().enumerate().rev() {
                            stack.push(TypeEmit::Type {
                                id: p,
                                allow_alias: true,
                            });
                            if idx > 0 {
                                stack.push(TypeEmit::Str(", "));
                            }
                        }
                    }
                }
            }
        }
    }
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "fmt::Write for String is infallible"
)]
fn write_const(module: &MirModule, aliases: &TypeAliasPlan, val: &ConstValue, out: &mut String) {
    enum ConstEmit<'a> {
        Const(&'a ConstValue),
        Str(&'static str),
    }

    let mut stack: Vec<ConstEmit<'_>> = vec![ConstEmit::Const(val)];
    while let Some(item) = stack.pop() {
        match item {
            ConstEmit::Str(s) => out.push_str(s),
            ConstEmit::Const(cv) => match cv {
                ConstValue::Int { bits, value } => {
                    let _ = write!(out, "{bits} {value}");
                }
                ConstValue::Float32(bits) => {
                    let _ = write!(out, "f32 0x{bits:08x}");
                }
                ConstValue::Float64(bits) => {
                    let _ = write!(out, "f64 0x{bits:016x}");
                }
                ConstValue::Float128(bits) => {
                    let _ = write!(out, "f128 0x{bits:032x}");
                }
                ConstValue::NullPtr => out.push_str("null"),
                ConstValue::Zero(ty) => {
                    out.push_str("zero ");
                    write_type(module, aliases, *ty, out);
                }
                ConstValue::Undef(ty) => {
                    out.push_str("undef ");
                    write_type(module, aliases, *ty, out);
                }
                ConstValue::FuncAddr(fid) => {
                    let name = module
                        .resolve(module.func(*fid).name)
                        .unwrap_or("<invalid>");
                    out.push_str("func_addr ");
                    write_global_name(name, out);
                }
                ConstValue::GlobalAddr { global, offset } => {
                    let name = module
                        .resolve(module.global(*global).name)
                        .unwrap_or("<invalid>");
                    out.push_str("global_addr ");
                    write_global_name(name, out);
                    if *offset != 0 {
                        let _ = write!(out, " + {offset}");
                    }
                }
                ConstValue::Aggregate { ty, elements } => {
                    out.push_str("agg ");
                    write_type(module, aliases, *ty, out);
                    out.push_str(" { ");
                    stack.push(ConstEmit::Str(" }"));
                    for (idx, elem) in elements.iter().enumerate().rev() {
                        stack.push(ConstEmit::Const(elem));
                        if idx > 0 {
                            stack.push(ConstEmit::Str(", "));
                        }
                    }
                }
                ConstValue::Union { ty, field, value } => {
                    out.push_str("agg ");
                    write_type(module, aliases, *ty, out);
                    let _ = write!(out, " {{ #{field}: ");
                    stack.push(ConstEmit::Str(" }"));
                    stack.push(ConstEmit::Const(value));
                }
                ConstValue::Bytes(bytes) => {
                    out.push_str("bytes ");
                    write_escaped_bytes(bytes, out);
                }
            },
        }
    }
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "fmt::Write for String is infallible"
)]
fn write_span_suffix(span: Span, out: &mut String) {
    if span != synthetic_span() {
        let _ = write!(
            out,
            " !span {}:{:?}..{:?}",
            span.file().raw(),
            span.start(),
            span.end()
        );
    }
}

fn topo_sort_scopes(dbg: &MirDebugInfo) -> Vec<(ScopeId, DebugScope)> {
    let mut visited = HashSet::default();
    let mut order = Vec::new();
    for (sid, _) in dbg.scopes() {
        if visited.contains(&sid) {
            continue;
        }
        let mut chain = Vec::new();
        let mut cur = Some(sid);
        while let Some(s) = cur {
            if let Some(sc) = dbg.scope(s)
                && visited.insert(s)
            {
                chain.push((s, *sc));
                cur = sc.parent;
            } else {
                break;
            }
        }
        chain.reverse();
        order.extend(chain);
    }
    order
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "fmt::Write for String is infallible"
)]
fn write_debug_info(
    module: &MirModule,
    func_nums: &HashMap<FuncId, FuncNumbering>,
    out: &mut String,
) {
    let dbg = module.debug();
    let scopes = topo_sort_scopes(dbg);
    let mut scope_nums: HashMap<ScopeId, usize> = HashMap::default();
    for (idx, &(sid, _)) in scopes.iter().enumerate() {
        scope_nums.insert(sid, idx);
    }
    for (sid, scope) in scopes {
        let _ = write!(out, "!scope #{}", scope_nums.index(&sid));
        if let Some(parent) = scope.parent {
            let fallback = parent.raw() as usize;
            let pnum = scope_nums.get(&parent).copied().unwrap_or(fallback);
            let _ = write!(out, " parent=#{pnum}");
        }
        let _ = writeln!(
            out,
            " span={}:{}..{}",
            scope.span.file().raw(),
            scope.span.start(),
            scope.span.end()
        );
    }
    for (vid, var) in dbg.vars() {
        let _ = write!(out, "!var #{} ", vid.raw());
        write_escaped_string(module.resolve(var.name).unwrap_or(""), out);
        let fname = module
            .resolve(module.func(var.func).name)
            .unwrap_or("<invalid>");
        out.push_str(" func=");
        write_global_name(fname, out);
        if let Some(scope) = var.scope {
            let fallback = scope.raw() as usize;
            let snum = scope_nums.get(&scope).copied().unwrap_or(fallback);
            let _ = write!(out, " scope=#{snum}");
        }
        let _ = write!(
            out,
            " span={}:{}..{}",
            var.span.file().raw(),
            var.span.start(),
            var.span.end()
        );
        if let Some(hint) = &var.type_hint {
            out.push_str(" type=");
            write_type_hint(module, hint, out);
        }
        out.push('\n');
    }
    for binding in dbg.bindings() {
        match binding.location {
            DebugLocation::Slot(slot) => {
                let _ = writeln!(out, "!bind #{} slot=%s{}", binding.var.raw(), slot.raw());
            }
            DebugLocation::Value(val) => {
                if let Some(var) = dbg.var(binding.var) {
                    let num = func_nums.index(&var.func);
                    if num.has_val(val) {
                        let _ =
                            writeln!(out, "!bind #{} val=%v{}", binding.var.raw(), num.val(val));
                    }
                }
            }
        }
    }
    for (fid, func) in module.funcs() {
        let fname = module.resolve(func.name).unwrap_or("<invalid>");
        if let Some(hints) = dbg.func_param_hints(fid) {
            out.push_str("!func_param_hints ");
            write_global_name(fname, out);
            out.push_str(" [");
            for (idx, hint) in hints.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                match hint {
                    Some(h) => write_type_hint(module, h, out),
                    None => out.push('_'),
                }
            }
            out.push_str("]\n");
        }
        if let Some(ret_hint) = dbg.func_ret_hint(fid) {
            out.push_str("!func_ret_hint ");
            write_global_name(fname, out);
            out.push(' ');
            write_type_hint(module, ret_hint, out);
            out.push('\n');
        }
    }
    for (gid, global) in module.globals() {
        if let Some(hint) = dbg.global_hint(gid) {
            let gname = module.resolve(global.name).unwrap_or("<invalid>");
            out.push_str("!global_hint ");
            write_global_name(gname, out);
            out.push(' ');
            write_type_hint(module, hint, out);
            out.push('\n');
        }
    }
}

fn is_bare_global_ident(name: &str) -> bool {
    !name.is_empty()
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b == b'.')
}

fn write_global_name(name: &str, out: &mut String) {
    out.push('@');
    if is_bare_global_ident(name) {
        out.push_str(name);
    } else {
        write_escaped_string(name, out);
    }
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "fmt::Write for String is infallible"
)]
fn write_type_hint(module: &MirModule, hint: &SourceTypeHint, out: &mut String) {
    enum HintEmit<'a> {
        Hint(&'a SourceTypeHint),
        Str(&'static str),
        ArrayLen(u64),
    }

    let mut stack: Vec<HintEmit<'_>> = vec![HintEmit::Hint(hint)];
    while let Some(item) = stack.pop() {
        match item {
            HintEmit::Str(s) => out.push_str(s),
            HintEmit::ArrayLen(len) => {
                let _ = write!(out, "; {len}");
            }
            HintEmit::Hint(h) => match h {
                SourceTypeHint::Void => out.push_str("void"),
                SourceTypeHint::Bool => out.push_str("bool"),
                SourceTypeHint::SignedInt(w) => {
                    let _ = write!(out, "si{w}");
                }
                SourceTypeHint::UnsignedInt(w) => {
                    let _ = write!(out, "ui{w}");
                }
                SourceTypeHint::Float(bits) => {
                    let _ = write!(out, "f{bits}");
                }
                SourceTypeHint::Pointer(inner) => {
                    out.push('*');
                    stack.push(HintEmit::Hint(inner));
                }
                SourceTypeHint::Array { element, length } => {
                    out.push('[');
                    stack.push(HintEmit::Str("]"));
                    if let Some(len) = length {
                        stack.push(HintEmit::ArrayLen(*len));
                    }
                    stack.push(HintEmit::Hint(element));
                }
                SourceTypeHint::Struct(name) => write_tag_hint(module, "struct", *name, out),
                SourceTypeHint::Union(name) => write_tag_hint(module, "union", *name, out),
                SourceTypeHint::Enum(name) => write_tag_hint(module, "enum", *name, out),
                SourceTypeHint::Func {
                    params,
                    ret,
                    variadic,
                } => {
                    out.push_str("fn(");
                    stack.push(HintEmit::Hint(ret));
                    stack.push(HintEmit::Str(") -> "));
                    if *variadic {
                        stack.push(HintEmit::Str("..."));
                        if !params.is_empty() {
                            stack.push(HintEmit::Str(", "));
                        }
                    }
                    for (idx, p) in params.iter().enumerate().rev() {
                        stack.push(HintEmit::Hint(p));
                        if idx > 0 {
                            stack.push(HintEmit::Str(", "));
                        }
                    }
                }
            },
        }
    }
}

fn write_tag_hint(
    module: &MirModule,
    kw: &str,
    name: Option<stratum_arena::Symbol>,
    out: &mut String,
) {
    out.push_str(kw);
    out.push('(');
    if let Some(n) = name {
        write_escaped_string(module.resolve(n).unwrap_or(""), out);
    }
    out.push(')');
}

fn write_escaped_string(text: &str, out: &mut String) {
    write_escaped_bytes(text.as_bytes(), out);
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "fmt::Write for String is infallible"
)]
fn write_escaped_bytes(bytes: &[u8], out: &mut String) {
    out.push('"');
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(char::from(b)),
            other => {
                let _ = write!(out, "\\x{other:02x}");
            }
        }
    }
    out.push('"');
}
