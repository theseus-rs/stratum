//! Deterministic canonical textual printer for [`LirModule`].

use crate::alloc_prelude::*;
use crate::debug::LirDebugLocation;
use crate::inst::{
    AddrMode, Allocation, CallArg, CallRet, LirCallee, LirDataItem, LirInstKind, LirSymbolRef,
    LirTerm, VReg,
};
use crate::model::{LirFunction, LirModule};
use crate::target::{AbiLocation, LirTarget, PhysReg, RegRole};
use core::fmt::Write as _;
use stratum_diagnostics::Span;

impl LirModule {
    /// Renders this module in canonical textual LIR including spans and debug provenance.
    #[must_use]
    pub fn dump(&self) -> String {
        dump_module(self, true)
    }

    /// Renders this module in compact textual LIR omitting `!span` and debug records.
    #[must_use]
    pub fn dump_compact(&self) -> String {
        dump_module(self, false)
    }
}

fn sym_str(module: &LirModule, sym: stratum_arena::Symbol) -> &str {
    module.resolve(sym).unwrap_or("?")
}

fn fmt_span(out: &mut String, span: Span, include_provenance: bool) {
    if include_provenance {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "fmt::Write for String is infallible"
        )]
        let _ = write!(
            out,
            " !span {}:{}-{}",
            span.file().raw(),
            span.start(),
            span.end()
        );
    }
}

fn fmt_phys(target: LirTarget, reg: PhysReg) -> String {
    target.reg_name(reg).map_or_else(
        || format!("{}{}", reg.class.name(), reg.index),
        String::from,
    )
}

fn fmt_abi_loc(target: LirTarget, loc: AbiLocation) -> String {
    match loc {
        AbiLocation::Reg(r) => format!("@{}", fmt_phys(target, r)),
        AbiLocation::Stack(off) => format!("[sp+{off}]"),
    }
}

fn fmt_role(target: LirTarget, role: RegRole) -> String {
    match role {
        RegRole::General => "general".to_string(),
        RegRole::Arg(i) => format!("arg({i})"),
        RegRole::Ret(i) => format!("ret({i})"),
        RegRole::Fixed(r) => format!("fixed(@{})", fmt_phys(target, r)),
    }
}

fn fmt_vreg(v: VReg) -> String {
    format!("%v{}", v.index())
}

fn fmt_quoted(text: &str) -> String {
    let mut out = String::from("\"");
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn fmt_hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "fmt::Write for String is infallible"
        )]
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn fmt_call_args(target: LirTarget, args: &[CallArg]) -> String {
    let parts: Vec<String> = args
        .iter()
        .map(|a| format!("{} {}", fmt_vreg(a.vreg), fmt_abi_loc(target, a.loc)))
        .collect();
    parts.join(", ")
}

fn fmt_call_rets(target: LirTarget, rets: &[CallRet]) -> String {
    let parts: Vec<String> = rets
        .iter()
        .map(|r| format!("{} {}", fmt_vreg(r.vreg), fmt_abi_loc(target, r.loc)))
        .collect();
    parts.join(", ")
}

fn fmt_addr(module: &LirModule, addr: AddrMode) -> String {
    match addr {
        AddrMode::BaseOffset { base, offset } => format!("[{} + {offset}]", fmt_vreg(base)),
        AddrMode::FrameOffset { slot, offset } => format!("[%s{} + {offset}]", slot.index()),
        AddrMode::GlobalOffset { global, offset } => {
            let name = sym_str(module, module.global(global).name);
            format!("[@{name} + {offset}]")
        }
    }
}

fn fmt_callee(module: &LirModule, callee: LirCallee) -> String {
    match callee {
        LirCallee::Direct(fid) => format!("@{}", sym_str(module, module.func(fid).name)),
        LirCallee::Indirect(v) => fmt_vreg(v),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "formats all LIR module sections, globals, functions, instructions, and debug records"
)]
#[expect(
    clippy::let_underscore_must_use,
    reason = "fmt::Write for String is infallible"
)]
fn dump_module(module: &LirModule, include_provenance: bool) -> String {
    let target = module.target();
    let mut out = String::new();
    let _ = writeln!(out, "target {}", target.name());
    let _ = writeln!(out, "stage {}", module.stage().name());

    for (_, global) in module.globals() {
        let name = sym_str(module, global.name);
        let _ = write!(
            out,
            "global {} {} align {} size {} @{name}",
            global.linkage.name(),
            global.section.name(),
            global.align,
            global.size
        );
        if let Some(items) = &global.items {
            out.push_str(" = [");
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                match item {
                    LirDataItem::Bytes(b) => {
                        let _ = write!(out, "bytes {}", fmt_hex_bytes(b));
                    }
                    LirDataItem::Zero(n) => {
                        let _ = write!(out, "zero {n}");
                    }
                    LirDataItem::Reloc {
                        target: sym_ref,
                        addend,
                        width,
                    } => {
                        let (kind, sname) = match *sym_ref {
                            LirSymbolRef::Global(gid) => {
                                ("global", sym_str(module, module.global(gid).name))
                            }
                            LirSymbolRef::Func(fid) => {
                                ("func", sym_str(module, module.func(fid).name))
                            }
                        };
                        let _ = write!(out, "reloc {kind} @{sname} {addend} width {width}");
                    }
                }
            }
            out.push(']');
        }
        fmt_span(&mut out, global.span, include_provenance);
        out.push('\n');
    }

    for (_, func) in module.funcs() {
        out.push('\n');
        dump_function(&mut out, module, func, include_provenance);
    }

    if include_provenance && !module.debug().is_empty() {
        out.push('\n');
        for (sid, scope) in module.debug().scopes() {
            let _ = write!(out, "!scope {} parent ", sid.index());
            match scope.parent {
                Some(p) => {
                    let _ = write!(out, "{}", p.index());
                }
                None => out.push_str("none"),
            }
            let _ = writeln!(
                out,
                " span {}:{}-{}",
                scope.span.file().raw(),
                scope.span.start(),
                scope.span.end()
            );
        }
        for (vid, var) in module.debug().vars() {
            let vname = sym_str(module, var.name);
            let fname = sym_str(module, module.func(var.func).name);
            let _ = write!(
                out,
                "!var {} {} func @{fname} scope ",
                vid.index(),
                fmt_quoted(vname)
            );
            match var.scope {
                Some(s) => {
                    let _ = write!(out, "{}", s.index());
                }
                None => out.push_str("none"),
            }
            let _ = writeln!(
                out,
                " span {}:{}-{}",
                var.span.file().raw(),
                var.span.start(),
                var.span.end()
            );
        }
        for binding in module.debug().bindings() {
            let _ = write!(out, "!bind {} ", binding.var.index());
            match binding.location {
                LirDebugLocation::FrameSlot(s) => {
                    let _ = writeln!(out, "slot %s{}", s.index());
                }
                LirDebugLocation::VReg(v) => {
                    let _ = writeln!(out, "vreg {}", fmt_vreg(v));
                }
                LirDebugLocation::PhysReg(r) => {
                    let _ = writeln!(out, "phys @{}", fmt_phys(target, r));
                }
                LirDebugLocation::FrameOffset(off) => {
                    let _ = writeln!(out, "fpoff {off}");
                }
            }
        }
    }

    out
}

#[expect(
    clippy::too_many_lines,
    clippy::let_underscore_must_use,
    reason = "formats function header, frame, slots, vregs, blocks, and instructions; fmt::Write for String is infallible"
)]
fn dump_function(
    out: &mut String,
    module: &LirModule,
    func: &LirFunction,
    include_provenance: bool,
) {
    let target = module.target();
    let name = sym_str(module, func.name);
    let head = if func.is_declaration() {
        "decl"
    } else {
        "func"
    };
    let _ = write!(out, "{head} {} @{name}(", func.linkage.name());
    for (idx, param) in func.params.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let ty = func.vreg(param.vreg).ty;
        let _ = write!(
            out,
            "{ty} {} {}",
            fmt_vreg(param.vreg),
            fmt_abi_loc(target, param.loc)
        );
    }
    if func.variadic {
        if !func.params.is_empty() {
            out.push_str(", ");
        }
        out.push_str("...");
    }
    out.push_str(") -> (");
    for (idx, ret) in func.returns.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{} {}", ret.ty, fmt_abi_loc(target, ret.loc));
    }
    out.push(')');
    fmt_span(out, func.span, include_provenance);
    if func.is_declaration() {
        out.push('\n');
        return;
    }
    out.push_str(" {\n");

    let saved_names: Vec<String> = func
        .frame
        .saved_regs
        .iter()
        .map(|&r| format!("@{}", fmt_phys(target, r)))
        .collect();
    let _ = writeln!(
        out,
        "  frame total {} outgoing {} dyn {} calls {} saved [{}]",
        func.frame.total_size,
        func.frame.outgoing_arg_size,
        u8::from(func.frame.has_dynamic_alloca),
        u8::from(func.frame.has_calls),
        saved_names.join(", ")
    );

    for (sid, slot) in func.frame.iter() {
        let _ = write!(
            out,
            "  slot %s{} {} size {} align {}",
            sid.index(),
            slot.role.name(),
            slot.size,
            slot.align
        );
        if let Some(off) = slot.fp_offset {
            let _ = write!(out, " fp {off}");
        }
        if let Some(sname) = slot.name {
            let _ = write!(out, " name {}", fmt_quoted(sym_str(module, sname)));
        }
        fmt_span(out, slot.span, include_provenance);
        out.push('\n');
    }

    for (vid, vdata) in &func.vregs {
        let _ = write!(
            out,
            "  vreg %v{} : {} role {}",
            vid.index(),
            vdata.ty,
            fmt_role(target, vdata.role)
        );
        if let Some(alloc) = vdata.assigned {
            match alloc {
                Allocation::Reg(r) => {
                    let _ = write!(out, " alloc @{}", fmt_phys(target, r));
                }
                Allocation::Stack(s) => {
                    let _ = write!(out, " alloc %s{}", s.index());
                }
            }
        }
        out.push('\n');
    }

    for (bid, block) in &func.blocks {
        let _ = write!(out, "  bb{}", bid.index());
        if let Some(bname) = block.name {
            let _ = write!(out, " {}", fmt_quoted(sym_str(module, bname)));
        }
        fmt_span(out, block.span, include_provenance);
        out.push_str(":\n");
        for &iid in &block.insts {
            let inst = func.inst(iid);
            out.push_str("    ");
            dump_inst(out, module, &inst.kind);
            fmt_span(out, inst.span, include_provenance);
            out.push('\n');
        }
        if let Some(term) = &block.terminator {
            out.push_str("    ");
            dump_term(out, module, term);
            out.push('\n');
        }
    }

    out.push_str("}\n");
}

#[expect(
    clippy::too_many_lines,
    reason = "exhaustively formats every LIR instruction variant"
)]
#[expect(
    clippy::let_underscore_must_use,
    reason = "fmt::Write for String is infallible"
)]
fn dump_inst(out: &mut String, module: &LirModule, kind: &LirInstKind) {
    let target = module.target();
    match kind {
        LirInstKind::ConstInt { dst, value } => {
            let _ = write!(out, "const.int {}, {value}", fmt_vreg(*dst));
        }
        LirInstKind::ConstFloat32 { dst, bits } => {
            let _ = write!(out, "const.f32 {}, 0x{bits:08x}", fmt_vreg(*dst));
        }
        LirInstKind::ConstFloat64 { dst, bits } => {
            let _ = write!(out, "const.f64 {}, 0x{bits:016x}", fmt_vreg(*dst));
        }
        LirInstKind::FrameAddr { dst, slot } => {
            let _ = write!(out, "frame_addr {}, %s{}", fmt_vreg(*dst), slot.index());
        }
        LirInstKind::GlobalAddr { dst, global } => {
            let gname = sym_str(module, module.global(*global).name);
            let _ = write!(out, "global_addr {}, @{gname}", fmt_vreg(*dst));
        }
        LirInstKind::FuncAddr { dst, func } => {
            let fname = sym_str(module, module.func(*func).name);
            let _ = write!(out, "func_addr {}, @{fname}", fmt_vreg(*dst));
        }
        LirInstKind::Move { dst, src } => {
            let _ = write!(out, "mov {}, {}", fmt_vreg(*dst), fmt_vreg(*src));
        }
        LirInstKind::ParallelCopy(pairs) => {
            out.push_str("pcopy [");
            for (i, &(d, s)) in pairs.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                let _ = write!(out, "{} <- {}", fmt_vreg(d), fmt_vreg(s));
            }
            out.push(']');
        }
        LirInstKind::IntBin {
            op,
            width,
            dst,
            lhs,
            rhs,
        } => {
            let _ = write!(
                out,
                "{}.{width} {}, {}, {}",
                op.name(),
                fmt_vreg(*dst),
                fmt_vreg(*lhs),
                fmt_vreg(*rhs)
            );
        }
        LirInstKind::IntUnary {
            op,
            width,
            dst,
            src,
        } => {
            let _ = write!(
                out,
                "{}.{width} {}, {}",
                op.name(),
                fmt_vreg(*dst),
                fmt_vreg(*src)
            );
        }
        LirInstKind::FloatBin {
            op,
            kind: fk,
            dst,
            lhs,
            rhs,
        } => {
            let _ = write!(
                out,
                "{}.{fk} {}, {}, {}",
                op.name(),
                fmt_vreg(*dst),
                fmt_vreg(*lhs),
                fmt_vreg(*rhs)
            );
        }
        LirInstKind::FloatUnary {
            op,
            kind: fk,
            dst,
            src,
        } => {
            let _ = write!(
                out,
                "{}.{fk} {}, {}",
                op.name(),
                fmt_vreg(*dst),
                fmt_vreg(*src)
            );
        }
        LirInstKind::IntCmp {
            pred,
            width,
            dst,
            lhs,
            rhs,
        } => {
            let _ = write!(
                out,
                "icmp.{} {width} {}, {}, {}",
                pred.name(),
                fmt_vreg(*dst),
                fmt_vreg(*lhs),
                fmt_vreg(*rhs)
            );
        }
        LirInstKind::FloatCmp {
            pred,
            kind: fk,
            dst,
            lhs,
            rhs,
        } => {
            let _ = write!(
                out,
                "fcmp.{} {fk} {}, {}, {}",
                pred.name(),
                fmt_vreg(*dst),
                fmt_vreg(*lhs),
                fmt_vreg(*rhs)
            );
        }
        LirInstKind::Select {
            dst,
            cond,
            then_val,
            else_val,
        } => {
            let _ = write!(
                out,
                "select {}, {}, {}, {}",
                fmt_vreg(*dst),
                fmt_vreg(*cond),
                fmt_vreg(*then_val),
                fmt_vreg(*else_val)
            );
        }
        LirInstKind::IntExtend {
            signed,
            from,
            to,
            dst,
            src,
        } => {
            let op = if *signed { "sext" } else { "zext" };
            let _ = write!(
                out,
                "{op}.{from}.{to} {}, {}",
                fmt_vreg(*dst),
                fmt_vreg(*src)
            );
        }
        LirInstKind::IntTrunc { from, to, dst, src } => {
            let _ = write!(
                out,
                "trunc.{from}.{to} {}, {}",
                fmt_vreg(*dst),
                fmt_vreg(*src)
            );
        }
        LirInstKind::FloatCast { from, to, dst, src } => {
            let _ = write!(
                out,
                "fcast.{from}.{to} {}, {}",
                fmt_vreg(*dst),
                fmt_vreg(*src)
            );
        }
        LirInstKind::IntToFloat {
            signed,
            from,
            to,
            dst,
            src,
        } => {
            let op = if *signed { "sitofp" } else { "uitofp" };
            let _ = write!(
                out,
                "{op}.{from}.{to} {}, {}",
                fmt_vreg(*dst),
                fmt_vreg(*src)
            );
        }
        LirInstKind::FloatToInt {
            signed,
            from,
            to,
            dst,
            src,
        } => {
            let op = if *signed { "fptosi" } else { "fptoui" };
            let _ = write!(
                out,
                "{op}.{from}.{to} {}, {}",
                fmt_vreg(*dst),
                fmt_vreg(*src)
            );
        }
        LirInstKind::BitCast { dst, src } => {
            let _ = write!(out, "bitcast {}, {}", fmt_vreg(*dst), fmt_vreg(*src));
        }
        LirInstKind::PtrAdd { dst, base, offset } => {
            let _ = write!(
                out,
                "ptr_add {}, {}, {}",
                fmt_vreg(*dst),
                fmt_vreg(*base),
                fmt_vreg(*offset)
            );
        }
        LirInstKind::PtrAddImm { dst, base, offset } => {
            let _ = write!(
                out,
                "ptr_add_imm {}, {}, {offset}",
                fmt_vreg(*dst),
                fmt_vreg(*base)
            );
        }
        LirInstKind::Load {
            dst,
            addr,
            size,
            volatile,
        } => {
            let vol = if *volatile { ".volatile" } else { "" };
            let _ = write!(
                out,
                "load.{}{vol} {}, {}",
                size.name(),
                fmt_vreg(*dst),
                fmt_addr(module, *addr)
            );
        }
        LirInstKind::Store {
            addr,
            val,
            size,
            volatile,
        } => {
            let vol = if *volatile { ".volatile" } else { "" };
            let _ = write!(
                out,
                "store.{}{vol} {}, {}",
                size.name(),
                fmt_addr(module, *addr),
                fmt_vreg(*val)
            );
        }
        LirInstKind::MemCopy {
            dst,
            src,
            len,
            volatile,
        } => {
            let vol = if *volatile { ".volatile" } else { "" };
            let _ = write!(
                out,
                "memcpy{vol} {}, {}, {}",
                fmt_vreg(*dst),
                fmt_vreg(*src),
                fmt_vreg(*len)
            );
        }
        LirInstKind::MemMove {
            dst,
            src,
            len,
            volatile,
        } => {
            let vol = if *volatile { ".volatile" } else { "" };
            let _ = write!(
                out,
                "memmove{vol} {}, {}, {}",
                fmt_vreg(*dst),
                fmt_vreg(*src),
                fmt_vreg(*len)
            );
        }
        LirInstKind::MemSet {
            dst,
            byte,
            len,
            volatile,
        } => {
            let vol = if *volatile { ".volatile" } else { "" };
            let _ = write!(
                out,
                "memset{vol} {}, {}, {}",
                fmt_vreg(*dst),
                fmt_vreg(*byte),
                fmt_vreg(*len)
            );
        }
        LirInstKind::DynAlloca { dst, bytes, align } => {
            let _ = write!(
                out,
                "dyn_alloca {}, {}, align {align}",
                fmt_vreg(*dst),
                fmt_vreg(*bytes)
            );
        }
        LirInstKind::StackSave { dst } => {
            let _ = write!(out, "stack_save {}", fmt_vreg(*dst));
        }
        LirInstKind::StackRestore { ptr } => {
            let _ = write!(out, "stack_restore {}", fmt_vreg(*ptr));
        }
        LirInstKind::AtomicLoad {
            dst,
            ptr,
            size,
            ordering,
        } => {
            let _ = write!(
                out,
                "atomic_load.{} {} {}, {}",
                size.name(),
                ordering.name(),
                fmt_vreg(*dst),
                fmt_vreg(*ptr)
            );
        }
        LirInstKind::AtomicStore {
            ptr,
            val,
            size,
            ordering,
        } => {
            let _ = write!(
                out,
                "atomic_store.{} {} {}, {}",
                size.name(),
                ordering.name(),
                fmt_vreg(*ptr),
                fmt_vreg(*val)
            );
        }
        LirInstKind::AtomicRmw {
            op,
            dst,
            ptr,
            val,
            size,
            ordering,
        } => {
            let _ = write!(
                out,
                "atomic_rmw.{}.{} {} {}, {}, {}",
                op.name(),
                size.name(),
                ordering.name(),
                fmt_vreg(*dst),
                fmt_vreg(*ptr),
                fmt_vreg(*val)
            );
        }
        LirInstKind::AtomicCmpXchg {
            old_dst,
            ok_dst,
            ptr,
            expected,
            desired,
            size,
            success,
            failure,
        } => {
            let _ = write!(
                out,
                "atomic_cmpxchg.{} {} {} {}, {}, {}, {}, {}",
                size.name(),
                success.name(),
                failure.name(),
                fmt_vreg(*old_dst),
                fmt_vreg(*ok_dst),
                fmt_vreg(*ptr),
                fmt_vreg(*expected),
                fmt_vreg(*desired)
            );
        }
        LirInstKind::Fence { ordering } => {
            let _ = write!(out, "fence {}", ordering.name());
        }
        LirInstKind::Call {
            callee,
            args,
            rets,
            clobbers,
        } => {
            let clob: Vec<String> = clobbers
                .iter()
                .map(|&r| format!("@{}", fmt_phys(target, r)))
                .collect();
            let _ = write!(
                out,
                "call {}({}) -> ({}) clobbers [{}]",
                fmt_callee(module, *callee),
                fmt_call_args(target, args),
                fmt_call_rets(target, rets),
                clob.join(", ")
            );
        }
        LirInstKind::Spill { slot, src } => {
            let _ = write!(out, "spill %s{}, {}", slot.index(), fmt_vreg(*src));
        }
        LirInstKind::Reload { dst, slot } => {
            let _ = write!(out, "reload {}, %s{}", fmt_vreg(*dst), slot.index());
        }
    }
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "fmt::Write for String is infallible"
)]
fn dump_term(out: &mut String, module: &LirModule, term: &LirTerm) {
    let target = module.target();
    match term {
        LirTerm::Jump(bb) => {
            let _ = write!(out, "jmp bb{}", bb.index());
        }
        LirTerm::CondBranch {
            cond,
            then_bb,
            else_bb,
        } => {
            let _ = write!(
                out,
                "br {}, bb{}, bb{}",
                fmt_vreg(*cond),
                then_bb.index(),
                else_bb.index()
            );
        }
        LirTerm::SwitchTable {
            scrutinee,
            default_bb,
            cases,
        } => {
            let _ = write!(
                out,
                "switch {}, default bb{}, [",
                fmt_vreg(*scrutinee),
                default_bb.index()
            );
            for (i, &(key, bb)) in cases.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                let _ = write!(out, "{key} => bb{}", bb.index());
            }
            out.push(']');
        }
        LirTerm::Return(rets) => {
            let _ = write!(out, "ret ({})", fmt_call_rets(target, rets));
        }
        LirTerm::TailCall { callee, args } => {
            let _ = write!(
                out,
                "tailcall {}({})",
                fmt_callee(module, *callee),
                fmt_call_args(target, args)
            );
        }
        LirTerm::Trap(code) => {
            let _ = write!(out, "trap {code}");
        }
        LirTerm::Unreachable => {
            out.push_str("unreachable");
        }
    }
}
