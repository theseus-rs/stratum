//! Structural, type, ABI, and compilation-stage verifier for [`LirModule`].

use crate::alloc_prelude::*;
use crate::debug::LirDebugLocation;
use crate::error::{Error, Result};
use crate::frame::FrameSlotId;
use crate::inst::{
    AddrMode, Allocation, CallArg, CallRet, LirCallee, LirDataItem, LirInstKind, LirSymbolRef,
    LirTerm, LirType, MemSize, VReg,
};
use crate::model::{LirBlockId, LirFuncId, LirFunction, LirGlobal, LirModule, LirStage};
use crate::target::{AbiLocation, LirTarget, PhysReg, RegClass, RegRole};
use stratum_mir::{AtomicOrdering, AtomicRmwOp};
use stratum_utils::HashSet;

fn fail(msg: impl Into<String>) -> Error {
    Error::Verify(msg.into())
}

/// Strictly verifies every global, function, block, instruction, register allocation, frame layout,
/// and debug record in `module`.
///
/// # Errors
///
/// Returns [`Error::Verify`] describing the first violated invariant.
pub fn verify_module(module: &LirModule) -> Result<()> {
    let mut global_names = HashSet::default();
    for (_, global) in module.globals() {
        let name = module.resolve(global.name)?;
        if !global_names.insert(global.name) {
            return Err(fail(format!("duplicate global `@{name}`")));
        }
        verify_global(module, global, name)?;
    }

    let mut func_names = HashSet::default();
    for (fid, func) in module.funcs() {
        let name = module.resolve(func.name)?;
        if !func_names.insert(func.name) {
            return Err(fail(format!("duplicate function `@{name}`")));
        }
        verify_function(module, fid)?;
    }

    verify_debug(module)?;
    Ok(())
}

fn verify_global(module: &LirModule, global: &LirGlobal, name: &str) -> Result<()> {
    if global.align == 0 || !global.align.is_power_of_two() {
        return Err(fail(format!(
            "global `@{name}` has non-power-of-two alignment {}",
            global.align
        )));
    }
    if let Some(items) = &global.items {
        let mut total = 0_u64;
        for item in items {
            if let LirDataItem::Reloc { target, width, .. } = item {
                if !matches!(width, 1 | 2 | 4 | 8) {
                    return Err(fail(format!(
                        "global `@{name}` relocation has invalid width {width}"
                    )));
                }
                match target {
                    LirSymbolRef::Global(gid) => {
                        if module.get_global(*gid).is_none() {
                            return Err(fail(format!(
                                "global `@{name}` relocation references invalid global"
                            )));
                        }
                    }
                    LirSymbolRef::Func(fid) => {
                        if module.get_func(*fid).is_none() {
                            return Err(fail(format!(
                                "global `@{name}` relocation references invalid function"
                            )));
                        }
                    }
                }
            }
            total = total
                .checked_add(item.byte_len())
                .ok_or_else(|| fail(format!("global `@{name}` initializer size overflow")))?;
        }
        if total != global.size {
            return Err(fail(format!(
                "global `@{name}` initializer bytes ({total}) != declared size ({})",
                global.size
            )));
        }
    }
    Ok(())
}

/// Strictly verifies a single function `func_id` inside `module`.
///
/// # Errors
///
/// Returns [`Error::Verify`] if any structural, typing, ABI, or stage rule is violated.
pub fn verify_function(module: &LirModule, func_id: LirFuncId) -> Result<()> {
    let Some(func) = module.get_func(func_id) else {
        return Err(fail("invalid function id"));
    };
    let name = module.resolve(func.name)?;
    let target = module.target();
    let stage = module.stage();

    for (vid, vdata) in &func.vregs {
        if vdata.class != vdata.ty.reg_class() {
            return Err(fail(format!(
                "function `@{name}` vreg %v{} class {:?} disagrees with type {}",
                vid.index(),
                vdata.class,
                vdata.ty
            )));
        }
        if let RegRole::Fixed(phys) = vdata.role {
            verify_phys_reg(target, phys, vdata.class, name)?;
        }
        if let Some(alloc) = vdata.assigned {
            match alloc {
                Allocation::Reg(phys) => verify_phys_reg(target, phys, vdata.class, name)?,
                Allocation::Stack(slot) => verify_slot_id(func, slot, name)?,
            }
        } else if stage != LirStage::Virtual && !func.is_declaration() {
            return Err(fail(format!(
                "function `@{name}` vreg %v{} is unallocated in stage {}",
                vid.index(),
                stage.name()
            )));
        }
    }

    for arg in &func.params {
        verify_vreg(func, arg.vreg, name)?;
        verify_abi_loc(target, arg.loc, func.vreg(arg.vreg).class, name)?;
    }
    for ret in &func.returns {
        verify_abi_loc(target, ret.loc, ret.ty.reg_class(), name)?;
    }

    verify_frame(target, stage, func, name)?;

    if let Some(entry) = func.entry {
        verify_block_id(func, entry, name)?;
    } else {
        if !func.blocks.is_empty() {
            return Err(fail(format!(
                "declaration `@{name}` must not contain basic blocks"
            )));
        }
        return Ok(());
    }

    for (bid, block) in &func.blocks {
        for &iid in &block.insts {
            let Some(inst) = func.get_inst(iid) else {
                return Err(fail(format!(
                    "function `@{name}` bb{} references invalid instruction",
                    bid.index()
                )));
            };
            verify_inst(module, func, &inst.kind, name)?;
        }
        let Some(term) = &block.terminator else {
            return Err(fail(format!(
                "function `@{name}` bb{} is missing a terminator",
                bid.index()
            )));
        };
        verify_term(module, func, term, name)?;
    }

    Ok(())
}

fn verify_frame(target: LirTarget, stage: LirStage, func: &LirFunction, name: &str) -> Result<()> {
    for (sid, slot) in func.frame.iter() {
        if slot.size == 0 {
            return Err(fail(format!(
                "function `@{name}` slot %s{} has zero size",
                sid.index()
            )));
        }
        if slot.align == 0 || !slot.align.is_power_of_two() {
            return Err(fail(format!(
                "function `@{name}` slot %s{} has invalid alignment {}",
                sid.index(),
                slot.align
            )));
        }
        if stage == LirStage::Framed && slot.fp_offset.is_none() {
            return Err(fail(format!(
                "function `@{name}` slot %s{} lacks fp_offset in framed stage",
                sid.index()
            )));
        }
    }
    for &reg in &func.frame.saved_regs {
        if !target.is_valid_phys_reg(reg) || !target.is_callee_saved(reg) {
            return Err(fail(format!(
                "function `@{name}` saved_regs contains non-callee-saved register {reg:?}"
            )));
        }
    }
    if stage == LirStage::Framed && !func.frame.total_size.is_multiple_of(target.stack_align()) {
        return Err(fail(format!(
            "function `@{name}` frame total_size {} is not aligned to {}",
            func.frame.total_size,
            target.stack_align()
        )));
    }
    Ok(())
}

fn verify_phys_reg(target: LirTarget, phys: PhysReg, class: RegClass, name: &str) -> Result<()> {
    if !target.is_valid_phys_reg(phys) {
        return Err(fail(format!(
            "function `@{name}` references invalid physical register {phys:?} for {target}"
        )));
    }
    if phys.class != class {
        return Err(fail(format!(
            "function `@{name}` physical register {phys:?} does not match class {class}"
        )));
    }
    Ok(())
}

fn verify_abi_loc(target: LirTarget, loc: AbiLocation, class: RegClass, name: &str) -> Result<()> {
    match loc {
        AbiLocation::Reg(phys) => verify_phys_reg(target, phys, class, name)?,
        AbiLocation::Stack(off) => {
            if off < 0 {
                return Err(fail(format!(
                    "function `@{name}` ABI stack offset {off} must be non-negative"
                )));
            }
        }
    }
    Ok(())
}

fn verify_vreg(func: &LirFunction, vreg: VReg, name: &str) -> Result<LirType> {
    func.get_vreg(vreg)
        .map(|d| d.ty)
        .ok_or_else(|| fail(format!("function `@{name}` references invalid vreg")))
}

fn verify_block_id(func: &LirFunction, bb: LirBlockId, name: &str) -> Result<()> {
    func.get_block(bb)
        .map(|_| ())
        .ok_or_else(|| fail(format!("function `@{name}` references invalid block")))
}

fn verify_slot_id(func: &LirFunction, slot: FrameSlotId, name: &str) -> Result<()> {
    func.frame
        .get_slot(slot)
        .map(|_| ())
        .ok_or_else(|| fail(format!("function `@{name}` references invalid frame slot")))
}

fn expect_ty(actual: LirType, expected: LirType, what: &str, name: &str) -> Result<()> {
    if actual == expected {
        Ok(())
    } else {
        Err(fail(format!(
            "function `@{name}` {what}: expected {expected}, got {actual}"
        )))
    }
}

fn check_vreg_ty(
    func: &LirFunction,
    v: VReg,
    expected: LirType,
    what: &str,
    name: &str,
) -> Result<()> {
    expect_ty(verify_vreg(func, v, name)?, expected, what, name)
}

fn verify_addr(module: &LirModule, func: &LirFunction, addr: AddrMode, name: &str) -> Result<()> {
    match addr {
        AddrMode::BaseOffset { base, .. } => expect_ty(
            verify_vreg(func, base, name)?,
            LirType::Ptr,
            "addr base",
            name,
        ),
        AddrMode::FrameOffset { slot, .. } => verify_slot_id(func, slot, name),
        AddrMode::GlobalOffset { global, .. } => module
            .get_global(global)
            .map(|_| ())
            .ok_or_else(|| fail(format!("function `@{name}` references invalid global"))),
    }
}

fn check_ptr_int_or_i64(
    func: &LirFunction,
    v: VReg,
    target: LirTarget,
    context: &str,
    func_name: &str,
) -> Result<()> {
    let actual = verify_vreg(func, v, func_name)?;
    let ptr_ty = target.ptr_int_width().to_lir_type();
    if actual != ptr_ty && actual != LirType::I64 {
        return Err(fail(format!(
            "function `@{func_name}` {context} expected `{ptr_ty}` or `i64`, got `{actual}`"
        )));
    }
    Ok(())
}

fn verify_mem_size(
    ty: LirType,
    size: MemSize,
    target: LirTarget,
    what: &str,
    name: &str,
) -> Result<()> {
    if ty.byte_size_for(target) == u32::from(size.bytes()) {
        Ok(())
    } else {
        Err(fail(format!(
            "function `@{name}` {what}: type {ty} size does not match access size {}",
            size.bytes()
        )))
    }
}

fn verify_callee<'a>(
    module: &'a LirModule,
    func: &LirFunction,
    callee: LirCallee,
    name: &str,
) -> Result<Option<&'a LirFunction>> {
    match callee {
        LirCallee::Direct(fid) => module.get_func(fid).map(Some).ok_or_else(|| {
            fail(format!(
                "function `@{name}` call references invalid function"
            ))
        }),
        LirCallee::Indirect(ptr) => expect_ty(
            verify_vreg(func, ptr, name)?,
            LirType::Ptr,
            "indirect callee",
            name,
        )
        .map(|()| None),
    }
}

fn verify_direct_args(
    func: &LirFunction,
    callee: &LirFunction,
    args: &[CallArg],
    name: &str,
) -> Result<()> {
    let ok_len = if callee.variadic {
        args.len() >= callee.params.len()
    } else {
        args.len() == callee.params.len()
    };
    if !ok_len {
        return Err(fail(format!(
            "function `@{name}` direct call arg count {} does not match callee param count {}",
            args.len(),
            callee.params.len()
        )));
    }
    for (arg, param) in args.iter().zip(callee.params.iter()) {
        let actual = func.vreg(arg.vreg).ty;
        let expected = verify_vreg(callee, param.vreg, name)?;
        expect_ty(actual, expected, "direct call arg", name)?;
    }
    Ok(())
}

fn verify_call_args(
    target: LirTarget,
    func: &LirFunction,
    args: &[CallArg],
    name: &str,
) -> Result<()> {
    for arg in args {
        let ty = verify_vreg(func, arg.vreg, name)?;
        verify_abi_loc(target, arg.loc, ty.reg_class(), name)?;
    }
    Ok(())
}

fn verify_call_rets(
    target: LirTarget,
    func: &LirFunction,
    rets: &[CallRet],
    name: &str,
) -> Result<()> {
    for ret in rets {
        let ty = verify_vreg(func, ret.vreg, name)?;
        verify_abi_loc(target, ret.loc, ty.reg_class(), name)?;
    }
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "verifies all LIR instruction kinds uniformly in a single exhaustive match"
)]
fn verify_inst(
    module: &LirModule,
    func: &LirFunction,
    kind: &LirInstKind,
    name: &str,
) -> Result<()> {
    let target = module.target();
    match kind {
        LirInstKind::ConstInt { dst, .. } => {
            let ty = verify_vreg(func, *dst, name)?;
            if ty.as_int_width().is_none() {
                return Err(fail(format!(
                    "function `@{name}` const.int requires integer/ptr dst, got {ty}"
                )));
            }
        }
        LirInstKind::ConstFloat32 { dst, .. } => {
            check_vreg_ty(func, *dst, LirType::F32, "const.f32", name)?;
        }
        LirInstKind::ConstFloat64 { dst, .. } => {
            check_vreg_ty(func, *dst, LirType::F64, "const.f64", name)?;
        }
        LirInstKind::FrameAddr { dst, slot } => {
            check_vreg_ty(func, *dst, LirType::Ptr, "frame_addr", name)?;
            verify_slot_id(func, *slot, name)?;
        }
        LirInstKind::GlobalAddr { dst, global } => {
            check_vreg_ty(func, *dst, LirType::Ptr, "global_addr", name)?;
            if module.get_global(*global).is_none() {
                return Err(fail(format!(
                    "function `@{name}` global_addr references invalid global"
                )));
            }
        }
        LirInstKind::FuncAddr { dst, func: fid } => {
            check_vreg_ty(func, *dst, LirType::Ptr, "func_addr", name)?;
            if module.get_func(*fid).is_none() {
                return Err(fail(format!(
                    "function `@{name}` func_addr references invalid function"
                )));
            }
        }
        LirInstKind::Move { dst, src } => {
            let dt = verify_vreg(func, *dst, name)?;
            let st = verify_vreg(func, *src, name)?;
            expect_ty(st, dt, "move src", name)?;
        }
        LirInstKind::ParallelCopy(pairs) => {
            if module.stage() != LirStage::Virtual {
                return Err(fail(format!(
                    "function `@{name}` contains parallel_copy in stage {}",
                    module.stage().name()
                )));
            }
            for &(dst, src) in pairs {
                let dt = verify_vreg(func, dst, name)?;
                let st = verify_vreg(func, src, name)?;
                expect_ty(st, dt, "parallel_copy src", name)?;
            }
        }
        LirInstKind::IntBin {
            width,
            dst,
            lhs,
            rhs,
            ..
        } => {
            for (v, role) in [(*dst, "dst"), (*lhs, "lhs"), (*rhs, "rhs")] {
                let ty = verify_vreg(func, v, name)?;
                if ty.as_int_width_for(target) != Some(*width) {
                    return Err(fail(format!(
                        "function `@{name}` int_bin {role} expected width {width}, got {ty}"
                    )));
                }
            }
        }
        LirInstKind::IntUnary {
            width, dst, src, ..
        } => {
            for (v, role) in [(*dst, "dst"), (*src, "src")] {
                let ty = verify_vreg(func, v, name)?;
                if ty.as_int_width_for(target) != Some(*width) {
                    return Err(fail(format!(
                        "function `@{name}` int_unary {role} expected width {width}, got {ty}"
                    )));
                }
            }
        }
        LirInstKind::FloatBin {
            kind: fk,
            dst,
            lhs,
            rhs,
            ..
        } => {
            let expected = fk.to_lir_type();
            check_vreg_ty(func, *dst, expected, "float_bin dst", name)?;
            check_vreg_ty(func, *lhs, expected, "float_bin lhs", name)?;
            check_vreg_ty(func, *rhs, expected, "float_bin rhs", name)?;
        }
        LirInstKind::FloatUnary {
            kind: fk, dst, src, ..
        } => {
            let expected = fk.to_lir_type();
            check_vreg_ty(func, *dst, expected, "float_unary dst", name)?;
            check_vreg_ty(func, *src, expected, "float_unary src", name)?;
        }
        LirInstKind::IntCmp {
            width,
            dst,
            lhs,
            rhs,
            ..
        } => {
            check_vreg_ty(func, *dst, LirType::I8, "int_cmp dst", name)?;
            for (v, role) in [(*lhs, "lhs"), (*rhs, "rhs")] {
                let ty = verify_vreg(func, v, name)?;
                if ty.as_int_width_for(target) != Some(*width) {
                    return Err(fail(format!(
                        "function `@{name}` int_cmp {role} expected width {width}, got {ty}"
                    )));
                }
            }
        }
        LirInstKind::FloatCmp {
            kind: fk,
            dst,
            lhs,
            rhs,
            ..
        } => {
            let expected = fk.to_lir_type();
            check_vreg_ty(func, *dst, LirType::I8, "float_cmp dst", name)?;
            check_vreg_ty(func, *lhs, expected, "float_cmp lhs", name)?;
            check_vreg_ty(func, *rhs, expected, "float_cmp rhs", name)?;
        }
        LirInstKind::Select {
            dst,
            cond,
            then_val,
            else_val,
        } => {
            check_vreg_ty(func, *cond, LirType::I8, "select cond", name)?;
            let dt = verify_vreg(func, *dst, name)?;
            check_vreg_ty(func, *then_val, dt, "select then", name)?;
            check_vreg_ty(func, *else_val, dt, "select else", name)?;
        }
        LirInstKind::IntExtend {
            from, to, dst, src, ..
        } => {
            if from >= to {
                return Err(fail(format!(
                    "function `@{name}` int_extend requires {from} < {to}"
                )));
            }
            if verify_vreg(func, *src, name)?.as_int_width_for(target) != Some(*from)
                || verify_vreg(func, *dst, name)?.as_int_width_for(target) != Some(*to)
            {
                return Err(fail(format!(
                    "function `@{name}` int_extend operand width mismatch"
                )));
            }
        }
        LirInstKind::IntTrunc { from, to, dst, src } => {
            if from <= to {
                return Err(fail(format!(
                    "function `@{name}` int_trunc requires {from} > {to}"
                )));
            }
            if verify_vreg(func, *src, name)?.as_int_width_for(target) != Some(*from)
                || verify_vreg(func, *dst, name)?.as_int_width_for(target) != Some(*to)
            {
                return Err(fail(format!(
                    "function `@{name}` int_trunc operand width mismatch"
                )));
            }
        }
        LirInstKind::FloatCast { from, to, dst, src } => {
            if from == to {
                return Err(fail(format!(
                    "function `@{name}` float_cast requires distinct float kinds"
                )));
            }
            check_vreg_ty(func, *src, from.to_lir_type(), "float_cast src", name)?;
            check_vreg_ty(func, *dst, to.to_lir_type(), "float_cast dst", name)?;
        }
        LirInstKind::IntToFloat {
            from, to, dst, src, ..
        } => {
            if verify_vreg(func, *src, name)?.as_int_width_for(target) != Some(*from) {
                return Err(fail(format!(
                    "function `@{name}` int_to_float src width mismatch"
                )));
            }
            check_vreg_ty(func, *dst, to.to_lir_type(), "int_to_float dst", name)?;
        }
        LirInstKind::FloatToInt {
            from, to, dst, src, ..
        } => {
            check_vreg_ty(func, *src, from.to_lir_type(), "float_to_int src", name)?;
            if verify_vreg(func, *dst, name)?.as_int_width_for(target) != Some(*to) {
                return Err(fail(format!(
                    "function `@{name}` float_to_int dst width mismatch"
                )));
            }
        }
        LirInstKind::BitCast { dst, src } => {
            let dt = verify_vreg(func, *dst, name)?;
            let st = verify_vreg(func, *src, name)?;
            if dt.byte_size_for(target) != st.byte_size_for(target) {
                return Err(fail(format!(
                    "function `@{name}` bitcast size mismatch: {st} -> {dt}"
                )));
            }
        }
        LirInstKind::PtrAdd { dst, base, offset } => {
            check_vreg_ty(func, *dst, LirType::Ptr, "ptr_add dst", name)?;
            check_vreg_ty(func, *base, LirType::Ptr, "ptr_add base", name)?;
            check_ptr_int_or_i64(func, *offset, target, "ptr_add offset", name)?;
        }
        LirInstKind::PtrAddImm { dst, base, .. } => {
            check_vreg_ty(func, *dst, LirType::Ptr, "ptr_add_imm dst", name)?;
            check_vreg_ty(func, *base, LirType::Ptr, "ptr_add_imm base", name)?;
        }
        LirInstKind::Load {
            dst, addr, size, ..
        } => {
            let dt = verify_vreg(func, *dst, name)?;
            verify_addr(module, func, *addr, name)?;
            verify_mem_size(dt, *size, target, "load", name)?;
        }
        LirInstKind::Store {
            addr, val, size, ..
        } => {
            let vt = verify_vreg(func, *val, name)?;
            verify_addr(module, func, *addr, name)?;
            verify_mem_size(vt, *size, target, "store", name)?;
        }
        LirInstKind::MemCopy { dst, src, len, .. } | LirInstKind::MemMove { dst, src, len, .. } => {
            check_vreg_ty(func, *dst, LirType::Ptr, "memcopy dst", name)?;
            check_vreg_ty(func, *src, LirType::Ptr, "memcopy src", name)?;
            check_ptr_int_or_i64(func, *len, target, "memcopy len", name)?;
        }
        LirInstKind::MemSet { dst, byte, len, .. } => {
            check_vreg_ty(func, *dst, LirType::Ptr, "memset dst", name)?;
            check_vreg_ty(func, *byte, LirType::I8, "memset byte", name)?;
            check_ptr_int_or_i64(func, *len, target, "memset len", name)?;
        }
        LirInstKind::DynAlloca { dst, bytes, align } => {
            check_vreg_ty(func, *dst, LirType::Ptr, "dyn_alloca dst", name)?;
            check_ptr_int_or_i64(func, *bytes, target, "dyn_alloca bytes", name)?;
            if *align == 0 || !align.is_power_of_two() {
                return Err(fail(format!(
                    "function `@{name}` dyn_alloca has invalid align {align}"
                )));
            }
        }
        LirInstKind::StackSave { dst } => {
            check_vreg_ty(func, *dst, LirType::Ptr, "stack_save dst", name)?;
        }
        LirInstKind::StackRestore { ptr } => {
            check_vreg_ty(func, *ptr, LirType::Ptr, "stack_restore ptr", name)?;
        }
        LirInstKind::AtomicLoad {
            dst,
            ptr,
            size,
            ordering,
        } => {
            let dt = verify_vreg(func, *dst, name)?;
            check_vreg_ty(func, *ptr, LirType::Ptr, "atomic_load ptr", name)?;
            verify_mem_size(dt, *size, target, "atomic_load", name)?;
            if matches!(ordering, AtomicOrdering::Release | AtomicOrdering::AcqRel) {
                return Err(fail(format!(
                    "function `@{name}` atomic_load has invalid ordering {ordering:?}"
                )));
            }
        }
        LirInstKind::AtomicStore {
            ptr,
            val,
            size,
            ordering,
        } => {
            check_vreg_ty(func, *ptr, LirType::Ptr, "atomic_store ptr", name)?;
            let vt = verify_vreg(func, *val, name)?;
            verify_mem_size(vt, *size, target, "atomic_store", name)?;
            if matches!(ordering, AtomicOrdering::Acquire | AtomicOrdering::AcqRel) {
                return Err(fail(format!(
                    "function `@{name}` atomic_store has invalid ordering {ordering:?}"
                )));
            }
        }
        LirInstKind::AtomicRmw {
            op,
            dst,
            ptr,
            val,
            size,
            ..
        } => {
            let dt = verify_vreg(func, *dst, name)?;
            check_vreg_ty(func, *ptr, LirType::Ptr, "atomic_rmw ptr", name)?;
            check_vreg_ty(func, *val, dt, "atomic_rmw val", name)?;
            verify_mem_size(dt, *size, target, "atomic_rmw", name)?;
            let valid_ty = match dt {
                LirType::I8 | LirType::I16 | LirType::I32 | LirType::I64 => true,
                LirType::Ptr => matches!(op, AtomicRmwOp::Xchg),
                LirType::F32 | LirType::F64 => false,
            };
            if !valid_ty {
                return Err(fail(format!(
                    "function `@{name}` atomic_rmw {op:?} does not support type {dt}"
                )));
            }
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
            let ot = verify_vreg(func, *old_dst, name)?;
            check_vreg_ty(func, *ok_dst, LirType::I8, "cmpxchg ok", name)?;
            check_vreg_ty(func, *ptr, LirType::Ptr, "cmpxchg ptr", name)?;
            check_vreg_ty(func, *expected, ot, "cmpxchg expected", name)?;
            check_vreg_ty(func, *desired, ot, "cmpxchg desired", name)?;
            verify_mem_size(ot, *size, target, "cmpxchg", name)?;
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
            if !valid_failure {
                return Err(fail(format!(
                    "function `@{name}` cmpxchg has invalid orderings ({success:?}, {failure:?})"
                )));
            }
        }
        LirInstKind::Fence { .. } => {}
        LirInstKind::Call {
            callee,
            args,
            rets,
            clobbers,
        } => {
            let direct_callee = verify_callee(module, func, *callee, name)?;
            verify_call_args(target, func, args, name)?;
            verify_call_rets(target, func, rets, name)?;
            if let Some(callee_fn) = direct_callee {
                verify_direct_args(func, callee_fn, args, name)?;
                if rets.len() > callee_fn.returns.len() {
                    return Err(fail(format!(
                        "function `@{name}` direct call captures {} returns, but callee returns {}",
                        rets.len(),
                        callee_fn.returns.len()
                    )));
                }
                for (ret, spec) in rets.iter().zip(callee_fn.returns.iter()) {
                    expect_ty(func.vreg(ret.vreg).ty, spec.ty, "direct call ret", name)?;
                }
            }
            for &clobber in clobbers {
                if !target.is_valid_phys_reg(clobber) {
                    return Err(fail(format!(
                        "function `@{name}` call clobber {clobber:?} is invalid for {target}"
                    )));
                }
            }
        }
        LirInstKind::Spill { slot, src } => {
            verify_slot_id(func, *slot, name)?;
            let st = verify_vreg(func, *src, name)?;
            if func.frame.slot(*slot).size < st.byte_size_for(target) {
                return Err(fail(format!(
                    "function `@{name}` spill slot too small for {st}"
                )));
            }
        }
        LirInstKind::Reload { dst, slot } => {
            verify_slot_id(func, *slot, name)?;
            let dt = verify_vreg(func, *dst, name)?;
            if func.frame.slot(*slot).size < dt.byte_size_for(target) {
                return Err(fail(format!(
                    "function `@{name}` reload slot too small for {dt}"
                )));
            }
        }
    }
    Ok(())
}

fn verify_term(module: &LirModule, func: &LirFunction, term: &LirTerm, name: &str) -> Result<()> {
    let target = module.target();
    match term {
        LirTerm::Jump(bb) => verify_block_id(func, *bb, name)?,
        LirTerm::CondBranch {
            cond,
            then_bb,
            else_bb,
        } => {
            check_vreg_ty(func, *cond, LirType::I8, "br cond", name)?;
            verify_block_id(func, *then_bb, name)?;
            verify_block_id(func, *else_bb, name)?;
        }
        LirTerm::SwitchTable {
            scrutinee,
            default_bb,
            cases,
        } => {
            let st = verify_vreg(func, *scrutinee, name)?;
            let Some(width) = st.as_int_width_for(target) else {
                return Err(fail(format!(
                    "function `@{name}` switch requires integer scrutinee, got {st}"
                )));
            };
            verify_block_id(func, *default_bb, name)?;
            let mut seen = HashSet::default();
            for &(key, bb) in cases {
                #[expect(
                    clippy::cast_sign_loss,
                    reason = "re-masks switch key to scrutinee width"
                )]
                let masked = width.trunc(key as u64);
                if !seen.insert(masked) {
                    return Err(fail(format!(
                        "function `@{name}` switch has duplicate case {key} (truncated to {masked})"
                    )));
                }
                verify_block_id(func, bb, name)?;
            }
        }
        LirTerm::Return(rets) => {
            verify_call_rets(target, func, rets, name)?;
            if rets.len() != func.returns.len() {
                return Err(fail(format!(
                    "function `@{name}` return count {} != signature count {}",
                    rets.len(),
                    func.returns.len()
                )));
            }
            for (ret, spec) in rets.iter().zip(func.returns.iter()) {
                expect_ty(func.vreg(ret.vreg).ty, spec.ty, "return value", name)?;
                if ret.loc != spec.loc {
                    return Err(fail(format!(
                        "function `@{name}` return location {:?} != signature {:?}",
                        ret.loc, spec.loc
                    )));
                }
            }
        }
        LirTerm::TailCall { callee, args } => {
            let direct_callee = verify_callee(module, func, *callee, name)?;
            verify_call_args(target, func, args, name)?;
            if let Some(callee_fn) = direct_callee {
                verify_direct_args(func, callee_fn, args, name)?;
                if callee_fn.returns.len() != func.returns.len() {
                    return Err(fail(format!(
                        "function `@{name}` direct tail call return count {} != caller return count {}",
                        callee_fn.returns.len(),
                        func.returns.len()
                    )));
                }
                for (callee_ret, caller_ret) in callee_fn.returns.iter().zip(func.returns.iter()) {
                    expect_ty(
                        callee_ret.ty,
                        caller_ret.ty,
                        "direct tail call return",
                        name,
                    )?;
                }
            }
        }
        LirTerm::Trap(_) | LirTerm::Unreachable => {}
    }
    Ok(())
}

fn verify_debug(module: &LirModule) -> Result<()> {
    let dbg = module.debug();
    for (_, scope) in dbg.scopes() {
        if let Some(parent) = scope.parent
            && dbg.scope(parent).is_none()
        {
            return Err(fail("debug scope references invalid parent"));
        }
    }
    for (_, var) in dbg.vars() {
        if module.get_func(var.func).is_none() {
            return Err(fail("debug var references invalid function"));
        }
        if let Some(scope) = var.scope
            && dbg.scope(scope).is_none()
        {
            return Err(fail("debug var references invalid scope"));
        }
    }
    for binding in dbg.bindings() {
        let Some(var) = dbg.var(binding.var) else {
            return Err(fail("debug binding references invalid var"));
        };
        let func = module.func(var.func);
        match binding.location {
            LirDebugLocation::FrameSlot(slot) => {
                if func.frame.get_slot(slot).is_none() {
                    return Err(fail("debug binding references invalid frame slot"));
                }
            }
            LirDebugLocation::VReg(vreg) => {
                if func.get_vreg(vreg).is_none() {
                    return Err(fail("debug binding references invalid vreg"));
                }
            }
            LirDebugLocation::PhysReg(phys) => {
                if !module.target().is_valid_phys_reg(phys) {
                    return Err(fail("debug binding references invalid physical register"));
                }
            }
            LirDebugLocation::FrameOffset(_) => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inst::LirInstKind;
    use crate::target::{LirTarget, RegRole};
    use stratum_diagnostics::{FileId, Span};
    use stratum_mir::Linkage;

    #[test]
    fn verify_rejects_duplicate_truncated_switch_keys() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        for (target, scrut_ty, k1, k2) in [
            (LirTarget::X86_64SysV, LirType::I8, 0_i64, 256_i64),
            (LirTarget::X86_64SysV, LirType::I8, -1_i64, 255_i64),
            (LirTarget::X86Linux, LirType::Ptr, 1_i64, (1_i64 << 32) + 1),
        ] {
            let mut m = LirModule::new(target);
            let nm = m.intern("sw").unwrap();
            let mut f = LirFunction::new(nm, Linkage::External, sp);
            let bb0 = f.add_block(None, sp).unwrap();
            let bb1 = f.add_block(None, sp).unwrap();
            let bb2 = f.add_block(None, sp).unwrap();
            f.entry = Some(bb0);
            let s = f.add_vreg(scrut_ty, RegRole::General).unwrap();
            f.append_inst(bb0, LirInstKind::ConstInt { dst: s, value: 0 }, sp)
                .unwrap();
            f.set_terminator(
                bb0,
                LirTerm::SwitchTable {
                    scrutinee: s,
                    default_bb: bb1,
                    cases: vec![(k1, bb1), (k2, bb2)],
                },
            );
            f.set_terminator(bb1, LirTerm::Return(vec![]));
            f.set_terminator(bb2, LirTerm::Return(vec![]));
            m.add_func(f).unwrap();
            assert!(matches!(verify_module(&m), Err(Error::Verify(_))));
        }
    }

    #[test]
    fn verify_rejects_negative_abi_stack_offsets() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let target = LirTarget::X86_64SysV;

        // 1. Negative stack offset in function param.
        {
            let mut m = LirModule::new(target);
            let nm = m.intern("neg_param").unwrap();
            let mut f = LirFunction::new(nm, Linkage::External, sp);
            let p = f.add_vreg(LirType::I64, RegRole::Arg(0)).unwrap();
            f.params.push(CallArg {
                vreg: p,
                loc: AbiLocation::Stack(-8),
            });
            m.add_func(f).unwrap();
            assert!(matches!(verify_module(&m), Err(Error::Verify(_))));
        }

        // 2. Negative stack offset in outgoing call argument.
        {
            let mut m = LirModule::new(target);
            let cnm = m.intern("callee").unwrap();
            let mut cf = LirFunction::new(cnm, Linkage::External, sp);
            let cp = cf.add_vreg(LirType::I64, RegRole::Arg(0)).unwrap();
            cf.params.push(CallArg {
                vreg: cp,
                loc: AbiLocation::Stack(0),
            });
            let cfid = m.add_func(cf).unwrap();

            let nm = m.intern("caller").unwrap();
            let mut f = LirFunction::new(nm, Linkage::External, sp);
            let bb = f.add_block(None, sp).unwrap();
            f.entry = Some(bb);
            let a = f.add_vreg(LirType::I64, RegRole::General).unwrap();
            f.append_inst(bb, LirInstKind::ConstInt { dst: a, value: 1 }, sp)
                .unwrap();
            f.append_inst(
                bb,
                LirInstKind::Call {
                    callee: LirCallee::Direct(cfid),
                    args: vec![CallArg {
                        vreg: a,
                        loc: AbiLocation::Stack(-16),
                    }],
                    rets: vec![],
                    clobbers: vec![],
                },
                sp,
            )
            .unwrap();
            f.set_terminator(bb, LirTerm::Return(vec![]));
            m.add_func(f).unwrap();
            assert!(matches!(verify_module(&m), Err(Error::Verify(_))));
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers every direct Call and TailCall signature verification branch (fixed, variadic, arg/ret counts and types)"
    )]
    fn verify_validates_direct_call_and_tail_call_signatures() {
        use crate::model::FuncRetSpec;
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let target = LirTarget::X86_64SysV;
        let arg_locs = target.assign_arg_locations(&[RegClass::Gpr, RegClass::Gpr]);
        let arg0_loc = *arg_locs.first().unwrap();
        let arg1_loc = *arg_locs.get(1).unwrap();
        let ret_loc = target.assign_ret_location(RegClass::Gpr);

        let build_base = |variadic: bool, ret_ty: Option<LirType>| {
            let mut m = LirModule::new(target);
            let cnm = m.intern("callee").unwrap();
            let mut cf = LirFunction::new(cnm, Linkage::External, sp);
            cf.variadic = variadic;
            let cp = cf.add_vreg(LirType::I64, RegRole::Arg(0)).unwrap();
            cf.params.push(CallArg {
                vreg: cp,
                loc: arg0_loc,
            });
            if let Some(rt) = ret_ty {
                cf.returns.push(FuncRetSpec {
                    ty: rt,
                    loc: ret_loc,
                });
            }
            let cfid = m.add_func(cf).unwrap();
            (m, cfid)
        };

        // 1. Direct Call: wrong arg count on non-variadic callee -> Err.
        {
            let (mut m, cfid) = build_base(false, None);
            let nm = m.intern("c_bad_argc").unwrap();
            let mut f = LirFunction::new(nm, Linkage::External, sp);
            let bb = f.add_block(None, sp).unwrap();
            f.entry = Some(bb);
            f.append_inst(
                bb,
                LirInstKind::Call {
                    callee: LirCallee::Direct(cfid),
                    args: vec![],
                    rets: vec![],
                    clobbers: vec![],
                },
                sp,
            )
            .unwrap();
            f.set_terminator(bb, LirTerm::Return(vec![]));
            m.add_func(f).unwrap();
            assert!(matches!(verify_module(&m), Err(Error::Verify(_))));
        }

        // 2. Direct Call: variadic callee with too few args -> Err; with extra args -> Ok.
        {
            let (mut m, cfid) = build_base(true, Some(LirType::I32));
            let nm = m.intern("c_var_short").unwrap();
            let mut f = LirFunction::new(nm, Linkage::External, sp);
            let bb = f.add_block(None, sp).unwrap();
            f.entry = Some(bb);
            f.append_inst(
                bb,
                LirInstKind::Call {
                    callee: LirCallee::Direct(cfid),
                    args: vec![],
                    rets: vec![],
                    clobbers: vec![],
                },
                sp,
            )
            .unwrap();
            f.set_terminator(bb, LirTerm::Return(vec![]));
            m.add_func(f).unwrap();
            assert!(matches!(verify_module(&m), Err(Error::Verify(_))));
        }
        {
            let (mut m, cfid) = build_base(true, Some(LirType::I32));
            let nm = m.intern("c_var_ok").unwrap();
            let mut f = LirFunction::new(nm, Linkage::External, sp);
            let bb = f.add_block(None, sp).unwrap();
            f.entry = Some(bb);
            let a0 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
            let a1 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
            f.append_inst(bb, LirInstKind::ConstInt { dst: a0, value: 1 }, sp)
                .unwrap();
            f.append_inst(bb, LirInstKind::ConstInt { dst: a1, value: 2 }, sp)
                .unwrap();
            // Discarding return value of non-void callee is valid.
            f.append_inst(
                bb,
                LirInstKind::Call {
                    callee: LirCallee::Direct(cfid),
                    args: vec![
                        CallArg {
                            vreg: a0,
                            loc: arg0_loc,
                        },
                        CallArg {
                            vreg: a1,
                            loc: arg1_loc,
                        },
                    ],
                    rets: vec![],
                    clobbers: vec![],
                },
                sp,
            )
            .unwrap();
            f.set_terminator(bb, LirTerm::Return(vec![]));
            m.add_func(f).unwrap();
            verify_module(&m).unwrap();
        }

        // 3. Direct Call: mismatched arg type -> Err.
        {
            let (mut m, cfid) = build_base(false, None);
            let nm = m.intern("c_bad_arg_ty").unwrap();
            let mut f = LirFunction::new(nm, Linkage::External, sp);
            let bb = f.add_block(None, sp).unwrap();
            f.entry = Some(bb);
            let a0 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
            f.append_inst(bb, LirInstKind::ConstInt { dst: a0, value: 1 }, sp)
                .unwrap();
            f.append_inst(
                bb,
                LirInstKind::Call {
                    callee: LirCallee::Direct(cfid),
                    args: vec![CallArg {
                        vreg: a0,
                        loc: arg0_loc,
                    }],
                    rets: vec![],
                    clobbers: vec![],
                },
                sp,
            )
            .unwrap();
            f.set_terminator(bb, LirTerm::Return(vec![]));
            m.add_func(f).unwrap();
            assert!(matches!(verify_module(&m), Err(Error::Verify(_))));
        }

        // 4. Direct Call: too many captured returns -> Err.
        {
            let (mut m, cfid) = build_base(false, None);
            let nm = m.intern("c_too_many_rets").unwrap();
            let mut f = LirFunction::new(nm, Linkage::External, sp);
            let bb = f.add_block(None, sp).unwrap();
            f.entry = Some(bb);
            let a0 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
            let r0 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
            f.append_inst(bb, LirInstKind::ConstInt { dst: a0, value: 1 }, sp)
                .unwrap();
            f.append_inst(
                bb,
                LirInstKind::Call {
                    callee: LirCallee::Direct(cfid),
                    args: vec![CallArg {
                        vreg: a0,
                        loc: arg0_loc,
                    }],
                    rets: vec![CallRet {
                        vreg: r0,
                        loc: ret_loc,
                    }],
                    clobbers: vec![],
                },
                sp,
            )
            .unwrap();
            f.set_terminator(bb, LirTerm::Return(vec![]));
            m.add_func(f).unwrap();
            assert!(matches!(verify_module(&m), Err(Error::Verify(_))));
        }

        // 5. Direct Call: mismatched return type -> Err.
        {
            let (mut m, cfid) = build_base(false, Some(LirType::I32));
            let nm = m.intern("c_bad_ret_ty").unwrap();
            let mut f = LirFunction::new(nm, Linkage::External, sp);
            let bb = f.add_block(None, sp).unwrap();
            f.entry = Some(bb);
            let a0 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
            let r0 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
            f.append_inst(bb, LirInstKind::ConstInt { dst: a0, value: 1 }, sp)
                .unwrap();
            f.append_inst(
                bb,
                LirInstKind::Call {
                    callee: LirCallee::Direct(cfid),
                    args: vec![CallArg {
                        vreg: a0,
                        loc: arg0_loc,
                    }],
                    rets: vec![CallRet {
                        vreg: r0,
                        loc: ret_loc,
                    }],
                    clobbers: vec![],
                },
                sp,
            )
            .unwrap();
            f.set_terminator(bb, LirTerm::Return(vec![]));
            m.add_func(f).unwrap();
            assert!(matches!(verify_module(&m), Err(Error::Verify(_))));
        }

        // 6. Direct TailCall: mismatched return count -> Err.
        {
            let (mut m, cfid) = build_base(false, Some(LirType::I32));
            let nm = m.intern("tc_bad_retc").unwrap();
            let mut f = LirFunction::new(nm, Linkage::External, sp);
            let bb = f.add_block(None, sp).unwrap();
            f.entry = Some(bb);
            let a0 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
            f.append_inst(bb, LirInstKind::ConstInt { dst: a0, value: 1 }, sp)
                .unwrap();
            f.set_terminator(
                bb,
                LirTerm::TailCall {
                    callee: LirCallee::Direct(cfid),
                    args: vec![CallArg {
                        vreg: a0,
                        loc: arg0_loc,
                    }],
                },
            );
            m.add_func(f).unwrap();
            assert!(matches!(verify_module(&m), Err(Error::Verify(_))));
        }

        // 7. Direct TailCall: mismatched return type -> Err.
        {
            let (mut m, cfid) = build_base(false, Some(LirType::I64));
            let nm = m.intern("tc_bad_ret_ty").unwrap();
            let mut f = LirFunction::new(nm, Linkage::External, sp);
            f.returns.push(FuncRetSpec {
                ty: LirType::I32,
                loc: ret_loc,
            });
            let bb = f.add_block(None, sp).unwrap();
            f.entry = Some(bb);
            let a0 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
            f.append_inst(bb, LirInstKind::ConstInt { dst: a0, value: 1 }, sp)
                .unwrap();
            f.set_terminator(
                bb,
                LirTerm::TailCall {
                    callee: LirCallee::Direct(cfid),
                    args: vec![CallArg {
                        vreg: a0,
                        loc: arg0_loc,
                    }],
                },
            );
            m.add_func(f).unwrap();
            assert!(matches!(verify_module(&m), Err(Error::Verify(_))));
        }

        // 8. Direct TailCall: matching args and returns -> Ok.
        {
            let (mut m, cfid) = build_base(false, Some(LirType::I64));
            let nm = m.intern("tc_ok").unwrap();
            let mut f = LirFunction::new(nm, Linkage::External, sp);
            f.returns.push(FuncRetSpec {
                ty: LirType::I64,
                loc: ret_loc,
            });
            let bb = f.add_block(None, sp).unwrap();
            f.entry = Some(bb);
            let a0 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
            f.append_inst(bb, LirInstKind::ConstInt { dst: a0, value: 1 }, sp)
                .unwrap();
            f.set_terminator(
                bb,
                LirTerm::TailCall {
                    callee: LirCallee::Direct(cfid),
                    args: vec![CallArg {
                        vreg: a0,
                        loc: arg0_loc,
                    }],
                },
            );
            m.add_func(f).unwrap();
            verify_module(&m).unwrap();
        }

        // 9. Indirect Call with non-pointer callee -> Err.
        {
            let mut m = LirModule::new(target);
            let nm = m.intern("ind_bad").unwrap();
            let mut f = LirFunction::new(nm, Linkage::External, sp);
            let bb = f.add_block(None, sp).unwrap();
            f.entry = Some(bb);
            let non_ptr = f.add_vreg(LirType::I64, RegRole::General).unwrap();
            f.append_inst(
                bb,
                LirInstKind::ConstInt {
                    dst: non_ptr,
                    value: 0,
                },
                sp,
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::Call {
                    callee: LirCallee::Indirect(non_ptr),
                    args: vec![],
                    rets: vec![],
                    clobbers: vec![],
                },
                sp,
            )
            .unwrap();
            f.set_terminator(bb, LirTerm::Return(vec![]));
            m.add_func(f).unwrap();
            assert!(matches!(verify_module(&m), Err(Error::Verify(_))));
        }
    }
}
