//! Shared instruction-selection infrastructure used by per-ISA emitters under `isel/`.

use crate::alloc_prelude::*;
use crate::error::{Error, Result};
use crate::inst::{LirInstKind, LirType};
use crate::model::LirFunction;

pub(super) mod accum;
pub(super) mod catalog;
pub(super) mod generic;
pub(super) mod i8080;
pub(super) mod moto8;
pub(super) mod word;

/// Rejects functions containing live scalar integer or floating-point types wider than the
/// backend's native register representation (`max_int_bits` and `max_float_bits`).
pub(super) fn validate_native_widths(
    func: &LirFunction,
    max_int_bits: u32,
    max_float_bits: u32,
) -> Result<()> {
    let is_too_wide = |ty: LirType| -> bool {
        match ty {
            LirType::I8 | LirType::Ptr => false,
            LirType::I16 | LirType::I32 | LirType::I64 => ty.byte_size() * 8 > max_int_bits,
            LirType::F32 | LirType::F64 => ty.byte_size() * 8 > max_float_bits,
        }
    };
    let mut bad = false;
    for p in &func.params {
        bad |= is_too_wide(func.vreg(p.vreg).ty);
    }
    for ret in &func.returns {
        bad |= is_too_wide(ret.ty);
    }
    for (_, bb) in &func.blocks {
        for &iid in &bb.insts {
            let kind = &func.inst(iid).kind;
            match kind {
                LirInstKind::AtomicLoad { size, .. }
                | LirInstKind::AtomicStore { size, .. }
                | LirInstKind::AtomicRmw { size, .. }
                | LirInstKind::AtomicCmpXchg { size, .. }
                    if u32::from(size.bytes()) * 8 > max_int_bits =>
                {
                    return Err(Error::Unsupported(
                        "atomic width exceeds target native integer register width",
                    ));
                }
                _ => {}
            }
            kind.for_each_def(|v| bad |= is_too_wide(func.vreg(v).ty));
            kind.for_each_use(|v| bad |= is_too_wide(func.vreg(v).ty));
        }
        for term in bb.terminator.as_slice() {
            term.for_each_use(|v| bad |= is_too_wide(func.vreg(v).ty));
        }
    }
    if bad {
        return Err(Error::Unsupported(
            "scalar type exceeds target native register width",
        ));
    }
    Ok(())
}

/// Emits sequential register-to-register moves realizing the parallel assignment
/// `dst_i <- src_i` (with distinct destinations) without clobbering unread source registers.
///
/// Cycles are broken using `scratch`, which must not appear as a source or destination in `moves`.
pub(super) fn emit_parallel_reg_moves<R: Copy + Eq>(
    mut pending: Vec<(R, R)>,
    scratch: R,
    mut emit_mov: impl FnMut(R, R),
) {
    pending.retain(|(d, s)| d != s);
    while !pending.is_empty() {
        if let Some(pos) = pending
            .iter()
            .position(|(d, _)| !pending.iter().any(|(_, s)| s == d))
        {
            let (d, s) = pending.swap_remove(pos);
            emit_mov(d, s);
        } else {
            #[expect(
                clippy::indexing_slicing,
                reason = "`pending` is non-empty inside the surrounding while loop"
            )]
            let (cycle_d, _) = pending[0];
            emit_mov(scratch, cycle_d);
            for (_, s) in &mut pending {
                if *s == cycle_d {
                    *s = scratch;
                }
            }
        }
    }
}
