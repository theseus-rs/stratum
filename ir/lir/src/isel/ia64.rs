//! Intel `Itanium` (`ia64`) 64-bit little-endian 128-bit EPIC bundle instruction emitter.

use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::isel::common::word::checked_branch_disp;
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(module, func, Ia64Emitter)
}

struct Ia64Emitter;

const IA64_ZERO: u8 = 0;
const IA64_FP: u8 = 7;
const IA64_SP: u8 = 12;
const IA64_TMP: u8 = 22;
const IA64_TMP2: u8 = 23;

// Canonical IA-64 41-bit slot constants (Intel Itanium Architecture SDM Vol. 3).
// All single-instruction bundle templates carry stop bit 0 (`;;`) so consecutive bundles obey
// Itanium architectural RAW dependency rules.
const TEMPLATE_MII: u8 = 0x01; // MII;;
const TEMPLATE_MLX: u8 = 0x05; // MLX;;
const TEMPLATE_MIB: u8 = 0x11; // MIB;;
const NOP_M: u64 = 0x0000_0800_0000; // nop.m 0
const NOP_I: u64 = 0x0000_0800_0000; // nop.i 0
const NOP_B: u64 = 0x0040_0000_0000; // nop.b 0
const BREAK_M: u64 = 0x0000_0000_0000; // break.m 0

/// Packs a 5-bit template and three 41-bit instruction slots into a 128-bit LE Itanium bundle.
fn pack_bundle(template: u8, s0: u64, s1: u64, s2: u64) -> [u8; 16] {
    let s0 = s0 & 0x01ff_ffff_ffff;
    let s1 = s1 & 0x01ff_ffff_ffff;
    let s2 = s2 & 0x01ff_ffff_ffff;
    let lo = u64::from(template & 0x1f) | (s0 << 5) | ((s1 & 0x3_ffff) << 46);
    let hi = (s1 >> 18) | (s2 << 23);
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&lo.to_le_bytes());
    out[8..16].copy_from_slice(&hi.to_le_bytes());
    out
}

/// Encodes an IA-64 A1 ALU slot (`add`, `sub`, `and`, `or`, `xor`) under predicate `qp`.
const fn slot_a1(x4: u64, x2b: u64, r1: u8, r2: u8, r3: u8, qp: u8) -> u64 {
    (8_u64 << 37)
        | (x4 << 29)
        | (x2b << 27)
        | ((r3 as u64 & 0x7f) << 20)
        | ((r2 as u64 & 0x7f) << 13)
        | ((r1 as u64 & 0x7f) << 6)
        | (qp as u64 & 0x3f)
}

/// Encodes an IA-64 A4 `adds r1 = imm14, r3` slot under predicate `qp`.
fn slot_adds(r1: u8, imm14: i16, r3: u8, qp: u8) -> u64 {
    let raw = u64::from(imm14.cast_unsigned());
    let sign_bit = (raw >> 13) & 1;
    let hi_bits = (raw >> 7) & 0x3f;
    let lo_bits = raw & 0x7f;
    (8_u64 << 37)
        | (sign_bit << 36)
        | (2_u64 << 34)
        | (hi_bits << 27)
        | ((u64::from(r3 & 0x7f)) << 20)
        | (lo_bits << 13)
        | ((u64::from(r1 & 0x7f)) << 6)
        | u64::from(qp & 0x3f)
}

/// Encodes an IA-64 I7/I5 variable shift slot (`shl`, `shr.u`, `shr`):
/// Major op 7, `za = 1`, `x2a = 0`, `zb = 1`, `ve = 0`, `x2c` in bits 31:30, `x2b` in bits 29:28.
/// Format I7 `shl r1 = r2, r3`: `x2c = 1, x2b = 0`.
/// Format I5 `shr.u r1 = r3, r2`: `x2c = 0, x2b = 0`; `shr r1 = r3, r2`: `x2c = 0, x2b = 2`.
const fn slot_shift(x2c: u64, x2b: u64, r1: u8, r2: u8, r3: u8) -> u64 {
    (7_u64 << 37)
        | (1_u64 << 36)
        | (1_u64 << 33)
        | (x2c << 30)
        | (x2b << 28)
        | ((r3 as u64 & 0x7f) << 20)
        | ((r2 as u64 & 0x7f) << 13)
        | ((r1 as u64 & 0x7f) << 6)
}

/// Encodes an IA-64 M1 load (`ld1`/`ld2`/`ld4`/`ld8`: x6 = 0/1/2/3).
const fn slot_ld(x6: u64, r1: u8, r3: u8) -> u64 {
    (4_u64 << 37) | (x6 << 30) | ((r3 as u64 & 0x7f) << 20) | ((r1 as u64 & 0x7f) << 6)
}

/// Encodes an IA-64 M4 store (`st1`/`st2`/`st4`/`st8`: x6 = 0x30/0x31/0x32/0x33).
const fn slot_st(x6: u64, r3: u8, r2: u8) -> u64 {
    (4_u64 << 37) | (x6 << 30) | ((r3 as u64 & 0x7f) << 20) | ((r2 as u64 & 0x7f) << 13)
}

/// Encodes an IA-64 A6 integer register compare (`cmp.eq`/`cmp.lt`/`cmp.ltu p6, p7 = r2, r3`).
const fn slot_cmp(major: u64, p1: u8, p2: u8, r2: u8, r3: u8) -> u64 {
    (major << 37)
        | ((p2 as u64 & 0x3f) << 27)
        | ((r3 as u64 & 0x7f) << 20)
        | ((r2 as u64 & 0x7f) << 13)
        | ((p1 as u64 & 0x3f) << 6)
}

/// Encodes an IA-64 I22 `mov r1 = b2` (`0x0000_0000_...`: major op 0, x3=0, x6=0x31).
const fn slot_mov_from_b(r1: u8, b2: u8) -> u64 {
    (0x31_u64 << 27) | ((b2 as u64 & 7) << 13) | ((r1 as u64 & 0x7f) << 6)
}

/// Encodes an IA-64 I21 `mov b1 = r2` (major op 0, x3=7, ih=0, wh=1).
const fn slot_mov_to_b(b1: u8, r2: u8) -> u64 {
    (7_u64 << 33) | (1_u64 << 20) | ((r2 as u64 & 0x7f) << 13) | ((b1 as u64 & 7) << 6)
}

/// Encodes an IA-64 B1 PC-relative branch (`br.cond.sptk.few target25`, disp in bundles).
const fn slot_br_cond(qp: u8, disp_bundles: i32) -> u64 {
    #[expect(clippy::cast_sign_loss, reason = "masked 21-bit IA-64 bundle offset")]
    let raw = (disp_bundles as u32) as u64;
    let s = (raw >> 20) & 1;
    let imm20b = raw & 0xf_ffff;
    (4_u64 << 37) | (s << 36) | (imm20b << 13) | (qp as u64 & 0x3f)
}

/// Encodes an IA-64 B3 direct PC-relative call (`br.call.sptk.many b0 = target25`).
const fn slot_br_call(b1: u8, disp_bundles: i32) -> u64 {
    #[expect(clippy::cast_sign_loss, reason = "masked 21-bit IA-64 bundle offset")]
    let raw = (disp_bundles as u32) as u64;
    let s = (raw >> 20) & 1;
    let imm20b = raw & 0xf_ffff;
    (5_u64 << 37) | (s << 36) | (imm20b << 13) | ((b1 as u64 & 7) << 6)
}

/// Encodes an IA-64 B4 indirect return (`br.ret.sptk.many b2`, major op 0, x6 = 0x21, p = 1, btype = 4).
const fn slot_br_ret(b2: u8) -> u64 {
    (0x21_u64 << 27) | ((b2 as u64 & 7) << 13) | (1_u64 << 12) | (4_u64 << 6)
}

/// Encodes an IA-64 B5 indirect call (`br.call.sptk.many b0 = b2`, major op 1).
const fn slot_br_call_ind(b1: u8, b2: u8) -> u64 {
    (1_u64 << 37) | ((b2 as u64 & 7) << 13) | ((b1 as u64 & 7) << 6)
}

/// Encodes an IA-64 MLX bundle containing `nop.m 0` + `movl r1 = imm64` (full 64-bit constant).
fn pack_movl_bundle(r1: u8, imm: u64) -> [u8; 16] {
    let sign_bit = (imm >> 63) & 1;
    let imm41 = (imm >> 22) & 0x01ff_ffff_ffff;
    let ic_bit = (imm >> 21) & 1;
    let mid5_bits = (imm >> 16) & 0x1f;
    let hi9_bits = (imm >> 7) & 0x1ff;
    let lo7_bits = imm & 0x7f;
    // X2 `movl`: major op 6, i@36, imm9d@27, imm5c@22, ic@21, imm7b@13, r1@6, qp=0.
    let s2 = (6_u64 << 37)
        | (sign_bit << 36)
        | (hi9_bits << 27)
        | (mid5_bits << 22)
        | (ic_bit << 21)
        | (lo7_bits << 13)
        | (u64::from(r1 & 0x7f) << 6);
    pack_bundle(TEMPLATE_MLX, NOP_M, imm41, s2)
}

impl Ia64Emitter {
    fn emit_mii(code: &mut CodeEmitter, s0: u64, s1: u64, s2: u64, span: Span) -> usize {
        code.push(pack_bundle(TEMPLATE_MII, s0, s1, s2).to_vec(), span)
    }

    fn emit_mib(code: &mut CodeEmitter, s0: u64, s1: u64, s2: u64, span: Span) -> usize {
        code.push(pack_bundle(TEMPLATE_MIB, s0, s1, s2).to_vec(), span)
    }

    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i64, span: Span) {
        if (-8192..=8191).contains(&imm) {
            #[expect(clippy::cast_possible_truncation, reason = "checked 14-bit IA-64 imm")]
            let s0 = slot_adds(dst, imm as i16, src, 0);
            Self::emit_mii(code, s0, NOP_I, NOP_I, span);
        } else {
            // Materialize out-of-range immediates into `dst` when `dst != src` (e.g. `IA64_TMP2`
            // inside `emit_store`) so live values in `IA64_TMP` (such as saved `b0`) are never clobbered.
            let tmp = if dst == src { IA64_TMP } else { dst };
            self.emit_mov_imm(code, tmp, imm.cast_unsigned(), span);
            let s0 = slot_a1(0, 0, dst, src, tmp, 0);
            Self::emit_mii(code, s0, NOP_I, NOP_I, span);
        }
    }
}

impl TargetEmitter for Ia64Emitter {
    fn word_bytes(&self) -> u32 {
        8
    }

    fn fp_header_bytes(&self) -> u32 {
        16
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i64::from(alloc_size);
        let alloc32 = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, IA64_SP, IA64_SP, -alloc, span);
        // Save return pointer `b0` into `IA64_TMP` then store at `[sp + alloc - 8]`.
        Self::emit_mii(code, NOP_M, slot_mov_from_b(IA64_TMP, 0), NOP_I, span);
        self.emit_store(code, IA64_TMP, IA64_SP, alloc32 - 8, MemSize::B8, span);
        self.emit_store(code, IA64_FP, IA64_SP, alloc32 - 16, MemSize::B8, span);
        self.emit_add_imm(code, IA64_FP, IA64_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, IA64_TMP, IA64_FP, -8, MemSize::B8, span);
        Self::emit_mii(code, NOP_M, slot_mov_to_b(0, IA64_TMP), NOP_I, span);
        self.emit_load(code, IA64_TMP, IA64_FP, -16, MemSize::B8, span);
        self.emit_mov_reg(code, IA64_SP, IA64_FP, span);
        self.emit_mov_reg(code, IA64_FP, IA64_TMP, span);
        Self::emit_mib(code, NOP_M, NOP_I, slot_br_ret(0), span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit_mii(code, NOP_M, NOP_I, NOP_I, span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit_mii(code, BREAK_M, NOP_I, NOP_I, span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        let s = imm.cast_signed();
        if (-8192..=8191).contains(&s) {
            #[expect(clippy::cast_possible_truncation, reason = "checked 14-bit IA-64 imm")]
            let s0 = slot_adds(dst, s as i16, IA64_ZERO, 0);
            Self::emit_mii(code, s0, NOP_I, NOP_I, span);
        } else {
            code.push(pack_movl_bundle(dst, imm).to_vec(), span);
        }
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let s0 = slot_adds(dst, 0, src, 0);
        Self::emit_mii(code, s0, NOP_I, NOP_I, span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        // Genuine IA-64 MLX `movl dst = sym64` bundle with R_IA64_IMM64 (0x23 = 35).
        code.push_with_fixup(
            pack_movl_bundle(dst, 0).to_vec(),
            span,
            EmittedFixup {
                offset: 0,
                width: 16,
                target,
                kind: RelocKind::Other(35), // R_IA64_IMM64
                addend,
                pc_relative: Some(false),
            },
        );
    }

    fn emit_load(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        base: u8,
        offset: i32,
        size: MemSize,
        span: Span,
    ) {
        let eff_base = if offset == 0 {
            base
        } else {
            self.emit_add_imm(code, IA64_TMP, base, i64::from(offset), span);
            IA64_TMP
        };
        let x6 = match size {
            MemSize::B1 => 0,
            MemSize::B2 => 1,
            MemSize::B4 => 2,
            MemSize::B8 => 3,
        };
        Self::emit_mii(code, slot_ld(x6, dst, eff_base), NOP_I, NOP_I, span);
    }

    fn emit_store(
        &mut self,
        code: &mut CodeEmitter,
        src: u8,
        base: u8,
        offset: i32,
        size: MemSize,
        span: Span,
    ) {
        let eff_base = if offset == 0 {
            base
        } else {
            self.emit_add_imm(code, IA64_TMP2, base, i64::from(offset), span);
            IA64_TMP2
        };
        let x6 = match size {
            MemSize::B1 => 0x30,
            MemSize::B2 => 0x31,
            MemSize::B4 => 0x32,
            MemSize::B8 => 0x33,
        };
        Self::emit_mii(code, slot_st(x6, eff_base, src), NOP_I, NOP_I, span);
    }

    fn emit_alu(
        &mut self,
        code: &mut CodeEmitter,
        op: CoreAluOp,
        dst: u8,
        lhs: u8,
        rhs: u8,
        span: Span,
    ) {
        match op {
            CoreAluOp::Add => {
                Self::emit_mii(code, slot_a1(0, 0, dst, lhs, rhs, 0), NOP_I, NOP_I, span);
            }
            CoreAluOp::Sub => {
                Self::emit_mii(code, slot_a1(1, 1, dst, lhs, rhs, 0), NOP_I, NOP_I, span);
            }
            CoreAluOp::And => {
                Self::emit_mii(code, slot_a1(3, 0, dst, lhs, rhs, 0), NOP_I, NOP_I, span);
            }
            CoreAluOp::Or => {
                Self::emit_mii(code, slot_a1(3, 2, dst, lhs, rhs, 0), NOP_I, NOP_I, span);
            }
            CoreAluOp::Xor => {
                Self::emit_mii(code, slot_a1(3, 3, dst, lhs, rhs, 0), NOP_I, NOP_I, span);
            }
            CoreAluOp::Shl => {
                // Format I7 `shl r1 = r2, r3` shifts `r2` (lhs) left by `r3` (rhs).
                Self::emit_mii(code, NOP_M, slot_shift(1, 0, dst, lhs, rhs), NOP_I, span);
            }
            CoreAluOp::LShr => {
                // Format I5 `shr.u r1 = r3, r2` shifts `r3` (lhs) right logically by `r2` (rhs).
                Self::emit_mii(code, NOP_M, slot_shift(0, 0, dst, rhs, lhs), NOP_I, span);
            }
            CoreAluOp::AShr => {
                // Format I5 `shr r1 = r3, r2` shifts `r3` (lhs) right arithmetically by `r2` (rhs).
                Self::emit_mii(code, NOP_M, slot_shift(0, 2, dst, rhs, lhs), NOP_I, span);
            }
        }
    }

    fn emit_mul_div(
        &mut self,
        _code: &mut CodeEmitter,
        _op: MulDivOp,
        _dst: u8,
        _lhs: u8,
        _rhs: u8,
        _span: Span,
    ) -> bool {
        false
    }

    fn emit_cmp(
        &mut self,
        code: &mut CodeEmitter,
        pred: CmpKind,
        dst: u8,
        lhs: u8,
        rhs: u8,
        span: Span,
    ) {
        // Predicated IA-64 compare: `cmp.<op> p6, p7 = lhs, rhs`, then `(p6) mov dst = 1; (p7) mov dst = 0`.
        let major = match pred {
            CmpKind::Eq => 0x0e,
            CmpKind::Slt => 0x0c,
            CmpKind::Ult => 0x0d,
        };
        let s_cmp = slot_cmp(major, 6, 7, lhs, rhs);
        Self::emit_mii(code, s_cmp, NOP_I, NOP_I, span);
        let s_t = slot_adds(dst, 1, IA64_ZERO, 6);
        let s_f = slot_adds(dst, 0, IA64_ZERO, 7);
        Self::emit_mii(code, s_t, s_f, NOP_I, span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = Self::emit_mib(code, NOP_M, NOP_I, slot_br_cond(0, 0), span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        // `cmp.eq p6, p7 = cond, r0`, then `(p7) br.cond target` (p7 is true when cond != 0).
        let s_cmp = slot_cmp(0x0e, 6, 7, cond, IA64_ZERO);
        Self::emit_mii(code, s_cmp, NOP_I, NOP_I, span);
        let off = code.byte_offset;
        let idx = Self::emit_mib(code, NOP_M, NOP_I, slot_br_cond(7, 0), span);
        (idx, off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        is_cond: bool,
    ) -> Result<()> {
        let disp_bundles = checked_branch_disp("IA-64", inst_offset, target_offset, 0, 4, 21)?;
        let qp = if is_cond { 7 } else { 0 };
        let patched = pack_bundle(TEMPLATE_MIB, NOP_M, NOP_I, slot_br_cond(qp, disp_bundles));
        bytes.copy_from_slice(&patched);
        Ok(())
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        code.push_with_fixup(
            pack_bundle(TEMPLATE_MIB, NOP_M, NOP_I, slot_br_call(0, 0)).to_vec(),
            span,
            EmittedFixup {
                offset: 0,
                width: 16,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(73), // R_IA64_PCREL21B
                addend: 0,
                pc_relative: Some(true),
            },
        );
    }

    fn emit_call_indirect(
        &mut self,
        code: &mut CodeEmitter,
        target_reg: u8,
        span: Span,
    ) -> Result<()> {
        // `mov b6 = target_reg` followed by `br.call.sptk.many b0 = b6`.
        Self::emit_mii(code, NOP_M, slot_mov_to_b(6, target_reg), NOP_I, span);
        Self::emit_mib(code, NOP_M, NOP_I, slot_br_call_ind(0, 6), span);
        let _ = NOP_B;
        Ok(())
    }
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "unit tests inspect fixed 16-byte Itanium bundles"
)]
mod tests {
    use super::*;
    use stratum_diagnostics::FileId;

    fn unpack_slots(bytes: &[u8]) -> (u8, u64, u64, u64) {
        let lo = u64::from_le_bytes(bytes[0..8].try_into().unwrap_or([0; 8]));
        let hi = u64::from_le_bytes(bytes[8..16].try_into().unwrap_or([0; 8]));
        let tmpl = (lo & 0x1f) as u8;
        let s0 = (lo >> 5) & 0x01ff_ffff_ffff;
        let s1 = ((lo >> 46) & 0x3_ffff) | ((hi & 0x7f_ffff) << 18);
        let s2 = (hi >> 23) & 0x01ff_ffff_ffff;
        (tmpl, s0, s1, s2)
    }

    #[test]
    fn large_frame_prologue_sets_stop_bits_and_preserves_saved_b0_in_tmp() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = Ia64Emitter;
        let mut code = CodeEmitter::new();
        em.emit_prologue(&mut code, 16_384, sp);
        em.emit_epilogue_ret(&mut code, 16_384, sp);

        // Every emitted bundle must carry stop bit 0 (`;;`).
        for inst in &code.insts {
            assert_eq!(inst.bytes.len(), 16);
            let tmpl = inst.bytes[0] & 0x1f;
            assert!(
                matches!(tmpl, TEMPLATE_MII | TEMPLATE_MLX | TEMPLATE_MIB),
                "unexpected IA-64 bundle template {tmpl:#04x}"
            );
            assert_eq!(tmpl & 1, 1, "bundle template {tmpl:#04x} missing stop bit");
        }

        // Between `mov r22 = b0` and `st8 [r23] = r22`, no bundle may write to `IA64_TMP` (r22).
        let mov_b0_slot = slot_mov_from_b(IA64_TMP, 0);
        let st8_b0_slot = slot_st(0x33, IA64_TMP2, IA64_TMP);
        let mov_idx = code
            .insts
            .iter()
            .position(|i| unpack_slots(&i.bytes).2 == mov_b0_slot)
            .unwrap_or(usize::MAX);
        let st_idx = code
            .insts
            .iter()
            .position(|i| unpack_slots(&i.bytes).1 == st8_b0_slot)
            .unwrap_or(usize::MAX);
        assert!(mov_idx < st_idx);
        assert!(st_idx < code.insts.len());
        for inst in &code.insts[mov_idx + 1..st_idx] {
            let (tmpl, s0, _s1, s2) = unpack_slots(&inst.bytes);
            let dst_reg = if tmpl == TEMPLATE_MLX {
                ((s2 >> 6) & 0x7f) as u8
            } else {
                ((s0 >> 6) & 0x7f) as u8
            };
            assert_eq!(
                dst_reg, IA64_TMP2,
                "address materialization for b0 store must target IA64_TMP2 (r23), not r{dst_reg}"
            );
        }
    }

    #[test]
    fn br_ret_and_variable_shifts_match_itanium_sdm_encodings() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = Ia64Emitter;

        // `br.ret.sptk.many b0 ;;` must match canonical MIB bundle 0x00840008800002000000000100000011.
        let ret_bundle = pack_bundle(TEMPLATE_MIB, NOP_M, NOP_I, slot_br_ret(0));
        let lo = u64::from_le_bytes(ret_bundle[0..8].try_into().unwrap_or([0; 8]));
        let hi = u64::from_le_bytes(ret_bundle[8..16].try_into().unwrap_or([0; 8]));
        assert_eq!(
            u128::from(lo) | (u128::from(hi) << 64),
            0x0084_0008_8000_0200_0000_0001_0000_0011_u128
        );

        // `shl r1 = r2, r3` (r2 = lhs, r3 = rhs), `shr.u`/`shr r1 = r2, r3` (r3 = lhs, r2 = rhs).
        for (op, expected_s1) in [
            (CoreAluOp::Shl, 0x00f2_4030_4040_u64),
            (CoreAluOp::LShr, 0x00f2_0020_6040_u64),
            (CoreAluOp::AShr, 0x00f2_2020_6040_u64),
        ] {
            let mut code = CodeEmitter::new();
            em.emit_alu(&mut code, op, 1, 2, 3, sp);
            assert_eq!(code.insts.len(), 1);
            let (tmpl, s0, s1, s2) = unpack_slots(&code.insts[0].bytes);
            assert_eq!(tmpl, TEMPLATE_MII);
            assert_eq!(s0, NOP_M);
            assert_eq!(s1, expected_s1);
            assert_eq!(s2, NOP_I);
        }

        let mut bundle = [0_u8; 16];
        assert!(em.patch_branch(&mut bundle, 0, 0x0100_0000, false).is_err());
        assert!(em.patch_branch(&mut bundle, 0, 8, false).is_err());
    }
}
