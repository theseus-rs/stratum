//! Texas Instruments `TMS320C6x` (`tic6x`) 32-bit little-endian VLIW DSP instruction emitter.

use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc, LocalLabelFixup};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::catalog::AsmCoder;
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::isel::common::word::checked_branch_disp;
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(
        module,
        func,
        Tic6xEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct Tic6xEmitter {
    coder: AsmCoder,
}

const C6X_PTR_TMP: u8 = 0; // a0 (A-file byte-address temp for unaligned offsets)
const C6X_TMP: u8 = 1; // a1
const C6X_FP: u8 = 15; // a15
const C6X_BTMP: u8 = 16; // b0 (B-file offset temp)
const C6X_BPTR_TMP: u8 = 17; // b1 (B-file byte-address temp for unaligned offsets)
const C6X_RA: u8 = 19; // b3 (file B, reg 3)
const C6X_SP: u8 = 31; // b15 (file B, reg 15)

/// Encodes TI C6x `.S` `mvkh imm16, reg`: `(dst5<<23) | (imm16<<7) | 0x68 | (s<<1)`.
fn c6x_mvkh(reg: u8, hi16: u16) -> u32 {
    let s = u32::from(reg >= 16);
    let r = u32::from(reg & 15);
    (r << 23) | (u32::from(hi16) << 7) | 0x68 | (s << 1)
}

/// Encodes TI C6x `.D` indexed/offset load/store `ldw`/`ldhu`/`ldbu`/`stw`/`sth`/`stb`:
/// mode = 0b0101 (positive offset), baseR in bits 22:18, offsetR in 17:13, dst/src in 27:23.
fn c6x_mem_reg_off(op3: u32, reg: u8, base: u8, off_reg: u8) -> u32 {
    let side = u32::from(reg >= 16);
    let base_side = u32::from(base >= 16);
    let reg_idx = u32::from(reg & 15);
    let base_idx = u32::from(base & 15);
    let off_idx = u32::from(off_reg & 15);
    (reg_idx << 23)
        | (base_idx << 18)
        | (off_idx << 13)
        | (0x05 << 9)
        | (base_side << 7)
        | (op3 << 4)
        | 0x04
        | (side << 1)
}

/// Encodes TI C6x `.L` compare (`cmpeq` = 0x53, `cmplt` = 0x57, `cmpltu` = 0x5f).
fn c6x_cmp(op7: u32, dst: u8, lhs: u8, rhs: u8) -> u32 {
    let s = u32::from(dst >= 16);
    let d = u32::from(dst & 15);
    let l = u32::from(lhs & 15);
    let r = u32::from(rhs & 15);
    (d << 23) | (r << 18) | (l << 13) | (op7 << 5) | 0x18 | (s << 1)
}

/// Encodes TI C6x `.S` logical right shift `shru.s1 lhs, rhs, dst` (op = 0x27).
fn c6x_shru(dst: u8, lhs: u8, rhs: u8) -> u32 {
    let s = u32::from(dst >= 16);
    let d = u32::from(dst & 15);
    let l = u32::from(lhs & 15);
    let r = u32::from(rhs & 15);
    (d << 23) | (l << 18) | (r << 13) | (0x27 << 6) | 0x20 | (s << 1)
}

/// Encodes TI C6x `.S` PC-relative branch `[pred] b.s1 disp21`:
/// creg (bits 31:29): 0 = uncond, 4 = `[a1]`; z (bit 28): 0 = non-zero, 1 = zero.
fn c6x_branch(creg: u32, z: u32, disp21: i32) -> u32 {
    #[expect(clippy::cast_sign_loss, reason = "masked 21-bit C6x word displacement")]
    let raw = (disp21 as u32) & 0x001f_ffff;
    (creg << 29) | (z << 28) | (raw << 7) | 0x10
}

/// Encodes TI C6x cross-side `MV.L1X Bsrc, Adst` / `MV.L2X Asrc, Bdst` (`ADD.LxX 0, src, dst`).
fn c6x_mv_cross(dst: u8, src: u8) -> u32 {
    let s = u32::from(dst >= 16);
    let d = u32::from(dst & 15);
    let r = u32::from(src & 15);
    (d << 23) | (r << 18) | (1 << 12) | (0x02 << 5) | 0x18 | (s << 1)
}

/// Encodes TI C6x `.S2` register branch `b.s2 reg` (`0x0000_0362 | (reg << 18)`).
fn c6x_branch_reg(reg: u8) -> u32 {
    let s = u32::from(reg >= 16);
    let r = u32::from(reg & 15);
    (r << 18) | 0x0360 | (s << 1)
}

impl Tic6xEmitter {
    fn emit_word(code: &mut CodeEmitter, word: u32, span: Span) -> usize {
        code.push(word.to_le_bytes().to_vec(), span)
    }

    fn emit_branch_delay(&mut self, code: &mut CodeEmitter, span: Span) {
        // C6x branches have 5 delay slots (`nop 5`).
        self.coder.emit(code, "nop", &[AsmCoder::imm(5)], span);
    }

    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        self.emit_mov_imm(code, C6X_TMP, i64::from(imm).cast_unsigned(), span);
        if dst < 16 {
            let s = self.coder.gpr(src);
            let t = self.coder.gpr(C6X_TMP);
            let d = self.coder.gpr(dst);
            self.coder.emit(code, "add.l1", &[s, t, d], span);
        } else {
            // File-B SP adjustment using `b0` temp (unused by allocator) + `add.l2`.
            let b0 = self.coder.reg("b0");
            self.emit_mov_imm_reg(code, 16, i64::from(imm).cast_unsigned(), span);
            let s = self.coder.gpr(src);
            let d = self.coder.gpr(dst);
            self.coder.emit(code, "add.l2", &[s, b0, d], span);
        }
    }

    fn emit_mov_imm_reg(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit C6x immediate")]
        let v = imm as u32;
        #[expect(clippy::cast_possible_truncation, reason = "low 16-bit C6x immediate")]
        let lo = (v as u16).cast_signed();
        let hi = (v >> 16) as u16;
        let mvk = if dst < 16 { "mvk.s1" } else { "mvk.s2" };
        let d = self.coder.gpr(dst);
        self.coder
            .emit(code, mvk, &[AsmCoder::imm(i128::from(lo)), d], span);
        if !(-32768..=32767).contains(&v.cast_signed()) {
            Self::emit_word(code, c6x_mvkh(dst, hi), span);
        }
    }

    /// Prepares `(eff_base, off_reg)` on the same register file as `base` for `.D1`/`.D2`
    /// scaled loads/stores. When `offset` is not divisible by `scale`, adds the byte `offset`
    /// into a same-side temporary pointer register (`a0`/`b1`) and uses a zero offset register.
    fn prepare_mem_addr(
        &mut self,
        code: &mut CodeEmitter,
        base: u8,
        offset: i32,
        scale: i32,
        span: Span,
    ) -> (u8, u8) {
        let (off_reg, ptr_tmp, add_op) = if base < 16 {
            (C6X_TMP, C6X_PTR_TMP, "add.l1")
        } else {
            (C6X_BTMP, C6X_BPTR_TMP, "add.l2")
        };
        if (offset % scale) == 0 {
            self.emit_mov_imm_reg(
                code,
                off_reg,
                i64::from(offset / scale).cast_unsigned(),
                span,
            );
            (base, off_reg)
        } else {
            self.emit_mov_imm_reg(code, off_reg, i64::from(offset).cast_unsigned(), span);
            let b = self.coder.gpr(base);
            let o = self.coder.gpr(off_reg);
            let p = self.coder.gpr(ptr_tmp);
            self.coder.emit(code, add_op, &[b, o, p], span);
            self.emit_mov_imm_reg(code, off_reg, 0, span);
            (ptr_tmp, off_reg)
        }
    }
}

impl TargetEmitter for Tic6xEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        8
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, C6X_SP, C6X_SP, -alloc, span);
        self.emit_store(code, C6X_RA, C6X_SP, alloc - 4, MemSize::B4, span);
        self.emit_store(code, C6X_FP, C6X_SP, alloc - 8, MemSize::B4, span);
        // Copy SP (`b15`) + alloc to FP (`a15`) via cross-path `mv.l1x` + add.
        Self::emit_word(code, c6x_mv_cross(C6X_FP, C6X_SP), span);
        self.emit_add_imm(code, C6X_FP, C6X_FP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, C6X_RA, C6X_FP, -4, MemSize::B4, span);
        self.emit_load(code, C6X_TMP, C6X_FP, -8, MemSize::B4, span);
        Self::emit_word(code, c6x_mv_cross(C6X_SP, C6X_FP), span);
        self.emit_mov_reg(code, C6X_FP, C6X_TMP, span);
        Self::emit_word(code, c6x_branch_reg(C6X_RA), span);
        self.emit_branch_delay(code, span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        // TI C6x `swe` (Software Exception): `0x1000_0000`.
        Self::emit_word(code, 0x1000_0000, span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        self.emit_mov_imm_reg(code, dst, imm, span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        if dst < 16 && src < 16 {
            let s = self.coder.gpr(src);
            let d = self.coder.gpr(dst);
            self.coder.emit(code, "mv.l1", &[s, d], span);
        } else {
            Self::emit_word(code, c6x_mv_cross(dst, src), span);
        }
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        let d = self.coder.gpr(dst);
        self.coder.emit_fixup(
            code,
            "mvk.s1",
            &[AsmCoder::imm(0), d],
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(9), // R_C6000_ABS_L16
                addend,
                pc_relative: Some(false),
            },
            span,
        );
        code.push_with_fixup(
            c6x_mvkh(dst, 0).to_le_bytes().to_vec(),
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(10), // R_C6000_ABS_H16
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
        let (op3, scale) = match size {
            MemSize::B1 => (0x01, 1),               // ldbu
            MemSize::B2 => (0x00, 2),               // ldhu
            MemSize::B4 | MemSize::B8 => (0x06, 4), // ldw
        };
        let (eff_base, off_reg) = self.prepare_mem_addr(code, base, offset, scale, span);
        Self::emit_word(code, c6x_mem_reg_off(op3, dst, eff_base, off_reg), span);
        // C6x loads have 4 delay slots (`nop 4`).
        self.coder.emit(code, "nop", &[AsmCoder::imm(4)], span);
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
        let (op3, scale) = match size {
            MemSize::B1 => (0x03, 1),               // stb
            MemSize::B2 => (0x05, 2),               // sth
            MemSize::B4 | MemSize::B8 => (0x07, 4), // stw
        };
        let (eff_base, off_reg) = self.prepare_mem_addr(code, base, offset, scale, span);
        Self::emit_word(code, c6x_mem_reg_off(op3, src, eff_base, off_reg), span);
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
        // B-file target (e.g. `b15` SP in DynAlloca): route through A-file `C6X_TMP` so every
        // ALU op executes uniformly on the A-file functional units.
        let (eff_dst, eff_lhs) = if dst >= 16 {
            Self::emit_word(code, c6x_mv_cross(C6X_TMP, lhs), span);
            (C6X_TMP, C6X_TMP)
        } else {
            (dst, lhs)
        };
        if op == CoreAluOp::LShr {
            Self::emit_word(code, c6x_shru(eff_dst, eff_lhs, rhs), span);
        } else {
            let mnem = match op {
                CoreAluOp::Add => "add.l1",
                CoreAluOp::Sub => "sub.l1",
                CoreAluOp::And => "and.l1",
                CoreAluOp::Or => "or.l1",
                CoreAluOp::Xor => "xor.l1",
                CoreAluOp::Shl => "shl.s1",
                CoreAluOp::AShr | CoreAluOp::LShr => "shr.s1",
            };
            let l = self.coder.gpr(eff_lhs);
            let r = self.coder.gpr(rhs);
            let d = self.coder.gpr(eff_dst);
            self.coder.emit(code, mnem, &[l, r, d], span);
        }
        if dst >= 16 {
            Self::emit_word(code, c6x_mv_cross(dst, C6X_TMP), span);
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
        let op7 = match pred {
            CmpKind::Eq => 0x53,
            CmpKind::Slt => 0x57,
            CmpKind::Ult => 0x5f,
        };
        Self::emit_word(code, c6x_cmp(op7, dst, lhs, rhs), span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = Self::emit_word(code, c6x_branch(0, 0, 0), span);
        self.emit_branch_delay(code, span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        // Copy `cond` into predicate register `a1` (`C6X_TMP`), then `[a1] b.s1 disp21`.
        self.emit_mov_reg(code, C6X_TMP, cond, span);
        let off = code.byte_offset;
        let idx = Self::emit_word(code, c6x_branch(4, 0, 0), span);
        self.emit_branch_delay(code, span);
        (idx, off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        is_cond: bool,
    ) -> Result<()> {
        // Per TI TMS320C6000 (SPRU189/SPRU732), `B.S1 scst21` computes
        // `target = PCE1 + (scst21 << 2)` where `PCE1` is the 32-byte-aligned
        // fetch-packet base (`inst_offset & !31`).
        let pce1 = inst_offset & !31;
        let disp21 = checked_branch_disp("TIC6x", pce1, target_offset, 0, 2, 21)?;
        let creg = if is_cond { 4 } else { 0 };
        bytes.copy_from_slice(&c6x_branch(creg, 0, disp21).to_le_bytes());
        Ok(())
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        // C64x+ `callp.s2 disp21, b3` (`0x1000_0012 | (disp21 << 7)`: creg=0, z=1, s=1)
        // links the return PC (after the 5 delay slots) into `b3`.
        code.push_with_fixup(
            0x1000_0012_u32.to_le_bytes().to_vec(),
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(4), // R_C6000_PCR_S21
                addend: 0,
                pc_relative: Some(true),
            },
        );
        self.emit_branch_delay(code, span);
    }

    fn emit_call_indirect(
        &mut self,
        code: &mut CodeEmitter,
        target_reg: u8,
        span: Span,
    ) -> Result<()> {
        // Load return label address into `b3` (`C6X_RA`), copy target to `b0` (`16`),
        // then `b.s2 b0` + `nop 5` + `ret_lbl: nop`.
        let ret_lbl = code.alloc_local_label();
        let ra = self.coder.gpr(C6X_RA);
        let lo_idx = self
            .coder
            .emit(code, "mvk.s2", &[AsmCoder::imm(0), ra], span);
        code.add_local_fixup(
            lo_idx,
            LocalLabelFixup {
                offset: 0,
                width: 4,
                label_id: ret_lbl,
                kind: RelocKind::Other(9), // R_C6000_ABS_L16
                addend: 0,
                pc_relative: Some(false),
            },
        );
        let hi_idx = Self::emit_word(code, c6x_mvkh(C6X_RA, 0), span);
        code.add_local_fixup(
            hi_idx,
            LocalLabelFixup {
                offset: 0,
                width: 4,
                label_id: ret_lbl,
                kind: RelocKind::Other(10), // R_C6000_ABS_H16
                addend: 0,
                pc_relative: Some(false),
            },
        );
        self.emit_mov_reg(code, 16, target_reg, span);
        Self::emit_word(code, c6x_branch_reg(16), span);
        self.emit_branch_delay(code, span);
        let ret_idx = self.coder.emit(code, "nop", &[], span);
        code.attach_local_label(ret_idx, ret_lbl);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alloc_prelude::*;
    use crate::target::LirTarget;
    use stratum_diagnostics::FileId;

    #[test]
    #[expect(
        clippy::indexing_slicing,
        reason = "every C6x instruction emitted by emit_load is 4 bytes"
    )]
    fn load_from_b_file_sp_uses_b_file_offset_and_unaligned_adds_byte_offset() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = Tic6xEmitter {
            coder: AsmCoder::new(LirTarget::Tic6xElf, None),
        };

        // 1. Aligned B-file base (`C6X_SP = b15 = 31`), offset 8, B4:
        //    must load scaled offset (2) into B-file `b0` (`C6X_BTMP = 16`, NOT `a1 = 1`),
        //    and encode `ldw` with `base_side = 1` and `offsetR = 0` (`b0`).
        let mut code = CodeEmitter::new();
        em.emit_load(&mut code, 4, C6X_SP, 8, MemSize::B4, sp);
        let words: Vec<u32> = code
            .insts
            .iter()
            .map(|i| u32::from_le_bytes([i.bytes[0], i.bytes[1], i.bytes[2], i.bytes[3]]))
            .collect();
        // `words[0]` = `mvk.s2 2, b0` (bit 1 == 1 for side B, dst == 0)
        assert_eq!((words[0] >> 1) & 1, 1, "offset load must target B-file");
        assert_eq!((words[0] >> 23) & 31, 0, "offset load must target b0");
        // `words[1]` = `ldw *+b15[b0], a4`
        assert_eq!(words[1], c6x_mem_reg_off(0x06, 4, C6X_SP, C6X_BTMP));

        // 2. Unaligned B-file base (`C6X_SP`), offset 3, B4:
        //    must compute `b1 = b15 + 3` (`add.l2`) and load with `offsetR = b0 = 0`.
        let mut ucode = CodeEmitter::new();
        em.emit_load(&mut ucode, 4, C6X_SP, 3, MemSize::B4, sp);
        assert!(
            ucode
                .insts
                .iter()
                .map(|i| u32::from_le_bytes([i.bytes[0], i.bytes[1], i.bytes[2], i.bytes[3]]))
                .any(|w| w == c6x_mem_reg_off(0x06, 4, C6X_BPTR_TMP, C6X_BTMP)),
            "unaligned B-file load must use ptr_tmp b1 and zero offset b0"
        );
    }

    #[test]
    #[expect(
        clippy::indexing_slicing,
        reason = "every C6x instruction emitted by emit_mov_imm_reg is 4 bytes"
    )]
    fn mov_imm_emits_mvkh_zero_for_unsigned_16bit_values_with_bit15_set() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = Tic6xEmitter {
            coder: AsmCoder::new(LirTarget::Tic6xElf, None),
        };

        for val in [0x0000_8000_u64, 0x0000_ffff_u64] {
            let mut code = CodeEmitter::new();
            em.emit_mov_imm(&mut code, 4, val, sp);
            assert_eq!(
                code.insts.len(),
                2,
                "C6x emit_mov_imm({val:#x}) must emit `mvk` + `mvkh dst, 0`"
            );
            let mvkh = u32::from_le_bytes([
                code.insts[1].bytes[0],
                code.insts[1].bytes[1],
                code.insts[1].bytes[2],
                code.insts[1].bytes[3],
            ]);
            assert_eq!(mvkh, c6x_mvkh(4, 0));
        }

        // Values already representable as signed 16-bit omit `mvkh`.
        for val in [0x0000_7fff_u64, 0xffff_8000_u64, 0xffff_ffff_u64] {
            let mut code = CodeEmitter::new();
            em.emit_mov_imm(&mut code, 4, val, sp);
            assert_eq!(
                code.insts.len(),
                1,
                "C6x emit_mov_imm({val:#x}) fits in signed 16-bit `mvk`"
            );
        }
    }

    #[test]
    #[expect(
        clippy::indexing_slicing,
        reason = "every C6x instruction emitted by emit_call_direct is 4 bytes"
    )]
    fn call_direct_emits_callp_s2_with_5_cycle_delay_slot() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = Tic6xEmitter {
            coder: AsmCoder::new(LirTarget::Tic6xElf, None),
        };
        let mut code = CodeEmitter::new();
        let fid = LirFuncId::from_raw(0);
        em.emit_call_direct(&mut code, fid, sp);
        assert_eq!(code.insts.len(), 2, "expected CALLP.S2 + `nop 5`");
        let call_word = u32::from_le_bytes([
            code.insts[0].bytes[0],
            code.insts[0].bytes[1],
            code.insts[0].bytes[2],
            code.insts[0].bytes[3],
        ]);
        assert_eq!(
            call_word, 0x1000_0012,
            "must encode CALLP.S2 (creg=0, z=1), not B.S2"
        );
        assert_eq!(code.insts[0].fixups.len(), 1);
        assert_eq!(code.insts[0].fixups[0].kind, RelocKind::Other(4));
        let delay_word = u32::from_le_bytes([
            code.insts[1].bytes[0],
            code.insts[1].bytes[1],
            code.insts[1].bytes[2],
            code.insts[1].bytes[3],
        ]);
        assert_eq!(
            delay_word, 0x0000_8000,
            "CALLP.S2 must be followed by `nop 5`"
        );

        let mut br = [0; 4];
        assert!(em.patch_branch(&mut br, 0, 0x0040_0000, false).is_err());
    }

    #[test]
    fn patch_branch_uses_32_byte_fetch_packet_base_pce1() {
        let mut em = Tic6xEmitter {
            coder: AsmCoder::new(LirTarget::Tic6xElf, None),
        };
        for (inst_offset, target_offset, is_cond, expected_disp21) in [
            (4_u64, 32_u64, false, 8_i32),
            (4, 32, true, 8),
            (28, 32, false, 8),
            (36, 32, true, 0),
            (36, 0, false, -8),
        ] {
            let mut br = [0_u8; 4];
            em.patch_branch(&mut br, inst_offset, target_offset, is_cond)
                .unwrap();
            let word = u32::from_le_bytes(br);
            let creg = if is_cond { 4 } else { 0 };
            assert_eq!(
                word,
                c6x_branch(creg, 0, expected_disp21),
                "inst_offset={inst_offset}, target_offset={target_offset} must encode disp21={expected_disp21}"
            );
        }
    }
}
