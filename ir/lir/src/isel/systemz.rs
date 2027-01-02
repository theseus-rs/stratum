//! IBM `SystemZ` (`s390x`) hardware instruction emitter.

use crate::alloc_prelude::*;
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
    emit_generic_function(module, func, S390xEmitter)
}

struct S390xEmitter;

const S390_TMP: u8 = 0; // r0: non-base internal temp (never used as B2 or shift count)
const S390_S0: u8 = 1; // r1: caller-saved scratch0 (dead at function prologue)
const S390_FP: u8 = 11;
const S390_S1: u8 = 12; // callee-saved scratch GPR preserved in frame header
const S390_ADDR: u8 = 13; // callee-saved non-zero address temp preserved in frame header
const S390_RA: u8 = 14;
const S390_SP: u8 = 15;

impl S390xEmitter {
    fn rre(code: &mut CodeEmitter, op: u16, r1: u8, r2: u8, span: Span) -> usize {
        let [hi, lo] = op.to_be_bytes();
        code.push(vec![hi, lo, 0x00, ((r1 & 0x0f) << 4) | (r2 & 0x0f)], span)
    }

    fn rxy(
        code: &mut CodeEmitter,
        op1: u8,
        op2: u8,
        r1: u8,
        b2: u8,
        disp: i32,
        span: Span,
    ) -> usize {
        #[expect(clippy::cast_sign_loss, reason = "20-bit signed s390x displacement")]
        let d = (disp as u32) & 0x000f_ffff;
        let dl = d & 0xfff;
        let dh = (d >> 12) & 0xff;
        code.push(
            vec![
                op1,
                (r1 & 0x0f) << 4,
                ((b2 & 0x0f) << 4) | ((dl >> 8) as u8),
                (dl & 0xff) as u8,
                dh as u8,
                op2,
            ],
            span,
        )
    }

    fn ri(code: &mut CodeEmitter, op1: u8, op2: u8, r1: u8, imm: i16, span: Span) -> usize {
        let [hi, lo] = imm.to_be_bytes();
        code.push(vec![op1, ((r1 & 0x0f) << 4) | (op2 & 0x0f), hi, lo], span)
    }

    fn ril_u32(code: &mut CodeEmitter, op1: u8, op2: u8, r1: u8, imm: u32, span: Span) -> usize {
        let v = imm.to_be_bytes();
        code.push(
            vec![
                op1,
                ((r1 & 0x0f) << 4) | (op2 & 0x0f),
                v[0],
                v[1],
                v[2],
                v[3],
            ],
            span,
        )
    }

    fn prepare_addr(code: &mut CodeEmitter, base: u8, offset: i32, span: Span) -> (u8, i32) {
        if (-524_288..=524_287).contains(&offset) {
            (base, offset)
        } else {
            Self::rre(code, 0xb904, S390_ADDR, base, span); // lgr r13, base
            Self::ril_u32(code, 0xc2, 0x08, S390_ADDR, offset.cast_unsigned(), span); // agfi r13, offset
            (S390_ADDR, 0)
        }
    }
}

impl TargetEmitter for S390xEmitter {
    fn word_bytes(&self) -> u32 {
        8
    }

    fn fp_header_bytes(&self) -> u32 {
        32
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(32);
        Self::ril_u32(code, 0xc2, 0x08, S390_SP, (-alloc).cast_unsigned(), span); // agfi r15, -alloc
        if alloc <= 524_287 {
            Self::rxy(code, 0xe3, 0x24, S390_RA, S390_SP, alloc - 8, span); // stg r14
            Self::rxy(code, 0xe3, 0x24, S390_FP, S390_SP, alloc - 16, span); // stg r11
            Self::rxy(code, 0xe3, 0x24, S390_S1, S390_SP, alloc - 24, span); // stg r12
            Self::rxy(code, 0xe3, 0x24, S390_ADDR, S390_SP, alloc - 32, span); // stg r13
            Self::rxy(code, 0xe3, 0x71, S390_FP, S390_SP, alloc, span); // lay r11, alloc(r15)
        } else {
            // Frame exceeds 20-bit signed RXY displacement (`524_287`); compute new FP in r1
            // (caller-saved scratch0, dead at prologue entry) before saving header registers.
            Self::rre(code, 0xb904, S390_S0, S390_SP, span); // lgr r1, r15
            Self::ril_u32(code, 0xc2, 0x08, S390_S0, alloc.cast_unsigned(), span); // agfi r1, alloc
            Self::rxy(code, 0xe3, 0x24, S390_RA, S390_S0, -8, span); // stg r14, -8(r1)
            Self::rxy(code, 0xe3, 0x24, S390_FP, S390_S0, -16, span); // stg r11, -16(r1)
            Self::rxy(code, 0xe3, 0x24, S390_S1, S390_S0, -24, span); // stg r12, -24(r1)
            Self::rxy(code, 0xe3, 0x24, S390_ADDR, S390_S0, -32, span); // stg r13, -32(r1)
            Self::rre(code, 0xb904, S390_FP, S390_S0, span); // lgr r11, r1
        }
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        Self::rxy(code, 0xe3, 0x04, S390_ADDR, S390_FP, -32, span); // lg r13, -32(r11)
        Self::rxy(code, 0xe3, 0x04, S390_S1, S390_FP, -24, span); // lg r12, -24(r11)
        Self::rxy(code, 0xe3, 0x04, S390_RA, S390_FP, -8, span); // lg r14, -8(r11)
        // Load saved FP into r0 BEFORE restoring SP so no frame word is ever read below SP.
        Self::rxy(code, 0xe3, 0x04, S390_TMP, S390_FP, -16, span); // lg r0, -16(r11)
        Self::rre(code, 0xb904, S390_SP, S390_FP, span); // lgr r15, r11
        Self::rre(code, 0xb904, S390_FP, S390_TMP, span); // lgr r11, r0
        code.push(vec![0x07, 0xfe], span); // br r14
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        code.push(vec![0x47, 0x00, 0x00, 0x00], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        code.push(vec![0x01, 0xff], span); // trap2
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        let s = imm.cast_signed();
        if let Ok(v16) = i16::try_from(s) {
            Self::ri(code, 0xa7, 0x09, dst, v16, span); // lghi dst, v16
            return;
        }
        if let Ok(v32) = i32::try_from(s) {
            Self::ril_u32(code, 0xc0, 0x01, dst, v32.cast_unsigned(), span); // lgfi dst, v32
            return;
        }
        // Full 64-bit materialization: lgfi dst, hi32; sllg dst, dst, 32(0); algfi dst, lo32.
        let hi32 = (imm >> 32) as u32;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "split 64-bit s390x immediate"
        )]
        let lo32 = imm as u32;
        Self::ril_u32(code, 0xc0, 0x01, dst, hi32, span); // lgfi dst, hi32
        code.push(
            vec![
                0xeb,
                ((dst & 0x0f) << 4) | (dst & 0x0f),
                0x00,
                0x20,
                0x00,
                0x0d,
            ],
            span,
        ); // sllg dst, dst, 32(0)
        Self::ril_u32(code, 0xc2, 0x0a, dst, lo32, span); // algfi dst, lo32
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        Self::rre(code, 0xb904, dst, src, span); // lgr
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        // s390x `larl` takes a halfword-scaled PC-relative displacement from byte 0 (`R_390_PC32DBL`
        // = 19, `(S + A - P) >> 1`), so `A = even_addend + 2` compensates for the field at offset 2.
        // Because `LARL` requires an even target address, keep the relocation addend even and fold
        // any odd +1 adjustment via `aghi dst, 1`.
        let even_addend = addend & !1;
        code.push_with_fixup(
            vec![0xc0, (dst & 0x0f) << 4, 0, 0, 0, 0], // larl dst, sym + even_addend
            span,
            EmittedFixup {
                offset: 2,
                width: 4,
                target,
                kind: RelocKind::Other(19), // R_390_PC32DBL
                addend: even_addend + 2,
                pc_relative: Some(true),
            },
        );
        if (addend & 1) != 0 {
            Self::ri(code, 0xa7, 0x0b, dst, 1, span); // aghi dst, 1
        }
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
        let op2 = match size {
            MemSize::B1 => 0x90, // llgc
            MemSize::B2 => 0x91, // llgh
            MemSize::B4 => 0x16, // llgf
            MemSize::B8 => 0x04, // lg
        };
        let (b, d) = Self::prepare_addr(code, base, offset, span);
        Self::rxy(code, 0xe3, op2, dst, b, d, span);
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
        let op2 = match size {
            MemSize::B1 => 0x72, // stcy
            MemSize::B2 => 0x70, // sthy
            MemSize::B4 => 0x50, // sty
            MemSize::B8 => 0x24, // stg
        };
        let (b, d) = Self::prepare_addr(code, base, offset, span);
        Self::rxy(code, 0xe3, op2, src, b, d, span);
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
            CoreAluOp::Shl | CoreAluOp::LShr | CoreAluOp::AShr => {
                let op2 = match op {
                    CoreAluOp::Shl => 0x0d,  // sllg
                    CoreAluOp::LShr => 0x0c, // srlg
                    _ => 0x0a,               // srag
                };
                // sllg/srlg/srag dst, lhs, 0(rhs) — rhs is guaranteed non-zero (r0 is reserved).
                code.push(
                    vec![
                        0xeb,
                        ((dst & 0x0f) << 4) | (lhs & 0x0f),
                        (rhs & 0x0f) << 4,
                        0,
                        0,
                        op2,
                    ],
                    span,
                );
            }
            _ => {
                let rhs_reg = if dst == rhs {
                    Self::rre(code, 0xb904, S390_TMP, rhs, span); // lgr r0, rhs
                    S390_TMP
                } else {
                    rhs
                };
                if dst != lhs {
                    Self::rre(code, 0xb904, dst, lhs, span);
                }
                let rre_op = match op {
                    CoreAluOp::Add => 0xb908,
                    CoreAluOp::Sub => 0xb909,
                    CoreAluOp::And => 0xb980,
                    CoreAluOp::Or => 0xb981,
                    _ => 0xb982,
                };
                Self::rre(code, rre_op, dst, rhs_reg, span);
            }
        }
    }

    fn emit_mul_div(
        &mut self,
        code: &mut CodeEmitter,
        op: MulDivOp,
        dst: u8,
        lhs: u8,
        rhs: u8,
        span: Span,
    ) -> bool {
        if op == MulDivOp::Mul {
            // Generic selector passes `rhs = s1` while `dst` is `s0` or an allocatable GPR (`dst != rhs`).
            if dst != lhs {
                Self::rre(code, 0xb904, dst, lhs, span);
            }
            Self::rre(code, 0xb90c, dst, rhs, span); // msgr
            true
        } else {
            false
        }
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
        let (cmp_op, mask) = match pred {
            CmpKind::Eq => (0xb920, 8),  // cgr + je
            CmpKind::Slt => (0xb920, 4), // cgr + jl
            CmpKind::Ult => (0xb921, 4), // clgr + jl
        };
        Self::rre(code, cmp_op, lhs, rhs, span);
        Self::ri(code, 0xa7, 0x09, dst, 1, span); // lghi dst, 1
        Self::ri(code, 0xa7, 0x04, mask, 4, span); // brc mask, +8 bytes (over lghi dst, 0)
        Self::ri(code, 0xa7, 0x09, dst, 0, span); // lghi dst, 0
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = code.push(vec![0xc0, 0xf4, 0, 0, 0, 0], span); // brcl 15, off32
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        Self::ri(code, 0xa7, 0x0f, cond, 0, span); // cghi cond, 0
        let off = code.byte_offset;
        let idx = code.push(vec![0xc0, 0x74, 0, 0, 0, 0], span); // brcl 7 (ne), off32
        (idx, off)
    }

    #[expect(clippy::indexing_slicing, reason = "s390x brcl is always 6 bytes")]
    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let hw = checked_branch_disp("SystemZ", inst_offset, target_offset, 0, 1, 32)?;
        bytes[2..6].copy_from_slice(&hw.to_be_bytes());
        Ok(())
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        // s390x `brasl` uses halfword-scaled PC-relative `R_390_PC32DBL` (19) with `addend = 2`.
        code.push_with_fixup(
            vec![0xc0, 0xe5, 0, 0, 0, 0], // brasl r14, sym
            span,
            EmittedFixup {
                offset: 2,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(19), // R_390_PC32DBL
                addend: 2,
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
        code.push(vec![0x0d, 0xe0 | (target_reg & 0x0f)], span); // basr r14, target
        Ok(())
    }
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "unit tests verify fixed-length SystemZ instruction sequences"
)]
mod tests {
    use super::*;
    use crate::model::LirGlobalId;
    use stratum_diagnostics::FileId;

    #[test]
    fn epilogue_loads_saved_fp_before_restoring_sp() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = S390xEmitter;
        let mut code = CodeEmitter::new();
        em.emit_epilogue_ret(&mut code, 32, sp);
        assert_eq!(code.insts.len(), 7);
        assert_eq!(
            code.insts[0].bytes,
            vec![0xe3, 0xd0, 0xbf, 0xe0, 0xff, 0x04],
            "lg r13, -32(r11)"
        );
        assert_eq!(
            code.insts[1].bytes,
            vec![0xe3, 0xc0, 0xbf, 0xe8, 0xff, 0x04],
            "lg r12, -24(r11)"
        );
        assert_eq!(
            code.insts[2].bytes,
            vec![0xe3, 0xe0, 0xbf, 0xf8, 0xff, 0x04],
            "lg r14, -8(r11)"
        );
        assert_eq!(
            code.insts[3].bytes,
            vec![0xe3, 0x00, 0xbf, 0xf0, 0xff, 0x04],
            "lg r0, -16(r11) must load saved FP BEFORE restoring SP"
        );
        assert_eq!(
            code.insts[4].bytes,
            vec![0xb9, 0x04, 0x00, 0xfb],
            "lgr r15, r11 (restore SP)"
        );
        assert_eq!(
            code.insts[5].bytes,
            vec![0xb9, 0x04, 0x00, 0xb0],
            "lgr r11, r0 (restore FP)"
        );
        assert_eq!(code.insts[6].bytes, vec![0x07, 0xfe], "br r14");
    }

    #[test]
    fn sym_addr_keeps_larl_addend_even_and_adds_one_for_odd_offsets() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = S390xEmitter;
        let sym = LirSymbolRef::Global(LirGlobalId::from_raw(0));

        // Even addend: single LARL with even R_390_PC32DBL addend (+2).
        let mut even_code = CodeEmitter::new();
        em.emit_sym_addr(&mut even_code, 2, sym, 4, sp);
        assert_eq!(even_code.insts.len(), 1);
        assert_eq!(even_code.insts[0].fixups[0].addend, 6);
        assert_eq!(even_code.insts[0].fixups[0].addend & 1, 0);

        // Positive odd addend (+3): LARL with addend 2 + 2 = 4, followed by `aghi r2, 1`.
        let mut pos_odd = CodeEmitter::new();
        em.emit_sym_addr(&mut pos_odd, 2, sym, 3, sp);
        assert_eq!(pos_odd.insts.len(), 2);
        assert_eq!(pos_odd.insts[0].fixups[0].addend, 4);
        assert_eq!(pos_odd.insts[1].bytes, vec![0xa7, 0x2b, 0x00, 0x01]);

        // Negative odd addend (-1): LARL with addend -2 + 2 = 0, followed by `aghi r2, 1`.
        let mut neg_odd = CodeEmitter::new();
        em.emit_sym_addr(&mut neg_odd, 2, sym, -1, sp);
        assert_eq!(neg_odd.insts.len(), 2);
        assert_eq!(neg_odd.insts[0].fixups[0].addend, 0);
        assert_eq!(neg_odd.insts[1].bytes, vec![0xa7, 0x2b, 0x00, 0x01]);
    }

    #[test]
    fn large_displacements_and_large_frame_prologue_use_32bit_agfi() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = S390xEmitter;

        // Out-of-range positive and negative load/store offsets materialize address in r13.
        let mut ld_big = CodeEmitter::new();
        em.emit_load(&mut ld_big, 2, S390_FP, 524_288, MemSize::B8, sp);
        assert_eq!(ld_big.insts.len(), 3);
        assert_eq!(ld_big.insts[0].bytes, vec![0xb9, 0x04, 0x00, 0xdb]); // lgr r13, r11
        assert_eq!(
            ld_big.insts[1].bytes,
            vec![0xc2, 0xd8, 0x00, 0x08, 0x00, 0x00] // agfi r13, 524288
        );
        assert_eq!(
            ld_big.insts[2].bytes,
            vec![0xe3, 0x20, 0xd0, 0x00, 0x00, 0x04] // lg r2, 0(r13)
        );

        let mut st_neg = CodeEmitter::new();
        em.emit_store(&mut st_neg, 3, S390_FP, -524_289, MemSize::B4, sp);
        assert_eq!(st_neg.insts.len(), 3);
        assert_eq!(st_neg.insts[0].bytes, vec![0xb9, 0x04, 0x00, 0xdb]); // lgr r13, r11
        assert_eq!(
            st_neg.insts[1].bytes,
            vec![0xc2, 0xd8, 0xff, 0xf7, 0xff, 0xff] // agfi r13, -524289
        );
        assert_eq!(
            st_neg.insts[2].bytes,
            vec![0xe3, 0x30, 0xd0, 0x00, 0x00, 0x50] // sty r3, 0(r13)
        );

        // Large-frame prologue (> 524_287) computes new FP in r1 and uses negative small offsets.
        let mut pro = CodeEmitter::new();
        em.emit_prologue(&mut pro, 600_000, sp);
        assert_eq!(pro.insts.len(), 8);
        assert_eq!(pro.insts[1].bytes, vec![0xb9, 0x04, 0x00, 0x1f]); // lgr r1, r15
        assert_eq!(
            pro.insts[2].bytes,
            vec![0xc2, 0x18, 0x00, 0x09, 0x27, 0xc0] // agfi r1, 600000
        );
        assert_eq!(
            pro.insts[3].bytes,
            vec![0xe3, 0xe0, 0x1f, 0xf8, 0xff, 0x24] // stg r14, -8(r1)
        );
        assert_eq!(
            pro.insts[6].bytes,
            vec![0xe3, 0xd0, 0x1f, 0xe0, 0xff, 0x24] // stg r13, -32(r1)
        );
        assert_eq!(pro.insts[7].bytes, vec![0xb9, 0x04, 0x00, 0xb1]); // lgr r11, r1

        let mut br = [0xc0, 0xf4, 0, 0, 0, 0];
        assert!(em.patch_branch(&mut br, 0, 0x1_0000_0000, false).is_err());
        assert!(em.patch_branch(&mut br, 0, 3, false).is_err());
    }
}
