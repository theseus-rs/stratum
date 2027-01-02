//! Axis `CRISv32` (`cris`) 32-bit little-endian RISC/CISC instruction emitter.

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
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
        CrisEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct CrisEmitter {
    coder: AsmCoder,
}

const CRIS_FP: u8 = 8;
const CRIS_SCRATCH: u8 = 9; // caller-saved scratch GPR (`s1`)
const CRIS_SP: u8 = 14;
const CRIS_TMP: u8 = 15; // ACR (Address Calculation Register)

/// Emits a 16-bit LE `CRISv32` hardware instruction word.
fn emit16(code: &mut CodeEmitter, w: u16, span: Span) -> usize {
    code.push(w.to_le_bytes().to_vec(), span)
}

/// Emits a 16-bit `CRISv32` opcode followed by a 32-bit LE immediate/offset word; returns the index
/// of the 4-byte immediate payload so branches can patch it directly.
fn emit16_imm32(code: &mut CodeEmitter, w: u16, imm: u32, span: Span) -> usize {
    emit16(code, w, span);
    code.push_data(imm.to_le_bytes().to_vec(), span)
}

impl CrisEmitter {
    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        let d = self.coder.gpr(dst);
        if (-63..=63).contains(&imm) {
            if dst != src {
                self.emit_mov_reg(code, dst, src, span);
            }
            if imm >= 0 {
                self.coder
                    .emit(code, "addq", &[AsmCoder::imm(i128::from(imm)), d], span);
            } else {
                self.coder
                    .emit(code, "subq", &[AsmCoder::imm(i128::from(-imm)), d], span);
            }
        } else if dst != src {
            // Load `imm` directly into `dst` and add `src` so `dst == CRIS_TMP` is never clobbered.
            self.emit_mov_imm(code, dst, i64::from(imm).cast_unsigned(), span);
            let s = self.coder.gpr(src);
            self.coder.emit(code, "add.d", &[s, d], span);
        } else {
            self.emit_mov_imm(code, CRIS_TMP, i64::from(imm).cast_unsigned(), span);
            let t = self.coder.gpr(CRIS_TMP);
            self.coder.emit(code, "add.d", &[t, d], span);
        }
    }
}

impl TargetEmitter for CrisEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        8
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, CRIS_SP, CRIS_SP, -alloc, span);
        // Save SRP into caller-saved scratch `r9` (`move srp, r9` = 0xb679 in CRISv32:
        // `0x0670 | (Ps << 12) | Rd` with Ps = 11) so `emit_store` can safely compute
        // the effective address in `CRIS_TMP` (`r15`) without clobbering the saved SRP.
        emit16(code, 0xb670 | u16::from(CRIS_SCRATCH), span);
        self.emit_store(code, CRIS_SCRATCH, CRIS_SP, alloc - 4, MemSize::B4, span);
        self.emit_store(code, CRIS_FP, CRIS_SP, alloc - 8, MemSize::B4, span);
        self.emit_add_imm(code, CRIS_FP, CRIS_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, CRIS_TMP, CRIS_FP, -4, MemSize::B4, span);
        // Restore SRP (`move r15, srp` = 0xb63f in CRISv32).
        emit16(code, 0xb630 | u16::from(CRIS_TMP), span);
        self.emit_load(code, CRIS_TMP, CRIS_FP, -8, MemSize::B4, span);
        self.emit_mov_reg(code, CRIS_SP, CRIS_FP, span);
        self.emit_mov_reg(code, CRIS_FP, CRIS_TMP, span);
        // CRISv32 `ret` (`jump srp` = 0xb9f0) + delay-slot `nop`.
        emit16(code, 0xb9f0, span);
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "break", &[AsmCoder::imm(0)], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit CRIS immediate")]
        let v = imm as u32;
        let sv = v.cast_signed();
        if (-32..=31).contains(&sv) {
            let d = self.coder.gpr(dst);
            self.coder
                .emit(code, "moveq", &[AsmCoder::imm(i128::from(sv)), d], span);
        } else {
            // CRISv32 `move.d imm32, rd`: opcode 0x06fe | (rd << 12), followed by LE u32.
            emit16_imm32(code, 0x06fe | (u16::from(dst) << 12), v, span);
        }
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let s = self.coder.gpr(src);
        let d = self.coder.gpr(dst);
        self.coder.emit(code, "move.d", &[s, d], span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        // CRISv32 `move.d sym32, rd`: 2-byte opcode + 4-byte R_CRIS_32 immediate.
        emit16(code, 0x06fe_u16 | (u16::from(dst) << 12), span);
        code.push_data_with_fixup(
            vec![0, 0, 0, 0],
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Absolute32,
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
            self.emit_add_imm(code, CRIS_TMP, base, offset, span);
            CRIS_TMP
        };
        // CRISv32 indirect load: `movu.b [rs], rd` (0x0840), `movu.w [rs], rd` (0x0850),
        // `move.d [rs], rd` (0x0a60).
        let op = match size {
            MemSize::B1 => 0x0840_u16,
            MemSize::B2 => 0x0850,
            MemSize::B4 | MemSize::B8 => 0x0a60,
        };
        emit16(
            code,
            op | (u16::from(dst) << 12) | u16::from(eff_base),
            span,
        );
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
            self.emit_add_imm(code, CRIS_TMP, base, offset, span);
            CRIS_TMP
        };
        // CRISv32 indirect store: `move.b rs, [rd]` (0x0bc0), `move.w rs, [rd]` (0x0bd0),
        // `move.d rs, [rd]` (0x0be0).
        let op = match size {
            MemSize::B1 => 0x0bc0_u16,
            MemSize::B2 => 0x0bd0,
            MemSize::B4 | MemSize::B8 => 0x0be0,
        };
        emit16(
            code,
            op | (u16::from(src) << 12) | u16::from(eff_base),
            span,
        );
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
        let eff_rhs = if dst == rhs {
            self.emit_mov_reg(code, CRIS_TMP, rhs, span);
            CRIS_TMP
        } else {
            rhs
        };
        if dst != lhs {
            self.emit_mov_reg(code, dst, lhs, span);
        }
        if op == CoreAluOp::Xor {
            // CRISv32 `xor rs, rd`: 0x07b0 | (rd << 12) | rs.
            emit16(
                code,
                0x07b0 | (u16::from(dst) << 12) | u16::from(eff_rhs),
                span,
            );
            return;
        }
        let mnem = match op {
            CoreAluOp::Add | CoreAluOp::Xor => "add.d",
            CoreAluOp::Sub => "sub.d",
            CoreAluOp::And => "and.d",
            CoreAluOp::Or => "or.d",
            CoreAluOp::Shl => "lsl.d",
            CoreAluOp::LShr => "lsr.d",
            CoreAluOp::AShr => "asr.d",
        };
        let r = self.coder.gpr(eff_rhs);
        let d = self.coder.gpr(dst);
        self.coder.emit(code, mnem, &[r, d], span);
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
        // CRIS `cmp.d rs, rd` computes `rd - rs` -> pass `[rhs, lhs]`.
        // Branch immediately before writing `dst` because `moveq` modifies condition-code flags.
        let r = self.coder.gpr(rhs);
        let l = self.coder.gpr(lhs);
        self.coder.emit(code, "cmp.d", &[r, l], span);
        let d = self.coder.gpr(dst);
        let br = match pred {
            CmpKind::Eq => "beq",
            CmpKind::Slt => "blt",
            CmpKind::Ult => "blo",
        };
        // +0: b<cond> +10 (2B); +2: nop (2B); +4: moveq 0, d (2B);
        // +6: ba +6 (2B);       +8: nop (2B); +10: moveq 1, d (2B); +12: done.
        self.coder.emit(code, br, &[AsmCoder::imm(10)], span);
        self.coder.emit(code, "nop", &[], span);
        self.coder
            .emit(code, "moveq", &[AsmCoder::imm(0), d.clone()], span);
        self.coder.emit(code, "ba", &[AsmCoder::imm(6)], span);
        self.coder.emit(code, "nop", &[], span);
        self.coder.emit(code, "moveq", &[AsmCoder::imm(1), d], span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        // CRISv32 32-bit PC-relative `ba disp32` (`0x0ebf` + LE i32) + delay `nop`.
        let idx = emit16_imm32(code, 0x0ebf, 0, span);
        self.coder.emit(code, "nop", &[], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let c = self.coder.gpr(cond);
        self.coder.emit(code, "cmpq", &[AsmCoder::imm(0), c], span);
        // If cond == 0, skip delay nop (2B) + 6-byte `ba` + delay nop (2B) = +12.
        self.coder.emit(code, "beq", &[AsmCoder::imm(12)], span);
        self.coder.emit(code, "nop", &[], span);
        let off = code.byte_offset;
        let idx = emit16_imm32(code, 0x0ebf, 0, span);
        self.coder.emit(code, "nop", &[], span);
        (idx, off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let delta = checked_branch_disp("CRIS", inst_offset, target_offset, 0, 0, 32)?;
        bytes.copy_from_slice(&delta.to_le_bytes());
        Ok(())
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        // CRISv32 `bsr disp32` (`bas disp32, srp` = `0xbebf` + LE i32 PCREL32) + delay `nop`.
        emit16(code, 0xbebf, span);
        code.push_data_with_fixup(
            vec![0, 0, 0, 0],
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(6), // R_CRIS_32_PCREL
                addend: 0,
                pc_relative: Some(true),
            },
        );
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_call_indirect(
        &mut self,
        code: &mut CodeEmitter,
        target_reg: u8,
        span: Span,
    ) -> Result<()> {
        // CRISv32 `jsr rs` (`jas rs, srp` = `0xb9b0 | rs`) + delay `nop`.
        emit16(code, 0xb9b0 | u16::from(target_reg), span);
        self.coder.emit(code, "nop", &[], span);
        Ok(())
    }
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "unit tests inspect fixed CRISv32 instruction sequences"
)]
mod tests {
    use super::*;
    use crate::target::LirTarget;
    use stratum_diagnostics::FileId;

    fn flatten(code: &CodeEmitter) -> Vec<u8> {
        let mut out = Vec::new();
        for inst in &code.insts {
            out.extend_from_slice(&inst.bytes);
        }
        out
    }

    #[test]
    fn crisv32_store_ret_and_call_opcodes_match_architecture() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = CrisEmitter {
            coder: AsmCoder::new(LirTarget::CrisElf, None),
        };

        // Indirect stores: `move.b r1, [r0]` = 0x1bc0, `move.w r2, [r1]` = 0x2bd1, `move.d r3, [r2]` = 0x3be2.
        let mut st_b = CodeEmitter::new();
        em.emit_store(&mut st_b, 1, 0, 0, MemSize::B1, sp);
        assert_eq!(flatten(&st_b), vec![0xc0, 0x1b]);

        let mut st_w = CodeEmitter::new();
        em.emit_store(&mut st_w, 2, 1, 0, MemSize::B2, sp);
        assert_eq!(flatten(&st_w), vec![0xd1, 0x2b]);

        let mut st_d = CodeEmitter::new();
        em.emit_store(&mut st_d, 3, 2, 0, MemSize::B4, sp);
        assert_eq!(flatten(&st_d), vec![0xe2, 0x3b]);

        // Epilogue return: `jump srp` (0xb9f0 -> [0xf0, 0xb9]) + CRISv32 delay-slot `nop` ([0xb0, 0x05]).
        let mut ret = CodeEmitter::new();
        em.emit_epilogue_ret(&mut ret, 16, sp);
        let ret_bytes = flatten(&ret);
        assert!(ret_bytes.ends_with(&[0xf0, 0xb9, 0xb0, 0x05]));
        assert!(!ret_bytes.as_chunks::<2>().0.contains(&[0x7f, 0xb6]));

        // Direct call: `bas disp32, srp` (0xbebf -> [0xbf, 0xbe]) + 4B PCREL32 fixup + `nop`.
        let mut call_dir = CodeEmitter::new();
        em.emit_call_direct(&mut call_dir, LirFuncId::from_raw(0), sp);
        assert_eq!(
            flatten(&call_dir),
            vec![0xbf, 0xbe, 0x00, 0x00, 0x00, 0x00, 0xb0, 0x05]
        );
        assert_eq!(call_dir.insts[1].fixups[0].kind, RelocKind::Other(6));
        assert_eq!(call_dir.insts[1].fixups[0].pc_relative, Some(true));

        // Indirect call: `jas r1, srp` (0xb9b1 -> [0xb1, 0xb9]) + `nop` ([0xb0, 0x05]).
        let mut call_ind = CodeEmitter::new();
        em.emit_call_indirect(&mut call_ind, 1, sp).unwrap();
        assert_eq!(flatten(&call_ind), vec![0xb1, 0xb9, 0xb0, 0x05]);

        let mut bytes = [0; 4];
        assert!(em.patch_branch(&mut bytes, 0, 0x8000_0000, false).is_err());
    }
}
