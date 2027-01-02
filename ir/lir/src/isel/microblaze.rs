//! Xilinx `MicroBlaze` (`microblaze`) 32-bit big-endian RISC instruction emitter.

use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::catalog::AsmCoder;
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(
        module,
        func,
        MicroBlazeEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct MicroBlazeEmitter {
    coder: AsmCoder,
}

const MB_ZERO: u8 = 0;
const MB_SP: u8 = 1;
const MB_LR: u8 = 15;
const MB_TMP: u8 = 18;
const MB_FP: u8 = 19;

impl MicroBlazeEmitter {
    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        if (-32768..=32767).contains(&imm) {
            let d = self.coder.gpr(dst);
            let s = self.coder.gpr(src);
            self.coder
                .emit(code, "addik", &[d, s, AsmCoder::imm(i128::from(imm))], span);
        } else {
            self.emit_mov_imm(code, MB_TMP, i64::from(imm).cast_unsigned(), span);
            let d = self.coder.gpr(dst);
            let s = self.coder.gpr(src);
            let t = self.coder.gpr(MB_TMP);
            self.coder.emit(code, "addk", &[d, s, t], span);
        }
    }
}

impl TargetEmitter for MicroBlazeEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        8
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, MB_SP, MB_SP, -alloc, span);
        self.emit_store(code, MB_LR, MB_SP, alloc - 4, MemSize::B4, span);
        self.emit_store(code, MB_FP, MB_SP, alloc - 8, MemSize::B4, span);
        self.emit_add_imm(code, MB_FP, MB_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, MB_LR, MB_FP, -4, MemSize::B4, span);
        self.emit_load(code, MB_TMP, MB_FP, -8, MemSize::B4, span);
        self.emit_mov_reg(code, MB_SP, MB_FP, span);
        self.emit_mov_reg(code, MB_FP, MB_TMP, span);
        let lr = self.coder.gpr(MB_LR);
        self.coder.emit(code, "rtsd", &[lr, AsmCoder::imm(8)], span);
        self.emit_nop(code, span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        let z = self.coder.gpr(MB_ZERO);
        self.coder
            .emit(code, "or", &[z.clone(), z.clone(), z], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        let t = self.coder.gpr(MB_TMP);
        let z = self.coder.gpr(MB_ZERO);
        self.coder.emit(code, "brk", &[t, z], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit MicroBlaze imm")]
        let v = imm as u32;
        let hi = (v >> 16) as u16;
        #[expect(clippy::cast_possible_truncation, reason = "low 16-bit MicroBlaze imm")]
        let lo = (v as u16).cast_signed();
        let d = self.coder.gpr(dst);
        let z = self.coder.gpr(MB_ZERO);
        if !(-32768..=32767).contains(&v.cast_signed()) {
            self.coder
                .emit(code, "imm", &[AsmCoder::imm(i128::from(hi))], span);
        }
        self.coder
            .emit(code, "addik", &[d, z, AsmCoder::imm(i128::from(lo))], span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let d = self.coder.gpr(dst);
        let s = self.coder.gpr(src);
        let z = self.coder.gpr(MB_ZERO);
        self.coder.emit(code, "or", &[d, s, z], span);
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
        let z = self.coder.gpr(MB_ZERO);
        // MicroBlaze `R_MICROBLAZE_64 (5)` spans the `imm` + `addik` 8-byte pair.
        self.coder.emit_fixup(
            code,
            "imm",
            &[AsmCoder::imm(0)],
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(5), // R_MICROBLAZE_64
                addend,
                pc_relative: Some(false),
            },
            span,
        );
        self.coder
            .emit(code, "addik", &[d, z, AsmCoder::imm(0)], span);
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
        let mnem = match size {
            MemSize::B1 => "lbui",
            MemSize::B2 => "lhui",
            MemSize::B4 | MemSize::B8 => "lwi",
        };
        let d = self.coder.gpr(dst);
        let b = self.coder.gpr(base);
        if !(-32768..=32767).contains(&offset) {
            let hi = (offset.cast_unsigned() >> 16) as u16;
            self.coder
                .emit(code, "imm", &[AsmCoder::imm(i128::from(hi))], span);
        }
        #[expect(clippy::cast_possible_truncation, reason = "low 16-bit displacement")]
        let lo = offset as i16;
        self.coder
            .emit(code, mnem, &[d, b, AsmCoder::imm(i128::from(lo))], span);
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
        let mnem = match size {
            MemSize::B1 => "sbi",
            MemSize::B2 => "shi",
            MemSize::B4 | MemSize::B8 => "swi",
        };
        let s = self.coder.gpr(src);
        let b = self.coder.gpr(base);
        if !(-32768..=32767).contains(&offset) {
            let hi = (offset.cast_unsigned() >> 16) as u16;
            self.coder
                .emit(code, "imm", &[AsmCoder::imm(i128::from(hi))], span);
        }
        #[expect(clippy::cast_possible_truncation, reason = "low 16-bit displacement")]
        let lo = offset as i16;
        self.coder
            .emit(code, mnem, &[s, b, AsmCoder::imm(i128::from(lo))], span);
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
        let d = self.coder.gpr(dst);
        let l = self.coder.gpr(lhs);
        let r = self.coder.gpr(rhs);
        match op {
            CoreAluOp::Add => self.coder.emit(code, "addk", &[d, l, r], span),
            // MicroBlaze `rsubk rd, ra, rb` computes `rb - ra`.
            CoreAluOp::Sub => self.coder.emit(code, "rsubk", &[d, r, l], span),
            CoreAluOp::And => self.coder.emit(code, "and", &[d, l, r], span),
            CoreAluOp::Or => self.coder.emit(code, "or", &[d, l, r], span),
            CoreAluOp::Xor => self.coder.emit(code, "xor", &[d, l, r], span),
            CoreAluOp::Shl => self.coder.emit(code, "bsll", &[d, l, r], span),
            CoreAluOp::LShr => self.coder.emit(code, "bsrl", &[d, l, r], span),
            CoreAluOp::AShr => self.coder.emit(code, "bsra", &[d, l, r], span),
        };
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
        let t = self.coder.gpr(MB_TMP);
        let l = self.coder.gpr(lhs);
        let r = self.coder.gpr(rhs);
        // MicroBlaze `cmp/cmpu rd, ra, rb` sets sign bit of rd iff rb < ra, and 0 iff rb == ra.
        let (cmp_op, br_op) = match pred {
            CmpKind::Eq => ("cmp", "beqi"),
            CmpKind::Slt => ("cmp", "blti"),
            CmpKind::Ult => ("cmpu", "blti"),
        };
        // `cmp tmp, rhs, lhs`: bit 31 = 1 iff lhs < rhs; zero iff lhs == rhs.
        self.coder.emit(code, cmp_op, &[t.clone(), r, l], span);
        self.emit_mov_imm(code, dst, 1, span);
        let br_off = code.byte_offset;
        let br_idx = self.coder.emit(code, br_op, &[t, AsmCoder::imm(0)], span);
        self.emit_mov_imm(code, dst, 0, span);
        let done = code.byte_offset;
        self.coder.patch_inst_rel(code, br_idx, br_off, done, 0, 0);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "bri", &[AsmCoder::imm(0)], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let c = self.coder.gpr(cond);
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "bnei", &[c, AsmCoder::imm(0)], span);
        (idx, off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        self.coder
            .patch_branch_rel(bytes, inst_offset, target_offset, 0, 0)
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        let lr = self.coder.gpr(MB_LR);
        self.coder.emit_fixup(
            code,
            "imm",
            &[AsmCoder::imm(0)],
            EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(3), // R_MICROBLAZE_64_PCREL
                addend: 0,
                pc_relative: Some(true),
            },
            span,
        );
        self.coder
            .emit(code, "brlid", &[lr, AsmCoder::imm(0)], span);
        self.emit_nop(code, span);
    }

    fn emit_call_indirect(
        &mut self,
        code: &mut CodeEmitter,
        target_reg: u8,
        span: Span,
    ) -> Result<()> {
        let lr = self.coder.gpr(MB_LR);
        let t = self.coder.gpr(target_reg);
        self.coder.emit(code, "brald", &[lr, t], span);
        self.emit_nop(code, span);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::LirTarget;
    use stratum_diagnostics::FileId;

    #[test]
    #[expect(
        clippy::indexing_slicing,
        clippy::cast_possible_truncation,
        reason = "verifies exact encoded MicroBlaze 4-byte instruction words"
    )]
    fn mov_imm_emits_imm_zero_for_unsigned_16bit_values_with_bit15_set() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = MicroBlazeEmitter {
            coder: AsmCoder::new(LirTarget::MicroblazeElf, None),
        };

        for val in [0x0000_8000_u64, 0x0000_ffff_u64] {
            let mut code = CodeEmitter::new();
            em.emit_mov_imm(&mut code, 5, val, sp);
            assert_eq!(
                code.insts.len(),
                2,
                "MicroBlaze emit_mov_imm({val:#x}) must emit `imm 0` + `addik`"
            );
            // `imm 0` encodes big-endian `0xb000_0000`.
            assert_eq!(code.insts[0].bytes, [0xb0, 0x00, 0x00, 0x00]);
            // `addik r5, r0, lo` encodes `0x30a0_0000 | (val & 0xffff)`.
            let expected_addik = (0x30a0_0000_u32 | (val as u32 & 0xffff)).to_be_bytes();
            assert_eq!(code.insts[1].bytes, expected_addik);
        }

        // Values already representable as signed 16-bit omit `imm`.
        for val in [0x0000_7fff_u64, 0xffff_8000_u64, 0xffff_ffff_u64] {
            let mut code = CodeEmitter::new();
            em.emit_mov_imm(&mut code, 5, val, sp);
            assert_eq!(
                code.insts.len(),
                1,
                "MicroBlaze emit_mov_imm({val:#x}) fits in signed 16-bit `addik`"
            );
        }
    }
}
