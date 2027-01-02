//! Donald Knuth `MMIX` (`mmix`) 64-bit big-endian RISC instruction emitter.

use crate::alloc_prelude::{Vec, vec};
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc, EmittedInst};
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
    let mut emitted = emit_generic_function(
        module,
        func,
        MmixEmitter {
            coder: AsmCoder::new(module.target(), Some("$")),
        },
    )?;
    // Keep every MMIX function 8-byte aligned so inline 64-bit `ldo` literal pools remain aligned
    // across multi-function `.text` sections without emitting `AsmItem::Align` padding.
    if (emitted.total_bytes & 7) != 0 {
        emitted.insts.push(EmittedInst {
            bytes: vec![0xfd, 0, 0, 0], // swym 0, 0, 0
            span: func.span,
            fixups: Vec::new(),
            local_labels: Vec::new(),
            local_fixups: Vec::new(),
            is_data: false,
        });
        emitted.total_bytes += 4;
    }
    Ok(emitted)
}

struct MmixEmitter {
    coder: AsmCoder,
}

const MMIX_TMP: u8 = 25;
const MMIX_RA: u8 = 28;
const MMIX_FP: u8 = 29;
const MMIX_SP: u8 = 30;

impl TargetEmitter for MmixEmitter {
    fn word_bytes(&self) -> u32 {
        8
    }

    fn fp_header_bytes(&self) -> u32 {
        16
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_mov_imm(code, MMIX_TMP, u64::from(alloc_size), span);
        let sp = self.coder.gpr(MMIX_SP);
        let t = self.coder.gpr(MMIX_TMP);
        self.coder.emit(code, "subu", &[sp.clone(), sp, t], span);
        self.emit_store(code, MMIX_RA, MMIX_SP, alloc - 8, MemSize::B8, span);
        self.emit_store(code, MMIX_FP, MMIX_SP, alloc - 16, MemSize::B8, span);
        self.emit_mov_imm(code, MMIX_TMP, u64::from(alloc_size), span);
        let fp = self.coder.gpr(MMIX_FP);
        let sp2 = self.coder.gpr(MMIX_SP);
        let t2 = self.coder.gpr(MMIX_TMP);
        self.coder.emit(code, "addu", &[fp, sp2, t2], span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, MMIX_RA, MMIX_FP, -8, MemSize::B8, span);
        self.emit_load(code, MMIX_TMP, MMIX_FP, -16, MemSize::B8, span);
        self.emit_mov_reg(code, MMIX_SP, MMIX_FP, span);
        self.emit_mov_reg(code, MMIX_FP, MMIX_TMP, span);
        let ra = self.coder.gpr(MMIX_RA);
        let t = self.coder.gpr(MMIX_TMP);
        self.coder
            .emit(code, "go", &[t, ra, AsmCoder::imm(0)], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(
            code,
            "swym",
            &[AsmCoder::imm(0), AsmCoder::imm(0), AsmCoder::imm(0)],
            span,
        );
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "trap", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        let d = self.coder.gpr(dst);
        let w0 = i128::from(imm & 0xffff);
        let w1 = i128::from((imm >> 16) & 0xffff);
        let w2 = i128::from((imm >> 32) & 0xffff);
        let w3 = i128::from((imm >> 48) & 0xffff);
        self.coder
            .emit(code, "setl", &[d.clone(), AsmCoder::imm(w0)], span);
        if w1 != 0 {
            self.coder
                .emit(code, "incml", &[d.clone(), AsmCoder::imm(w1)], span);
        }
        if w2 != 0 {
            self.coder
                .emit(code, "incmh", &[d.clone(), AsmCoder::imm(w2)], span);
        }
        if w3 != 0 {
            self.coder.emit(code, "inch", &[d, AsmCoder::imm(w3)], span);
        }
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let d = self.coder.gpr(dst);
        let s = self.coder.gpr(src);
        self.coder.emit(code, "or", &[d, s, AsmCoder::imm(0)], span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        // Inline 8-byte-aligned 64-bit literal pool loaded via `geta` + `ldo` with `R_MMIX_64` (5).
        let d = self.coder.gpr(dst);
        let geta_off = code.byte_offset;
        let geta_idx = self
            .coder
            .emit(code, "geta", &[d.clone(), AsmCoder::imm(0)], span);
        self.coder
            .emit(code, "ldo", &[d.clone(), d, AsmCoder::imm(0)], span);
        let jmp_off = code.byte_offset;
        let jmp_idx = self.coder.emit(code, "jmp", &[AsmCoder::imm(0)], span);
        if (code.byte_offset & 7) != 0 {
            self.emit_nop(code, span);
        }
        let lit_off = code.byte_offset;
        code.push_data_with_fixup(
            vec![0; 8],
            span,
            EmittedFixup {
                offset: 0,
                width: 8,
                target,
                kind: RelocKind::Other(5), // R_MMIX_64
                addend,
                pc_relative: Some(false),
            },
        );
        let after_lit = code.byte_offset;
        let geta_tetras = i128::from((lit_off - geta_off) >> 2);
        let jmp_tetras = i128::from((after_lit - jmp_off) >> 2);
        self.coder.patch_inst_disp(code, geta_idx, geta_tetras);
        self.coder.patch_inst_disp(code, jmp_idx, jmp_tetras);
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
            MemSize::B1 => "ldbu",
            MemSize::B2 => "ldwu",
            MemSize::B4 => "ldtu",
            MemSize::B8 => "ldo",
        };
        let d = self.coder.gpr(dst);
        let b = self.coder.gpr(base);
        if (0..=255).contains(&offset) {
            self.coder
                .emit(code, mnem, &[d, b, AsmCoder::imm(i128::from(offset))], span);
        } else {
            self.emit_mov_imm(code, MMIX_TMP, i64::from(offset).cast_unsigned(), span);
            let t = self.coder.gpr(MMIX_TMP);
            self.coder.emit(code, mnem, &[d, b, t], span);
        }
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
            MemSize::B1 => "stbu",
            MemSize::B2 => "stwu",
            MemSize::B4 => "sttu",
            MemSize::B8 => "sto",
        };
        let s = self.coder.gpr(src);
        let b = self.coder.gpr(base);
        if (0..=255).contains(&offset) {
            self.coder
                .emit(code, mnem, &[s, b, AsmCoder::imm(i128::from(offset))], span);
        } else {
            self.emit_mov_imm(code, MMIX_TMP, i64::from(offset).cast_unsigned(), span);
            let t = self.coder.gpr(MMIX_TMP);
            self.coder.emit(code, mnem, &[s, b, t], span);
        }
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
        let mnem = match op {
            CoreAluOp::Add => "addu",
            CoreAluOp::Sub => "subu",
            CoreAluOp::And => "and",
            CoreAluOp::Or => "or",
            CoreAluOp::Xor => "xor",
            CoreAluOp::Shl => "slu",
            CoreAluOp::LShr => "sru",
            CoreAluOp::AShr => "sr",
        };
        let d = self.coder.gpr(dst);
        let l = self.coder.gpr(lhs);
        let r = self.coder.gpr(rhs);
        self.coder.emit(code, mnem, &[d, l, r], span);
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
        // MMIX `cmp`/`cmpu` produces -1 (lt), 0 (eq), or +1 (gt).
        let t = self.coder.gpr(MMIX_TMP);
        let l = self.coder.gpr(lhs);
        let r = self.coder.gpr(rhs);
        let (cmp_op, br_op) = match pred {
            CmpKind::Eq => ("cmp", "bz"),
            CmpKind::Slt => ("cmp", "bn"),
            CmpKind::Ult => ("cmpu", "bn"),
        };
        self.coder.emit(code, cmp_op, &[t.clone(), l, r], span);
        self.emit_mov_imm(code, dst, 1, span);
        let br_off = code.byte_offset;
        let br_idx = self.coder.emit(code, br_op, &[t, AsmCoder::imm(0)], span);
        self.emit_mov_imm(code, dst, 0, span);
        let done = code.byte_offset;
        self.coder.patch_inst_rel(code, br_idx, br_off, done, 0, 2);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "jmp", &[AsmCoder::imm(0)], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let c = self.coder.gpr(cond);
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "bnz", &[c, AsmCoder::imm(0)], span);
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
            .patch_branch_rel(bytes, inst_offset, target_offset, 0, 2)
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        self.emit_sym_addr(code, MMIX_TMP, LirSymbolRef::Func(fid), 0, span);
        let ra = self.coder.gpr(MMIX_RA);
        let t = self.coder.gpr(MMIX_TMP);
        self.coder
            .emit(code, "go", &[ra, t, AsmCoder::imm(0)], span);
    }

    fn emit_call_indirect(
        &mut self,
        code: &mut CodeEmitter,
        target_reg: u8,
        span: Span,
    ) -> Result<()> {
        let ra = self.coder.gpr(MMIX_RA);
        let t = self.coder.gpr(target_reg);
        self.coder
            .emit(code, "go", &[ra, t, AsmCoder::imm(0)], span);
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
        reason = "MMIX instructions are fixed 4-byte words"
    )]
    fn shl_emits_unsigned_wrapping_slu_opcode() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = MmixEmitter {
            coder: AsmCoder::new(LirTarget::MmixElf, Some("$")),
        };
        let mut code = CodeEmitter::new();
        em.emit_alu(&mut code, CoreAluOp::Shl, 3, 1, 2, sp);
        assert_eq!(code.insts.len(), 1);
        // MMIX `slu $3, $1, $2` encodes `[0x3a, 3, 1, 2]`, never trapping `sl` (`0x38`).
        assert_eq!(code.insts[0].bytes, [0x3a, 3, 1, 2]);
    }

    #[test]
    #[expect(
        clippy::indexing_slicing,
        reason = "unit test inspects fixed MMIX literal-pool instruction sequence"
    )]
    fn emit_sym_addr_aligns_64bit_literal_pool_for_both_parities() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = MmixEmitter {
            coder: AsmCoder::new(LirTarget::MmixElf, Some("$")),
        };
        let sym = LirSymbolRef::Func(LirFuncId::from_raw(1));

        // Parity 0 (byte_offset = 0 -> after geta+ldo+jmp at 12, inserts 4-byte swym pad to 16).
        let mut code0 = CodeEmitter::new();
        em.emit_sym_addr(&mut code0, 4, sym, 0, sp);
        assert_eq!(code0.byte_offset, 24);
        assert_eq!(code0.insts[0].bytes, [0xf4, 4, 0, 4]); // geta $4, +4 tetras (+16B)
        assert_eq!(code0.insts[2].bytes, [0xf0, 0, 0, 4]); // jmp +4 tetras (from +8 to +24)
        assert_eq!(code0.insts[4].bytes, [0; 8]);
        assert_eq!(code0.insts[4].fixups[0].kind, RelocKind::Other(5)); // R_MMIX_64

        // Parity 4 (byte_offset = 4 -> after geta+ldo+jmp at 16, already 8-byte aligned).
        let mut code4 = CodeEmitter::new();
        em.emit_nop(&mut code4, sp);
        em.emit_sym_addr(&mut code4, 5, sym, 8, sp);
        assert_eq!(code4.byte_offset, 24);
        assert_eq!(code4.insts[1].bytes, [0xf4, 5, 0, 3]); // geta $5, +3 tetras (+12B -> 16)
        assert_eq!(code4.insts[3].bytes, [0xf0, 0, 0, 3]); // jmp +3 tetras (from +12 to +24)
        assert_eq!(code4.insts[4].bytes, [0; 8]);
        assert_eq!(code4.insts[4].fixups[0].kind, RelocKind::Other(5)); // R_MMIX_64
        assert_eq!(code4.insts[4].fixups[0].addend, 8);
    }
}
