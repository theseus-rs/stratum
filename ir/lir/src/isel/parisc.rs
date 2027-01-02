//! HP PA-RISC (`parisc`/`parisc64`) hardware instruction emitter.

use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::isel::common::word::{checked_branch_disp, dec32, write32};
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    let is64 = module.target().ptr_bytes() == 8;
    emit_generic_function(module, func, PaRiscEmitter { is64 })
}

struct PaRiscEmitter {
    is64: bool,
}

const PA_TMP1: u8 = 1;
const PA_RP: u8 = 2;
const PA_FP: u8 = 3;
const PA_TMP2: u8 = 29;
const PA_SP: u8 = 30;

impl PaRiscEmitter {
    fn alu3(base: u32, r1: u8, r2: u8, t: u8) -> u32 {
        base | (u32::from(r2) << 21) | (u32::from(r1) << 16) | u32::from(t)
    }

    fn im14(v: i32) -> u32 {
        #[expect(
            clippy::cast_sign_loss,
            reason = "PA-RISC low-sign-ext 14-bit immediate"
        )]
        let u = (v as u32) & 0x3fff;
        ((u & 0x1fff) << 1) | ((u >> 13) & 1)
    }

    fn im21(val: u32) -> u32 {
        (((val >> 2) & 0x1f) << 16)
            | (((val >> 7) & 3) << 14)
            | ((val & 3) << 12)
            | (((val >> 9) & 0x7ff) << 1)
            | ((val >> 20) & 1)
    }

    fn disp12(d: u32) -> u32 {
        ((d & 0x3ff) << 3) | (((d >> 10) & 1) << 2) | ((d >> 11) & 1)
    }

    fn disp17(d: u32) -> u32 {
        (((d >> 11) & 0x1f) << 16) | ((d & 0x3ff) << 3) | (((d >> 10) & 1) << 2) | ((d >> 16) & 1)
    }

    fn mem(base_op: u32, b: u8, rt: u8, disp: i32) -> u32 {
        base_op | (u32::from(b) << 21) | (u32::from(rt) << 16) | Self::im14(disp)
    }

    fn mem_dw(base_op: u32, b: u8, rt: u8, disp: i32) -> u32 {
        #[expect(
            clippy::cast_sign_loss,
            reason = "PA-2.0 Format-13 8-byte aligned signed displacement"
        )]
        let u = disp as u32;
        let im10a = (u >> 3) & 0x3ff;
        let sign = (u >> 13) & 1;
        base_op | (u32::from(b) << 21) | (u32::from(rt) << 16) | (im10a << 4) | sign
    }

    fn emit(code: &mut CodeEmitter, word: u32, span: Span) -> usize {
        code.push(word.to_be_bytes().to_vec(), span)
    }

    fn emit_u32_imm(code: &mut CodeEmitter, dst: u8, v: u32, span: Span) {
        let s = v.cast_signed();
        if (-8192..=8191).contains(&s) {
            Self::emit(code, Self::mem(0x3400_0000, 0, dst, s), span); // ldi s, dst
        } else {
            let hi21 = (v >> 11) & 0x1f_ffff;
            let lo11 = (v & 0x7ff).cast_signed();
            Self::emit(
                code,
                0x2000_0000 | (u32::from(dst) << 21) | Self::im21(hi21),
                span,
            ); // ldil
            Self::emit(code, Self::mem(0x3400_0000, dst, dst, lo11), span); // ldo
        }
    }

    fn emit_shl_const_64(code: &mut CodeEmitter, reg: u8, mut bits: u32, span: Span) {
        while bits >= 3 {
            Self::emit(code, Self::alu3(0x0800_0ac0, reg, 0, reg), span); // sh3addl reg, r0, reg
            bits -= 3;
        }
        if bits == 2 {
            Self::emit(code, Self::alu3(0x0800_0a80, reg, 0, reg), span); // sh2addl reg, r0, reg
        } else {
            Self::emit(code, Self::alu3(0x0800_0a40, reg, 0, reg), span); // sh1addl reg, r0, reg
        }
    }

    fn emit_addr_fold(&mut self, code: &mut CodeEmitter, base: u8, offset: i32, span: Span) -> u8 {
        self.emit_mov_imm(code, PA_TMP1, i64::from(offset).cast_unsigned(), span);
        Self::emit(code, Self::alu3(0x0800_0a00, base, PA_TMP1, PA_TMP1), span); // addl
        PA_TMP1
    }
}

impl TargetEmitter for PaRiscEmitter {
    fn word_bytes(&self) -> u32 {
        if self.is64 { 8 } else { 4 }
    }

    fn fp_header_bytes(&self) -> u32 {
        self.word_bytes() * 2
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        let w = i32::try_from(self.word_bytes()).unwrap_or(4);
        let mem_sz = if self.is64 { MemSize::B8 } else { MemSize::B4 };
        if alloc <= 8191 {
            Self::emit(code, Self::mem(0x3400_0000, PA_SP, PA_SP, -alloc), span);
            self.emit_store(code, PA_RP, PA_SP, alloc - w, mem_sz, span);
            self.emit_store(code, PA_FP, PA_SP, alloc - 2 * w, mem_sz, span);
            Self::emit(code, Self::mem(0x3400_0000, PA_SP, PA_FP, alloc), span);
        } else {
            self.emit_mov_imm(code, PA_TMP1, i64::from(-alloc).cast_unsigned(), span);
            Self::emit(code, Self::alu3(0x0800_0a00, PA_SP, PA_TMP1, PA_SP), span);
            self.emit_mov_imm(code, PA_TMP1, i64::from(alloc).cast_unsigned(), span);
            Self::emit(code, Self::alu3(0x0800_0a00, PA_SP, PA_TMP1, PA_TMP1), span);
            self.emit_store(code, PA_RP, PA_TMP1, -w, mem_sz, span);
            self.emit_store(code, PA_FP, PA_TMP1, -2 * w, mem_sz, span);
            Self::emit(code, Self::alu3(0x0800_0240, 0, PA_TMP1, PA_FP), span);
        }
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        let w = i32::try_from(self.word_bytes()).unwrap_or(4);
        let mem_sz = if self.is64 { MemSize::B8 } else { MemSize::B4 };
        self.emit_load(code, PA_RP, PA_FP, -w, mem_sz, span);
        // Load saved FP into PA_TMP1 BEFORE restoring SP so no frame word is ever read below SP.
        self.emit_load(code, PA_TMP1, PA_FP, -2 * w, mem_sz, span);
        Self::emit(code, Self::alu3(0x0800_0240, 0, PA_FP, PA_SP), span); // copy fp, sp
        Self::emit(code, Self::alu3(0x0800_0240, 0, PA_TMP1, PA_FP), span); // copy tmp1, fp
        Self::emit(code, 0xe840_c000, span); // bv r0(rp)
        Self::emit(code, 0x0800_0240, span); // nop
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit(code, 0x0800_0240, span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit(code, 0x0000_0000, span); // break 0,0
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "low 32-bit PA-RISC value")]
        let lo32 = imm as u32;
        if !self.is64 || imm == i64::from(lo32.cast_signed()).cast_unsigned() {
            Self::emit_u32_imm(code, dst, lo32, span);
            return;
        }
        // Full 64-bit PA-2.0 constant materialization using canonical PA instructions:
        // hi32 << 32 | mid16 << 16 | lo16 (mid16 and lo16 are non-negative, zero-extended).
        let hi32 = (imm >> 32) as u32;
        let mid16 = (lo32 >> 16) & 0xffff;
        let lo16 = lo32 & 0xffff;
        Self::emit_u32_imm(code, dst, hi32, span);
        Self::emit_shl_const_64(code, dst, 32, span);
        Self::emit_u32_imm(code, PA_TMP1, mid16, span);
        Self::emit_shl_const_64(code, PA_TMP1, 16, span);
        Self::emit(code, Self::alu3(0x0800_0240, dst, PA_TMP1, dst), span); // or
        Self::emit_u32_imm(code, PA_TMP1, lo16, span);
        Self::emit(code, Self::alu3(0x0800_0240, dst, PA_TMP1, dst), span); // or
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        Self::emit(code, Self::alu3(0x0800_0240, 0, src, dst), span); // copy src, dst
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        code.push_with_fixup(
            (0x2000_0000 | (u32::from(dst) << 21))
                .to_be_bytes()
                .to_vec(), // ldil L'sym, dst
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(2), // R_PARISC_DIR21L
                addend,
                pc_relative: Some(false),
            },
        );
        code.push_with_fixup(
            Self::mem(0x3400_0000, dst, dst, 0).to_be_bytes().to_vec(), // ldo R'sym(dst), dst
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(6), // R_PARISC_DIR14R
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
        if size == MemSize::B8 {
            let (b, d) = if (-8192..=8184).contains(&offset) && offset.trailing_zeros() >= 3 {
                (base, offset)
            } else {
                (self.emit_addr_fold(code, base, offset, span), 0)
            };
            Self::emit(code, Self::mem_dw(0x5000_0000, b, dst, d), span); // ldd d(b), dst
            return;
        }
        let (b, d) = if (-8192..=8191).contains(&offset) {
            (base, offset)
        } else {
            (self.emit_addr_fold(code, base, offset, span), 0)
        };
        let op = match size {
            MemSize::B1 => 0x4000_0000,               // ldb
            MemSize::B2 => 0x4400_0000,               // ldh
            MemSize::B4 | MemSize::B8 => 0x4800_0000, // ldw
        };
        Self::emit(code, Self::mem(op, b, dst, d), span);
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
        if size == MemSize::B8 {
            let (b, d) = if (-8192..=8184).contains(&offset) && offset.trailing_zeros() >= 3 {
                (base, offset)
            } else {
                (self.emit_addr_fold(code, base, offset, span), 0)
            };
            Self::emit(code, Self::mem_dw(0x7000_0000, b, src, d), span); // std src, d(b)
            return;
        }
        let (b, d) = if (-8192..=8191).contains(&offset) {
            (base, offset)
        } else {
            (self.emit_addr_fold(code, base, offset, span), 0)
        };
        let op = match size {
            MemSize::B1 => 0x6000_0000,               // stb
            MemSize::B2 => 0x6400_0000,               // sth
            MemSize::B4 | MemSize::B8 => 0x6800_0000, // stw
        };
        Self::emit(code, Self::mem(op, b, src, d), span);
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
            CoreAluOp::Add => Self::emit(code, Self::alu3(0x0800_0a00, lhs, rhs, dst), span),
            CoreAluOp::Sub => Self::emit(code, Self::alu3(0x0800_0400, lhs, rhs, dst), span),
            CoreAluOp::And => Self::emit(code, Self::alu3(0x0800_0200, lhs, rhs, dst), span),
            CoreAluOp::Or => Self::emit(code, Self::alu3(0x0800_0240, lhs, rhs, dst), span),
            CoreAluOp::Xor => Self::emit(code, Self::alu3(0x0800_0280, lhs, rhs, dst), span),
            CoreAluOp::Shl | CoreAluOp::LShr | CoreAluOp::AShr => {
                if self.is64 {
                    // PA-2.0 64-bit variable shift via SAR (`%cr11`) + `shrpd r1, r2, %sar, dst`.
                    match op {
                        CoreAluOp::LShr => {
                            Self::emit(code, 0x0160_1840 | (u32::from(rhs) << 16), span); // mtctl rhs, cr11
                            Self::emit(
                                code,
                                0xd000_0200 | (u32::from(lhs) << 21) | u32::from(dst),
                                span,
                            ) // shrpd r0, lhs, %sar, dst
                        }
                        CoreAluOp::AShr => {
                            // Compute 64-bit sign fill in PA_TMP1: (lhs <s 0) ? -1 : 0.
                            Self::emit(
                                code,
                                0x9c00_4000 | (u32::from(lhs) << 16) | Self::disp12(1), // cmpb,*< lhs, r0, +12
                                span,
                            );
                            Self::emit(code, Self::mem(0x3400_0000, 0, PA_TMP1, -1), span); // delay: -1
                            Self::emit(code, Self::mem(0x3400_0000, 0, PA_TMP1, 0), span); // >= 0: 0
                            Self::emit(code, 0x0160_1840 | (u32::from(rhs) << 16), span); // mtctl rhs, cr11
                            Self::emit(
                                code,
                                0xd000_0200
                                    | (u32::from(lhs) << 21)
                                    | (u32::from(PA_TMP1) << 16)
                                    | u32::from(dst),
                                span,
                            ) // shrpd tmp1, lhs, %sar, dst
                        }
                        _ => {
                            // Shl: PA_TMP1 = rhs & 63; if == 0 -> copy lhs, dst; else SAR = 64 - PA_TMP1, shrpd lhs, r0, %sar, dst.
                            Self::emit(code, Self::mem(0x3400_0000, 0, PA_TMP2, 63), span);
                            Self::emit(code, Self::alu3(0x0800_0200, rhs, PA_TMP2, PA_TMP1), span);
                            Self::emit(
                                code,
                                0x9c00_2000 | (u32::from(PA_TMP1) << 16) | Self::disp12(4), // cmpb,*= tmp1, r0, done
                                span,
                            );
                            Self::emit(code, Self::alu3(0x0800_0240, 0, lhs, dst), span); // delay: copy lhs, dst
                            Self::emit(code, Self::mem(0x3400_0000, 0, PA_TMP2, 64), span);
                            Self::emit(
                                code,
                                Self::alu3(0x0800_0400, PA_TMP2, PA_TMP1, PA_TMP1),
                                span,
                            ); // 64 - (rhs & 63)
                            Self::emit(code, 0x0160_1840 | (u32::from(PA_TMP1) << 16), span); // mtctl tmp1, cr11
                            Self::emit(
                                code,
                                0xd000_0200 | (u32::from(dst) << 16) | u32::from(dst),
                                span,
                            ) // shrpd dst, r0, %sar, dst
                        }
                    }
                } else {
                    // PA-1.1 32-bit shift loop using canonical `zdep`/`extru`/`extrs` 1-bit steps.
                    Self::emit(code, Self::mem(0x3400_0000, 0, PA_TMP2, 31), span);
                    Self::emit(code, Self::alu3(0x0800_0200, rhs, PA_TMP2, PA_TMP1), span); // tmp1 = rhs & 31
                    if dst != lhs {
                        Self::emit(code, Self::alu3(0x0800_0240, 0, lhs, dst), span);
                    }
                    // +0: combt,= tmp1, r0, +24 (disp12 = 4)
                    Self::emit(
                        code,
                        0x8000_2000 | (u32::from(PA_TMP1) << 16) | Self::disp12(4),
                        span,
                    );
                    Self::emit(code, 0x0800_0240, span); // +4: delay nop
                    let step = match op {
                        CoreAluOp::Shl => {
                            // zdep dst, 30, 31, dst (dst <<= 1)
                            0xd400_0821 | (u32::from(dst) << 21) | (u32::from(dst) << 16)
                        }
                        CoreAluOp::LShr => {
                            // extru dst, 30, 31, dst (dst >>=u 1)
                            0xd000_1bc1 | (u32::from(dst) << 21) | (u32::from(dst) << 16)
                        }
                        _ => {
                            // extrs dst, 30, 31, dst (dst >>=s 1)
                            0xd000_1fc1 | (u32::from(dst) << 21) | (u32::from(dst) << 16)
                        }
                    };
                    Self::emit(code, step, span); // +8: shift by 1
                    Self::emit(code, Self::mem(0x3400_0000, PA_TMP1, PA_TMP1, -1), span); // +12: tmp1 -= 1
                    // +16: b -6 words (back to +0: PC=16, 16+8-24 = 0)
                    Self::emit(
                        code,
                        0xe800_0000 | Self::disp17((-6_i32).cast_unsigned()),
                        span,
                    );
                    Self::emit(code, 0x0800_0240, span) // +20: delay nop
                }
            }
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
        let c3: u32 = match pred {
            CmpKind::Eq => 1,  // =
            CmpKind::Slt => 2, // <
            CmpKind::Ult => 4, // <<
        };
        // combf,<cond> (32-bit, major 0x22) / cmpb,*<cond> false (64-bit, major 0x2f):
        // delay slot always sets dst=0 after reading lhs/rhs; if cond is true, falls through
        // to ldi 1, dst; if false, skips ldi 1 leaving dst=0.
        let cmp_false = if self.is64 { 0xbc00_0000 } else { 0x8800_0000 };
        Self::emit(
            code,
            cmp_false
                | (u32::from(rhs) << 21)
                | (u32::from(lhs) << 16)
                | (c3 << 13)
                | Self::disp12(1),
            span,
        );
        Self::emit(code, Self::mem(0x3400_0000, 0, dst, 0), span); // delay: ldi 0, dst
        Self::emit(code, Self::mem(0x3400_0000, 0, dst, 1), span); // fallthrough: ldi 1, dst
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = Self::emit(code, 0xe800_0000, span); // b target
        Self::emit(code, 0x0800_0240, span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        // `combt,=` (32-bit, major 0x20) / `cmpb,*=` (64-bit, major 0x27) cond, r0, +16:
        // skips delay nop + `b disp17` + its delay nop when cond == 0 (extending range from ±8 KiB to ±256 KiB).
        let op = if self.is64 { 0x9c00_2000 } else { 0x8000_2000 };
        Self::emit(code, op | (u32::from(cond) << 16) | Self::disp12(2), span);
        Self::emit(code, 0x0800_0240, span); // nop
        self.emit_jump(code, span)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let words = checked_branch_disp("PA-RISC", inst_offset, target_offset, 8, 2, 17)?;
        let orig = dec32(bytes, true);
        let patched = (orig & 0xffe0_e002) | Self::disp17(words.cast_unsigned());
        write32(bytes, patched, true);
        Ok(())
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        code.push_with_fixup(
            0xe840_0000_u32.to_be_bytes().to_vec(), // bl target, rp
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(12), // R_PARISC_PCREL17F
                addend: 0,
                pc_relative: Some(true),
            },
        );
        Self::emit(code, 0x0800_0240, span);
    }

    fn emit_call_indirect(
        &mut self,
        code: &mut CodeEmitter,
        target_reg: u8,
        span: Span,
    ) -> Result<()> {
        // PA-1.1/2.0 linked indirect call: `bl .+8, %rp` writes return PC (`A + 8`) into `%rp`
        // (`r2`) while `bv %r0(target_reg)` in its delay slot transfers to `target_reg` after the
        // trailing `nop` delay slot (which is also the return landing pad).
        Self::emit(code, 0xe840_0000, span); // bl .+8, rp
        Self::emit(
            code,
            0xe800_c000 | (u32::from(target_reg & 0x1f) << 21),
            span,
        ); // bv r0(target)
        Self::emit(code, 0x0800_0240, span); // nop
        Ok(())
    }
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "unit test verifies fixed 3-word PA-RISC indirect call encoding"
)]
mod tests {
    use super::*;
    use stratum_diagnostics::FileId;

    #[test]
    fn emit_call_indirect_links_rp_and_preserves_target_reg_without_stale_rp_bits() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        for is64 in [false, true] {
            let mut em = PaRiscEmitter { is64 };
            for target_reg in [19_u8, 20, 24, 28] {
                let mut code = CodeEmitter::new();
                em.emit_call_indirect(&mut code, target_reg, sp)
                    .expect("indirect call");
                assert_eq!(code.insts.len(), 3);
                let w0 = dec32(&code.insts[0].bytes, true);
                let w1 = dec32(&code.insts[1].bytes, true);
                let w2 = dec32(&code.insts[2].bytes, true);
                assert_eq!(w0, 0xe840_0000, "first word must be `bl .+8, %rp`");
                assert_eq!(
                    w1,
                    0xe800_c000 | (u32::from(target_reg) << 21),
                    "second word must encode `bv %r0(r{target_reg})` without stale bit 1"
                );
                assert_eq!((w1 >> 21) & 0x1f, u32::from(target_reg));
                assert_eq!(w2, 0x0800_0240, "third word must be `nop`");
            }
        }
    }

    #[test]
    fn epilogue_loads_saved_fp_before_restoring_sp() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        for is64 in [false, true] {
            let mut em = PaRiscEmitter { is64 };
            let mut code = CodeEmitter::new();
            em.emit_epilogue_ret(&mut code, 32, sp);
            assert_eq!(code.insts.len(), 6);
            let w: i32 = if is64 { 8 } else { 4 };
            let expected_rp = if is64 {
                PaRiscEmitter::mem_dw(0x5000_0000, PA_FP, PA_RP, -w)
            } else {
                PaRiscEmitter::mem(0x4800_0000, PA_FP, PA_RP, -w)
            };
            let expected_fp_tmp = if is64 {
                PaRiscEmitter::mem_dw(0x5000_0000, PA_FP, PA_TMP1, -2 * w)
            } else {
                PaRiscEmitter::mem(0x4800_0000, PA_FP, PA_TMP1, -2 * w)
            };
            assert_eq!(
                dec32(&code.insts[0].bytes, true),
                expected_rp,
                "must load saved RP from [FP - w]"
            );
            assert_eq!(
                dec32(&code.insts[1].bytes, true),
                expected_fp_tmp,
                "must load saved FP into PA_TMP1 from [FP - 2*w] BEFORE restoring SP"
            );
            assert_eq!(
                dec32(&code.insts[2].bytes, true),
                PaRiscEmitter::alu3(0x0800_0240, 0, PA_FP, PA_SP),
                "copy fp, sp (restore SP)"
            );
            assert_eq!(
                dec32(&code.insts[3].bytes, true),
                PaRiscEmitter::alu3(0x0800_0240, 0, PA_TMP1, PA_FP),
                "copy tmp1, fp (restore FP)"
            );
            assert_eq!(dec32(&code.insts[4].bytes, true), 0xe840_c000, "bv r0(rp)");
            assert_eq!(dec32(&code.insts[5].bytes, true), 0x0800_0240, "nop");
        }
    }

    #[test]
    fn branch_nz_relaxes_over_b_disp17_and_rejects_overflow() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        for is64 in [false, true] {
            let mut em = PaRiscEmitter { is64 };
            let mut code = CodeEmitter::new();
            let (idx, off) = em.emit_branch_nz(&mut code, 26, sp);
            assert_eq!(code.insts.len(), 4);
            let skip_op = if is64 { 0x9c00_2000 } else { 0x8000_2000 };
            assert_eq!(
                dec32(&code.insts[0].bytes, true),
                skip_op | (26 << 16) | PaRiscEmitter::disp12(2)
            );
            assert_eq!(dec32(&code.insts[1].bytes, true), 0x0800_0240);
            assert_eq!(dec32(&code.insts[2].bytes, true), 0xe800_0000);
            assert_eq!(dec32(&code.insts[3].bytes, true), 0x0800_0240);
            // 16 KiB exceeds ±8 KiB disp12 but fits ±256 KiB disp17.
            assert!(
                em.patch_branch(&mut code.insts[idx].bytes, off, off + 0x4000, true)
                    .is_ok()
            );
            // >±256 KiB overflow and misalignment return Err(Error::Codegen).
            assert!(
                em.patch_branch(&mut code.insts[idx].bytes, off, off + 8 + 0x4_0000, true)
                    .is_err()
            );
            assert!(
                em.patch_branch(&mut code.insts[idx].bytes, off, off + 10, true)
                    .is_err()
            );
        }
    }

    #[test]
    fn parisc64_variable_shifts_encode_shrpd_sar() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = PaRiscEmitter { is64: true };
        for (op, expected_word) in [
            (
                CoreAluOp::LShr,
                0xd000_0200_u32 | (0x19_u32 << 21) | 0x1c_u32,
            ),
            (
                CoreAluOp::AShr,
                0xd000_0200_u32 | (0x19_u32 << 21) | (u32::from(PA_TMP1) << 16) | 0x1c_u32,
            ),
            (
                CoreAluOp::Shl,
                0xd000_0200_u32 | (0x1c_u32 << 16) | 0x1c_u32,
            ),
        ] {
            let mut code = CodeEmitter::new();
            em.emit_alu(&mut code, op, 28, 25, 24, sp);
            let last = code.insts.last().unwrap();
            let word = dec32(&last.bytes, true);
            assert_eq!(
                word & 0xfc00_1fe0,
                0xd000_0200,
                "PA-RISC 2.0 64-bit {op:?} must encode variable `shrpd %sar` (0xd000_0200), got {word:#010x}"
            );
            assert_eq!(word, expected_word);
        }
    }
}
