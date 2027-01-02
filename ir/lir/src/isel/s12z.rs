//! Freescale/NXP `S12Z` (`s12z`) 24/32-bit big-endian CISC instruction emitter.

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::catalog::AsmCoder;
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::isel::common::word::checked_abs_branch_addr;
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_asm::{Expr, MemoryOperand, Operand};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(
        module,
        func,
        S12zEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct S12zEmitter {
    coder: AsmCoder,
}

const S12Z_X: u8 = 8; // X index scratch
const S12Z_FP: u8 = 9; // Y
const S12Z_SP: u8 = 10; // S
/// Direct RAM base for 32-bit virtual GPRs `0..=7` (S12Z only has two 32-bit hardware data
/// registers `d6`/`d7`, while `d0`/`d1` are 8-bit and `d2..d5` are 16-bit).
const S12Z_VREG_BASE: u16 = 0x0400;

/// Emits an architectural S12Z instruction outside `be/asm/s12z`'s structured subset:
/// pushes opcode byte `b0` via `code.push` and operand/postbyte payload via `code.push_data`.
fn emit_s12z_raw(code: &mut CodeEmitter, bytes: &[u8], span: Span) -> usize {
    #[expect(clippy::indexing_slicing, reason = "S12Z raw encodings are >= 2 bytes")]
    let first = bytes[0];
    #[expect(clippy::indexing_slicing, reason = "S12Z raw encodings are >= 2 bytes")]
    let rest = &bytes[1..];
    code.push(vec![first], span);
    code.push_data(rest.to_vec(), span)
}

/// Encodes S12Z `(disp18, idx)` indexed postbyte (`X=0, Y=1, S=2`: 3 bytes).
fn s12z_idx18(idx_reg: u8, disp: i32) -> [u8; 3] {
    let r = match idx_reg {
        S12Z_FP => 1_u8, // Y
        S12Z_SP => 2,    // S
        _ => 0,          // X
    };
    #[expect(
        clippy::cast_sign_loss,
        reason = "masked 18-bit signed S12Z displacement"
    )]
    let d = (disp as u32) & 0x3_ffff;
    let pb = 0xc4 | (r << 4) | ((d >> 16) as u8 & 3);
    [pb, ((d >> 8) & 0xff) as u8, (d & 0xff) as u8]
}

impl S12zEmitter {
    fn idx_name(idx: u8) -> &'static str {
        match idx {
            S12Z_X => "x",
            S12Z_FP => "y",
            _ => "s",
        }
    }

    fn vreg_mem(reg: u8) -> Operand {
        let mut mem = MemoryOperand::new();
        mem.displacement = Some(Expr::Integer(i128::from(
            S12Z_VREG_BASE + u16::from(reg & 7) * 4,
        )));
        Operand::Memory(mem)
    }

    fn load_vreg_32(&mut self, code: &mut CodeEmitter, hw_name: &str, reg: u8, span: Span) {
        let hw = self.coder.reg(hw_name);
        if reg >= 8 {
            let src = self.coder.reg(Self::idx_name(reg));
            self.coder.emit(code, "tfr", &[src, hw], span);
        } else {
            self.coder
                .emit(code, "ld", &[hw, Self::vreg_mem(reg)], span);
        }
    }

    fn store_vreg_32(&mut self, code: &mut CodeEmitter, hw_name: &str, reg: u8, span: Span) {
        let hw = self.coder.reg(hw_name);
        if reg >= 8 {
            let dst = self.coder.reg(Self::idx_name(reg));
            self.coder.emit(code, "tfr", &[hw, dst], span);
        } else {
            self.coder
                .emit(code, "st", &[hw, Self::vreg_mem(reg)], span);
        }
    }

    /// Ensures `base` is in a hardware index register (`x`/`y`/`s`), staging via `d7` so `d6` stays live.
    fn ensure_index(&mut self, code: &mut CodeEmitter, base: u8, span: Span) -> u8 {
        if base >= 8 {
            base
        } else {
            self.load_vreg_32(code, "d7", base, span);
            let d7 = self.coder.reg("d7");
            let x = self.coder.reg("x");
            self.coder.emit(code, "tfr", &[d7, x], span);
            S12Z_X
        }
    }

    fn emit_lea_idx(code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        // S12Z `lea dst, (disp18, src)` (`0x09` for Y/FP, `0x0a` for S/SP).
        let op = if dst == S12Z_FP { 0x09_u8 } else { 0x0a };
        let idx = s12z_idx18(src, imm);
        emit_s12z_raw(code, &[op, idx[0], idx[1], idx[2]], span);
    }
}

impl TargetEmitter for S12zEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        4
    }

    fn incoming_stack_arg_offset(&self) -> i32 {
        3 // `jsr` pushes a 3-byte 24-bit return address onto S at [FP+0..+3]
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        Self::emit_lea_idx(code, S12Z_SP, S12Z_SP, -alloc, span);
        self.emit_store(code, S12Z_FP, S12Z_SP, alloc - 4, MemSize::B4, span);
        Self::emit_lea_idx(code, S12Z_FP, S12Z_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, S12Z_X, S12Z_FP, -4, MemSize::B4, span);
        self.emit_mov_reg(code, S12Z_SP, S12Z_FP, span);
        self.emit_mov_reg(code, S12Z_FP, S12Z_X, span);
        self.coder.emit(code, "rts", &[], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "bgnd", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit S12Z immediate")]
        let v = imm as u32;
        let d6 = self.coder.reg("d6");
        self.coder
            .emit(code, "ld", &[d6, AsmCoder::imm(i128::from(v))], span);
        self.store_vreg_32(code, "d6", dst, span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        self.load_vreg_32(code, "d6", src, span);
        self.store_vreg_32(code, "d6", dst, span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        // Load full 32-bit symbol address into `d6` (`ld d6, #imm32`) with zeroed payload, then store to `dst` slot.
        let d6 = self.coder.reg("d6");
        let mut bytes = self
            .coder
            .encode_into(code, "ld", &[d6, AsmCoder::imm(0x1234_5678)]);
        let off = bytes.len().saturating_sub(4);
        #[expect(
            clippy::indexing_slicing,
            reason = "32-bit immediate lies at bytes[off..off+4]"
        )]
        bytes[off..off + 4].fill(0);
        code.push_with_fixup(
            bytes,
            span,
            EmittedFixup {
                offset: off as u64,
                width: 4,
                target,
                kind: RelocKind::Other(7), // R_S12Z_EXT32
                addend,
                pc_relative: Some(false),
            },
        );
        self.store_vreg_32(code, "d6", dst, span);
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
        let ibase = self.ensure_index(code, base, span);
        let idx = s12z_idx18(ibase, offset);
        // S12Z indexed loads: `0xa4` = `ld d0` (1B), `0xa0` = `ld d2` (2B), `0xa6` = `ld d6` (4B).
        match size {
            MemSize::B1 => {
                emit_s12z_raw(code, &[0xa4, idx[0], idx[1], idx[2]], span);
                let d0 = self.coder.reg("d0");
                let d6 = self.coder.reg("d6");
                self.coder.emit(code, "tfr", &[d0, d6.clone()], span);
                self.coder
                    .emit(code, "and", &[d6, AsmCoder::imm(0xff)], span);
            }
            MemSize::B2 => {
                emit_s12z_raw(code, &[0xa0, idx[0], idx[1], idx[2]], span);
                let d2 = self.coder.reg("d2");
                let d6 = self.coder.reg("d6");
                self.coder.emit(code, "tfr", &[d2, d6.clone()], span);
                self.coder
                    .emit(code, "and", &[d6, AsmCoder::imm(0xffff)], span);
            }
            MemSize::B4 | MemSize::B8 => {
                emit_s12z_raw(code, &[0xa6, idx[0], idx[1], idx[2]], span);
            }
        }
        self.store_vreg_32(code, "d6", dst, span);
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
        self.load_vreg_32(code, "d6", src, span);
        let ibase = self.ensure_index(code, base, span);
        let idx = s12z_idx18(ibase, offset);
        // S12Z indexed stores: `0xc4` = `st d0` (1B), `0xc0` = `st d2` (2B), `0xc6` = `st d6` (4B).
        match size {
            MemSize::B1 => {
                let d6 = self.coder.reg("d6");
                let d0 = self.coder.reg("d0");
                self.coder.emit(code, "tfr", &[d6, d0], span);
                emit_s12z_raw(code, &[0xc4, idx[0], idx[1], idx[2]], span);
            }
            MemSize::B2 => {
                let d6 = self.coder.reg("d6");
                let d2 = self.coder.reg("d2");
                self.coder.emit(code, "tfr", &[d6, d2], span);
                emit_s12z_raw(code, &[0xc0, idx[0], idx[1], idx[2]], span);
            }
            MemSize::B4 | MemSize::B8 => {
                emit_s12z_raw(code, &[0xc6, idx[0], idx[1], idx[2]], span);
            }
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
        // Stage full 32-bit `lhs -> d6`, `rhs -> d7` so dst/lhs/rhs aliasing can never clobber inputs.
        self.load_vreg_32(code, "d6", lhs, span);
        self.load_vreg_32(code, "d7", rhs, span);
        match op {
            CoreAluOp::Add | CoreAluOp::Sub | CoreAluOp::And | CoreAluOp::Or | CoreAluOp::Xor => {
                let mnem = match op {
                    CoreAluOp::Add => "add",
                    CoreAluOp::Sub => "sub",
                    CoreAluOp::And => "and",
                    CoreAluOp::Or => "or",
                    _ => "eor",
                };
                let d6 = self.coder.reg("d6");
                let d7 = self.coder.reg("d7");
                self.coder.emit(code, mnem, &[d6, d7], span);
            }
            CoreAluOp::Shl | CoreAluOp::LShr | CoreAluOp::AShr => {
                // Architectural 32-bit shift loop using `be/asm/s12z`-validated instructions
                // (`and`/`cmp`/`add`/`ror`/`or`/`dec`) and 2-byte S12Z PC-relative short branches.
                let d6 = self.coder.reg("d6");
                let d7 = self.coder.reg("d7");
                self.coder
                    .emit(code, "and", &[d7.clone(), AsmCoder::imm(31)], span);
                let loop_off = code.byte_offset;
                // `cmp d7, #0` sets Z = (d7 == 0) and clears C (unsigned d7 >= 0, no borrow).
                self.coder
                    .emit(code, "cmp", &[d7.clone(), AsmCoder::imm(0)], span);
                let beq_off = code.byte_offset;
                code.push(vec![0x27], span); // beq rel7
                let beq_disp_idx = code.push_data(vec![0], span);
                match op {
                    CoreAluOp::Shl => {
                        self.coder.emit(code, "add", &[d6.clone(), d6], span);
                    }
                    CoreAluOp::LShr => {
                        // With C == 0 from `cmp d7, #0`, `ror d6` shifts 0 into bit 31.
                        self.coder.emit(code, "ror", &[d6], span);
                    }
                    _ => {
                        // With C == 0 from `cmp d7, #0`, `ror d6` puts old sign bit 31 into bit 30
                        // with bit 31 == 0; restore bit 31 iff `d6 >=u 0x4000_0000`.
                        self.coder
                            .emit(code, "ror", core::slice::from_ref(&d6), span);
                        self.coder.emit(
                            code,
                            "cmp",
                            &[d6.clone(), AsmCoder::imm(0x4000_0000)],
                            span,
                        );
                        let blo_off = code.byte_offset;
                        code.push(vec![0x25], span); // blo/bcs rel7 (skip if d6 <u 0x4000_0000)
                        let blo_disp_idx = code.push_data(vec![0], span);
                        self.coder
                            .emit(code, "or", &[d6, AsmCoder::imm(0x8000_0000)], span);
                        let skip_off = code.byte_offset;
                        #[expect(
                            clippy::indexing_slicing,
                            clippy::cast_possible_truncation,
                            reason = "forward S12Z short branch offset fits in 7-bit rel7"
                        )]
                        {
                            code.insts[blo_disp_idx].bytes[0] = (skip_off - blo_off) as u8;
                        }
                    }
                }
                self.coder.emit(code, "dec", &[d7], span);
                let bra_off = code.byte_offset;
                code.push(vec![0x20], span); // bra rel7 (negative 7-bit offset back to loop_off)
                #[expect(
                    clippy::cast_possible_wrap,
                    clippy::cast_possible_truncation,
                    clippy::cast_sign_loss,
                    reason = "backward S12Z short branch offset fits in signed 7-bit rel7 (-64..=-1)"
                )]
                let back_rel7 = ((loop_off as i64 - bra_off as i64) as u8) & 0x7f;
                code.push_data(vec![back_rel7], span);
                let done_off = code.byte_offset;
                #[expect(
                    clippy::indexing_slicing,
                    clippy::cast_possible_truncation,
                    reason = "forward S12Z short branch offset fits in 7-bit rel7"
                )]
                {
                    code.insts[beq_disp_idx].bytes[0] = (done_off - beq_off) as u8;
                }
            }
        }
        self.store_vreg_32(code, "d6", dst, span);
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
        // Branch immediately after `cmp` because `ld d6, #imm` modifies N/Z/V flags.
        self.load_vreg_32(code, "d6", lhs, span);
        self.load_vreg_32(code, "d7", rhs, span);
        let d6 = self.coder.reg("d6");
        let d7 = self.coder.reg("d7");
        self.coder.emit(code, "cmp", &[d6.clone(), d7], span);
        // S12Z short branches (2-byte: opcode + 7-bit rel):
        // `beq` = 0x27, `blt` = 0x2d, `bcs`/`blo` = 0x25; `bra rel7` = 0x20.
        let br_op = match pred {
            CmpKind::Eq => 0x27_u8,
            CmpKind::Slt => 0x2d,
            CmpKind::Ult => 0x25,
        };
        let br_true_off = code.byte_offset;
        code.push(vec![br_op], span);
        let br_true_disp_idx = code.push_data(vec![0], span);
        self.coder
            .emit(code, "ld", &[d6.clone(), AsmCoder::imm(0)], span);
        let br_done_off = code.byte_offset;
        code.push(vec![0x20], span); // bra rel7
        let br_done_disp_idx = code.push_data(vec![0], span);
        let true_off = code.byte_offset;
        self.coder.emit(code, "ld", &[d6, AsmCoder::imm(1)], span);
        let done_off = code.byte_offset;
        #[expect(
            clippy::indexing_slicing,
            clippy::cast_possible_truncation,
            reason = "small forward S12Z branch offsets fit in 7-bit displacement"
        )]
        {
            code.insts[br_true_disp_idx].bytes[0] = (true_off - br_true_off) as u8;
            code.insts[br_done_disp_idx].bytes[0] = (done_off - br_done_off) as u8;
        }
        self.store_vreg_32(code, "d6", dst, span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        // S12Z 4-byte `jmp ext24` (`0xab, b2, b1, b0`, full 24-bit / 16 MiB address space).
        let off = code.byte_offset;
        code.push(vec![0xab], span);
        let idx = code.push_data(vec![0x00, 0x00, 0x00], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        self.load_vreg_32(code, "d6", cond, span);
        let d6 = self.coder.reg("d6");
        self.coder.emit(code, "cmp", &[d6, AsmCoder::imm(0)], span);
        // `beq +6` skips 2B `beq` + 4B `jmp ext24` when cond == 0.
        emit_s12z_raw(code, &[0x27, 6], span);
        self.emit_jump(code, span)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        _inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let addr = checked_abs_branch_addr("S12Z", target_offset, 0, 24)?;
        #[expect(clippy::indexing_slicing, reason = "emit_jump pushes 3 payload bytes")]
        {
            bytes[0] = ((addr >> 16) & 0xff) as u8;
            bytes[1] = ((addr >> 8) & 0xff) as u8;
            bytes[2] = (addr & 0xff) as u8;
        }
        Ok(())
    }

    fn abs_branch_reloc(&self) -> Option<(u64, u8, RelocKind)> {
        Some((0, 3, RelocKind::Other(4))) // R_S12Z_EXT24
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        // S12Z 4-byte `jsr ext24` (`0xbb, b2, b1, b0`) with R_S12Z_EXT24.
        code.push(vec![0xbb], span);
        code.push_data_with_fixup(
            vec![0x00, 0x00, 0x00],
            span,
            EmittedFixup {
                offset: 0,
                width: 3,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(4), // R_S12Z_EXT24
                addend: 0,
                pc_relative: Some(false),
            },
        );
    }

    fn emit_call_indirect(
        &mut self,
        code: &mut CodeEmitter,
        target_reg: u8,
        span: Span,
    ) -> Result<()> {
        let ibase = self.ensure_index(code, target_reg, span);
        // S12Z `jsr (0, x/y/s)` (`0xba` = `jsr opr` with postbyte `0x40`/`0x50`/`0x60`).
        #[expect(clippy::indexing_slicing, reason = "ibase >= 8 clamped to 0..=2")]
        let pb = [0x40_u8, 0x50, 0x60][usize::from(ibase.saturating_sub(8).min(2))];
        emit_s12z_raw(code, &[0xba, pb], span);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::LirTarget;
    use stratum_asm::{AsmModule, TargetBackend};
    use stratum_diagnostics::FileId;

    /// Minimal faithful S12Z decoder/simulator for the instructions emitted by `S12zEmitter::emit_alu`
    /// shift loops (`ld`, `st`, `and`, `cmp`, `add`, `ror`, `or`, `dec`, `beq`, `blo`, `bra`).
    #[expect(
        clippy::indexing_slicing,
        clippy::too_many_lines,
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        reason = "test interpreter validates exact S12Z shift loop machine code bytes"
    )]
    fn run_s12z_shift_loop(stream: &[u8], lhs: u32, rhs: u32) -> u32 {
        let mut vregs = [0_u32; 8];
        vregs[0] = lhs;
        vregs[1] = rhs;
        let mut d6 = 0_u32;
        let mut d7 = 0_u32;
        let mut flag_z = false;
        let mut flag_c = false;
        let mut pc = 0_usize;
        let mut steps = 0_usize;
        while pc < stream.len() {
            steps += 1;
            assert!(steps < 2000, "S12Z shift loop failed to terminate");
            let op = stream[pc];
            match op {
                // `ld d6/d7, [addr16]` (0xa6 / 0xa7)
                0xa6 | 0xa7 => {
                    let addr = u16::from_be_bytes([stream[pc + 1], stream[pc + 2]]);
                    let idx = usize::from((addr - S12Z_VREG_BASE) / 4);
                    if op == 0xa6 {
                        d6 = vregs[idx];
                    } else {
                        d7 = vregs[idx];
                    }
                    pc += 3;
                }
                // `st d6, [addr16]` (0xc6)
                0xc6 => {
                    let addr = u16::from_be_bytes([stream[pc + 1], stream[pc + 2]]);
                    let idx = usize::from((addr - S12Z_VREG_BASE) / 4);
                    vregs[idx] = d6;
                    pc += 3;
                }
                // `and d7, #imm32` (0x5f)
                0x5f => {
                    let imm = u32::from_be_bytes([
                        stream[pc + 1],
                        stream[pc + 2],
                        stream[pc + 3],
                        stream[pc + 4],
                    ]);
                    d7 &= imm;
                    flag_z = d7 == 0;
                    pc += 5;
                }
                // `cmp d6/d7, #imm32` (0xe6 / 0xe7)
                0xe6 | 0xe7 => {
                    let imm = u32::from_be_bytes([
                        stream[pc + 1],
                        stream[pc + 2],
                        stream[pc + 3],
                        stream[pc + 4],
                    ]);
                    let val = if op == 0xe6 { d6 } else { d7 };
                    flag_z = val == imm;
                    flag_c = val < imm;
                    pc += 5;
                }
                // `or d6, #imm32` (0x7e)
                0x7e => {
                    let imm = u32::from_be_bytes([
                        stream[pc + 1],
                        stream[pc + 2],
                        stream[pc + 3],
                        stream[pc + 4],
                    ]);
                    d6 |= imm;
                    flag_z = d6 == 0;
                    pc += 5;
                }
                // `add d6, d6` (0x66, 0xbe)
                0x66 => {
                    assert_eq!(stream[pc + 1], 0xbe);
                    let (sum, carry) = d6.overflowing_add(d6);
                    d6 = sum;
                    flag_z = d6 == 0;
                    flag_c = carry;
                    pc += 2;
                }
                // `ror d6` (0x10, 0x24, 0xbe)
                0x10 => {
                    assert_eq!([stream[pc + 1], stream[pc + 2]], [0x24, 0xbe]);
                    let new_c = (d6 & 1) != 0;
                    d6 = (d6 >> 1) | (u32::from(flag_c) << 31);
                    flag_c = new_c;
                    flag_z = d6 == 0;
                    pc += 3;
                }
                // `dec d7` (0x47)
                0x47 => {
                    d7 = d7.wrapping_sub(1);
                    flag_z = d7 == 0;
                    pc += 1;
                }
                // `bra` (0x20), `blo`/`bcs` (0x25), `beq` (0x27) short 7-bit relative branch
                _ => {
                    assert!(matches!(op, 0x20 | 0x25 | 0x27));
                    let raw = stream[pc + 1];
                    assert_eq!(raw & 0x80, 0, "expected 7-bit short S12Z branch");
                    let rel = if (raw & 0x40) != 0 {
                        i32::from(raw) - 128
                    } else {
                        i32::from(raw)
                    };
                    let taken = match op {
                        0x20 => true,
                        0x25 => flag_c,
                        _ => flag_z,
                    };
                    if taken {
                        pc = (pc as i32 + rel) as usize;
                    } else {
                        pc += 2;
                    }
                }
            }
        }
        vregs[2]
    }

    #[test]
    fn shift_ops_emit_valid_decoded_s12z_loops_and_compute_exact_results() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let backend = stratum_asm_targets::backend_for_family(stratum_asm::IsaFamily::S12z);

        for op in [CoreAluOp::Shl, CoreAluOp::LShr, CoreAluOp::AShr] {
            let mut em = S12zEmitter {
                coder: AsmCoder::new(LirTarget::S12zElf, None),
            };
            let mut code = CodeEmitter::new();
            em.emit_alu(&mut code, op, 2, 0, 1, sp);
            let ef = code.finish_checked().unwrap();

            // Verify every non-data instruction emitted by `AsmCoder` decodes canonically
            // through `be/asm/s12z` and no malformed `[0x10, _, 0x87]` encoding exists.
            let mut flat = Vec::new();
            let mut asm = AsmModule::from_target_spec(LirTarget::S12zElf.oir_target());
            for inst in &ef.insts {
                if !inst.is_data && inst.bytes.len() > 1 {
                    let (decoded, len) = backend
                        .decode_instruction(&mut asm, &inst.bytes)
                        .unwrap()
                        .unwrap();
                    assert_eq!(len, inst.bytes.len());
                    assert_ne!(asm.resolve(decoded.mnemonic).unwrap(), "insn8");
                }
                flat.extend_from_slice(&inst.bytes);
            }
            assert!(
                !flat.windows(3).any(|w| matches!(w, [0x10, _, 0x87])),
                "must not emit malformed 3-byte `[0x10, _, 0x87]` shift"
            );

            // Simulate the emitted machine code across edge cases.
            for (lhs, rhs) in [
                (0x1234_5678_u32, 0_u32),
                (0x1234_5678, 1),
                (0x1234_5678, 13),
                (0x8000_0001, 1),
                (0x8000_0001, 31),
                (0x8000_0001, 33),
                (0x7fff_ffff, 1),
                (0xffff_ffff, 17),
            ] {
                let got = run_s12z_shift_loop(&flat, lhs, rhs);
                let expected = match op {
                    CoreAluOp::Shl => lhs.wrapping_shl(rhs & 31),
                    CoreAluOp::LShr => lhs.wrapping_shr(rhs & 31),
                    _ => lhs.cast_signed().wrapping_shr(rhs & 31).cast_unsigned(),
                };
                assert_eq!(got, expected, "{op:?}({lhs:#010x}, {rhs}) mismatch");
            }
        }
    }

    #[test]
    fn jump_uses_ext24_and_rejects_out_of_range_target() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = S12zEmitter {
            coder: AsmCoder::new(LirTarget::S12zElf, None),
        };
        assert_eq!(em.abs_branch_reloc(), Some((0, 3, RelocKind::Other(4))));
        let mut code = CodeEmitter::new();
        let (idx, off) = em.emit_branch_nz(&mut code, 0, sp);
        // 64 KiB target exceeds ±16 KiB bra rel15 but fits 24-bit jmp ext24.
        #[expect(clippy::indexing_slicing, reason = "idx came from emit_jump")]
        {
            assert!(
                em.patch_branch(&mut code.insts[idx].bytes, off, 0x1_2345, true)
                    .is_ok()
            );
            assert_eq!(code.insts[idx].bytes, [0x01, 0x23, 0x45]);
            assert!(
                em.patch_branch(&mut code.insts[idx].bytes, off, 0x0100_0000, true)
                    .is_err()
            );
        }
    }
}
