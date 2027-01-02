//! Freescale `XGATE` (`xgate`) 16-bit big-endian RISC coprocessor instruction emitter.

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
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(
        module,
        func,
        XgateEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct XgateEmitter {
    coder: AsmCoder,
}

const XG_ZERO: u8 = 0;
const XG_SP: u8 = 1;
const XG_FP: u8 = 6;
const XG_LR: u8 = 7; // hardware link register (`rts` jumps to r7; `jal r7` swaps PC <-> r7)

impl XgateEmitter {
    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        if dst != src {
            self.emit_mov_reg(code, dst, src, span);
        }
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "16-bit XGATE immediate"
        )]
        let v = imm as u16;
        let d = self.coder.gpr(dst);
        let lo = v & 0xff;
        let hi = (v >> 8) & 0xff;
        if lo != 0 {
            self.coder.emit(
                code,
                "addl",
                &[d.clone(), AsmCoder::imm(i128::from(lo))],
                span,
            );
        }
        if hi != 0 {
            self.coder
                .emit(code, "addh", &[d, AsmCoder::imm(i128::from(hi))], span);
        }
    }
}

impl TargetEmitter for XgateEmitter {
    fn word_bytes(&self) -> u32 {
        2
    }

    fn fp_header_bytes(&self) -> u32 {
        4
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(8);
        self.emit_add_imm(code, XG_SP, XG_SP, -alloc, span);
        self.emit_store(code, XG_LR, XG_SP, alloc - 2, MemSize::B2, span);
        self.emit_store(code, XG_FP, XG_SP, alloc - 4, MemSize::B2, span);
        self.emit_add_imm(code, XG_FP, XG_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        let tmp = 4; // scratch r4 is dead at epilogue
        self.emit_load(code, XG_LR, XG_FP, -2, MemSize::B2, span);
        self.emit_load(code, tmp, XG_FP, -4, MemSize::B2, span);
        self.emit_mov_reg(code, XG_SP, XG_FP, span);
        self.emit_mov_reg(code, XG_FP, tmp, span);
        self.coder.emit(code, "rts", &[], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "brk", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "16-bit XGATE immediate")]
        let v = imm as u16;
        let d = self.coder.gpr(dst);
        self.coder.emit(
            code,
            "ldl",
            &[d.clone(), AsmCoder::imm(i128::from(v & 0xff))],
            span,
        );
        if (v >> 8) != 0 {
            self.coder
                .emit(code, "ldh", &[d, AsmCoder::imm(i128::from(v >> 8))], span);
        }
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let d = self.coder.gpr(dst);
        let s = self.coder.gpr(src);
        self.coder.emit(code, "mov", &[d, s], span);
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
            "ldl",
            &[d.clone(), AsmCoder::imm(0)],
            EmittedFixup {
                offset: 0,
                width: 2,
                target,
                kind: RelocKind::Other(7), // R_XGATE_LO16
                addend,
                pc_relative: Some(false),
            },
            span,
        );
        self.coder.emit_fixup(
            code,
            "ldh",
            &[d, AsmCoder::imm(0)],
            EmittedFixup {
                offset: 0,
                width: 2,
                target,
                kind: RelocKind::Other(8), // R_XGATE_HI16
                addend,
                pc_relative: Some(false),
            },
            span,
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
        let mnem = match size {
            MemSize::B1 => "ldb",
            MemSize::B2 | MemSize::B4 | MemSize::B8 => "ldw",
        };
        if offset == 0 {
            let d = self.coder.gpr(dst);
            let m = self.coder.mem_indexed(base, 0);
            self.coder.emit(code, mnem, &[d, m], span);
        } else {
            // Compute effective address in `dst` first, then load via `[dst, r0]`.
            self.emit_add_imm(code, dst, base, offset, span);
            let d = self.coder.gpr(dst);
            let m = self.coder.mem_indexed(dst, 0);
            self.coder.emit(code, mnem, &[d, m], span);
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
            MemSize::B1 => "stb",
            MemSize::B2 | MemSize::B4 | MemSize::B8 => "stw",
        };
        if offset == 0 {
            let s = self.coder.gpr(src);
            let m = self.coder.mem_indexed(base, 0);
            self.coder.emit(code, mnem, &[s, m], span);
        } else if src != XG_LR {
            // `XG_LR` (`r7`) is saved in the prologue and free throughout the function body;
            // staging `base + offset` in `XG_LR` preserves `base` (and `src` when `src == base`).
            self.emit_add_imm(code, XG_LR, base, offset, span);
            let s = self.coder.gpr(src);
            let m = self.coder.mem_indexed(XG_LR, 0);
            self.coder.emit(code, mnem, &[s, m], span);
        } else {
            // Prologue save of `XG_LR` (`r7`) relative to `XG_SP` (`r1`): `src != base`.
            self.emit_add_imm(code, base, base, offset, span);
            let s = self.coder.gpr(src);
            let m = self.coder.mem_indexed(base, 0);
            self.coder.emit(code, mnem, &[s, m], span);
            self.emit_add_imm(code, base, base, -offset, span);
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
        let d = self.coder.gpr(dst);
        let l = self.coder.gpr(lhs);
        let r = self.coder.gpr(rhs);
        match op {
            CoreAluOp::Add => {
                self.coder.emit(code, "add", &[d, l, r], span);
            }
            CoreAluOp::Sub => {
                self.coder.emit(code, "sub", &[d, l, r], span);
            }
            CoreAluOp::And => {
                self.coder.emit(code, "and", &[d, l, r], span);
            }
            CoreAluOp::Or => {
                self.coder.emit(code, "or", &[d, l, r], span);
            }
            CoreAluOp::Xor => {
                // XGATE has `xnor`: follow with `com dst, dst` to yield `lhs ^ rhs`.
                self.coder.emit(code, "xnor", &[d.clone(), l, r], span);
                self.coder.emit(code, "com", &[d.clone(), d], span);
            }
            CoreAluOp::Shl | CoreAluOp::LShr | CoreAluOp::AShr => {
                let mnem = match op {
                    CoreAluOp::Shl => "lsl",
                    CoreAluOp::LShr => "lsr",
                    _ => "asr",
                };
                let eff_r = if dst == rhs {
                    // Stage shift count in `XG_LR` (`r7`, saved in prologue and free in body)
                    // so copying `lhs -> dst` does not overwrite `rhs`.
                    self.emit_mov_reg(code, XG_LR, rhs, span);
                    self.coder.gpr(XG_LR)
                } else {
                    r
                };
                if dst != lhs {
                    self.emit_mov_reg(code, dst, lhs, span);
                }
                self.coder.emit(code, mnem, &[d, eff_r], span);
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
        let l = self.coder.gpr(lhs);
        let r = self.coder.gpr(rhs);
        self.coder.emit(code, "cmp", &[l, r], span);
        let d = self.coder.gpr(dst);
        self.coder
            .emit(code, "ldl", &[d.clone(), AsmCoder::imm(1)], span);
        let br = match pred {
            CmpKind::Eq => "beq",
            CmpKind::Slt => "blt",
            CmpKind::Ult => "bcs",
        };
        // Skip 2-byte `ldl dst, 0` (+1 word from PC+2).
        self.coder.emit(code, br, &[AsmCoder::imm(1)], span);
        self.coder.emit(code, "ldl", &[d, AsmCoder::imm(0)], span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        // XGATE `bra`/`bne` only reach ±512/±256 words; emit a full 16-bit indirect jump via
        // `XG_LR` (`r7`, saved in prologue and dead in function body) and an inline `.short` slot:
        //   +0: tfr r7, pc          ; r7 = PC + 4 (points to `ldw r7, (r7, r0)`)
        //   +2: addl r7, #4         ; r7 = PC + 8 (points to `.short target_addr`)
        //   +4: ldw r7, (r7, r0)    ; r7 = target_addr (`r0` is hardwired zero)
        //   +6: jal r7              ; PC = r7
        //   +8: .short target_addr
        let r7 = self.coder.gpr(XG_LR);
        let pc = self.coder.reg("pc");
        self.coder.emit(code, "tfr", &[r7.clone(), pc], span);
        self.coder
            .emit(code, "addl", &[r7.clone(), AsmCoder::imm(4)], span);
        let mem = self.coder.mem_indexed(XG_LR, XG_ZERO);
        self.coder.emit(code, "ldw", &[r7, mem], span);
        code.push(0x07f6_u16.to_be_bytes().to_vec(), span);
        let lit_off = code.byte_offset;
        let lit_idx = code.push_data(vec![0, 0], span);
        (lit_idx, lit_off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let c = self.coder.gpr(cond);
        let z = self.coder.gpr(XG_ZERO);
        self.coder.emit(code, "cmp", &[c, z], span);
        // `beq +5` skips 5 words (10 bytes): `tfr` + `addl` + `ldw` + `jal` + `.short`.
        self.coder.emit(code, "beq", &[AsmCoder::imm(5)], span);
        self.emit_jump(code, span)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        _inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let word = checked_abs_branch_addr("XGATE", target_offset, 1, 15)?;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "checked 16-bit 2-byte-aligned XGATE code address"
        )]
        let addr = (word << 1) as u16;
        bytes.copy_from_slice(&addr.to_be_bytes());
        Ok(())
    }

    fn abs_branch_reloc(&self) -> Option<(u64, u8, RelocKind)> {
        Some((0, 2, RelocKind::Other(1))) // R_XGATE_16
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        self.emit_sym_addr(code, XG_LR, LirSymbolRef::Func(fid), 0, span);
        // XGATE `jal r7` (`0x07f6`): exchanges `r7` (target) with `PC` (return addr lands in r7).
        code.push(0x07f6_u16.to_be_bytes().to_vec(), span);
    }

    fn emit_call_indirect(
        &mut self,
        code: &mut CodeEmitter,
        target_reg: u8,
        span: Span,
    ) -> Result<()> {
        // Stage target into `r7` (`XG_LR`) and execute `jal r7` so return PC lands in `r7` for `rts`.
        self.emit_mov_reg(code, XG_LR, target_reg, span);
        code.push(0x07f6_u16.to_be_bytes().to_vec(), span);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::LirTarget;

    #[test]
    fn patch_branch_rejects_overflow_and_odd_target() {
        let mut em = XgateEmitter {
            coder: AsmCoder::new(LirTarget::XgateElf, None),
        };
        let mut buf = [0x00, 0x00];
        assert!(em.patch_branch(&mut buf, 0, 0xfffe, false).is_ok());
        assert_eq!(buf, [0xff, 0xfe]);
        assert!(em.patch_branch(&mut buf, 0, 0x1_0000, false).is_err());
        assert!(em.patch_branch(&mut buf, 0, 0x101, false).is_err());
    }
}
