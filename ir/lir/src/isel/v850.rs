//! NEC/Renesas `V850` (`v850`) 32-bit little-endian RISC instruction emitter.

use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::catalog::AsmCoder;
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_asm::Operand;
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(
        module,
        func,
        V850Emitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct V850Emitter {
    coder: AsmCoder,
}

const V850_ZERO: u8 = 0;
const V850_TMP: u8 = 1;
const V850_SP: u8 = 3;
const V850_FP: u8 = 29;
const V850_LP: u8 = 31;

impl V850Emitter {
    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        let s = self.coder.gpr(src);
        let d = self.coder.gpr(dst);
        if (-32768..=32767).contains(&imm) {
            self.coder
                .emit(code, "addi", &[AsmCoder::imm(i128::from(imm)), s, d], span);
        } else if dst == src {
            self.emit_mov_imm(code, V850_TMP, i64::from(imm).cast_unsigned(), span);
            let t = self.coder.gpr(V850_TMP);
            self.coder.emit(code, "add", &[t, d], span);
        } else {
            self.emit_mov_imm(code, dst, i64::from(imm).cast_unsigned(), span);
            self.coder.emit(code, "add", &[s, d], span);
        }
    }

    fn indirect_reg(&mut self, reg: u8) -> Operand {
        self.coder.mem_ind(reg)
    }
}

impl TargetEmitter for V850Emitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        8
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, V850_SP, V850_SP, -alloc, span);
        self.emit_store(code, V850_LP, V850_SP, alloc - 4, MemSize::B4, span);
        self.emit_store(code, V850_FP, V850_SP, alloc - 8, MemSize::B4, span);
        self.emit_add_imm(code, V850_FP, V850_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, V850_LP, V850_FP, -4, MemSize::B4, span);
        self.emit_load(code, V850_TMP, V850_FP, -8, MemSize::B4, span);
        self.emit_mov_reg(code, V850_SP, V850_FP, span);
        self.emit_mov_reg(code, V850_FP, V850_TMP, span);
        let target = self.indirect_reg(V850_LP);
        self.coder.emit(code, "jmp", &[target], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "halt", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit V850 immediate")]
        let v = imm as u32;
        let hi = (v >> 16) as u16;
        #[expect(clippy::cast_possible_truncation, reason = "low 16-bit V850 immediate")]
        let lo = v as u16;
        let z = self.coder.gpr(V850_ZERO);
        let d = self.coder.gpr(dst);
        self.coder.emit(
            code,
            "movhi",
            &[AsmCoder::imm(i128::from(hi)), z, d.clone()],
            span,
        );
        self.coder.emit(
            code,
            "ori",
            &[AsmCoder::imm(i128::from(lo)), d.clone(), d],
            span,
        );
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let s = self.coder.gpr(src);
        let d = self.coder.gpr(dst);
        self.coder.emit(code, "mov", &[s, d], span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        let z = self.coder.gpr(V850_ZERO);
        let d = self.coder.gpr(dst);
        self.coder.emit_fixup(
            code,
            "movhi",
            &[AsmCoder::imm(0), z, d.clone()],
            EmittedFixup {
                offset: 2,
                width: 2,
                target,
                kind: RelocKind::Other(4), // R_V850_HI16
                addend,
                pc_relative: Some(false),
            },
            span,
        );
        self.coder.emit_fixup(
            code,
            "ori",
            &[AsmCoder::imm(0), d.clone(), d],
            EmittedFixup {
                offset: 2,
                width: 2,
                target,
                kind: RelocKind::Other(5), // R_V850_LO16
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
        let aligned = match size {
            MemSize::B1 => true,
            MemSize::B2 | MemSize::B4 | MemSize::B8 => (offset & 1) == 0,
        };
        let (eff_base, eff_off) = if aligned && (-32768..=32767).contains(&offset) {
            (base, offset)
        } else {
            self.emit_add_imm(code, V850_TMP, base, offset, span);
            (V850_TMP, 0)
        };
        let mnem = match size {
            MemSize::B1 => "ld.b",
            MemSize::B2 => "ld.h",
            MemSize::B4 | MemSize::B8 => "ld.w",
        };
        let m = self.coder.mem(eff_base, i128::from(eff_off));
        let d = self.coder.gpr(dst);
        self.coder.emit(code, mnem, &[m, d.clone()], span);
        match size {
            MemSize::B1 => {
                self.coder
                    .emit(code, "andi", &[AsmCoder::imm(0xff), d.clone(), d], span);
            }
            MemSize::B2 => {
                self.coder
                    .emit(code, "andi", &[AsmCoder::imm(0xffff), d.clone(), d], span);
            }
            MemSize::B4 | MemSize::B8 => {}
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
        let aligned = match size {
            MemSize::B1 => true,
            MemSize::B2 | MemSize::B4 | MemSize::B8 => (offset & 1) == 0,
        };
        let (eff_base, eff_off) = if aligned && (-32768..=32767).contains(&offset) {
            (base, offset)
        } else {
            self.emit_add_imm(code, V850_TMP, base, offset, span);
            (V850_TMP, 0)
        };
        let mnem = match size {
            MemSize::B1 => "st.b",
            MemSize::B2 => "st.h",
            MemSize::B4 | MemSize::B8 => "st.w",
        };
        let s = self.coder.gpr(src);
        let m = self.coder.mem(eff_base, i128::from(eff_off));
        self.coder.emit(code, mnem, &[s, m], span);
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
                // Stage shift count in V850_TMP (r1) before writing dst, then 5-bit barrel shift
                // via canonical Format II immediate shifts (`shr 1, r1` sets CY to shifted-out bit).
                self.emit_mov_reg(code, V850_TMP, rhs, span);
                if dst != lhs {
                    self.emit_mov_reg(code, dst, lhs, span);
                }
                let shift_op = match op {
                    CoreAluOp::Shl => "shl",
                    CoreAluOp::LShr => "shr",
                    _ => "sar",
                };
                let t = self.coder.gpr(V850_TMP);
                let d = self.coder.gpr(dst);
                for amt in [1_i128, 2, 4, 8, 16] {
                    self.coder
                        .emit(code, "shr", &[AsmCoder::imm(1), t.clone()], span);
                    self.coder.emit(code, "bnl", &[AsmCoder::imm(4)], span);
                    self.coder
                        .emit(code, shift_op, &[AsmCoder::imm(amt), d.clone()], span);
                }
            }
            _ => {
                let mnem = match op {
                    CoreAluOp::Add | CoreAluOp::Shl | CoreAluOp::LShr | CoreAluOp::AShr => "add",
                    CoreAluOp::Sub => "sub",
                    CoreAluOp::And => "and",
                    CoreAluOp::Or => "or",
                    CoreAluOp::Xor => "xor",
                };
                let eff_rhs = if dst == rhs {
                    self.emit_mov_reg(code, V850_TMP, rhs, span);
                    V850_TMP
                } else {
                    rhs
                };
                if dst != lhs {
                    self.emit_mov_reg(code, dst, lhs, span);
                }
                let r = self.coder.gpr(eff_rhs);
                let d = self.coder.gpr(dst);
                self.coder.emit(code, mnem, &[r, d], span);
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
        // V850 `cmp reg1, reg2` computes `reg2 - reg1`.
        let r = self.coder.gpr(rhs);
        let l = self.coder.gpr(lhs);
        self.coder.emit(code, "cmp", &[r, l], span);
        let cc = match pred {
            CmpKind::Eq => "e",
            CmpKind::Slt => "lt",
            CmpKind::Ult => "l",
        };
        let cc_op = self.coder.cc(cc);
        let d = self.coder.gpr(dst);
        self.coder.emit(code, "setf", &[cc_op, d], span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "jr", &[AsmCoder::imm(0)], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let z = self.coder.gpr(V850_ZERO);
        let c = self.coder.gpr(cond);
        self.coder.emit(code, "cmp", &[z, c], span);
        // Skip the 4-byte `jr` (2 + 4 = 6 bytes) when cond == 0.
        self.coder.emit(code, "be", &[AsmCoder::imm(6)], span);
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "jr", &[AsmCoder::imm(0)], span);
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
        let lp = self.coder.gpr(V850_LP);
        self.coder.emit_fixup(
            code,
            "jarl",
            &[AsmCoder::imm(0), lp],
            EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(2), // R_V850_22_PCREL
                addend: 0,
                pc_relative: Some(true),
            },
            span,
        );
    }

    fn emit_call_indirect(
        &mut self,
        code: &mut CodeEmitter,
        target_reg: u8,
        span: Span,
    ) -> Result<()> {
        // `jarl +8, lp` sets lp = next instruction (+4), which executes `jr +6` to return
        // right past `jmp [target_reg]`.
        let lp = self.coder.gpr(V850_LP);
        self.coder.emit(code, "jarl", &[AsmCoder::imm(8), lp], span);
        self.coder.emit(code, "jr", &[AsmCoder::imm(6)], span);
        let target = self.indirect_reg(target_reg);
        self.coder.emit(code, "jmp", &[target], span);
        Ok(())
    }
}
