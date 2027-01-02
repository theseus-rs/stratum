//! Sanyo `XStormy16` (`xstormy16`) 16-bit little-endian RISC/CISC instruction emitter.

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
        Xstormy16Emitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct Xstormy16Emitter {
    coder: AsmCoder,
}

const XS_TMP: u8 = 0;
/// Downward-growing software data/frame stack pointer (`r1`), decoupled from XStormy16's
/// upward-growing hardware call/push stack (`r15`) so `GenericIsel` negative-FP frames and
/// caller outgoing stack arguments never collide with hardware `push`/`call`/`callf` slots.
const XS_SP: u8 = 1;
const XS_FP: u8 = 13;

impl Xstormy16Emitter {
    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        if dst != src {
            self.emit_mov_reg(code, dst, src, span);
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "16-bit XStormy16 immediate"
        )]
        let v = imm as i16;
        let d = self.coder.gpr(dst);
        self.coder
            .emit(code, "add", &[d, AsmCoder::imm(i128::from(v))], span);
    }
}

impl TargetEmitter for Xstormy16Emitter {
    fn word_bytes(&self) -> u32 {
        2
    }

    fn fp_header_bytes(&self) -> u32 {
        // Saved FP is pushed onto the separate upward-growing hardware stack (`r15`),
        // so the downward software frame starts immediately at `[FP - 2]` and caller
        // outgoing stack arguments live at `[FP + 0]` (`incoming_stack_arg_offset() == 0`).
        0
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(8);
        let fp = self.coder.gpr(XS_FP);
        self.coder.emit(code, "push", &[fp], span);
        self.emit_mov_reg(code, XS_FP, XS_SP, span);
        self.emit_add_imm(code, XS_SP, XS_SP, -alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_mov_reg(code, XS_SP, XS_FP, span);
        let fp = self.coder.gpr(XS_FP);
        self.coder.emit(code, "pop", &[fp], span);
        self.coder.emit(code, "ret", &[], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "halt", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "16-bit XStormy16 immediate"
        )]
        let v = imm as u16;
        let d = self.coder.gpr(dst);
        self.coder
            .emit(code, "mov", &[d, AsmCoder::imm(i128::from(v))], span);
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
        // Force 4-byte `mov rD, #imm16` (`0x3130 | d` + zeroed LE u16 at offset 2).
        let d = self.coder.gpr(dst);
        let mut bytes = self
            .coder
            .encode_into(code, "mov", &[d, AsmCoder::imm(0x1234)]);
        #[expect(
            clippy::indexing_slicing,
            reason = "4-byte XStormy16 mov has imm16 at bytes[2..4]"
        )]
        bytes[2..4].fill(0);
        code.push_data_with_fixup(
            bytes,
            span,
            EmittedFixup {
                offset: 2,
                width: 2,
                target,
                kind: RelocKind::Other(2), // R_XSTORMY16_16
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
        let mnem = match size {
            MemSize::B1 => "mov.b",
            MemSize::B2 | MemSize::B4 | MemSize::B8 => "mov.w",
        };
        let eff_base = if offset == 0 {
            base
        } else {
            self.emit_add_imm(code, XS_TMP, base, offset, span);
            XS_TMP
        };
        let d = self.coder.gpr(dst);
        let m = self.coder.mem_ind(eff_base);
        self.coder.emit(code, mnem, &[d.clone(), m], span);
        if size == MemSize::B1 {
            self.coder
                .emit(code, "and", &[d, AsmCoder::imm(0xff)], span);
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
            MemSize::B1 => "mov.b",
            MemSize::B2 | MemSize::B4 | MemSize::B8 => "mov.w",
        };
        let eff_base = if offset == 0 {
            base
        } else {
            self.emit_add_imm(code, XS_TMP, base, offset, span);
            XS_TMP
        };
        let m = self.coder.mem_ind(eff_base);
        let s = self.coder.gpr(src);
        self.coder.emit(code, mnem, &[m, s], span);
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
            self.emit_mov_reg(code, XS_TMP, rhs, span);
            XS_TMP
        } else {
            rhs
        };
        if dst != lhs {
            self.emit_mov_reg(code, dst, lhs, span);
        }
        let mnem = match op {
            CoreAluOp::Add => "add",
            CoreAluOp::Sub => "sub",
            CoreAluOp::And => "and",
            CoreAluOp::Or => "or",
            CoreAluOp::Xor => "xor",
            CoreAluOp::Shl => "shl",
            CoreAluOp::LShr => "shr",
            CoreAluOp::AShr => "asr",
        };
        let d = self.coder.gpr(dst);
        let r = self.coder.gpr(eff_rhs);
        self.coder.emit(code, mnem, &[d, r], span);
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
        // Compute `lhs - rhs` into `XS_TMP` (setting flags without clobbering lhs/rhs).
        self.emit_mov_reg(code, XS_TMP, lhs, span);
        let t = self.coder.gpr(XS_TMP);
        let r = self.coder.gpr(rhs);
        self.coder.emit(code, "sub", &[t, r], span);
        let d = self.coder.gpr(dst);
        self.coder
            .emit(code, "mov", &[d.clone(), AsmCoder::imm(1)], span);
        let mov_zero = self.coder.encode_into(code, "mov", &[d, AsmCoder::imm(0)]);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "XStormy16 `mov dst, 0` encodes to 2 bytes (r0..r7) or 4 bytes (r8..r15)"
        )]
        let skip = mov_zero.len() as u8;
        match pred {
            CmpKind::Eq => {
                // `bz +skip` skips `mov dst, 0` (2 bytes for r0..r7, 4 bytes for r8..r15).
                self.coder
                    .emit(code, "bz", &[AsmCoder::imm(i128::from(skip))], span);
            }
            CmpKind::Slt => {
                self.coder
                    .emit(code, "blt", &[AsmCoder::imm(i128::from(skip))], span);
            }
            CmpKind::Ult => {
                // XStormy16 `bc` (`0xd3, disp8`) branches on carry (borrow = unsigned `<`).
                code.push(vec![skip, 0xd3], span);
            }
        }
        code.push(mov_zero, span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        // 4-byte XStormy16 `br disp16` (`0x0200` + LE i16 disp).
        let off = code.byte_offset;
        code.push(vec![0x00, 0x02], span);
        let idx = code.push_data(vec![0x00, 0x00], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let c = self.coder.gpr(cond);
        self.coder.emit(code, "or", &[c.clone(), c], span);
        // `bz +4` skips the 4-byte `br disp16`.
        self.coder.emit(code, "bz", &[AsmCoder::imm(4)], span);
        self.emit_jump(code, span)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let hw = checked_branch_disp("XStormy16", inst_offset, target_offset, 4, 1, 15)?;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "checked signed 16-bit even XStormy16 branch displacement"
        )]
        let delta = (hw << 1) as i16;
        bytes.copy_from_slice(&delta.to_le_bytes());
        Ok(())
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        // XStormy16 `callf abs24` (`0x01xx` + LE lo16): `R_XSTORMY16_24` (8) is a 4-byte
        // relocation anchored at offset 0 of the 4-byte `callf` instruction so the linker
        // patches both the high address byte in byte 0 and the low 16 bits in bytes 2..4.
        code.push_data_with_fixup(
            vec![0x00, 0x01, 0x00, 0x00],
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(8), // R_XSTORMY16_24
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
        // XStormy16 `call r0, target_reg` (`0x0040 | target_reg`).
        let w = 0x0040_u16 | u16::from(target_reg & 0x0f);
        code.push(w.to_le_bytes().to_vec(), span);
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
        reason = "unit test indexes trailing branch and mov instructions after asserting length"
    )]
    fn emit_cmp_uses_bc_for_ult_and_matches_mov_zero_length_for_low_and_high_regs() {
        let mut emitter = Xstormy16Emitter {
            coder: AsmCoder::new(LirTarget::Xstormy16Elf, None),
        };
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        for (dst, expected_skip, expected_mov_len) in
            [(2_u8, 2_u8, 2_usize), (11_u8, 4_u8, 4_usize)]
        {
            for (pred, expected_branch_hi) in [
                (CmpKind::Eq, 0xdf_u8),
                (CmpKind::Slt, 0xd2_u8),
                (CmpKind::Ult, 0xd3_u8),
            ] {
                let mut code = CodeEmitter::new();
                emitter.emit_cmp(&mut code, pred, dst, 2, 3, sp);
                let n = code.insts.len();
                assert!(n >= 2);
                let branch = &code.insts[n - 2].bytes;
                let mov_zero = &code.insts[n - 1].bytes;
                assert_eq!(branch.as_slice(), &[expected_skip, expected_branch_hi]);
                assert_eq!(mov_zero.len(), expected_mov_len);
            }
        }
    }

    #[test]
    #[expect(
        clippy::indexing_slicing,
        reason = "unit test verifies fixed 3-instruction XStormy16 prologue and epilogue"
    )]
    fn emit_prologue_and_epilogue_decouple_software_sp_from_upward_hw_stack() {
        let mut emitter = Xstormy16Emitter {
            coder: AsmCoder::new(LirTarget::Xstormy16Elf, None),
        };
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        // Software SP is r1, distinct from upward-growing hardware SP r15.
        assert_eq!(LirTarget::Xstormy16Elf.stack_ptr_reg().index, XS_SP);
        assert_ne!(XS_SP, 15);
        assert_eq!(emitter.fp_header_bytes(), 0);
        assert_eq!(emitter.incoming_stack_arg_offset(), 0);

        let mut code = CodeEmitter::new();
        emitter.emit_prologue(&mut code, 16, sp);
        assert_eq!(code.insts.len(), 3);
        let fp_op = emitter.coder.gpr(XS_FP);
        let sp_op = emitter.coder.gpr(XS_SP);
        assert_eq!(
            code.insts[0].bytes,
            emitter.coder.encode("push", core::slice::from_ref(&fp_op))
        );
        assert_eq!(
            code.insts[1].bytes,
            emitter.coder.encode("mov", &[fp_op.clone(), sp_op.clone()])
        );
        assert_eq!(
            code.insts[2].bytes,
            emitter
                .coder
                .encode("add", &[sp_op.clone(), AsmCoder::imm(-16)])
        );

        let mut epi = CodeEmitter::new();
        emitter.emit_epilogue_ret(&mut epi, 16, sp);
        assert_eq!(epi.insts.len(), 3);
        assert_eq!(
            epi.insts[0].bytes,
            emitter.coder.encode("mov", &[sp_op, fp_op.clone()])
        );
        assert_eq!(
            epi.insts[1].bytes,
            emitter.coder.encode("pop", core::slice::from_ref(&fp_op))
        );
        assert_eq!(epi.insts[2].bytes, emitter.coder.encode("ret", &[]));
    }

    #[test]
    #[expect(
        clippy::indexing_slicing,
        clippy::too_many_lines,
        reason = "unit test builds and disassembles a 7-argument XStormy16 caller/callee pair"
    )]
    fn stack_arg_frame_reads_fp_zero_and_never_clobbers_hw_r15() {
        use crate::{
            AbiLocation, CallArg, CallRet, FuncRetSpec, LirCallee, LirInstKind, LirTerm, LirType,
            RegClass, RegRole, allocate_registers, finalize_frames,
        };
        use stratum_asm::{AsmModule, Operand, TargetBackend as _};
        use stratum_mir::Linkage;

        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let target = LirTarget::Xstormy16Elf;
        let mut module = LirModule::new(target);

        let leaf_name = module.intern("callee7").unwrap();
        let mut leaf = LirFunction::new(leaf_name, Linkage::External, sp);
        let arg_locs = target.assign_arg_locations(&[RegClass::Gpr; 7]);
        assert_eq!(arg_locs[6], AbiLocation::Stack(0));
        let mut c_params = Vec::new();
        for &loc in &arg_locs {
            let v = leaf.add_vreg(LirType::I16, RegRole::General).unwrap();
            leaf.params.push(CallArg { vreg: v, loc });
            c_params.push(v);
        }
        let ret_loc = target.assign_ret_location(RegClass::Gpr);
        leaf.returns.push(FuncRetSpec {
            ty: LirType::I16,
            loc: ret_loc,
        });
        let cbb = leaf.add_block(None, sp).unwrap();
        leaf.entry = Some(cbb);
        leaf.set_terminator(
            cbb,
            LirTerm::Return(vec![CallRet {
                vreg: c_params[6],
                loc: ret_loc,
            }]),
        );
        let leaf_id = module.add_func(leaf).unwrap();

        let outer_name = module.intern("caller7").unwrap();
        let mut outer = LirFunction::new(outer_name, Linkage::External, sp);
        let mut p_vregs = Vec::new();
        for &loc in &arg_locs {
            let v = outer.add_vreg(LirType::I16, RegRole::General).unwrap();
            outer.params.push(CallArg { vreg: v, loc });
            p_vregs.push(v);
        }
        outer.returns.push(FuncRetSpec {
            ty: LirType::I16,
            loc: ret_loc,
        });
        let bb = outer.add_block(None, sp).unwrap();
        outer.entry = Some(bb);
        let res = outer.add_vreg(LirType::I16, RegRole::General).unwrap();
        let call_args: Vec<CallArg> = p_vregs
            .iter()
            .zip(arg_locs.iter())
            .map(|(&vreg, &loc)| CallArg { vreg, loc })
            .collect();
        outer
            .append_inst(
                bb,
                LirInstKind::Call {
                    callee: LirCallee::Direct(leaf_id),
                    args: call_args,
                    rets: vec![CallRet {
                        vreg: res,
                        loc: ret_loc,
                    }],
                    clobbers: Vec::new(),
                },
                sp,
            )
            .unwrap();
        outer.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: res,
                loc: ret_loc,
            }]),
        );
        let outer_id = module.add_func(outer).unwrap();

        allocate_registers(&mut module).unwrap();
        finalize_frames(&mut module).unwrap();

        let backend = stratum_asm_targets::backend_for_family(stratum_asm::IsaFamily::Xstormy16);
        let mut saw_fp_zero_load = false;
        let mut saw_sw_sp_zero_store = false;
        for fid in [leaf_id, outer_id] {
            let emitted = emit_function(&module, module.func(fid)).unwrap();
            let mut asm = AsmModule::from_target_spec(target.oir_target());
            for inst in &emitted.insts {
                if inst.is_data {
                    continue;
                }
                let (decoded, len) = backend
                    .decode_instruction(&mut asm, &inst.bytes)
                    .unwrap()
                    .unwrap();
                assert_eq!(len, inst.bytes.len());
                let mnem = asm.resolve(decoded.mnemonic).unwrap();
                // Hardware r15 is managed implicitly by push/pop/callf/ret; no instruction
                // may explicitly name r15 as a register or memory operand.
                for op in &decoded.operands {
                    match op {
                        Operand::Register(r) => {
                            assert_ne!(r.index, Some(15), "{mnem} must not touch hardware r15");
                        }
                        Operand::Memory(m) => {
                            let base = m.base.as_ref().and_then(|r| r.index);
                            assert_ne!(base, Some(15), "{mnem} must not dereference hardware r15");
                        }
                        _ => {}
                    }
                }
                if mnem == "mov.w"
                    && matches!(
                        decoded.operands.as_slice(),
                        [Operand::Register(_), Operand::Memory(m)]
                            if m.base.as_ref().and_then(|r| r.index) == Some(u16::from(XS_FP))
                    )
                {
                    saw_fp_zero_load = true;
                }
                if mnem == "mov.w"
                    && matches!(
                        decoded.operands.as_slice(),
                        [Operand::Memory(m), Operand::Register(_)]
                            if m.base.as_ref().and_then(|r| r.index) == Some(u16::from(XS_SP))
                    )
                {
                    saw_sw_sp_zero_store = true;
                }
            }
        }
        assert!(
            saw_fp_zero_load,
            "callee must load incoming stack arg 0 from [r13 + 0]"
        );
        assert!(
            saw_sw_sp_zero_store,
            "caller must store outgoing stack arg 0 to [r1 + 0]"
        );
    }

    #[test]
    fn patch_branch_rejects_overflow_and_odd_target() {
        let mut em = Xstormy16Emitter {
            coder: AsmCoder::new(LirTarget::Xstormy16Elf, None),
        };
        let mut bytes = [0, 0];
        assert!(em.patch_branch(&mut bytes, 0, 4 + 0x8000, false).is_err());
        assert!(em.patch_branch(&mut bytes, 0, 7, false).is_err());
    }

    #[test]
    fn emit_call_direct_emits_single_4byte_callf_with_r_xstormy16_24() {
        let mut em = Xstormy16Emitter {
            coder: AsmCoder::new(LirTarget::Xstormy16Elf, None),
        };
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let fid = LirFuncId::from_raw(3);
        let mut code = CodeEmitter::new();
        em.emit_call_direct(&mut code, fid, sp);
        assert_eq!(code.insts.len(), 1);
        let item = code.insts.first().unwrap();
        assert!(item.is_data);
        assert_eq!(item.bytes, vec![0x00, 0x01, 0x00, 0x00]);
        assert_eq!(item.fixups.len(), 1);
        let fx = item.fixups.first().unwrap();
        assert_eq!(fx.offset, 0);
        assert_eq!(fx.width, 4);
        assert_eq!(fx.target, LirSymbolRef::Func(fid));
        assert_eq!(fx.kind, RelocKind::Other(8));
        assert_eq!(fx.addend, 0);
        assert_eq!(fx.pc_relative, Some(false));
    }
}
