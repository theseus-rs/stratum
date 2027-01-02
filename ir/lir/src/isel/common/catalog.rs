//! Shared architectural instruction-encoding infrastructure for catalog ISA modules.
//!
//! Provides [`AsmCoder`], a reusable per-function encoder/branch-patcher backed directly by
//! `stratum_asm_targets::backend_for_family`, plus declarative structured emitters so every
//! catalog ISA emits genuine architectural machine code verified against its `be/asm/<isa>`
//! decoder.

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::{Error, Result};
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::model::{LirFuncId, LirFunction, LirModule};
use crate::target::{LirTarget, PhysReg};
use stratum_asm::{
    AsmModule, Expr, Instruction, MemoryOperand, Operand, Register, TargetBackend as _,
};
use stratum_asm_targets::{AnyTargetBackend, backend_for_family};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;
use stratum_utils::HashMap;

/// Reusable per-function assembler encoder and branch patcher backed by `be/asm/<family>`.
pub(in crate::isel) struct AsmCoder {
    pub(in crate::isel) target: LirTarget,
    backend: AnyTargetBackend,
    asm: AsmModule,
    reg_prefix: Option<&'static str>,
    encode_cache: HashMap<String, Vec<u8>>,
}

impl AsmCoder {
    pub(in crate::isel) fn new(target: LirTarget, reg_prefix: Option<&'static str>) -> Self {
        let backend = backend_for_family(target.isa_family());
        let mut asm = AsmModule::from_target_spec(target.oir_target());
        match target.isa_family() {
            stratum_asm::IsaFamily::Kvx => {
                let mode = asm.intern("kv3-v1").unwrap_or_default();
                asm.target_mut().mode = Some(mode);
            }
            stratum_asm::IsaFamily::Microblaze => {
                for feat in [
                    "branch",
                    "return",
                    "break",
                    "barrel-shift",
                    "hw-mul",
                    "divider",
                    "exception",
                ] {
                    let sym = asm.intern(feat).unwrap_or_default();
                    asm.target_mut().features.push(sym);
                }
            }
            _ => {}
        }
        Self {
            target,
            backend,
            asm,
            reg_prefix,
            encode_cache: HashMap::default(),
        }
    }

    pub(in crate::isel) fn named_reg(&mut self, name: &str) -> Register {
        let sym = self.asm.intern(name).unwrap_or_default();
        Register {
            name: sym,
            class: None,
            index: None,
        }
    }

    pub(in crate::isel) fn reg(&mut self, name: &str) -> Operand {
        Operand::Register(self.named_reg(name))
    }

    pub(in crate::isel) fn cc(&mut self, name: &str) -> Operand {
        let sym = self.asm.intern(name).unwrap_or_default();
        Operand::ConditionCode(sym)
    }

    pub(in crate::isel) fn reg_classed_reg(
        &mut self,
        name: &str,
        class: &str,
        index: u16,
    ) -> Register {
        let name_sym = self.asm.intern(name).unwrap_or_default();
        let class_sym = self.asm.intern(class).unwrap_or_default();
        Register {
            name: name_sym,
            class: Some(class_sym),
            index: Some(index),
        }
    }

    pub(in crate::isel) fn reg_classed(&mut self, name: &str, class: &str, index: u16) -> Operand {
        Operand::Register(self.reg_classed_reg(name, class, index))
    }

    pub(in crate::isel) fn gpr_reg(&mut self, idx: u8) -> Register {
        let sym = if let Some(prefix) = self.reg_prefix {
            let s = format!("{prefix}{idx}");
            self.asm.intern(&s).unwrap_or_default()
        } else {
            let name = self.target.reg_name(PhysReg::gpr(idx)).unwrap_or("r0");
            self.asm.intern(name).unwrap_or_default()
        };
        Register {
            name: sym,
            class: None,
            index: Some(u16::from(idx)),
        }
    }

    pub(in crate::isel) fn gpr(&mut self, idx: u8) -> Operand {
        Operand::Register(self.gpr_reg(idx))
    }

    pub(in crate::isel) const fn imm(v: i128) -> Operand {
        Operand::Immediate(Expr::Integer(v))
    }

    pub(in crate::isel) const fn expr(v: i128) -> Operand {
        Operand::Expression(Expr::Integer(v))
    }

    pub(in crate::isel) fn mem(&mut self, base: u8, disp: i128) -> Operand {
        let reg = self.gpr_reg(base);
        let mut m = MemoryOperand::new();
        m.base = Some(reg);
        m.displacement = Some(Expr::Integer(disp));
        Operand::Memory(m)
    }

    pub(in crate::isel) fn mem_ind(&mut self, base: u8) -> Operand {
        let reg = self.gpr_reg(base);
        let mut m = MemoryOperand::new();
        m.base = Some(reg);
        Operand::Memory(m)
    }

    pub(in crate::isel) fn mem_indexed(&mut self, base: u8, index: u8) -> Operand {
        let breg = self.gpr_reg(base);
        let ireg = self.gpr_reg(index);
        let mut m = MemoryOperand::new();
        m.base = Some(breg);
        m.index = Some(ireg);
        Operand::Memory(m)
    }

    pub(in crate::isel) fn try_encode(&mut self, mnem: &str, ops: &[Operand]) -> Result<Vec<u8>> {
        let key = format!("{mnem}:{ops:?}");
        if let Some(cached) = self.encode_cache.get(&key) {
            return Ok(cached.clone());
        }
        let sym = self.asm.intern(mnem).unwrap_or_default();
        let mut insn = Instruction::new(0, sym);
        insn.operands = ops.to_vec();
        let bytes = self
            .backend
            .encode_instruction(&self.asm, &insn)
            .map_err(|err| {
                Error::Codegen(format!(
                    "{} failed to encode `{mnem}`: {err}",
                    self.target.name()
                ))
            })?;
        self.encode_cache.insert(key, bytes.clone());
        Ok(bytes)
    }

    pub(in crate::isel) fn encode_into(
        &mut self,
        code: &mut CodeEmitter,
        mnem: &str,
        ops: &[Operand],
    ) -> Vec<u8> {
        match self.try_encode(mnem, ops) {
            Ok(bytes) => bytes,
            Err(err) => {
                code.record_error(err);
                Vec::new()
            }
        }
    }

    #[cfg(test)]
    pub(in crate::isel) fn encode(&mut self, mnem: &str, ops: &[Operand]) -> Vec<u8> {
        self.try_encode(mnem, ops).unwrap_or_default()
    }

    pub(in crate::isel) fn emit(
        &mut self,
        code: &mut CodeEmitter,
        mnem: &str,
        ops: &[Operand],
        span: Span,
    ) -> usize {
        let bytes = self.encode_into(code, mnem, ops);
        code.push(bytes, span)
    }

    pub(in crate::isel) fn emit_fixup(
        &mut self,
        code: &mut CodeEmitter,
        mnem: &str,
        ops: &[Operand],
        fixup: EmittedFixup,
        span: Span,
    ) -> usize {
        let bytes = self.encode_into(code, mnem, ops);
        code.push_with_fixup(bytes, span, fixup)
    }

    /// Decodes a placeholder branch instruction, updates its displacement operand to `disp`,
    /// re-encodes it through the target's architectural assembler, and patches `bytes` in place.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Codegen`] if decoding fails, the instruction has no displacement operand,
    /// re-encoding fails (e.g. displacement out of range), or re-encoding changes instruction width.
    pub(in crate::isel) fn patch_branch_disp(
        &mut self,
        bytes: &mut [u8],
        disp: i128,
    ) -> Result<()> {
        let Ok(Some((mut insn, _))) = self.backend.decode_instruction(&mut self.asm, bytes) else {
            return Err(Error::Codegen(format!(
                "{} failed to decode placeholder branch instruction",
                self.target.name()
            )));
        };
        let Some(op) = insn.operands.last_mut() else {
            return Err(Error::Codegen(format!(
                "{} placeholder branch instruction has no displacement operand",
                self.target.name()
            )));
        };
        *op = match op {
            Operand::Immediate(_) => Operand::Immediate(Expr::Integer(disp)),
            _ => Operand::Expression(Expr::Integer(disp)),
        };
        insn.encoding = None;
        let reencoded = self
            .backend
            .encode_instruction(&self.asm, &insn)
            .map_err(|err| {
                Error::Codegen(format!(
                    "{} failed to patch branch displacement {disp}: {err}",
                    self.target.name()
                ))
            })?;
        if reencoded.len() != bytes.len() {
            return Err(Error::Codegen(format!(
                "{} branch re-encoding changed instruction length ({} -> {}) for displacement {disp}",
                self.target.name(),
                bytes.len(),
                reencoded.len()
            )));
        }
        bytes.copy_from_slice(&reencoded);
        Ok(())
    }

    pub(in crate::isel) fn patch_branch_rel(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        pc_bias: i64,
        shift: u32,
    ) -> Result<()> {
        let delta = i128::from(target_offset) - (i128::from(inst_offset) + i128::from(pc_bias));
        let align_mask = (1_i128 << shift) - 1;
        if (delta & align_mask) != 0 {
            return Err(Error::Codegen(format!(
                "{} branch displacement {delta} is not {}-byte aligned",
                self.target.name(),
                1_u64 << shift
            )));
        }
        self.patch_branch_disp(bytes, delta >> shift)
    }

    /// Patches the instruction at `inst_idx` with `disp`, recording any error onto `code`.
    #[expect(clippy::indexing_slicing, reason = "inst_idx came from code.push")]
    pub(in crate::isel) fn patch_inst_disp(
        &mut self,
        code: &mut CodeEmitter,
        inst_idx: usize,
        disp: i128,
    ) {
        if let Err(err) = self.patch_branch_disp(&mut code.insts[inst_idx].bytes, disp) {
            code.record_error(err);
        }
    }

    /// Patches the instruction at `inst_idx` with a relative displacement, recording any error
    /// onto `code`.
    #[expect(clippy::indexing_slicing, reason = "inst_idx came from code.push")]
    pub(in crate::isel) fn patch_inst_rel(
        &mut self,
        code: &mut CodeEmitter,
        inst_idx: usize,
        inst_offset: u64,
        target_offset: u64,
        pc_bias: i64,
        shift: u32,
    ) {
        if let Err(err) = self.patch_branch_rel(
            &mut code.insts[inst_idx].bytes,
            inst_offset,
            target_offset,
            pc_bias,
            shift,
        ) {
            code.record_error(err);
        }
    }
}

/// Memory operand layout expected by a target's `be/asm/<family>` backend.
#[expect(
    clippy::enum_variant_names,
    reason = "each variant describes the register-vs-memory operand order"
)]
#[derive(Debug, Clone, Copy)]
pub(in crate::isel) enum MemSyntax {
    /// Load: `[dst, mem(base, disp)]`; Store: `[src, mem(base, disp)]`.
    RegMem,
    /// Load: `[dst, mem(base, disp)]`; Store: `[mem(base, disp), src]`.
    RegMemStoreMemReg,
    /// Load: `[dst, base, imm(disp)]`; Store: `[src, base, imm(disp)]`.
    RegBaseImm,
}

/// Full-width immediate materialization strategy for a 3-operand RISC architecture.
#[derive(Debug, Clone, Copy)]
pub(in crate::isel) enum RiscImmMode {
    /// `hi_op dst, (v >> hi_shift)` followed by `lo_op dst, dst, (v & lo_mask)`.
    HiLo {
        hi: &'static str,
        lo: &'static str,
        hi_shift: u32,
        lo_mask: u64,
    },
}

/// Comparison lowering strategy for a 3-operand RISC architecture.
#[derive(Debug, Clone, Copy)]
pub(in crate::isel) enum RiscCmpMode {
    /// Direct 3-register set-on-condition instructions (`cmpeq`/`cmplt`/`cmpltu`).
    Direct3 {
        eq: &'static str,
        slt: &'static str,
        ult: &'static str,
    },
    /// `xor tmp, lhs, rhs; slti dst, tmp, 1` for Eq, and direct `slt`/`sltu` for Slt/Ult.
    XorSlt {
        slti_one: &'static str,
        slt: &'static str,
        sltu: &'static str,
    },
    /// Flag-setting compare (`l.sfeq`/`l.sflts`/`l.sfltu`) + branch-if-flag (`l.bf`).
    FlagBranch {
        eq: &'static str,
        slt: &'static str,
        ult: &'static str,
        bf: &'static str,
    },
    /// Two-register conditional branch (`breq`/`brlt`) skipping `mov 0`.
    Branch2 {
        beq: &'static str,
        blt: &'static str,
    },
}

/// Conditional branch-if-non-zero strategy.
#[derive(Debug, Clone, Copy)]
pub(in crate::isel) enum RiscBranchNzMode {
    /// `op cond, r_zero, disp` (e.g. `bne cond, r0, disp`).
    RegZero { op: &'static str, zero: u8 },
    /// `op cond, disp` (e.g. `bnez cond, disp`).
    OneReg { op: &'static str },
    /// `cmp_op cond, 0` followed by `br_op disp`.
    CmpThenBr {
        cmp_op: &'static str,
        br_op: &'static str,
    },
}

/// Function return encoding.
#[derive(Debug, Clone, Copy)]
pub(in crate::isel) enum RiscRetMode {
    /// Zero-operand mnemonic (`ret`, `rts`).
    Fixed(&'static str),
    /// Jump to link register (`l.jr r9`, `jr r31`, `br r3`, `jmp r14`).
    JumpReg { op: &'static str },
    /// Jump-and-link to link register discarding return address in `zero_reg` (`jal r0, r14`).
    JalZero { op: &'static str },
    /// Raw 32-bit hardware return word encoded via `insn32` in the target's native byte order
    /// when `be/asm` omits the return form (e.g. NDS32 `jr $lp`).
    RawWord(u32),
}

/// Indirect call encoding.
#[derive(Debug, Clone, Copy)]
pub(in crate::isel) enum RiscCallIndMode {
    /// Single target-register operand (`callr target`, `l.jalr target`, `brl target`, `jalr target`).
    OneReg(&'static str),
    /// Link register + target register (`jalr ra, target`, `jal ra, target`, `brald ra, target`).
    LinkAndReg(&'static str),
    /// Raw 32-bit hardware indirect-call word encoded via `insn32` in the target's byte order.
    RawWord(fn(u8) -> u32),
}

/// Complete architectural instruction specification for a 3-operand Load/Store RISC ISA.
#[expect(
    clippy::struct_excessive_bools,
    reason = "declarative per-ISA architectural capability flags"
)]
#[derive(Debug, Clone, Copy)]
pub(in crate::isel) struct RiscSpec {
    pub(in crate::isel) reg_prefix: Option<&'static str>,
    pub(in crate::isel) ra_reg: u8,
    pub(in crate::isel) tmp_reg: u8,
    pub(in crate::isel) zero_reg: Option<u8>,
    pub(in crate::isel) mem_syntax: MemSyntax,
    pub(in crate::isel) mem_disp_min: i32,
    pub(in crate::isel) mem_disp_max: i32,
    pub(in crate::isel) mem_disp_scaled: bool,
    pub(in crate::isel) subword_be_rmw: bool,
    pub(in crate::isel) nop: &'static str,
    pub(in crate::isel) trap: &'static str,
    pub(in crate::isel) trap_imm: Option<i128>,
    pub(in crate::isel) add: &'static str,
    pub(in crate::isel) sub: &'static str,
    pub(in crate::isel) and: &'static str,
    pub(in crate::isel) or: &'static str,
    pub(in crate::isel) xor: &'static str,
    pub(in crate::isel) shl: &'static str,
    pub(in crate::isel) lshr: &'static str,
    pub(in crate::isel) ashr: &'static str,
    pub(in crate::isel) addi: &'static str,
    pub(in crate::isel) addi_min: i32,
    pub(in crate::isel) addi_max: i32,
    pub(in crate::isel) mov_reg: Option<&'static str>,
    pub(in crate::isel) ld_b1: &'static str,
    pub(in crate::isel) ld_b2: &'static str,
    pub(in crate::isel) ld_b4: &'static str,
    pub(in crate::isel) st_b1: &'static str,
    pub(in crate::isel) st_b2: &'static str,
    pub(in crate::isel) st_b4: &'static str,
    pub(in crate::isel) imm_mode: RiscImmMode,
    pub(in crate::isel) cmp_mode: RiscCmpMode,
    pub(in crate::isel) jmp_op: &'static str,
    pub(in crate::isel) jmp_zero_eq: bool,
    pub(in crate::isel) br_nz_mode: RiscBranchNzMode,
    pub(in crate::isel) br_delay_nop: bool,
    pub(in crate::isel) br_pc_bias: i64,
    pub(in crate::isel) br_shift: u32,
    pub(in crate::isel) call_dir_op: Option<&'static str>,
    pub(in crate::isel) call_dir_reloc: RelocKind,
    pub(in crate::isel) call_dir_pcrel: bool,
    pub(in crate::isel) call_ind_mode: RiscCallIndMode,
    pub(in crate::isel) ret_mode: RiscRetMode,
    pub(in crate::isel) sym_hi_reloc: RelocKind,
    pub(in crate::isel) sym_lo_reloc: RelocKind,
}

/// Emits one framed function for a 3-operand RISC architecture via [`AsmCoder`].
pub(in crate::isel) fn emit_risc_isa(
    module: &LirModule,
    func: &LirFunction,
    spec: &'static RiscSpec,
) -> Result<EmittedFunc> {
    let target = module.target();
    let coder = AsmCoder::new(target, spec.reg_prefix);
    emit_generic_function(module, func, RiscIsaEmitter { spec, coder })
}

struct RiscIsaEmitter {
    spec: &'static RiscSpec,
    coder: AsmCoder,
}

impl RiscIsaEmitter {
    fn emit_delay_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        if self.spec.br_delay_nop {
            self.coder.emit(code, self.spec.nop, &[], span);
        }
    }

    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        if imm >= self.spec.addi_min && imm <= self.spec.addi_max {
            let d = self.coder.gpr(dst);
            let s = self.coder.gpr(src);
            self.coder.emit(
                code,
                self.spec.addi,
                &[d, s, AsmCoder::imm(i128::from(imm))],
                span,
            );
        } else {
            let tmp = self.spec.tmp_reg;
            self.emit_mov_imm(code, tmp, i64::from(imm).cast_unsigned(), span);
            let d = self.coder.gpr(dst);
            let s = self.coder.gpr(src);
            let t = self.coder.gpr(tmp);
            self.coder.emit(code, self.spec.add, &[d, s, t], span);
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "shared load/store helper parameterizes direction, register, base, offset, size, and mnemonic"
    )]
    fn emit_mem_op(
        &mut self,
        code: &mut CodeEmitter,
        is_store: bool,
        reg: u8,
        base: u8,
        offset: i32,
        size: MemSize,
        mnem: &'static str,
        span: Span,
    ) {
        let scale = if self.spec.mem_disp_scaled {
            match size {
                MemSize::B1 => 1,
                MemSize::B2 => 2,
                MemSize::B4 | MemSize::B8 => 4,
            }
        } else {
            1
        };
        let (eff_base, eff_off) = if offset >= self.spec.mem_disp_min
            && offset <= self.spec.mem_disp_max
            && offset % scale == 0
        {
            (base, offset)
        } else {
            let tmp = self.spec.tmp_reg;
            self.emit_mov_imm(code, tmp, i64::from(offset).cast_unsigned(), span);
            let t = self.coder.gpr(tmp);
            let b = self.coder.gpr(base);
            self.coder
                .emit(code, self.spec.add, &[t.clone(), b, t], span);
            (tmp, 0)
        };
        let r_op = self.coder.gpr(reg);
        match self.spec.mem_syntax {
            MemSyntax::RegMem => {
                let m = self.coder.mem(eff_base, i128::from(eff_off));
                self.coder.emit(code, mnem, &[r_op, m], span);
            }
            MemSyntax::RegMemStoreMemReg => {
                let m = self.coder.mem(eff_base, i128::from(eff_off));
                if is_store {
                    self.coder.emit(code, mnem, &[m, r_op], span);
                } else {
                    self.coder.emit(code, mnem, &[r_op, m], span);
                }
            }
            MemSyntax::RegBaseImm => {
                let b = self.coder.gpr(eff_base);
                self.coder.emit(
                    code,
                    mnem,
                    &[r_op, b, AsmCoder::imm(i128::from(eff_off))],
                    span,
                );
            }
        }
    }

    /// Emits an aligned 32-bit big-endian word load + lane extraction for architectures without
    /// native byte/halfword memory instructions (e.g. `MorphoSys` MT).
    fn emit_be_subword_load(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        base: u8,
        offset: i32,
        size: MemSize,
        span: Span,
    ) {
        let tmp = self.spec.tmp_reg;
        self.emit_add_imm(code, tmp, base, offset, span);
        let d_op = self.coder.gpr(dst);
        let tmp_op = self.coder.gpr(tmp);
        let (lane_mask, rshift) = if size == MemSize::B1 {
            (3_i128, 24_i128)
        } else {
            (2, 16)
        };
        self.coder.emit(
            code,
            "andi",
            &[d_op.clone(), tmp_op.clone(), AsmCoder::imm(3)],
            span,
        );
        self.coder.emit(
            code,
            self.spec.sub,
            &[tmp_op.clone(), tmp_op.clone(), d_op.clone()],
            span,
        );
        self.coder.emit(
            code,
            "andi",
            &[d_op.clone(), d_op.clone(), AsmCoder::imm(lane_mask)],
            span,
        );
        self.coder.emit(
            code,
            "lsli",
            &[d_op.clone(), d_op.clone(), AsmCoder::imm(3)],
            span,
        );
        self.coder.emit(
            code,
            self.spec.ld_b4,
            &[tmp_op.clone(), tmp_op.clone(), AsmCoder::imm(0)],
            span,
        );
        self.coder.emit(
            code,
            self.spec.shl,
            &[d_op.clone(), tmp_op, d_op.clone()],
            span,
        );
        self.coder.emit(
            code,
            "lsri",
            &[d_op.clone(), d_op, AsmCoder::imm(rshift)],
            span,
        );
    }

    /// Emits an aligned 32-bit big-endian read-modify-write store for architectures without
    /// native byte/halfword store instructions (e.g. `MorphoSys` MT).
    #[expect(
        clippy::too_many_lines,
        reason = "emits full big-endian aligned word RMW store saving/restoring temporaries"
    )]
    fn emit_be_subword_store(
        &mut self,
        code: &mut CodeEmitter,
        src: u8,
        base: u8,
        offset: i32,
        size: MemSize,
        span: Span,
    ) {
        let tmp = self.spec.tmp_reg;
        let sp = self.coder.target.stack_ptr_reg().index;
        let zero = self.spec.zero_reg.unwrap_or(0);
        // Compute effective byte address before adjusting `sp` so `base == sp` works cleanly.
        self.emit_add_imm(code, tmp, base, offset, span);
        self.emit_add_imm(code, sp, sp, -16, span);
        let sp_op = self.coder.gpr(sp);
        let tmp_op = self.coder.gpr(tmp);
        let z_op = self.coder.gpr(zero);
        let src_op = self.coder.gpr(src);
        let r1 = self.coder.gpr(1);
        let r2 = self.coder.gpr(2);
        let r3 = self.coder.gpr(3);
        // Capture `src` first (may alias r1..r3), then save r1..r3.
        self.coder.emit(
            code,
            self.spec.st_b4,
            &[src_op, sp_op.clone(), AsmCoder::imm(12)],
            span,
        );
        self.coder.emit(
            code,
            self.spec.st_b4,
            &[r1.clone(), sp_op.clone(), AsmCoder::imm(0)],
            span,
        );
        self.coder.emit(
            code,
            self.spec.st_b4,
            &[r2.clone(), sp_op.clone(), AsmCoder::imm(4)],
            span,
        );
        self.coder.emit(
            code,
            self.spec.st_b4,
            &[r3.clone(), sp_op.clone(), AsmCoder::imm(8)],
            span,
        );
        self.coder.emit(
            code,
            self.spec.ld_b4,
            &[r1.clone(), sp_op.clone(), AsmCoder::imm(12)],
            span,
        );

        let (lane_mask, base_shift, val_mask) = if size == MemSize::B1 {
            (3_i128, 24_i128, 0xff_i128)
        } else {
            (2, 16, 0xffff)
        };
        // r2 = addr & 3; tmp = addr & !3 (4-byte aligned word address).
        self.coder.emit(
            code,
            "andi",
            &[r2.clone(), tmp_op.clone(), AsmCoder::imm(3)],
            span,
        );
        self.coder.emit(
            code,
            self.spec.sub,
            &[tmp_op.clone(), tmp_op.clone(), r2.clone()],
            span,
        );
        // r2 = base_shift - ((addr & lane_mask) * 8) (big-endian lane bit offset).
        self.coder.emit(
            code,
            "andi",
            &[r2.clone(), r2.clone(), AsmCoder::imm(lane_mask)],
            span,
        );
        self.coder.emit(
            code,
            "lsli",
            &[r2.clone(), r2.clone(), AsmCoder::imm(3)],
            span,
        );
        self.coder.emit(
            code,
            "ori",
            &[r3.clone(), z_op.clone(), AsmCoder::imm(base_shift)],
            span,
        );
        self.coder.emit(
            code,
            self.spec.sub,
            &[r2.clone(), r3.clone(), r2.clone()],
            span,
        );
        // r1 = (src & val_mask) << r2; r3 = ~(val_mask << r2).
        self.coder.emit(
            code,
            "andi",
            &[r1.clone(), r1.clone(), AsmCoder::imm(val_mask)],
            span,
        );
        self.coder.emit(
            code,
            self.spec.shl,
            &[r1.clone(), r1.clone(), r2.clone()],
            span,
        );
        self.coder.emit(
            code,
            "ori",
            &[r3.clone(), z_op.clone(), AsmCoder::imm(val_mask)],
            span,
        );
        self.coder.emit(
            code,
            self.spec.shl,
            &[r3.clone(), r3.clone(), r2.clone()],
            span,
        );
        self.coder
            .emit(code, "nor", &[r3.clone(), r3.clone(), z_op], span);
        // Read-modify-write aligned 32-bit word at [tmp + 0].
        self.coder.emit(
            code,
            self.spec.ld_b4,
            &[r2.clone(), tmp_op.clone(), AsmCoder::imm(0)],
            span,
        );
        self.coder.emit(
            code,
            self.spec.and,
            &[r2.clone(), r2.clone(), r3.clone()],
            span,
        );
        self.coder.emit(
            code,
            self.spec.or,
            &[r2.clone(), r2.clone(), r1.clone()],
            span,
        );
        self.coder.emit(
            code,
            self.spec.st_b4,
            &[r2.clone(), tmp_op, AsmCoder::imm(0)],
            span,
        );
        // Restore r1..r3 and sp.
        self.coder.emit(
            code,
            self.spec.ld_b4,
            &[r1, sp_op.clone(), AsmCoder::imm(0)],
            span,
        );
        self.coder.emit(
            code,
            self.spec.ld_b4,
            &[r2, sp_op.clone(), AsmCoder::imm(4)],
            span,
        );
        self.coder
            .emit(code, self.spec.ld_b4, &[r3, sp_op, AsmCoder::imm(8)], span);
        self.emit_add_imm(code, sp, sp, 16, span);
    }
}

impl TargetEmitter for RiscIsaEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        8
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let sp = self.coder.target.stack_ptr_reg().index;
        let fp = self.coder.target.frame_ptr_reg().index;
        let ra = self.spec.ra_reg;
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, sp, sp, -alloc, span);
        self.emit_store(code, ra, sp, alloc - 4, MemSize::B4, span);
        self.emit_store(code, fp, sp, alloc - 8, MemSize::B4, span);
        self.emit_add_imm(code, fp, sp, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        let sp = self.coder.target.stack_ptr_reg().index;
        let fp = self.coder.target.frame_ptr_reg().index;
        let ra = self.spec.ra_reg;
        let tmp = self.spec.tmp_reg;
        self.emit_load(code, ra, fp, -4, MemSize::B4, span);
        self.emit_load(code, tmp, fp, -8, MemSize::B4, span);
        self.emit_mov_reg(code, sp, fp, span);
        self.emit_mov_reg(code, fp, tmp, span);
        match self.spec.ret_mode {
            RiscRetMode::Fixed(op) => {
                self.coder.emit(code, op, &[], span);
            }
            RiscRetMode::JumpReg { op } => {
                let r = self.coder.gpr(ra);
                self.coder.emit(code, op, &[r], span);
                self.emit_delay_nop(code, span);
            }
            RiscRetMode::JalZero { op } => {
                let z = self.coder.gpr(self.spec.zero_reg.unwrap_or(0));
                let r = self.coder.gpr(ra);
                self.coder.emit(code, op, &[z, r], span);
                self.emit_delay_nop(code, span);
            }
            RiscRetMode::RawWord(word) => {
                self.coder
                    .emit(code, "insn32", &[AsmCoder::imm(i128::from(word))], span);
            }
        }
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, self.spec.nop, &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        if let Some(imm) = self.spec.trap_imm {
            self.coder
                .emit(code, self.spec.trap, &[AsmCoder::imm(imm)], span);
        } else {
            self.coder.emit(code, self.spec.trap, &[], span);
        }
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit RISC immediate")]
        let v = imm as u32;
        let d = self.coder.gpr(dst);
        match self.spec.imm_mode {
            RiscImmMode::HiLo {
                hi,
                lo,
                hi_shift,
                lo_mask,
            } => {
                let hi_v = i128::from(v >> hi_shift);
                let lo_v = i128::from(u64::from(v) & lo_mask);
                self.coder
                    .emit(code, hi, &[d.clone(), AsmCoder::imm(hi_v)], span);
                self.coder
                    .emit(code, lo, &[d.clone(), d, AsmCoder::imm(lo_v)], span);
            }
        }
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let d = self.coder.gpr(dst);
        let s = self.coder.gpr(src);
        if let Some(op) = self.spec.mov_reg {
            self.coder.emit(code, op, &[d, s], span);
        } else if let Some(zero) = self.spec.zero_reg {
            let z = self.coder.gpr(zero);
            self.coder.emit(code, self.spec.or, &[d, s, z], span);
        } else {
            self.coder
                .emit(code, self.spec.addi, &[d, s, AsmCoder::imm(0)], span);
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
        let hi_fx = EmittedFixup {
            offset: 0,
            width: 4,
            target,
            kind: self.spec.sym_hi_reloc,
            addend,
            pc_relative: Some(false),
        };
        let lo_fx = EmittedFixup {
            offset: 0,
            width: 4,
            target,
            kind: self.spec.sym_lo_reloc,
            addend,
            pc_relative: Some(false),
        };
        match self.spec.imm_mode {
            RiscImmMode::HiLo { hi, lo, .. } => {
                self.coder
                    .emit_fixup(code, hi, &[d.clone(), AsmCoder::imm(0)], hi_fx, span);
                self.coder
                    .emit_fixup(code, lo, &[d.clone(), d, AsmCoder::imm(0)], lo_fx, span);
            }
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
        if self.spec.subword_be_rmw && matches!(size, MemSize::B1 | MemSize::B2) {
            self.emit_be_subword_load(code, dst, base, offset, size, span);
            return;
        }
        let mnem = match size {
            MemSize::B1 => self.spec.ld_b1,
            MemSize::B2 => self.spec.ld_b2,
            MemSize::B4 | MemSize::B8 => self.spec.ld_b4,
        };
        self.emit_mem_op(code, false, dst, base, offset, size, mnem, span);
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
        if self.spec.subword_be_rmw && matches!(size, MemSize::B1 | MemSize::B2) {
            self.emit_be_subword_store(code, src, base, offset, size, span);
            return;
        }
        let mnem = match size {
            MemSize::B1 => self.spec.st_b1,
            MemSize::B2 => self.spec.st_b2,
            MemSize::B4 | MemSize::B8 => self.spec.st_b4,
        };
        self.emit_mem_op(code, true, src, base, offset, size, mnem, span);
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
            CoreAluOp::Add => self.spec.add,
            CoreAluOp::Sub => self.spec.sub,
            CoreAluOp::And => self.spec.and,
            CoreAluOp::Or => self.spec.or,
            CoreAluOp::Xor => self.spec.xor,
            CoreAluOp::Shl => self.spec.shl,
            CoreAluOp::LShr => self.spec.lshr,
            CoreAluOp::AShr => self.spec.ashr,
        };
        let d = self.coder.gpr(dst);
        let a = self.coder.gpr(lhs);
        let b = self.coder.gpr(rhs);
        self.coder.emit(code, mnem, &[d, a, b], span);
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

    #[expect(
        clippy::too_many_lines,
        reason = "handles all four architectural comparison strategies for 3-operand RISC ISAs"
    )]
    fn emit_cmp(
        &mut self,
        code: &mut CodeEmitter,
        pred: CmpKind,
        dst: u8,
        lhs: u8,
        rhs: u8,
        span: Span,
    ) {
        match self.spec.cmp_mode {
            RiscCmpMode::Direct3 { eq, slt, ult } => {
                let op = match pred {
                    CmpKind::Eq => eq,
                    CmpKind::Slt => slt,
                    CmpKind::Ult => ult,
                };
                let d = self.coder.gpr(dst);
                let l = self.coder.gpr(lhs);
                let r = self.coder.gpr(rhs);
                self.coder.emit(code, op, &[d, l, r], span);
            }
            RiscCmpMode::XorSlt {
                slti_one,
                slt,
                sltu,
            } => {
                let d = self.coder.gpr(dst);
                let l = self.coder.gpr(lhs);
                let r = self.coder.gpr(rhs);
                match pred {
                    CmpKind::Eq => {
                        let tmp = self.coder.gpr(self.spec.tmp_reg);
                        self.coder
                            .emit(code, self.spec.xor, &[tmp.clone(), l, r], span);
                        self.coder
                            .emit(code, slti_one, &[d, tmp, AsmCoder::imm(1)], span);
                    }
                    CmpKind::Slt => {
                        self.coder.emit(code, slt, &[d, l, r], span);
                    }
                    CmpKind::Ult => {
                        self.coder.emit(code, sltu, &[d, l, r], span);
                    }
                }
            }
            RiscCmpMode::FlagBranch { eq, slt, ult, bf } => {
                let sf = match pred {
                    CmpKind::Eq => eq,
                    CmpKind::Slt => slt,
                    CmpKind::Ult => ult,
                };
                let l = self.coder.gpr(lhs);
                let r = self.coder.gpr(rhs);
                self.coder.emit(code, sf, &[l, r], span);
                self.emit_mov_imm(code, dst, 1, span);
                let br_off = code.byte_offset;
                let br_idx = self.coder.emit(code, bf, &[AsmCoder::imm(0)], span);
                self.coder.emit(code, self.spec.nop, &[], span);
                self.emit_mov_imm(code, dst, 0, span);
                let done = code.byte_offset;
                self.coder.patch_inst_rel(
                    code,
                    br_idx,
                    br_off,
                    done,
                    self.spec.br_pc_bias,
                    self.spec.br_shift,
                );
            }
            RiscCmpMode::Branch2 { beq, blt } => {
                let tmp = self.spec.tmp_reg;
                let l = self.coder.gpr(lhs);
                let r = self.coder.gpr(rhs);
                if pred == CmpKind::Ult {
                    let z = self.coder.gpr(self.spec.zero_reg.unwrap_or(0));
                    let t = self.coder.gpr(tmp);
                    self.coder.emit(
                        code,
                        self.spec.xor,
                        &[t.clone(), l.clone(), r.clone()],
                        span,
                    );
                    let br_diff_off = code.byte_offset;
                    let br_diff_idx =
                        self.coder
                            .emit(code, blt, &[t, z.clone(), AsmCoder::imm(0)], span);
                    self.coder.emit(code, self.spec.nop, &[], span);
                    // Same sign: unsigned `<` equals signed `<`.
                    self.emit_mov_imm(code, tmp, 1, span);
                    let br_same_off = code.byte_offset;
                    let br_same_idx =
                        self.coder
                            .emit(code, blt, &[l, r.clone(), AsmCoder::imm(0)], span);
                    self.coder.emit(code, self.spec.nop, &[], span);
                    self.emit_mov_imm(code, tmp, 0, span);
                    let (j_done_idx, j_done_off) = self.emit_jump(code, span);
                    // Different signs: `lhs <_u rhs` iff `rhs` has sign bit set (`rhs < 0`).
                    let diff_off = code.byte_offset;
                    self.emit_mov_imm(code, tmp, 1, span);
                    let br_neg_off = code.byte_offset;
                    let br_neg_idx = self.coder.emit(code, blt, &[r, z, AsmCoder::imm(0)], span);
                    self.coder.emit(code, self.spec.nop, &[], span);
                    self.emit_mov_imm(code, tmp, 0, span);
                    let done = code.byte_offset;
                    self.coder.patch_inst_rel(
                        code,
                        br_diff_idx,
                        br_diff_off,
                        diff_off,
                        self.spec.br_pc_bias,
                        self.spec.br_shift,
                    );
                    self.coder.patch_inst_rel(
                        code,
                        br_same_idx,
                        br_same_off,
                        done,
                        self.spec.br_pc_bias,
                        self.spec.br_shift,
                    );
                    self.coder.patch_inst_rel(
                        code,
                        j_done_idx,
                        j_done_off,
                        done,
                        self.spec.br_pc_bias,
                        self.spec.br_shift,
                    );
                    self.coder.patch_inst_rel(
                        code,
                        br_neg_idx,
                        br_neg_off,
                        done,
                        self.spec.br_pc_bias,
                        self.spec.br_shift,
                    );
                } else {
                    self.emit_mov_imm(code, tmp, 1, span);
                    let br_off = code.byte_offset;
                    let br_op = if pred == CmpKind::Eq { beq } else { blt };
                    let br_idx = self
                        .coder
                        .emit(code, br_op, &[l, r, AsmCoder::imm(0)], span);
                    self.coder.emit(code, self.spec.nop, &[], span);
                    self.emit_mov_imm(code, tmp, 0, span);
                    let done = code.byte_offset;
                    self.coder.patch_inst_rel(
                        code,
                        br_idx,
                        br_off,
                        done,
                        self.spec.br_pc_bias,
                        self.spec.br_shift,
                    );
                }
                self.emit_mov_reg(code, dst, tmp, span);
            }
        }
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = if self.spec.jmp_zero_eq {
            let z = self.coder.gpr(self.spec.zero_reg.unwrap_or(0));
            self.coder.emit(
                code,
                self.spec.jmp_op,
                &[z.clone(), z, AsmCoder::imm(0)],
                span,
            )
        } else {
            self.coder
                .emit(code, self.spec.jmp_op, &[AsmCoder::imm(0)], span)
        };
        self.emit_delay_nop(code, span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let (idx, off) = match self.spec.br_nz_mode {
            RiscBranchNzMode::RegZero { op, zero } => {
                let c = self.coder.gpr(cond);
                let z = self.coder.gpr(zero);
                let off = code.byte_offset;
                let idx = self.coder.emit(code, op, &[c, z, AsmCoder::imm(0)], span);
                (idx, off)
            }
            RiscBranchNzMode::OneReg { op } => {
                let c = self.coder.gpr(cond);
                let off = code.byte_offset;
                let idx = self.coder.emit(code, op, &[c, AsmCoder::imm(0)], span);
                (idx, off)
            }
            RiscBranchNzMode::CmpThenBr { cmp_op, br_op } => {
                let c = self.coder.gpr(cond);
                self.coder.emit(code, cmp_op, &[c, AsmCoder::imm(0)], span);
                let off = code.byte_offset;
                let idx = self.coder.emit(code, br_op, &[AsmCoder::imm(0)], span);
                (idx, off)
            }
        };
        self.emit_delay_nop(code, span);
        (idx, off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        self.coder.patch_branch_rel(
            bytes,
            inst_offset,
            target_offset,
            self.spec.br_pc_bias,
            self.spec.br_shift,
        )
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        if let Some(call_op) = self.spec.call_dir_op {
            let fx = EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: self.spec.call_dir_reloc,
                addend: 0,
                pc_relative: Some(self.spec.call_dir_pcrel),
            };
            self.coder
                .emit_fixup(code, call_op, &[AsmCoder::imm(0)], fx, span);
            self.emit_delay_nop(code, span);
        } else {
            let tmp = self.spec.tmp_reg;
            self.emit_sym_addr(code, tmp, LirSymbolRef::Func(fid), 0, span);
            self.emit_call_indirect_raw(code, tmp, span);
        }
    }

    fn emit_call_indirect(
        &mut self,
        code: &mut CodeEmitter,
        target_reg: u8,
        span: Span,
    ) -> Result<()> {
        self.emit_call_indirect_raw(code, target_reg, span);
        Ok(())
    }
}

impl RiscIsaEmitter {
    fn emit_call_indirect_raw(&mut self, code: &mut CodeEmitter, target_reg: u8, span: Span) {
        match self.spec.call_ind_mode {
            RiscCallIndMode::OneReg(op) => {
                let t = self.coder.gpr(target_reg);
                self.coder.emit(code, op, &[t], span);
                self.emit_delay_nop(code, span);
            }
            RiscCallIndMode::LinkAndReg(op) => {
                let ra = self.coder.gpr(self.spec.ra_reg);
                let t = self.coder.gpr(target_reg);
                self.coder.emit(code, op, &[ra, t], span);
                self.emit_delay_nop(code, span);
            }
            RiscCallIndMode::RawWord(f) => {
                let word = f(target_reg);
                self.coder
                    .emit(code, "insn32", &[AsmCoder::imm(i128::from(word))], span);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asm_coder_patch_branch_disp_defensive_edges() {
        let mut coder = AsmCoder::new(LirTarget::Nios2Elf, None);
        // Empty slice -> decode fails, returns Error::Codegen.
        let mut empty = Vec::new();
        assert!(matches!(
            coder.patch_branch_disp(&mut empty, 4),
            Err(Error::Codegen(_))
        ));
        // Zero-operand instruction (`nop`) -> `operands.last_mut()` is `None`, returns Error::Codegen.
        let mut nop_bytes = coder.encode("nop", &[]);
        assert!(matches!(
            coder.patch_branch_disp(&mut nop_bytes, 4),
            Err(Error::Codegen(_))
        ));
        // Out-of-range displacement on 16-bit branch -> re-encode fails, bytes untouched & Err returned.
        let mut br_bytes = coder.encode("br", &[AsmCoder::imm(0)]);
        let orig = br_bytes.clone();
        assert!(matches!(
            coder.patch_branch_disp(&mut br_bytes, i128::from(i64::MAX)),
            Err(Error::Codegen(_))
        ));
        assert_eq!(br_bytes, orig);
        // Re-encoding whose byte length differs from `bytes.len()` -> Error::Codegen, no panic.
        let mut padded_br = coder.encode("br", &[AsmCoder::imm(0)]);
        padded_br.push(0);
        let orig_padded = padded_br.clone();
        let len_err = coder.patch_branch_disp(&mut padded_br, 4).unwrap_err();
        assert!(matches!(len_err, Error::Codegen(_)));
        assert!(len_err.to_string().contains("changed instruction length"));
        assert_eq!(padded_br, orig_padded);
    }

    #[test]
    fn asm_coder_propagates_encoding_errors_via_code_emitter() {
        let mut coder = AsmCoder::new(LirTarget::Nds32Elf, None);
        let mut code = CodeEmitter::new();
        let sp = Span::new(stratum_diagnostics::FileId::from_raw(0), 0, 0);
        // Unaligned 4-byte load displacement fails in `be/asm/nds32`; error must be recorded
        // (and subsequent errors preserve the first recorded error).
        let r0 = coder.gpr(0);
        let bad_mem = coder.mem(1, 2);
        let _ = coder.emit(&mut code, "lwi", &[r0.clone(), bad_mem.clone()], sp);
        let _ = coder.emit(&mut code, "swi", &[r0, bad_mem], sp);
        let err = code.finish_checked().unwrap_err();
        assert!(matches!(err, Error::Codegen(_)));
        assert!(err.to_string().contains("lwi"));

        // `patch_inst_disp` also records branch-patch errors onto `CodeEmitter`.
        let mut br_coder = AsmCoder::new(LirTarget::Nios2Elf, None);
        let mut br_code = CodeEmitter::new();
        let br_idx = br_coder.emit(&mut br_code, "br", &[AsmCoder::imm(0)], sp);
        br_coder.patch_inst_disp(&mut br_code, br_idx, i128::from(i64::MAX));
        assert!(matches!(br_code.finish_checked(), Err(Error::Codegen(_))));
    }

    #[test]
    fn asm_coder_patch_branch_rel_rejects_misaligned_displacement() {
        let mut coder = AsmCoder::new(LirTarget::MmixElf, None);
        let mut bytes = coder.encode("jmp", &[AsmCoder::imm(0)]);
        let orig = bytes.clone();
        // Shift 2 requires 4-byte aligned displacement; delta = 6 must fail without mutating bytes.
        let err = coder.patch_branch_rel(&mut bytes, 0, 6, 0, 2).unwrap_err();
        assert!(matches!(err, Error::Codegen(_)));
        assert!(err.to_string().contains("4-byte aligned"));
        assert_eq!(bytes, orig);

        // `patch_inst_rel` delegates to `patch_branch_rel` and records alignment errors onto `code`.
        let mut code = CodeEmitter::new();
        let sp = Span::new(stratum_diagnostics::FileId::from_raw(0), 0, 0);
        let idx = coder.emit(&mut code, "jmp", &[AsmCoder::imm(0)], sp);
        coder.patch_inst_rel(&mut code, idx, 0, 6, 0, 2);
        let err2 = code.finish_checked().unwrap_err();
        assert!(matches!(err2, Error::Codegen(_)));
        assert!(err2.to_string().contains("4-byte aligned"));
    }
}
