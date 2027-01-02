//! `MorphoSys` `MT` / `MS1` (`mt`) 32-bit big-endian RISC instruction emitter.

use crate::emit_asm::EmittedFunc;
use crate::error::Result;
use crate::isel::common::catalog::{
    MemSyntax, RiscBranchNzMode, RiscCallIndMode, RiscCmpMode, RiscImmMode, RiscRetMode, RiscSpec,
    emit_risc_isa,
};
use crate::model::{LirFunction, LirModule};
use stratum_oir::RelocKind;

const MT_SPEC: RiscSpec = RiscSpec {
    reg_prefix: None,
    ra_reg: 14,
    tmp_reg: 8,
    zero_reg: Some(0),
    mem_syntax: MemSyntax::RegBaseImm,
    mem_disp_min: -32768,
    mem_disp_max: 32767,
    mem_disp_scaled: false,
    subword_be_rmw: true,
    nop: "nop",
    trap: "break",
    trap_imm: None,
    add: "addu",
    sub: "subu",
    and: "and",
    or: "or",
    xor: "xor",
    shl: "lsl",
    lshr: "lsr",
    ashr: "asr",
    addi: "addi",
    addi_min: -32768,
    addi_max: 32767,
    mov_reg: None,
    ld_b1: "ldw",
    ld_b2: "ldw",
    ld_b4: "ldw",
    st_b1: "stw",
    st_b2: "stw",
    st_b4: "stw",
    imm_mode: RiscImmMode::HiLo {
        hi: "ldui",
        lo: "ori",
        hi_shift: 16,
        lo_mask: 0xffff,
    },
    cmp_mode: RiscCmpMode::Branch2 {
        beq: "breq",
        blt: "brlt",
    },
    jmp_op: "jmp",
    jmp_zero_eq: false,
    br_nz_mode: RiscBranchNzMode::RegZero {
        op: "brne",
        zero: 0,
    },
    br_delay_nop: true,
    br_pc_bias: 0,
    br_shift: 0,
    call_dir_op: None,
    call_dir_reloc: RelocKind::Other(2),
    call_dir_pcrel: false,
    call_ind_mode: RiscCallIndMode::LinkAndReg("jal"),
    ret_mode: RiscRetMode::JalZero { op: "jal" },
    sym_hi_reloc: RelocKind::Other(5), // R_MT_HI16
    sym_lo_reloc: RelocKind::Other(6), // R_MT_LO16
};

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_risc_isa(module, func, &MT_SPEC)
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    reason = "unit tests inspect and simulate emitted 4-byte big-endian MorphoSys MT words"
)]
mod tests {
    use super::*;
    use crate::alloc_prelude::*;
    use crate::{
        AbiLocation, AddrMode, CallArg, CallRet, FuncRetSpec, IntPred, IntWidth, LirInstKind,
        LirTarget, LirTerm, LirType, MemSize, RegRole, allocate_registers, finalize_frames,
    };
    use stratum_diagnostics::{FileId, Span};
    use stratum_mir::Linkage;

    /// Minimal `MorphoSys` MT word-addressed big-endian simulator for verifying emitted
    /// byte/halfword load-extract, RMW store, branch displacement, and `jal r0, r14` return.
    fn run_mt_words(words: &[u32], regs: &mut [u32; 16], mem: &mut [u8]) {
        let mut pc: usize = 0;
        loop {
            let w = words[pc];
            let op = (w >> 24) & 0xff;
            let ra = ((w >> 20) & 0xf) as usize;
            let rb = ((w >> 16) & 0xf) as usize;
            let rc = ((w >> 12) & 0xf) as usize;
            let simm = i32::from((w & 0xffff) as u16 as i16);
            let uimm = w & 0xffff;
            pc += 1;
            match op {
                0x01 => regs[rb] = regs[ra].wrapping_add(simm.cast_unsigned()), // addi
                0x06 => regs[rc] = regs[ra].wrapping_sub(regs[rb]),             // subu
                0x10 => regs[rc] = regs[ra] & regs[rb],                         // and
                0x11 => regs[rb] = regs[ra] & uimm,                             // andi
                0x12 => {
                    if w != 0x1200_0000 {
                        regs[rc] = regs[ra] | regs[rb]; // or (not nop)
                    }
                }
                0x13 => regs[rb] = regs[ra] | uimm,        // ori
                0x14 => regs[rc] = regs[ra] ^ regs[rb],    // xor
                0x18 => regs[rc] = !(regs[ra] | regs[rb]), // nor
                0x1d => regs[rb] = uimm << 16,             // ldui
                0x20 => regs[rc] = regs[ra] << (regs[rb] & 31), // lsl
                0x21 => regs[rb] = regs[ra] << (simm & 31), // lsli
                0x23 => regs[rb] = regs[ra] >> (simm & 31), // lsri
                0x41 => {
                    let addr = regs[ra].wrapping_add(simm.cast_unsigned()) as usize;
                    assert_eq!(addr % 4, 0, "MT ldw requires 4-byte alignment");
                    regs[rb] = u32::from_be_bytes([
                        mem[addr],
                        mem[addr + 1],
                        mem[addr + 2],
                        mem[addr + 3],
                    ]);
                }
                0x43 => {
                    let addr = regs[ra].wrapping_add(simm.cast_unsigned()) as usize;
                    assert_eq!(addr % 4, 0, "MT stw requires 4-byte alignment");
                    let bs = regs[rb].to_be_bytes();
                    mem[addr..addr + 4].copy_from_slice(&bs);
                }
                0x35 | 0x3b => {
                    // breq / brne (PC-relative unshifted byte offset from branch instruction)
                    let taken = if op == 0x35 {
                        regs[ra] == regs[rb]
                    } else {
                        regs[ra] != regs[rb]
                    };
                    if taken {
                        let target_pc = ((pc - 1) as isize * 4 + simm as isize) / 4;
                        pc = target_pc as usize;
                    }
                }
                0x37 => {
                    let target_pc = ((pc - 1) as isize * 4 + simm as isize) / 4;
                    pc = target_pc as usize;
                }
                _ => {
                    // Function return must be `jal r0, r14` (op 0x38, rc == 0, ra == 14).
                    assert_eq!(op, 0x38, "unexpected MT opcode {op:#04x} (word {w:#010x})");
                    assert_eq!(rc, 0, "MT return must discard link in r0");
                    assert_eq!(regs[ra], 0xdead_beef, "MT return must jump to saved lr");
                    break;
                }
            }
            regs[0] = 0;
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "constructs and simulates two-branch MT byte/halfword RMW function"
    )]
    fn mt_branches_return_and_subword_rmw_execute_accurately() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut module = LirModule::new(LirTarget::MtElf);
        let fname = module.intern("mt_subword_and_branch").unwrap();
        let mut func = LirFunction::new(fname, Linkage::External, sp);
        let p_buf = func.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let p_val = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        let p_flag = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        func.params.push(CallArg {
            vreg: p_buf,
            loc: AbiLocation::Reg(LirTarget::MtElf.gpr_arg_regs()[0]),
        });
        func.params.push(CallArg {
            vreg: p_val,
            loc: AbiLocation::Reg(LirTarget::MtElf.gpr_arg_regs()[1]),
        });
        func.params.push(CallArg {
            vreg: p_flag,
            loc: AbiLocation::Reg(LirTarget::MtElf.gpr_arg_regs()[2]),
        });
        let ret_reg = LirTarget::MtElf.gpr_ret_regs()[0];
        func.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(ret_reg),
        });
        let entry = func.add_block(None, sp).unwrap();
        let bb_byte = func.add_block(None, sp).unwrap();
        let bb_half = func.add_block(None, sp).unwrap();
        func.entry = Some(entry);

        let zero = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        let cond = func.add_vreg(LirType::I8, RegRole::General).unwrap();
        func.append_inst(
            entry,
            LirInstKind::ConstInt {
                dst: zero,
                value: 0,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            entry,
            LirInstKind::IntCmp {
                pred: IntPred::Ne,
                width: IntWidth::I32,
                dst: cond,
                lhs: p_flag,
                rhs: zero,
            },
            sp,
        )
        .unwrap();
        func.set_terminator(
            entry,
            LirTerm::CondBranch {
                cond,
                then_bb: bb_byte,
                else_bb: bb_half,
            },
        );

        // bb_byte: store byte at buf+1, load byte back from buf+1.
        let b_in = func.add_vreg(LirType::I8, RegRole::General).unwrap();
        let b_ld = func.add_vreg(LirType::I8, RegRole::General).unwrap();
        let b_out = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        func.append_inst(
            bb_byte,
            LirInstKind::IntTrunc {
                from: IntWidth::I32,
                to: IntWidth::I8,
                dst: b_in,
                src: p_val,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb_byte,
            LirInstKind::Store {
                addr: AddrMode::BaseOffset {
                    base: p_buf,
                    offset: 1,
                },
                val: b_in,
                size: MemSize::B1,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb_byte,
            LirInstKind::Load {
                dst: b_ld,
                addr: AddrMode::BaseOffset {
                    base: p_buf,
                    offset: 1,
                },
                size: MemSize::B1,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb_byte,
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I8,
                to: IntWidth::I32,
                dst: b_out,
                src: b_ld,
            },
            sp,
        )
        .unwrap();
        func.set_terminator(
            bb_byte,
            LirTerm::Return(vec![CallRet {
                vreg: b_out,
                loc: AbiLocation::Reg(ret_reg),
            }]),
        );

        // bb_half: store halfword at buf+2, load halfword back from buf+2.
        let h_in = func.add_vreg(LirType::I16, RegRole::General).unwrap();
        let h_ld = func.add_vreg(LirType::I16, RegRole::General).unwrap();
        let h_out = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        func.append_inst(
            bb_half,
            LirInstKind::IntTrunc {
                from: IntWidth::I32,
                to: IntWidth::I16,
                dst: h_in,
                src: p_val,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb_half,
            LirInstKind::Store {
                addr: AddrMode::BaseOffset {
                    base: p_buf,
                    offset: 2,
                },
                val: h_in,
                size: MemSize::B2,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb_half,
            LirInstKind::Load {
                dst: h_ld,
                addr: AddrMode::BaseOffset {
                    base: p_buf,
                    offset: 2,
                },
                size: MemSize::B2,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb_half,
            LirInstKind::IntExtend {
                signed: false,
                from: IntWidth::I16,
                to: IntWidth::I32,
                dst: h_out,
                src: h_ld,
            },
            sp,
        )
        .unwrap();
        func.set_terminator(
            bb_half,
            LirTerm::Return(vec![CallRet {
                vreg: h_out,
                loc: AbiLocation::Reg(ret_reg),
            }]),
        );

        let fid = module.add_func(func).unwrap();
        allocate_registers(&mut module).unwrap();
        finalize_frames(&mut module).unwrap();
        let emitted = emit_function(&module, module.func(fid)).unwrap();
        let words: Vec<u32> = emitted
            .insts
            .iter()
            .map(|i| u32::from_be_bytes(i.bytes.as_slice().try_into().unwrap_or([0; 4])))
            .collect();

        // Must return via `jal r0, r14` (0x38e0_0000) + delay-slot `nop`, never `reti` (0x6600_0000).
        assert!(words.contains(&0x38e0_0000));
        assert!(!words.iter().any(|w| (w >> 24) == 0x66));

        // Execute byte path (`flag = 1`): write 0xab at buf+1, preserving bytes 0, 2, 3.
        let mut mem = vec![0u8; 256];
        mem[64..68].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        let mut regs = [0u32; 16];
        regs[1] = 64;
        regs[2] = 0xdead_00ab;
        regs[3] = 1;
        regs[13] = 240;
        regs[14] = 0xdead_beef;
        run_mt_words(&words, &mut regs, &mut mem);
        assert_eq!(regs[11], 0xab);
        assert_eq!(&mem[64..68], &[0x11, 0xab, 0x33, 0x44]);

        // Execute halfword path (`flag = 0`): write 0xcdef at buf+2, preserving bytes 0, 1.
        mem[64..68].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        let mut regs2 = [0u32; 16];
        regs2[1] = 64;
        regs2[2] = 0xdead_cdef;
        regs2[3] = 0;
        regs2[13] = 240;
        regs2[14] = 0xdead_beef;
        run_mt_words(&words, &mut regs2, &mut mem);
        assert_eq!(regs2[11], 0xcdef);
        assert_eq!(&mem[64..68], &[0x11, 0x22, 0xcd, 0xef]);
    }
}
