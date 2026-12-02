#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod decode;
mod encode;
mod regs;
mod tables;

use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, FamilyMetadata, Instruction, IsaFamily, Result, StaticInstructionDef,
    TableProvenance, TargetBackend,
};

const ALIASES: &[&str] = &[
    "mn10300",
    "am30",
    "am33",
    "am33_2",
    "am33-2",
    "am33_2.0",
    "am33-2.0",
    "mn10300-elf",
    "mn10300-unknown-elf",
];

const SPEC_PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Matsushita/Panasonic MN10300/AM30/AM33/AM33_2 neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "2026-12-01; clean-room 1-to-7-byte little-endian MN10300/AM30/AM33/AM33_2 ISA specification covering base ALU/memory/branches/loops, AM30 user-defined DSP, AM33 unified 4-bit ALU/MAC/DSP and dual-issue pairs, and AM33_2 single/double FPU",
    },
    TableProvenance {
        source: "Stratum first-party MN10300 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "2026-12-01; structured variable-length little-endian MN10300/AM30/AM33/AM33_2 encoder/decoder plus insn8 raw-byte preservation fallback",
    },
];

/// Total number of structured MN10300 / AM30 / AM33 / `AM33_2` instruction forms plus `insn8`.
pub const INSTRUCTION_FORMS: usize = 683;

/// Representative smoke-test instruction definitions for the MN10300 backend.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0,
        mnemonic: "nop",
        operands: &[],
        little: &[0xCB],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0,
        mnemonic: "setlb",
        operands: &[],
        little: &[0xDB],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0,
        mnemonic: "break",
        operands: &[],
        little: &[0xFF],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0,
        mnemonic: "syscall",
        operands: &[],
        little: &[0xF0, 0xC0],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0,
        mnemonic: "rets",
        operands: &[],
        little: &[0xF0, 0xFC],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0,
        mnemonic: "rti",
        operands: &[],
        little: &[0xF0, 0xFD],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0,
        mnemonic: "trap",
        operands: &[],
        little: &[0xF0, 0xFE],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0,
        mnemonic: "rtm",
        operands: &[],
        little: &[0xF0, 0xFF],
        big: None,
    },
];

/// Metadata for the structured MN10300 / AM30 / AM33 / `AM33_2` backend.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Mn10300,
    aliases: ALIASES,
    modes: &["am30", "am33", "am33_2"],
    features: &[
        "little-endian",
        "variable-1-to-7-bytes",
        "am30-dsp-udf",
        "am33-unified-gpr",
        "am33-mac-dsp",
        "am33-dual-issue",
        "am33_2-fpu",
        "raw-fallback",
    ],
    operand_kinds: &[
        "register",
        "special-register",
        "fpu-register",
        "memory",
        "immediate",
        "reglist-mask",
        "raw-byte",
    ],
    provenance: SPEC_PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// MN10300 / AM30 / AM33 / `AM33_2` structured assembly backend.
#[derive(Debug, Clone, Copy, Default)]
pub struct Backend;

impl Backend {
    /// Creates the MN10300 backend.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Returns the target family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Mn10300
    }

    /// Returns the declared instruction form count.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns the MN10300 backend metadata.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        METADATA
    }
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        encode::encode(module, instruction)
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        decode::decode(module, bytes)
    }
}

/// Returns the MN10300 backend.
#[must_use]
pub const fn backend() -> Backend {
    Backend::new()
}

#[cfg(test)]
mod tests {
    use super::{Backend, INSTRUCTION_FORMS, INSTRUCTIONS, METADATA, backend};
    use crate::regs::Hint;
    use alloc::{vec, vec::Vec};
    use stratum_asm::{
        AsmModule, AsmTarget, Expr, Instruction, IsaFamily, MemoryOperand, Operand, Register,
        TargetBackend,
    };

    fn must<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
        result.unwrap()
    }

    fn some<T>(value: Option<T>) -> T {
        value.unwrap()
    }

    fn rt_prefix(backend: Backend, module: &mut AsmModule, bytes: &[u8]) -> (Instruction, usize) {
        let (mut insn, consumed) = some(must(backend.decode_instruction(module, bytes)));
        assert!(consumed >= 1);
        assert!(consumed <= bytes.len());
        let expected = bytes.get(..consumed).unwrap_or_default();
        insn.encoding = None;
        let reencoded = must(backend.encode_instruction(module, &insn));
        assert_eq!(reencoded, expected, "round-trip mismatch for {bytes:02X?}");
        (insn, consumed)
    }

    fn reg(module: &mut AsmModule, name: &str) -> Register {
        Register {
            name: must(module.intern(name)),
            class: None,
            index: None,
        }
    }

    fn reg_op(module: &mut AsmModule, name: &str) -> Operand {
        Operand::Register(reg(module, name))
    }

    fn imm(v: i128) -> Operand {
        Operand::Immediate(Expr::Integer(v))
    }

    fn mem(
        base: Option<Register>,
        index: Option<Register>,
        scale: u8,
        displacement: Option<Expr>,
    ) -> Operand {
        Operand::Memory(MemoryOperand {
            base,
            index,
            scale,
            displacement,
        })
    }

    fn enc(backend: Backend, module: &mut AsmModule, mnem: &str, ops: Vec<Operand>) -> Vec<u8> {
        enc_hint(backend, module, Hint::Auto, mnem, ops)
    }

    fn enc_hint(
        backend: Backend,
        module: &mut AsmModule,
        hint: Hint,
        mnem: &str,
        ops: Vec<Operand>,
    ) -> Vec<u8> {
        let id = must(module.intern(mnem));
        let mut insn = Instruction::new(hint as u32, id);
        insn.operands = ops;
        must(backend.encode_instruction(module, &insn))
    }

    #[test]
    fn metadata_and_smoke_table_encode_match() {
        let backend = backend();
        assert_eq!(Backend::new().family(), IsaFamily::Mn10300);
        assert_eq!(Backend.family(), IsaFamily::Mn10300);
        assert_eq!(backend.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(backend.metadata(), METADATA);
        const {
            assert!(INSTRUCTION_FORMS == 683);
            assert!(!INSTRUCTIONS.is_empty());
        }

        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mn10300));
        assert!(must(backend.decode_instruction(&mut module, &[])).is_none());

        for def in INSTRUCTIONS {
            let bytes = enc(backend, &mut module, def.mnemonic, vec![]);
            assert_eq!(bytes, def.little);
            let (insn, consumed) = rt_prefix(backend, &mut module, def.little);
            assert_eq!(consumed, def.little.len());
            assert_eq!(must(module.resolve(insn.mnemonic)), def.mnemonic);
        }
    }

    #[test]
    fn exhaustively_round_trips_base_and_all_prefix_tables() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mn10300));

        // All 256 single-byte inputs (covers all 1-byte opcodes and truncated multi-byte fallbacks).
        for b0 in 0_u8..=u8::MAX {
            let _ = rt_prefix(backend, &mut module, &[b0]);
        }

        // All 256 base opcodes with full 7-byte buffer.
        for b0 in 0_u8..=u8::MAX {
            let _ = rt_prefix(
                backend,
                &mut module,
                &[b0, 0x24, 0x06, 0x04, 0x12, 0x34, 0x56],
            );
            // Also test truncated lengths 2..=6 for base multi-byte instructions.
            for len in 2..=6 {
                let buf = [b0, 0x24, 0x06, 0x04, 0x12, 0x34];
                let _ = rt_prefix(backend, &mut module, buf.get(..len).unwrap_or_default());
            }
        }

        // Exhaustively sweep byte1 = 0x00..=0xFF for every prefix 0xF0..=0xFE
        // across multiple payload patterns (zero, even/equal nibbles, distinct nibbles, high bit set).
        let payloads: [[u8; 5]; 10] = [
            [0x00, 0x00, 0x00, 0x00, 0x00],
            [0x22, 0x40, 0x12, 0x34, 0x80],
            [0x24, 0x42, 0xFE, 0xFF, 0xFF],
            [0xC0, 0x20, 0x11, 0x22, 0x33],
            [0x35, 0x7F, 0x01, 0x02, 0x03],
            [0xCC, 0x00, 0x01, 0x02, 0x03],
            [0x88, 0x00, 0x01, 0x02, 0x03],
            [0x80, 0x00, 0x01, 0x02, 0x03],
            [0xC8, 0x00, 0x01, 0x02, 0x03],
            [0x8C, 0x10, 0x01, 0x02, 0x03],
        ];
        for prefix in 0xF0_u8..=0xFE {
            for b1 in 0_u8..=u8::MAX {
                for p in payloads {
                    let buf = [prefix, b1, p[0], p[1], p[2], p[3], p[4]];
                    let _ = rt_prefix(backend, &mut module, &buf);
                }
            }
            // Truncated prefixed buffers (lengths 2..=6).
            for len in 2..=6 {
                for b1 in [0x00_u8, 0x0A, 0x80, 0xA6, 0xE0, 0xFE] {
                    let buf = [prefix, b1, 0x00, 0x00, 0x00, 0x00];
                    let _ = rt_prefix(backend, &mut module, buf.get(..len).unwrap_or_default());
                }
            }
        }
    }

    #[test]
    fn encodes_auto_canonical_moves_and_memory_shorthands() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mn10300));
        let d0 = reg_op(&mut module, "d0");
        let d1 = reg_op(&mut module, "d1");
        let d2 = reg_op(&mut module, "d2");
        let a0 = reg_op(&mut module, "a0");
        let a1_r = reg(&mut module, "a1");
        let a1 = Operand::Register(a1_r);
        let e2 = reg_op(&mut module, "e2");
        let e3 = reg_op(&mut module, "e3");
        let e4 = reg_op(&mut module, "e4");
        let r12 = reg_op(&mut module, "r12");
        let r13 = reg_op(&mut module, "r13");
        let xr0 = reg_op(&mut module, "xr0");
        let xr1 = reg_op(&mut module, "xr1");
        let xr2 = reg_op(&mut module, "xr2");
        let mcrl = reg_op(&mut module, "mcrl");
        let sp = reg(&mut module, "sp");
        let sp_ind = mem(Some(sp), None, 1, None);

        for (mnem, ops, expected) in [
            ("mov", vec![r12, r13], vec![0x81]),
            ("mov", vec![xr0, a1], vec![0x3D]),
            ("mov", vec![xr1, e2], vec![0xF9, 0xE8, 0x12]),
            ("mov", vec![e3, xr2], vec![0xF9, 0xF8, 0x32]),
            ("mov", vec![e4, mcrl], vec![0xF9, 0xF8, 0x43]),
            ("and", vec![a0.clone(), d0.clone()], vec![0xF9, 0x09, 0x8C]),
            ("and", vec![d0.clone(), a0.clone()], vec![0xF9, 0x09, 0xC8]),
            ("mov", vec![sp_ind.clone(), d0.clone()], vec![0x58, 0x00]),
            (
                "movbu",
                vec![sp_ind.clone(), d1.clone()],
                vec![0xF8, 0xB9, 0x00],
            ),
            (
                "movhu",
                vec![sp_ind.clone(), d2.clone()],
                vec![0xF8, 0xBE, 0x00],
            ),
            ("mov", vec![sp_ind.clone(), a0.clone()], vec![0x5C, 0x00]),
            ("mov", vec![d0, sp_ind.clone()], vec![0x42, 0x00]),
            ("movbu", vec![d1, sp_ind.clone()], vec![0xF8, 0x96, 0x00]),
            ("movhu", vec![d2, sp_ind.clone()], vec![0xF8, 0x9B, 0x00]),
            ("mov", vec![a0, sp_ind], vec![0x43, 0x00]),
            (
                "bset",
                vec![imm(0x0F), mem(Some(a1_r), None, 1, None)],
                vec![0xFA, 0xF1, 0x00, 0x0F],
            ),
        ] {
            assert_eq!(enc(backend, &mut module, mnem, ops), expected);
        }
    }

    #[test]
    fn encodes_auto_shifts_udf_pairs_and_fpu_imm() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mn10300));
        let d0 = reg_op(&mut module, "d0");
        let d1 = reg_op(&mut module, "d1");
        let d2 = reg_op(&mut module, "d2");
        let e0 = reg_op(&mut module, "e0");
        let e1_r = reg(&mut module, "e1");
        let e1 = Operand::Register(e1_r);
        let e2 = reg_op(&mut module, "e2");
        let fs16 = reg_op(&mut module, "fs16");

        assert_eq!(
            enc(backend, &mut module, "asl", vec![d0.clone()]),
            vec![0xF8, 0xC0, 0x01]
        );
        assert_eq!(
            enc(backend, &mut module, "lsr", vec![d1.clone()]),
            vec![0xF8, 0xC5, 0x01]
        );
        assert_eq!(
            enc(backend, &mut module, "asr", vec![d2]),
            vec![0xF8, 0xCA, 0x01]
        );
        assert_eq!(
            enc(backend, &mut module, "asl", vec![e0.clone()]),
            vec![0xFB, 0x69, 0x00, 0x01]
        );
        assert_eq!(
            enc(backend, &mut module, "lsr", vec![e1.clone()]),
            vec![0xFB, 0x59, 0x11, 0x01]
        );
        assert_eq!(
            enc(backend, &mut module, "asr", vec![e2.clone()]),
            vec![0xFB, 0x49, 0x22, 0x01]
        );

        assert_eq!(
            enc(backend, &mut module, "putx", vec![d1.clone()]),
            vec![0xF5, 0x05]
        );
        assert_eq!(
            enc(backend, &mut module, "mulq", vec![imm(5), d0]),
            vec![0xF9, 0x00, 0x05]
        );
        assert_eq!(
            enc(backend, &mut module, "mulqu", vec![imm(0x1234), d1]),
            vec![0xFB, 0x15, 0x34, 0x12]
        );
        assert_eq!(
            enc(
                backend,
                &mut module,
                "asr_add",
                vec![imm(3), e0, e1, e2.clone()]
            ),
            vec![0xF7, 0x90, 0x12, 0x30]
        );
        assert_eq!(
            enc(
                backend,
                &mut module,
                "mov_lra",
                vec![mem(Some(e1_r), None, 2, None), e2]
            ),
            vec![0xF7, 0xE0, 0x21, 0x4A]
        );
        assert_eq!(
            enc(backend, &mut module, "fadd", vec![imm(0x3F80_0000), fs16]),
            vec![0xFE, 0x63, 0x00, 0x00, 0x00, 0x80, 0x3F]
        );
        assert_eq!(
            enc(backend, &mut module, ".byte", vec![imm(0xAB)]),
            vec![0xAB]
        );
    }

    fn assert_err_cases(backend: Backend, module: &mut AsmModule, cases: &[(&str, Vec<Operand>)]) {
        for (mnem, ops) in cases {
            let id = must(module.intern(mnem));
            let mut insn = Instruction::new(0, id);
            insn.operands = ops.clone();
            assert!(
                backend.encode_instruction(module, &insn).is_err(),
                "expected error for {mnem} {ops:?}"
            );
        }
    }

    #[test]
    fn covers_error_paths_control_and_regs() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mn10300));
        let a0 = reg(&mut module, "a0");
        let e0 = reg(&mut module, "e0");
        let sp = reg(&mut module, "sp");
        let fs0 = reg(&mut module, "fs0");

        let nop_id = must(module.intern("nop"));
        assert!(
            backend
                .encode_instruction(&module, &Instruction::new(99, nop_id))
                .is_err()
        );

        assert!(crate::regs::mk_gpr(&mut module, 16).is_err());
        assert!(crate::regs::mk_fs(&mut module, 32).is_err());
        assert!(crate::regs::mk_fd(&mut module, 32).is_err());
        assert!(crate::regs::parse_reg_name("r").is_none());
        assert!(crate::regs::parse_reg_name("rx").is_none());
        assert!(crate::regs::parse_reg_name("r999").is_none());
        assert!(crate::regs::parse_reg_name("fd1").is_none());
        assert!(crate::regs::parse_reg_name("fd32").is_none());
        assert!(crate::regs::parse_reg_name("d4").is_none());
        assert!(crate::regs::parse_reg_name("a4").is_none());
        assert!(crate::regs::parse_reg_name("e8").is_none());
        assert!(crate::regs::fits_u4(-1).is_none());
        assert!(crate::regs::fits_s4(8).is_none());
        assert!(crate::regs::fits_s24(0x0100_0000).is_none());
        assert!(crate::regs::fits_u24(-1).is_none());

        let err_cases: &[(&str, Vec<Operand>)] = &[
            ("insn8", vec![]),
            ("insn8", vec![imm(256)]),
            ("nop", vec![imm(0)]),
            ("fleq", vec![imm(0)]),
            ("lra", vec![imm(0)]),
            ("fbeq", vec![]),
            ("fbeq", vec![imm(200)]),
            ("bvc", vec![]),
            ("beq", vec![]),
            ("syscall", vec![imm(0), imm(1)]),
            ("syscall", vec![imm(16)]),
            ("jmp", vec![]),
            ("jmp", vec![mem(Some(e0), None, 1, None)]),
            ("jmp", vec![imm(1_i128 << 33)]),
            ("calls", vec![]),
            ("calls", vec![mem(Some(e0), None, 1, None)]),
            ("calls", vec![imm(1_i128 << 33)]),
            ("call", vec![imm(0)]),
            ("call", vec![imm(1_i128 << 33), imm(0), imm(0)]),
            ("ret", vec![imm(0)]),
            ("movm", vec![imm(0)]),
            ("movm", vec![mem(Some(a0), None, 1, None), imm(0)]),
            ("movm", vec![imm(0), mem(Some(a0), None, 1, None)]),
            ("movm", vec![imm(0), imm(0)]),
            ("dcpf", vec![]),
            ("dcpf", vec![mem(Some(fs0), None, 1, None)]),
            ("dcpf", vec![mem(Some(sp), None, 1, Some(Expr::Integer(4)))]),
            (
                "dcpf",
                vec![mem(Some(e0), None, 1, Some(Expr::Integer(1_i128 << 33)))],
            ),
            ("dcpf", vec![mem(None, None, 1, Some(Expr::Integer(0)))]),
        ];
        assert_err_cases(backend, &mut module, err_cases);
    }

    #[test]
    fn covers_error_paths_mem_udf_and_alu() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mn10300));
        let d0 = reg_op(&mut module, "d0");
        let d1 = reg_op(&mut module, "d1");
        let d2 = reg_op(&mut module, "d2");
        let d3 = reg_op(&mut module, "d3");
        let e0_r = reg(&mut module, "e0");
        let e0 = Operand::Register(e0_r);
        let e1 = reg_op(&mut module, "e1");
        let e2 = reg_op(&mut module, "e2");
        let e3 = reg_op(&mut module, "e3");
        let sp_r = reg(&mut module, "sp");
        let sp = Operand::Register(sp_r);
        let psw = reg_op(&mut module, "psw");
        let epsw = reg_op(&mut module, "epsw");

        let err_cases: &[(&str, Vec<Operand>)] = &[
            ("bset", vec![imm(0)]),
            ("bset", vec![imm(0), d0.clone()]),
            ("bset", vec![d0.clone(), mem(Some(e0_r), None, 1, None)]),
            (
                "bset",
                vec![
                    imm(0),
                    mem(None, None, 1, Some(Expr::Integer(1_i128 << 33))),
                ],
            ),
            ("bset", vec![imm(0), mem(Some(e0_r), None, 2, None)]),
            ("btst", vec![imm(0)]),
            ("mov", vec![imm(0)]),
            ("mov", vec![imm(0), imm(0)]),
            ("mov", vec![sp.clone(), sp.clone()]),
            ("mov", vec![imm(1_i128 << 33), e0.clone()]),
            ("movbu", vec![imm(0)]),
            ("movbu", vec![imm(0), imm(0)]),
            ("movbu", vec![mem(Some(e0_r), None, 2, None), e0.clone()]),
            ("movbu", vec![e0.clone(), mem(Some(e0_r), None, 2, None)]),
            (
                "mov",
                vec![
                    mem(Some(sp_r), None, 1, Some(Expr::Integer(-1))),
                    e0.clone(),
                ],
            ),
            (
                "mov",
                vec![
                    mem(None, None, 1, Some(Expr::Integer(1_i128 << 33))),
                    e0.clone(),
                ],
            ),
            ("mov", vec![mem(Some(e0_r), None, 1, None), sp.clone()]),
            ("mov", vec![sp.clone(), mem(Some(e0_r), None, 1, None)]),
            ("mcst9", vec![]),
            ("sat24", vec![e0.clone()]),
            ("putx", vec![]),
            ("getx", vec![]),
            ("udf20", vec![d0.clone()]),
            ("udf00", vec![d0.clone()]),
            ("udfu00", vec![imm(0)]),
            ("udfu00", vec![imm(1_i128 << 33), d0.clone()]),
            ("udf1", vec![]),
            ("udfab", vec![]),
            ("udf16", vec![]),
            ("unknown_op", vec![]),
            ("clr", vec![d0.clone(), d1.clone()]),
            ("add", vec![d0.clone()]),
            ("movu", vec![e0.clone(), e1.clone()]),
            ("add", vec![d0.clone(), d1.clone(), d2.clone(), d3.clone()]),
            ("mul", vec![d0.clone(), d1.clone(), d2.clone()]),
            ("add", vec![d0, d1, d2, d3, e0.clone()]),
            ("add", vec![imm(1_i128 << 33), sp]),
            ("and", vec![imm(0x1_0000), psw]),
            ("or", vec![imm(-1), epsw]),
            ("extb", vec![imm(0), e0.clone()]),
            ("movu", vec![imm(1_i128 << 33), e0.clone()]),
            ("mcste", vec![imm(256), e0.clone()]),
            ("dmach", vec![imm(1_i128 << 33), e0.clone()]),
            ("lra_mov", vec![imm(0)]),
            ("lra_mov", vec![mem(Some(e0_r), None, 1, None), e1.clone()]),
            ("add_bogus", vec![]),
            ("add_add", vec![e0.clone()]),
            ("and_or", vec![e0.clone(), e1.clone(), e2.clone(), e3]),
            (
                "add_add",
                vec![e0.clone(), e1.clone(), e2.clone(), e1.clone()],
            ),
            ("and_add", vec![imm(1), e0, e1, e2]),
        ];
        assert_err_cases(backend, &mut module, err_cases);
    }

    #[test]
    fn covers_error_paths_fpu_and_malformed() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mn10300));
        let d0_r = reg(&mut module, "d0");
        let d0 = Operand::Register(d0_r);
        let a0_r = reg(&mut module, "a0");
        let e0_r = reg(&mut module, "e0");
        let e0 = Operand::Register(e0_r);
        let e1 = reg_op(&mut module, "e1");
        let sp_r = reg(&mut module, "sp");
        let fs0 = reg_op(&mut module, "fs0");
        let fs1 = reg_op(&mut module, "fs1");
        let fs8 = reg_op(&mut module, "fs8");
        let fd0_r = reg(&mut module, "fd0");
        let fd0 = Operand::Register(fd0_r);
        let bad_r = reg(&mut module, "bogus");
        let bad = Operand::Register(bad_r);
        let sym = must(module.intern("sym"));

        let err_cases: &[(&str, Vec<Operand>)] = &[
            ("fmov", vec![imm(0)]),
            ("fmov", vec![mem(Some(e0_r), None, 1, None), e1.clone()]),
            ("fmov", vec![e1, mem(Some(e0_r), None, 1, None)]),
            ("fmov", vec![fs0.clone(), fd0.clone()]),
            ("fmov", vec![imm(0), fd0.clone()]),
            ("fmov", vec![imm(0), imm(0)]),
            (
                "fmov",
                vec![mem(None, None, 1, Some(Expr::Integer(0))), fs0.clone()],
            ),
            (
                "fmov",
                vec![fs0.clone(), mem(None, None, 1, Some(Expr::Integer(0)))],
            ),
            (
                "fmov",
                vec![
                    mem(Some(e0_r), None, 1, Some(Expr::Integer(1_i128 << 33))),
                    fs0.clone(),
                ],
            ),
            (
                "fmov",
                vec![
                    mem(Some(sp_r), None, 1, Some(Expr::Integer(-1))),
                    fs0.clone(),
                ],
            ),
            ("fadd", vec![fs0.clone()]),
            ("fadd", vec![fs0.clone(), fd0.clone()]),
            ("fadd", vec![imm(0), fd0.clone()]),
            ("fadd", vec![fs0.clone(), fd0.clone(), fs1.clone()]),
            ("fadd", vec![imm(0), fd0.clone(), fs1]),
            ("fmadd", vec![fs0.clone()]),
            (
                "fmadd",
                vec![fd0.clone(), fs0.clone(), fs0.clone(), fs0.clone()],
            ),
            ("fmadd", vec![fs0.clone(), fs0.clone(), fs0.clone(), fs8]),
            ("fcmp", vec![fs0.clone()]),
            ("fcmp", vec![fs0.clone(), fd0.clone()]),
            ("fcmp", vec![imm(0), fd0.clone()]),
            ("fabs", vec![]),
            ("fabs", vec![e0]),
            ("fabs", vec![fs0.clone(), fd0.clone()]),
            ("ftoi", vec![fs0.clone()]),
            ("ftoi", vec![fd0, fs0]),
            (
                "mov",
                vec![
                    mem(Some(d0_r), None, 1, Some(Expr::Symbol(sym))),
                    d0.clone(),
                ],
            ),
            ("mov", vec![mem(Some(bad_r), None, 1, None), d0.clone()]),
            (
                "mov",
                vec![mem(Some(d0_r), Some(bad_r), 1, None), d0.clone()],
            ),
            (
                "mov",
                vec![mem(Some(d0_r), Some(a0_r), 2, None), d0.clone()],
            ),
            ("nop", vec![Operand::Immediate(Expr::Symbol(sym))]),
            ("clr", vec![imm(0)]),
            (
                "mov",
                vec![Operand::Immediate(Expr::Symbol(sym)), d0.clone()],
            ),
            ("mov", vec![bad, d0.clone()]),
            ("mov", vec![mem(Some(fd0_r), None, 1, None), d0]),
        ];
        assert_err_cases(backend, &mut module, err_cases);
    }

    fn assert_hint_err_cases(
        backend: Backend,
        module: &mut AsmModule,
        cases: &[(Hint, &str, Vec<Operand>)],
    ) {
        for (hint, mnem, ops) in cases {
            let id = must(module.intern(mnem));
            let mut insn = Instruction::new(*hint as u32, id);
            insn.operands = ops.clone();
            assert!(
                backend.encode_instruction(module, &insn).is_err(),
                "expected error for ({hint:?}, {mnem}) {ops:?}"
            );
        }
    }

    #[test]
    fn covers_decode_fpu_alignment_and_reserved_bits() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mn10300));
        let invalid_fpu: &[&[u8]] = &[
            &[0xF9, 0xC4, 0x01],
            &[0xF9, 0xC0, 0x21],
            &[0xFB, 0x40, 0x20, 0x01],
            &[0xFB, 0x56, 0x10, 0x00],
            &[0xFB, 0x52, 0x00, 0x10],
            &[0xFB, 0xE0, 0x10, 0x00],
            &[0xFB, 0xE0, 0x01, 0x00],
            &[0xFB, 0x44, 0x00, 0x01],
            &[0xFB, 0xC4, 0x10, 0x00],
            &[0xFB, 0xC4, 0x00, 0x10],
        ];
        for bytes in invalid_fpu {
            let (insn, consumed) = rt_prefix(backend, &mut module, bytes);
            assert_eq!(consumed, 1);
            assert_eq!(must(module.resolve(insn.mnemonic)), "insn8");
        }
    }

    #[test]
    fn covers_auto_width_promotions_for_mov_imm_and_loads() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mn10300));
        let d0 = reg_op(&mut module, "d0");
        let a0 = reg_op(&mut module, "a0");
        let sp_r = reg(&mut module, "sp");
        let sp_u16 = mem(Some(sp_r), None, 1, Some(Expr::Integer(0x100)));
        let sp_u32 = mem(Some(sp_r), None, 1, Some(Expr::Integer(0x1_0000)));
        let sp_overflow = mem(Some(sp_r), None, 1, Some(Expr::Integer(1_i128 << 33)));
        let abs_mid = mem(None, None, 1, Some(Expr::Integer(0x1_0000)));
        let abs_wide = mem(None, None, 1, Some(Expr::Integer(0x0100_0000)));
        let abs_overflow = mem(None, None, 1, Some(Expr::Integer(1_i128 << 33)));

        for (mnem, ops, expected) in [
            ("mov", vec![a0.clone(), d0.clone()], vec![0xF1, 0xD0]),
            (
                "btst",
                vec![imm(0x100), d0.clone()],
                vec![0xFA, 0xEC, 0x00, 0x01],
            ),
            (
                "btst",
                vec![imm(0x1_0000), d0.clone()],
                vec![0xFC, 0xEC, 0x00, 0x00, 0x01, 0x00],
            ),
            ("mov", vec![imm(0x100), d0.clone()], vec![0x2C, 0x00, 0x01]),
            (
                "mov",
                vec![imm(0x1_0000), d0.clone()],
                vec![0xFC, 0xCC, 0x00, 0x00, 0x01, 0x00],
            ),
            ("mov", vec![imm(0x100), a0.clone()], vec![0x24, 0x00, 0x01]),
            (
                "mov",
                vec![imm(0x1_0000), a0.clone()],
                vec![0xFC, 0xDC, 0x00, 0x00, 0x01, 0x00],
            ),
            (
                "mov",
                vec![sp_u16.clone(), d0.clone()],
                vec![0xFA, 0xB4, 0x00, 0x01],
            ),
            (
                "mov",
                vec![sp_u32.clone(), d0.clone()],
                vec![0xFC, 0xB4, 0x00, 0x00, 0x01, 0x00],
            ),
            (
                "mov",
                vec![sp_u16.clone(), a0.clone()],
                vec![0xFA, 0xB0, 0x00, 0x01],
            ),
            (
                "mov",
                vec![sp_u32.clone(), a0.clone()],
                vec![0xFC, 0xB0, 0x00, 0x00, 0x01, 0x00],
            ),
            (
                "movbu",
                vec![sp_u16, d0.clone()],
                vec![0xFA, 0xB8, 0x00, 0x01],
            ),
            (
                "movbu",
                vec![sp_u32, d0.clone()],
                vec![0xFC, 0xB8, 0x00, 0x00, 0x01, 0x00],
            ),
            (
                "mov",
                vec![abs_mid.clone(), d0.clone()],
                vec![0xFD, 0x0E, 0xC0, 0x00, 0x00, 0x01],
            ),
            (
                "mov",
                vec![abs_wide.clone(), d0.clone()],
                vec![0xFC, 0xA4, 0x00, 0x00, 0x00, 0x01],
            ),
            (
                "mov",
                vec![abs_mid, a0.clone()],
                vec![0xFD, 0x0E, 0x80, 0x00, 0x00, 0x01],
            ),
            (
                "mov",
                vec![abs_wide, a0.clone()],
                vec![0xFC, 0xA0, 0x00, 0x00, 0x00, 0x01],
            ),
        ] {
            assert_eq!(enc(backend, &mut module, mnem, ops), expected);
        }

        let ovf_cases: &[(&str, Vec<Operand>)] = &[
            ("btst", vec![imm(1_i128 << 33), d0.clone()]),
            ("mov", vec![imm(1_i128 << 33), d0.clone()]),
            ("mov", vec![imm(1_i128 << 33), a0.clone()]),
            ("mov", vec![sp_overflow.clone(), d0.clone()]),
            ("mov", vec![sp_overflow.clone(), a0.clone()]),
            ("movbu", vec![sp_overflow, d0.clone()]),
            ("mov", vec![abs_overflow.clone(), d0]),
            ("mov", vec![abs_overflow, a0]),
        ];
        assert_err_cases(backend, &mut module, ovf_cases);
    }

    #[test]
    fn covers_auto_width_promotions_for_stores_and_disp() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mn10300));
        let d0 = reg_op(&mut module, "d0");
        let a0_r = reg(&mut module, "a0");
        let a0 = Operand::Register(a0_r);
        let sp_r = reg(&mut module, "sp");
        let sp_u16 = mem(Some(sp_r), None, 1, Some(Expr::Integer(0x100)));
        let sp_u32 = mem(Some(sp_r), None, 1, Some(Expr::Integer(0x1_0000)));
        let sp_overflow = mem(Some(sp_r), None, 1, Some(Expr::Integer(1_i128 << 33)));
        let abs_mid = mem(None, None, 1, Some(Expr::Integer(0x1_0000)));
        let abs_wide = mem(None, None, 1, Some(Expr::Integer(0x0100_0000)));
        let abs_overflow = mem(None, None, 1, Some(Expr::Integer(1_i128 << 33)));

        for (mnem, ops, expected) in [
            (
                "mov",
                vec![d0.clone(), sp_u16.clone()],
                vec![0xFA, 0x91, 0x00, 0x01],
            ),
            (
                "mov",
                vec![d0.clone(), sp_u32.clone()],
                vec![0xFC, 0x91, 0x00, 0x00, 0x01, 0x00],
            ),
            (
                "mov",
                vec![a0.clone(), sp_u16],
                vec![0xFA, 0x90, 0x00, 0x01],
            ),
            (
                "mov",
                vec![a0.clone(), sp_u32],
                vec![0xFC, 0x90, 0x00, 0x00, 0x01, 0x00],
            ),
            (
                "mov",
                vec![d0.clone(), abs_mid.clone()],
                vec![0xFD, 0x1E, 0xC0, 0x00, 0x00, 0x01],
            ),
            (
                "mov",
                vec![d0.clone(), abs_wide.clone()],
                vec![0xFC, 0x81, 0x00, 0x00, 0x00, 0x01],
            ),
            (
                "mov",
                vec![a0.clone(), abs_mid],
                vec![0xFD, 0x1E, 0x80, 0x00, 0x00, 0x01],
            ),
            (
                "mov",
                vec![a0.clone(), abs_wide],
                vec![0xFC, 0x80, 0x00, 0x00, 0x00, 0x01],
            ),
            (
                "mov",
                vec![
                    mem(Some(a0_r), None, 1, Some(Expr::Integer(0x100))),
                    d0.clone(),
                ],
                vec![0xFA, 0x00, 0x00, 0x01],
            ),
            (
                "mov",
                vec![
                    mem(Some(a0_r), None, 1, Some(Expr::Integer(0x1_0000))),
                    d0.clone(),
                ],
                vec![0xFC, 0x00, 0x00, 0x00, 0x01, 0x00],
            ),
        ] {
            assert_eq!(enc(backend, &mut module, mnem, ops), expected);
        }

        let ovf_cases: &[(&str, Vec<Operand>)] = &[
            ("mov", vec![d0.clone(), sp_overflow.clone()]),
            ("mov", vec![a0.clone(), sp_overflow]),
            ("mov", vec![d0.clone(), abs_overflow.clone()]),
            ("mov", vec![a0, abs_overflow]),
            (
                "mov",
                vec![
                    mem(Some(a0_r), None, 1, Some(Expr::Integer(1_i128 << 33))),
                    d0,
                ],
            ),
        ];
        assert_err_cases(backend, &mut module, ovf_cases);
    }

    #[test]
    fn covers_auto_width_promotions_for_alu_immediates() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mn10300));
        let d0 = reg_op(&mut module, "d0");
        let a0 = reg_op(&mut module, "a0");
        let ovf = imm(1_i128 << 33);

        for (mnem, ops, expected) in [
            (
                "add",
                vec![imm(0x100), d0.clone()],
                vec![0xFA, 0xC0, 0x00, 0x01],
            ),
            (
                "add",
                vec![imm(0x1_0000), d0.clone()],
                vec![0xFC, 0xC0, 0x00, 0x00, 0x01, 0x00],
            ),
            (
                "cmp",
                vec![imm(0x100), d0.clone()],
                vec![0xFA, 0xC8, 0x00, 0x01],
            ),
            (
                "cmp",
                vec![imm(0x1_0000), d0.clone()],
                vec![0xFC, 0xC8, 0x00, 0x00, 0x01, 0x00],
            ),
            (
                "and",
                vec![imm(0x100), d0.clone()],
                vec![0xFA, 0xE0, 0x00, 0x01],
            ),
            (
                "and",
                vec![imm(0x1_0000), d0.clone()],
                vec![0xFC, 0xE0, 0x00, 0x00, 0x01, 0x00],
            ),
            (
                "xor",
                vec![imm(0x1_0000), d0.clone()],
                vec![0xFC, 0xE8, 0x00, 0x00, 0x01, 0x00],
            ),
            (
                "asl",
                vec![imm(0x100), d0.clone()],
                vec![0xFD, 0x69, 0xCC, 0x00, 0x01, 0x00],
            ),
            (
                "add",
                vec![imm(0x100), a0.clone()],
                vec![0xFA, 0xD0, 0x00, 0x01],
            ),
            (
                "add",
                vec![imm(0x1_0000), a0.clone()],
                vec![0xFC, 0xD0, 0x00, 0x00, 0x01, 0x00],
            ),
            (
                "cmp",
                vec![imm(0x100), a0.clone()],
                vec![0xFA, 0xD8, 0x00, 0x01],
            ),
            (
                "cmp",
                vec![imm(0x1_0000), a0.clone()],
                vec![0xFC, 0xD8, 0x00, 0x00, 0x01, 0x00],
            ),
        ] {
            assert_eq!(enc(backend, &mut module, mnem, ops), expected);
        }

        let ovf_cases: &[(&str, Vec<Operand>)] = &[
            ("add", vec![ovf.clone(), d0.clone()]),
            ("sub", vec![ovf.clone(), d0.clone()]),
            ("cmp", vec![ovf.clone(), d0.clone()]),
            ("and", vec![ovf.clone(), d0.clone()]),
            ("xor", vec![ovf.clone(), d0]),
            ("add", vec![ovf.clone(), a0.clone()]),
            ("sub", vec![ovf.clone(), a0.clone()]),
            ("cmp", vec![ovf, a0]),
        ];
        assert_err_cases(backend, &mut module, ovf_cases);
    }

    #[test]
    fn covers_explicit_hint_override_reg_and_unary() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mn10300));
        let d0 = reg_op(&mut module, "d0");
        let d1 = reg_op(&mut module, "d1");
        let a0 = reg_op(&mut module, "a0");
        let a1 = reg_op(&mut module, "a1");
        let sp = reg_op(&mut module, "sp");

        for (hint, mnem, ops, expected) in [
            (
                Hint::PrefixF9,
                "mov",
                vec![d0.clone(), d1.clone()],
                vec![0xF9, 0x08, 0xCD],
            ),
            (
                Hint::PrefixF9,
                "mov",
                vec![a0.clone(), a1.clone()],
                vec![0xF9, 0x08, 0x89],
            ),
            (
                Hint::PrefixF9,
                "mov",
                vec![sp, a0.clone()],
                vec![0xF9, 0xE8, 0x08],
            ),
            (
                Hint::PrefixFB,
                "asl",
                vec![d0.clone()],
                vec![0xFB, 0x69, 0xCC, 0x01],
            ),
            (
                Hint::PrefixF9,
                "extb",
                vec![d0.clone()],
                vec![0xF9, 0x28, 0xCC],
            ),
            (
                Hint::PrefixF9,
                "extbu",
                vec![d0.clone()],
                vec![0xF9, 0x38, 0xCC],
            ),
            (
                Hint::PrefixF9,
                "exth",
                vec![d0.clone()],
                vec![0xF9, 0x48, 0xCC],
            ),
            (
                Hint::PrefixF9,
                "exthu",
                vec![d0.clone()],
                vec![0xF9, 0x58, 0xCC],
            ),
            (Hint::PrefixF9, "cmp", vec![d0, d1], vec![0xF9, 0xD8, 0xCD]),
            (Hint::PrefixF9, "cmp", vec![a0, a1], vec![0xF9, 0xD8, 0x89]),
        ] {
            assert_eq!(enc_hint(backend, &mut module, hint, mnem, ops), expected);
        }
    }

    #[test]
    fn covers_explicit_hint_override_indexed_mem() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mn10300));
        let d0_r = reg(&mut module, "d0");
        let d1 = reg_op(&mut module, "d1");
        let a0_r = reg(&mut module, "a0");
        let a1 = reg_op(&mut module, "a1");
        let idx_d0_a0 = mem(Some(a0_r), Some(d0_r), 1, None);

        for (mnem, ops, expected) in [
            (
                "mov",
                vec![idx_d0_a0.clone(), d1.clone()],
                vec![0xFB, 0x8E, 0xC8, 0xD0],
            ),
            (
                "mov",
                vec![idx_d0_a0.clone(), a1.clone()],
                vec![0xFB, 0x8E, 0xC8, 0x90],
            ),
            (
                "movbu",
                vec![idx_d0_a0.clone(), d1.clone()],
                vec![0xFB, 0xAE, 0xC8, 0xD0],
            ),
            (
                "movhu",
                vec![idx_d0_a0.clone(), d1.clone()],
                vec![0xFB, 0xCE, 0xC8, 0xD0],
            ),
            (
                "mov",
                vec![d1.clone(), idx_d0_a0.clone()],
                vec![0xFB, 0x9E, 0xC8, 0xD0],
            ),
            (
                "mov",
                vec![a1, idx_d0_a0.clone()],
                vec![0xFB, 0x9E, 0xC8, 0x90],
            ),
            (
                "movbu",
                vec![d1.clone(), idx_d0_a0.clone()],
                vec![0xFB, 0xBE, 0xC8, 0xD0],
            ),
            ("movhu", vec![d1, idx_d0_a0], vec![0xFB, 0xDE, 0xC8, 0xD0]),
        ] {
            assert_eq!(
                enc_hint(backend, &mut module, Hint::PrefixFB, mnem, ops),
                expected
            );
        }
    }

    #[test]
    fn covers_edge_auto_and_incompatible_hint_errors() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mn10300));
        let d0 = reg_op(&mut module, "d0");
        let a0_r = reg(&mut module, "a0");
        let e0_r = reg(&mut module, "e0");
        let e0 = Operand::Register(e0_r);
        let e1 = reg_op(&mut module, "e1");
        let e2 = reg_op(&mut module, "e2");
        let e3 = reg_op(&mut module, "e3");
        let sp_r = reg(&mut module, "sp");
        let sp = Operand::Register(sp_r);
        let xr1 = reg_op(&mut module, "xr1");
        let fs0 = reg_op(&mut module, "fs0");
        let addr_disp = mem(Some(a0_r), None, 1, Some(Expr::Integer(4)));
        let ext_disp = mem(Some(e0_r), None, 1, Some(Expr::Integer(4)));
        let stack_disp = mem(Some(sp_r), None, 1, Some(Expr::Integer(4)));
        let abs_4 = mem(None, None, 1, Some(Expr::Integer(4)));

        let auto_errs: &[(&str, Vec<Operand>)] = &[
            ("flxx", vec![]),
            ("fbxx", vec![]),
            ("jmp", vec![addr_disp.clone()]),
            ("calls", vec![addr_disp.clone()]),
            ("bset", vec![d0.clone(), addr_disp]),
            ("mov", vec![ext_disp.clone(), sp.clone()]),
            ("mov", vec![sp.clone(), ext_disp.clone()]),
            ("udfu1", vec![]),
            ("udfu16", vec![]),
            ("udf0a", vec![]),
            ("asr_lsr", vec![e0.clone(), e1.clone(), e2, e3]),
        ];
        assert_err_cases(backend, &mut module, auto_errs);

        let hint_errs: &[(Hint, &str, Vec<Operand>)] = &[
            (Hint::Base, "jmp", vec![mem(Some(a0_r), None, 1, None)]),
            (Hint::Base, "jmp", vec![imm(0)]),
            (Hint::Base, "calls", vec![mem(Some(a0_r), None, 1, None)]),
            (Hint::Base, "calls", vec![imm(0)]),
            (Hint::Base, "call", vec![imm(0), imm(0), imm(0)]),
            (Hint::Base, "dcpf", vec![ext_disp.clone()]),
            (Hint::Base, "bset", vec![imm(1), abs_4.clone()]),
            (Hint::Base, "mov", vec![e0.clone(), e1.clone()]),
            (Hint::Base, "mov", vec![xr1.clone(), e0.clone()]),
            (Hint::Base, "mov", vec![e0.clone(), xr1]),
            (Hint::Base, "mov", vec![ext_disp.clone(), e1]),
            (Hint::Base, "mov", vec![stack_disp.clone(), e0.clone()]),
            (Hint::Base, "mov", vec![abs_4, e0.clone()]),
            (Hint::Base, "udfu00", vec![imm(0), d0]),
            (Hint::Base, "add", vec![imm(0), sp]),
            (Hint::Base, "movu", vec![imm(0), e0]),
            (Hint::Base, "fmov", vec![ext_disp, fs0.clone()]),
            (Hint::Base, "fmov", vec![stack_disp, fs0]),
        ];
        assert_hint_err_cases(backend, &mut module, hint_errs);
    }
}
