#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod codec;
pub mod tables;

pub use tables::{
    AluBinOp, DEFAULT_MODE, ELF_FLAGS_KV3_V1, ELF_FLAGS_KV3_V2, EU_ALL, EU_ALU, EU_BCU, EU_EXT,
    EU_LSU, EU_MAU, FpBinOp, KVX_FORMS, LoadOp, MauIntOp, NamedSfr, PARALLEL_BIT, RAW_FORMS,
    RegWidth, Revision, STRUCTURED_FORMS, ScaledAluOp, StoreOp, branch_cond_name, fp_cond_name,
    fp_rounding_name, int_cond_name, parse_branch_cond, parse_fp_cond, parse_fp_rounding,
    parse_int_cond, parse_sfr, sfr_name,
};

use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, FamilyMetadata, Instruction, IsaFamily, Result, StaticInstructionDef,
    TableProvenance, TargetBackend,
};

/// Total number of KVX instruction forms exposed by this backend (`STRUCTURED_FORMS + RAW_FORMS`).
pub const INSTRUCTION_FORMS: usize = STRUCTURED_FORMS + RAW_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "docs/provenance/cleanroom/kvx.toml and be/asm/kvx/AUDIT.md",
        license: "Clean-room black-box neutral facts only (cleanroom-black-box)",
        baseline: "kv3-v1 / kv3-2 cleanroom-black-box (2026-12-04)",
    },
    TableProvenance {
        source: "Stratum first-party Rust implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "docs/provenance/backends/families.json",
    },
];

/// Static metadata describing the KVX target backend.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Kvx,
    aliases: &["kvx", "kv3", "kv3-1", "kv3-v1", "kv3-2", "kv3-v2"],
    modes: &["kv3-v1", "kv3-v2"],
    features: &["kv3-v1-base", "kv3-v2-base", "kv3-1", "kv3-2"],
    operand_kinds: &[
        "register",
        "immediate",
        "expression",
        "memory",
        "condition_code",
        "opaque",
    ],
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Fixed-byte zero-operand KVX seed definitions for static inspection.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 1,
        mnemonic: "nop",
        operands: &[],
        little: &0x7f03_f000_u32.to_le_bytes(),
        big: None,
    },
    StaticInstructionDef {
        opcode: 2,
        mnemonic: "ret",
        operands: &[],
        little: &0x0fd0_0000_u32.to_le_bytes(),
        big: None,
    },
    StaticInstructionDef {
        opcode: 3,
        mnemonic: "rfe",
        operands: &[],
        little: &0x0fd4_0000_u32.to_le_bytes(),
        big: None,
    },
    StaticInstructionDef {
        opcode: 4,
        mnemonic: "await",
        operands: &[],
        little: &0x0fa0_0000_u32.to_le_bytes(),
        big: None,
    },
    StaticInstructionDef {
        opcode: 5,
        mnemonic: "barrier",
        operands: &[],
        little: &0x0fac_0000_u32.to_le_bytes(),
        big: None,
    },
    StaticInstructionDef {
        opcode: 6,
        mnemonic: "sleep",
        operands: &[],
        little: &0x0fa4_0000_u32.to_le_bytes(),
        big: None,
    },
    StaticInstructionDef {
        opcode: 7,
        mnemonic: "stop",
        operands: &[],
        little: &0x0fa8_0000_u32.to_le_bytes(),
        big: None,
    },
    StaticInstructionDef {
        opcode: 8,
        mnemonic: "fence",
        operands: &[],
        little: &0x3fcd_0000_u32.to_le_bytes(),
        big: None,
    },
    StaticInstructionDef {
        opcode: 9,
        mnemonic: "d1inval",
        operands: &[],
        little: &0x3f8d_0000_u32.to_le_bytes(),
        big: None,
    },
    StaticInstructionDef {
        opcode: 10,
        mnemonic: "tlbread",
        operands: &[],
        little: &0x0f80_0000_u32.to_le_bytes(),
        big: None,
    },
    StaticInstructionDef {
        opcode: 11,
        mnemonic: "tlbwrite",
        operands: &[],
        little: &0x0f88_0000_u32.to_le_bytes(),
        big: None,
    },
    StaticInstructionDef {
        opcode: 12,
        mnemonic: "tlbprobe",
        operands: &[],
        little: &0x0f84_0000_u32.to_le_bytes(),
        big: None,
    },
    StaticInstructionDef {
        opcode: 13,
        mnemonic: "tlbdinval",
        operands: &[],
        little: &0x0f8c_0000_u32.to_le_bytes(),
        big: None,
    },
    StaticInstructionDef {
        opcode: 14,
        mnemonic: "tlbiinval",
        operands: &[],
        little: &0x0f90_0000_u32.to_le_bytes(),
        big: None,
    },
    StaticInstructionDef {
        opcode: 15,
        mnemonic: "errop",
        operands: &[],
        little: &0x0000_0000_u32.to_le_bytes(),
        big: None,
    },
];

/// KVX assembly [`TargetBackend`] implementation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Backend;

impl Backend {
    /// Returns the target ISA family (`IsaFamily::Kvx`).
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Kvx
    }

    /// Returns the total number of instruction forms supported by this backend.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns the static metadata for KVX.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        METADATA
    }
}

/// Returns the KVX [`Backend`] instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        codec::encode_instruction(module, instruction)
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        codec::decode_instruction(module, bytes)
    }
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "unit tests unwrap known-valid architectural inputs"
)]
mod tests {
    use super::*;
    use alloc::vec;
    use stratum_asm::{Expr, MemoryOperand, Operand, Register};
    use stratum_oir::TargetSpec;

    fn test_module(rev: Revision) -> AsmModule {
        let mut m = AsmModule::from_target_spec(TargetSpec::kvx());
        let mode = m.intern(rev.mode_name()).expect("intern mode");
        m.target_mut().mode = Some(mode);
        m
    }

    fn reg(m: &mut AsmModule, name: &str, class: &str, index: u16) -> Operand {
        Operand::Register(Register {
            name: m.intern(name).expect("intern reg"),
            class: Some(m.intern(class).expect("intern class")),
            index: Some(index),
        })
    }

    #[test]
    fn unit_tables_and_codec_helpers() {
        let b = backend();
        assert_eq!(b.family(), IsaFamily::Kvx);
        assert_eq!(b.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(b.metadata(), METADATA);

        assert_eq!(Revision::Kv3V1.elf_flags(), ELF_FLAGS_KV3_V1);
        assert_eq!(Revision::from_mode("kv3-v1"), Some(Revision::Kv3V1));
        let mut m = test_module(Revision::Kv3V1);
        assert_eq!(
            Revision::from_module(&m).expect("revision"),
            Revision::Kv3V1
        );

        assert_eq!(NamedSfr::Pc.code(), 0);
        assert_eq!(NamedSfr::Pc.name(), "$pc");
        assert_eq!(parse_int_cond("eq"), Some(1));
        assert_eq!(int_cond_name(1), Some("eq"));
        assert_eq!(parse_branch_cond("wnez"), Some(8));
        assert_eq!(branch_cond_name(8), Some("wnez"));
        assert_eq!(parse_fp_rounding("rn"), Some(0));
        assert_eq!(fp_rounding_name(0), Some("rn"));
        assert_eq!(parse_fp_cond("oeq"), Some(2));
        assert_eq!(fp_cond_name(2), Some("oeq"));
        assert_eq!(codec::parse_sfr("$pc"), Some(0));
        assert_eq!(sfr_name(0), Some("$pc"));

        assert_eq!(codec::immx(EU_ALU, 1, false), 1);
        assert_eq!(codec::emit_words(&[1]), 1_u32.to_le_bytes());
        assert_eq!(
            codec::encode_imm_alu(0x6100_0001, 0x12_3456)
                .expect("alu")
                .len(),
            2
        );
        assert_eq!(
            codec::encode_imm_lsu(0x380c_0004, 16).expect("lsu").len(),
            1
        );
        assert_eq!(codec::encode_imm_mau(0x4400_0001, 5).expect("mau").len(), 1);
        assert_eq!(codec::encode_make(0, 0x12_3456).expect("make").len(), 2);
        assert_eq!(codec::encode_word_disp(-16, 17).expect("disp"), 0x1fffc);

        assert_eq!(codec::parse_gpr("$r0"), Some(0));
        assert_eq!(codec::parse_gpr_pair("$r0r1"), Some(0));
        assert_eq!(codec::parse_gpr_quad("$r0r1r2r3"), Some(0));
        for (name, expected) in [("$r0", 0), ("$r0r1", 0), ("$r0r1r2r3", 0), ("$pc", 0)] {
            let r = Register {
                name: m.intern(name).expect("intern"),
                class: None,
                index: None,
            };
            assert_eq!(
                codec::parse_register_operand(&m, &r, None).expect("parse reg"),
                expected
            );
        }
    }

    #[test]
    fn unit_encode_and_decode_pipeline() {
        let b = backend();
        let mut m = test_module(Revision::Kv3V1);

        // Raw transport, BCU extra, wrapped32, FP rounding, scalar imm, IMMX, memory & cache
        let mut insns: Vec<(&str, Vec<Operand>)> = vec![
            ("insn32", vec![Operand::Immediate(Expr::Integer(0x1234))]),
            (
                "set",
                vec![reg(&mut m, "$pc", "sfr", 0), reg(&mut m, "$r1", "gpr", 1)],
            ),
            (
                "compw.eq",
                vec![
                    reg(&mut m, "$r1", "gpr", 1),
                    reg(&mut m, "$r2", "gpr", 2),
                    Operand::Immediate(Expr::Integer(0x1234_5678)),
                ],
            ),
            (
                "faddw.rn.s",
                vec![
                    reg(&mut m, "$r1", "gpr", 1),
                    reg(&mut m, "$r2", "gpr", 2),
                    reg(&mut m, "$r3", "gpr", 3),
                ],
            ),
            (
                "sllw",
                vec![
                    reg(&mut m, "$r1", "gpr", 1),
                    reg(&mut m, "$r2", "gpr", 2),
                    Operand::Immediate(Expr::Integer(4)),
                ],
            ),
            (
                "make",
                vec![
                    reg(&mut m, "$r2", "gpr", 2),
                    Operand::Immediate(Expr::Integer(0x12_3456)),
                ],
            ),
            ("scall", vec![Operand::Immediate(Expr::Integer(8))]),
        ];
        let mut mem = MemoryOperand::new();
        mem.base = Some(Register {
            name: m.intern("$r1").expect("base"),
            class: Some(m.intern("gpr").expect("cls")),
            index: Some(1),
        });
        mem.displacement = Some(Expr::Integer(16));
        insns.push((
            "lq",
            vec![
                reg(&mut m, "$r4r5", "gpr_pair", 4),
                Operand::Memory(mem.clone()),
            ],
        ));
        insns.push(("dtouchl", vec![Operand::Memory(mem)]));

        for (mnem, ops) in insns {
            let mut insn = Instruction::new(0, m.intern(mnem).expect("mnem"));
            insn.operands = ops;
            let bytes = b.encode_instruction(&m, &insn).expect("encode");
            let _ = b.decode_instruction(&mut m, &bytes).expect("decode");
        }
    }
}
