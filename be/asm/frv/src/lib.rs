#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod codec;

use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, FamilyMetadata, Instruction, IsaFamily, Result, StaticInstructionDef,
    TableProvenance, TargetBackend,
};

const SPEC_PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Fujitsu FR-V neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "2026-12-01; clean-room 32-bit big-endian VLIW FR-V ISA specification covering integer ALU, loads/stores, system/SPR/cache/TLB, control flow, traps, condition checks, predicated ops, floating-point, media SIMD, and coprocessor forms",
    },
    TableProvenance {
        source: "Stratum first-party FR-V backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "2026-12-01; structured 32-bit big-endian VLIW FR-V encoder/decoder plus raw insn32/insn8 preservation fallback",
    },
];

/// Total number of structured FR-V instruction forms plus `insn32` and `insn8` raw fallbacks.
pub const INSTRUCTION_FORMS: usize = codec::TOTAL_INSTRUCTION_FORMS;

/// Representative smoke-test instruction definitions for the FR-V backend.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x8088_0000,
        mnemonic: "nop",
        operands: &[],
        little: &[0x80, 0x88, 0x00, 0x00],
        big: Some(&[0x80, 0x88, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0x0088_0000,
        mnemonic: "nop.p",
        operands: &[],
        little: &[0x00, 0x88, 0x00, 0x00],
        big: Some(&[0x00, 0x88, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0xC03A_4000,
        mnemonic: "ret",
        operands: &[],
        little: &[0xC0, 0x3A, 0x40, 0x00],
        big: Some(&[0xC0, 0x3A, 0x40, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0x800C_0F80,
        mnemonic: "bar",
        operands: &[],
        little: &[0x80, 0x0C, 0x0F, 0x80],
        big: Some(&[0x80, 0x0C, 0x0F, 0x80]),
    },
    StaticInstructionDef {
        opcode: 0x800C_0FC0,
        mnemonic: "membar",
        operands: &[],
        little: &[0x80, 0x0C, 0x0F, 0xC0],
        big: Some(&[0x80, 0x0C, 0x0F, 0xC0]),
    },
    StaticInstructionDef {
        opcode: 0x81E4_0340,
        mnemonic: "fnop",
        operands: &[],
        little: &[0x81, 0xE4, 0x03, 0x40],
        big: Some(&[0x81, 0xE4, 0x03, 0x40]),
    },
    StaticInstructionDef {
        opcode: 0xFFEE_0EC0,
        mnemonic: "mnop",
        operands: &[],
        little: &[0xFF, 0xEE, 0x0E, 0xC0],
        big: Some(&[0xFF, 0xEE, 0x0E, 0xC0]),
    },
];

/// Metadata for the structured FR-V backend.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Frv,
    aliases: &["frv", "frv-unknown-elf"],
    modes: &["frv"],
    features: &[
        "big-endian",
        "fixed-32",
        "vliw-packing",
        "predicated",
        "floating-point",
        "media-simd",
        "coprocessor",
        "raw-fallback",
    ],
    operand_kinds: &[
        "general-register",
        "floating-point-register",
        "coprocessor-register",
        "accumulator",
        "accumulator-guard",
        "condition-code",
        "special-purpose-register",
        "memory-indexed",
        "memory-displacement",
        "immediate",
        "raw-word",
        "raw-byte",
    ],
    provenance: SPEC_PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// FR-V structured assembly backend.
#[derive(Debug, Clone, Copy, Default)]
pub struct Backend;

impl Backend {
    /// Creates the FR-V backend.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Returns the target family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Frv
    }

    /// Returns the declared instruction form count.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns the FR-V backend metadata.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        METADATA
    }
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        codec::encode(module, instruction)
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        codec::decode(module, bytes)
    }
}

/// Returns the FR-V backend.
#[must_use]
pub const fn backend() -> Backend {
    Backend::new()
}

#[cfg(test)]
mod tests {
    use super::codec::{FCONDS, FIXED_INSNS, Form, ICONDS, INDEXED_SPRS, RegClass, SINGLE_SPRS};
    use super::{Backend, INSTRUCTION_FORMS, INSTRUCTIONS, METADATA, backend};
    use alloc::{format, string::String, vec, vec::Vec};
    use stratum_asm::{
        AsmModule, AsmTarget, Expr, Instruction, IsaFamily, MemoryOperand, Operand, Register,
        TargetBackend,
    };

    fn reg(module: &mut AsmModule, name: &str) -> Register {
        Register {
            name: module.intern(name).unwrap(),
            class: None,
            index: None,
        }
    }

    fn reg_op(module: &mut AsmModule, name: &str) -> Operand {
        Operand::Register(reg(module, name))
    }

    fn class_reg(module: &mut AsmModule, class: RegClass, idx: u32) -> Operand {
        let name = match class {
            RegClass::Gr => format!("gr{idx}"),
            RegClass::Fr => format!("fr{idx}"),
            RegClass::Cpr => format!("cpr{idx}"),
            RegClass::Acc => format!("acc{idx}"),
            RegClass::Accg => format!("accg{idx}"),
            RegClass::Icc => format!("icc{}", idx & 3),
            RegClass::Fcc => format!("fcc{}", idx & 3),
            RegClass::Cc => format!("cc{}", idx & 7),
        };
        reg_op(module, &name)
    }

    fn imm(v: i128) -> Operand {
        Operand::Immediate(Expr::Integer(v))
    }

    fn mem_idx(module: &mut AsmModule, base: &str, index: &str) -> Operand {
        Operand::Memory(MemoryOperand {
            base: Some(reg(module, base)),
            index: Some(reg(module, index)),
            scale: 1,
            displacement: None,
        })
    }

    fn mem_disp(module: &mut AsmModule, base: &str, disp: i128) -> Operand {
        Operand::Memory(MemoryOperand {
            base: Some(reg(module, base)),
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(disp)),
        })
    }

    fn encode_insn(
        backend: Backend,
        module: &mut AsmModule,
        mnemonic: &str,
        operands: Vec<Operand>,
    ) -> Vec<u8> {
        let mut insn = Instruction::new(0, module.intern(mnemonic).unwrap());
        insn.operands = operands;
        backend.encode_instruction(module, &insn).unwrap()
    }

    fn rt_bytes(backend: Backend, module: &mut AsmModule, bytes: &[u8]) -> Instruction {
        let (mut insn, consumed) = backend.decode_instruction(module, bytes).unwrap().unwrap();
        assert_eq!(consumed, bytes.len());
        insn.encoding = None;
        assert_eq!(backend.encode_instruction(module, &insn).unwrap(), bytes);
        insn
    }

    #[expect(
        clippy::too_many_lines,
        reason = "constructs representative operands for every FR-V instruction form"
    )]
    fn sample_operands(module: &mut AsmModule, form: Form) -> Vec<Operand> {
        match form {
            Form::Alu3Gr => vec![
                reg_op(module, "gr4"),
                reg_op(module, "gr8"),
                reg_op(module, "gr12"),
            ],
            Form::Alu3GrIcc => vec![
                reg_op(module, "gr4"),
                reg_op(module, "gr8"),
                reg_op(module, "gr12"),
                class_reg(module, RegClass::Icc, 2),
            ],
            Form::Alu2GrIcc => vec![
                reg_op(module, "gr5"),
                reg_op(module, "gr9"),
                reg_op(module, "icc3"),
            ],
            Form::Alu2GrJk | Form::Alu2GrIj => {
                vec![reg_op(module, "gr6"), reg_op(module, "gr10")]
            }
            Form::ImmS12Gr => vec![reg_op(module, "gr3"), imm(-42), reg_op(module, "gr7")],
            Form::ImmS10GrIcc => vec![
                reg_op(module, "gr3"),
                imm(-123),
                reg_op(module, "gr7"),
                reg_op(module, "icc1"),
            ],
            Form::SetU16 => vec![imm(0xABCD), reg_op(module, "gr14")],
            Form::SetS16 => vec![imm(-12345), reg_op(module, "gr15")],
            Form::LdIdx(rc) => vec![mem_idx(module, "gr4", "gr8"), class_reg(module, rc, 12)],
            Form::StIdx(rc) => vec![class_reg(module, rc, 12), mem_idx(module, "gr4", "gr8")],
            Form::LdImm(rc) => vec![mem_disp(module, "gr4", -64), class_reg(module, rc, 12)],
            Form::StImm(rc) => vec![class_reg(module, rc, 12), mem_disp(module, "gr4", 64)],
            Form::MemIdxOnly | Form::JmpIdx => vec![mem_idx(module, "gr5", "gr6")],
            Form::MemIdxU1 => vec![mem_idx(module, "gr5", "gr6"), imm(1)],
            Form::MovGs => vec![reg_op(module, "gr9"), reg_op(module, "lr")],
            Form::MovSg => vec![reg_op(module, "psr"), reg_op(module, "gr9")],
            Form::MovFg => vec![reg_op(module, "fr8"), reg_op(module, "gr4")],
            Form::MovGf => vec![reg_op(module, "gr4"), reg_op(module, "fr8")],
            Form::Lra => vec![
                reg_op(module, "gr2"),
                reg_op(module, "gr3"),
                imm(1),
                imm(0),
                imm(1),
            ],
            Form::Tlbpr => vec![reg_op(module, "gr2"), reg_op(module, "gr3"), imm(1), imm(1)],
            Form::GrGrU1 => vec![reg_op(module, "gr2"), reg_op(module, "gr3"), imm(1)],
            Form::GrIOnly => vec![reg_op(module, "gr11")],
            Form::ZeroOp => Vec::new(),
            Form::Rei => vec![imm(9)],
            Form::Rett => vec![imm(1)],
            Form::Call24 => vec![imm(-1024)],
            Form::JmpImm => vec![mem_disp(module, "gr2", -16)],
            Form::Bctrlr => vec![imm(1), imm(3)],
            Form::RegKOnly(rc) => vec![class_reg(module, rc, 16)],
            Form::Cr3 => vec![
                class_reg(module, RegClass::Cc, 1),
                class_reg(module, RegClass::Cc, 2),
                class_reg(module, RegClass::Cc, 5),
            ],
            Form::Cr2 => vec![reg_op(module, "cc3"), reg_op(module, "cc6")],
            Form::Pred3(c1, c2, c3) => vec![
                class_reg(module, c1, 4),
                class_reg(module, c2, 8),
                class_reg(module, c3, 2),
                reg_op(module, "cc5"),
                imm(1),
            ],
            Form::Pred2Jk(c1, c2) | Form::Pred2Kj(c1, c2) => vec![
                class_reg(module, c1, 4),
                class_reg(module, c2, 8),
                reg_op(module, "cc4"),
                imm(0),
            ],
            Form::PredLd(rc) => vec![
                mem_idx(module, "gr4", "gr8"),
                class_reg(module, rc, 12),
                reg_op(module, "cc7"),
                imm(1),
            ],
            Form::PredSt(rc) => vec![
                class_reg(module, rc, 12),
                mem_idx(module, "gr4", "gr8"),
                reg_op(module, "cc6"),
                imm(0),
            ],
            Form::PredJmp(_) => vec![mem_idx(module, "gr4", "gr8"), reg_op(module, "cc2"), imm(1)],
            Form::PredImmU(bits) => vec![
                reg_op(module, "fr4"),
                imm((1_i128 << bits) - 1),
                reg_op(module, "fr8"),
                reg_op(module, "cc1"),
                imm(1),
            ],
            Form::Ope3(c1, c2, c3) => vec![
                class_reg(module, c1, 4),
                class_reg(module, c2, 8),
                class_reg(module, c3, 2),
            ],
            Form::Ope2Jk(c1, c2) | Form::Ope2Ik(c1, c2) => {
                vec![class_reg(module, c1, 4), class_reg(module, c2, 8)]
            }
            Form::OpeImmU(c1, bits) => vec![
                class_reg(module, c1, 4),
                imm((1_i128 << bits) - 1),
                reg_op(module, "fr8"),
            ],
            Form::OpeImmS6 => vec![reg_op(module, "acc4"), imm(-17), reg_op(module, "fr8")],
            Form::MhSetS12 => vec![imm(-1025), reg_op(module, "fr12")],
            Form::MhSetS5 => vec![imm(-16), reg_op(module, "fr12")],
            Form::Mclracc => vec![reg_op(module, "acc8"), imm(1)],
            Form::Cop => vec![
                imm(45),
                reg_op(module, "cpr4"),
                reg_op(module, "cpr8"),
                reg_op(module, "cpr12"),
            ],
        }
    }

    #[test]
    fn metadata_and_smoke_table_match_encoder() {
        let backend = backend();
        assert_eq!(Backend::new().family(), IsaFamily::Frv);
        assert_eq!(Backend.family(), IsaFamily::Frv);
        assert_eq!(backend.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(backend.metadata(), METADATA);
        const {
            assert!(INSTRUCTION_FORMS > 1);
            assert!(METADATA.instruction_forms == INSTRUCTION_FORMS);
            assert!(!INSTRUCTIONS.is_empty());
        }

        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Frv));
        for def in INSTRUCTIONS {
            let bytes = encode_insn(backend, &mut module, def.mnemonic, Vec::new());
            assert_eq!(bytes, def.little);
            assert_eq!(Some(bytes.as_slice()), def.big);
            assert_eq!(u32::from_be_bytes(bytes.try_into().unwrap()), def.opcode);
        }
    }

    #[test]
    fn round_trips_every_fixed_instruction_packed_and_unpacked() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Frv));

        for &desc in FIXED_INSNS {
            for packed in [false, true] {
                let mnem = if packed {
                    format!("{}.p", desc.mnemonic)
                } else {
                    String::from(desc.mnemonic)
                };
                let ops = sample_operands(&mut module, desc.form);
                let bytes = encode_insn(backend, &mut module, &mnem, ops);
                assert_eq!(bytes.len(), 4);
                let decoded = rt_bytes(backend, &mut module, &bytes);
                assert_eq!(module.resolve(decoded.mnemonic).unwrap(), mnem);
            }
        }
    }

    #[test]
    fn round_trips_every_alias_and_register_alias_and_spr() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Frv));

        let alias_cases: Vec<(&str, Vec<Operand>, &str)> = vec![
            (
                "cmp",
                vec![
                    reg_op(&mut module, "sp"),
                    reg_op(&mut module, "fp"),
                    reg_op(&mut module, "icc1"),
                ],
                "subcc",
            ),
            (
                "cmpi",
                vec![
                    reg_op(&mut module, "gr5"),
                    imm(-12),
                    reg_op(&mut module, "icc2"),
                ],
                "subicc",
            ),
            (
                "mov",
                vec![reg_op(&mut module, "gr3"), reg_op(&mut module, "gr4")],
                "ori",
            ),
            ("nop", Vec::new(), "ori"),
            ("nop.p", Vec::new(), "ori.p"),
            ("ret", Vec::new(), "bralr"),
            ("ret.p", Vec::new(), "bralr.p"),
            (
                "ccmp",
                vec![
                    reg_op(&mut module, "gr1"),
                    reg_op(&mut module, "gr2"),
                    reg_op(&mut module, "cc4"),
                    imm(1),
                ],
                "csubcc",
            ),
            (
                "cmov",
                vec![
                    reg_op(&mut module, "gr1"),
                    reg_op(&mut module, "gr2"),
                    reg_op(&mut module, "cc5"),
                    imm(0),
                ],
                "cor",
            ),
            ("mnop", Vec::new(), "mclracc"),
            ("mnop.p", Vec::new(), "mclracc.p"),
        ];

        for (mnem, ops, canonical) in alias_cases {
            let bytes = encode_insn(backend, &mut module, mnem, ops);
            let decoded = rt_bytes(backend, &mut module, &bytes);
            assert_eq!(module.resolve(decoded.mnemonic).unwrap(), canonical);
        }

        // Named single SPRs, indexed SPRs, and numeric SPRs
        for &(num, name) in SINGLE_SPRS {
            let ops1 = vec![reg_op(&mut module, "gr3"), reg_op(&mut module, name)];
            let b1 = encode_insn(backend, &mut module, "movgs", ops1);
            let ops2 = vec![reg_op(&mut module, "gr3"), imm(i128::from(num))];
            let b2 = encode_insn(backend, &mut module, "movgs", ops2);
            assert_eq!(b1, b2);
            let _ = rt_bytes(backend, &mut module, &b1);
        }
        for &(base, count, prefix) in INDEXED_SPRS {
            for offset in [0, count - 1] {
                let name = format!("{prefix}{offset}");
                let ops1 = vec![reg_op(&mut module, &name), reg_op(&mut module, "gr5")];
                let b1 = encode_insn(backend, &mut module, "movsg", ops1);
                let ops2 = vec![imm(i128::from(base + offset)), reg_op(&mut module, "gr5")];
                let b2 = encode_insn(backend, &mut module, "movsg", ops2);
                assert_eq!(b1, b2);
                let _ = rt_bytes(backend, &mut module, &b1);
            }
        }
        // Unnamed numeric SPRs (below the lowest indexed base and above the highest) -> round-trip as immediate
        for spr_num in [0x005, 0x0FFF] {
            let ops = vec![reg_op(&mut module, "gr1"), imm(spr_num)];
            let unnamed = encode_insn(backend, &mut module, "movgs", ops);
            let decoded = rt_bytes(backend, &mut module, &unnamed);
            assert_eq!(decoded.operands.get(1), Some(&imm(spr_num)));
        }

        // Verify setlos sign-extended 32-bit negative representations and tlbpr ae in [0, 7].
        let ops = vec![imm(0xFFFF_E000), reg_op(&mut module, "gr3")];
        let setlos_neg = encode_insn(backend, &mut module, "setlos", ops);
        assert_eq!(setlos_neg, [0x86, 0xFC, 0xE0, 0x00]);
        let ops = vec![
            reg_op(&mut module, "gr0"),
            reg_op(&mut module, "gr0"),
            imm(7),
            imm(1),
        ];
        let tlbpr_ae7 = encode_insn(backend, &mut module, "tlbpr", ops);
        assert_eq!(tlbpr_ae7, [0x9E, 0x0C, 0x09, 0x00]);
        let _ = rt_bytes(backend, &mut module, &tlbpr_ae7);
    }

    fn assert_rt_mnemonic(backend: Backend, module: &mut AsmModule, mnem: &str, ops: Vec<Operand>) {
        let bytes = encode_insn(backend, module, mnem, ops);
        let decoded = rt_bytes(backend, module, &bytes);
        assert_eq!(module.resolve(decoded.mnemonic).unwrap(), mnem);
    }

    #[test]
    fn round_trips_every_integer_conditional_family_across_all_16_conditions() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Frv));

        for (i, &ic) in ICONDS.iter().enumerate() {
            let is_no = i == 0;
            let is_ra = i == 8;

            let ops = if is_no {
                Vec::new()
            } else if is_ra {
                vec![imm(-64)]
            } else {
                vec![reg_op(&mut module, "icc2"), imm(2), imm(128)]
            };
            assert_rt_mnemonic(backend, &mut module, &format!("b{ic}"), ops);

            let ops = if is_no || is_ra {
                Vec::new()
            } else {
                vec![reg_op(&mut module, "icc1"), imm(3)]
            };
            assert_rt_mnemonic(backend, &mut module, &format!("b{ic}lr"), ops);

            let ops = if is_no {
                Vec::new()
            } else if is_ra {
                vec![imm(1)]
            } else {
                vec![reg_op(&mut module, "icc3"), imm(1), imm(2)]
            };
            assert_rt_mnemonic(backend, &mut module, &format!("bc{ic}lr"), ops);

            let ops = if is_no {
                Vec::new()
            } else if is_ra {
                vec![reg_op(&mut module, "gr3"), reg_op(&mut module, "gr4")]
            } else {
                vec![
                    reg_op(&mut module, "icc2"),
                    reg_op(&mut module, "gr3"),
                    reg_op(&mut module, "gr4"),
                ]
            };
            assert_rt_mnemonic(backend, &mut module, &format!("t{ic}"), ops);

            let ops = if is_no {
                Vec::new()
            } else if is_ra {
                vec![reg_op(&mut module, "gr3"), imm(-4)]
            } else {
                vec![
                    reg_op(&mut module, "icc1"),
                    reg_op(&mut module, "gr3"),
                    imm(16),
                ]
            };
            assert_rt_mnemonic(backend, &mut module, &format!("ti{ic}"), ops);

            let ops = if is_no || is_ra {
                vec![reg_op(&mut module, "cc5")]
            } else {
                vec![reg_op(&mut module, "icc3"), reg_op(&mut module, "cc6")]
            };
            assert_rt_mnemonic(backend, &mut module, &format!("ck{ic}"), ops);

            let ops = if is_no || is_ra {
                vec![
                    reg_op(&mut module, "cc7"),
                    reg_op(&mut module, "cc4"),
                    imm(1),
                ]
            } else {
                vec![
                    reg_op(&mut module, "icc0"),
                    reg_op(&mut module, "cc4"),
                    reg_op(&mut module, "cc5"),
                    imm(0),
                ]
            };
            assert_rt_mnemonic(backend, &mut module, &format!("cck{ic}.p"), ops);
        }
    }

    #[test]
    fn round_trips_every_fp_conditional_family_across_all_16_conditions() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Frv));

        for (i, &fc) in FCONDS.iter().enumerate() {
            let is_no = i == 0;
            let is_ra = i == 15;

            let ops = if is_no {
                Vec::new()
            } else if is_ra {
                vec![imm(32)]
            } else {
                vec![reg_op(&mut module, "fcc1"), imm(1), imm(-32)]
            };
            assert_rt_mnemonic(backend, &mut module, &format!("fb{fc}"), ops);

            let ops = if is_no || is_ra {
                Vec::new()
            } else {
                vec![reg_op(&mut module, "fcc2"), imm(2)]
            };
            assert_rt_mnemonic(backend, &mut module, &format!("fb{fc}lr"), ops);

            let ops = if is_no {
                Vec::new()
            } else if is_ra {
                vec![imm(0)]
            } else {
                vec![reg_op(&mut module, "fcc3"), imm(1), imm(0)]
            };
            assert_rt_mnemonic(backend, &mut module, &format!("fcb{fc}lr"), ops);

            let ops = if is_no {
                Vec::new()
            } else if is_ra {
                vec![reg_op(&mut module, "gr2"), reg_op(&mut module, "gr5")]
            } else {
                vec![
                    reg_op(&mut module, "fcc0"),
                    reg_op(&mut module, "gr2"),
                    reg_op(&mut module, "gr5"),
                ]
            };
            assert_rt_mnemonic(backend, &mut module, &format!("ft{fc}"), ops);

            let ops = if is_no {
                Vec::new()
            } else if is_ra {
                vec![reg_op(&mut module, "gr2"), imm(8)]
            } else {
                vec![
                    reg_op(&mut module, "fcc2"),
                    reg_op(&mut module, "gr2"),
                    imm(-8),
                ]
            };
            assert_rt_mnemonic(backend, &mut module, &format!("fti{fc}"), ops);

            let ops = if is_no || is_ra {
                vec![reg_op(&mut module, "cc2")]
            } else {
                vec![reg_op(&mut module, "fcc1"), reg_op(&mut module, "cc3")]
            };
            assert_rt_mnemonic(backend, &mut module, &format!("fck{fc}"), ops);

            let ops = if is_no || is_ra {
                vec![
                    reg_op(&mut module, "cc0"),
                    reg_op(&mut module, "cc1"),
                    imm(1),
                ]
            } else {
                vec![
                    reg_op(&mut module, "fcc3"),
                    reg_op(&mut module, "cc1"),
                    reg_op(&mut module, "cc2"),
                    imm(0),
                ]
            };
            assert_rt_mnemonic(backend, &mut module, &format!("cfck{fc}.p"), ops);
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exhaustive FR-V reserved bit pattern fallback table"
    )]
    #[test]
    fn decodes_raw_fallbacks_for_short_slices_and_reserved_bit_patterns() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Frv));

        assert!(
            backend
                .decode_instruction(&mut module, &[])
                .unwrap()
                .is_none()
        );

        // Short slices (1, 2, 3 bytes) fall back to insn8 consuming 1 byte
        for slice in [&[0xAB][..], &[0xCD, 0xEF][..], &[0x12, 0x34, 0x56][..]] {
            let (mut insn, consumed) = backend
                .decode_instruction(&mut module, slice)
                .unwrap()
                .unwrap();
            assert_eq!(consumed, 1);
            assert_eq!(module.resolve(insn.mnemonic).unwrap(), "insn8");
            assert!(!insn.encoding.as_ref().unwrap().canonical);
            insn.encoding = None;
            assert_eq!(
                backend.encode_instruction(&module, &insn).unwrap(),
                vec![*slice.first().unwrap()]
            );
        }

        // Words with reserved/non-zero fixed bits or unassigned opcodes fall back to insn32
        let p = 1_u32 << 31;
        let reserved_words: &[u32] = &[
            p | (1 << 10),                                        // Alu3Gr (add) with icci != 0
            p | (1 << 25) | (0x0C << 6),                          // Alu2GrIcc (cmpb) with rk != 0
            p | (0x01 << 18) | (1 << 12) | (0x06 << 6),           // Alu2GrJk (not) with ri != 0
            p | (0x01 << 18) | (0x16 << 6), // Alu2GrJk (not) with ope >> 4 != 0
            p | (1 << 25) | (0x46 << 18) | (0x05 << 6), // Alu2GrIj (smu) with rk != 0
            p | (0x46 << 18) | (0x15 << 6), // Alu2GrIj (smu) with ope >> 4 != 0
            p | (0x3D << 18) | (1 << 16),   // SetU16 (setlo) with bits 17:16 != 0
            p | (0x3F << 18) | (1 << 16),   // SetS16 (setlos) with bits 17:16 != 0
            p | (1 << 25) | (0x03 << 18) | (0x33 << 6), // MemIdxOnly (itlbi) with rk != 0
            p | (2 << 25) | (0x03 << 18) | (0x39 << 6), // MemIdxU1 (icei) with rk >> 1 != 0
            p | (0x03 << 18) | (1 << 12) | (0x0D << 6), // MovFg with ri != 0
            p | (0x03 << 18) | (1 << 12) | (0x15 << 6), // MovGf with ri != 0
            p | (0x03 << 18) | (0x20 << 6) | 1, // Lra with low 3 bits != 0
            p | (16 << 25) | (0x03 << 18) | (0x24 << 6), // Tlbpr with rk >> 4 != 0
            p | (2 << 25) | (0x03 << 18) | (0x30 << 6), // GrGrU1 (icpl) with rk >> 1 != 0
            p | (1 << 25) | (0x03 << 18) | (0x31 << 6), // GrIOnly (icul) with rk != 0
            p | (0x03 << 18) | (0x31 << 6) | 1, // GrIOnly (icul) with rj != 0
            p | (1 << 25) | (0x03 << 18) | (0x3E << 6), // ZeroOp (bar) with rk != 0
            p | (0x03 << 18) | (1 << 12) | (0x3E << 6), // ZeroOp (bar) with ri != 0
            p | (0x03 << 18) | (0x3E << 6) | 1, // ZeroOp (bar) with rj != 0
            p | (1 << 25) | (0x37 << 18),   // Rei with reserved bit set
            p | (2 << 25) | (0x05 << 18),   // Rett with reserved bit set
            p | (0x0C << 18) | (1 << 6),    // JmpIdx (jmpl) with ope != 0
            p | (1 << 25) | (0x0E << 18) | 0x2000, // Bctrlr with rk != 0
            p | (0x0E << 18) | 0x2001,      // Bctrlr with low 12 bits != 0
            p | (0x0A << 18) | (1 << 12),   // RegKOnly (clrgr) with ri != 0
            p | (0x0A << 18) | 1,           // RegKOnly (clrgr) with rj != 0
            p | (8 << 25) | (0x0A << 18) | (0x08 << 6), // Cr3 (andcr) with rk >> 3 != 0
            p | (0x0A << 18) | (8 << 12) | (0x08 << 6), // Cr3 (andcr) with ri >> 3 != 0
            p | (0x0A << 18) | (0x08 << 6) | 8, // Cr3 (andcr) with rj >> 3 != 0
            p | (8 << 25) | (0x0A << 18) | (0x0B << 6), // Cr2 (notcr) with rk >> 3 != 0
            p | (0x0A << 18) | (1 << 12) | (0x0B << 6), // Cr2 (notcr) with ri != 0
            p | (0x0A << 18) | (0x0B << 6) | 8, // Cr2 (notcr) with rj >> 3 != 0
            p | (4 << 25) | (0x6D << 18) | (2 << 6), // Pred3 Fcc (cfcmps) with rk >> 2 != 0
            p | (0x6B << 18) | (1 << 12),   // Pred2Jk (cfitos) with ri != 0
            p | (0x69 << 18) | (1 << 12) | (2 << 6), // Pred2Kj (cmovfg) with ri != 0
            p | (0x76 << 18) | (2 << 6) | 2, // PredImmU (cmexpdhw) with rj >> 1 != 0
            p | (4 << 25) | (0x79 << 18) | (0x0A << 6), // Ope3 Fcc (fcmps) with rk >> 2 != 0
            p | (0x79 << 18) | (1 << 12),   // Ope2Jk (fitos) with ri != 0
            p | (0x78 << 18) | (0x04 << 6) | 1, // Ope2Ik (maddaccs) with rj != 0
            p | (0x7B << 18) | (0x0A << 6) | 0x10, // OpeImmU (msrlhi) with rj >> 4 != 0
            p | (0x78 << 18) | (1 << 12) | (0x21 << 6), // MhSetS5 (mhsetloh) with ri != 0
            p | (0x78 << 18) | (0x21 << 6) | 0x20, // MhSetS5 (mhsetloh) with rj >> 5 != 0
            p | (0x7B << 18) | (1 << 12) | (0x3B << 6), // Mclracc with ri & 0x1F != 0
            p | (0x7B << 18) | (0x3B << 6) | 1, // Mclracc with rj != 0
            p | (1 << 25) | (0x06 << 18),   // bno with cc_idx != 0
            p | (0x06 << 18) | (1 << 16),   // bno with hint2 != 0
            p | (0x06 << 18) | 1,           // bno with disp != 0
            p | (8 << 27) | (0x06 << 18),   // bra with hint2 != 2
            p | (8 << 27) | (1 << 25) | (0x06 << 18) | (2 << 16), // bra with cc_idx != 0
            p | (0x0E << 18) | 0x4001,      // b<cc>lr with low 12 bits != 0
            p | (0x0E << 18) | 0x8000,      // op=0x0E with invalid nibble 0x8
            p | (1 << 25) | (0x0E << 18) | 0x4000, // bnolr with cc_idx != 0
            p | (0x0E << 18) | (1 << 16) | 0x4000, // bnolr with hint2 != 0
            p | (0x0E << 18) | 0x7000,      // bcnolr with u1v != 0
            p | (8 << 27) | (0x0E << 18) | 0x4000, // bralr with hint2 != 2
            p | (8 << 27) | (1 << 25) | (0x0E << 18) | (2 << 16) | 0x4000, // bralr with cc_idx != 0
            p | (0x04 << 18) | (4 << 6),    // op=0x04 with ope > 1 (unassigned)
            p | (1 << 25) | (0x04 << 18),   // tno with cc_idx != 0
            p | (0x04 << 18) | (1 << 12),   // tno with ri != 0
            p | (0x04 << 18) | 1,           // tno with rj != 0
            p | (8 << 27) | (1 << 25) | (0x04 << 18), // tra with cc_idx != 0
            p | (1 << 25) | (0x1C << 18),   // tino with cc_idx != 0
            p | (0x1C << 18) | (1 << 12),   // tino with ri != 0
            p | (0x1C << 18) | 1,           // tino with s12 != 0
            p | (8 << 27) | (1 << 25) | (0x1C << 18), // tira with cc_idx != 0
            p | (0x08 << 18) | 4,           // ck<cc> with reserved middle bits != 0
            p | (0x08 << 18) | 1,           // ckno with src_cc != 0
            p | (0x6A << 18) | (3 << 6),    // op=0x6A with (ope & 3) > 1 (unassigned)
            p | (0x6A << 18) | (1 << 12),   // cck<cc> with ri != 0
            p | (0x6A << 18) | 4,           // cck<cc> with rj >> 2 != 0
            p | (0x6A << 18) | 1,           // cckno with src_cc != 0
            p | (0x26 << 18),               // completely unassigned opcode 0x26
        ];

        for &word in reserved_words {
            let bytes = word.to_be_bytes();
            let (mut decoded, consumed) = backend
                .decode_instruction(&mut module, &bytes)
                .unwrap()
                .unwrap();
            assert_eq!(consumed, 4);
            assert_eq!(
                module.resolve(decoded.mnemonic).unwrap(),
                "insn32",
                "expected insn32 fallback for {word:#010X}"
            );
            assert!(!decoded.encoding.as_ref().unwrap().canonical);
            decoded.encoding = None;
            assert_eq!(
                backend.encode_instruction(&module, &decoded).unwrap(),
                bytes
            );
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exhaustive FR-V encoder error path coverage test"
    )]
    #[test]
    fn covers_every_encoder_error_path() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Frv));
        let sym = module.intern("lbl").unwrap();
        let gr1 = reg_op(&mut module, "gr1");
        let fr1 = reg_op(&mut module, "fr1");
        let cc1 = reg_op(&mut module, "cc1");
        let cc5 = reg_op(&mut module, "cc5");
        let icc0 = reg_op(&mut module, "icc0");
        let fcc0 = reg_op(&mut module, "fcc0");
        let bad_reg = reg_op(&mut module, "gr64");
        let bad_mem_scale = Operand::Memory(MemoryOperand {
            base: Some(reg(&mut module, "gr1")),
            index: Some(reg(&mut module, "gr2")),
            scale: 2,
            displacement: None,
        });
        let bad_mem_missing_idx = Operand::Memory(MemoryOperand {
            base: Some(reg(&mut module, "gr1")),
            index: None,
            scale: 1,
            displacement: None,
        });
        let bad_mem_disp_scale = Operand::Memory(MemoryOperand {
            base: Some(reg(&mut module, "gr1")),
            index: None,
            scale: 2,
            displacement: Some(Expr::Integer(0)),
        });
        let bad_mem_disp_sym = Operand::Memory(MemoryOperand {
            base: Some(reg(&mut module, "gr1")),
            index: None,
            scale: 1,
            displacement: Some(Expr::Symbol(sym)),
        });
        let bad_mem_idx_and_disp = Operand::Memory(MemoryOperand {
            base: Some(reg(&mut module, "gr1")),
            index: Some(reg(&mut module, "gr2")),
            scale: 1,
            displacement: Some(Expr::Integer(4)),
        });
        let m_idx = mem_idx(&mut module, "gr1", "gr2");
        let m_disp = mem_disp(&mut module, "gr1", 4);

        let err_cases: &[(&str, Vec<Operand>)] = &[
            ("bogus", Vec::new()),
            ("fcbzzlr", Vec::new()),
            ("fbzzlr", Vec::new()),
            ("bzzlr", Vec::new()),
            ("fbzz", Vec::new()),
            ("ftizz", Vec::new()),
            ("tizz", Vec::new()),
            ("ftzz", Vec::new()),
            ("tzz", Vec::new()),
            ("cfckzz", Vec::new()),
            ("cckzz", Vec::new()),
            ("fckzz", Vec::new()),
            ("ckzz", Vec::new()),
            ("insn8", Vec::new()),
            ("insn8", vec![imm(256)]),
            ("insn32", Vec::new()),
            ("insn32", vec![imm(-1)]),
            // Operand count errors for every fixed & alias form
            ("add", vec![gr1.clone()]),
            ("addcc", vec![gr1.clone()]),
            ("cmpb", vec![gr1.clone()]),
            ("not", vec![gr1.clone()]),
            ("smu", vec![gr1.clone()]),
            ("addi", vec![gr1.clone()]),
            ("addicc", vec![gr1.clone()]),
            ("setlo", vec![gr1.clone()]),
            ("setlos", vec![gr1.clone()]),
            ("ld", vec![gr1.clone()]),
            ("st", vec![gr1.clone()]),
            ("ldi", vec![gr1.clone()]),
            ("sti", vec![gr1.clone()]),
            ("itlbi", Vec::new()),
            ("icei", vec![m_idx.clone()]),
            ("movgs", vec![gr1.clone()]),
            ("movsg", vec![gr1.clone()]),
            ("movfg", vec![fr1.clone()]),
            ("movgf", vec![gr1.clone()]),
            ("lrai", vec![gr1.clone()]),
            ("tlbpr", vec![gr1.clone()]),
            ("icpl", vec![gr1.clone()]),
            ("icul", Vec::new()),
            ("bar", vec![gr1.clone()]),
            ("rei", Vec::new()),
            ("rett", Vec::new()),
            ("call", Vec::new()),
            ("jmpl", Vec::new()),
            ("jmpil", Vec::new()),
            ("bctrlr", Vec::new()),
            ("clrgr", Vec::new()),
            ("andcr", vec![cc1.clone()]),
            ("notcr", vec![cc1.clone()]),
            ("cadd", vec![gr1.clone()]),
            ("cnot", vec![gr1.clone()]),
            ("cmovfg", vec![fr1.clone()]),
            ("cld", vec![m_idx.clone()]),
            ("cst", vec![gr1.clone()]),
            ("cjmpl", vec![m_idx.clone()]),
            ("cmexpdhw", vec![fr1.clone()]),
            ("fadds", vec![fr1.clone()]),
            ("fmovs", vec![fr1.clone()]),
            ("maddaccs", vec![gr1.clone()]),
            ("msllhi", vec![fr1.clone()]),
            ("mcuti", vec![fr1.clone()]),
            ("mhsetlos", vec![fr1.clone()]),
            ("mhsetloh", vec![fr1.clone()]),
            ("mclracc", vec![fr1.clone()]),
            ("cop1", vec![imm(0)]),
            // Alias operand counts
            ("cmp", vec![gr1.clone()]),
            ("cmpi", vec![gr1.clone()]),
            ("mov", vec![gr1.clone()]),
            ("nop", vec![gr1.clone()]),
            ("ret", vec![gr1.clone()]),
            ("ccmp", vec![gr1.clone()]),
            ("cmov", vec![gr1.clone()]),
            ("fdmas", vec![fr1.clone()]),
            ("mnop", vec![gr1.clone()]),
            // Conditional family operand counts
            ("bno", vec![imm(0)]),
            ("bra", Vec::new()),
            ("beq", vec![icc0.clone()]),
            ("bnolr", vec![imm(0)]),
            ("bralr", vec![imm(0)]),
            ("beqlr", vec![icc0.clone()]),
            ("bcnolr", vec![imm(0)]),
            ("bcralr", Vec::new()),
            ("bceqlr", vec![icc0.clone()]),
            ("tno", vec![gr1.clone()]),
            ("tra", vec![gr1.clone()]),
            ("teq", vec![icc0.clone()]),
            ("tino", vec![gr1.clone()]),
            ("tira", vec![gr1.clone()]),
            ("tieq", vec![icc0.clone()]),
            ("ckno", Vec::new()),
            ("ckeq", vec![icc0.clone()]),
            ("cckno", vec![cc5.clone()]),
            ("cckeq", vec![icc0.clone()]),
            // Operand form & range errors
            (
                "addi",
                vec![
                    gr1.clone(),
                    Operand::Immediate(Expr::Symbol(sym)),
                    gr1.clone(),
                ],
            ),
            ("addi", vec![gr1.clone(), imm(2048), gr1.clone()]),
            ("addi", vec![gr1.clone(), imm(-2049), gr1.clone()]),
            ("setlo", vec![imm(-1), gr1.clone()]),
            ("setlo", vec![imm(0x1_0000), gr1.clone()]),
            ("call", vec![imm(3)]),
            ("call", vec![imm(-(1_i128 << 25) - 4)]),
            ("call", vec![imm(1_i128 << 26)]),
            ("add", vec![imm(0), gr1.clone(), gr1.clone()]),
            ("add", vec![bad_reg, gr1.clone(), gr1.clone()]),
            ("movgs", vec![gr1.clone(), reg_op(&mut module, "nospr")]),
            ("movgs", vec![gr1.clone(), reg_op(&mut module, "hsrabc")]),
            ("movgs", vec![gr1.clone(), reg_op(&mut module, "hsr4")]),
            ("movgs", vec![gr1.clone(), m_idx]),
            ("ld", vec![gr1.clone(), gr1.clone()]),
            ("ld", vec![bad_mem_scale, gr1.clone()]),
            ("ld", vec![bad_mem_idx_and_disp.clone(), gr1.clone()]),
            ("ld", vec![bad_mem_missing_idx, gr1.clone()]),
            ("ldi", vec![gr1.clone(), gr1.clone()]),
            ("ldi", vec![bad_mem_disp_scale, gr1.clone()]),
            ("ldi", vec![bad_mem_idx_and_disp, gr1.clone()]),
            ("ldi", vec![bad_mem_disp_sym, gr1]),
            ("ldi", vec![m_disp, fr1]),
            ("ckeq", vec![icc0, cc1]),
            ("fckeq", vec![fcc0, cc5]),
        ];

        for (mnem, ops) in err_cases {
            let mut insn = Instruction::new(0, module.intern(mnem).unwrap());
            insn.operands = ops.clone();
            assert!(
                backend.encode_instruction(&module, &insn).is_err(),
                "expected error for {mnem} {ops:?}"
            );
        }
    }
}
