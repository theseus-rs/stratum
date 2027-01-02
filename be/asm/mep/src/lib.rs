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

const ALIASES: &[&str] = &[
    "mep",
    "meple",
    "mepbe",
    "mepeb",
    "mep-elf",
    "mep-unknown-elf",
];

const SPEC_PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Toshiba MeP neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "2026-12-01; clean-room 16/32-bit bi-endian MeP ISA specification covering ALU, shifts, bit-memory, loads/stores, branches, hardware loops, control registers, DSP/MAC, and coprocessor forms",
    },
    TableProvenance {
        source: "Stratum first-party MeP backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "2026-12-01; structured 16/32-bit bi-endian MeP encoder/decoder plus raw insn32/insn16/insn8 preservation fallback",
    },
];

/// Total number of structured `MeP` instruction forms plus `insn32`, `insn16`, and `insn8` raw fallbacks.
pub const INSTRUCTION_FORMS: usize = 176;

/// Representative smoke-test instruction definitions for the `MeP` backend.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x0000,
        mnemonic: "nop",
        operands: &[],
        little: &[0x00, 0x00],
        big: Some(&[0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0x7002,
        mnemonic: "ret",
        operands: &[],
        little: &[0x02, 0x70],
        big: Some(&[0x70, 0x02]),
    },
    StaticInstructionDef {
        opcode: 0x7012,
        mnemonic: "reti",
        operands: &[],
        little: &[0x12, 0x70],
        big: Some(&[0x70, 0x12]),
    },
    StaticInstructionDef {
        opcode: 0x7000,
        mnemonic: "di",
        operands: &[],
        little: &[0x00, 0x70],
        big: Some(&[0x70, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0x7010,
        mnemonic: "ei",
        operands: &[],
        little: &[0x10, 0x70],
        big: Some(&[0x70, 0x10]),
    },
    StaticInstructionDef {
        opcode: 0x7022,
        mnemonic: "halt",
        operands: &[],
        little: &[0x22, 0x70],
        big: Some(&[0x70, 0x22]),
    },
];

/// Metadata for the structured `MeP` backend.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Mep,
    aliases: ALIASES,
    modes: &["mep-le", "mep-be"],
    features: &[
        "bi-endian",
        "variable-16-32",
        "short-sp-tp",
        "hardware-loops",
        "dsp-mac",
        "coprocessor",
        "raw-fallback",
    ],
    operand_kinds: &[
        "register",
        "control-register",
        "coprocessor-register",
        "memory",
        "post-increment",
        "immediate",
        "reloc-modifier",
        "raw-word",
        "raw-halfword",
        "raw-byte",
    ],
    provenance: SPEC_PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// `MeP` structured assembly backend.
#[derive(Debug, Clone, Copy, Default)]
pub struct Backend;

impl Backend {
    /// Creates the `MeP` backend.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Returns the target family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Mep
    }

    /// Returns the declared instruction form count.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns the `MeP` backend metadata.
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

/// Returns the `MeP` backend.
#[must_use]
pub const fn backend() -> Backend {
    Backend::new()
}

#[cfg(test)]
mod tests {
    use super::{Backend, INSTRUCTION_FORMS, INSTRUCTIONS, METADATA, backend};
    use alloc::{vec, vec::Vec};
    use stratum_asm::{
        AsmModule, AsmTarget, Expr, Instruction, IsaFamily, MemoryOperand, Operand, Register,
        TargetBackend,
    };
    use stratum_oir::{Architecture, Endianness, PtrWidth, TargetSpec};

    fn rt(backend: Backend, module: &mut AsmModule, bytes: &[u8]) -> Instruction {
        let (mut insn, consumed) = backend.decode_instruction(module, bytes).unwrap().unwrap();
        assert_eq!(consumed, bytes.len());
        insn.encoding = None;
        assert_eq!(backend.encode_instruction(module, &insn).unwrap(), bytes);
        insn
    }

    fn reg(module: &mut AsmModule, name: &str) -> Register {
        Register {
            name: module.intern(name).unwrap(),
            class: None,
            index: None,
        }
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

    fn encode_ops(
        backend: Backend,
        module: &mut AsmModule,
        mnem: &str,
        ops: Vec<Operand>,
    ) -> Vec<u8> {
        let id = module.intern(mnem).unwrap();
        let mut insn = Instruction::new(0, id);
        insn.operands = ops;
        backend.encode_instruction(module, &insn).unwrap()
    }

    fn check_words32(words: &[(u16, u16, &str)]) {
        let backend = backend();
        let mut le = AsmModule::new(AsmTarget::new(IsaFamily::Mep));
        let mut be = AsmModule::from_target_spec(TargetSpec::new(
            Architecture::Mep,
            Endianness::Big,
            PtrWidth::W32,
        ));
        for &(hw0, hw1, expected_mnem) in words {
            let mut le_bytes = Vec::with_capacity(4);
            le_bytes.extend_from_slice(&hw0.to_le_bytes());
            le_bytes.extend_from_slice(&hw1.to_le_bytes());
            let insn = rt(backend, &mut le, &le_bytes);
            assert_eq!(le.resolve(insn.mnemonic).unwrap(), expected_mnem);

            let mut be_bytes = Vec::with_capacity(4);
            be_bytes.extend_from_slice(&hw0.to_be_bytes());
            be_bytes.extend_from_slice(&hw1.to_be_bytes());
            let insn_be = rt(backend, &mut be, &be_bytes);
            assert_eq!(be.resolve(insn_be.mnemonic).unwrap(), expected_mnem);
        }
    }

    fn assert_err_cases(m: &mut AsmModule, cases: &[(&str, Vec<Operand>)]) {
        let backend = backend();
        for (mnem, ops) in cases {
            let id = m.intern(mnem).unwrap();
            let mut insn = Instruction::new(0, id);
            insn.operands = ops.clone();
            assert!(
                backend.encode_instruction(m, &insn).is_err(),
                "expected error for {mnem} {ops:?}"
            );
        }
    }

    #[test]
    fn metadata_and_exhaustively_round_trips_all_16bit_words() {
        let backend = backend();
        assert_eq!(Backend.family(), IsaFamily::Mep);
        assert_eq!(backend.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(backend.metadata(), METADATA);
        const {
            assert!(INSTRUCTION_FORMS == 176);
            assert!(!INSTRUCTIONS.is_empty());
        }

        let mut le_module = AsmModule::new(AsmTarget::new(IsaFamily::Mep));
        let mut be_module = AsmModule::from_target_spec(TargetSpec::new(
            Architecture::Mep,
            Endianness::Big,
            PtrWidth::W32,
        ));
        assert!(
            backend
                .decode_instruction(&mut le_module, &[])
                .unwrap()
                .is_none()
        );

        for def in INSTRUCTIONS {
            let le_insn = rt(backend, &mut le_module, def.little);
            assert_eq!(le_module.resolve(le_insn.mnemonic).unwrap(), def.mnemonic);
            let big = def.big.unwrap();
            let be_insn = rt(backend, &mut be_module, big);
            assert_eq!(be_module.resolve(be_insn.mnemonic).unwrap(), def.mnemonic);
        }

        for hw0 in 0_u16..=u16::MAX {
            let bytes = hw0.to_le_bytes();
            let _ = rt(backend, &mut le_module, &bytes);
        }

        for hw0 in [0x0000_u16, 0x0124, 0x7002, 0xA3FE, 0xBFFE, 0xC000] {
            let bytes = hw0.to_be_bytes();
            let _ = rt(backend, &mut be_module, &bytes);
        }

        let insn8 = rt(backend, &mut le_module, &[0x5A]);
        assert_eq!(le_module.resolve(insn8.mnemonic).unwrap(), "insn8");
    }

    #[test]
    fn round_trips_32bit_groups_c_d_e() {
        check_words32(&[
            (0xC120, 0x0100, "add3"),
            (0xC1F0, 0x0004, "insn32"),
            (0xC101, 0x0100, "mov"),
            (0xC101, 0x0010, "insn32"),
            (0xC111, 0x2A4C, "movu"),
            (0xC911, 0x3B5D, "movu"),
            (0xC221, 0xABCD, "movh"),
            (0xC231, 0x0000, "insn32"),
            (0xC122, 0x0005, "slt3"),
            (0xC022, 0x0005, "insn32"),
            (0xC123, 0x0005, "sltu3"),
            (0xC023, 0x0005, "insn32"),
            (0xC124, 0x00FF, "or3"),
            (0xC125, 0x0F0F, "and3"),
            (0xC126, 0xFFFF, "xor3"),
            (0xC127, 0x0000, "insn32"),
            (0xC128, 0x0010, "sb"),
            (0xC129, 0x0010, "sh"),
            (0xC12A, 0x0010, "sw"),
            (0xC12B, 0x0010, "lbu"),
            (0xC12C, 0x0010, "lb"),
            (0xC12D, 0x0010, "lh"),
            (0xC12E, 0x0010, "lw"),
            (0xC12F, 0x0010, "lhu"),
            (0xC12E, 0x0000, "insn32"),
            (0xC1FE, 0x0008, "insn32"),
            (0xD356, 0x2A4C, "movu"),
            (0xD854, 0x0010, "bcpeq"),
            (0xD855, 0xFFF0, "bcpne"),
            (0xD856, 0x0004, "bcpat"),
            (0xD857, 0x0008, "bcpaf"),
            (0xD848, 0x2A4C, "jmp"),
            (0xD849, 0x0100, "bsr"),
            (0xDFF9, 0xFF00, "bsr"),
            (0xD809, 0x0000, "insn32"),
            (0xD84B, 0x0010, "bsrv"),
            (0xD80A, 0x0000, "insn32"),
            (0xE120, 0x0008, "beqi"),
            (0xE124, 0xFFF8, "bnei"),
            (0xE128, 0x0010, "bgei"),
            (0xE12C, 0x0020, "blti"),
            (0xE121, 0x0004, "beq"),
            (0xE125, 0xFFFC, "bne"),
            (0xE309, 0x0010, "repeat"),
            (0xE019, 0x0020, "erepeat"),
            (0xE119, 0x0020, "insn32"),
            (0xE10D, 0x0000, "insn32"),
            (0xE212, 0x2A4C, "sw"),
            (0xE213, 0x2A4C, "lw"),
        ]);
    }

    #[test]
    fn round_trips_32bit_group_f_dsp_ctrl_and_cop() {
        check_words32(&[
            (0xF121, 0x0000, "ldz"),
            (0xF121, 0x0002, "ave"),
            (0xF121, 0x0003, "abs"),
            (0xF121, 0x0004, "min"),
            (0xF121, 0x0005, "max"),
            (0xF121, 0x0006, "minu"),
            (0xF121, 0x0007, "maxu"),
            (0xF121, 0x0008, "sadd"),
            (0xF121, 0x0009, "saddu"),
            (0xF121, 0x000A, "ssub"),
            (0xF121, 0x000B, "ssubu"),
            (0xF121, 0x3004, "madd"),
            (0xF121, 0x3005, "maddu"),
            (0xF121, 0x3006, "maddr"),
            (0xF121, 0x3007, "maddru"),
            (0xF101, 0x1028, "clip"),
            (0xF101, 0x1029, "clipu"),
            (0xF121, 0xFFFF, "insn32"),
            (0xF204, 0x2A4C, "stcb"),
            (0xF214, 0x3B5D, "ldcb"),
            (0xF224, 0x0000, "insn32"),
            (0xF34C, 0x0010, "swcp"),
            (0xF34D, 0xFFF0, "lwcp"),
            (0xF34E, 0x0020, "smcp"),
            (0xF34F, 0x0030, "lmcp"),
            (0xF34C, 0x0000, "insn32"),
            (0xF125, 0x0003, "sbcpa"),
            (0xF125, 0x10FE, "shcpa"),
            (0xF125, 0x2004, "swcpa"),
            (0xF125, 0x30F8, "smcpa"),
            (0xF125, 0x40FF, "lbcpa"),
            (0xF125, 0x5002, "lhcpa"),
            (0xF125, 0x60FC, "lwcpa"),
            (0xF125, 0x7008, "lmcpa"),
            (0xF125, 0x0801, "sbcpm0"),
            (0xF125, 0x1802, "shcpm0"),
            (0xF125, 0x2804, "swcpm0"),
            (0xF125, 0x3808, "smcpm0"),
            (0xF125, 0x4801, "lbcpm0"),
            (0xF125, 0x5802, "lhcpm0"),
            (0xF125, 0x6804, "lwcpm0"),
            (0xF125, 0x7808, "lmcpm0"),
            (0xF125, 0x0C01, "sbcpm1"),
            (0xF125, 0x1C02, "shcpm1"),
            (0xF125, 0x2C04, "swcpm1"),
            (0xF125, 0x3C08, "smcpm1"),
            (0xF125, 0x4C01, "lbcpm1"),
            (0xF125, 0x5C02, "lhcpm1"),
            (0xF125, 0x6C04, "lwcpm1"),
            (0xF125, 0x7C08, "lmcpm1"),
            (0xF125, 0x2003, "insn32"),
            (0xF125, 0x8000, "insn32"),
            (0xF000, 0x0000, "insn32"),
        ]);
    }

    #[test]
    fn encodes_aliases_and_zero_disp_forms() {
        let backend = backend();
        let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Mep));
        let r0 = reg(&mut m, "$0");
        let r1 = reg(&mut m, "$1");
        let fp = reg(&mut m, "$fp");
        let tp = reg(&mut m, "$tp");
        let gp = reg(&mut m, "$gp");
        let sp = reg(&mut m, "$sp");
        let c1 = reg(&mut m, "$c1");
        let c2 = reg(&mut m, "$C2");

        assert_eq!(
            encode_ops(
                backend,
                &mut m,
                "mov",
                vec![Operand::Register(fp), Operand::Register(gp)]
            ),
            0x08E0_u16.to_le_bytes()
        );
        assert_eq!(
            encode_ops(
                backend,
                &mut m,
                "mov",
                vec![Operand::Register(tp), Operand::Register(sp)]
            ),
            0x0DF0_u16.to_le_bytes()
        );
        assert_eq!(
            encode_ops(
                backend,
                &mut m,
                "lw",
                vec![
                    Operand::Register(r1),
                    mem(Some(r0), None, 1, Some(Expr::Integer(0))),
                ],
            ),
            0x010E_u16.to_le_bytes()
        );
        assert_eq!(
            encode_ops(
                backend,
                &mut m,
                "swcp",
                vec![
                    Operand::Register(c1),
                    mem(Some(r0), None, 1, Some(Expr::Integer(0))),
                ],
            ),
            0x3108_u16.to_le_bytes()
        );
        assert_eq!(
            encode_ops(
                backend,
                &mut m,
                "swcp",
                vec![Operand::Register(c2), mem(Some(r0), None, 1, None)],
            ),
            0x3208_u16.to_le_bytes()
        );
    }

    #[expect(clippy::too_many_lines, reason = "relocation modifier test table")]
    #[test]
    fn encodes_relocation_modifiers() {
        let backend = backend();
        let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Mep));
        let r1 = reg(&mut m, "$1");
        let tp = reg(&mut m, "$tp");
        let gp = reg(&mut m, "$gp");
        let sp = reg(&mut m, "$sp");
        let c1 = reg(&mut m, "$c1");
        let hi_s = m.intern("hi").unwrap();
        let uhi_s = m.intern("uhi").unwrap();
        let lo_s = m.intern("lo").unwrap();
        let sda_s = m.intern("sdaoff").unwrap();
        let tp_s = m.intern("tpoff").unwrap();

        let cases: &[(&str, Vec<Operand>, &[u8])] = &[
            (
                "movh",
                vec![
                    Operand::Register(r1),
                    Operand::Expression(Expr::reloc_modifier(hi_s, Expr::Integer(0x2A4C_8000))),
                ],
                &[0x21, 0xC1, 0x4D, 0x2A],
            ),
            (
                "movh",
                vec![
                    Operand::Register(r1),
                    Operand::Immediate(Expr::reloc_modifier(uhi_s, Expr::Integer(0x2A4C_8000))),
                ],
                &[0x21, 0xC1, 0x4C, 0x2A],
            ),
            (
                "add3",
                vec![
                    Operand::Register(r1),
                    Operand::Register(sp),
                    Operand::Immediate(Expr::reloc_modifier(lo_s, Expr::Integer(0x0004))),
                ],
                &[0xF0, 0xC1, 0x04, 0x00],
            ),
            (
                "lw",
                vec![
                    Operand::Register(r1),
                    mem(
                        Some(gp),
                        None,
                        1,
                        Some(Expr::reloc_modifier(sda_s, Expr::Integer(-16))),
                    ),
                ],
                &[0xEE, 0xC1, 0xF0, 0xFF],
            ),
            (
                "lw",
                vec![
                    Operand::Register(r1),
                    mem(
                        Some(tp),
                        None,
                        1,
                        Some(Expr::reloc_modifier(tp_s, Expr::Integer(8))),
                    ),
                ],
                &[0x8B, 0x41],
            ),
            (
                "lw",
                vec![
                    Operand::Register(r1),
                    mem(
                        Some(tp),
                        None,
                        1,
                        Some(Expr::reloc_modifier(tp_s, Expr::Integer(3))),
                    ),
                ],
                &[0xDE, 0xC1, 0x03, 0x00],
            ),
            (
                "lwcp",
                vec![
                    Operand::Register(c1),
                    mem(
                        Some(gp),
                        None,
                        1,
                        Some(Expr::reloc_modifier(sda_s, Expr::Integer(0))),
                    ),
                ],
                &[0xED, 0xF1, 0x00, 0x00],
            ),
            (
                "sw",
                vec![
                    Operand::Register(r1),
                    mem(
                        Some(sp),
                        None,
                        1,
                        Some(Expr::reloc_modifier(lo_s, Expr::Integer(0))),
                    ),
                ],
                &[0xFA, 0x01],
            ),
            (
                "sw",
                vec![
                    Operand::Register(r1),
                    mem(
                        Some(gp),
                        None,
                        1,
                        Some(Expr::reloc_modifier(
                            sda_s,
                            Expr::Symbol(m.intern("stratum_sym").unwrap()),
                        )),
                    ),
                ],
                &[0xEA, 0xC1, 0x00, 0x00],
            ),
        ];
        for (mnem, ops, expected) in cases {
            assert_eq!(encode_ops(backend, &mut m, mnem, ops.clone()), *expected);
        }
    }

    #[test]
    fn preserves_decoded_immediate_and_bcp_branches_across_disp17_edits() {
        let backend = backend();
        let imm = |v| Operand::Immediate(Expr::Integer(v));
        let invalid = [
            i128::MIN,
            -65_538,
            -65_535,
            1,
            65_535,
            65_536,
            65_538,
            i128::MAX - 1,
        ];
        for endian in [Endianness::Little, Endianness::Big] {
            let mut module = AsmModule::from_target_spec(TargetSpec::new(
                Architecture::Mep,
                endian,
                PtrWidth::W32,
            ));
            let r3 = reg(&mut module, "$3");
            let word = |first, second| {
                [first, second].map(|hw: u16| match endian {
                    Endianness::Little => hw.to_le_bytes(),
                    Endianness::Big => hw.to_be_bytes(),
                })
            };
            for (hw0, edited_hw0, name) in [
                (0xE120, 0xE390, "beqi"),
                (0xE124, 0xE394, "bnei"),
                (0xE128, 0xE398, "bgei"),
                (0xE12C, 0xE39C, "blti"),
                (0xD854, 0xD894, "bcpeq"),
                (0xD855, 0xD895, "bcpne"),
                (0xD856, 0xD896, "bcpat"),
                (0xD857, 0xD897, "bcpaf"),
            ] {
                let bytes = word(hw0, 0x8000);
                let bytes = bytes.as_flattened();
                for (hw1, disp) in [(0x8001, -65_534), (0x7FFF, 65_534)] {
                    let mut insn = rt(backend, &mut module, word(hw0, hw1).as_flattened());
                    assert_eq!(insn.operands.last(), Some(&imm(disp)));

                    // The opcode still contains the old operands, not a new assembly request.
                    *insn.operands.last_mut().unwrap() = imm(-65_536);
                    assert_eq!(backend.encode_instruction(&module, &insn).unwrap(), bytes);
                    insn.operands = if name.starts_with("bcp") {
                        vec![imm(9), imm(-65_536)]
                    } else {
                        vec![Operand::Register(r3), imm(9), imm(-65_536)]
                    };
                    assert_eq!(
                        backend.encode_instruction(&module, &insn).unwrap(),
                        word(edited_hw0, 0x8000).as_flattened()
                    );
                }

                let (mut insn, consumed) = backend
                    .decode_instruction(&mut module, bytes)
                    .unwrap()
                    .unwrap();
                assert_eq!(consumed, 4);
                assert_eq!(module.resolve(insn.mnemonic).unwrap(), name);
                assert_eq!(insn.operands.last(), Some(&imm(-65_536)));
                assert!(insn.encoding.take().unwrap().canonical);
                assert_eq!(backend.encode_instruction(&module, &insn).unwrap(), bytes);

                for disp in invalid {
                    *insn.operands.last_mut().unwrap() = imm(disp);
                    assert!(
                        matches!(
                            backend.encode_instruction(&module, &insn),
                            Err(stratum_asm::Error::ValueOutOfRange(_))
                        ),
                        "{name} {disp}"
                    );
                }

                // Zero and a different opcode selector do not select this decoded form.
                *insn.operands.last_mut().unwrap() = imm(-65_536);
                for op in [0, insn.opcode ^ (1 << 16)] {
                    insn.opcode = op;
                    assert_eq!(backend.encode_instruction(&module, &insn).unwrap().len(), 8);
                }
            }
        }
    }

    #[test]
    fn encodes_branch_relaxations() {
        let backend = backend();
        let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Mep));
        let r0 = reg(&mut m, "$0");
        assert_eq!(
            encode_ops(
                backend,
                &mut m,
                "bra",
                vec![Operand::Immediate(Expr::Integer(2048))]
            ),
            [0x01, 0xE0, 0x00, 0x04]
        );
        assert_eq!(
            encode_ops(
                backend,
                &mut m,
                "beqz",
                vec![
                    Operand::Register(r0),
                    Operand::Immediate(Expr::Integer(128))
                ],
            ),
            [0x00, 0xE0, 0x40, 0x00]
        );
        assert_eq!(
            encode_ops(
                backend,
                &mut m,
                "bnez",
                vec![
                    Operand::Register(r0),
                    Operand::Immediate(Expr::Integer(-130))
                ],
            ),
            [0x04, 0xE0, 0xBF, 0xFF]
        );
        assert_eq!(
            encode_ops(
                backend,
                &mut m,
                "beqi",
                vec![
                    Operand::Register(r0),
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Immediate(Expr::Integer(-65_536)),
                ],
            ),
            [0x04, 0xE0, 0x04, 0x00, 0x08, 0xD8, 0x00, 0x00]
        );
        assert_eq!(
            encode_ops(
                backend,
                &mut m,
                "bcpeq",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Immediate(Expr::Integer(-65_536)),
                ],
            ),
            [0x05, 0xD8, 0x04, 0x00, 0x08, 0xD8, 0x00, 0x00]
        );
        assert_eq!(
            encode_ops(
                backend,
                &mut m,
                "bsr",
                vec![Operand::Immediate(Expr::Integer(8_388_608))],
            ),
            [0x09, 0xD8, 0x00, 0x80]
        );
    }

    #[test]
    fn encodes_odd_pc_relative_and_bsr_boundaries() {
        let backend = backend();
        let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Mep));
        let r0 = reg(&mut m, "$0");
        assert_eq!(
            encode_ops(
                backend,
                &mut m,
                "bsr",
                vec![Operand::Immediate(Expr::Integer(0x0100_0000))],
            ),
            [0x09, 0xD8, 0x00, 0x00]
        );
        assert_eq!(
            encode_ops(
                backend,
                &mut m,
                "bsr",
                vec![Operand::Immediate(Expr::Integer(-0x0080_0001))],
            ),
            [0xF9, 0xDF, 0xFF, 0x7F]
        );
        assert_eq!(
            encode_ops(
                backend,
                &mut m,
                "beqz",
                vec![
                    Operand::Register(r0),
                    Operand::Immediate(Expr::Integer(127))
                ],
            ),
            [0x7E, 0xA0]
        );
        assert_eq!(
            encode_ops(
                backend,
                &mut m,
                "bra",
                vec![Operand::Immediate(Expr::Integer(2047))],
            ),
            [0xFE, 0xB7]
        );
        assert_eq!(
            encode_ops(
                backend,
                &mut m,
                "beqi",
                vec![
                    Operand::Register(r0),
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Immediate(Expr::Integer(65_537)),
                ],
            ),
            [0x00, 0xE0, 0x00, 0x80]
        );
        assert_eq!(
            encode_ops(
                backend,
                &mut m,
                "beqi",
                vec![
                    Operand::Register(r0),
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Immediate(Expr::Integer(-65_535)),
                ],
            ),
            [0x04, 0xE0, 0x04, 0x00, 0x08, 0xD8, 0x00, 0x00]
        );
        assert_eq!(
            encode_ops(
                backend,
                &mut m,
                "bsrv",
                vec![Operand::Immediate(Expr::Integer(0x007F_FFFF))],
            ),
            [0xFB, 0xDF, 0xFF, 0x7F]
        );
    }

    #[test]
    fn covers_raw_and_simple_16bit_error_paths() {
        let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Mep));
        let r0 = reg(&mut m, "$0");
        let r1 = reg(&mut m, "$1");
        let lo_s = m.intern("lo").unwrap();
        let imm = |v| Operand::Immediate(Expr::Integer(v));
        let reg_op = Operand::Register;

        assert_err_cases(
            &mut m,
            &[
                ("bogus", vec![]),
                ("insn8", vec![]),
                ("insn8", vec![imm(256)]),
                ("insn16", vec![imm(65536)]),
                ("insn32", vec![imm(1_i128 << 32)]),
                ("nop", vec![imm(0)]),
                ("extb", vec![]),
                ("jsr", vec![]),
                ("neg", vec![]),
                ("sbvck3", vec![]),
                ("sbvck3", vec![reg_op(r1), reg_op(r0), reg_op(r0)]),
                ("bsetm", vec![]),
                ("bsetm", vec![mem(Some(r0), None, 1, None), imm(8)]),
                ("btstm", vec![]),
                (
                    "btstm",
                    vec![reg_op(r1), mem(Some(r0), None, 1, None), imm(0)],
                ),
                ("tas", vec![]),
                ("tas", vec![reg_op(r0), mem(Some(r0), None, 2, None)]),
                ("tas", vec![reg_op(r0), mem(None, None, 1, None)]),
                ("ssarb", vec![]),
                (
                    "ssarb",
                    vec![mem(Some(r0), None, 2, Some(Expr::Integer(0)))],
                ),
                ("ssarb", vec![mem(None, None, 1, Some(Expr::Integer(0)))]),
                ("ssarb", vec![mem(Some(r0), None, 1, None)]),
                (
                    "ssarb",
                    vec![mem(
                        Some(r0),
                        None,
                        1,
                        Some(Expr::reloc_modifier(lo_s, Expr::Integer(0))),
                    )],
                ),
                (
                    "ssarb",
                    vec![mem(Some(r0), None, 1, Some(Expr::Integer(4)))],
                ),
            ],
        );
    }

    #[test]
    fn covers_alu_and_mem_error_paths() {
        let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Mep));
        let r0 = reg(&mut m, "$0");
        let r1 = reg(&mut m, "$1");
        let r8 = reg(&mut m, "$8");
        let bad = reg(&mut m, "$16");
        let sym = m.intern("lbl").unwrap();
        let lo_s = m.intern("lo").unwrap();
        let tp_s = m.intern("tpoff").unwrap();
        let bad_mod = m.intern("bogus").unwrap();
        let imm = |v| Operand::Immediate(Expr::Integer(v));
        let reg_op = Operand::Register;

        assert_err_cases(
            &mut m,
            &[
                ("mov", vec![]),
                ("mov", vec![reg_op(r0), imm(40_000)]),
                ("mov", vec![imm(0), reg_op(r0)]),
                ("mov", vec![reg_op(bad), reg_op(r0)]),
                ("mov", vec![reg_op(r0), mem(Some(r0), None, 1, None)]),
                (
                    "mov",
                    vec![reg_op(r0), Operand::Immediate(Expr::Symbol(sym))],
                ),
                (
                    "mov",
                    vec![
                        reg_op(r0),
                        Operand::Immediate(Expr::reloc_modifier(lo_s, Expr::Symbol(sym))),
                    ],
                ),
                (
                    "mov",
                    vec![
                        reg_op(r0),
                        Operand::Immediate(Expr::reloc_modifier(bad_mod, Expr::Integer(0))),
                    ],
                ),
                ("movu", vec![]),
                ("movu", vec![reg_op(r0), imm(0x0100_0000)]),
                ("movu", vec![reg_op(r8), imm(0x1_0000)]),
                ("movh", vec![]),
                ("add", vec![]),
                ("add", vec![reg_op(r0), imm(32)]),
                (
                    "add",
                    vec![
                        reg_op(r0),
                        Operand::Immediate(Expr::reloc_modifier(lo_s, Expr::Integer(1))),
                    ],
                ),
                ("add3", vec![]),
                ("slt3", vec![]),
                ("slt3", vec![reg_op(r1), reg_op(r0), reg_op(r0)]),
                ("srl", vec![]),
                ("srl", vec![reg_op(r0), imm(32)]),
                ("sll3", vec![]),
                ("sll3", vec![reg_op(r1), reg_op(r0), imm(1)]),
                ("or3", vec![]),
                ("lw", vec![]),
                ("lw", vec![reg_op(r0), mem(Some(r0), None, 2, None)]),
                (
                    "sb",
                    vec![reg_op(r0), mem(None, None, 1, Some(Expr::Integer(0)))],
                ),
                ("lw", vec![reg_op(r0), mem(None, None, 1, None)]),
                (
                    "lw",
                    vec![reg_op(r0), mem(None, None, 1, Some(Expr::Integer(3)))],
                ),
                (
                    "lw",
                    vec![
                        reg_op(r0),
                        mem(
                            Some(r0),
                            None,
                            1,
                            Some(Expr::reloc_modifier(tp_s, Expr::Integer(128))),
                        ),
                    ],
                ),
                (
                    "lw",
                    vec![
                        reg_op(r0),
                        mem(Some(r0), None, 1, Some(Expr::Integer(40_000))),
                    ],
                ),
            ],
        );
    }

    #[test]
    fn covers_branch_ctrl_dsp_and_cop_error_paths() {
        let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Mep));
        let r0 = reg(&mut m, "$0");
        let c0 = reg(&mut m, "$c0");
        let bad_c = reg(&mut m, "$c16");
        let bad_cr = reg(&mut m, "$bogus");
        let imm = |v| Operand::Immediate(Expr::Integer(v));
        let reg_op = Operand::Register;

        assert_err_cases(
            &mut m,
            &[
                ("cache", vec![]),
                ("swi", vec![]),
                ("swi", vec![imm(4)]),
                ("stc", vec![]),
                ("stc", vec![reg_op(r0), reg_op(bad_cr)]),
                ("stc", vec![reg_op(r0), mem(Some(r0), None, 1, None)]),
                ("stc", vec![reg_op(r0), imm(32)]),
                ("stcb", vec![]),
                ("beqz", vec![]),
                ("bra", vec![imm(65_536)]),
                ("bra", vec![imm(-65_537)]),
                ("bsrv", vec![imm(8_388_608)]),
                ("bsrv", vec![imm(-8_388_609)]),
                ("jmp", vec![]),
                ("jmp", vec![imm(3)]),
                ("jmp", vec![imm(0x00FF_FFFF)]),
                ("jmp", vec![imm(-2)]),
                ("bcpeq", vec![]),
                ("beqi", vec![]),
                ("beq", vec![]),
                ("repeat", vec![]),
                ("erepeat", vec![imm(65_536)]),
                ("erepeat", vec![imm(-65_537)]),
                ("ldz", vec![]),
                ("clip", vec![]),
                ("swcpi", vec![]),
                ("swcpi", vec![reg_op(r0), mem(Some(r0), None, 2, None)]),
                ("swcpi", vec![reg_op(bad_c), mem(Some(r0), None, 2, None)]),
                ("swcpi", vec![imm(0), mem(Some(r0), None, 2, None)]),
                ("swcpi", vec![reg_op(c0), mem(Some(r0), None, 1, None)]),
                ("swcpi", vec![reg_op(c0), mem(None, None, 2, None)]),
                ("swcp", vec![]),
                ("swcp", vec![reg_op(c0), mem(Some(r0), None, 2, None)]),
                ("swcp", vec![reg_op(c0), mem(None, None, 1, None)]),
                ("sbcpa", vec![]),
                (
                    "swcpa",
                    vec![reg_op(c0), mem(Some(r0), None, 2, None), imm(3)],
                ),
            ],
        );
    }

    #[test]
    fn round_trips_long_sp_tp_and_explicit_le_spec() {
        let backend = backend();
        let mut le_spec = AsmModule::from_target_spec(TargetSpec::new(
            Architecture::Mep,
            Endianness::Little,
            PtrWidth::W32,
        ));
        let ret_insn = rt(backend, &mut le_spec, &0x7002_u16.to_le_bytes());
        assert_eq!(le_spec.resolve(ret_insn.mnemonic).unwrap(), "ret");

        let r0 = reg(&mut le_spec, "$0");
        let r1 = reg(&mut le_spec, "$1");
        let lo_s = le_spec.intern("lo").unwrap();
        assert_eq!(
            encode_ops(
                backend,
                &mut le_spec,
                "mov",
                vec![
                    Operand::Register(r1),
                    Operand::Immediate(Expr::reloc_modifier(lo_s, Expr::Integer(4))),
                ],
            ),
            [0x01, 0xC1, 0x04, 0x00]
        );
        assert_eq!(
            encode_ops(
                backend,
                &mut le_spec,
                "slt3",
                vec![
                    Operand::Register(r0),
                    Operand::Register(r1),
                    Operand::Immediate(Expr::reloc_modifier(lo_s, Expr::Integer(5))),
                ],
            ),
            [0x12, 0xC0, 0x05, 0x00]
        );

        check_words32(&[
            (0xC1F0, 0x0080, "add3"),
            (0xC1F0, 0x0002, "add3"),
            (0xC022, 0x0020, "slt3"),
            (0xC023, 0x0020, "sltu3"),
            (0xC1F8, 0x0004, "sb"),
            (0xC1FE, 0x0080, "lw"),
            (0xC1FE, 0x0006, "lw"),
            (0xC8DE, 0x0004, "lw"),
            (0xC1DA, 0x0080, "sw"),
            (0xC1DA, 0x0006, "sw"),
            (0xC1DE, 0x0006, "lw"),
            (0xC1DB, 0x0080, "lbu"),
            (0xC1D8, 0x0080, "sb"),
            (0xC1D9, 0x0080, "sh"),
            (0xC1D9, 0x0003, "sh"),
            (0xC1DC, 0x0080, "lb"),
            (0xC1DD, 0x0080, "lh"),
            (0xC1DD, 0x0003, "lh"),
            (0xC1DF, 0x0080, "lhu"),
            (0xC1DF, 0x0003, "lhu"),
            (0xD954, 0x0010, "insn32"),
            (0xF101, 0xFFFF, "insn32"),
        ]);
    }

    #[test]
    fn covers_indexed_displaced_and_malformed_operand_error_paths() {
        let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Mep));
        let r0 = reg(&mut m, "$0");
        let r1 = reg(&mut m, "$1");
        let c0 = reg(&mut m, "$c0");
        let no_dollar = reg(&mut m, "r0");
        let bad_digits = reg(&mut m, "$x");
        let bad_c_digits = reg(&mut m, "$cx");
        let lo_s = m.intern("lo").unwrap();
        let imm = |v| Operand::Immediate(Expr::Integer(v));
        let reg_op = Operand::Register;

        assert_err_cases(
            &mut m,
            &[
                ("lw", vec![reg_op(r0), mem(Some(r0), Some(r1), 1, None)]),
                (
                    "lw",
                    vec![
                        reg_op(r0),
                        mem(
                            None,
                            None,
                            1,
                            Some(Expr::reloc_modifier(lo_s, Expr::Integer(4))),
                        ),
                    ],
                ),
                (
                    "lw",
                    vec![reg_op(r0), mem(None, None, 1, Some(Expr::Integer(-4)))],
                ),
                ("swcp", vec![reg_op(c0), mem(Some(r0), Some(r1), 1, None)]),
                (
                    "swcpa",
                    vec![reg_op(c0), mem(Some(r0), None, 2, None), imm(128)],
                ),
                ("swi", vec![imm(-1)]),
                ("mov", vec![reg_op(no_dollar), reg_op(r0)]),
                ("mov", vec![reg_op(bad_digits), reg_op(r0)]),
                (
                    "swcpi",
                    vec![reg_op(bad_c_digits), mem(Some(r0), None, 2, None)],
                ),
                ("tas", vec![reg_op(r0), mem(Some(r0), Some(r1), 1, None)]),
                (
                    "tas",
                    vec![reg_op(r0), mem(Some(r0), None, 1, Some(Expr::Integer(4)))],
                ),
                ("swcpi", vec![reg_op(c0), mem(Some(r0), Some(r1), 2, None)]),
                (
                    "swcpi",
                    vec![reg_op(c0), mem(Some(r0), None, 2, Some(Expr::Integer(4)))],
                ),
                (
                    "ssarb",
                    vec![mem(Some(r0), Some(r1), 1, Some(Expr::Integer(0)))],
                ),
            ],
        );
    }
}
