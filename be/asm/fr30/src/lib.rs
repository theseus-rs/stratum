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
        source: "Stratum two-team clean-room specification (Fujitsu FR30 neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "2026-12-01; clean-room 16/32/48-bit big-endian FR30 ISA specification covering ALU, shifts, bit-memory, loads/stores, dmov, branches, delay slots, multi-register, and coprocessor forms",
    },
    TableProvenance {
        source: "Stratum first-party FR30 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "2026-12-01; structured 16/32/48-bit big-endian FR30 encoder/decoder plus raw insn16/insn8 preservation fallback",
    },
];

/// Total number of structured FR30 instruction forms plus `insn16` and `insn8` raw fallbacks.
pub const INSTRUCTION_FORMS: usize = 167;

/// Representative smoke-test instruction definitions for the FR30 backend.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x9FA0,
        mnemonic: "nop",
        operands: &[],
        little: &[0x9F, 0xA0],
        big: Some(&[0x9F, 0xA0]),
    },
    StaticInstructionDef {
        opcode: 0x9720,
        mnemonic: "ret",
        operands: &[],
        little: &[0x97, 0x20],
        big: Some(&[0x97, 0x20]),
    },
    StaticInstructionDef {
        opcode: 0x9F20,
        mnemonic: "ret:d",
        operands: &[],
        little: &[0x9F, 0x20],
        big: Some(&[0x9F, 0x20]),
    },
    StaticInstructionDef {
        opcode: 0x9F90,
        mnemonic: "leave",
        operands: &[],
        little: &[0x9F, 0x90],
        big: Some(&[0x9F, 0x90]),
    },
];

/// Metadata for the structured FR30 backend.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Fr30,
    aliases: &["fr30", "fr30-unknown-elf"],
    modes: &["fr30"],
    features: &[
        "big-endian",
        "variable-16-32-48",
        "delay-slots",
        "dmov",
        "coprocessor",
        "raw-fallback",
    ],
    operand_kinds: &[
        "register",
        "dedicated-register",
        "coprocessor-register",
        "memory",
        "immediate",
        "reglist-mask",
        "raw-word",
        "raw-byte",
    ],
    provenance: SPEC_PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// FR30 structured assembly backend.
#[derive(Debug, Clone, Copy, Default)]
pub struct Backend;

impl Backend {
    /// Creates the FR30 backend.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Returns the target family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Fr30
    }

    /// Returns the declared instruction form count.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns the FR30 backend metadata.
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

/// Returns the FR30 backend.
#[must_use]
pub const fn backend() -> Backend {
    Backend::new()
}

#[cfg(test)]
mod tests {
    use super::{Backend, INSTRUCTION_FORMS, INSTRUCTIONS, METADATA, backend};
    use alloc::string::ToString;
    use alloc::{vec, vec::Vec};
    use stratum_asm::{
        AsmModule, AsmTarget, Error, Expr, Instruction, IsaFamily, MemoryOperand, Operand,
        Register, TargetBackend,
    };

    fn rt(backend: Backend, module: &mut AsmModule, bytes: &[u8], len: usize) -> Instruction {
        let (mut insn, consumed) = backend.decode_instruction(module, bytes).unwrap().unwrap();
        assert_eq!(consumed, len, "{bytes:02x?}");
        insn.encoding = None;
        let expected = bytes.get(..len).unwrap();
        assert_eq!(backend.encode_instruction(module, &insn).unwrap(), expected);
        insn
    }

    #[test]
    fn short_instructions_leave_the_next_word_in_the_stream() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Fr30));
        for (bytes, first, second) in [
            ([0xA6, 0x34, 0x9F, 0xA0], "add", "nop"),
            ([0xA0, 0x00, 0xB6, 0x34], "addn", "lsl"),
            ([0xFF, 0xFF, 0xA6, 0x34], "bhi:d", "add"),
        ] {
            let insn = rt(backend, &mut module, &bytes, 2);
            assert_eq!(module.resolve(insn.mnemonic).unwrap(), first);
            let insn = rt(backend, &mut module, &bytes[2..], 2);
            assert_eq!(module.resolve(insn.mnemonic).unwrap(), second);
        }
    }

    #[test]
    fn rejects_extreme_branch_and_call_targets() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Fr30));
        let bra = rt(backend, &mut module, &[0xE0, 0x80], 2);
        let beq_d = rt(backend, &mut module, &[0xF2, 0x7F], 2);
        let call = Instruction::new(0, module.intern("call").unwrap());
        let call_d = Instruction::new(0, module.intern("call:d").unwrap());
        for (mut insn, expected) in [
            (bra, "fr30 branch target"),
            (beq_d, "fr30 branch target"),
            (call, "fr30 call target"),
            (call_d, "fr30 call target"),
        ] {
            assert!(insn.encoding.is_none());
            for target in [i128::MIN, i128::MIN + 1, i128::MAX] {
                insn.operands = vec![Operand::Immediate(Expr::Integer(target))];
                assert_eq!(
                    backend
                        .encode_instruction(&module, &insn)
                        .unwrap_err()
                        .to_string(),
                    Error::ValueOutOfRange(expected).to_string()
                );
            }
        }
    }

    #[test]
    fn metadata_and_exhaustively_round_trips_all_16bit_words_and_wide_forms() {
        let backend = backend();
        assert_eq!(Backend.family(), IsaFamily::Fr30);
        assert_eq!(backend.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(backend.metadata(), METADATA);
        const {
            assert!(INSTRUCTION_FORMS == 167);
            assert!(!INSTRUCTIONS.is_empty());
        }

        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Fr30));
        assert!(
            backend
                .decode_instruction(&mut module, &[])
                .unwrap()
                .is_none()
        );

        // Exhaustively verify all 65,536 2-byte patterns (including truncated wide prefixes -> insn16)
        for word in 0_u16..=u16::MAX {
            let bytes = word.to_be_bytes();
            let _ = rt(backend, &mut module, &bytes, 2);
        }

        // Trailing single byte -> insn8
        let insn8 = rt(backend, &mut module, &[0x5A], 1);
        assert_eq!(module.resolve(insn8.mnemonic).unwrap(), "insn8");

        let wide: &[(&str, &[u8])] = &[
            ("ldi:20", &[0x9B, 0xA3, 0x12, 0x34]),
            ("copop", &[0x9F, 0xC5, 0xAB, 0x23]),
            ("copld", &[0x9F, 0xD2, 0x11, 0x45]),
            ("copst", &[0x9F, 0xE7, 0x22, 0x67]),
            ("copsv", &[0x9F, 0xF9, 0x33, 0x89]),
            ("copsv", &[0x9F, 0xFF, 0x9F, 0xA0]),
            ("ldi:32", &[0x9F, 0x84, 0xDE, 0xAD, 0xBE, 0xEF]),
        ];
        for &(name, bytes) in wide {
            let insn = rt(backend, &mut module, bytes, bytes.len());
            assert_eq!(module.resolve(insn.mnemonic).unwrap(), name);
            for end in 1..bytes.len() {
                let prefix = bytes.get(..end).unwrap();
                let trunc = rt(backend, &mut module, prefix, end.min(2));
                let fallback = if end == 1 { "insn8" } else { "insn16" };
                assert_eq!(module.resolve(trunc.mnemonic).unwrap(), fallback);
            }
        }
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

    #[test]
    #[expect(clippy::too_many_lines, reason = "error-path coverage matrix")]
    fn verifies_aliases_and_error_paths() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Fr30));
        let ac = reg(&mut module, "ac");
        let fp = reg(&mut module, "fp");
        let sp = reg(&mut module, "sp");
        let r0 = reg(&mut module, "r0");
        let r1 = reg(&mut module, "r1");
        let bad = reg(&mut module, "r16");
        let bad_cr = reg(&mut module, "cr16");
        let sym = module.intern("lbl").unwrap();

        // Check aliases ac/fp/sp and ldi8/ldi20/ldi32
        let mut insn = Instruction::new(0, module.intern("mov").unwrap());
        insn.operands = vec![Operand::Register(ac), Operand::Register(fp)];
        assert_eq!(
            backend.encode_instruction(&module, &insn).unwrap(),
            [0x8B, 0xDE]
        );
        insn.operands = vec![Operand::Register(sp), Operand::Register(r0)];
        assert_eq!(
            backend.encode_instruction(&module, &insn).unwrap(),
            [0x8B, 0xF0]
        );
        let mut ldi8 = Instruction::new(0, module.intern("ldi8").unwrap());
        ldi8.operands = vec![
            Operand::Immediate(Expr::Integer(0x5A)),
            Operand::Register(r1),
        ];
        assert_eq!(
            backend.encode_instruction(&module, &ldi8).unwrap(),
            [0xC5, 0xA1]
        );
        let mut ldi20 = Instruction::new(0, module.intern("ldi20").unwrap());
        ldi20.operands = vec![
            Operand::Immediate(Expr::Integer(0x1_2345)),
            Operand::Register(r1),
        ];
        assert_eq!(
            backend.encode_instruction(&module, &ldi20).unwrap(),
            [0x9B, 0x11, 0x23, 0x45]
        );
        let mut ldi32 = Instruction::new(0, module.intern("ldi32").unwrap());
        ldi32.operands = vec![
            Operand::Immediate(Expr::Integer(0x1234_5678)),
            Operand::Register(r1),
        ];
        assert_eq!(
            backend.encode_instruction(&module, &ldi32).unwrap(),
            [0x9F, 0x81, 0x12, 0x34, 0x56, 0x78]
        );

        // Unaligned dmov/dmovh/dmovb direct addresses silently shift right
        let r13 = reg(&mut module, "r13");
        let r15 = reg(&mut module, "r15");
        for (mnem, ops, expected) in [
            (
                "dmov",
                vec![
                    mem(Some(r13), None, 2, None),
                    mem(None, None, 1, Some(Expr::Integer(0x3FF))),
                ],
                [0x1C, 0xFF],
            ),
            (
                "dmov",
                vec![
                    mem(Some(r15), None, 2, None),
                    mem(None, None, 1, Some(Expr::Integer(38))),
                ],
                [0x1B, 0x09],
            ),
            (
                "dmov",
                vec![
                    mem(None, None, 1, Some(Expr::Integer(2))),
                    mem(Some(r15), None, 3, None),
                ],
                [0x0B, 0x00],
            ),
            (
                "dmovh",
                vec![
                    mem(Some(r13), None, 2, None),
                    mem(None, None, 1, Some(Expr::Integer(0x1FF))),
                ],
                [0x1D, 0xFF],
            ),
            (
                "dmovb",
                vec![
                    Operand::Register(r13),
                    mem(None, None, 1, Some(Expr::Integer(0xFF))),
                ],
                [0x1A, 0xFF],
            ),
        ] {
            let mut dmov_insn = Instruction::new(0, module.intern(mnem).unwrap());
            dmov_insn.operands = ops;
            assert_eq!(
                backend.encode_instruction(&module, &dmov_insn).unwrap(),
                expected
            );
        }

        let err_cases: &[(&str, Vec<Operand>)] = &[
            ("insn8", vec![Operand::Immediate(Expr::Integer(256))]),
            ("insn8", vec![]),
            ("insn16", vec![Operand::Immediate(Expr::Integer(65536))]),
            ("ldi:20", vec![]),
            (
                "ldi:20",
                vec![
                    Operand::Immediate(Expr::Integer(0x10_0000)),
                    Operand::Register(r0),
                ],
            ),
            ("ldi:32", vec![]),
            (
                "ldi:32",
                vec![
                    Operand::Immediate(Expr::Integer(1_i128 << 33)),
                    Operand::Register(r0),
                ],
            ),
            ("copop", vec![]),
            (
                "copop",
                vec![
                    Operand::Immediate(Expr::Integer(16)),
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Register(r0),
                    Operand::Register(r0),
                ],
            ),
            (
                "copop",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Register(r0),
                    Operand::Register(r0),
                ],
            ),
            (
                "copop",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Register(bad_cr),
                    Operand::Register(bad_cr),
                ],
            ),
            (
                "copop",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Register(reg(&mut module, "crbad")),
                    Operand::Register(reg(&mut module, "cr0")),
                ],
            ),
            (
                "copop",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Register(r0),
                ],
            ),
            ("nop", vec![Operand::Immediate(Expr::Integer(0))]),
            ("div0s", vec![]),
            ("int", vec![Operand::Immediate(Expr::Integer(256))]),
            ("bra", vec![Operand::Immediate(Expr::Integer(3))]),
            ("bra", vec![Operand::Immediate(Expr::Integer(300))]),
            ("call", vec![]),
            ("call", vec![Operand::Immediate(Expr::Integer(3))]),
            ("call", vec![Operand::Immediate(Expr::Integer(4096))]),
            ("jmp", vec![]),
            ("ldi:8", vec![]),
            ("enter", vec![Operand::Immediate(Expr::Integer(3))]),
            ("enter", vec![Operand::Immediate(Expr::Integer(1024))]),
            ("addsp", vec![Operand::Immediate(Expr::Integer(3))]),
            ("addsp", vec![Operand::Immediate(Expr::Integer(512))]),
            ("ldres", vec![]),
            ("stres", vec![]),
            ("xchb", vec![]),
            ("mov", vec![]),
            (
                "mov",
                vec![Operand::Immediate(Expr::Integer(0)), Operand::Register(r0)],
            ),
            ("mov", vec![Operand::Register(bad), Operand::Register(r0)]),
            ("ld", vec![]),
            (
                "ld",
                vec![mem(Some(r0), None, 2, None), Operand::Register(r1)],
            ),
            ("ld", vec![mem(None, None, 2, None), Operand::Register(r1)]),
            (
                "ld",
                vec![mem(Some(sp), Some(r0), 2, None), Operand::Register(r1)],
            ),
            (
                "ld",
                vec![
                    mem(Some(sp), None, 2, Some(Expr::Integer(4))),
                    Operand::Register(r1),
                ],
            ),
            ("st", vec![]),
            (
                "st",
                vec![Operand::Register(r1), mem(Some(r0), None, 3, None)],
            ),
            ("st", vec![Operand::Register(r1), mem(None, None, 3, None)]),
            (
                "st",
                vec![Operand::Register(r1), mem(Some(sp), Some(r0), 3, None)],
            ),
            (
                "st",
                vec![
                    Operand::Register(r1),
                    mem(Some(sp), None, 3, Some(Expr::Integer(4))),
                ],
            ),
            (
                "ld",
                vec![mem(Some(r0), None, 4, None), Operand::Register(r1)],
            ),
            ("ld", vec![mem(None, None, 1, None), Operand::Register(r1)]),
            (
                "ld",
                vec![mem(Some(r0), Some(r1), 1, None), Operand::Register(r1)],
            ),
            (
                "ld",
                vec![
                    mem(Some(r13), Some(r1), 1, Some(Expr::Integer(4))),
                    Operand::Register(r0),
                ],
            ),
            (
                "ld",
                vec![
                    mem(Some(fp), None, 1, Some(Expr::Symbol(sym))),
                    Operand::Register(r1),
                ],
            ),
            (
                "ld",
                vec![
                    mem(Some(fp), None, 1, Some(Expr::Integer(3))),
                    Operand::Register(r1),
                ],
            ),
            (
                "ld",
                vec![
                    mem(Some(fp), None, 1, Some(Expr::Integer(-516))),
                    Operand::Register(r1),
                ],
            ),
            (
                "ld",
                vec![
                    mem(Some(fp), None, 1, Some(Expr::Integer(512))),
                    Operand::Register(r1),
                ],
            ),
            (
                "ld",
                vec![
                    mem(Some(sp), None, 1, Some(Expr::Integer(64))),
                    Operand::Register(r1),
                ],
            ),
            (
                "ld",
                vec![
                    mem(Some(sp), None, 1, Some(Expr::Integer(2))),
                    Operand::Register(r1),
                ],
            ),
            (
                "lduh",
                vec![
                    mem(Some(sp), None, 1, Some(Expr::Integer(4))),
                    Operand::Register(r1),
                ],
            ),
            (
                "ld",
                vec![
                    mem(Some(r0), None, 1, Some(Expr::Integer(4))),
                    Operand::Register(r1),
                ],
            ),
            ("dmov", vec![]),
            (
                "dmov",
                vec![
                    mem(None, None, 1, Some(Expr::Integer(0))),
                    mem(Some(r0), None, 3, None),
                ],
            ),
            (
                "dmov",
                vec![
                    mem(None, None, 1, Some(Expr::Integer(0))),
                    mem(Some(r0), None, 2, None),
                ],
            ),
            (
                "dmov",
                vec![
                    mem(None, None, 1, Some(Expr::Integer(0))),
                    Operand::Immediate(Expr::Integer(0)),
                ],
            ),
            (
                "dmov",
                vec![
                    mem(Some(r0), None, 2, None),
                    mem(None, None, 1, Some(Expr::Integer(0))),
                ],
            ),
            (
                "dmov",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    mem(None, None, 1, Some(Expr::Integer(0))),
                ],
            ),
            ("dmov", vec![Operand::Register(r0), Operand::Register(r1)]),
            (
                "dmov",
                vec![Operand::Register(r0), mem(Some(r1), None, 1, None)],
            ),
            (
                "dmov",
                vec![
                    Operand::Register(r0),
                    mem(None, None, 1, Some(Expr::Integer(0))),
                ],
            ),
            (
                "dmov",
                vec![
                    mem(Some(r13), None, 3, None),
                    mem(None, None, 1, Some(Expr::Integer(0))),
                ],
            ),
            (
                "dmov",
                vec![
                    mem(None, None, 2, Some(Expr::Integer(0))),
                    Operand::Register(r13),
                ],
            ),
            (
                "dmov",
                vec![
                    mem(None, Some(r0), 1, Some(Expr::Integer(0))),
                    Operand::Register(ac),
                ],
            ),
            (
                "dmov",
                vec![mem(None, None, 1, None), Operand::Register(ac)],
            ),
            (
                "dmov",
                vec![
                    mem(None, None, 1, Some(Expr::Integer(0x400))),
                    Operand::Register(reg(&mut module, "r13")),
                ],
            ),
            (
                "dmov",
                vec![
                    mem(None, None, 1, Some(Expr::Integer(-1))),
                    Operand::Register(reg(&mut module, "r13")),
                ],
            ),
            (
                "dmovh",
                vec![
                    mem(None, None, 1, Some(Expr::Integer(0x200))),
                    Operand::Register(reg(&mut module, "r13")),
                ],
            ),
            (
                "dmovb",
                vec![
                    mem(None, None, 1, Some(Expr::Integer(0x100))),
                    Operand::Register(reg(&mut module, "r13")),
                ],
            ),
            (
                "dmov",
                vec![
                    mem(None, None, 1, Some(Expr::Integer(0))),
                    Operand::Register(ac),
                ],
            ),
            (
                "dmov",
                vec![
                    mem(None, None, 1, Some(Expr::Integer(0))),
                    mem(Some(sp), None, 3, None),
                ],
            ),
            (
                "dmov",
                vec![
                    mem(Some(sp), None, 2, None),
                    mem(None, None, 1, Some(Expr::Integer(0))),
                ],
            ),
            (
                "dmovh",
                vec![
                    mem(None, None, 1, Some(Expr::Integer(0))),
                    mem(Some(reg(&mut module, "r15")), None, 3, None),
                ],
            ),
            (
                "dmovh",
                vec![
                    mem(Some(reg(&mut module, "r15")), None, 2, None),
                    mem(None, None, 1, Some(Expr::Integer(0))),
                ],
            ),
            ("add", vec![Operand::Register(r0)]),
            (
                "add2",
                vec![Operand::Immediate(Expr::Integer(0)), Operand::Register(r0)],
            ),
            (
                "add2",
                vec![
                    Operand::Immediate(Expr::Integer(-1)),
                    Operand::Register(bad),
                ],
            ),
            (
                "and",
                vec![Operand::Register(bad), mem(Some(r0), None, 1, None)],
            ),
            (
                "bandl",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    mem(Some(bad), None, 1, None),
                ],
            ),
            ("add2", vec![Operand::Register(r0)]),
            ("andh", vec![Operand::Register(r0)]),
            ("bandl", vec![Operand::Register(r0)]),
            ("div0s", vec![Operand::Immediate(Expr::Integer(0))]),
            ("bogus", vec![]),
            (
                "ldres",
                vec![
                    mem(Some(r0), None, 1, None),
                    Operand::Immediate(Expr::Integer(0)),
                ],
            ),
            (
                "ldres",
                vec![
                    mem(None, None, 2, None),
                    Operand::Immediate(Expr::Integer(0)),
                ],
            ),
            (
                "ldres",
                vec![
                    mem(Some(r0), Some(r1), 2, None),
                    Operand::Immediate(Expr::Integer(0)),
                ],
            ),
            (
                "ldres",
                vec![
                    mem(Some(r0), None, 2, Some(Expr::Integer(4))),
                    Operand::Immediate(Expr::Integer(0)),
                ],
            ),
            (
                "xchb",
                vec![mem(Some(r0), None, 2, None), Operand::Register(r1)],
            ),
            (
                "xchb",
                vec![mem(Some(r0), Some(r1), 1, None), Operand::Register(r1)],
            ),
            (
                "xchb",
                vec![
                    mem(Some(r0), None, 1, Some(Expr::Integer(4))),
                    Operand::Register(r1),
                ],
            ),
            (
                "xchb",
                vec![mem(None, None, 1, None), Operand::Register(r1)],
            ),
            (
                "dmov",
                vec![
                    mem(None, None, 1, Some(Expr::Integer(0))),
                    mem(Some(sp), Some(r0), 3, None),
                ],
            ),
            (
                "dmov",
                vec![
                    mem(None, None, 1, Some(Expr::Integer(0))),
                    mem(Some(sp), None, 3, Some(Expr::Integer(4))),
                ],
            ),
            (
                "dmov",
                vec![
                    mem(None, None, 1, Some(Expr::Integer(0))),
                    mem(None, None, 3, None),
                ],
            ),
            (
                "add",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Immediate(Expr::Integer(0)),
                ],
            ),
            (
                "add",
                vec![Operand::Immediate(Expr::Symbol(sym)), Operand::Register(r0)],
            ),
            (
                "mov",
                vec![
                    Operand::Register(reg(&mut module, "xx")),
                    Operand::Register(r0),
                ],
            ),
            (
                "mov",
                vec![
                    Operand::Register(reg(&mut module, "rbad")),
                    Operand::Register(r0),
                ],
            ),
            (
                "add",
                vec![Operand::Immediate(Expr::Integer(-1)), Operand::Register(r0)],
            ),
            (
                "add",
                vec![Operand::Register(r0), Operand::Immediate(Expr::Integer(0))],
            ),
        ];

        for (mnem, ops) in err_cases {
            let mnem_id = module.intern(mnem).unwrap();
            let mut insn = Instruction::new(0, mnem_id);
            insn.operands = ops.clone();
            assert!(
                backend.encode_instruction(&module, &insn).is_err(),
                "expected error for {mnem} {ops:?}"
            );
        }
    }
}
