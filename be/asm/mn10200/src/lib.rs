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

const ALIASES: &[&str] = &["mn10200", "mn102", "mn10200-elf", "mn10200-unknown-elf"];

const SPEC_PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Matsushita/Panasonic MN10200 neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "2026-12-01; clean-room 1-to-5-byte little-endian MN10200 ISA specification covering data/address/special registers, memory transfers, ALU, logic, shifts, bit operations, branches, jumps, calls, and control instructions",
    },
    TableProvenance {
        source: "Stratum first-party MN10200 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "2026-12-01; structured 1-to-5-byte little-endian MN10200 encoder/decoder plus raw insn8 preservation fallback",
    },
];

/// Total number of structured MN10200 instruction forms (161) plus the `insn8` raw fallback.
pub const INSTRUCTION_FORMS: usize = 162;

/// Representative smoke-test instruction definitions for the MN10200 backend.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0xF6,
        mnemonic: "nop",
        operands: &[],
        little: &[0xF6],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0xFE,
        mnemonic: "rts",
        operands: &[],
        little: &[0xFE],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0xEB,
        mnemonic: "rti",
        operands: &[],
        little: &[0xEB],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0xFF,
        mnemonic: "break",
        operands: &[],
        little: &[0xFF],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0xF010,
        mnemonic: "syscall",
        operands: &[],
        little: &[0xF0, 0x10],
        big: None,
    },
];

/// Metadata for the structured MN10200 backend.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Mn10200,
    aliases: ALIASES,
    modes: &["mn10200"],
    features: &[
        "little-endian",
        "variable-1-to-5-bytes",
        "24-bit-registers",
        "extended-branches",
        "raw-fallback",
    ],
    operand_kinds: &[
        "data-register",
        "address-register",
        "special-register",
        "immediate",
        "memory-indirect",
        "memory-displacement",
        "memory-indexed",
        "memory-absolute",
        "raw-byte",
    ],
    provenance: SPEC_PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// MN10200 structured assembly backend.
#[derive(Debug, Clone, Copy, Default)]
pub struct Backend;

impl Backend {
    /// Creates the MN10200 backend.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Returns the target family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Mn10200
    }

    /// Returns the declared instruction form count.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns the MN10200 backend metadata.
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

/// Returns the MN10200 backend.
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

    fn rt_exact(backend: Backend, module: &mut AsmModule, bytes: &[u8]) -> Instruction {
        let (mut insn, consumed) = backend.decode_instruction(module, bytes).unwrap().unwrap();
        assert_eq!(consumed, bytes.len(), "bytes={bytes:02X?}");
        insn.encoding = None;
        assert_eq!(
            backend.encode_instruction(module, &insn).unwrap(),
            bytes,
            "round-trip mismatch for {bytes:02X?}"
        );
        insn
    }

    fn rt_any(backend: Backend, module: &mut AsmModule, bytes: &[u8]) -> (Instruction, usize) {
        let (mut insn, consumed) = backend.decode_instruction(module, bytes).unwrap().unwrap();
        assert!(consumed >= 1);
        assert!(consumed <= bytes.len());
        insn.encoding = None;
        let expected = bytes.get(..consumed).unwrap();
        assert_eq!(
            backend.encode_instruction(module, &insn).unwrap(),
            expected,
            "round-trip mismatch for {bytes:02X?}"
        );
        (insn, consumed)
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
    fn metadata_and_smoke_table_are_consistent() {
        let backend = backend();
        assert_eq!(Backend::new().family(), IsaFamily::Mn10200);
        assert_eq!(Backend.family(), IsaFamily::Mn10200);
        assert_eq!(backend.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(backend.metadata(), METADATA);
        const {
            assert!(INSTRUCTION_FORMS == 162);
            assert!(!INSTRUCTIONS.is_empty());
        }

        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mn10200));
        assert!(
            backend
                .decode_instruction(&mut module, &[])
                .unwrap()
                .is_none()
        );
        for def in INSTRUCTIONS {
            let insn = rt_exact(backend, &mut module, def.little);
            assert_eq!(module.resolve(insn.mnemonic).unwrap(), def.mnemonic);
        }
    }

    #[test]
    fn exhaustively_round_trips_primary_and_two_byte_prefix_spaces() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mn10200));

        // Exhaustively exercise all 256 primary byte0 values with 5-byte buffers (canonical payload)
        // and with 1-byte buffers (exercising truncation fallback to insn8).
        for b0 in 0_u8..=u8::MAX {
            let _ = rt_any(backend, &mut module, &[b0]);
            if !matches!(b0, 0xF0..=0xF5 | 0xF7) {
                let buf = [b0, 0x05, 0x02];
                let _ = rt_any(backend, &mut module, &buf);
            }
        }
        // Specific primary truncation and non-canonical checks.
        for short in [
            &[0x40][..],
            &[0x80][..],
            &[0xC0, 0x12][..],
            &[0xD0][..],
            &[0xDC, 0x34][..],
            &[0xE0][..],
            &[0xEC, 0x56][..],
            &[0xF8, 0x01][..],
            &[0xF8, 0x01, 0x00][..], // non-canonical s16 fitting in s8 -> insn8
            &[0xFC, 0x01][..],
            &[0xFD, 0x01][..],
        ] {
            let (insn, consumed) = rt_any(backend, &mut module, short);
            assert_eq!(consumed, 1);
            assert_eq!(module.resolve(insn.mnemonic).unwrap(), "insn8");
        }

        // Exhaustively verify all 256 byte1 values for 0xF0, 0xF1, 0xF2, 0xF3.
        for prefix in [0xF0_u8, 0xF1, 0xF2, 0xF3] {
            let (trunc, consumed) = rt_any(backend, &mut module, &[prefix]);
            assert_eq!(consumed, 1);
            assert_eq!(module.resolve(trunc.mnemonic).unwrap(), "insn8");
            for b1 in 0_u8..=u8::MAX {
                let _ = rt_any(backend, &mut module, &[prefix, b1]);
            }
        }
    }

    #[test]
    fn exhaustively_round_trips_f4_f5_and_f7_prefix_spaces() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mn10200));

        // Prefix 0xF5: truncated + all 256 byte1 values.
        let (trunc, consumed) = rt_any(backend, &mut module, &[0xF5, 0x00]);
        assert_eq!(consumed, 1);
        assert_eq!(module.resolve(trunc.mnemonic).unwrap(), "insn8");
        for b1 in 0_u8..=u8::MAX {
            let _ = rt_any(backend, &mut module, &[0xF5, b1, 0x7F]);
            let _ = rt_any(backend, &mut module, &[0xF5, b1, 0x80]);
        }

        // Prefix 0xF7: truncated + all 256 byte1 values with both canonical (0x0100, -200)
        // and non-canonical (0x0001) payloads.
        let (trunc, consumed) = rt_any(backend, &mut module, &[0xF7, 0x00, 0x00]);
        assert_eq!(consumed, 1);
        assert_eq!(module.resolve(trunc.mnemonic).unwrap(), "insn8");
        for b1 in 0_u8..=u8::MAX {
            let _ = rt_any(backend, &mut module, &[0xF7, b1, 0x00, 0x01]);
            let _ = rt_any(backend, &mut module, &[0xF7, b1, 0x38, 0xFF]);
            let _ = rt_any(backend, &mut module, &[0xF7, b1, 0x01, 0x00]);
        }

        // Prefix 0xF4: truncated + all 256 byte1 values across positive 24-bit, negative 24-bit,
        // high-unsigned 24-bit (0xFF_8000..=0xFF_FFFF), and non-canonical small payloads.
        let (trunc, consumed) = rt_any(backend, &mut module, &[0xF4, 0x00, 0x00, 0x00]);
        assert_eq!(consumed, 1);
        assert_eq!(module.resolve(trunc.mnemonic).unwrap(), "insn8");
        for b1 in 0_u8..=u8::MAX {
            // Positive > 0xFFFF (0x01_2345)
            let _ = rt_any(backend, &mut module, &[0xF4, b1, 0x45, 0x23, 0x01]);
            // Negative outside s16 (-0x1_0000 = 0xFF_0000)
            let _ = rt_any(backend, &mut module, &[0xF4, b1, 0x00, 0x00, 0xFF]);
            // Negative inside s16 / high unsigned 24-bit (0xFF_FFFF)
            let _ = rt_any(backend, &mut module, &[0xF4, b1, 0xFF, 0xFF, 0xFF]);
            // Small value (0x00_0001) -> non-canonical except movb (a24), dn
            let _ = rt_any(backend, &mut module, &[0xF4, b1, 0x01, 0x00, 0x00]);
        }
    }

    #[test]
    fn encodes_indirect_zero_disp_aliases_and_expressions() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mn10200));
        let d0 = reg(&mut module, "d0");
        let d2 = reg(&mut module, "d2");
        let a1 = reg(&mut module, "a1");
        let a3 = reg(&mut module, "a3");

        let cases: &[(&str, Vec<Operand>, &[u8])] = &[
            (
                "mov",
                vec![Operand::Register(a3), mem(Some(a1), None, 1, None)],
                &[0x57, 0x00],
            ),
            (
                "mov",
                vec![mem(Some(a1), None, 1, None), Operand::Register(a3)],
                &[0x77, 0x00],
            ),
            (
                "movb",
                vec![mem(Some(a1), None, 1, None), Operand::Register(d2)],
                &[0xF5, 0x26, 0x00],
            ),
            (
                "movx",
                vec![Operand::Register(d2), mem(Some(a1), None, 1, None)],
                &[0xF5, 0x56, 0x00],
            ),
            (
                "movx",
                vec![mem(Some(a1), None, 1, None), Operand::Register(d2)],
                &[0xF5, 0x76, 0x00],
            ),
            // Explicit (0, a1) uses 2-byte displacement form rather than 1-byte indirect.
            (
                "mov",
                vec![
                    Operand::Register(d0),
                    mem(Some(a1), None, 1, Some(Expr::Integer(0))),
                ],
                &[0x44, 0x00],
            ),
            // Expression operand with integer constant.
            (
                "mov",
                vec![
                    Operand::Expression(Expr::Integer(12)),
                    Operand::Register(d0),
                ],
                &[0x80, 0x0C],
            ),
        ];

        for (mnem, ops, expected) in cases {
            let mut insn = Instruction::new(0, module.intern(mnem).unwrap());
            insn.operands = ops.clone();
            assert_eq!(
                backend.encode_instruction(&module, &insn).unwrap(),
                *expected
            );
        }
    }

    fn assert_err_cases(
        backend: Backend,
        module: &mut AsmModule,
        err_cases: &[(&str, Vec<Operand>)],
    ) {
        for (mnem, ops) in err_cases {
            let mut insn = Instruction::new(0, module.intern(mnem).unwrap());
            insn.operands = ops.clone();
            assert!(
                backend.encode_instruction(module, &insn).is_err(),
                "expected error for {mnem} {ops:?}"
            );
        }
    }

    #[test]
    fn covers_operand_and_control_encoder_error_paths() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mn10200));
        let d0 = reg(&mut module, "d0");
        let d1 = reg(&mut module, "d1");
        let a0 = reg(&mut module, "a0");
        let a1 = reg(&mut module, "a1");
        let bad_reg = reg(&mut module, "d4");
        let sym = module.intern("lbl").unwrap();

        let err_cases: &[(&str, Vec<Operand>)] = &[
            ("unknown_op", vec![]),
            ("nop", vec![Operand::Register(bad_reg)]),
            ("nop", vec![Operand::Immediate(Expr::Symbol(sym))]),
            ("nop", vec![Operand::VectorLane(0)]),
            (
                "mov",
                vec![mem(Some(a0), None, 2, None), Operand::Register(d0)],
            ),
            (
                "mov",
                vec![mem(Some(d0), None, 1, None), Operand::Register(d1)],
            ),
            (
                "mov",
                vec![
                    mem(Some(d0), None, 1, Some(Expr::Integer(4))),
                    Operand::Register(d1),
                ],
            ),
            (
                "mov",
                vec![mem(Some(a0), Some(a1), 1, None), Operand::Register(d0)],
            ),
            ("mov", vec![mem(None, None, 1, None), Operand::Register(d0)]),
            ("nop", vec![Operand::Immediate(Expr::Integer(0))]),
            ("insn8", vec![]),
            ("insn8", vec![Operand::Register(d0)]),
            ("insn8", vec![Operand::Immediate(Expr::Integer(256))]),
            ("extx", vec![]),
            ("extx", vec![Operand::Register(a0)]),
            ("bra", vec![]),
            ("bra", vec![Operand::Register(d0)]),
            ("bra", vec![Operand::Immediate(Expr::Integer(128))]),
            ("bltx", vec![]),
            ("bltx", vec![Operand::Register(d0)]),
            ("bltx", vec![Operand::Immediate(Expr::Integer(-129))]),
            ("jmp", vec![]),
            ("jmp", vec![Operand::Register(a0)]),
            ("jmp", vec![Operand::Immediate(Expr::Integer(0x0100_0000))]),
            ("jmp", vec![Operand::Immediate(Expr::Integer(-0x0080_0001))]),
            ("jmp", vec![Operand::Immediate(Expr::Integer(-0x0200_0000))]),
            ("jmp", vec![Operand::Immediate(Expr::Integer(i128::MAX))]),
        ];
        assert_err_cases(backend, &mut module, err_cases);
    }

    #[test]
    fn covers_transfer_and_alu_encoder_error_paths() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mn10200));
        let d0 = reg(&mut module, "d0");
        let d1 = reg(&mut module, "d1");
        let a0 = reg(&mut module, "a0");
        let psw = reg(&mut module, "psw");

        let err_cases: &[(&str, Vec<Operand>)] = &[
            ("mov", vec![]),
            ("mov", vec![Operand::Register(d0), Operand::Register(d0)]),
            ("mov", vec![Operand::Register(psw), Operand::Register(a0)]),
            (
                "mov",
                vec![
                    Operand::Register(d0),
                    mem(None, None, 1, Some(Expr::Integer(-1))),
                ],
            ),
            (
                "mov",
                vec![
                    Operand::Register(d0),
                    mem(None, None, 1, Some(Expr::Integer(0x0100_0000))),
                ],
            ),
            ("movb", vec![]),
            ("movb", vec![Operand::Register(a0), Operand::Register(d0)]),
            ("movbu", vec![]),
            ("movbu", vec![Operand::Register(d0), Operand::Register(d1)]),
            ("movx", vec![]),
            ("movx", vec![Operand::Register(d0), Operand::Register(d1)]),
            ("add", vec![]),
            ("add", vec![Operand::Register(psw), Operand::Register(d0)]),
            ("sub", vec![]),
            ("sub", vec![Operand::Register(psw), Operand::Register(d0)]),
            ("cmp", vec![]),
            ("cmp", vec![Operand::Register(psw), Operand::Register(d0)]),
            ("addc", vec![]),
            ("addc", vec![Operand::Register(a0), Operand::Register(d0)]),
            ("addnf", vec![]),
            (
                "addnf",
                vec![Operand::Immediate(Expr::Integer(1)), Operand::Register(d0)],
            ),
            ("and", vec![]),
            ("and", vec![Operand::Register(a0), Operand::Register(d0)]),
            (
                "and",
                vec![
                    Operand::Immediate(Expr::Integer(65536)),
                    Operand::Register(d0),
                ],
            ),
            (
                "xor",
                vec![Operand::Immediate(Expr::Integer(-1)), Operand::Register(d0)],
            ),
            ("bset", vec![]),
            ("bset", vec![Operand::Register(d0), Operand::Register(a0)]),
        ];
        assert_err_cases(backend, &mut module, err_cases);
    }
}
