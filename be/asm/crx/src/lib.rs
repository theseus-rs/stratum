#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod decode;
mod encode;
mod tables;

use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, FamilyMetadata, Instruction, IsaFamily, Result, StaticInstructionDef,
    TableProvenance, TargetBackend,
};

const SPEC_PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (CompactRISC CRX neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "2026-12-01; clean-room 16/32/48-bit little-endian-halfword CRX ISA specification covering ALU/cst4, shifts, branches, cmpb, 7 memory modes, bit ops, stack/multi-reg, coprocessor, ram/rim, and 0x3008 extended ops",
    },
    TableProvenance {
        source: "Stratum first-party CRX backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "2026-12-01; structured 16/32/48-bit CRX encoder/decoder plus raw insn16/insn8 preservation fallback",
    },
];

/// Total number of structured CRX instruction forms plus `insn16` and `insn8` raw fallbacks.
pub const INSTRUCTION_FORMS: usize = 346;

/// Representative smoke-test instruction definitions for the CRX backend.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x3002,
        mnemonic: "nop",
        operands: &[],
        little: &[0x02, 0x30],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x3003,
        mnemonic: "retx",
        operands: &[],
        little: &[0x03, 0x30],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x3004,
        mnemonic: "di",
        operands: &[],
        little: &[0x04, 0x30],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x3005,
        mnemonic: "ei",
        operands: &[],
        little: &[0x05, 0x30],
        big: None,
    },
];

/// Metadata for the structured CRX backend.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Crx,
    aliases: &["crx", "compactrisc-crx", "crx-unknown-elf"],
    modes: &["crx"],
    features: &[
        "little-endian-halfwords",
        "variable-16-32-48",
        "cst4-immediates",
        "indexed-memory",
        "bit-ops",
        "coprocessor",
        "dsp-extended",
        "raw-fallback",
    ],
    operand_kinds: &[
        "register",
        "processor-register",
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

/// CRX structured assembly backend.
#[derive(Debug, Clone, Copy, Default)]
pub struct Backend;

impl Backend {
    /// Creates the CRX backend.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Returns the target family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Crx
    }

    /// Returns the declared instruction form count.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns the CRX backend metadata.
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

/// Returns the CRX backend.
#[must_use]
pub const fn backend() -> Backend {
    Backend::new()
}

#[cfg(test)]
mod tests {
    use super::{Backend, INSTRUCTION_FORMS, INSTRUCTIONS, METADATA, backend};
    use crate::tables::{hw2_le, hw3_le};
    use alloc::{vec, vec::Vec};
    use stratum_asm::{
        AsmModule, AsmTarget, Expr, Instruction, IsaFamily, MemoryOperand, Operand, Register,
        TargetBackend,
    };

    fn rt(backend: Backend, module: &mut AsmModule, bytes: &[u8]) -> Instruction {
        let (mut insn, consumed) = backend.decode_instruction(module, bytes).unwrap().unwrap();
        assert_eq!(consumed, bytes.len());
        insn.encoding = None;
        assert_eq!(backend.encode_instruction(module, &insn).unwrap(), bytes);
        insn
    }

    #[test]
    fn metadata_and_exhaustively_round_trips_all_65536_single_halfwords() {
        let backend = backend();
        assert_eq!(Backend.family(), IsaFamily::Crx);
        assert_eq!(backend.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(backend.metadata(), METADATA);
        const {
            assert!(INSTRUCTION_FORMS == 346);
            assert!(!INSTRUCTIONS.is_empty());
        }

        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Crx));
        assert!(
            backend
                .decode_instruction(&mut module, &[])
                .unwrap()
                .is_none()
        );

        // Exhaustively verify all 65,536 2-byte patterns (including truncated 32/48-bit -> insn16)
        for hw0 in 0_u16..=u16::MAX {
            let bytes = hw0.to_le_bytes();
            let _ = rt(backend, &mut module, &bytes);
        }

        // Single trailing byte -> insn8
        let i8 = rt(backend, &mut module, &[0x77]);
        assert_eq!(module.resolve(i8.mnemonic).unwrap(), "insn8");
    }

    #[test]
    fn round_trips_all_32bit_and_48bit_crx_instruction_groups() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Crx));

        let samples: &[Vec<u8>] = &[
            // ALU 32-bit & 48-bit
            hw2_le(0x01E2, 0x0005),
            hw2_le(0x21E3, 0x1234),
            hw3_le(0x21F4, 0x1234, 0x5678),
            // Branches 32-bit & 48-bit
            hw2_le(0x7E7E, 0x0100),
            hw3_le(0x707F, 0x0001, 0x0000),
            // dbnz / bal 32-bit & 48-bit
            hw2_le(0x3041, 0x0020),
            hw2_le(0x3052, 0xFFE0),
            hw2_le(0x3063, 0x0040),
            hw2_le(0x307E, 0x0010),
            hw3_le(0x317E, 0x0002, 0x0000),
            // cmpb reg & imm4 32-bit & 48-bit
            hw2_le(0x3081, 0x2010),
            hw2_le(0x3092, 0x31F0),
            hw2_le(0x30A3, 0x4408),
            hw2_le(0x30C1, 0x5508),
            hw3_le(0x31E5, 0x6C01, 0x0000),
            // Loads & stores: disp16, disp32, abs32, disp12+, disp6, disp22
            hw2_le(0x81E2, 0x0080),
            hw3_le(0xA3F4, 0x0002, 0x0000),
            hw3_le(0x3321, 0x0010, 0x2000),
            hw2_le(0x32A1, 0x2010),
            hw2_le(0x32E1, 0x2385),
            hw3_le(0x33E1, 0x23C1, 0x0000),
            hw2_le(0xC1E2, 0x0080),
            hw3_le(0x3501, 0x0010, 0x2000),
            hw2_le(0x3481, 0x2010),
            hw2_le(0x34C1, 0x2345),
            hw3_le(0x35C1, 0x2381, 0x0000),
            // Store imm4
            hw3_le(0x3725, 0x0010, 0x2000),
            hw2_le(0x3645, 0x2010),
            hw3_le(0x3755, 0x2001, 0x0000),
            hw2_le(0x36A5, 0x2010),
            hw2_le(0x36E5, 0x2305),
            hw3_le(0x37E5, 0x2341, 0x0000),
            // Bit ops general memory
            hw3_le(0x3903, 0x0010, 0x2000),
            hw2_le(0x3A0B, 0x2004),
            hw3_le(0x3B13, 0x2001, 0x0000),
            hw2_le(0x3C25, 0x2305),
            hw3_le(0x3D35, 0x2341, 0x0000),
            hw2_le(0x3A45, 0x2004),
            hw2_le(0x3A65, 0x2004),
            hw2_le(0x3A85, 0x2004),
            hw2_le(0x3AA5, 0x2004),
            // Multi-reg
            hw2_le(0x324F, 0x00FF),
            hw2_le(0x325F, 0x000F),
            hw2_le(0x326F, 0x00FF),
            hw2_le(0x344F, 0x00FF),
            hw2_le(0x345F, 0x000F),
            hw2_le(0x346F, 0x00FF),
            hw2_le(0x347F, 0x00FF),
            // Processor regs, cache, coprocessor
            hw2_le(0x3009, 0x0312),
            hw2_le(0x300A, 0x1203),
            hw2_le(0x3010, 0x000F),
            hw2_le(0x3012, 0x1234),
            hw3_le(0x3112, 0x1234, 0x5678),
            hw2_le(0x3013, 0x3012),
            hw2_le(0x3013, 0x3112),
            hw2_le(0x3013, 0x3212),
            hw2_le(0x3013, 0x3312),
            hw2_le(0x3013, 0x3412),
            hw2_le(0x3013, 0x3512),
            hw2_le(0x3013, 0x3612),
            hw2_le(0x3013, 0x3712),
            hw3_le(0x3113, 0x3001, 0x002C),
            hw3_le(0x3113, 0x3011, 0x002C),
            hw3_le(0x3113, 0x3021, 0x002C),
            hw3_le(0x3113, 0x3031, 0x002C),
            hw2_le(0x3013, 0x7208),
            hw3_le(0x3113, 0x7201, 0x0000),
            hw2_le(0x3013, 0xB412),
            hw3_le(0x3113, 0xB412, 0xABCD),
            // ram / rim
            hw2_le(0x3E15, 0x2345),
            hw2_le(0x3E95, 0x2345),
            // 0x3008 extended group
            hw2_le(0x3008, 0xF052),
            hw2_le(0x3008, 0xF652),
            hw2_le(0x3008, 0xF852),
            hw2_le(0x3008, 0xFA52),
            hw2_le(0x3008, 0x7012),
            hw2_le(0x3008, 0x3312),
            hw2_le(0x3008, 0x3712),
            hw2_le(0x3008, 0x3812),
            hw2_le(0x3008, 0x3912),
            hw2_le(0x3008, 0x3A12),
            hw2_le(0x3008, 0x3012),
            hw2_le(0x3008, 0x3F12),
            hw2_le(0x3008, 0xAE12),
            // Short load/store negative disp16, unaligned word disp16, cpid=0 non-cinv, abs32 bit-op at 0
            hw2_le(0x80E0, 0xFFFF),
            hw2_le(0x90E0, 0x0001),
            hw2_le(0x3010, 0x3012),
            hw3_le(0x3900, 0x0000, 0x0000),
        ];
        for bytes in samples {
            let _ = rt(backend, &mut module, bytes);
        }
    }

    #[test]
    fn preserves_non_canonical_and_truncated_multi_halfwords_as_insn16() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Crx));
        for bytes in [
            hw2_le(0x01E2, 0x0001),         // alu 16-bit for cst4 value
            hw3_le(0x21F4, 0x0000, 0x0005), // alu 32-bit for 16-bit value
            hw2_le(0x707E, 0x0004),         // bcc 32-bit for short disp
            hw3_le(0x707F, 0x0000, 0x0100), // bcc 48-bit for 16-bit disp
            hw2_le(0x81E2, 0x0004),         // load 32-bit for short disp4
            hw3_le(0xA3F4, 0x0000, 0x0100), // load 48-bit for 16-bit disp
            hw2_le(0x3008, 0xFFFF),         // invalid 3008
            hw2_le(0x3009, 0x1012),         // mtpr reserved hi nibble
            hw2_le(0x3009, 0x0099),         // mtpr invalid preg
            hw2_le(0x300A, 0x1210),         // mfpr reserved mid nibble
            hw2_le(0x300A, 0x9900),         // mfpr invalid preg
            hw3_le(0x3113, 0x7200, 0x0004), // bcop 48-bit for short disp
            hw3_le(0x317E, 0x0000, 0x0010), // bal 48-bit for 16-bit disp
            hw2_le(0x30CE, 0x2010),         // cmpb invalid cst4 0xE
            hw2_le(0x3081, 0x2210),         // cmpb invalid cc 2
            hw3_le(0x3181, 0x2000, 0x0010), // cmpb 48-bit for short disp
            hw2_le(0x3261, 0x0002),         // popret base in mask
            hw2_le(0x3271, 0x0001),         // invalid 327x
            hw3_le(0x3745, 0x2000, 0x0010), // stor imm4 disp28 for disp12
            hw2_le(0x3A00, 0x2000),         // bit disp12 == 0
            hw3_le(0x3B00, 0x2000, 0x0010), // bit disp28 for disp12
            hw3_le(0x3D00, 0x2300, 0x0004), // bit disp22 for disp6
            hw2_le(0x3AFF, 0x2004),         // bit invalid bsel
            hw2_le(0x3800, 0x0000),         // invalid 0x38xx
            hw2_le(0x3113, 0x0000),         // truncated 48-bit cop
            hw2_le(0x317E, 0x0000),         // truncated 48-bit bal
            hw2_le(0x3181, 0x2000),         // truncated 48-bit cmpb
            hw2_le(0x3300, 0x0000),         // truncated 48-bit abs
            hw2_le(0x3740, 0x0000),         // truncated 48-bit disp28
            hw2_le(0x3900, 0x0000),         // truncated 48-bit bit abs
            hw2_le(0x3B00, 0x0000),         // truncated 48-bit bit disp28
            hw2_le(0x3D00, 0x0000),         // truncated 48-bit bit disp22
            hw2_le(0x21F4, 0x0000),         // truncated 48-bit alu32
            hw2_le(0x707F, 0x0000),         // truncated 48-bit bcc
            hw2_le(0xA3F4, 0x0000),         // truncated 48-bit load disp32
        ] {
            let (insn, consumed) = backend
                .decode_instruction(&mut module, &bytes)
                .unwrap()
                .unwrap();
            assert_eq!(consumed, 2, "expected insn16 for {bytes:02X?}");
            assert_eq!(module.resolve(insn.mnemonic).unwrap(), "insn16");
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
    fn covers_aliases_and_error_paths() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Crx));
        let r0 = reg(&mut module, "r0");
        let ra = reg(&mut module, "ra");
        let sp = reg(&mut module, "sp");
        let c0 = reg(&mut module, "c0");
        let cs0 = reg(&mut module, "cs0");
        let svc = reg(&mut module, "svc");
        let sym = module.intern("lbl").unwrap();

        // Check ra/sp/excp named vector
        let mut insn = Instruction::new(0, module.intern("excp").unwrap());
        insn.operands = vec![Operand::Register(svc)];
        assert_eq!(
            backend.encode_instruction(&module, &insn).unwrap(),
            [0xF5, 0xFF]
        );
        let mut mov = Instruction::new(0, module.intern("movd").unwrap());
        mov.operands = vec![Operand::Register(ra), Operand::Register(sp)];
        assert_eq!(
            backend.encode_instruction(&module, &mov).unwrap(),
            [0xEF, 0x65]
        );
        let mut pop_list = Instruction::new(0, module.intern("pop").unwrap());
        pop_list.operands = vec![
            Operand::Register(sp),
            Operand::Immediate(Expr::Integer(0x03)),
        ];
        assert_eq!(
            backend.encode_instruction(&module, &pop_list).unwrap(),
            [0x4F, 0x32, 0x03, 0x00]
        );
        // Check 32-bit unsigned wrapping for cmpbd cst4 and loadd disp16
        let mut cmpbd = Instruction::new(0, module.intern("cmpbeqd").unwrap());
        cmpbd.operands = vec![
            Operand::Immediate(Expr::Integer(0xFFFF_FFFF)),
            Operand::Register(r0),
            Operand::Immediate(Expr::Integer(0xFFFF_FFFE)),
        ];
        assert_eq!(
            backend.encode_instruction(&module, &cmpbd).unwrap(),
            [0xE6, 0x30, 0xFF, 0x00]
        );
        let mut load_wrap = Instruction::new(0, module.intern("loadd").unwrap());
        load_wrap.operands = vec![
            mem(Some(r0), None, 1, Some(Expr::Integer(0xFFFF_FFFC))),
            Operand::Register(r0),
        ];
        assert_eq!(
            backend.encode_instruction(&module, &load_wrap).unwrap(),
            [0xE0, 0xA0, 0xFC, 0xFF]
        );

        let errs: &[(&str, Vec<Operand>)] = &[
            ("insn8", vec![Operand::Immediate(Expr::Integer(256))]),
            ("insn8", vec![]),
            ("insn16", vec![Operand::Immediate(Expr::Integer(65536))]),
            ("nop", vec![Operand::Immediate(Expr::Integer(0))]),
            ("excp", vec![]),
            ("excp", vec![Operand::Register(reg(&mut module, "badvec"))]),
            ("br", vec![Operand::Immediate(Expr::Integer(3))]),
            ("br", vec![Operand::Immediate(Expr::Integer(1_i128 << 34))]),
            ("bal", vec![]),
            ("cmpbeqb", vec![]),
            (
                "cmpbeqb",
                vec![
                    Operand::Immediate(Expr::Integer(5)),
                    Operand::Register(r0),
                    Operand::Immediate(Expr::Integer(0)),
                ],
            ),
            (
                "cmpbeqb",
                vec![
                    Operand::Register(r0),
                    Operand::Register(r0),
                    Operand::Immediate(Expr::Integer(1_i128 << 26)),
                ],
            ),
            ("jump", vec![]),
            ("jeq", vec![]),
            ("seq", vec![]),
            ("cmoveqd", vec![]),
            ("jal", vec![]),
            ("jalid", vec![]),
            ("loadd", vec![]),
            ("stord", vec![]),
            (
                "loadd",
                vec![mem(None, Some(r0), 1, None), Operand::Register(r0)],
            ),
            (
                "loadd",
                vec![mem(Some(r0), Some(r0), 3, None), Operand::Register(r0)],
            ),
            (
                "loadd",
                vec![
                    mem(Some(r0), Some(r0), 1, Some(Expr::Integer(1_i128 << 23))),
                    Operand::Register(r0),
                ],
            ),
            (
                "loadd",
                vec![
                    mem(None, None, 2, Some(Expr::Integer(0))),
                    Operand::Register(r0),
                ],
            ),
            (
                "loadd",
                vec![
                    mem(Some(r0), None, 2, Some(Expr::Integer(4096))),
                    Operand::Register(r0),
                ],
            ),
            (
                "loadd",
                vec![
                    mem(Some(r0), None, 3, Some(Expr::Integer(0))),
                    Operand::Register(r0),
                ],
            ),
            (
                "loadd",
                vec![
                    mem(Some(r0), None, 1, Some(Expr::Symbol(sym))),
                    Operand::Register(r0),
                ],
            ),
            (
                "loadd",
                vec![
                    mem(None, None, 1, Some(Expr::Integer(1_i128 << 33))),
                    Operand::Register(r0),
                ],
            ),
            (
                "stord",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    mem(None, Some(r0), 1, None),
                ],
            ),
            (
                "stord",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    mem(None, None, 2, Some(Expr::Integer(0))),
                ],
            ),
            (
                "stord",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    mem(Some(r0), None, 3, Some(Expr::Integer(0))),
                ],
            ),
            (
                "stord",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    mem(Some(r0), None, 1, Some(Expr::Integer(1_i128 << 28))),
                ],
            ),
            ("cbitb", vec![]),
            (
                "cbitb",
                vec![Operand::Immediate(Expr::Integer(0)), Operand::Register(r0)],
            ),
            (
                "cbitd",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Immediate(Expr::Integer(0)),
                ],
            ),
            (
                "cbitd",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    mem(None, Some(r0), 1, None),
                ],
            ),
            (
                "cbitd",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    mem(Some(r0), None, 2, Some(Expr::Integer(4))),
                ],
            ),
            ("push", vec![]),
            ("pop", vec![]),
            ("popret", vec![]),
            (
                "popret",
                vec![Operand::Register(r0), Operand::Immediate(Expr::Integer(1))],
            ),
            ("loadm", vec![]),
            ("getrfid", vec![]),
            ("setrfid", vec![]),
            ("mtpr", vec![]),
            (
                "mtpr",
                vec![Operand::Register(r0), Operand::Immediate(Expr::Integer(0))],
            ),
            ("mtpr", vec![Operand::Register(r0), Operand::Register(r0)]),
            ("mfpr", vec![]),
            ("cpi", vec![]),
            (
                "cpi",
                vec![
                    Operand::Immediate(Expr::Integer(1)),
                    Operand::Immediate(Expr::Integer(70000)),
                ],
            ),
            ("mtcr", vec![]),
            (
                "mtcr",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Register(r0),
                    Operand::Immediate(Expr::Integer(0)),
                ],
            ),
            (
                "mtcr",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Register(r0),
                    Operand::Register(r0),
                ],
            ),
            (
                "mtcr",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Register(r0),
                    Operand::Register(reg(&mut module, "c16")),
                ],
            ),
            (
                "mtcsr",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Register(r0),
                    Operand::Register(c0),
                ],
            ),
            (
                "mtcr",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Register(r0),
                    Operand::Register(reg(&mut module, "cbad")),
                ],
            ),
            (
                "mfcsr",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Register(cs0),
                    Operand::Immediate(Expr::Integer(0)),
                ],
            ),
            ("loadmcr", vec![]),
            ("bcop", vec![]),
            (
                "bcop",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Immediate(Expr::Integer(1_i128 << 26)),
                ],
            ),
            ("cpdop", vec![]),
            ("ram", vec![]),
            ("bswap", vec![]),
            ("sllb", vec![]),
            ("rotb", vec![Operand::Register(r0), Operand::Register(r0)]),
            ("addb", vec![]),
            ("excp", vec![Operand::Immediate(Expr::Integer(16))]),
            (
                "addb",
                vec![
                    Operand::Immediate(Expr::Integer(70000)),
                    Operand::Register(r0),
                ],
            ),
            (
                "addd",
                vec![
                    Operand::Register(reg(&mut module, "r16")),
                    Operand::Register(r0),
                ],
            ),
            (
                "addd",
                vec![
                    Operand::Register(reg(&mut module, "xx")),
                    Operand::Register(r0),
                ],
            ),
            (
                "addd",
                vec![
                    Operand::Register(reg(&mut module, "rbad")),
                    Operand::Register(r0),
                ],
            ),
            (
                "addd",
                vec![Operand::Immediate(Expr::Symbol(sym)), Operand::Register(r0)],
            ),
            ("bogus", vec![]),
            ("bogusd", vec![]),
            ("cmpbzzb", vec![]),
            ("cmpbcsb", vec![]),
            ("cmoveqw", vec![]),
            ("cmovzzd", vec![]),
            (
                "cbitd",
                vec![Operand::Immediate(Expr::Integer(-1)), Operand::Register(r0)],
            ),
        ];
        for (mnem, ops) in errs {
            let mut insn = Instruction::new(0, module.intern(mnem).unwrap());
            insn.operands = ops.clone();
            assert!(
                backend.encode_instruction(&module, &insn).is_err(),
                "expected error for {mnem} {ops:?}"
            );
        }
    }
}
