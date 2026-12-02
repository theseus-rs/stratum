//! Comprehensive codec and black-box oracle round-trip tests for `stratum_asm_mips`.

use stratum_asm::{
    AsmBridge, AsmItem, AsmModule, AsmSection, AsmTarget, BinaryOp, Error, Expr, Instruction,
    IsaFamily, MemoryOperand, ObjectLowering, Operand, Register, TargetBackend, UnaryOp,
};
use stratum_asm_mips::{Backend, INSTRUCTION_FORMS, INSTRUCTIONS, backend};
use stratum_oir::{BinaryFormat, ObjectModule, Section, SectionFlags, SectionKind, TargetSpec};

#[derive(Clone, Copy)]
enum TestOp {
    Reg(&'static str, &'static str),
    Imm(i128),
    Mem {
        offset: i128,
        base: &'static str,
    },
    MemIdx {
        index: &'static str,
        base: &'static str,
    },
}

struct OracleCase {
    mnemonic: &'static str,
    ops: &'static [TestOp],
    word: u32,
}

macro_rules! must {
    ($result:expr) => {
        match $result {
            Ok(value) => value,
            Err(_) => std::process::abort(),
        }
    };
}

macro_rules! some {
    ($option:expr) => {
        match $option {
            Some(value) => value,
            None => std::process::abort(),
        }
    };
}

fn reg(module: &mut AsmModule, name: &str, class: &str) -> Operand {
    Operand::Register(Register {
        name: must!(module.intern(name)),
        class: Some(must!(module.intern(class))),
        index: None,
    })
}

fn make_instruction(module: &mut AsmModule, case: &OracleCase) -> Instruction {
    let mnem = must!(module.intern(case.mnemonic));
    let mut insn = Instruction::new(0, mnem);
    for op in case.ops {
        match *op {
            TestOp::Reg(name, class) => insn.operands.push(reg(module, name, class)),
            TestOp::Imm(v) => insn.operands.push(Operand::Immediate(Expr::Integer(v))),
            TestOp::Mem { offset, base } => {
                let base_reg = Register {
                    name: must!(module.intern(base)),
                    class: Some(must!(module.intern("gpr"))),
                    index: None,
                };
                insn.operands.push(Operand::Memory(MemoryOperand {
                    base: Some(base_reg),
                    index: None,
                    scale: 1,
                    displacement: Some(Expr::Integer(offset)),
                }));
            }
            TestOp::MemIdx { index, base } => {
                let base_reg = Register {
                    name: must!(module.intern(base)),
                    class: Some(must!(module.intern("gpr"))),
                    index: None,
                };
                let idx_reg = Register {
                    name: must!(module.intern(index)),
                    class: Some(must!(module.intern("gpr"))),
                    index: None,
                };
                insn.operands.push(Operand::Memory(MemoryOperand {
                    base: Some(base_reg),
                    index: Some(idx_reg),
                    scale: 1,
                    displacement: None,
                }));
            }
        }
    }
    insn
}

const ORACLE_CASES: &[OracleCase] = &[
    OracleCase {
        mnemonic: "nop",
        ops: &[],
        word: 0x0000_0000,
    },
    OracleCase {
        mnemonic: "ssnop",
        ops: &[],
        word: 0x0000_0040,
    },
    OracleCase {
        mnemonic: "ehb",
        ops: &[],
        word: 0x0000_00c0,
    },
    OracleCase {
        mnemonic: "pause",
        ops: &[],
        word: 0x0000_0140,
    },
    OracleCase {
        mnemonic: "sll",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
        ],
        word: 0x0005_2100,
    },
    OracleCase {
        mnemonic: "srl",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
        ],
        word: 0x0005_2102,
    },
    OracleCase {
        mnemonic: "sra",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
        ],
        word: 0x0005_2103,
    },
    OracleCase {
        mnemonic: "rotr",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
        ],
        word: 0x0025_2102,
    },
    OracleCase {
        mnemonic: "dsll",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
        ],
        word: 0x0005_2138,
    },
    OracleCase {
        mnemonic: "dsrl",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
        ],
        word: 0x0005_213a,
    },
    OracleCase {
        mnemonic: "dsra",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
        ],
        word: 0x0005_213b,
    },
    OracleCase {
        mnemonic: "drotr",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
        ],
        word: 0x0025_213a,
    },
    OracleCase {
        mnemonic: "dsll32",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
        ],
        word: 0x0005_213c,
    },
    OracleCase {
        mnemonic: "dsrl32",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
        ],
        word: 0x0005_213e,
    },
    OracleCase {
        mnemonic: "dsra32",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
        ],
        word: 0x0005_213f,
    },
    OracleCase {
        mnemonic: "drotr32",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
        ],
        word: 0x0025_213e,
    },
    OracleCase {
        mnemonic: "sllv",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Reg("$6", "gpr"),
        ],
        word: 0x00c5_2004,
    },
    OracleCase {
        mnemonic: "srlv",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Reg("$6", "gpr"),
        ],
        word: 0x00c5_2006,
    },
    OracleCase {
        mnemonic: "srav",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Reg("$6", "gpr"),
        ],
        word: 0x00c5_2007,
    },
    OracleCase {
        mnemonic: "rotrv",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Reg("$6", "gpr"),
        ],
        word: 0x00c5_2046,
    },
    OracleCase {
        mnemonic: "dsllv",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Reg("$6", "gpr"),
        ],
        word: 0x00c5_2014,
    },
    OracleCase {
        mnemonic: "dsrlv",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Reg("$6", "gpr"),
        ],
        word: 0x00c5_2016,
    },
    OracleCase {
        mnemonic: "dsrav",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Reg("$6", "gpr"),
        ],
        word: 0x00c5_2017,
    },
    OracleCase {
        mnemonic: "drotrv",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Reg("$6", "gpr"),
        ],
        word: 0x00c5_2056,
    },
    OracleCase {
        mnemonic: "add",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Reg("$6", "gpr"),
        ],
        word: 0x00a6_2020,
    },
    OracleCase {
        mnemonic: "addu",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Reg("$6", "gpr"),
        ],
        word: 0x00a6_2021,
    },
    OracleCase {
        mnemonic: "sub",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Reg("$6", "gpr"),
        ],
        word: 0x00a6_2022,
    },
    OracleCase {
        mnemonic: "subu",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Reg("$6", "gpr"),
        ],
        word: 0x00a6_2023,
    },
    OracleCase {
        mnemonic: "dadd",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Reg("$6", "gpr"),
        ],
        word: 0x00a6_202c,
    },
    OracleCase {
        mnemonic: "daddu",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Reg("$6", "gpr"),
        ],
        word: 0x00a6_202d,
    },
    OracleCase {
        mnemonic: "dsub",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Reg("$6", "gpr"),
        ],
        word: 0x00a6_202e,
    },
    OracleCase {
        mnemonic: "dsubu",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Reg("$6", "gpr"),
        ],
        word: 0x00a6_202f,
    },
    OracleCase {
        mnemonic: "slt",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Reg("$6", "gpr"),
        ],
        word: 0x00a6_202a,
    },
    OracleCase {
        mnemonic: "sltu",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Reg("$6", "gpr"),
        ],
        word: 0x00a6_202b,
    },
    OracleCase {
        mnemonic: "and",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Reg("$6", "gpr"),
        ],
        word: 0x00a6_2024,
    },
    OracleCase {
        mnemonic: "or",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Reg("$6", "gpr"),
        ],
        word: 0x00a6_2025,
    },
    OracleCase {
        mnemonic: "xor",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Reg("$6", "gpr"),
        ],
        word: 0x00a6_2026,
    },
    OracleCase {
        mnemonic: "nor",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Reg("$6", "gpr"),
        ],
        word: 0x00a6_2027,
    },
    OracleCase {
        mnemonic: "movz",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Reg("$6", "gpr"),
        ],
        word: 0x00a6_200a,
    },
    OracleCase {
        mnemonic: "movn",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Reg("$6", "gpr"),
        ],
        word: 0x00a6_200b,
    },
    OracleCase {
        mnemonic: "mul",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Reg("$6", "gpr"),
        ],
        word: 0x70a6_2002,
    },
    OracleCase {
        mnemonic: "movf",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Reg("$fcc1", "fcc"),
        ],
        word: 0x00a4_2001,
    },
    OracleCase {
        mnemonic: "movt",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Reg("$fcc1", "fcc"),
        ],
        word: 0x00a5_2001,
    },
    OracleCase {
        mnemonic: "addi",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
        ],
        word: 0x20a4_0004,
    },
    OracleCase {
        mnemonic: "addiu",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
        ],
        word: 0x24a4_0004,
    },
    OracleCase {
        mnemonic: "daddi",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
        ],
        word: 0x60a4_0004,
    },
    OracleCase {
        mnemonic: "daddiu",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
        ],
        word: 0x64a4_0004,
    },
    OracleCase {
        mnemonic: "slti",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
        ],
        word: 0x28a4_0004,
    },
    OracleCase {
        mnemonic: "sltiu",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
        ],
        word: 0x2ca4_0004,
    },
    OracleCase {
        mnemonic: "andi",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
        ],
        word: 0x30a4_0004,
    },
    OracleCase {
        mnemonic: "ori",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
        ],
        word: 0x34a4_0004,
    },
    OracleCase {
        mnemonic: "xori",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
        ],
        word: 0x38a4_0004,
    },
    OracleCase {
        mnemonic: "lui",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Imm(4)],
        word: 0x3c04_0004,
    },
    OracleCase {
        mnemonic: "clz",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x70a4_2020,
    },
    OracleCase {
        mnemonic: "clo",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x70a4_2021,
    },
    OracleCase {
        mnemonic: "dclz",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x70a4_2024,
    },
    OracleCase {
        mnemonic: "dclo",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x70a4_2025,
    },
    OracleCase {
        mnemonic: "seb",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x7c05_2420,
    },
    OracleCase {
        mnemonic: "seh",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x7c05_2620,
    },
    OracleCase {
        mnemonic: "wsbh",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x7c05_20a0,
    },
    OracleCase {
        mnemonic: "dsbh",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x7c05_20a4,
    },
    OracleCase {
        mnemonic: "dshd",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x7c05_2164,
    },
    OracleCase {
        mnemonic: "rdpgpr",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x4145_2000,
    },
    OracleCase {
        mnemonic: "wrpgpr",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x41c5_2000,
    },
    OracleCase {
        mnemonic: "rdhwr",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$12", "hwr")],
        word: 0x7c04_603b,
    },
    OracleCase {
        mnemonic: "ext",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
            TestOp::Imm(8),
        ],
        word: 0x7ca4_3900,
    },
    OracleCase {
        mnemonic: "dext",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
            TestOp::Imm(8),
        ],
        word: 0x7ca4_3903,
    },
    OracleCase {
        mnemonic: "dextm",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
            TestOp::Imm(40),
        ],
        word: 0x7ca4_3901,
    },
    OracleCase {
        mnemonic: "dextu",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(36),
            TestOp::Imm(8),
        ],
        word: 0x7ca4_3902,
    },
    OracleCase {
        mnemonic: "ins",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
            TestOp::Imm(8),
        ],
        word: 0x7ca4_5904,
    },
    OracleCase {
        mnemonic: "dins",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
            TestOp::Imm(8),
        ],
        word: 0x7ca4_5907,
    },
    OracleCase {
        mnemonic: "dinsm",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
            TestOp::Imm(40),
        ],
        word: 0x7ca4_5905,
    },
    OracleCase {
        mnemonic: "dinsu",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(36),
            TestOp::Imm(8),
        ],
        word: 0x7ca4_5906,
    },
    OracleCase {
        mnemonic: "mult",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x0085_0018,
    },
    OracleCase {
        mnemonic: "multu",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x0085_0019,
    },
    OracleCase {
        mnemonic: "dmult",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x0085_001c,
    },
    OracleCase {
        mnemonic: "dmultu",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x0085_001d,
    },
    OracleCase {
        mnemonic: "madd",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x7085_0000,
    },
    OracleCase {
        mnemonic: "maddu",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x7085_0001,
    },
    OracleCase {
        mnemonic: "msub",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x7085_0004,
    },
    OracleCase {
        mnemonic: "msubu",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x7085_0005,
    },
    OracleCase {
        mnemonic: "div",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x0085_001a,
    },
    OracleCase {
        mnemonic: "divu",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x0085_001b,
    },
    OracleCase {
        mnemonic: "ddiv",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x0085_001e,
    },
    OracleCase {
        mnemonic: "ddivu",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x0085_001f,
    },
    OracleCase {
        mnemonic: "mfhi",
        ops: &[TestOp::Reg("$4", "gpr")],
        word: 0x0000_2010,
    },
    OracleCase {
        mnemonic: "mflo",
        ops: &[TestOp::Reg("$4", "gpr")],
        word: 0x0000_2012,
    },
    OracleCase {
        mnemonic: "mthi",
        ops: &[TestOp::Reg("$4", "gpr")],
        word: 0x0080_0011,
    },
    OracleCase {
        mnemonic: "mtlo",
        ops: &[TestOp::Reg("$4", "gpr")],
        word: 0x0080_0013,
    },
    OracleCase {
        mnemonic: "j",
        ops: &[TestOp::Imm(16)],
        word: 0x0800_0004,
    },
    OracleCase {
        mnemonic: "jal",
        ops: &[TestOp::Imm(16)],
        word: 0x0c00_0004,
    },
    OracleCase {
        mnemonic: "jr",
        ops: &[TestOp::Reg("$4", "gpr")],
        word: 0x0080_0008,
    },
    OracleCase {
        mnemonic: "jr.hb",
        ops: &[TestOp::Reg("$4", "gpr")],
        word: 0x0080_0408,
    },
    OracleCase {
        mnemonic: "jalr",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x00a0_2009,
    },
    OracleCase {
        mnemonic: "jalr",
        ops: &[TestOp::Reg("$4", "gpr")],
        word: 0x0080_f809,
    },
    OracleCase {
        mnemonic: "jalr.hb",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x00a0_2409,
    },
    OracleCase {
        mnemonic: "jalr.hb",
        ops: &[TestOp::Reg("$4", "gpr")],
        word: 0x0080_fc09,
    },
    OracleCase {
        mnemonic: "beq",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(8),
        ],
        word: 0x1085_0001,
    },
    OracleCase {
        mnemonic: "bne",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(8),
        ],
        word: 0x1485_0001,
    },
    OracleCase {
        mnemonic: "beql",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(8),
        ],
        word: 0x5085_0001,
    },
    OracleCase {
        mnemonic: "bnel",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(8),
        ],
        word: 0x5485_0001,
    },
    OracleCase {
        mnemonic: "blez",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Imm(8)],
        word: 0x1880_0001,
    },
    OracleCase {
        mnemonic: "bgtz",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Imm(8)],
        word: 0x1c80_0001,
    },
    OracleCase {
        mnemonic: "blezl",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Imm(8)],
        word: 0x5880_0001,
    },
    OracleCase {
        mnemonic: "bgtzl",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Imm(8)],
        word: 0x5c80_0001,
    },
    OracleCase {
        mnemonic: "bltz",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Imm(8)],
        word: 0x0480_0001,
    },
    OracleCase {
        mnemonic: "bgez",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Imm(8)],
        word: 0x0481_0001,
    },
    OracleCase {
        mnemonic: "bltzl",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Imm(8)],
        word: 0x0482_0001,
    },
    OracleCase {
        mnemonic: "bgezl",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Imm(8)],
        word: 0x0483_0001,
    },
    OracleCase {
        mnemonic: "bltzal",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Imm(8)],
        word: 0x0490_0001,
    },
    OracleCase {
        mnemonic: "bgezal",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Imm(8)],
        word: 0x0491_0001,
    },
    OracleCase {
        mnemonic: "bltzall",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Imm(8)],
        word: 0x0492_0001,
    },
    OracleCase {
        mnemonic: "bgezall",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Imm(8)],
        word: 0x0493_0001,
    },
    OracleCase {
        mnemonic: "b",
        ops: &[TestOp::Imm(8)],
        word: 0x1000_0001,
    },
    OracleCase {
        mnemonic: "bal",
        ops: &[TestOp::Imm(8)],
        word: 0x0411_0001,
    },
    OracleCase {
        mnemonic: "beqz",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Imm(8)],
        word: 0x1080_0001,
    },
    OracleCase {
        mnemonic: "bnez",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Imm(8)],
        word: 0x1480_0001,
    },
    OracleCase {
        mnemonic: "bc1f",
        ops: &[TestOp::Reg("$fcc1", "fcc"), TestOp::Imm(8)],
        word: 0x4504_0001,
    },
    OracleCase {
        mnemonic: "bc1f",
        ops: &[TestOp::Imm(8)],
        word: 0x4500_0001,
    },
    OracleCase {
        mnemonic: "bc1t",
        ops: &[TestOp::Reg("$fcc1", "fcc"), TestOp::Imm(8)],
        word: 0x4505_0001,
    },
    OracleCase {
        mnemonic: "bc1t",
        ops: &[TestOp::Imm(8)],
        word: 0x4501_0001,
    },
    OracleCase {
        mnemonic: "bc1fl",
        ops: &[TestOp::Reg("$fcc1", "fcc"), TestOp::Imm(8)],
        word: 0x4506_0001,
    },
    OracleCase {
        mnemonic: "bc1fl",
        ops: &[TestOp::Imm(8)],
        word: 0x4502_0001,
    },
    OracleCase {
        mnemonic: "bc1tl",
        ops: &[TestOp::Reg("$fcc1", "fcc"), TestOp::Imm(8)],
        word: 0x4507_0001,
    },
    OracleCase {
        mnemonic: "bc1tl",
        ops: &[TestOp::Imm(8)],
        word: 0x4503_0001,
    },
    OracleCase {
        mnemonic: "lb",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Mem {
                offset: 4,
                base: "$5",
            },
        ],
        word: 0x80a4_0004,
    },
    OracleCase {
        mnemonic: "lbu",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Mem {
                offset: 4,
                base: "$5",
            },
        ],
        word: 0x90a4_0004,
    },
    OracleCase {
        mnemonic: "lh",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Mem {
                offset: 4,
                base: "$5",
            },
        ],
        word: 0x84a4_0004,
    },
    OracleCase {
        mnemonic: "lhu",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Mem {
                offset: 4,
                base: "$5",
            },
        ],
        word: 0x94a4_0004,
    },
    OracleCase {
        mnemonic: "lw",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Mem {
                offset: 4,
                base: "$5",
            },
        ],
        word: 0x8ca4_0004,
    },
    OracleCase {
        mnemonic: "lwu",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Mem {
                offset: 4,
                base: "$5",
            },
        ],
        word: 0x9ca4_0004,
    },
    OracleCase {
        mnemonic: "ld",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Mem {
                offset: 4,
                base: "$5",
            },
        ],
        word: 0xdca4_0004,
    },
    OracleCase {
        mnemonic: "lwl",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Mem {
                offset: 4,
                base: "$5",
            },
        ],
        word: 0x88a4_0004,
    },
    OracleCase {
        mnemonic: "lwr",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Mem {
                offset: 4,
                base: "$5",
            },
        ],
        word: 0x98a4_0004,
    },
    OracleCase {
        mnemonic: "ldl",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Mem {
                offset: 4,
                base: "$5",
            },
        ],
        word: 0x68a4_0004,
    },
    OracleCase {
        mnemonic: "ldr",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Mem {
                offset: 4,
                base: "$5",
            },
        ],
        word: 0x6ca4_0004,
    },
    OracleCase {
        mnemonic: "ll",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Mem {
                offset: 4,
                base: "$5",
            },
        ],
        word: 0xc0a4_0004,
    },
    OracleCase {
        mnemonic: "lld",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Mem {
                offset: 4,
                base: "$5",
            },
        ],
        word: 0xd0a4_0004,
    },
    OracleCase {
        mnemonic: "sb",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Mem {
                offset: 4,
                base: "$5",
            },
        ],
        word: 0xa0a4_0004,
    },
    OracleCase {
        mnemonic: "sh",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Mem {
                offset: 4,
                base: "$5",
            },
        ],
        word: 0xa4a4_0004,
    },
    OracleCase {
        mnemonic: "sw",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Mem {
                offset: 4,
                base: "$5",
            },
        ],
        word: 0xaca4_0004,
    },
    OracleCase {
        mnemonic: "sd",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Mem {
                offset: 4,
                base: "$5",
            },
        ],
        word: 0xfca4_0004,
    },
    OracleCase {
        mnemonic: "swl",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Mem {
                offset: 4,
                base: "$5",
            },
        ],
        word: 0xa8a4_0004,
    },
    OracleCase {
        mnemonic: "swr",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Mem {
                offset: 4,
                base: "$5",
            },
        ],
        word: 0xb8a4_0004,
    },
    OracleCase {
        mnemonic: "sdl",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Mem {
                offset: 4,
                base: "$5",
            },
        ],
        word: 0xb0a4_0004,
    },
    OracleCase {
        mnemonic: "sdr",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Mem {
                offset: 4,
                base: "$5",
            },
        ],
        word: 0xb4a4_0004,
    },
    OracleCase {
        mnemonic: "sc",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Mem {
                offset: 4,
                base: "$5",
            },
        ],
        word: 0xe0a4_0004,
    },
    OracleCase {
        mnemonic: "scd",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Mem {
                offset: 4,
                base: "$5",
            },
        ],
        word: 0xf0a4_0004,
    },
    OracleCase {
        mnemonic: "pref",
        ops: &[
            TestOp::Imm(4),
            TestOp::Mem {
                offset: 4,
                base: "$4",
            },
        ],
        word: 0xcc84_0004,
    },
    OracleCase {
        mnemonic: "cache",
        ops: &[
            TestOp::Imm(4),
            TestOp::Mem {
                offset: 4,
                base: "$4",
            },
        ],
        word: 0xbc84_0004,
    },
    OracleCase {
        mnemonic: "synci",
        ops: &[TestOp::Mem {
            offset: 4,
            base: "$4",
        }],
        word: 0x049f_0004,
    },
    OracleCase {
        mnemonic: "lwc1",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::Mem {
                offset: 4,
                base: "$4",
            },
        ],
        word: 0xc482_0004,
    },
    OracleCase {
        mnemonic: "ldc1",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::Mem {
                offset: 4,
                base: "$4",
            },
        ],
        word: 0xd482_0004,
    },
    OracleCase {
        mnemonic: "swc1",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::Mem {
                offset: 4,
                base: "$4",
            },
        ],
        word: 0xe482_0004,
    },
    OracleCase {
        mnemonic: "sdc1",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::Mem {
                offset: 4,
                base: "$4",
            },
        ],
        word: 0xf482_0004,
    },
    OracleCase {
        mnemonic: "lwxc1",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::MemIdx {
                index: "$4",
                base: "$5",
            },
        ],
        word: 0x4ca4_0080,
    },
    OracleCase {
        mnemonic: "ldxc1",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::MemIdx {
                index: "$4",
                base: "$5",
            },
        ],
        word: 0x4ca4_0081,
    },
    OracleCase {
        mnemonic: "luxc1",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::MemIdx {
                index: "$4",
                base: "$5",
            },
        ],
        word: 0x4ca4_0085,
    },
    OracleCase {
        mnemonic: "swxc1",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::MemIdx {
                index: "$4",
                base: "$5",
            },
        ],
        word: 0x4ca4_1008,
    },
    OracleCase {
        mnemonic: "sdxc1",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::MemIdx {
                index: "$4",
                base: "$5",
            },
        ],
        word: 0x4ca4_1009,
    },
    OracleCase {
        mnemonic: "suxc1",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::MemIdx {
                index: "$4",
                base: "$5",
            },
        ],
        word: 0x4ca4_100d,
    },
    OracleCase {
        mnemonic: "prefx",
        ops: &[
            TestOp::Imm(4),
            TestOp::MemIdx {
                index: "$4",
                base: "$5",
            },
        ],
        word: 0x4ca4_200f,
    },
    OracleCase {
        mnemonic: "tge",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
        ],
        word: 0x0085_0130,
    },
    OracleCase {
        mnemonic: "tge",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x0085_0030,
    },
    OracleCase {
        mnemonic: "tgeu",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
        ],
        word: 0x0085_0131,
    },
    OracleCase {
        mnemonic: "tgeu",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x0085_0031,
    },
    OracleCase {
        mnemonic: "tlt",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
        ],
        word: 0x0085_0132,
    },
    OracleCase {
        mnemonic: "tlt",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x0085_0032,
    },
    OracleCase {
        mnemonic: "tltu",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
        ],
        word: 0x0085_0133,
    },
    OracleCase {
        mnemonic: "tltu",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x0085_0033,
    },
    OracleCase {
        mnemonic: "teq",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
        ],
        word: 0x0085_0134,
    },
    OracleCase {
        mnemonic: "teq",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x0085_0034,
    },
    OracleCase {
        mnemonic: "tne",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$5", "gpr"),
            TestOp::Imm(4),
        ],
        word: 0x0085_0136,
    },
    OracleCase {
        mnemonic: "tne",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$5", "gpr")],
        word: 0x0085_0036,
    },
    OracleCase {
        mnemonic: "tgei",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Imm(4)],
        word: 0x0488_0004,
    },
    OracleCase {
        mnemonic: "tgeiu",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Imm(4)],
        word: 0x0489_0004,
    },
    OracleCase {
        mnemonic: "tlti",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Imm(4)],
        word: 0x048a_0004,
    },
    OracleCase {
        mnemonic: "tltiu",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Imm(4)],
        word: 0x048b_0004,
    },
    OracleCase {
        mnemonic: "teqi",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Imm(4)],
        word: 0x048c_0004,
    },
    OracleCase {
        mnemonic: "tnei",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Imm(4)],
        word: 0x048e_0004,
    },
    OracleCase {
        mnemonic: "syscall",
        ops: &[TestOp::Imm(4)],
        word: 0x0000_010c,
    },
    OracleCase {
        mnemonic: "syscall",
        ops: &[],
        word: 0x0000_000c,
    },
    OracleCase {
        mnemonic: "break",
        ops: &[TestOp::Imm(4), TestOp::Imm(4)],
        word: 0x0004_010d,
    },
    OracleCase {
        mnemonic: "break",
        ops: &[TestOp::Imm(4)],
        word: 0x0004_000d,
    },
    OracleCase {
        mnemonic: "break",
        ops: &[],
        word: 0x0000_000d,
    },
    OracleCase {
        mnemonic: "sdbbp",
        ops: &[TestOp::Imm(4)],
        word: 0x7000_013f,
    },
    OracleCase {
        mnemonic: "sdbbp",
        ops: &[],
        word: 0x7000_003f,
    },
    OracleCase {
        mnemonic: "sync",
        ops: &[TestOp::Imm(4)],
        word: 0x0000_010f,
    },
    OracleCase {
        mnemonic: "sync",
        ops: &[],
        word: 0x0000_000f,
    },
    OracleCase {
        mnemonic: "wait",
        ops: &[TestOp::Imm(4)],
        word: 0x4200_0120,
    },
    OracleCase {
        mnemonic: "wait",
        ops: &[],
        word: 0x4200_0020,
    },
    OracleCase {
        mnemonic: "eret",
        ops: &[],
        word: 0x4200_0018,
    },
    OracleCase {
        mnemonic: "deret",
        ops: &[],
        word: 0x4200_001f,
    },
    OracleCase {
        mnemonic: "tlbp",
        ops: &[],
        word: 0x4200_0008,
    },
    OracleCase {
        mnemonic: "tlbr",
        ops: &[],
        word: 0x4200_0001,
    },
    OracleCase {
        mnemonic: "tlbwi",
        ops: &[],
        word: 0x4200_0002,
    },
    OracleCase {
        mnemonic: "tlbwr",
        ops: &[],
        word: 0x4200_0006,
    },
    OracleCase {
        mnemonic: "di",
        ops: &[TestOp::Reg("$4", "gpr")],
        word: 0x4164_6000,
    },
    OracleCase {
        mnemonic: "di",
        ops: &[],
        word: 0x4160_6000,
    },
    OracleCase {
        mnemonic: "ei",
        ops: &[TestOp::Reg("$4", "gpr")],
        word: 0x4164_6020,
    },
    OracleCase {
        mnemonic: "ei",
        ops: &[],
        word: 0x4160_6020,
    },
    OracleCase {
        mnemonic: "mfc0",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$12", "cp0"),
            TestOp::Imm(4),
        ],
        word: 0x4004_6004,
    },
    OracleCase {
        mnemonic: "mfc0",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$12", "cp0")],
        word: 0x4004_6000,
    },
    OracleCase {
        mnemonic: "mtc0",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$12", "cp0"),
            TestOp::Imm(4),
        ],
        word: 0x4084_6004,
    },
    OracleCase {
        mnemonic: "mtc0",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$12", "cp0")],
        word: 0x4084_6000,
    },
    OracleCase {
        mnemonic: "dmfc0",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$12", "cp0"),
            TestOp::Imm(4),
        ],
        word: 0x4024_6004,
    },
    OracleCase {
        mnemonic: "dmfc0",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$12", "cp0")],
        word: 0x4024_6000,
    },
    OracleCase {
        mnemonic: "dmtc0",
        ops: &[
            TestOp::Reg("$4", "gpr"),
            TestOp::Reg("$12", "cp0"),
            TestOp::Imm(4),
        ],
        word: 0x40a4_6004,
    },
    OracleCase {
        mnemonic: "dmtc0",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$12", "cp0")],
        word: 0x40a4_6000,
    },
    OracleCase {
        mnemonic: "mfc1",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$f2", "fpr")],
        word: 0x4404_1000,
    },
    OracleCase {
        mnemonic: "mtc1",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$f2", "fpr")],
        word: 0x4484_1000,
    },
    OracleCase {
        mnemonic: "dmfc1",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$f2", "fpr")],
        word: 0x4424_1000,
    },
    OracleCase {
        mnemonic: "dmtc1",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$f2", "fpr")],
        word: 0x44a4_1000,
    },
    OracleCase {
        mnemonic: "mfhc1",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$f2", "fpr")],
        word: 0x4464_1000,
    },
    OracleCase {
        mnemonic: "mthc1",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$f2", "fpr")],
        word: 0x44e4_1000,
    },
    OracleCase {
        mnemonic: "cfc1",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$12", "cp1_cr")],
        word: 0x4444_6000,
    },
    OracleCase {
        mnemonic: "ctc1",
        ops: &[TestOp::Reg("$4", "gpr"), TestOp::Reg("$12", "cp1_cr")],
        word: 0x44c4_6000,
    },
    OracleCase {
        mnemonic: "mov.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4600_2086,
    },
    OracleCase {
        mnemonic: "mov.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4620_2086,
    },
    OracleCase {
        mnemonic: "abs.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4600_2085,
    },
    OracleCase {
        mnemonic: "abs.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4620_2085,
    },
    OracleCase {
        mnemonic: "neg.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4600_2087,
    },
    OracleCase {
        mnemonic: "neg.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4620_2087,
    },
    OracleCase {
        mnemonic: "sqrt.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4600_2084,
    },
    OracleCase {
        mnemonic: "sqrt.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4620_2084,
    },
    OracleCase {
        mnemonic: "rsqrt.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4600_2096,
    },
    OracleCase {
        mnemonic: "rsqrt.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4620_2096,
    },
    OracleCase {
        mnemonic: "recip.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4600_2095,
    },
    OracleCase {
        mnemonic: "recip.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4620_2095,
    },
    OracleCase {
        mnemonic: "round.w.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4600_208c,
    },
    OracleCase {
        mnemonic: "round.w.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4620_208c,
    },
    OracleCase {
        mnemonic: "trunc.w.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4600_208d,
    },
    OracleCase {
        mnemonic: "trunc.w.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4620_208d,
    },
    OracleCase {
        mnemonic: "ceil.w.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4600_208e,
    },
    OracleCase {
        mnemonic: "ceil.w.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4620_208e,
    },
    OracleCase {
        mnemonic: "floor.w.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4600_208f,
    },
    OracleCase {
        mnemonic: "floor.w.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4620_208f,
    },
    OracleCase {
        mnemonic: "round.l.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4600_2088,
    },
    OracleCase {
        mnemonic: "round.l.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4620_2088,
    },
    OracleCase {
        mnemonic: "trunc.l.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4600_2089,
    },
    OracleCase {
        mnemonic: "trunc.l.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4620_2089,
    },
    OracleCase {
        mnemonic: "ceil.l.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4600_208a,
    },
    OracleCase {
        mnemonic: "ceil.l.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4620_208a,
    },
    OracleCase {
        mnemonic: "floor.l.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4600_208b,
    },
    OracleCase {
        mnemonic: "floor.l.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4620_208b,
    },
    OracleCase {
        mnemonic: "cvt.s.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4620_20a0,
    },
    OracleCase {
        mnemonic: "cvt.s.w",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4680_20a0,
    },
    OracleCase {
        mnemonic: "cvt.s.l",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x46a0_20a0,
    },
    OracleCase {
        mnemonic: "cvt.d.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4600_20a1,
    },
    OracleCase {
        mnemonic: "cvt.d.w",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4680_20a1,
    },
    OracleCase {
        mnemonic: "cvt.d.l",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x46a0_20a1,
    },
    OracleCase {
        mnemonic: "cvt.w.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4600_20a4,
    },
    OracleCase {
        mnemonic: "cvt.w.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4620_20a4,
    },
    OracleCase {
        mnemonic: "cvt.l.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4600_20a5,
    },
    OracleCase {
        mnemonic: "cvt.l.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4620_20a5,
    },
    OracleCase {
        mnemonic: "add.s",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
            TestOp::Reg("$f6", "fpr"),
        ],
        word: 0x4606_2080,
    },
    OracleCase {
        mnemonic: "add.d",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
            TestOp::Reg("$f6", "fpr"),
        ],
        word: 0x4626_2080,
    },
    OracleCase {
        mnemonic: "sub.s",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
            TestOp::Reg("$f6", "fpr"),
        ],
        word: 0x4606_2081,
    },
    OracleCase {
        mnemonic: "sub.d",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
            TestOp::Reg("$f6", "fpr"),
        ],
        word: 0x4626_2081,
    },
    OracleCase {
        mnemonic: "mul.s",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
            TestOp::Reg("$f6", "fpr"),
        ],
        word: 0x4606_2082,
    },
    OracleCase {
        mnemonic: "mul.d",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
            TestOp::Reg("$f6", "fpr"),
        ],
        word: 0x4626_2082,
    },
    OracleCase {
        mnemonic: "div.s",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
            TestOp::Reg("$f6", "fpr"),
        ],
        word: 0x4606_2083,
    },
    OracleCase {
        mnemonic: "div.d",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
            TestOp::Reg("$f6", "fpr"),
        ],
        word: 0x4626_2083,
    },
    OracleCase {
        mnemonic: "madd.s",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
            TestOp::Reg("$f6", "fpr"),
            TestOp::Reg("$f8", "fpr"),
        ],
        word: 0x4c88_30a0,
    },
    OracleCase {
        mnemonic: "madd.d",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
            TestOp::Reg("$f6", "fpr"),
            TestOp::Reg("$f8", "fpr"),
        ],
        word: 0x4c88_30a1,
    },
    OracleCase {
        mnemonic: "msub.s",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
            TestOp::Reg("$f6", "fpr"),
            TestOp::Reg("$f8", "fpr"),
        ],
        word: 0x4c88_30a8,
    },
    OracleCase {
        mnemonic: "msub.d",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
            TestOp::Reg("$f6", "fpr"),
            TestOp::Reg("$f8", "fpr"),
        ],
        word: 0x4c88_30a9,
    },
    OracleCase {
        mnemonic: "nmadd.s",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
            TestOp::Reg("$f6", "fpr"),
            TestOp::Reg("$f8", "fpr"),
        ],
        word: 0x4c88_30b0,
    },
    OracleCase {
        mnemonic: "nmadd.d",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
            TestOp::Reg("$f6", "fpr"),
            TestOp::Reg("$f8", "fpr"),
        ],
        word: 0x4c88_30b1,
    },
    OracleCase {
        mnemonic: "nmsub.s",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
            TestOp::Reg("$f6", "fpr"),
            TestOp::Reg("$f8", "fpr"),
        ],
        word: 0x4c88_30b8,
    },
    OracleCase {
        mnemonic: "nmsub.d",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
            TestOp::Reg("$f6", "fpr"),
            TestOp::Reg("$f8", "fpr"),
        ],
        word: 0x4c88_30b9,
    },
    OracleCase {
        mnemonic: "movz.s",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
            TestOp::Reg("$4", "gpr"),
        ],
        word: 0x4604_2092,
    },
    OracleCase {
        mnemonic: "movz.d",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
            TestOp::Reg("$4", "gpr"),
        ],
        word: 0x4624_2092,
    },
    OracleCase {
        mnemonic: "movn.s",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
            TestOp::Reg("$4", "gpr"),
        ],
        word: 0x4604_2093,
    },
    OracleCase {
        mnemonic: "movn.d",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
            TestOp::Reg("$4", "gpr"),
        ],
        word: 0x4624_2093,
    },
    OracleCase {
        mnemonic: "movf.s",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
            TestOp::Reg("$fcc1", "fcc"),
        ],
        word: 0x4604_2091,
    },
    OracleCase {
        mnemonic: "movf.d",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
            TestOp::Reg("$fcc1", "fcc"),
        ],
        word: 0x4624_2091,
    },
    OracleCase {
        mnemonic: "movt.s",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
            TestOp::Reg("$fcc1", "fcc"),
        ],
        word: 0x4605_2091,
    },
    OracleCase {
        mnemonic: "movt.d",
        ops: &[
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
            TestOp::Reg("$fcc1", "fcc"),
        ],
        word: 0x4625_2091,
    },
    OracleCase {
        mnemonic: "c.f.s",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4604_1130,
    },
    OracleCase {
        mnemonic: "c.f.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4604_1030,
    },
    OracleCase {
        mnemonic: "c.f.d",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4624_1130,
    },
    OracleCase {
        mnemonic: "c.f.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4624_1030,
    },
    OracleCase {
        mnemonic: "c.un.s",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4604_1131,
    },
    OracleCase {
        mnemonic: "c.un.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4604_1031,
    },
    OracleCase {
        mnemonic: "c.un.d",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4624_1131,
    },
    OracleCase {
        mnemonic: "c.un.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4624_1031,
    },
    OracleCase {
        mnemonic: "c.eq.s",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4604_1132,
    },
    OracleCase {
        mnemonic: "c.eq.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4604_1032,
    },
    OracleCase {
        mnemonic: "c.eq.d",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4624_1132,
    },
    OracleCase {
        mnemonic: "c.eq.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4624_1032,
    },
    OracleCase {
        mnemonic: "c.ueq.s",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4604_1133,
    },
    OracleCase {
        mnemonic: "c.ueq.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4604_1033,
    },
    OracleCase {
        mnemonic: "c.ueq.d",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4624_1133,
    },
    OracleCase {
        mnemonic: "c.ueq.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4624_1033,
    },
    OracleCase {
        mnemonic: "c.olt.s",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4604_1134,
    },
    OracleCase {
        mnemonic: "c.olt.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4604_1034,
    },
    OracleCase {
        mnemonic: "c.olt.d",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4624_1134,
    },
    OracleCase {
        mnemonic: "c.olt.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4624_1034,
    },
    OracleCase {
        mnemonic: "c.ult.s",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4604_1135,
    },
    OracleCase {
        mnemonic: "c.ult.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4604_1035,
    },
    OracleCase {
        mnemonic: "c.ult.d",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4624_1135,
    },
    OracleCase {
        mnemonic: "c.ult.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4624_1035,
    },
    OracleCase {
        mnemonic: "c.ole.s",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4604_1136,
    },
    OracleCase {
        mnemonic: "c.ole.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4604_1036,
    },
    OracleCase {
        mnemonic: "c.ole.d",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4624_1136,
    },
    OracleCase {
        mnemonic: "c.ole.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4624_1036,
    },
    OracleCase {
        mnemonic: "c.ule.s",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4604_1137,
    },
    OracleCase {
        mnemonic: "c.ule.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4604_1037,
    },
    OracleCase {
        mnemonic: "c.ule.d",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4624_1137,
    },
    OracleCase {
        mnemonic: "c.ule.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4624_1037,
    },
    OracleCase {
        mnemonic: "c.sf.s",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4604_1138,
    },
    OracleCase {
        mnemonic: "c.sf.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4604_1038,
    },
    OracleCase {
        mnemonic: "c.sf.d",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4624_1138,
    },
    OracleCase {
        mnemonic: "c.sf.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4624_1038,
    },
    OracleCase {
        mnemonic: "c.ngle.s",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4604_1139,
    },
    OracleCase {
        mnemonic: "c.ngle.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4604_1039,
    },
    OracleCase {
        mnemonic: "c.ngle.d",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4624_1139,
    },
    OracleCase {
        mnemonic: "c.ngle.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4624_1039,
    },
    OracleCase {
        mnemonic: "c.seq.s",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4604_113a,
    },
    OracleCase {
        mnemonic: "c.seq.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4604_103a,
    },
    OracleCase {
        mnemonic: "c.seq.d",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4624_113a,
    },
    OracleCase {
        mnemonic: "c.seq.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4624_103a,
    },
    OracleCase {
        mnemonic: "c.ngl.s",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4604_113b,
    },
    OracleCase {
        mnemonic: "c.ngl.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4604_103b,
    },
    OracleCase {
        mnemonic: "c.ngl.d",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4624_113b,
    },
    OracleCase {
        mnemonic: "c.ngl.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4624_103b,
    },
    OracleCase {
        mnemonic: "c.lt.s",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4604_113c,
    },
    OracleCase {
        mnemonic: "c.lt.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4604_103c,
    },
    OracleCase {
        mnemonic: "c.lt.d",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4624_113c,
    },
    OracleCase {
        mnemonic: "c.lt.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4624_103c,
    },
    OracleCase {
        mnemonic: "c.nge.s",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4604_113d,
    },
    OracleCase {
        mnemonic: "c.nge.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4604_103d,
    },
    OracleCase {
        mnemonic: "c.nge.d",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4624_113d,
    },
    OracleCase {
        mnemonic: "c.nge.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4624_103d,
    },
    OracleCase {
        mnemonic: "c.le.s",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4604_113e,
    },
    OracleCase {
        mnemonic: "c.le.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4604_103e,
    },
    OracleCase {
        mnemonic: "c.le.d",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4624_113e,
    },
    OracleCase {
        mnemonic: "c.le.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4624_103e,
    },
    OracleCase {
        mnemonic: "c.ngt.s",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4604_113f,
    },
    OracleCase {
        mnemonic: "c.ngt.s",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4604_103f,
    },
    OracleCase {
        mnemonic: "c.ngt.d",
        ops: &[
            TestOp::Reg("$fcc1", "fcc"),
            TestOp::Reg("$f2", "fpr"),
            TestOp::Reg("$f4", "fpr"),
        ],
        word: 0x4624_113f,
    },
    OracleCase {
        mnemonic: "c.ngt.d",
        ops: &[TestOp::Reg("$f2", "fpr"), TestOp::Reg("$f4", "fpr")],
        word: 0x4624_103f,
    },
];

#[test]
fn all_343_forms_match_black_box_oracle_and_round_trip_in_all_targets() {
    assert_eq!(ORACLE_CASES.len(), 343);
    assert_eq!(INSTRUCTION_FORMS, 344);
    assert_eq!(INSTRUCTIONS.len(), 344);

    let b = backend();
    assert_eq!(b.family(), IsaFamily::Mips);
    assert_eq!(b.instruction_count(), 344);
    assert_eq!(b.metadata().instruction_forms, 344);
    assert_eq!(b.metadata().family, IsaFamily::Mips);
    let _: fn() -> Backend = backend;

    for (spec, big_endian) in [
        (TargetSpec::mips(), true),
        (TargetSpec::mipsel(), false),
        (TargetSpec::mips64(), true),
        (TargetSpec::mips64el(), false),
    ] {
        let mut module = AsmModule::from_target_spec(spec);
        for (idx, case) in ORACLE_CASES.iter().enumerate() {
            let insn = make_instruction(&mut module, case);
            let encoded = must!(b.encode_instruction(&module, &insn));
            let expected = if big_endian {
                case.word.to_be_bytes()
            } else {
                case.word.to_le_bytes()
            };
            assert_eq!(
                encoded.as_slice(),
                &expected,
                "byte mismatch for #{idx} {}",
                case.mnemonic
            );

            let (mut decoded, consumed) = some!(must!(b.decode_instruction(&mut module, &encoded)));
            assert_eq!(consumed, 4);
            assert!(decoded.encoding.as_ref().is_some_and(|e| e.canonical));
            decoded.encoding = None;
            let reencoded = must!(b.encode_instruction(&module, &decoded));
            assert_eq!(
                reencoded, encoded,
                "round-trip mismatch for #{idx} {}",
                case.mnemonic
            );
        }
    }
}

#[test]
fn branches_and_jumps_honor_instruction_address() {
    let b = backend();
    let mut module = AsmModule::from_target_spec(TargetSpec::mips());
    let beq = must!(module.intern("beq"));
    let mut insn = Instruction::new(0, beq);
    insn.operands = vec![
        reg(&mut module, "$4", "gpr"),
        reg(&mut module, "$5", "gpr"),
        Operand::Immediate(Expr::Integer(0x0040_000c)),
    ];
    let bytes = must!(b.encode_instruction_at(&module, &insn, 0x0040_0000));
    assert_eq!(bytes, 0x1085_0002_u32.to_be_bytes());
    let (mut decoded, len) = some!(must!(b.decode_instruction_at(
        &mut module,
        &bytes,
        0x0040_0000
    )));
    assert_eq!(len, 4);
    assert_eq!(
        decoded.operands.get(2),
        Some(&Operand::Immediate(Expr::Integer(0x0040_000c)))
    );
    decoded.encoding = None;
    assert_eq!(
        must!(b.encode_instruction_at(&module, &decoded, 0x0040_0000)),
        bytes
    );

    let jal = must!(module.intern("jal"));
    let mut jinsn = Instruction::new(0, jal);
    jinsn.operands = vec![Operand::Immediate(Expr::Integer(0x1000_0020))];
    let jbytes = must!(b.encode_instruction_at(&module, &jinsn, 0x1000_0000));
    assert_eq!(jbytes, 0x0c00_0008_u32.to_be_bytes());
    let (mut jdec, _) = some!(must!(b.decode_instruction_at(
        &mut module,
        &jbytes,
        0x1000_0000
    )));
    assert_eq!(
        jdec.operands.first(),
        Some(&Operand::Immediate(Expr::Integer(0x1000_0020)))
    );
    jdec.encoding = None;
    assert_eq!(
        must!(b.encode_instruction_at(&module, &jdec, 0x1000_0000)),
        jbytes
    );

    // Out-of-region jump fails.
    jinsn.operands = vec![Operand::Immediate(Expr::Integer(0x2000_0020))];
    assert!(
        b.encode_instruction_at(&module, &jinsn, 0x1000_0000)
            .is_err()
    );
}

#[test]
fn special_constraints_div_memory_and_raw_fallback_work() {
    let b = backend();
    let mut module = AsmModule::from_target_spec(TargetSpec::mips());

    // div 2-op and 3-op ($0, rs, rt)
    let div = must!(module.intern("div"));
    let mut d2 = Instruction::new(0, div);
    d2.operands = vec![
        reg(&mut module, "$t0", "gpr"),
        reg(&mut module, "$t1", "gpr"),
    ];
    let mut d3 = Instruction::new(0, div);
    d3.operands = vec![
        reg(&mut module, "$zero", "gpr"),
        reg(&mut module, "$t0", "gpr"),
        reg(&mut module, "$t1", "gpr"),
    ];
    assert_eq!(
        must!(b.encode_instruction(&module, &d2)),
        must!(b.encode_instruction(&module, &d3))
    );
    if let Some(first) = d3.operands.first_mut() {
        *first = reg(&mut module, "$t2", "gpr");
    }
    assert!(b.encode_instruction(&module, &d3).is_err());

    // jalr rd != rs and 1-op rs != $31
    let jalr = must!(module.intern("jalr"));
    let mut bad_jalr = Instruction::new(0, jalr);
    bad_jalr.operands = vec![
        reg(&mut module, "$t0", "gpr"),
        reg(&mut module, "$t0", "gpr"),
    ];
    assert!(b.encode_instruction(&module, &bad_jalr).is_err());
    bad_jalr.operands = vec![reg(&mut module, "$ra", "gpr")];
    assert!(b.encode_instruction(&module, &bad_jalr).is_err());

    // bitfield constraints
    let ext = must!(module.intern("ext"));
    let mut bad_ext = Instruction::new(0, ext);
    bad_ext.operands = vec![
        reg(&mut module, "$4", "gpr"),
        reg(&mut module, "$5", "gpr"),
        Operand::Immediate(Expr::Integer(28)),
        Operand::Immediate(Expr::Integer(8)),
    ];
    assert!(b.encode_instruction(&module, &bad_ext).is_err());

    // Flattened 3-operand memory form matches MemoryOperand
    let lw = must!(module.intern("lw"));
    let mut lw_flat = Instruction::new(0, lw);
    lw_flat.operands = vec![
        reg(&mut module, "$4", "gpr"),
        Operand::Immediate(Expr::Integer(-16)),
        reg(&mut module, "$29", "gpr"),
    ];
    assert_eq!(
        must!(b.encode_instruction(&module, &lw_flat)),
        0x8fa4_fff0_u32.to_be_bytes()
    );

    // Lossless raw fallback on unassigned or constraint-violating words
    for word in [
        0x0000_0005_u32, // unassigned SPECIAL funct 0x05
        0x4200_0000_u32, // unassigned COP0 CO funct
        0x7001_1020_u32, // clz pattern with rt != rd
        0x03e0_f809_u32, // jalr $31, $31
        0x7c85_1904_u32, // ins with msb < pos
    ] {
        let bytes = word.to_be_bytes();
        let (mut decoded, len) = some!(must!(b.decode_instruction(&mut module, &bytes)));
        assert_eq!(len, 4);
        assert_eq!(must!(module.resolve(decoded.mnemonic)), "insn");
        assert!(!decoded.encoding.as_ref().is_some_and(|e| e.canonical));
        decoded.encoding = None;
        assert_eq!(must!(b.encode_instruction(&module, &decoded)), bytes);
    }

    // Default endianness without TargetSpec is little-endian (sync = [0x0f, 0x00, 0x00, 0x00])
    let mut no_spec = AsmModule::new(AsmTarget::new(IsaFamily::Mips));
    let sync = must!(no_spec.intern("sync"));
    let sync_bytes = must!(b.encode_instruction(&no_spec, &Instruction::new(0, sync)));
    assert_eq!(sync_bytes, [0x0f, 0x00, 0x00, 0x00]);
    let (decoded_sync, _) = some!(must!(b.decode_instruction(&mut no_spec, &sync_bytes)));
    assert_eq!(must!(no_spec.resolve(decoded_sync.mnemonic)), "sync");
}

#[test]
fn object_lowering_round_trips_mips_targets() {
    let bridge = ObjectLowering::new(backend());

    for (spec, words) in [
        (TargetSpec::mips(), [0x0000_0000_u32, 0x0000_000f_u32]),
        (TargetSpec::mipsel(), [0x0000_0000_u32, 0x0000_000f_u32]),
        (TargetSpec::mips64(), [0x0000_0000_u32, 0x0000_000f_u32]),
        (TargetSpec::mips64el(), [0x0000_0000_u32, 0x0000_000f_u32]),
    ] {
        let mut data = Vec::new();
        for w in words {
            match spec.endian {
                stratum_oir::Endianness::Little => data.extend_from_slice(&w.to_le_bytes()),
                stratum_oir::Endianness::Big => data.extend_from_slice(&w.to_be_bytes()),
            }
        }
        let mut object = ObjectModule::new(BinaryFormat::Elf, spec);
        let text_name = must!(object.intern(".text"));
        let size = must!(u64::try_from(data.len()));
        must!(object.add_section(Section {
            name: text_name,
            kind: SectionKind::Text,
            address: 0,
            align: 4,
            flags: SectionFlags::code(),
            data: data.clone(),
            size,
        }));

        let raised = must!(bridge.raise_from_oir(&object));
        let mut mnems = Vec::new();
        for (_, item) in raised.items() {
            if let AsmItem::Instruction(insn) = item {
                mnems.push(must!(raised.resolve(insn.mnemonic)));
            }
        }
        assert_eq!(mnems, ["nop", "sync"]);

        let lowered = must!(bridge.lower_to_oir(&raised, BinaryFormat::Elf));
        let (_, section) = some!(lowered.sections().next());
        assert_eq!(section.data, data);
    }
}

fn reg_opt(module: &mut AsmModule, name: &str, class: Option<&str>, index: Option<u16>) -> Operand {
    Operand::Register(Register {
        name: must!(module.intern(name)),
        class: class.map(|c| must!(module.intern(c))),
        index,
    })
}

#[test]
fn raw_word_unknown_mnemonic_short_decode_and_symbol_error() {
    let b = backend();
    let mut module = AsmModule::from_target_spec(TargetSpec::mips());

    // Short slices decode to None.
    assert!(must!(b.decode_instruction(&mut module, &[])).is_none());
    assert!(must!(b.decode_instruction_at(&mut module, &[0x00, 0x01, 0x02], 0x1000)).is_none());

    // Unknown mnemonic and mismatched nonzero opcode.
    let bogus = must!(module.intern("notamipsop"));
    assert!(matches!(
        b.encode_instruction(&module, &Instruction::new(0, bogus)),
        Err(Error::Unsupported("instruction encoding"))
    ));
    let add = must!(module.intern("add"));
    assert!(matches!(
        b.encode_instruction(&module, &Instruction::new(999_999, add)),
        Err(Error::Unsupported("instruction encoding"))
    ));

    // Propagate non-operand errors (UnknownSymbol) out of encode_form.
    let mut other = AsmModule::from_target_spec(TargetSpec::mips());
    let mut foreign = must!(other.intern("x0"));
    for i in 0..32_u32 {
        foreign = must!(other.intern(&format!("foreign_sym_{i}")));
    }
    let mut bad_sym = Instruction::new(0, add);
    bad_sym.operands = vec![
        Operand::Register(Register {
            name: foreign,
            class: None,
            index: None,
        }),
        reg(&mut module, "$5", "gpr"),
        reg(&mut module, "$6", "gpr"),
    ];
    assert!(matches!(
        b.encode_instruction(&module, &bad_sym),
        Err(Error::Arena(_))
    ));

    // Raw mnemonics: valid positive, negative, Expression, and error cases.
    for mnem_str in ["insn", "insn32", ".word", ".inst", "INSN"] {
        let mnem = must!(module.intern(mnem_str));
        let mut raw = Instruction::new(0, mnem);
        raw.operands = vec![Operand::Expression(Expr::Integer(0x1234_5678))];
        assert_eq!(
            must!(b.encode_instruction(&module, &raw)),
            0x1234_5678_u32.to_be_bytes()
        );
    }
    let insn_m = must!(module.intern("insn"));
    let mut raw = Instruction::new(0, insn_m);
    raw.operands = vec![Operand::Immediate(Expr::Integer(-1))];
    assert_eq!(
        must!(b.encode_instruction(&module, &raw)),
        0xffff_ffff_u32.to_be_bytes()
    );
    raw.operands = vec![Operand::Immediate(Expr::Integer(i128::from(i32::MIN)))];
    assert_eq!(
        must!(b.encode_instruction(&module, &raw)),
        0x8000_0000_u32.to_be_bytes()
    );

    raw.operands = vec![];
    assert!(matches!(
        b.encode_instruction(&module, &raw),
        Err(Error::Malformed(_))
    ));
    raw.operands = vec![
        Operand::Immediate(Expr::Integer(1)),
        Operand::Immediate(Expr::Integer(2)),
    ];
    assert!(matches!(
        b.encode_instruction(&module, &raw),
        Err(Error::Malformed(_))
    ));
    raw.operands = vec![reg(&mut module, "$4", "gpr")];
    assert!(matches!(
        b.encode_instruction(&module, &raw),
        Err(Error::Malformed(_))
    ));
    raw.operands = vec![Operand::Immediate(Expr::Integer(i128::from(u32::MAX) + 1))];
    assert!(matches!(
        b.encode_instruction(&module, &raw),
        Err(Error::ValueOutOfRange(_))
    ));
    raw.operands = vec![Operand::Immediate(Expr::Integer(i128::from(i32::MIN) - 1))];
    assert!(matches!(
        b.encode_instruction(&module, &raw),
        Err(Error::ValueOutOfRange(_))
    ));
}

#[test]
fn div_and_memory_tail_validation_errors() {
    let b = backend();
    let mut module = AsmModule::from_target_spec(TargetSpec::mips());

    let div = must!(module.intern("div"));
    // 0 operands -> split_first is None
    assert!(
        b.encode_instruction(&module, &Instruction::new(0, div))
            .is_err()
    );
    // 3 operands where first is not a register
    let mut bad_div = Instruction::new(0, div);
    bad_div.operands = vec![
        Operand::Immediate(Expr::Integer(0)),
        reg(&mut module, "$4", "gpr"),
        reg(&mut module, "$5", "gpr"),
    ];
    assert!(b.encode_instruction(&module, &bad_div).is_err());

    let r4 = Register {
        name: must!(module.intern("$4")),
        class: Some(must!(module.intern("gpr"))),
        index: None,
    };
    let r5 = Register {
        name: must!(module.intern("$5")),
        class: Some(must!(module.intern("gpr"))),
        index: None,
    };
    let lw = must!(module.intern("lw"));

    // 0 operands -> split_last is None
    assert!(
        b.encode_instruction(&module, &Instruction::new(0, lw))
            .is_err()
    );
    // 2 operands where 2nd is not Memory
    let mut insn = Instruction::new(0, lw);
    insn.operands = vec![reg(&mut module, "$4", "gpr"), reg(&mut module, "$5", "gpr")];
    assert!(b.encode_instruction(&module, &insn).is_err());
    // scale != 1
    insn.operands = vec![
        reg(&mut module, "$4", "gpr"),
        Operand::Memory(MemoryOperand {
            base: Some(r5),
            index: None,
            scale: 2,
            displacement: None,
        }),
    ];
    assert!(b.encode_instruction(&module, &insn).is_err());
    // missing base register
    insn.operands = vec![
        reg(&mut module, "$4", "gpr"),
        Operand::Memory(MemoryOperand {
            base: None,
            index: None,
            scale: 1,
            displacement: None,
        }),
    ];
    assert!(b.encode_instruction(&module, &insn).is_err());
    // displacement memory with index register
    insn.operands = vec![
        reg(&mut module, "$4", "gpr"),
        Operand::Memory(MemoryOperand {
            base: Some(r5),
            index: Some(r4),
            scale: 1,
            displacement: None,
        }),
    ];
    assert!(b.encode_instruction(&module, &insn).is_err());
    // displacement None defaults to 0
    insn.operands = vec![
        reg(&mut module, "$4", "gpr"),
        Operand::Memory(MemoryOperand {
            base: Some(r5),
            index: None,
            scale: 1,
            displacement: None,
        }),
    ];
    assert_eq!(
        must!(b.encode_instruction(&module, &insn)),
        0x8ca4_0000_u32.to_be_bytes()
    );

    // indexed FP memory errors: with displacement, or missing index
    let lwxc1 = must!(module.intern("lwxc1"));
    let mut fp_mem = Instruction::new(0, lwxc1);
    fp_mem.operands = vec![
        reg(&mut module, "$f2", "fpr"),
        Operand::Memory(MemoryOperand {
            base: Some(r5),
            index: Some(r4),
            scale: 1,
            displacement: Some(Expr::Integer(4)),
        }),
    ];
    assert!(b.encode_instruction(&module, &fp_mem).is_err());
    fp_mem.operands = vec![
        reg(&mut module, "$f2", "fpr"),
        Operand::Memory(MemoryOperand {
            base: Some(r5),
            index: None,
            scale: 1,
            displacement: None,
        }),
    ];
    assert!(b.encode_instruction(&module, &fp_mem).is_err());
}

#[test]
fn operand_kind_range_branch_jump_and_bitfield_errors() {
    let b = backend();
    let mut module = AsmModule::from_target_spec(TargetSpec::mips());

    // Non-register where register expected
    let add = must!(module.intern("add"));
    let mut insn = Instruction::new(0, add);
    insn.operands = vec![
        Operand::Immediate(Expr::Integer(4)),
        reg(&mut module, "$5", "gpr"),
        reg(&mut module, "$6", "gpr"),
    ];
    assert!(b.encode_instruction(&module, &insn).is_err());

    // Immediate expected, below min, above max
    let addi = must!(module.intern("addi"));
    let mut imm = Instruction::new(0, addi);
    imm.operands = vec![
        reg(&mut module, "$4", "gpr"),
        reg(&mut module, "$5", "gpr"),
        reg(&mut module, "$6", "gpr"),
    ];
    assert!(b.encode_instruction(&module, &imm).is_err());
    imm.operands = vec![
        reg(&mut module, "$4", "gpr"),
        reg(&mut module, "$5", "gpr"),
        Operand::Immediate(Expr::Integer(-32769)),
    ];
    assert!(b.encode_instruction(&module, &imm).is_err());
    imm.operands = vec![
        reg(&mut module, "$4", "gpr"),
        reg(&mut module, "$5", "gpr"),
        Operand::Immediate(Expr::Integer(32768)),
    ];
    assert!(b.encode_instruction(&module, &imm).is_err());

    // Branch alignment & range
    let beq = must!(module.intern("beq"));
    for target in [6_i128, 0x20_0000, -0x20_0000] {
        let mut br = Instruction::new(0, beq);
        br.operands = vec![
            reg(&mut module, "$4", "gpr"),
            reg(&mut module, "$5", "gpr"),
            Operand::Immediate(Expr::Integer(target)),
        ];
        assert!(b.encode_instruction(&module, &br).is_err());
    }

    // Jump negative, misaligned, > u64::MAX
    let j = must!(module.intern("j"));
    for target in [-4_i128, 6, 1_i128 << 66] {
        let mut jmp = Instruction::new(0, j);
        jmp.operands = vec![Operand::Immediate(Expr::Integer(target))];
        assert!(b.encode_instruction(&module, &jmp).is_err());
    }

    // Bitfield range constraints: dextm, dextu, ins, dinsm (< 33 and > 64), dinsu
    for (mnem_s, pos, size) in [
        ("dextm", 20_i128, 48_i128),
        ("dextu", 50, 20),
        ("ins", 28, 8),
        ("dinsm", 4, 10),
        ("dinsm", 20, 50),
        ("dinsu", 50, 20),
    ] {
        let mnem = must!(module.intern(mnem_s));
        let mut bf = Instruction::new(0, mnem);
        bf.operands = vec![
            reg(&mut module, "$4", "gpr"),
            reg(&mut module, "$5", "gpr"),
            Operand::Immediate(Expr::Integer(pos)),
            Operand::Immediate(Expr::Integer(size)),
        ];
        assert!(
            b.encode_instruction(&module, &bf).is_err(),
            "{mnem_s} {pos} {size}"
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "comprehensive expression-evaluation operator and error test suite"
)]
fn absolute_expression_evaluation_covers_all_operators_and_errors() {
    let b = backend();
    let mut module = AsmModule::from_target_spec(TargetSpec::mips());
    let addi = must!(module.intern("addi"));
    let sym = must!(module.intern("target_sym"));
    let sec_name = must!(module.intern(".text"));
    let sec = must!(module.add_section(AsmSection::new(
        sec_name,
        SectionKind::Text,
        4,
        SectionFlags::code(),
    )));

    let eval_addi = |module: &mut AsmModule, expr: Expr| {
        let mut insn = Instruction::new(0, addi);
        insn.operands = vec![
            reg(module, "$4", "gpr"),
            reg(module, "$5", "gpr"),
            Operand::Expression(expr),
        ];
        b.encode_instruction(module, &insn)
    };

    let valid_cases: Vec<(Expr, i16)> = vec![
        (Expr::unary(UnaryOp::Neg, Expr::Integer(-4)), 4),
        (Expr::unary(UnaryOp::BitNot, Expr::Integer(-5)), 4),
        (Expr::unary(UnaryOp::LogicalNot, Expr::Integer(0)), 1),
        (Expr::unary(UnaryOp::LogicalNot, Expr::Integer(7)), 0),
        (
            Expr::binary(BinaryOp::Add, Expr::Integer(2), Expr::Integer(2)),
            4,
        ),
        (
            Expr::binary(BinaryOp::Sub, Expr::Integer(6), Expr::Integer(2)),
            4,
        ),
        (
            Expr::binary(BinaryOp::Mul, Expr::Integer(2), Expr::Integer(2)),
            4,
        ),
        (
            Expr::binary(BinaryOp::Div, Expr::Integer(8), Expr::Integer(2)),
            4,
        ),
        (
            Expr::binary(BinaryOp::Rem, Expr::Integer(9), Expr::Integer(5)),
            4,
        ),
        (
            Expr::binary(BinaryOp::BitAnd, Expr::Integer(0x0c), Expr::Integer(0x06)),
            4,
        ),
        (
            Expr::binary(BinaryOp::BitOr, Expr::Integer(0x04), Expr::Integer(0x00)),
            4,
        ),
        (
            Expr::binary(BinaryOp::BitXor, Expr::Integer(0x05), Expr::Integer(0x01)),
            4,
        ),
        (
            Expr::binary(BinaryOp::Shl, Expr::Integer(1), Expr::Integer(2)),
            4,
        ),
        (
            Expr::binary(BinaryOp::Shr, Expr::Integer(16), Expr::Integer(2)),
            4,
        ),
        (
            Expr::binary(BinaryOp::Eq, Expr::Integer(3), Expr::Integer(3)),
            -1,
        ),
        (
            Expr::binary(BinaryOp::Eq, Expr::Integer(3), Expr::Integer(4)),
            0,
        ),
        (
            Expr::binary(BinaryOp::Ne, Expr::Integer(3), Expr::Integer(3)),
            0,
        ),
        (
            Expr::binary(BinaryOp::Ne, Expr::Integer(3), Expr::Integer(4)),
            -1,
        ),
        (
            Expr::binary(BinaryOp::Lt, Expr::Integer(2), Expr::Integer(3)),
            -1,
        ),
        (
            Expr::binary(BinaryOp::Lt, Expr::Integer(3), Expr::Integer(2)),
            0,
        ),
        (
            Expr::binary(BinaryOp::Gt, Expr::Integer(3), Expr::Integer(2)),
            -1,
        ),
        (
            Expr::binary(BinaryOp::Gt, Expr::Integer(2), Expr::Integer(3)),
            0,
        ),
        (
            Expr::binary(BinaryOp::Le, Expr::Integer(2), Expr::Integer(2)),
            -1,
        ),
        (
            Expr::binary(BinaryOp::Le, Expr::Integer(3), Expr::Integer(2)),
            0,
        ),
        (
            Expr::binary(BinaryOp::Ge, Expr::Integer(2), Expr::Integer(2)),
            -1,
        ),
        (
            Expr::binary(BinaryOp::Ge, Expr::Integer(2), Expr::Integer(3)),
            0,
        ),
    ];
    for (expr, expected_imm) in valid_cases {
        let word = 0x20a4_0000_u32 | u32::from(expected_imm.cast_unsigned());
        assert_eq!(must!(eval_addi(&mut module, expr)), word.to_be_bytes());
    }

    let err_cases: Vec<Expr> = vec![
        Expr::unary(UnaryOp::Neg, Expr::Integer(i128::MIN)),
        Expr::unary(UnaryOp::Neg, Expr::Symbol(sym)),
        Expr::binary(BinaryOp::Add, Expr::Integer(i128::MAX), Expr::Integer(1)),
        Expr::binary(BinaryOp::Sub, Expr::Integer(i128::MIN), Expr::Integer(1)),
        Expr::binary(BinaryOp::Mul, Expr::Integer(i128::MAX), Expr::Integer(2)),
        Expr::binary(BinaryOp::Div, Expr::Integer(8), Expr::Integer(0)),
        Expr::binary(BinaryOp::Rem, Expr::Integer(8), Expr::Integer(0)),
        Expr::binary(BinaryOp::Shl, Expr::Integer(1), Expr::Integer(-1)),
        Expr::binary(BinaryOp::Shl, Expr::Integer(1), Expr::Integer(200)),
        Expr::binary(BinaryOp::Shr, Expr::Integer(8), Expr::Integer(-1)),
        Expr::binary(BinaryOp::Shr, Expr::Integer(8), Expr::Integer(200)),
        Expr::binary(BinaryOp::Add, Expr::Symbol(sym), Expr::Integer(1)),
        Expr::binary(BinaryOp::Add, Expr::Integer(1), Expr::Symbol(sym)),
        Expr::Symbol(sym),
        Expr::SectionOffset {
            section: sec,
            offset: 0,
        },
        Expr::RelocModifier {
            modifier: sym,
            expr: Box::new(Expr::Integer(0)),
        },
    ];
    for expr in err_cases {
        assert!(eval_addi(&mut module, expr).is_err());
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "comprehensive register class, index, and alias validation test suite"
)]
fn register_classes_indices_and_all_aliases_work_and_validate() {
    let b = backend();
    let mut module = AsmModule::from_target_spec(TargetSpec::mips());
    let add = must!(module.intern("add"));
    let mfc0 = must!(module.intern("mfc0"));
    let cfc1 = must!(module.intern("cfc1"));
    let rdhwr = must!(module.intern("rdhwr"));
    let mov_s = must!(module.intern("mov.s"));
    let bc1f = must!(module.intern("bc1f"));

    // class: None works for both index: None and index: Some
    let mut insn = Instruction::new(0, add);
    insn.operands = vec![
        reg_opt(&mut module, "$4", None, None),
        reg_opt(&mut module, "", None, Some(5)),
        reg_opt(&mut module, "$6", Some("gpr"), Some(6)),
    ];
    assert_eq!(
        must!(b.encode_instruction(&module, &insn)),
        0x00a6_2020_u32.to_be_bytes()
    );

    // gpr class is accepted for Cp0, Cp1Cr, Hwr; fpr is rejected for Cp0 and Gpr
    for (mnem, expected) in [
        (mfc0, 0x4004_6000_u32),
        (cfc1, 0x4444_6000),
        (rdhwr, 0x7c04_603b),
    ] {
        let mut cp = Instruction::new(0, mnem);
        cp.operands = vec![
            reg(&mut module, "$4", "gpr"),
            reg_opt(&mut module, "$12", Some("gpr"), None),
        ];
        assert_eq!(
            must!(b.encode_instruction(&module, &cp)),
            expected.to_be_bytes()
        );
    }
    let mut bad_cls = Instruction::new(0, mfc0);
    bad_cls.operands = vec![
        reg(&mut module, "$4", "gpr"),
        reg(&mut module, "$f2", "fpr"),
    ];
    assert!(b.encode_instruction(&module, &bad_cls).is_err());
    bad_cls = Instruction::new(0, add);
    bad_cls.operands = vec![
        reg(&mut module, "$f2", "fpr"),
        reg(&mut module, "$5", "gpr"),
        reg(&mut module, "$6", "gpr"),
    ];
    assert!(b.encode_instruction(&module, &bad_cls).is_err());

    // Index bounds and name/index mismatch across GPR, FPR, FCC, Cp0
    for op in [
        reg_opt(&mut module, "$4", Some("gpr"), Some(300)),
        reg_opt(&mut module, "$32", Some("gpr"), Some(32)),
        reg_opt(&mut module, "$5", Some("gpr"), Some(4)),
        reg_opt(&mut module, "$bogus", Some("gpr"), Some(4)),
        reg_opt(&mut module, "$32", Some("gpr"), None),
        reg_opt(&mut module, "$bogus", Some("gpr"), None),
    ] {
        let mut t = Instruction::new(0, add);
        t.operands = vec![
            op,
            reg(&mut module, "$5", "gpr"),
            reg(&mut module, "$6", "gpr"),
        ];
        assert!(b.encode_instruction(&module, &t).is_err());
    }

    // FPR name_matches_index & parse_register_name (uppercase, valid, out of range, bad)
    let mut fp = Instruction::new(0, mov_s);
    fp.operands = vec![
        reg_opt(&mut module, "$F2", Some("fpr"), Some(2)),
        reg_opt(&mut module, "$F4", Some("fpr"), None),
    ];
    assert_eq!(
        must!(b.encode_instruction(&module, &fp)),
        0x4600_2086_u32.to_be_bytes()
    );
    for bad_fp in [
        reg_opt(&mut module, "$f3", Some("fpr"), Some(2)),
        reg_opt(&mut module, "$bad", Some("fpr"), Some(2)),
        reg_opt(&mut module, "$f32", Some("fpr"), None),
        reg_opt(&mut module, "$bad", Some("fpr"), None),
    ] {
        fp.operands = vec![bad_fp, reg(&mut module, "$f4", "fpr")];
        assert!(b.encode_instruction(&module, &fp).is_err());
    }

    // FCC name_matches_index & parse_register_name (fcc, FCC, bare num, out of range, bad)
    let mut fcc = Instruction::new(0, bc1f);
    for ok_fcc in [
        reg_opt(&mut module, "$fcc1", Some("fcc"), Some(1)),
        reg_opt(&mut module, "$FCC1", Some("fcc"), Some(1)),
        reg_opt(&mut module, "$FCC1", Some("fcc"), None),
        reg_opt(&mut module, "$1", Some("fcc"), None),
    ] {
        fcc.operands = vec![ok_fcc, Operand::Immediate(Expr::Integer(8))];
        assert_eq!(
            must!(b.encode_instruction(&module, &fcc)),
            0x4504_0001_u32.to_be_bytes()
        );
    }
    for bad_fcc in [
        reg_opt(&mut module, "$fcc1", Some("fcc"), Some(8)),
        reg_opt(&mut module, "$FCC2", Some("fcc"), Some(1)),
        reg_opt(&mut module, "$bad", Some("fcc"), Some(1)),
        reg_opt(&mut module, "$fcc8", Some("fcc"), None),
        reg_opt(&mut module, "$bad", Some("fcc"), None),
    ] {
        fcc.operands = vec![bad_fcc, Operand::Immediate(Expr::Integer(8))];
        assert!(b.encode_instruction(&module, &fcc).is_err());
    }

    // Cp0 non-numeric name with index -> mismatch; out-of-range and non-numeric without index
    for bad_cp in [
        reg_opt(&mut module, "$bad", Some("cp0"), Some(12)),
        reg_opt(&mut module, "$32", Some("cp0"), None),
        reg_opt(&mut module, "$bad", Some("cp0"), None),
    ] {
        let mut cp = Instruction::new(0, mfc0);
        cp.operands = vec![reg(&mut module, "$4", "gpr"), bad_cp];
        assert!(b.encode_instruction(&module, &cp).is_err());
    }
}

#[test]
fn all_gpr_aliases_resolve_and_match_indices() {
    let b = backend();
    let mut module = AsmModule::from_target_spec(TargetSpec::mips());
    let mfhi = must!(module.intern("mfhi"));

    let aliases: &[(&str, u8)] = &[
        ("$zero", 0),
        ("$at", 1),
        ("$v0", 2),
        ("$v1", 3),
        ("$a0", 4),
        ("$a1", 5),
        ("$a2", 6),
        ("$a3", 7),
        ("$a4", 8),
        ("$a5", 9),
        ("$a6", 10),
        ("$a7", 11),
        ("$t0", 8),
        ("$t1", 9),
        ("$t2", 10),
        ("$t3", 11),
        ("$t4", 12),
        ("$t5", 13),
        ("$t6", 14),
        ("$t7", 15),
        ("$ta0", 12),
        ("$ta1", 13),
        ("$ta2", 14),
        ("$ta3", 15),
        ("$s0", 16),
        ("$s1", 17),
        ("$s2", 18),
        ("$s3", 19),
        ("$s4", 20),
        ("$s5", 21),
        ("$s6", 22),
        ("$s7", 23),
        ("$t8", 24),
        ("$t9", 25),
        ("$k0", 26),
        ("$kt0", 26),
        ("$k1", 27),
        ("$kt1", 27),
        ("$gp", 28),
        ("$sp", 29),
        ("$fp", 30),
        ("$s8", 30),
        ("$ra", 31),
    ];

    for &(alias, num) in aliases {
        let expected = (u32::from(num) << 11) | 0x10;
        // Without index -> exercises gpr_alias_default
        let mut insn_name = Instruction::new(0, mfhi);
        insn_name.operands = vec![reg_opt(&mut module, alias, Some("gpr"), None)];
        assert_eq!(
            must!(b.encode_instruction(&module, &insn_name)),
            expected.to_be_bytes()
        );
        // With index -> exercises gpr_alias_candidates
        let mut insn_idx = Instruction::new(0, mfhi);
        insn_idx.operands = vec![reg_opt(
            &mut module,
            alias,
            Some("gpr"),
            Some(u16::from(num)),
        )];
        assert_eq!(
            must!(b.encode_instruction(&module, &insn_idx)),
            expected.to_be_bytes()
        );
    }
}
