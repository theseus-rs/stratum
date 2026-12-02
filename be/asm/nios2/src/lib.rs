#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    MemoryOperand, Operand, Register, Result, StaticInstructionDef, TableProvenance, TargetBackend,
};
use stratum_oir::Endianness;

const OP_RTYPE: u32 = 0x3a;
const RAW_FORMS: usize = 3;
type DecodeResult = Result<Option<(Instruction, usize)>>;

/// Total number of declared Nios II instruction forms (canonical plus aliases plus raw).
pub const INSTRUCTION_FORMS: usize = DEFS.len() + ALIAS_COUNT + RAW_FORMS;
const ALIAS_COUNT: usize = 13;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Altera/Intel Nios II Classic neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "32-bit Nios II Classic R-type, I-type, and J-type instruction set: ALU, shifts, memory, cache, branches, jumps, control registers, system forms, and standard pseudo-instructions",
    },
    TableProvenance {
        source: "Stratum first-party Altera/Intel Nios II backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Validation evidence is maintained separately in docs/provenance/backends/families.json",
    },
];

const OPERAND_KINDS: &[&str] = &["register", "immediate", "expression", "memory", "ctl"];
const FEATURES: &[&str] = &[
    "base", "alu", "memory", "branch", "cache", "control", "alias", "raw",
];

/// Compatibility smoke table of canonical Nios II Classic instructions.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x0001_883a,
        mnemonic: "nop",
        operands: &[],
        little: &[0x3a, 0x88, 0x01, 0x00],
        big: Some(&[0x00, 0x01, 0x88, 0x3a]),
    },
    StaticInstructionDef {
        opcode: 0xf800_283a,
        mnemonic: "ret",
        operands: &[],
        little: &[0x3a, 0x28, 0x00, 0xf8],
        big: Some(&[0xf8, 0x00, 0x28, 0x3a]),
    },
    StaticInstructionDef {
        opcode: 0x0001_b03a,
        mnemonic: "sync",
        operands: &[],
        little: &[0x3a, 0xb0, 0x01, 0x00],
        big: Some(&[0x00, 0x01, 0xb0, 0x3a]),
    },
    StaticInstructionDef {
        opcode: 0x0000_203a,
        mnemonic: "flushp",
        operands: &[],
        little: &[0x3a, 0x20, 0x00, 0x00],
        big: Some(&[0x00, 0x00, 0x20, 0x3a]),
    },
];

/// Backend family metadata for Altera/Intel Nios II.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Nios2,
    aliases: &[
        "nios2",
        "nios2el",
        "nios2eb",
        "nios2-elf",
        "nios2-unknown-elf",
    ],
    modes: &["nios2", "nios2el", "nios2eb"],
    features: FEATURES,
    operand_kinds: OPERAND_KINDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Altera/Intel Nios II target backend.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the ISA family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Nios2
    }

    /// Returns the instruction form count.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns family metadata.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        METADATA
    }
}

/// Returns the Nios II target backend instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        ensure_family(module)?;
        if let Some(encoding) = &instruction.encoding {
            return Ok(encoding.bytes.clone());
        }
        let mnemonic = module.resolve(instruction.mnemonic)?;
        if let Some(raw) = try_encode_raw(module, mnemonic, &instruction.operands)? {
            return Ok(raw);
        }
        if let Some(word) = try_encode_alias(module, mnemonic, &instruction.operands)? {
            return Ok(encode_u32(module, word).to_vec());
        }
        let def = def_by_name(mnemonic).ok_or(Error::Unsupported("nios2 instruction"))?;
        let word = encode_def(module, def, &instruction.operands)?;
        Ok(encode_u32(module, word).to_vec())
    }

    fn encode_instruction_at(
        &self,
        module: &AsmModule,
        instruction: &Instruction,
        _address: u64,
    ) -> Result<Vec<u8>> {
        self.encode_instruction(module, instruction)
    }

    fn decode_instruction(&self, module: &mut AsmModule, bytes: &[u8]) -> DecodeResult {
        ensure_family(module)?;
        let Some(&raw) = bytes.first_chunk::<4>() else {
            let Some(&byte) = bytes.first() else {
                return Ok(None);
            };
            return raw_byte(module, byte);
        };
        let word = read_u32(module, raw);
        if let Some((def, operands)) = decode_word(module, word)? {
            let mnemonic = module.intern(def.mnemonic)?;
            let mut instruction = Instruction::new(word, mnemonic);
            instruction.operands = operands;
            instruction.encoding = Some(InstructionEncoding {
                bytes: raw.to_vec(),
                canonical: true,
            });
            return Ok(Some((instruction, 4)));
        }
        raw_word(module, word, raw)
    }

    fn decode_instruction_at(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
        _address: u64,
    ) -> DecodeResult {
        self.decode_instruction(module, bytes)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    RFixed(u32, u32, u32),
    RAlu,
    RShiftImm5,
    RTrap(u32),
    RUnaryA(u32),
    RNextPc,
    RdCtl,
    WrCtl,
    ISigned,
    IUnsigned,
    IMem,
    ICache,
    IBranch,
    IBr,
    JTarget,
}

#[derive(Debug, Clone, Copy)]
struct Def {
    mnemonic: &'static str,
    op: u32,
    form: Form,
}

macro_rules! def {
    ($mnemonic:expr, $op:expr, $form:expr) => {
        Def {
            mnemonic: $mnemonic,
            op: $op,
            form: $form,
        }
    };
}

const DEFS: &[Def] = &[
    // R-type fixed (nop checked before add)
    def!("nop", 0x31, Form::RFixed(0, 0, 0)),
    def!("ret", 0x05, Form::RFixed(31, 0, 0)),
    def!("eret", 0x01, Form::RFixed(29, 30, 0)),
    def!("bret", 0x09, Form::RFixed(30, 0, 0)),
    def!("flushp", 0x04, Form::RFixed(0, 0, 0)),
    def!("sync", 0x36, Form::RFixed(0, 0, 0)),
    // R-type 3-register ALU
    def!("rol", 0x03, Form::RAlu),
    def!("nor", 0x06, Form::RAlu),
    def!("mulxuu", 0x07, Form::RAlu),
    def!("cmpge", 0x08, Form::RAlu),
    def!("ror", 0x0b, Form::RAlu),
    def!("and", 0x0e, Form::RAlu),
    def!("cmplt", 0x10, Form::RAlu),
    def!("sll", 0x13, Form::RAlu),
    def!("or", 0x16, Form::RAlu),
    def!("mulxsu", 0x17, Form::RAlu),
    def!("cmpne", 0x18, Form::RAlu),
    def!("srl", 0x1b, Form::RAlu),
    def!("xor", 0x1e, Form::RAlu),
    def!("mulxss", 0x1f, Form::RAlu),
    def!("cmpeq", 0x20, Form::RAlu),
    def!("divu", 0x24, Form::RAlu),
    def!("div", 0x25, Form::RAlu),
    def!("mul", 0x27, Form::RAlu),
    def!("cmpgeu", 0x28, Form::RAlu),
    def!("cmpltu", 0x30, Form::RAlu),
    def!("add", 0x31, Form::RAlu),
    def!("sub", 0x39, Form::RAlu),
    def!("sra", 0x3b, Form::RAlu),
    // R-type shift-immediate
    def!("roli", 0x02, Form::RShiftImm5),
    def!("slli", 0x12, Form::RShiftImm5),
    def!("srli", 0x1a, Form::RShiftImm5),
    def!("srai", 0x3a, Form::RShiftImm5),
    // R-type trap / unary / control
    def!("trap", 0x2d, Form::RTrap(29)),
    def!("break", 0x34, Form::RTrap(30)),
    def!("jmp", 0x0d, Form::RUnaryA(0)),
    def!("callr", 0x1d, Form::RUnaryA(31)),
    def!("flushi", 0x0c, Form::RUnaryA(0)),
    def!("initi", 0x29, Form::RUnaryA(0)),
    def!("nextpc", 0x1c, Form::RNextPc),
    def!("rdctl", 0x26, Form::RdCtl),
    def!("wrctl", 0x2e, Form::WrCtl),
    // I-type ALU
    def!("addi", 0x04, Form::ISigned),
    def!("cmpgei", 0x08, Form::ISigned),
    def!("andi", 0x0c, Form::IUnsigned),
    def!("cmplti", 0x10, Form::ISigned),
    def!("ori", 0x14, Form::IUnsigned),
    def!("cmpnei", 0x18, Form::ISigned),
    def!("xori", 0x1c, Form::IUnsigned),
    def!("cmpeqi", 0x20, Form::ISigned),
    def!("muli", 0x24, Form::ISigned),
    def!("cmpgeui", 0x28, Form::IUnsigned),
    def!("andhi", 0x2c, Form::IUnsigned),
    def!("cmpltui", 0x30, Form::IUnsigned),
    def!("orhi", 0x34, Form::IUnsigned),
    def!("xorhi", 0x3c, Form::IUnsigned),
    // I-type Memory
    def!("ldbu", 0x03, Form::IMem),
    def!("stb", 0x05, Form::IMem),
    def!("ldb", 0x07, Form::IMem),
    def!("ldhu", 0x0b, Form::IMem),
    def!("sth", 0x0d, Form::IMem),
    def!("ldh", 0x0f, Form::IMem),
    def!("stw", 0x15, Form::IMem),
    def!("ldw", 0x17, Form::IMem),
    def!("ldbuio", 0x23, Form::IMem),
    def!("stbio", 0x25, Form::IMem),
    def!("ldbio", 0x27, Form::IMem),
    def!("ldhuio", 0x2b, Form::IMem),
    def!("sthio", 0x2d, Form::IMem),
    def!("ldhio", 0x2f, Form::IMem),
    def!("stwio", 0x35, Form::IMem),
    def!("ldwio", 0x37, Form::IMem),
    // I-type Cache
    def!("initda", 0x13, Form::ICache),
    def!("flushda", 0x1b, Form::ICache),
    def!("initd", 0x33, Form::ICache),
    def!("flushd", 0x3b, Form::ICache),
    // I-type Branch
    def!("br", 0x06, Form::IBr),
    def!("bge", 0x0e, Form::IBranch),
    def!("blt", 0x16, Form::IBranch),
    def!("bne", 0x1e, Form::IBranch),
    def!("beq", 0x26, Form::IBranch),
    def!("bgeu", 0x2e, Form::IBranch),
    def!("bltu", 0x36, Form::IBranch),
    // J-type
    def!("call", 0x00, Form::JTarget),
    def!("jmpi", 0x01, Form::JTarget),
];

fn ensure_family(module: &AsmModule) -> Result<()> {
    if module.target().family == IsaFamily::Nios2 {
        Ok(())
    } else {
        Err(Error::Unsupported("nios2 target family"))
    }
}

const fn encode_r(a: u32, b: u32, c: u32, opx: u32, imm5: u32) -> u32 {
    ((a & 0x1f) << 27)
        | ((b & 0x1f) << 22)
        | ((c & 0x1f) << 17)
        | ((opx & 0x3f) << 11)
        | ((imm5 & 0x1f) << 6)
        | OP_RTYPE
}

fn encode_i(a: u32, b: u32, imm16: u16, op: u32) -> u32 {
    ((a & 0x1f) << 27) | ((b & 0x1f) << 22) | (u32::from(imm16) << 6) | (op & 0x3f)
}

const fn encode_j(imm26: u32, op: u32) -> u32 {
    ((imm26 & 0x03ff_ffff) << 6) | (op & 0x3f)
}

fn def_by_name(mnemonic: &str) -> Option<&'static Def> {
    DEFS.iter()
        .find(|def| def.mnemonic.eq_ignore_ascii_case(mnemonic))
}

fn try_encode_raw(
    module: &AsmModule,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<Option<Vec<u8>>> {
    if matches!(mnemonic, "insn" | "insn32" | ".insn" | ".word" | ".inst") {
        let [op] = operands else {
            return Err(Error::Malformed("nios2 raw word operand count"));
        };
        let word = operand_u32(op, "nios2 raw word")?;
        return Ok(Some(encode_u32(module, word).to_vec()));
    }
    if matches!(mnemonic, "insn16" | ".short") {
        let [op] = operands else {
            return Err(Error::Malformed("nios2 raw halfword operand count"));
        };
        let half = operand_u16(op, "nios2 raw halfword")?;
        return Ok(Some(encode_u16(module, half).to_vec()));
    }
    if matches!(mnemonic, "insn8" | ".byte") {
        let [op] = operands else {
            return Err(Error::Malformed("nios2 raw byte operand count"));
        };
        let byte = operand_u8(op, "nios2 raw byte")?;
        return Ok(Some(vec![byte]));
    }
    Ok(None)
}

fn try_encode_alias(
    module: &AsmModule,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<Option<u32>> {
    let lower = mnemonic.to_ascii_lowercase();
    let word = match lower.as_str() {
        "mov" => {
            let [rc, ra] = operands else {
                return Err(Error::Malformed("nios2 operand count"));
            };
            encode_r(gpr_num(module, ra)?, 0, gpr_num(module, rc)?, 0x31, 0)
        }
        "movi" => {
            let [rb, imm] = operands else {
                return Err(Error::Malformed("nios2 operand count"));
            };
            encode_i(0, gpr_num(module, rb)?, operand_simm16(imm)?, 0x04)
        }
        "movui" | "movhi" => {
            let [rb, imm] = operands else {
                return Err(Error::Malformed("nios2 operand count"));
            };
            let op = if lower == "movui" { 0x14 } else { 0x34 };
            encode_i(
                0,
                gpr_num(module, rb)?,
                operand_u16(imm, "nios2 uimm16")?,
                op,
            )
        }
        "subi" => {
            let [rb, ra, imm] = operands else {
                return Err(Error::Malformed("nios2 operand count"));
            };
            let val = operand_value(imm, "nios2 subi immediate")?;
            let neg = i16::try_from(-val).map_err(|_| Error::ValueOutOfRange("nios2 simm16"))?;
            encode_i(
                gpr_num(module, ra)?,
                gpr_num(module, rb)?,
                neg.cast_unsigned(),
                0x04,
            )
        }
        "cmpgt" | "cmple" | "cmpgtu" | "cmpleu" => {
            let [rc, ra, rb] = operands else {
                return Err(Error::Malformed("nios2 operand count"));
            };
            let opx = match lower.as_str() {
                "cmpgt" => 0x10,
                "cmple" => 0x08,
                "cmpgtu" => 0x30,
                _ => 0x28,
            };
            encode_r(
                gpr_num(module, rb)?,
                gpr_num(module, ra)?,
                gpr_num(module, rc)?,
                opx,
                0,
            )
        }
        "ble" | "bgt" | "bleu" | "bgtu" => {
            let [ra, rb, off] = operands else {
                return Err(Error::Malformed("nios2 operand count"));
            };
            let op = match lower.as_str() {
                "ble" => 0x0e,
                "bgt" => 0x16,
                "bleu" => 0x2e,
                _ => 0x36,
            };
            encode_i(
                gpr_num(module, rb)?,
                gpr_num(module, ra)?,
                operand_simm16(off)?,
                op,
            )
        }
        _ => return Ok(None),
    };
    Ok(Some(word))
}

#[expect(
    clippy::too_many_lines,
    reason = "single Nios II format dispatch keeps R/I/J field placement explicit"
)]
fn encode_def(module: &AsmModule, def: &Def, operands: &[Operand]) -> Result<u32> {
    match def.form {
        Form::RFixed(a, b, c) => {
            if !operands.is_empty() {
                return Err(Error::Malformed("nios2 operand count"));
            }
            Ok(encode_r(a, b, c, def.op, 0))
        }
        Form::RAlu => {
            let [rc, ra, rb] = operands else {
                return Err(Error::Malformed("nios2 operand count"));
            };
            Ok(encode_r(
                gpr_num(module, ra)?,
                gpr_num(module, rb)?,
                gpr_num(module, rc)?,
                def.op,
                0,
            ))
        }
        Form::RShiftImm5 => {
            let [rc, ra, imm] = operands else {
                return Err(Error::Malformed("nios2 operand count"));
            };
            Ok(encode_r(
                gpr_num(module, ra)?,
                0,
                gpr_num(module, rc)?,
                def.op,
                operand_uimm5(imm)?,
            ))
        }
        Form::RTrap(c) => {
            let imm5 = match operands {
                [] => 0,
                [imm] => operand_uimm5(imm)?,
                _ => return Err(Error::Malformed("nios2 operand count")),
            };
            Ok(encode_r(0, 0, c, def.op, imm5))
        }
        Form::RUnaryA(c) => {
            let [ra] = operands else {
                return Err(Error::Malformed("nios2 operand count"));
            };
            Ok(encode_r(gpr_num(module, ra)?, 0, c, def.op, 0))
        }
        Form::RNextPc => {
            let [rc] = operands else {
                return Err(Error::Malformed("nios2 operand count"));
            };
            Ok(encode_r(0, 0, gpr_num(module, rc)?, def.op, 0))
        }
        Form::RdCtl => {
            let [rc, ctl] = operands else {
                return Err(Error::Malformed("nios2 operand count"));
            };
            Ok(encode_r(
                0,
                0,
                gpr_num(module, rc)?,
                def.op,
                ctl_num(module, ctl)?,
            ))
        }
        Form::WrCtl => {
            let [ctl, ra] = operands else {
                return Err(Error::Malformed("nios2 operand count"));
            };
            Ok(encode_r(
                gpr_num(module, ra)?,
                0,
                0,
                def.op,
                ctl_num(module, ctl)?,
            ))
        }
        Form::ISigned => {
            let [rb, ra, imm] = operands else {
                return Err(Error::Malformed("nios2 operand count"));
            };
            Ok(encode_i(
                gpr_num(module, ra)?,
                gpr_num(module, rb)?,
                operand_simm16(imm)?,
                def.op,
            ))
        }
        Form::IUnsigned => {
            let [rb, ra, imm] = operands else {
                return Err(Error::Malformed("nios2 operand count"));
            };
            Ok(encode_i(
                gpr_num(module, ra)?,
                gpr_num(module, rb)?,
                operand_u16(imm, "nios2 uimm16")?,
                def.op,
            ))
        }
        Form::IMem => {
            let [rb, mem] = operands else {
                return Err(Error::Malformed("nios2 operand count"));
            };
            let (ra, disp) = memory_base_disp(module, mem)?;
            Ok(encode_i(ra, gpr_num(module, rb)?, disp, def.op))
        }
        Form::ICache => {
            let [mem] = operands else {
                return Err(Error::Malformed("nios2 operand count"));
            };
            let (ra, disp) = memory_base_disp(module, mem)?;
            Ok(encode_i(ra, 0, disp, def.op))
        }
        Form::IBranch => {
            let [ra, rb, off] = operands else {
                return Err(Error::Malformed("nios2 operand count"));
            };
            Ok(encode_i(
                gpr_num(module, ra)?,
                gpr_num(module, rb)?,
                operand_simm16(off)?,
                def.op,
            ))
        }
        Form::IBr => {
            let [off] = operands else {
                return Err(Error::Malformed("nios2 operand count"));
            };
            Ok(encode_i(0, 0, operand_simm16(off)?, def.op))
        }
        Form::JTarget => {
            let [target] = operands else {
                return Err(Error::Malformed("nios2 operand count"));
            };
            let value = operand_value(target, "nios2 jump target")?;
            if value < 0 || (value & 3) != 0 {
                return Err(Error::ValueOutOfRange("nios2 jump target"));
            }
            let word_idx = value >> 2;
            if word_idx > 0x03ff_ffff {
                return Err(Error::ValueOutOfRange("nios2 jump target"));
            }
            Ok(encode_j(u32::try_from(word_idx).unwrap_or(0), def.op))
        }
    }
}

fn decode_word(module: &mut AsmModule, word: u32) -> Result<Option<(&'static Def, Vec<Operand>)>> {
    let Some(def) = DEFS.iter().find(|def| matches_def(def, word)) else {
        return Ok(None);
    };
    let a = (word >> 27) & 0x1f;
    let b = (word >> 22) & 0x1f;
    let c = (word >> 17) & 0x1f;
    let imm5 = (word >> 6) & 0x1f;
    let imm16 = u16::try_from((word >> 6) & 0xffff).unwrap_or(0);
    let simm16 = i128::from(imm16.cast_signed());
    let operands = match def.form {
        Form::RFixed(_, _, _) => Vec::new(),
        Form::RAlu => vec![
            gpr_operand(module, c)?,
            gpr_operand(module, a)?,
            gpr_operand(module, b)?,
        ],
        Form::RShiftImm5 => vec![
            gpr_operand(module, c)?,
            gpr_operand(module, a)?,
            imm_operand(i128::from(imm5)),
        ],
        Form::RTrap(_) => vec![imm_operand(i128::from(imm5))],
        Form::RUnaryA(_) => vec![gpr_operand(module, a)?],
        Form::RNextPc => vec![gpr_operand(module, c)?],
        Form::RdCtl => vec![gpr_operand(module, c)?, ctl_operand(module, imm5)?],
        Form::WrCtl => vec![ctl_operand(module, imm5)?, gpr_operand(module, a)?],
        Form::ISigned => vec![
            gpr_operand(module, b)?,
            gpr_operand(module, a)?,
            imm_operand(simm16),
        ],
        Form::IUnsigned => vec![
            gpr_operand(module, b)?,
            gpr_operand(module, a)?,
            imm_operand(i128::from(imm16)),
        ],
        Form::IMem => vec![gpr_operand(module, b)?, memory_operand(module, a, simm16)?],
        Form::ICache => vec![memory_operand(module, a, simm16)?],
        Form::IBranch => vec![
            gpr_operand(module, a)?,
            gpr_operand(module, b)?,
            imm_operand(simm16),
        ],
        Form::IBr => vec![imm_operand(simm16)],
        Form::JTarget => vec![imm_operand(i128::from(((word >> 6) & 0x03ff_ffff) << 2))],
    };
    Ok(Some((def, operands)))
}

fn matches_def(def: &Def, word: u32) -> bool {
    let op = word & 0x3f;
    let a = (word >> 27) & 0x1f;
    let b = (word >> 22) & 0x1f;
    let c = (word >> 17) & 0x1f;
    let opx = (word >> 11) & 0x3f;
    let imm5 = (word >> 6) & 0x1f;
    match def.form {
        Form::RFixed(ea, eb, ec) => {
            op == OP_RTYPE && opx == def.op && a == ea && b == eb && c == ec && imm5 == 0
        }
        Form::RAlu => op == OP_RTYPE && opx == def.op && imm5 == 0,
        Form::RShiftImm5 => op == OP_RTYPE && opx == def.op && b == 0,
        Form::RTrap(ec) => op == OP_RTYPE && opx == def.op && a == 0 && b == 0 && c == ec,
        Form::RUnaryA(ec) => op == OP_RTYPE && opx == def.op && b == 0 && c == ec && imm5 == 0,
        Form::RNextPc => op == OP_RTYPE && opx == def.op && a == 0 && b == 0 && imm5 == 0,
        Form::RdCtl => op == OP_RTYPE && opx == def.op && a == 0 && b == 0,
        Form::WrCtl => op == OP_RTYPE && opx == def.op && b == 0 && c == 0,
        Form::ISigned | Form::IUnsigned | Form::IMem | Form::IBranch | Form::JTarget => {
            op == def.op
        }
        Form::ICache => op == def.op && b == 0,
        Form::IBr => op == def.op && a == 0 && b == 0,
    }
}

fn raw_word(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> DecodeResult {
    let mnemonic = module.intern("insn32")?;
    let mut instruction = Instruction::new(0, mnemonic);
    instruction.features.push(module.intern("raw")?);
    instruction.operands.push(imm_operand(i128::from(word)));
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: false,
    });
    Ok(Some((instruction, 4)))
}

fn raw_byte(module: &mut AsmModule, byte: u8) -> DecodeResult {
    let mnemonic = module.intern("insn8")?;
    let mut instruction = Instruction::new(0, mnemonic);
    instruction.features.push(module.intern("raw")?);
    instruction.operands.push(imm_operand(i128::from(byte)));
    instruction.encoding = Some(InstructionEncoding {
        bytes: vec![byte],
        canonical: false,
    });
    Ok(Some((instruction, 1)))
}

fn gpr_num(module: &AsmModule, operand: &Operand) -> Result<u32> {
    let Operand::Register(register) = operand else {
        return Err(Error::Malformed("nios2 register operand"));
    };
    gpr_index(module, register)
}

fn gpr_index(module: &AsmModule, register: &Register) -> Result<u32> {
    let name = module.resolve(register.name)?;
    let parsed = gpr_name(name);
    if let Some(index) = register.index {
        let idx = u32::from(index);
        if idx >= 32 {
            return Err(Error::ValueOutOfRange("nios2 register"));
        }
        if let Some(named) = parsed
            && named != idx
        {
            return Err(Error::Malformed("nios2 register mismatch"));
        }
        return Ok(idx);
    }
    parsed.ok_or(Error::Malformed("nios2 register"))
}

fn gpr_name(name: &str) -> Option<u32> {
    match name {
        "zero" => return Some(0),
        "at" => return Some(1),
        "et" => return Some(24),
        "bt" => return Some(25),
        "gp" => return Some(26),
        "sp" => return Some(27),
        "fp" => return Some(28),
        "ea" => return Some(29),
        "ba" | "sstatus" => return Some(30),
        "ra" => return Some(31),
        _ => {}
    }
    let digits = name.strip_prefix('r')?;
    let num = digits.parse::<u32>().ok()?;
    (num < 32).then_some(num)
}

fn ctl_num(module: &AsmModule, operand: &Operand) -> Result<u32> {
    let Operand::Register(register) = operand else {
        return Err(Error::Malformed("nios2 control register operand"));
    };
    let name = module.resolve(register.name)?;
    let parsed = ctl_name(name);
    if let Some(index) = register.index {
        let idx = u32::from(index);
        if idx >= 32 {
            return Err(Error::ValueOutOfRange("nios2 control register"));
        }
        if let Some(named) = parsed
            && named != idx
        {
            return Err(Error::Malformed("nios2 control register mismatch"));
        }
        return Ok(idx);
    }
    parsed.ok_or(Error::Malformed("nios2 control register"))
}

fn ctl_name(name: &str) -> Option<u32> {
    match name {
        "status" => return Some(0),
        "estatus" => return Some(1),
        "bstatus" => return Some(2),
        "ienable" => return Some(3),
        "ipending" => return Some(4),
        "cpuid" => return Some(5),
        "exception" => return Some(7),
        "pteaddr" => return Some(8),
        "tlbacc" => return Some(9),
        "tlbmisc" => return Some(10),
        "eccinj" => return Some(11),
        "badaddr" => return Some(12),
        "config" => return Some(13),
        "mpubase" => return Some(14),
        "mpuacc" => return Some(15),
        _ => {}
    }
    let digits = name.strip_prefix("ctl")?;
    let num = digits.parse::<u32>().ok()?;
    (num < 32).then_some(num)
}

const GPR_NAMES: [&str; 32] = [
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
    "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26", "r27",
    "r28", "r29", "r30", "r31",
];

const CTL_NAMES: [&str; 32] = [
    "ctl0", "ctl1", "ctl2", "ctl3", "ctl4", "ctl5", "ctl6", "ctl7", "ctl8", "ctl9", "ctl10",
    "ctl11", "ctl12", "ctl13", "ctl14", "ctl15", "ctl16", "ctl17", "ctl18", "ctl19", "ctl20",
    "ctl21", "ctl22", "ctl23", "ctl24", "ctl25", "ctl26", "ctl27", "ctl28", "ctl29", "ctl30",
    "ctl31",
];

fn gpr_operand(module: &mut AsmModule, index: u32) -> Result<Operand> {
    Ok(Operand::Register(make_gpr(module, index)?))
}

fn make_gpr(module: &mut AsmModule, index: u32) -> Result<Register> {
    let name = GPR_NAMES
        .get(index as usize)
        .copied()
        .ok_or(Error::ValueOutOfRange("nios2 register"))?;
    Ok(Register {
        name: module.intern(name)?,
        class: Some(module.intern("gpr")?),
        index: Some(u16::try_from(index).unwrap_or(0)),
    })
}

fn ctl_operand(module: &mut AsmModule, index: u32) -> Result<Operand> {
    let name = CTL_NAMES
        .get(index as usize)
        .copied()
        .ok_or(Error::ValueOutOfRange("nios2 control register"))?;
    Ok(Operand::Register(Register {
        name: module.intern(name)?,
        class: Some(module.intern("ctl")?),
        index: Some(u16::try_from(index).unwrap_or(0)),
    }))
}

fn memory_operand(module: &mut AsmModule, base: u32, disp: i128) -> Result<Operand> {
    let mut mem = MemoryOperand::new();
    mem.base = Some(make_gpr(module, base)?);
    mem.displacement = Some(Expr::Integer(disp));
    Ok(Operand::Memory(mem))
}

fn memory_base_disp(module: &AsmModule, operand: &Operand) -> Result<(u32, u16)> {
    let Operand::Memory(mem) = operand else {
        return Err(Error::Malformed("nios2 memory operand"));
    };
    if mem.index.is_some() {
        return Err(Error::Malformed("nios2 indexed memory operand"));
    }
    let Some(base) = mem.base else {
        return Err(Error::Malformed("nios2 memory base"));
    };
    let disp = match &mem.displacement {
        Some(expr) => {
            let value = expr_value(expr, "nios2 displacement")?;
            i16::try_from(value)
                .map_err(|_| Error::ValueOutOfRange("nios2 displacement"))?
                .cast_unsigned()
        }
        None => 0,
    };
    Ok((gpr_index(module, &base)?, disp))
}

const fn imm_operand(value: i128) -> Operand {
    Operand::Immediate(Expr::Integer(value))
}

fn operand_value(operand: &Operand, what: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => expr_value(expr, what),
        _ => Err(Error::Unsupported(what)),
    }
}

fn expr_value(expr: &Expr, what: &'static str) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        _ => Err(Error::Unsupported(what)),
    }
}

fn operand_u32(operand: &Operand, what: &'static str) -> Result<u32> {
    u32::try_from(operand_value(operand, what)?).map_err(|_| Error::ValueOutOfRange(what))
}

fn operand_u16(operand: &Operand, what: &'static str) -> Result<u16> {
    u16::try_from(operand_value(operand, what)?).map_err(|_| Error::ValueOutOfRange(what))
}

fn operand_u8(operand: &Operand, what: &'static str) -> Result<u8> {
    u8::try_from(operand_value(operand, what)?).map_err(|_| Error::ValueOutOfRange(what))
}

fn operand_simm16(operand: &Operand) -> Result<u16> {
    let value = operand_value(operand, "nios2 simm16")?;
    Ok(i16::try_from(value)
        .map_err(|_| Error::ValueOutOfRange("nios2 simm16"))?
        .cast_unsigned())
}

fn operand_uimm5(operand: &Operand) -> Result<u32> {
    let value = operand_value(operand, "nios2 imm5")?;
    if (0..=31).contains(&value) {
        Ok(u32::try_from(value).unwrap_or(0))
    } else {
        Err(Error::ValueOutOfRange("nios2 imm5"))
    }
}

fn endian(module: &AsmModule) -> Endianness {
    module
        .target()
        .spec
        .map_or(Endianness::Little, |spec| spec.endian)
}

fn read_u32(module: &AsmModule, raw: [u8; 4]) -> u32 {
    match endian(module) {
        Endianness::Little => u32::from_le_bytes(raw),
        Endianness::Big => u32::from_be_bytes(raw),
    }
}

fn encode_u32(module: &AsmModule, value: u32) -> [u8; 4] {
    match endian(module) {
        Endianness::Little => value.to_le_bytes(),
        Endianness::Big => value.to_be_bytes(),
    }
}

fn encode_u16(module: &AsmModule, value: u16) -> [u8; 2] {
    match endian(module) {
        Endianness::Little => value.to_le_bytes(),
        Endianness::Big => value.to_be_bytes(),
    }
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "unit tests unwrap results after constructing valid inputs"
)]
mod tests {
    use super::{DEFS, Form, INSTRUCTION_FORMS, backend};
    use alloc::{format, vec, vec::Vec};
    use stratum_asm::{
        AsmModule, AsmTarget, Expr, Instruction, IsaFamily, MemoryOperand, Operand, Register,
        TargetBackend,
    };
    use stratum_oir::{Architecture, Endianness, PtrWidth, TargetSpec};

    fn must<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
        result.expect("valid test case should succeed")
    }

    fn le_module() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::nios2())
    }

    fn be_module() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::new(
            Architecture::Nios2,
            Endianness::Big,
            PtrWidth::W32,
        ))
    }

    fn reg(module: &mut AsmModule, idx: u32) -> Operand {
        must(super::gpr_operand(module, idx))
    }

    fn ctl(module: &mut AsmModule, idx: u32) -> Operand {
        must(super::ctl_operand(module, idx))
    }

    fn imm(val: i128) -> Operand {
        Operand::Immediate(Expr::Integer(val))
    }

    fn mem(module: &mut AsmModule, base: u32, disp: i128) -> Operand {
        must(super::memory_operand(module, base, disp))
    }

    fn try_encode(
        module: &mut AsmModule,
        mnemonic: &str,
        operands: Vec<Operand>,
    ) -> stratum_asm::Result<Vec<u8>> {
        let sym = module.intern(mnemonic)?;
        let mut insn = Instruction::new(0, sym);
        insn.operands = operands;
        backend().encode_instruction(module, &insn)
    }

    fn operands_for(module: &mut AsmModule, form: Form, high: bool) -> Vec<Operand> {
        let a = if high { 31 } else { 1 };
        let b = if high { 30 } else { 2 };
        let c = if high { 29 } else { 3 };
        match form {
            Form::RFixed(_, _, _) => vec![],
            Form::RAlu => vec![reg(module, c), reg(module, a), reg(module, b)],
            Form::RShiftImm5 => vec![
                reg(module, c),
                reg(module, a),
                imm(if high { 31 } else { 0 }),
            ],
            Form::RTrap(_) => vec![imm(if high { 31 } else { 0 })],
            Form::RUnaryA(_) => vec![reg(module, a)],
            Form::RNextPc => vec![reg(module, c)],
            Form::RdCtl => vec![reg(module, c), ctl(module, if high { 31 } else { 0 })],
            Form::WrCtl => vec![ctl(module, if high { 31 } else { 0 }), reg(module, a)],
            Form::ISigned => vec![
                reg(module, b),
                reg(module, a),
                imm(if high { 32_767 } else { -32_768 }),
            ],
            Form::IUnsigned => vec![
                reg(module, b),
                reg(module, a),
                imm(if high { 65_535 } else { 0 }),
            ],
            Form::IMem => vec![
                reg(module, b),
                mem(module, a, if high { 32_767 } else { -32_768 }),
            ],
            Form::ICache => vec![mem(module, a, if high { 32_767 } else { -32_768 })],
            Form::IBranch => vec![
                reg(module, a),
                reg(module, b),
                imm(if high { 32_767 } else { -32_768 }),
            ],
            Form::IBr => vec![imm(if high { 32_767 } else { -32_768 })],
            Form::JTarget => vec![imm(if high { 0x0fff_fffc } else { 0 })],
        }
    }

    #[test]
    fn metadata_and_accessors() {
        let be = backend();
        assert_eq!(be.family(), IsaFamily::Nios2);
        assert_eq!(be.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(be.metadata().family, IsaFamily::Nios2);
        assert_ne!(format!("{be:?}"), "");
    }

    #[test]
    fn all_canonical_forms_cache_free_round_trip() {
        let be = backend();
        for mut module in [le_module(), be_module()] {
            for def in DEFS {
                for high in [false, true] {
                    let ops = operands_for(&mut module, def.form, high);
                    let bytes = must(try_encode(&mut module, def.mnemonic, ops));
                    assert_eq!(bytes.len(), 4, "{}", def.mnemonic);

                    let (mut decoded, consumed) =
                        must(must(be.decode_instruction_at(&mut module, &bytes, 0x200)).ok_or(()));
                    assert_eq!(consumed, 4, "{}", def.mnemonic);
                    assert_eq!(must(module.resolve(decoded.mnemonic)), def.mnemonic);

                    assert_eq!(
                        must(be.encode_instruction_at(&module, &decoded, 0x200)),
                        bytes
                    );
                    decoded.encoding = None;
                    assert_eq!(must(be.encode_instruction(&module, &decoded)), bytes);
                }
            }
        }
    }

    #[test]
    fn aliases_zero_arg_trap_and_known_words() {
        let be = backend();
        let mut m = le_module();
        let r2 = reg(&mut m, 2);
        let r3 = reg(&mut m, 3);
        let r4 = reg(&mut m, 4);

        assert_eq!(
            must(try_encode(
                &mut m,
                "add",
                vec![r4.clone(), r2.clone(), r3.clone()]
            )),
            0x10c9_883a_u32.to_le_bytes()
        );
        let r0 = reg(&mut m, 0);
        assert_eq!(
            must(try_encode(&mut m, "addi", vec![r2.clone(), r0, imm(42)])),
            0x0080_0a84_u32.to_le_bytes()
        );
        // Zero-arg trap and break default imm5 = 0
        assert_eq!(
            must(try_encode(&mut m, "trap", vec![])),
            must(try_encode(&mut m, "trap", vec![imm(0)]))
        );
        assert_eq!(
            must(try_encode(&mut m, "break", vec![])),
            must(try_encode(&mut m, "break", vec![imm(0)]))
        );

        // Memory operand with None displacement defaults to 0
        let mut zero_mem = MemoryOperand::new();
        zero_mem.base = Some(must(super::make_gpr(&mut m, 27)));
        let sp_zero = mem(&mut m, 27, 0);
        assert_eq!(
            must(try_encode(
                &mut m,
                "ldw",
                vec![r4.clone(), Operand::Memory(zero_mem)]
            )),
            must(try_encode(&mut m, "ldw", vec![r4.clone(), sp_zero]))
        );

        // All 13 pseudo-instructions encode and round-trip via canonical form
        let alias_cases: &[(&str, Vec<Operand>)] = &[
            ("mov", vec![r2.clone(), r3.clone()]),
            ("movi", vec![r2.clone(), imm(-1)]),
            ("movui", vec![r2.clone(), imm(0xffff)]),
            ("movhi", vec![r2.clone(), imm(0x1234)]),
            ("subi", vec![r2.clone(), r3.clone(), imm(1)]),
            ("cmpgt", vec![r4.clone(), r2.clone(), r3.clone()]),
            ("cmple", vec![r4.clone(), r2.clone(), r3.clone()]),
            ("cmpgtu", vec![r4.clone(), r2.clone(), r3.clone()]),
            ("cmpleu", vec![r4, r2.clone(), r3.clone()]),
            ("ble", vec![r2.clone(), r3.clone(), imm(-8)]),
            ("bgt", vec![r2.clone(), r3.clone(), imm(-8)]),
            ("bleu", vec![r2.clone(), r3.clone(), imm(-8)]),
            ("bgtu", vec![r2, r3, imm(-8)]),
        ];
        for (mnem, ops) in alias_cases {
            let bytes = must(try_encode(&mut m, mnem, ops.clone()));
            let (mut dec, len) = must(must(be.decode_instruction(&mut m, &bytes)).ok_or(()));
            assert_eq!(len, 4);
            dec.encoding = None;
            assert_eq!(must(be.encode_instruction(&m, &dec)), bytes, "{mnem}");
        }
    }

    #[test]
    fn raw_preservation_and_fallback() {
        let be = backend();
        let mut m = le_module();
        assert_eq!(
            must(try_encode(&mut m, "insn32", vec![imm(0xdead_beef)])),
            [0xef, 0xbe, 0xad, 0xde]
        );
        assert_eq!(
            must(try_encode(&mut m, "insn16", vec![imm(0x1234)])),
            [0x34, 0x12]
        );
        assert_eq!(must(try_encode(&mut m, "insn8", vec![imm(0x7f)])), [0x7f]);

        let mut bm = be_module();
        assert_eq!(
            must(try_encode(&mut bm, ".short", vec![imm(0x1234)])),
            [0x12, 0x34]
        );

        // Unrecognized opcode (0x3f) falls back to insn32
        let unknown = 0x0000_003f_u32.to_le_bytes();
        let (mut dec, len) = must(must(be.decode_instruction(&mut m, &unknown)).ok_or(()));
        assert_eq!(len, 4);
        assert_eq!(must(m.resolve(dec.mnemonic)), "insn32");
        dec.encoding = None;
        assert_eq!(must(be.encode_instruction(&m, &dec)), unknown);

        // Truncated bytes fall back to insn8; empty returns None
        let (mut dec_b, len_b) = must(must(be.decode_instruction(&mut m, &[0x42])).ok_or(()));
        assert_eq!(len_b, 1);
        assert_eq!(must(m.resolve(dec_b.mnemonic)), "insn8");
        dec_b.encoding = None;
        assert_eq!(must(be.encode_instruction(&m, &dec_b)), [0x42]);
        assert!(must(be.decode_instruction(&mut m, &[])).is_none());
    }

    #[test]
    fn wrong_family_and_error_paths() {
        let be = backend();
        let mut wrong = AsmModule::new(AsmTarget::new(IsaFamily::X86));
        let nop = must(wrong.intern("nop"));
        assert!(
            be.encode_instruction(&wrong, &Instruction::new(0, nop))
                .is_err()
        );
        assert!(be.decode_instruction(&mut wrong, &[0, 0, 0, 0]).is_err());

        let mut m = le_module();
        let r0 = reg(&mut m, 0);
        let r1 = reg(&mut m, 1);

        assert!(try_encode(&mut m, "unknown", vec![]).is_err());
        assert!(try_encode(&mut m, "insn32", vec![]).is_err());
        assert!(try_encode(&mut m, "insn32", vec![imm(-1)]).is_err());
        assert!(try_encode(&mut m, "insn16", vec![]).is_err());
        assert!(try_encode(&mut m, "insn16", vec![imm(0x1_0000)]).is_err());
        assert!(try_encode(&mut m, "insn8", vec![]).is_err());
        assert!(try_encode(&mut m, "insn8", vec![imm(256)]).is_err());

        // Alias count & range errors
        assert!(try_encode(&mut m, "mov", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "movi", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "movui", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "subi", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "subi", vec![r0.clone(), r1.clone(), imm(-32_768)]).is_err());
        assert!(try_encode(&mut m, "cmpgt", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "ble", vec![r0.clone()]).is_err());

        // Canonical count & range errors
        assert!(try_encode(&mut m, "nop", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "add", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "slli", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "slli", vec![r0.clone(), r1.clone(), imm(32)]).is_err());
        assert!(try_encode(&mut m, "trap", vec![imm(0), imm(1)]).is_err());
        assert!(try_encode(&mut m, "jmp", vec![]).is_err());
        assert!(try_encode(&mut m, "nextpc", vec![]).is_err());
        assert!(try_encode(&mut m, "rdctl", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "wrctl", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "addi", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "addi", vec![r0.clone(), r1, imm(40_000)]).is_err());
        assert!(try_encode(&mut m, "andi", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "ldw", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "initd", vec![]).is_err());
        assert!(try_encode(&mut m, "beq", vec![r0]).is_err());
        assert!(try_encode(&mut m, "br", vec![]).is_err());
        assert!(try_encode(&mut m, "call", vec![]).is_err());
        assert!(try_encode(&mut m, "call", vec![imm(-4)]).is_err());
        assert!(try_encode(&mut m, "call", vec![imm(2)]).is_err());
        assert!(try_encode(&mut m, "call", vec![imm(0x1000_0000)]).is_err());
    }

    #[test]
    fn register_and_memory_validation() {
        let mut m = le_module();
        let r0 = reg(&mut m, 0);

        // Named GPR and CTL registers + validation errors
        for (name, idx) in [
            ("zero", 0),
            ("at", 1),
            ("et", 24),
            ("bt", 25),
            ("gp", 26),
            ("sp", 27),
            ("fp", 28),
            ("ea", 29),
            ("ba", 30),
            ("sstatus", 30),
            ("ra", 31),
            ("r5", 5),
        ] {
            let named = Register {
                name: must(m.intern(name)),
                class: None,
                index: None,
            };
            assert_eq!(must(super::gpr_index(&m, &named)), idx);
        }
        for (name, idx) in [
            ("status", 0),
            ("estatus", 1),
            ("bstatus", 2),
            ("ienable", 3),
            ("ipending", 4),
            ("cpuid", 5),
            ("exception", 7),
            ("pteaddr", 8),
            ("tlbacc", 9),
            ("tlbmisc", 10),
            ("eccinj", 11),
            ("badaddr", 12),
            ("config", 13),
            ("mpubase", 14),
            ("mpuacc", 15),
            ("ctl6", 6),
        ] {
            let named = Operand::Register(Register {
                name: must(m.intern(name)),
                class: None,
                index: None,
            });
            assert_eq!(must(super::ctl_num(&m, &named)), idx);
        }

        assert!(super::make_gpr(&mut m, 32).is_err());
        assert!(super::ctl_operand(&mut m, 32).is_err());
        let bad_gpr = Register {
            name: must(m.intern("r0")),
            class: None,
            index: Some(32),
        };
        assert!(super::gpr_index(&m, &bad_gpr).is_err());
        let mismatch_gpr = Register {
            name: must(m.intern("r1")),
            class: None,
            index: Some(2),
        };
        assert!(super::gpr_index(&m, &mismatch_gpr).is_err());
        let bad_gpr_name = Register {
            name: must(m.intern("bogus")),
            class: None,
            index: None,
        };
        assert!(super::gpr_index(&m, &bad_gpr_name).is_err());
        assert!(super::gpr_num(&m, &imm(0)).is_err());

        let bad_ctl = Operand::Register(Register {
            name: must(m.intern("ctl0")),
            class: None,
            index: Some(32),
        });
        assert!(super::ctl_num(&m, &bad_ctl).is_err());
        let mismatch_ctl = Operand::Register(Register {
            name: must(m.intern("ctl1")),
            class: None,
            index: Some(2),
        });
        assert!(super::ctl_num(&m, &mismatch_ctl).is_err());
        let bad_ctl_name = Operand::Register(Register {
            name: must(m.intern("bogus")),
            class: None,
            index: None,
        });
        assert!(super::ctl_num(&m, &bad_ctl_name).is_err());
        assert!(super::ctl_num(&m, &imm(0)).is_err());

        // Memory and expression errors
        assert!(super::memory_base_disp(&m, &imm(0)).is_err());
        let mut indexed = MemoryOperand::new();
        indexed.index = Some(must(super::make_gpr(&mut m, 1)));
        assert!(super::memory_base_disp(&m, &Operand::Memory(indexed)).is_err());
        assert!(super::memory_base_disp(&m, &Operand::Memory(MemoryOperand::new())).is_err());
        let bad_disp = mem(&mut m, 1, 40_000);
        assert!(super::memory_base_disp(&m, &bad_disp).is_err());

        let sym = must(m.intern("sym"));
        assert!(super::operand_value(&r0, "test").is_err());
        assert!(super::expr_value(&Expr::Symbol(sym), "test").is_err());
    }

    #[test]
    fn indexed_registers_with_custom_names() {
        let mut m = le_module();
        let indexed_gpr = Register {
            name: must(m.intern("temp_gpr")),
            class: None,
            index: Some(3),
        };
        assert_eq!(must(super::gpr_index(&m, &indexed_gpr)), 3);
        let indexed_ctl = Operand::Register(Register {
            name: must(m.intern("temp_ctl")),
            class: None,
            index: Some(3),
        });
        assert_eq!(must(super::ctl_num(&m, &indexed_ctl)), 3);
    }

    #[test]
    fn non_canonical_fixed_bits_fall_back_to_raw() {
        let be = backend();
        let mut m = le_module();
        let non_canonical_words = [
            // RFixed (ret, opx=0x05, expected a=31, b=0, c=0, imm5=0): bad b, bad c.
            super::encode_r(31, 1, 0, 0x05, 0),
            super::encode_r(31, 0, 1, 0x05, 0),
            // RTrap (trap, opx=0x2d, expected a=0, b=0, c=29): bad a, bad b.
            super::encode_r(1, 0, 29, 0x2d, 0),
            super::encode_r(0, 1, 29, 0x2d, 0),
            // RUnaryA (jmp, opx=0x0d, expected b=0, c=0, imm5=0): bad b, bad c.
            super::encode_r(1, 1, 0, 0x0d, 0),
            super::encode_r(1, 0, 1, 0x0d, 0),
            // RNextPc (nextpc, opx=0x1c, expected a=0, b=0, imm5=0): bad a, bad b.
            super::encode_r(1, 0, 2, 0x1c, 0),
            super::encode_r(0, 1, 2, 0x1c, 0),
            // RdCtl (rdctl, opx=0x26, expected a=0, b=0): bad a, bad b.
            super::encode_r(1, 0, 2, 0x26, 0),
            super::encode_r(0, 1, 2, 0x26, 0),
            // WrCtl (wrctl, opx=0x2e, expected b=0, c=0): bad b, bad c, and unknown R-type opx.
            super::encode_r(1, 1, 0, 0x2e, 0),
            super::encode_r(1, 0, 1, 0x2e, 0),
            super::encode_r(0, 0, 0, 0x3f, 0),
            // IBr (br, op=0x06, expected a=0, b=0): bad a, bad b.
            super::encode_i(1, 0, 0, 0x06),
            super::encode_i(0, 1, 0, 0x06),
        ];
        for word in non_canonical_words {
            let bytes = word.to_le_bytes();
            let (dec, len) = must(must(be.decode_instruction(&mut m, &bytes)).ok_or(()));
            assert_eq!(len, 4);
            assert_eq!(must(m.resolve(dec.mnemonic)), "insn32", "word {word:#010x}");
        }
    }
}
