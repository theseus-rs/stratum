#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::{vec, vec::Vec};
use core::convert::TryInto;

use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    MemoryOperand, Operand, Register, Result, StaticInstructionDef, TableProvenance, TargetBackend,
};
use stratum_oir::Endianness;

const BPF_LD: u8 = 0x00;
const BPF_LDX: u8 = 0x01;
const BPF_ST: u8 = 0x02;
const BPF_STX: u8 = 0x03;
const BPF_ALU: u8 = 0x04;
const BPF_JMP: u8 = 0x05;
const BPF_JMP32: u8 = 0x06;
const BPF_ALU64: u8 = 0x07;

const BPF_W: u8 = 0x00;
const BPF_H: u8 = 0x08;
const BPF_B: u8 = 0x10;
const BPF_DW: u8 = 0x18;

const BPF_IMM: u8 = 0x00;
const BPF_ABS: u8 = 0x20;
const BPF_IND: u8 = 0x40;
const BPF_MEM: u8 = 0x60;
const BPF_MEMSX: u8 = 0x80;
const BPF_ATOMIC: u8 = 0xc0;

const BPF_K: u8 = 0x00;
const BPF_X: u8 = 0x08;

const BPF_ADD: u8 = 0x00;
const BPF_SUB: u8 = 0x10;
const BPF_MUL: u8 = 0x20;
const BPF_DIV: u8 = 0x30;
const BPF_OR: u8 = 0x40;
const BPF_AND: u8 = 0x50;
const BPF_LSH: u8 = 0x60;
const BPF_RSH: u8 = 0x70;
const BPF_NEG: u8 = 0x80;
const BPF_MOD: u8 = 0x90;
const BPF_XOR: u8 = 0xa0;
const BPF_MOV: u8 = 0xb0;
const BPF_ARSH: u8 = 0xc0;
const BPF_END: u8 = 0xd0;

const BPF_JA: u8 = 0x00;
const BPF_JEQ: u8 = 0x10;
const BPF_JGT: u8 = 0x20;
const BPF_JGE: u8 = 0x30;
const BPF_JSET: u8 = 0x40;
const BPF_JNE: u8 = 0x50;
const BPF_JSGT: u8 = 0x60;
const BPF_JSGE: u8 = 0x70;
const BPF_CALL: u8 = 0x80;
const BPF_EXIT: u8 = 0x90;
const BPF_JLT: u8 = 0xa0;
const BPF_JLE: u8 = 0xb0;
const BPF_JSLT: u8 = 0xc0;
const BPF_JSLE: u8 = 0xd0;

const BPF_FETCH: u32 = 0x01;
const BPF_XCHG: u32 = 0xe0 | BPF_FETCH;
const BPF_CMPXCHG: u32 = 0xf0 | BPF_FETCH;

const INSN_LEN: usize = 8;
const LDDW_LEN: usize = 16;
const MAX_REGISTER: u8 = 10;
const MAX_LDDW_SUBTYPE: u8 = 6;
const LDDW_FORMS: usize = 7;
const MAX_CALL_SUBTYPE: u8 = 2;
const CALL_FORMS: usize = 3;
const RAW_FORMS: usize = 2;

const ALU_FORMS: usize = ALU_BINARY_DEFS.len() * 4
    + SIGNED_ALU_DEFS.len() * 4
    + 2
    + MOVSX_DEFS.len()
    + END_DEFS.len()
    + BSWAP_DEFS.len();
const MEMORY_FORMS: usize =
    LDDW_FORMS + PACKET_LOAD_DEFS.len() * 2 + MEMORY_SIZES.len() * 3 + SIGNED_LOAD_SIZES.len();
const JUMP_FORMS: usize = 2 + JUMP_DEFS.len() * 4 + CALL_FORMS + 1;

/// Total number of instruction forms exposed by the BPF/eBPF backend.
pub const INSTRUCTION_FORMS: usize =
    RAW_FORMS + ALU_FORMS + MEMORY_FORMS + ATOMIC_DEFS.len() * 2 + JUMP_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "IETF RFC 9669 and the IANA BPF Instructions registry",
        license: "Public specification terms; neutral facts only; source copyright and terms remain with the publisher",
        baseline: "RFC 9669 (October 2024) and IANA registry updated 2024-11-22; eBPF bpfel/bpfeb",
    },
    TableProvenance {
        source: "Stratum first-party BPF backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Validation evidence is maintained separately in docs/provenance/backends/families.json",
    },
];

const OPERANDS: &[&str] = &[
    "register",
    "immediate",
    "expression",
    "memory",
    "target_specific",
    "opaque",
];

const FEATURES: &[&str] = &[
    "base",
    "alu32",
    "alu64",
    "endian",
    "sign-extension",
    "load-store",
    "packet",
    "atomics",
    "jumps",
    "raw",
];

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[StaticInstructionDef {
    opcode: 0x95,
    mnemonic: "exit",
    operands: &[],
    little: &[0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
    big: Some(&[0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
}];

/// Family metadata (aliases, modes, features, and provenance) for BPF/eBPF.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Bpf,
    aliases: &["bpf", "ebpf", "bpfel", "bpfeb"],
    modes: &["ebpf"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Zero-sized BPF/eBPF assembly backend implementing `stratum_asm::TargetBackend`.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the `IsaFamily` handled by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Bpf
    }

    /// Returns the number of modeled instruction forms in this backend.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns the static `FamilyMetadata` for this backend.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        METADATA
    }
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        if let Some(encoding) = &instruction.encoding {
            return Ok(encoding.bytes.clone());
        }
        let mnemonic = module.resolve(instruction.mnemonic)?;
        encode_instruction(module, mnemonic, &instruction.operands)
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        decode_instruction(module, bytes)
    }
}

/// Constructs a new BPF/eBPF [`Backend`] instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Width {
    Bits32,
    Bits64,
}

impl Width {
    const fn alu_class(self) -> u8 {
        match self {
            Self::Bits32 => BPF_ALU,
            Self::Bits64 => BPF_ALU64,
        }
    }

    const fn reg_class(self) -> &'static str {
        match self {
            Self::Bits32 => "gpr32",
            Self::Bits64 => "gpr64",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Size {
    Word,
    Half,
    Byte,
    Double,
}

impl Size {
    const fn code(self) -> u8 {
        match self {
            Self::Word => BPF_W,
            Self::Half => BPF_H,
            Self::Byte => BPF_B,
            Self::Double => BPF_DW,
        }
    }

    const fn ldx_mnemonic(self) -> &'static str {
        match self {
            Self::Word => "ldxw",
            Self::Half => "ldxh",
            Self::Byte => "ldxb",
            Self::Double => "ldxdw",
        }
    }

    const fn signed_ldx_mnemonic(self) -> &'static str {
        match self {
            Self::Word => "ldxsw",
            Self::Half => "ldxsh",
            Self::Byte => "ldxsb",
            Self::Double => "ldxsdw",
        }
    }

    const fn st_mnemonic(self) -> &'static str {
        match self {
            Self::Word => "stw",
            Self::Half => "sth",
            Self::Byte => "stb",
            Self::Double => "stdw",
        }
    }

    const fn stx_mnemonic(self) -> &'static str {
        match self {
            Self::Word => "stxw",
            Self::Half => "stxh",
            Self::Byte => "stxb",
            Self::Double => "stxdw",
        }
    }

    const fn ldabs_mnemonic(self) -> &'static str {
        match self {
            Self::Word => "ldabsw",
            Self::Half => "ldabsh",
            Self::Byte => "ldabsb",
            Self::Double => "ldabsdw",
        }
    }

    const fn ldind_mnemonic(self) -> &'static str {
        match self {
            Self::Word => "ldindw",
            Self::Half => "ldindh",
            Self::Byte => "ldindb",
            Self::Double => "ldinddw",
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct AluDef {
    mnemonic32: &'static str,
    mnemonic64: &'static str,
    op: u8,
}

#[derive(Debug, Clone, Copy)]
struct SignedAluDef {
    mnemonic32: &'static str,
    mnemonic64: &'static str,
    op: u8,
}

#[derive(Debug, Clone, Copy)]
struct MovsxDef {
    mnemonic: &'static str,
    width: Width,
    bits: i16,
}

#[derive(Debug, Clone, Copy)]
struct EndDef {
    mnemonic: &'static str,
    to_be: bool,
    bits: u32,
}

#[derive(Debug, Clone, Copy)]
struct BswapDef {
    mnemonic: &'static str,
    bits: u32,
}

#[derive(Debug, Clone, Copy)]
struct AtomicDef {
    mnemonic_w: &'static str,
    mnemonic_dw: &'static str,
    imm: u32,
}

#[derive(Debug, Clone, Copy)]
struct JumpDef {
    mnemonic: &'static str,
    mnemonic32: &'static str,
    op: u8,
}

#[derive(Debug, Clone, Copy)]
enum AluMnemonic {
    Binary { width: Width, op: u8, selector: i16 },
    Neg { width: Width },
    Movsx { width: Width, bits: i16 },
    End { to_be: bool, bits: u32 },
    Bswap { bits: u32 },
}

#[derive(Debug, Clone, Copy)]
struct BpfInsn {
    code: u8,
    dst: u8,
    src: u8,
    off: i16,
    imm_bits: u32,
    raw: [u8; INSN_LEN],
}

impl BpfInsn {
    fn imm(self) -> i32 {
        i32::from_ne_bytes(self.imm_bits.to_ne_bytes())
    }
}

#[derive(Debug, Clone, Copy)]
enum MajorClass {
    Ld,
    Ldx,
    St,
    Stx,
    Alu,
    Jmp,
    Jmp32,
    Alu64,
}

const MAJOR_CLASSES: [MajorClass; 8] = [
    MajorClass::Ld,
    MajorClass::Ldx,
    MajorClass::St,
    MajorClass::Stx,
    MajorClass::Alu,
    MajorClass::Jmp,
    MajorClass::Jmp32,
    MajorClass::Alu64,
];

const MEMORY_SIZES: &[Size] = &[Size::Word, Size::Half, Size::Byte, Size::Double];
const SIGNED_LOAD_SIZES: &[Size] = &[Size::Word, Size::Half, Size::Byte, Size::Double];
const PACKET_LOAD_DEFS: &[Size] = &[Size::Word, Size::Half, Size::Byte];
const ALU_BINARY_DEFS: &[AluDef] = &[
    AluDef {
        mnemonic32: "add32",
        mnemonic64: "add64",
        op: BPF_ADD,
    },
    AluDef {
        mnemonic32: "sub32",
        mnemonic64: "sub64",
        op: BPF_SUB,
    },
    AluDef {
        mnemonic32: "mul32",
        mnemonic64: "mul64",
        op: BPF_MUL,
    },
    AluDef {
        mnemonic32: "div32",
        mnemonic64: "div64",
        op: BPF_DIV,
    },
    AluDef {
        mnemonic32: "or32",
        mnemonic64: "or64",
        op: BPF_OR,
    },
    AluDef {
        mnemonic32: "and32",
        mnemonic64: "and64",
        op: BPF_AND,
    },
    AluDef {
        mnemonic32: "lsh32",
        mnemonic64: "lsh64",
        op: BPF_LSH,
    },
    AluDef {
        mnemonic32: "rsh32",
        mnemonic64: "rsh64",
        op: BPF_RSH,
    },
    AluDef {
        mnemonic32: "mod32",
        mnemonic64: "mod64",
        op: BPF_MOD,
    },
    AluDef {
        mnemonic32: "xor32",
        mnemonic64: "xor64",
        op: BPF_XOR,
    },
    AluDef {
        mnemonic32: "mov32",
        mnemonic64: "mov64",
        op: BPF_MOV,
    },
    AluDef {
        mnemonic32: "arsh32",
        mnemonic64: "arsh64",
        op: BPF_ARSH,
    },
];

const SIGNED_ALU_DEFS: &[SignedAluDef] = &[
    SignedAluDef {
        mnemonic32: "sdiv32",
        mnemonic64: "sdiv64",
        op: BPF_DIV,
    },
    SignedAluDef {
        mnemonic32: "smod32",
        mnemonic64: "smod64",
        op: BPF_MOD,
    },
];

const MOVSX_DEFS: &[MovsxDef] = &[
    MovsxDef {
        mnemonic: "movsx8_32",
        width: Width::Bits32,
        bits: 8,
    },
    MovsxDef {
        mnemonic: "movsx16_32",
        width: Width::Bits32,
        bits: 16,
    },
    MovsxDef {
        mnemonic: "movsx8_64",
        width: Width::Bits64,
        bits: 8,
    },
    MovsxDef {
        mnemonic: "movsx16_64",
        width: Width::Bits64,
        bits: 16,
    },
    MovsxDef {
        mnemonic: "movsx32_64",
        width: Width::Bits64,
        bits: 32,
    },
];

const END_DEFS: &[EndDef] = &[
    EndDef {
        mnemonic: "le16",
        to_be: false,
        bits: 16,
    },
    EndDef {
        mnemonic: "le32",
        to_be: false,
        bits: 32,
    },
    EndDef {
        mnemonic: "le64",
        to_be: false,
        bits: 64,
    },
    EndDef {
        mnemonic: "be16",
        to_be: true,
        bits: 16,
    },
    EndDef {
        mnemonic: "be32",
        to_be: true,
        bits: 32,
    },
    EndDef {
        mnemonic: "be64",
        to_be: true,
        bits: 64,
    },
];

const BSWAP_DEFS: &[BswapDef] = &[
    BswapDef {
        mnemonic: "bswap16",
        bits: 16,
    },
    BswapDef {
        mnemonic: "bswap32",
        bits: 32,
    },
    BswapDef {
        mnemonic: "bswap64",
        bits: 64,
    },
];

const ATOMIC_DEFS: &[AtomicDef] = &[
    AtomicDef {
        mnemonic_w: "atomic_addw",
        mnemonic_dw: "atomic_adddw",
        imm: BPF_ADD as u32,
    },
    AtomicDef {
        mnemonic_w: "atomic_fetch_addw",
        mnemonic_dw: "atomic_fetch_adddw",
        imm: (BPF_ADD as u32) | BPF_FETCH,
    },
    AtomicDef {
        mnemonic_w: "atomic_orw",
        mnemonic_dw: "atomic_ordw",
        imm: BPF_OR as u32,
    },
    AtomicDef {
        mnemonic_w: "atomic_fetch_orw",
        mnemonic_dw: "atomic_fetch_ordw",
        imm: (BPF_OR as u32) | BPF_FETCH,
    },
    AtomicDef {
        mnemonic_w: "atomic_andw",
        mnemonic_dw: "atomic_anddw",
        imm: BPF_AND as u32,
    },
    AtomicDef {
        mnemonic_w: "atomic_fetch_andw",
        mnemonic_dw: "atomic_fetch_anddw",
        imm: (BPF_AND as u32) | BPF_FETCH,
    },
    AtomicDef {
        mnemonic_w: "atomic_xorw",
        mnemonic_dw: "atomic_xordw",
        imm: BPF_XOR as u32,
    },
    AtomicDef {
        mnemonic_w: "atomic_fetch_xorw",
        mnemonic_dw: "atomic_fetch_xordw",
        imm: (BPF_XOR as u32) | BPF_FETCH,
    },
    AtomicDef {
        mnemonic_w: "atomic_xchgw",
        mnemonic_dw: "atomic_xchgdw",
        imm: BPF_XCHG,
    },
    AtomicDef {
        mnemonic_w: "atomic_cmpxchgw",
        mnemonic_dw: "atomic_cmpxchgdw",
        imm: BPF_CMPXCHG,
    },
];

const JUMP_DEFS: &[JumpDef] = &[
    JumpDef {
        mnemonic: "jeq",
        mnemonic32: "jeq32",
        op: BPF_JEQ,
    },
    JumpDef {
        mnemonic: "jgt",
        mnemonic32: "jgt32",
        op: BPF_JGT,
    },
    JumpDef {
        mnemonic: "jge",
        mnemonic32: "jge32",
        op: BPF_JGE,
    },
    JumpDef {
        mnemonic: "jset",
        mnemonic32: "jset32",
        op: BPF_JSET,
    },
    JumpDef {
        mnemonic: "jne",
        mnemonic32: "jne32",
        op: BPF_JNE,
    },
    JumpDef {
        mnemonic: "jsgt",
        mnemonic32: "jsgt32",
        op: BPF_JSGT,
    },
    JumpDef {
        mnemonic: "jsge",
        mnemonic32: "jsge32",
        op: BPF_JSGE,
    },
    JumpDef {
        mnemonic: "jlt",
        mnemonic32: "jlt32",
        op: BPF_JLT,
    },
    JumpDef {
        mnemonic: "jle",
        mnemonic32: "jle32",
        op: BPF_JLE,
    },
    JumpDef {
        mnemonic: "jslt",
        mnemonic32: "jslt32",
        op: BPF_JSLT,
    },
    JumpDef {
        mnemonic: "jsle",
        mnemonic32: "jsle32",
        op: BPF_JSLE,
    },
];

fn encode_instruction(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<Vec<u8>> {
    if matches!(mnemonic, "insn" | ".insn" | ".quad") {
        return encode_raw64(module, operands);
    }
    if matches!(mnemonic, "insn128" | ".insn128") {
        return encode_raw128(module, operands);
    }
    if mnemonic == "lddw" {
        return encode_lddw(module, operands);
    }
    if let Some(kind) = alu_mnemonic(mnemonic) {
        return encode_alu(module, kind, operands);
    }
    if let Some((size, signed)) = ldx_mnemonic(mnemonic) {
        return encode_ldx(module, size, signed, operands);
    }
    if let Some(size) = st_mnemonic(mnemonic) {
        return encode_st(module, size, operands);
    }
    if let Some(size) = stx_mnemonic(mnemonic) {
        return encode_stx(module, size, operands);
    }
    if let Some((size, mode)) = packet_load_mnemonic(mnemonic) {
        return encode_packet_load(module, size, mode, operands);
    }
    if let Some((size, imm)) = atomic_mnemonic(mnemonic) {
        return encode_atomic(module, size, imm, operands);
    }
    if let Some((class, op)) = jump_mnemonic(mnemonic) {
        return encode_cond_jump(module, class, op, operands);
    }
    match mnemonic {
        "ja" => encode_ja(module, operands),
        "gotol" => encode_gotol(module, operands),
        "call" => encode_call(module, operands),
        "exit" => encode_exit(module, operands),
        _ => Err(Error::Unsupported("bpf instruction encoding")),
    }
}

fn decode_instruction(
    module: &mut AsmModule,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let Some(insn) = read_insn(module, bytes) else {
        return Ok(None);
    };

    if is_lddw(insn.code) {
        let Some(second) = read_second_insn(module, bytes) else {
            return Ok(None);
        };
        let instruction = if valid_register(insn.dst)
            && insn.src <= MAX_LDDW_SUBTYPE
            && insn.off == 0
            && second.code == 0
            && second.dst == 0
            && second.src == 0
            && second.off == 0
        {
            decode_lddw(module, insn, second)?
        } else {
            decoded_raw128(module, insn, second)?
        };
        return Ok(Some((instruction, LDDW_LEN)));
    }

    let major_class = MAJOR_CLASSES
        .get(usize::from(insn.code & 0x07))
        .copied()
        .ok_or(Error::Malformed("bpf instruction class"))?;
    let instruction = match major_class {
        MajorClass::Alu | MajorClass::Alu64 => decode_alu(module, insn)?,
        MajorClass::Ld => decode_ld(module, insn)?,
        MajorClass::Ldx => decode_ldx(module, insn)?,
        MajorClass::St => decode_st(module, insn)?,
        MajorClass::Stx => decode_stx(module, insn)?,
        MajorClass::Jmp | MajorClass::Jmp32 => decode_jmp(module, insn)?,
    };
    Ok(Some((instruction, INSN_LEN)))
}

fn encode_slot(module: &AsmModule, code: u8, dst: u8, src: u8, off: i16, imm: u32) -> Vec<u8> {
    let endian = target_endian(module);
    let mut out = Vec::with_capacity(INSN_LEN);
    out.push(code);
    out.push(regs_byte(endian, dst, src));
    match endian {
        Endianness::Big => {
            out.extend_from_slice(&off.to_be_bytes());
            out.extend_from_slice(&imm.to_be_bytes());
        }
        Endianness::Little => {
            out.extend_from_slice(&off.to_le_bytes());
            out.extend_from_slice(&imm.to_le_bytes());
        }
    }
    out
}

fn read_insn(module: &AsmModule, bytes: &[u8]) -> Option<BpfInsn> {
    let raw = bytes.get(..INSN_LEN)?;
    let raw = raw.try_into().ok()?;
    Some(decode_slot(target_endian(module), raw))
}

fn read_second_insn(module: &AsmModule, bytes: &[u8]) -> Option<BpfInsn> {
    let raw = bytes.get(INSN_LEN..LDDW_LEN)?;
    let raw = raw.try_into().ok()?;
    Some(decode_slot(target_endian(module), raw))
}

fn decode_slot(endian: Endianness, raw: [u8; INSN_LEN]) -> BpfInsn {
    let [code, regs, off0, off1, imm0, imm1, imm2, imm3] = raw;
    let (dst, src) = decode_regs_byte(endian, regs);
    let off = match endian {
        Endianness::Big => i16::from_be_bytes([off0, off1]),
        Endianness::Little => i16::from_le_bytes([off0, off1]),
    };
    let imm_bits = match endian {
        Endianness::Big => u32::from_be_bytes([imm0, imm1, imm2, imm3]),
        Endianness::Little => u32::from_le_bytes([imm0, imm1, imm2, imm3]),
    };
    BpfInsn {
        code,
        dst,
        src,
        off,
        imm_bits,
        raw,
    }
}

fn regs_byte(endian: Endianness, dst: u8, src: u8) -> u8 {
    match endian {
        Endianness::Big => (dst << 4) | src,
        Endianness::Little => (src << 4) | dst,
    }
}

fn decode_regs_byte(endian: Endianness, regs: u8) -> (u8, u8) {
    match endian {
        Endianness::Big => (regs >> 4, regs & 0x0f),
        Endianness::Little => (regs & 0x0f, regs >> 4),
    }
}

fn target_endian(module: &AsmModule) -> Endianness {
    module
        .target()
        .spec
        .map_or(Endianness::Little, |spec| spec.endian)
}

fn is_lddw(code: u8) -> bool {
    code == (BPF_LD | BPF_DW | BPF_IMM)
}

fn encode_lddw(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    let (dst, imm, src) = match operands {
        [dst, imm] => (
            register_operand(module, dst, "bpf lddw destination")?,
            immediate_u64_bits(module, imm, "bpf lddw immediate")?,
            0,
        ),
        [dst, imm, src] => (
            register_operand(module, dst, "bpf lddw destination")?,
            immediate_u64_bits(module, imm, "bpf lddw immediate")?,
            instruction_subtype(module, src, 6, "bpf lddw source")?,
        ),
        _ => return Err(Error::Malformed("bpf lddw operands")),
    };
    let low = low_u32(imm)?;
    let high = high_u32(imm)?;
    let mut out = encode_slot(module, BPF_LD | BPF_DW | BPF_IMM, dst, src, 0, low);
    out.extend(encode_slot(module, 0, 0, 0, 0, high));
    Ok(out)
}

fn decode_lddw(module: &mut AsmModule, first: BpfInsn, second: BpfInsn) -> Result<Instruction> {
    let value = (u64::from(second.imm_bits) << 32) | u64::from(first.imm_bits);
    let mut operands = vec![
        decoded_register(module, first.dst, Width::Bits64)?,
        Operand::Immediate(Expr::Integer(i128::from(value))),
    ];
    if first.src != 0 {
        operands.push(Operand::Immediate(Expr::Integer(i128::from(first.src))));
    }
    if first.off != 0 {
        operands.push(Operand::Immediate(Expr::Integer(i128::from(first.off))));
    }
    let mut raw = Vec::with_capacity(LDDW_LEN);
    raw.extend_from_slice(&first.raw);
    raw.extend_from_slice(&second.raw);
    decoded(
        module,
        opcode_id(first.code, first.src.into()),
        "lddw",
        operands,
        &raw,
    )
}

fn encode_alu(module: &AsmModule, kind: AluMnemonic, operands: &[Operand]) -> Result<Vec<u8>> {
    match kind {
        AluMnemonic::Binary {
            width,
            op,
            selector,
        } => encode_alu_binary(module, width, op, selector, operands),
        AluMnemonic::Neg { width } => {
            let [dst] = operands else {
                return Err(Error::Malformed("bpf neg operands"));
            };
            let dst = register_operand(module, dst, "bpf neg destination")?;
            Ok(encode_slot(
                module,
                width.alu_class() | BPF_NEG | BPF_K,
                dst,
                0,
                0,
                0,
            ))
        }
        AluMnemonic::Movsx { width, bits } => {
            let [dst, src] = operands else {
                return Err(Error::Malformed("bpf movsx operands"));
            };
            let dst = register_operand(module, dst, "bpf movsx destination")?;
            let src = register_operand(module, src, "bpf movsx source")?;
            Ok(encode_slot(
                module,
                width.alu_class() | BPF_MOV | BPF_X,
                dst,
                src,
                bits,
                0,
            ))
        }
        AluMnemonic::End { to_be, bits } => {
            let [dst] = operands else {
                return Err(Error::Malformed("bpf endian operands"));
            };
            let dst = register_operand(module, dst, "bpf endian destination")?;
            let source = if to_be { BPF_X } else { BPF_K };
            Ok(encode_slot(
                module,
                BPF_ALU | BPF_END | source,
                dst,
                0,
                0,
                bits,
            ))
        }
        AluMnemonic::Bswap { bits } => {
            let [dst] = operands else {
                return Err(Error::Malformed("bpf bswap operands"));
            };
            let dst = register_operand(module, dst, "bpf bswap destination")?;
            Ok(encode_slot(
                module,
                BPF_ALU64 | BPF_END | BPF_K,
                dst,
                0,
                0,
                bits,
            ))
        }
    }
}

fn encode_alu_binary(
    module: &AsmModule,
    width: Width,
    op: u8,
    selector: i16,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    let [dst, src] = operands else {
        return Err(Error::Malformed("bpf alu operands"));
    };
    let dst = register_operand(module, dst, "bpf alu destination")?;
    match source_operand(module, src, "bpf alu source")? {
        Source::Register(src) => Ok(encode_slot(
            module,
            width.alu_class() | op | BPF_X,
            dst,
            src,
            selector,
            0,
        )),
        Source::Immediate(imm) => Ok(encode_slot(
            module,
            width.alu_class() | op | BPF_K,
            dst,
            0,
            selector,
            imm,
        )),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "the ALU selector grammar is clearer as one ordered decoder"
)]
fn decode_alu(module: &mut AsmModule, insn: BpfInsn) -> Result<Instruction> {
    let class = insn.code & 0x07;
    let width = match class {
        BPF_ALU => Width::Bits32,
        BPF_ALU64 => Width::Bits64,
        _ => return decoded_raw64(module, insn),
    };
    if !valid_register(insn.dst) {
        return decoded_raw64(module, insn);
    }
    let op = insn.code & 0xf0;
    let source_is_register = insn.code & BPF_X != 0;

    if class == BPF_ALU && op == BPF_END {
        if insn.src != 0 || insn.off != 0 {
            return decoded_raw64(module, insn);
        }
        let Some(mnemonic) = endian_mnemonic(source_is_register, insn.imm_bits) else {
            return decoded_raw64(module, insn);
        };
        let operands = vec![decoded_register(module, insn.dst, Width::Bits64)?];
        return decoded(
            module,
            opcode_id(insn.code, insn.imm_bits),
            mnemonic,
            operands,
            &insn.raw,
        );
    }

    if class == BPF_ALU64 && op == BPF_END {
        if source_is_register || insn.src != 0 || insn.off != 0 {
            return decoded_raw64(module, insn);
        }
        let Some(mnemonic) = bswap_mnemonic(insn.imm_bits) else {
            return decoded_raw64(module, insn);
        };
        let operands = vec![decoded_register(module, insn.dst, Width::Bits64)?];
        return decoded(
            module,
            opcode_id(insn.code, insn.imm_bits),
            mnemonic,
            operands,
            &insn.raw,
        );
    }

    if op == BPF_NEG {
        if source_is_register || insn.src != 0 || insn.off != 0 || insn.imm_bits != 0 {
            return decoded_raw64(module, insn);
        }
        let mnemonic = match width {
            Width::Bits32 => "neg32",
            Width::Bits64 => "neg64",
        };
        let operands = vec![decoded_register(module, insn.dst, width)?];
        return decoded(
            module,
            opcode_id(insn.code, 0),
            mnemonic,
            operands,
            &insn.raw,
        );
    }

    if op == BPF_MOV
        && source_is_register
        && valid_register(insn.src)
        && insn.imm_bits == 0
        && let Some(mnemonic) = movsx_mnemonic(width, insn.off)
    {
        let selector = u32::try_from(insn.off)
            .ok()
            .ok_or(Error::ValueOutOfRange("bpf movsx selector"))?;
        let operands = vec![
            decoded_register(module, insn.dst, width)?,
            decoded_register(module, insn.src, width)?,
        ];
        return decoded(
            module,
            opcode_id(insn.code, selector),
            mnemonic,
            operands,
            &insn.raw,
        );
    }

    let selector = match op {
        BPF_DIV | BPF_MOD if insn.off == 0 || insn.off == 1 => insn.off,
        BPF_DIV | BPF_MOD => return decoded_raw64(module, insn),
        _ if insn.off == 0 => 0,
        _ => return decoded_raw64(module, insn),
    };
    let Some(mnemonic) = alu_mnemonic_for(width, op, selector) else {
        return decoded_raw64(module, insn);
    };
    let source = if source_is_register {
        if !valid_register(insn.src) || insn.imm_bits != 0 {
            return decoded_raw64(module, insn);
        }
        decoded_register(module, insn.src, width)?
    } else {
        if insn.src != 0 {
            return decoded_raw64(module, insn);
        }
        Operand::Immediate(Expr::Integer(i128::from(insn.imm())))
    };
    let selector_id = u32::try_from(selector)
        .ok()
        .ok_or(Error::ValueOutOfRange("bpf alu selector"))?;
    let operands = vec![decoded_register(module, insn.dst, width)?, source];
    decoded(
        module,
        opcode_id(insn.code, selector_id),
        mnemonic,
        operands,
        &insn.raw,
    )
}

fn encode_ldx(
    module: &AsmModule,
    size: Size,
    signed: bool,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    let [dst, memory] = operands else {
        return Err(Error::Malformed("bpf ldx operands"));
    };
    let dst = register_operand(module, dst, "bpf ldx destination")?;
    let (base, off) = memory_base_offset(module, memory, "bpf ldx memory")?;
    let mode = if signed { BPF_MEMSX } else { BPF_MEM };
    Ok(encode_slot(
        module,
        BPF_LDX | size.code() | mode,
        dst,
        base,
        off,
        0,
    ))
}

fn decode_ldx(module: &mut AsmModule, insn: BpfInsn) -> Result<Instruction> {
    if !valid_register(insn.dst) || !valid_register(insn.src) || insn.imm_bits != 0 {
        return decoded_raw64(module, insn);
    }
    let mode = insn.code & 0xe0;
    let size = size_from_code(insn.code);
    match mode {
        BPF_MEM => {
            let operands = vec![
                decoded_register(module, insn.dst, Width::Bits64)?,
                decoded_memory(module, insn.src, insn.off)?,
            ];
            decoded(
                module,
                opcode_id(insn.code, 0),
                size.ldx_mnemonic(),
                operands,
                &insn.raw,
            )
        }
        BPF_MEMSX => {
            let operands = vec![
                decoded_register(module, insn.dst, Width::Bits64)?,
                decoded_memory(module, insn.src, insn.off)?,
            ];
            decoded(
                module,
                opcode_id(insn.code, 0),
                size.signed_ldx_mnemonic(),
                operands,
                &insn.raw,
            )
        }
        _ => decoded_raw64(module, insn),
    }
}

fn encode_st(module: &AsmModule, size: Size, operands: &[Operand]) -> Result<Vec<u8>> {
    let [memory, imm] = operands else {
        return Err(Error::Malformed("bpf st operands"));
    };
    let (base, off) = memory_base_offset(module, memory, "bpf st memory")?;
    let imm = immediate_u32_bits(module, imm, "bpf st immediate")?;
    Ok(encode_slot(
        module,
        BPF_ST | size.code() | BPF_MEM,
        base,
        0,
        off,
        imm,
    ))
}

fn decode_st(module: &mut AsmModule, insn: BpfInsn) -> Result<Instruction> {
    if insn.code & 0xe0 != BPF_MEM || !valid_register(insn.dst) || insn.src != 0 {
        return decoded_raw64(module, insn);
    }
    let size = size_from_code(insn.code);
    let operands = vec![
        decoded_memory(module, insn.dst, insn.off)?,
        Operand::Immediate(Expr::Integer(i128::from(insn.imm()))),
    ];
    decoded(
        module,
        opcode_id(insn.code, 0),
        size.st_mnemonic(),
        operands,
        &insn.raw,
    )
}

fn encode_stx(module: &AsmModule, size: Size, operands: &[Operand]) -> Result<Vec<u8>> {
    let [memory, src] = operands else {
        return Err(Error::Malformed("bpf stx operands"));
    };
    let (base, off) = memory_base_offset(module, memory, "bpf stx memory")?;
    let src = register_operand(module, src, "bpf stx source")?;
    Ok(encode_slot(
        module,
        BPF_STX | size.code() | BPF_MEM,
        base,
        src,
        off,
        0,
    ))
}

fn decode_stx(module: &mut AsmModule, insn: BpfInsn) -> Result<Instruction> {
    if !valid_register(insn.dst) || !valid_register(insn.src) {
        return decoded_raw64(module, insn);
    }
    let mode = insn.code & 0xe0;
    let size = size_from_code(insn.code);
    match mode {
        BPF_MEM if insn.imm_bits == 0 => {
            let operands = vec![
                decoded_memory(module, insn.dst, insn.off)?,
                decoded_register(module, insn.src, Width::Bits64)?,
            ];
            decoded(
                module,
                opcode_id(insn.code, 0),
                size.stx_mnemonic(),
                operands,
                &insn.raw,
            )
        }
        BPF_ATOMIC if matches!(size, Size::Word | Size::Double) => {
            decode_atomic(module, size, insn)
        }
        _ => decoded_raw64(module, insn),
    }
}

fn encode_packet_load(
    module: &AsmModule,
    size: Size,
    mode: u8,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    let (src, imm) = match mode {
        BPF_ABS => {
            let [imm] = operands else {
                return Err(Error::Malformed("bpf absolute load operands"));
            };
            (
                0,
                immediate_u32_bits(module, imm, "bpf absolute load offset")?,
            )
        }
        BPF_IND => match operands {
            [src] => (
                register_operand(module, src, "bpf indirect load source")?,
                0,
            ),
            [src, imm] => (
                register_operand(module, src, "bpf indirect load source")?,
                immediate_u32_bits(module, imm, "bpf indirect load offset")?,
            ),
            _ => return Err(Error::Malformed("bpf indirect load operands")),
        },
        _ => return Err(Error::Unsupported("bpf packet load mode")),
    };
    Ok(encode_slot(
        module,
        BPF_LD | size.code() | mode,
        0,
        src,
        0,
        imm,
    ))
}

fn decode_ld(module: &mut AsmModule, insn: BpfInsn) -> Result<Instruction> {
    let mode = insn.code & 0xe0;
    let size = size_from_code(insn.code);
    match mode {
        BPF_ABS if packet_size(size) && insn.dst == 0 && insn.src == 0 && insn.off == 0 => decoded(
            module,
            opcode_id(insn.code, 0),
            size.ldabs_mnemonic(),
            vec![Operand::Immediate(Expr::Integer(i128::from(insn.imm_bits)))],
            &insn.raw,
        ),
        BPF_IND
            if packet_size(size) && insn.dst == 0 && valid_register(insn.src) && insn.off == 0 =>
        {
            let operands = vec![
                decoded_register(module, insn.src, Width::Bits64)?,
                Operand::Immediate(Expr::Integer(i128::from(insn.imm_bits))),
            ];
            decoded(
                module,
                opcode_id(insn.code, 0),
                size.ldind_mnemonic(),
                operands,
                &insn.raw,
            )
        }
        _ => decoded_raw64(module, insn),
    }
}

fn encode_atomic(
    module: &AsmModule,
    size: Size,
    imm: u32,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    let [memory, src] = operands else {
        return Err(Error::Malformed("bpf atomic operands"));
    };
    let (base, off) = memory_base_offset(module, memory, "bpf atomic memory")?;
    let src = register_operand(module, src, "bpf atomic source")?;
    Ok(encode_slot(
        module,
        BPF_STX | size.code() | BPF_ATOMIC,
        base,
        src,
        off,
        imm,
    ))
}

fn decode_atomic(module: &mut AsmModule, size: Size, insn: BpfInsn) -> Result<Instruction> {
    let Some(mnemonic) = atomic_mnemonic_for(size, insn.imm_bits) else {
        return decoded_raw64(module, insn);
    };
    let operands = vec![
        decoded_memory(module, insn.dst, insn.off)?,
        decoded_register(module, insn.src, Width::Bits64)?,
    ];
    decoded(
        module,
        opcode_id(insn.code, insn.imm_bits),
        mnemonic,
        operands,
        &insn.raw,
    )
}

fn encode_ja(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    let [off] = operands else {
        return Err(Error::Malformed("bpf ja operands"));
    };
    let off = immediate_i16(module, off, "bpf ja offset")?;
    Ok(encode_slot(module, BPF_JMP | BPF_JA, 0, 0, off, 0))
}

fn encode_gotol(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    let [imm] = operands else {
        return Err(Error::Malformed("bpf gotol operands"));
    };
    let imm = immediate_u32_bits(module, imm, "bpf gotol offset")?;
    Ok(encode_slot(module, BPF_JMP32 | BPF_JA, 0, 0, 0, imm))
}

fn encode_cond_jump(
    module: &AsmModule,
    class: u8,
    op: u8,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    let [dst, src, off] = operands else {
        return Err(Error::Malformed("bpf jump operands"));
    };
    let dst = register_operand(module, dst, "bpf jump destination")?;
    let off = immediate_i16(module, off, "bpf jump offset")?;
    match source_operand(module, src, "bpf jump source")? {
        Source::Register(src) => Ok(encode_slot(module, class | op | BPF_X, dst, src, off, 0)),
        Source::Immediate(imm) => Ok(encode_slot(module, class | op | BPF_K, dst, 0, off, imm)),
    }
}

fn encode_call(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    let (imm, src) = match operands {
        [imm] => (immediate_u32_bits(module, imm, "bpf call immediate")?, 0),
        [imm, src] => (
            immediate_u32_bits(module, imm, "bpf call immediate")?,
            instruction_subtype(module, src, 2, "bpf call source")?,
        ),
        _ => return Err(Error::Malformed("bpf call operands")),
    };
    Ok(encode_slot(
        module,
        BPF_JMP | BPF_CALL | BPF_K,
        0,
        src,
        0,
        imm,
    ))
}

fn encode_exit(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    if !operands.is_empty() {
        return Err(Error::Malformed("bpf exit operands"));
    }
    Ok(encode_slot(module, BPF_JMP | BPF_EXIT, 0, 0, 0, 0))
}

fn decode_jmp(module: &mut AsmModule, insn: BpfInsn) -> Result<Instruction> {
    let class = insn.code & 0x07;
    let op = insn.code & 0xf0;
    let source_is_register = insn.code & BPF_X != 0;

    if op == BPF_JA {
        return match class {
            BPF_JMP
                if !source_is_register && insn.dst == 0 && insn.src == 0 && insn.imm_bits == 0 =>
            {
                decoded(
                    module,
                    opcode_id(insn.code, 0),
                    "ja",
                    vec![Operand::Immediate(Expr::Integer(i128::from(insn.off)))],
                    &insn.raw,
                )
            }
            BPF_JMP32 if !source_is_register && insn.dst == 0 && insn.src == 0 && insn.off == 0 => {
                decoded(
                    module,
                    opcode_id(insn.code, 0),
                    "gotol",
                    vec![Operand::Immediate(Expr::Integer(i128::from(insn.imm())))],
                    &insn.raw,
                )
            }
            _ => decoded_raw64(module, insn),
        };
    }

    if class == BPF_JMP && op == BPF_CALL {
        if source_is_register {
            return decoded_raw64(module, insn);
        }
        if insn.dst != 0 || insn.src > MAX_CALL_SUBTYPE || insn.off != 0 {
            return decoded_raw64(module, insn);
        }
        let mut operands = vec![Operand::Immediate(Expr::Integer(i128::from(insn.imm())))];
        if insn.src != 0 {
            operands.push(Operand::Immediate(Expr::Integer(i128::from(insn.src))));
        }
        return decoded(
            module,
            opcode_id(insn.code, insn.src.into()),
            "call",
            operands,
            &insn.raw,
        );
    }

    if class == BPF_JMP && op == BPF_EXIT {
        if source_is_register
            || insn.dst != 0
            || insn.src != 0
            || insn.off != 0
            || insn.imm_bits != 0
        {
            return decoded_raw64(module, insn);
        }
        return decoded(
            module,
            opcode_id(insn.code, 0),
            "exit",
            Vec::new(),
            &insn.raw,
        );
    }

    let Some(mnemonic) = jump_mnemonic_for(class, op) else {
        return decoded_raw64(module, insn);
    };
    let width = if class == BPF_JMP32 {
        Width::Bits32
    } else {
        Width::Bits64
    };
    let source = if source_is_register {
        if !valid_register(insn.dst) || !valid_register(insn.src) || insn.imm_bits != 0 {
            return decoded_raw64(module, insn);
        }
        decoded_register(module, insn.src, width)?
    } else {
        if !valid_register(insn.dst) || insn.src != 0 {
            return decoded_raw64(module, insn);
        }
        Operand::Immediate(Expr::Integer(i128::from(insn.imm())))
    };
    let operands = vec![
        decoded_register(module, insn.dst, width)?,
        source,
        Operand::Immediate(Expr::Integer(i128::from(insn.off))),
    ];
    decoded(
        module,
        opcode_id(insn.code, 0),
        mnemonic,
        operands,
        &insn.raw,
    )
}

fn encode_raw64(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    let [value] = operands else {
        return Err(Error::Malformed("bpf raw instruction operands"));
    };
    let value = immediate_u64_bits(module, value, "bpf raw instruction")?;
    Ok(value.to_le_bytes().to_vec())
}

fn encode_raw128(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    let [low, high] = operands else {
        return Err(Error::Malformed("bpf raw 128-bit instruction operands"));
    };
    let low = immediate_u64_bits(module, low, "bpf raw low instruction")?;
    let high = immediate_u64_bits(module, high, "bpf raw high instruction")?;
    let mut bytes = Vec::with_capacity(LDDW_LEN);
    bytes.extend_from_slice(&low.to_le_bytes());
    bytes.extend_from_slice(&high.to_le_bytes());
    Ok(bytes)
}

fn decoded_raw64(module: &mut AsmModule, insn: BpfInsn) -> Result<Instruction> {
    let value = u64::from_le_bytes(insn.raw);
    let mut instruction = Instruction::new(0, module.intern("insn")?);
    instruction.operands = vec![Operand::Immediate(Expr::Integer(i128::from(value)))];
    instruction.encoding = Some(InstructionEncoding {
        bytes: insn.raw.to_vec(),
        canonical: true,
    });
    instruction.features.push(module.intern("raw")?);
    Ok(instruction)
}

fn decoded_raw128(module: &mut AsmModule, first: BpfInsn, second: BpfInsn) -> Result<Instruction> {
    let low = u64::from_le_bytes(first.raw);
    let high = u64::from_le_bytes(second.raw);
    let mut bytes = Vec::with_capacity(LDDW_LEN);
    bytes.extend_from_slice(&first.raw);
    bytes.extend_from_slice(&second.raw);
    let mut instruction = Instruction::new(0, module.intern("insn128")?);
    instruction.operands = vec![
        Operand::Immediate(Expr::Integer(i128::from(low))),
        Operand::Immediate(Expr::Integer(i128::from(high))),
    ];
    instruction.encoding = Some(InstructionEncoding {
        bytes,
        canonical: true,
    });
    instruction.features.push(module.intern("raw")?);
    Ok(instruction)
}

fn decoded(
    module: &mut AsmModule,
    opcode: u32,
    mnemonic: &'static str,
    operands: Vec<Operand>,
    raw: &[u8],
) -> Result<Instruction> {
    let mut instruction = Instruction::new(opcode, module.intern(mnemonic)?);
    instruction.operands = operands;
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok(instruction)
}

fn alu_mnemonic(mnemonic: &str) -> Option<AluMnemonic> {
    for def in ALU_BINARY_DEFS {
        if mnemonic == def.mnemonic32 {
            return Some(AluMnemonic::Binary {
                width: Width::Bits32,
                op: def.op,
                selector: 0,
            });
        }
        if mnemonic == def.mnemonic64 || (mnemonic == "mov" && def.op == BPF_MOV) {
            return Some(AluMnemonic::Binary {
                width: Width::Bits64,
                op: def.op,
                selector: 0,
            });
        }
    }
    for def in SIGNED_ALU_DEFS {
        if mnemonic == def.mnemonic32 {
            return Some(AluMnemonic::Binary {
                width: Width::Bits32,
                op: def.op,
                selector: 1,
            });
        }
        if mnemonic == def.mnemonic64 {
            return Some(AluMnemonic::Binary {
                width: Width::Bits64,
                op: def.op,
                selector: 1,
            });
        }
    }
    match mnemonic {
        "neg32" => {
            return Some(AluMnemonic::Neg {
                width: Width::Bits32,
            });
        }
        "neg64" | "neg" => {
            return Some(AluMnemonic::Neg {
                width: Width::Bits64,
            });
        }
        _ => {}
    }
    for def in MOVSX_DEFS {
        if mnemonic == def.mnemonic {
            return Some(AluMnemonic::Movsx {
                width: def.width,
                bits: def.bits,
            });
        }
    }
    for def in END_DEFS {
        if mnemonic == def.mnemonic {
            return Some(AluMnemonic::End {
                to_be: def.to_be,
                bits: def.bits,
            });
        }
    }
    for def in BSWAP_DEFS {
        if mnemonic == def.mnemonic {
            return Some(AluMnemonic::Bswap { bits: def.bits });
        }
    }
    None
}

fn alu_mnemonic_for(width: Width, op: u8, selector: i16) -> Option<&'static str> {
    if selector == 1 {
        for def in SIGNED_ALU_DEFS {
            if def.op == op {
                return Some(match width {
                    Width::Bits32 => def.mnemonic32,
                    Width::Bits64 => def.mnemonic64,
                });
            }
        }
        return None;
    }
    for def in ALU_BINARY_DEFS {
        if def.op == op {
            return Some(match width {
                Width::Bits32 => def.mnemonic32,
                Width::Bits64 => def.mnemonic64,
            });
        }
    }
    None
}

fn movsx_mnemonic(width: Width, bits: i16) -> Option<&'static str> {
    for def in MOVSX_DEFS {
        if def.width == width && def.bits == bits {
            return Some(def.mnemonic);
        }
    }
    None
}

fn endian_mnemonic(to_be: bool, bits: u32) -> Option<&'static str> {
    for def in END_DEFS {
        if def.to_be == to_be && def.bits == bits {
            return Some(def.mnemonic);
        }
    }
    None
}

fn bswap_mnemonic(bits: u32) -> Option<&'static str> {
    for def in BSWAP_DEFS {
        if def.bits == bits {
            return Some(def.mnemonic);
        }
    }
    None
}

fn ldx_mnemonic(mnemonic: &str) -> Option<(Size, bool)> {
    for size in MEMORY_SIZES {
        if mnemonic == size.ldx_mnemonic() {
            return Some((*size, false));
        }
    }
    for size in SIGNED_LOAD_SIZES {
        if mnemonic == size.signed_ldx_mnemonic() {
            return Some((*size, true));
        }
    }
    None
}

fn st_mnemonic(mnemonic: &str) -> Option<Size> {
    for size in MEMORY_SIZES {
        if mnemonic == size.st_mnemonic() {
            return Some(*size);
        }
    }
    None
}

fn stx_mnemonic(mnemonic: &str) -> Option<Size> {
    for size in MEMORY_SIZES {
        if mnemonic == size.stx_mnemonic() {
            return Some(*size);
        }
    }
    None
}

fn packet_load_mnemonic(mnemonic: &str) -> Option<(Size, u8)> {
    for size in PACKET_LOAD_DEFS {
        if mnemonic == size.ldabs_mnemonic() {
            return Some((*size, BPF_ABS));
        }
        if mnemonic == size.ldind_mnemonic() {
            return Some((*size, BPF_IND));
        }
    }
    None
}

fn atomic_mnemonic(mnemonic: &str) -> Option<(Size, u32)> {
    for def in ATOMIC_DEFS {
        if mnemonic == def.mnemonic_w {
            return Some((Size::Word, def.imm));
        }
        if mnemonic == def.mnemonic_dw {
            return Some((Size::Double, def.imm));
        }
    }
    match mnemonic {
        "xaddw" => Some((Size::Word, u32::from(BPF_ADD))),
        "xadddw" => Some((Size::Double, u32::from(BPF_ADD))),
        _ => None,
    }
}

fn atomic_mnemonic_for(size: Size, imm: u32) -> Option<&'static str> {
    for def in ATOMIC_DEFS {
        if def.imm == imm {
            return Some(match size {
                Size::Word => def.mnemonic_w,
                Size::Double => def.mnemonic_dw,
                Size::Half | Size::Byte => return None,
            });
        }
    }
    None
}

fn jump_mnemonic(mnemonic: &str) -> Option<(u8, u8)> {
    for def in JUMP_DEFS {
        if mnemonic == def.mnemonic {
            return Some((BPF_JMP, def.op));
        }
        if mnemonic == def.mnemonic32 {
            return Some((BPF_JMP32, def.op));
        }
    }
    None
}

fn jump_mnemonic_for(class: u8, op: u8) -> Option<&'static str> {
    for def in JUMP_DEFS {
        if def.op == op {
            return match class {
                BPF_JMP => Some(def.mnemonic),
                BPF_JMP32 => Some(def.mnemonic32),
                _ => None,
            };
        }
    }
    None
}

fn size_from_code(code: u8) -> Size {
    const SIZES: [Size; 4] = [Size::Word, Size::Half, Size::Byte, Size::Double];
    SIZES
        .get(usize::from((code & 0x18) >> 3))
        .copied()
        .unwrap_or(Size::Word)
}

fn packet_size(size: Size) -> bool {
    matches!(size, Size::Word | Size::Half | Size::Byte)
}

#[derive(Debug, Clone, Copy)]
enum Source {
    Register(u8),
    Immediate(u32),
}

fn source_operand(module: &AsmModule, operand: &Operand, what: &'static str) -> Result<Source> {
    match operand {
        Operand::Register(_) => Ok(Source::Register(register_operand(module, operand, what)?)),
        Operand::Immediate(_) | Operand::Expression(_) => Ok(Source::Immediate(
            immediate_u32_bits(module, operand, what)?,
        )),
        _ => Err(Error::Unsupported(what)),
    }
}

fn register_operand(module: &AsmModule, operand: &Operand, what: &'static str) -> Result<u8> {
    let Operand::Register(register) = operand else {
        return Err(Error::Unsupported(what));
    };
    if let Some(index) = register.index {
        let Ok(value) = u8::try_from(index) else {
            return Err(Error::ValueOutOfRange(what));
        };
        if !valid_register(value) {
            return Err(Error::ValueOutOfRange(what));
        }
        return Ok(value);
    }
    let name = module.resolve(register.name)?;
    parse_register_name(name).ok_or(Error::Unsupported(what))
}

fn parse_register_name(name: &str) -> Option<u8> {
    if name == "fp" {
        return Some(10);
    }
    let raw = name.strip_prefix('r').or_else(|| name.strip_prefix('w'))?;
    let value = raw.parse::<u8>().ok()?;
    valid_register(value).then_some(value)
}

const fn valid_register(index: u8) -> bool {
    index <= MAX_REGISTER
}

fn instruction_subtype(
    module: &AsmModule,
    operand: &Operand,
    maximum: u8,
    what: &'static str,
) -> Result<u8> {
    let value = immediate_value(module, operand, what)?;
    let Ok(value) = u8::try_from(value) else {
        return Err(Error::ValueOutOfRange(what));
    };
    if value <= maximum {
        Ok(value)
    } else {
        Err(Error::ValueOutOfRange(what))
    }
}

fn memory_base_offset(
    module: &AsmModule,
    operand: &Operand,
    what: &'static str,
) -> Result<(u8, i16)> {
    let Operand::Memory(memory) = operand else {
        return Err(Error::Unsupported(what));
    };
    if memory.index.is_some() || memory.scale != 1 {
        return Err(Error::Unsupported(what));
    }
    let Some(base) = memory.base else {
        return Err(Error::Malformed(what));
    };
    let base = register_operand(module, &Operand::Register(base), what)?;
    let displacement = match &memory.displacement {
        Some(expr) => expr_integer(expr, what)?,
        None => 0,
    };
    let Ok(displacement) = i16::try_from(displacement) else {
        return Err(Error::ValueOutOfRange(what));
    };
    Ok((base, displacement))
}

fn decoded_register(module: &mut AsmModule, index: u8, width: Width) -> Result<Operand> {
    decoded_register_value_width(module, index, width).map(Operand::Register)
}

fn decoded_register_value_width(
    module: &mut AsmModule,
    index: u8,
    width: Width,
) -> Result<Register> {
    let name = match (width, index) {
        (Width::Bits64, 0) => "r0",
        (Width::Bits64, 1) => "r1",
        (Width::Bits64, 2) => "r2",
        (Width::Bits64, 3) => "r3",
        (Width::Bits64, 4) => "r4",
        (Width::Bits64, 5) => "r5",
        (Width::Bits64, 6) => "r6",
        (Width::Bits64, 7) => "r7",
        (Width::Bits64, 8) => "r8",
        (Width::Bits64, 9) => "r9",
        (Width::Bits64, 10) => "r10",
        (Width::Bits32, 0) => "w0",
        (Width::Bits32, 1) => "w1",
        (Width::Bits32, 2) => "w2",
        (Width::Bits32, 3) => "w3",
        (Width::Bits32, 4) => "w4",
        (Width::Bits32, 5) => "w5",
        (Width::Bits32, 6) => "w6",
        (Width::Bits32, 7) => "w7",
        (Width::Bits32, 8) => "w8",
        (Width::Bits32, 9) => "w9",
        (Width::Bits32, 10) => "w10",
        _ => return Err(Error::ValueOutOfRange("bpf register index")),
    };
    Ok(Register {
        name: module.intern(name)?,
        class: Some(module.intern(width.reg_class())?),
        index: Some(u16::from(index)),
    })
}

fn decoded_memory(module: &mut AsmModule, base: u8, displacement: i16) -> Result<Operand> {
    let displacement = (displacement != 0).then_some(Expr::Integer(i128::from(displacement)));
    Ok(Operand::Memory(MemoryOperand {
        base: Some(decoded_register_value(module, base)?),
        index: None,
        scale: 1,
        displacement,
    }))
}

fn decoded_register_value(module: &mut AsmModule, index: u8) -> Result<Register> {
    decoded_register_value_width(module, index, Width::Bits64)
}

fn immediate_i16(module: &AsmModule, operand: &Operand, what: &'static str) -> Result<i16> {
    let value = immediate_value(module, operand, what)?;
    match i16::try_from(value) {
        Ok(value) => Ok(value),
        Err(_) => Err(Error::ValueOutOfRange(what)),
    }
}

fn immediate_u32_bits(module: &AsmModule, operand: &Operand, what: &'static str) -> Result<u32> {
    let value = immediate_value(module, operand, what)?;
    if value < 0 {
        let Ok(signed) = i32::try_from(value) else {
            return Err(Error::ValueOutOfRange(what));
        };
        Ok(u32::from_ne_bytes(signed.to_ne_bytes()))
    } else {
        match u32::try_from(value) {
            Ok(value) => Ok(value),
            Err(_) => Err(Error::ValueOutOfRange(what)),
        }
    }
}

fn immediate_u64_bits(module: &AsmModule, operand: &Operand, what: &'static str) -> Result<u64> {
    let value = immediate_value(module, operand, what)?;
    if value < 0 {
        let Ok(signed) = i64::try_from(value) else {
            return Err(Error::ValueOutOfRange(what));
        };
        Ok(u64::from_ne_bytes(signed.to_ne_bytes()))
    } else {
        match u64::try_from(value) {
            Ok(value) => Ok(value),
            Err(_) => Err(Error::ValueOutOfRange(what)),
        }
    }
}

fn immediate_value(_module: &AsmModule, operand: &Operand, what: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => expr_integer(expr, what),
        _ => Err(Error::Unsupported(what)),
    }
}

fn expr_integer(expr: &Expr, what: &'static str) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        _ => Err(Error::Unsupported(what)),
    }
}

fn low_u32(value: u64) -> Result<u32> {
    u32::try_from(value & u64::from(u32::MAX))
        .ok()
        .ok_or(Error::ValueOutOfRange("bpf low immediate"))
}

fn high_u32(value: u64) -> Result<u32> {
    u32::try_from(value >> 32)
        .ok()
        .ok_or(Error::ValueOutOfRange("bpf high immediate"))
}

fn opcode_id(code: u8, selector: u32) -> u32 {
    u32::from(code) | (selector << 8)
}

#[cfg(test)]
mod tests {
    use super::{Backend, backend};
    use alloc::{vec, vec::Vec};
    use stratum_asm::{
        AsmModule, Expr, Instruction, InstructionEncoding, MemoryOperand, Operand, Register,
        TargetBackend,
    };
    use stratum_oir::TargetSpec;

    macro_rules! must {
        ($result:expr $(,)?) => {
            match $result {
                Ok(value) => value,
                Err(_) => std::process::abort(),
            }
        };
    }

    macro_rules! some {
        ($option:expr $(,)?) => {
            match $option {
                Some(value) => value,
                None => std::process::abort(),
            }
        };
    }

    fn reg(module: &mut AsmModule, name: &str, index: u16) -> Operand {
        Operand::Register(Register {
            name: must!(module.intern(name)),
            class: None,
            index: Some(index),
        })
    }

    fn imm(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }

    fn mem(module: &mut AsmModule, base: &str, index: u16, displacement: i128) -> Operand {
        Operand::Memory(MemoryOperand {
            base: Some(Register {
                name: must!(module.intern(base)),
                class: None,
                index: Some(index),
            }),
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(displacement)),
        })
    }

    fn opaque(module: &mut AsmModule) -> Operand {
        Operand::Opaque(must!(module.intern("opaque")))
    }

    fn symbolic(module: &mut AsmModule) -> Operand {
        Operand::Expression(Expr::Symbol(must!(module.intern("symbol"))))
    }

    fn encode<F>(module: &mut AsmModule, mnemonic: &str, operands: F) -> Vec<u8>
    where
        F: FnOnce(&mut AsmModule) -> Vec<Operand>,
    {
        let operands = operands(module);
        let mut instruction = Instruction::new(0, must!(module.intern(mnemonic)));
        instruction.operands = operands;
        must!(backend().encode_instruction(module, &instruction))
    }

    fn encode_err<F>(module: &mut AsmModule, mnemonic: &str, operands: F)
    where
        F: FnOnce(&mut AsmModule) -> Vec<Operand>,
    {
        let operands = operands(module);
        let mut instruction = Instruction::new(0, must!(module.intern(mnemonic)));
        instruction.operands = operands;
        assert!(backend().encode_instruction(module, &instruction).is_err());
    }

    fn synthetic_insn(
        module: &AsmModule,
        code: u8,
        dst: u8,
        src: u8,
        off: i16,
        imm: u32,
    ) -> super::BpfInsn {
        let bytes = super::encode_slot(module, code, dst, src, off, imm);
        let raw = must!(bytes.try_into());
        super::decode_slot(super::target_endian(module), raw)
    }

    fn assert_decodes_to_raw(module: &mut AsmModule, insn: super::BpfInsn) {
        let instruction = some!(must!(super::decode_instruction(module, &insn.raw))).0;
        assert_eq!(must!(module.resolve(instruction.mnemonic)), "insn");
    }

    fn structured_round_trip(module: &mut AsmModule, bytes: &[u8]) {
        let backend = Backend;
        let (mut instruction, len) = some!(must!(backend.decode_instruction(module, bytes)));
        assert_eq!(len, bytes.len());
        instruction.encoding = None;
        assert_eq!(
            must!(backend.encode_instruction(module, &instruction)),
            bytes
        );
    }

    #[test]
    fn rfc_and_iana_inventory_is_exact_and_round_trips() {
        use alloc::collections::BTreeSet;

        assert_eq!(super::ALU_FORMS, 72);
        assert_eq!(super::MEMORY_FORMS, 29);
        assert_eq!(super::ATOMIC_DEFS.len() * 2, 20);
        assert_eq!(super::JUMP_FORMS, 50);
        assert_eq!(super::INSTRUCTION_FORMS, 173);

        let mut module = AsmModule::from_target_spec(TargetSpec::bpf());
        let mut assignments = BTreeSet::new();
        let mut registry_records = 0_usize;
        let mut semantic_records = 0_usize;
        for line in include_str!("../tests/iana-registry.tsv").lines() {
            if line.starts_with('#') {
                continue;
            }
            let mut fields = line.split('\t');
            let opcode_field = some!(fields.next());
            let src_field = some!(fields.next());
            let off_field = some!(fields.next());
            let imm_field = some!(fields.next());
            let _group_field = some!(fields.next());
            assert!(fields.next().is_none(), "{line}");
            let parse_hex = |value: &str| {
                must!(u32::from_str_radix(
                    value.strip_prefix("0x").unwrap_or(value),
                    16
                ))
            };
            let code = must!(u8::try_from(parse_hex(opcode_field)));
            let src = if src_field == "any" {
                2
            } else {
                must!(u8::try_from(parse_hex(src_field)))
            };
            let off = if off_field == "any" {
                -2
            } else {
                must!(off_field.parse::<i16>())
            };
            let imm = if imm_field == "any" {
                0x1234_5678
            } else {
                parse_hex(imm_field)
            };
            assert!(assignments.insert((code, src_field, off_field, imm_field)));
            registry_records += 1;

            // These instructions do not use a destination register; RFC 9669
            // requires every unused field to be cleared to zero.
            let dst = match code {
                0x00 | 0x05 | 0x06 | 0x20 | 0x28 | 0x30 | 0x40 | 0x48 | 0x50 | 0x85 | 0x95 => 0,
                _ => 1,
            };
            let mut bytes = super::encode_slot(&module, code, dst, src, off, imm);
            if code == 0x18 {
                bytes.extend(super::encode_slot(&module, 0, 0, 0, 0, 0x89ab_cdef));
            }
            let (mut instruction, len) =
                some!(must!(backend().decode_instruction(&mut module, &bytes)));
            assert_eq!(len, bytes.len(), "{line}");
            let mnemonic = must!(module.resolve(instruction.mnemonic));
            if code == 0x00 {
                // This registry row is the reserved second slot of a wide
                // instruction, not a stand-alone semantic instruction.
                assert_eq!(mnemonic, "insn");
            } else {
                assert_ne!(mnemonic, "insn", "{line}");
                assert_ne!(mnemonic, "insn128", "{line}");
                semantic_records += 1;
            }
            instruction.encoding = None;
            assert_eq!(
                must!(backend().encode_instruction(&module, &instruction)),
                bytes,
                "{line}"
            );
        }
        assert_eq!(registry_records, 168);
        assert_eq!(semantic_records, 167);

        // RFC 9669 Section 5.2 defines the byte, halfword, and word MEMSX assignments even
        // though they are absent from the initial IANA registry export. The fourth 2-bit
        // size selector (BPF_DW = 0x18 -> 0x99) completes the orthogonal BPF_MEMSX matrix
        // for compatibility spelling round-trips.
        for code in [0x81, 0x89, 0x91, 0x99] {
            let bytes = super::encode_slot(&module, code, 1, 2, -2, 0);
            let (instruction, len) =
                some!(must!(backend().decode_instruction(&mut module, &bytes)));
            assert_eq!(len, 8);
            assert_ne!(must!(module.resolve(instruction.mnemonic)), "insn");
            structured_round_trip(&mut module, &bytes);
        }
        assert_eq!(
            semantic_records + 4,
            super::INSTRUCTION_FORMS - super::RAW_FORMS
        );
    }

    #[test]
    fn encodes_core_little_endian_forms() {
        let mut module = AsmModule::from_target_spec(TargetSpec::bpf());
        assert_eq!(
            encode(&mut module, "add64", |module| vec![
                reg(module, "r1", 1),
                imm(42)
            ]),
            [0x07, 0x01, 0x00, 0x00, 0x2a, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            encode(&mut module, "mov64", |module| vec![
                reg(module, "r2", 2),
                reg(module, "r1", 1)
            ]),
            [0xbf, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            encode(&mut module, "ldxdw", |module| vec![
                reg(module, "r0", 0),
                mem(module, "r10", 10, -8)
            ]),
            [0x79, 0xa0, 0xf8, 0xff, 0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            encode(&mut module, "stxw", |module| vec![
                mem(module, "r10", 10, -4),
                reg(module, "r1", 1)
            ]),
            [0x63, 0x1a, 0xfc, 0xff, 0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            encode(&mut module, "call", |_| vec![imm(7)]),
            [0x85, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            encode(&mut module, "exit", |_| Vec::new()),
            [0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
        );
    }

    #[test]
    fn encodes_core_big_endian_forms() {
        let mut module = AsmModule::from_target_spec(TargetSpec::bpfeb());
        assert_eq!(
            encode(&mut module, "add64", |module| vec![
                reg(module, "r1", 1),
                imm(42)
            ]),
            [0x07, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2a]
        );
        assert_eq!(
            encode(&mut module, "mov64", |module| vec![
                reg(module, "r2", 2),
                reg(module, "r1", 1)
            ]),
            [0xbf, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            encode(&mut module, "ldxdw", |module| vec![
                reg(module, "r0", 0),
                mem(module, "r10", 10, -8)
            ]),
            [0x79, 0x0a, 0xff, 0xf8, 0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            encode(&mut module, "stxw", |module| vec![
                mem(module, "r10", 10, -4),
                reg(module, "r1", 1)
            ]),
            [0x63, 0xa1, 0xff, 0xfc, 0x00, 0x00, 0x00, 0x00]
        );
    }

    #[test]
    fn encodes_extended_ebpf_forms() {
        let mut module = AsmModule::from_target_spec(TargetSpec::bpf());
        assert_eq!(
            encode(&mut module, "lddw", |module| vec![
                reg(module, "r1", 1),
                imm(0x1122_3344_5566_7788)
            ]),
            [
                0x18, 0x01, 0x00, 0x00, 0x88, 0x77, 0x66, 0x55, 0x00, 0x00, 0x00, 0x00, 0x44, 0x33,
                0x22, 0x11,
            ]
        );
        assert_eq!(
            encode(&mut module, "sdiv64", |module| vec![
                reg(module, "r1", 1),
                imm(7)
            ]),
            [0x37, 0x01, 0x01, 0x00, 0x07, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            encode(&mut module, "movsx32_64", |module| vec![
                reg(module, "r1", 1),
                reg(module, "r2", 2)
            ]),
            [0xbf, 0x21, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            encode(&mut module, "ldxsb", |module| vec![
                reg(module, "r0", 0),
                mem(module, "r10", 10, -1)
            ]),
            [0x91, 0xa0, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            encode(&mut module, "ldxsdw", |module| vec![
                reg(module, "r2", 2),
                mem(module, "r1", 1, 0x7eef)
            ]),
            [0x99, 0x12, 0xef, 0x7e, 0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            encode(&mut module, "bswap16", |module| vec![reg(module, "r1", 1)]),
            [0xd7, 0x01, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            encode(&mut module, "atomic_fetch_adddw", |module| vec![
                mem(module, "r10", 10, -8),
                reg(module, "r1", 1)
            ]),
            [0xdb, 0x1a, 0xf8, 0xff, 0x01, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            encode(&mut module, "gotol", |_| vec![imm(-1)]),
            [0x06, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff]
        );
    }

    #[test]
    fn decodes_known_and_raw_instructions() {
        let backend = Backend;
        let mut module = AsmModule::from_target_spec(TargetSpec::bpf());
        let (instruction, len) = some!(must!(backend.decode_instruction(
            &mut module,
            &[0xbf, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        )));
        assert_eq!(len, 8);
        assert_eq!(must!(module.resolve(instruction.mnemonic)), "mov64");
        assert_eq!(instruction.operands.len(), 2);

        let (instruction, len) = some!(must!(backend.decode_instruction(
            &mut module,
            &[
                0x18, 0x01, 0x00, 0x00, 0x88, 0x77, 0x66, 0x55, 0x00, 0x00, 0x00, 0x00, 0x44, 0x33,
                0x22, 0x11,
            ],
        )));
        assert_eq!(len, 16);
        assert_eq!(must!(module.resolve(instruction.mnemonic)), "lddw");

        let (instruction, len) = some!(must!(backend.decode_instruction(
            &mut module,
            &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        )));
        assert_eq!(len, 8);
        assert_eq!(must!(module.resolve(instruction.mnemonic)), "insn");
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "reserved-field cases are most legible as one labeled table"
    )]
    fn reserved_fields_and_unassigned_forms_are_raw() {
        let mut module = AsmModule::from_target_spec(TargetSpec::bpf());
        for (label, insn) in [
            (
                "register 11",
                synthetic_insn(&module, super::BPF_ALU64 | super::BPF_ADD, 11, 0, 0, 1),
            ),
            (
                "immediate alu source register",
                synthetic_insn(&module, super::BPF_ALU64 | super::BPF_ADD, 1, 1, 0, 1),
            ),
            (
                "register alu immediate",
                synthetic_insn(
                    &module,
                    super::BPF_ALU64 | super::BPF_ADD | super::BPF_X,
                    1,
                    2,
                    0,
                    1,
                ),
            ),
            (
                "undefined alu32 movsx32",
                synthetic_insn(
                    &module,
                    super::BPF_ALU | super::BPF_MOV | super::BPF_X,
                    1,
                    2,
                    32,
                    0,
                ),
            ),
            (
                "end source register field",
                synthetic_insn(&module, super::BPF_ALU | super::BPF_END, 1, 1, 0, 16),
            ),
            (
                "load immediate field",
                synthetic_insn(&module, super::BPF_LDX | super::BPF_MEM, 1, 2, 0, 1),
            ),
            (
                "store source register field",
                synthetic_insn(&module, super::BPF_ST | super::BPF_MEM, 1, 1, 0, 1),
            ),
            (
                "register store immediate field",
                synthetic_insn(&module, super::BPF_STX | super::BPF_MEM, 1, 2, 0, 1),
            ),
            (
                "absolute packet destination",
                synthetic_insn(&module, super::BPF_LD | super::BPF_ABS, 1, 0, 0, 1),
            ),
            (
                "indirect packet offset",
                synthetic_insn(&module, super::BPF_LD | super::BPF_IND, 0, 2, 1, 1),
            ),
            (
                "immediate jump source register",
                synthetic_insn(&module, super::BPF_JMP | super::BPF_JEQ, 1, 1, 1, 1),
            ),
            (
                "register jump immediate",
                synthetic_insn(
                    &module,
                    super::BPF_JMP | super::BPF_JEQ | super::BPF_X,
                    1,
                    2,
                    1,
                    1,
                ),
            ),
            (
                "unassigned call subtype",
                synthetic_insn(&module, super::BPF_JMP | super::BPF_CALL, 0, 3, 0, 1),
            ),
        ] {
            let instruction = some!(must!(backend().decode_instruction(&mut module, &insn.raw))).0;
            assert_eq!(
                must!(module.resolve(instruction.mnemonic)),
                "insn",
                "{label}"
            );
        }

        for second in [
            synthetic_insn(&module, 1, 0, 0, 0, 2),
            synthetic_insn(&module, 0, 1, 0, 0, 2),
            synthetic_insn(&module, 0, 0, 1, 0, 2),
            synthetic_insn(&module, 0, 0, 0, 1, 2),
        ] {
            let first = synthetic_insn(&module, 0x18, 1, 0, 0, 1);
            let mut bytes = first.raw.to_vec();
            bytes.extend_from_slice(&second.raw);
            let (mut instruction, len) =
                some!(must!(backend().decode_instruction(&mut module, &bytes)));
            assert_eq!(len, 16);
            assert_eq!(must!(module.resolve(instruction.mnemonic)), "insn128");
            instruction.encoding = None;
            assert_eq!(
                must!(backend().encode_instruction(&module, &instruction)),
                bytes
            );
        }

        encode_err(&mut module, "lddw", |module| {
            vec![reg(module, "r1", 1), imm(1), imm(7)]
        });
        encode_err(&mut module, "lddw", |module| {
            vec![reg(module, "r1", 1), imm(1), imm(1), imm(1)]
        });
        encode_err(&mut module, "call", |_| vec![imm(1), imm(3)]);
        encode_err(&mut module, "movsx32_32", |module| {
            vec![reg(module, "w1", 1), reg(module, "w2", 2)]
        });
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "BPF table coverage walks the generated form set in one fixture"
    )]
    fn table_forms_decode_and_structured_encode() {
        let mut module = AsmModule::from_target_spec(TargetSpec::bpf());

        for def in super::ALU_BINARY_DEFS {
            for mnemonic in [def.mnemonic32, def.mnemonic64] {
                let bytes = encode(&mut module, mnemonic, |module| {
                    vec![reg(module, "r1", 1), imm(7)]
                });
                structured_round_trip(&mut module, &bytes);
                let bytes = encode(&mut module, mnemonic, |module| {
                    vec![reg(module, "r1", 1), reg(module, "r2", 2)]
                });
                structured_round_trip(&mut module, &bytes);
            }
        }

        for def in super::SIGNED_ALU_DEFS {
            for mnemonic in [def.mnemonic32, def.mnemonic64] {
                let bytes = encode(&mut module, mnemonic, |module| {
                    vec![reg(module, "r1", 1), imm(7)]
                });
                structured_round_trip(&mut module, &bytes);
                let bytes = encode(&mut module, mnemonic, |module| {
                    vec![reg(module, "r1", 1), reg(module, "r2", 2)]
                });
                structured_round_trip(&mut module, &bytes);
            }
        }

        for mnemonic in ["neg32", "neg64"] {
            let bytes = encode(&mut module, mnemonic, |module| vec![reg(module, "r1", 1)]);
            structured_round_trip(&mut module, &bytes);
        }
        for def in super::MOVSX_DEFS {
            let bytes = encode(&mut module, def.mnemonic, |module| {
                vec![reg(module, "r1", 1), reg(module, "r2", 2)]
            });
            structured_round_trip(&mut module, &bytes);
        }
        for def in super::END_DEFS {
            let bytes = encode(&mut module, def.mnemonic, |module| {
                vec![reg(module, "r1", 1)]
            });
            structured_round_trip(&mut module, &bytes);
        }
        for def in super::BSWAP_DEFS {
            let bytes = encode(&mut module, def.mnemonic, |module| {
                vec![reg(module, "r1", 1)]
            });
            structured_round_trip(&mut module, &bytes);
        }

        for size in super::MEMORY_SIZES {
            let bytes = encode(&mut module, size.ldx_mnemonic(), |module| {
                vec![reg(module, "r0", 0), mem(module, "r10", 10, -8)]
            });
            structured_round_trip(&mut module, &bytes);
            let bytes = encode(&mut module, size.st_mnemonic(), |module| {
                vec![mem(module, "r10", 10, -8), imm(5)]
            });
            structured_round_trip(&mut module, &bytes);
            let bytes = encode(&mut module, size.stx_mnemonic(), |module| {
                vec![mem(module, "r10", 10, -8), reg(module, "r1", 1)]
            });
            structured_round_trip(&mut module, &bytes);
        }
        for size in super::SIGNED_LOAD_SIZES {
            let bytes = encode(&mut module, size.signed_ldx_mnemonic(), |module| {
                vec![reg(module, "r0", 0), mem(module, "r10", 10, -8)]
            });
            structured_round_trip(&mut module, &bytes);
        }
        for size in super::PACKET_LOAD_DEFS {
            let bytes = encode(&mut module, size.ldabs_mnemonic(), |_| vec![imm(8)]);
            structured_round_trip(&mut module, &bytes);
            let bytes = encode(&mut module, size.ldind_mnemonic(), |module| {
                vec![reg(module, "r1", 1), imm(8)]
            });
            structured_round_trip(&mut module, &bytes);
        }
        for def in super::ATOMIC_DEFS {
            for mnemonic in [def.mnemonic_w, def.mnemonic_dw] {
                let bytes = encode(&mut module, mnemonic, |module| {
                    vec![mem(module, "r10", 10, -8), reg(module, "r1", 1)]
                });
                structured_round_trip(&mut module, &bytes);
            }
        }

        for def in super::JUMP_DEFS {
            for mnemonic in [def.mnemonic, def.mnemonic32] {
                let bytes = encode(&mut module, mnemonic, |module| {
                    vec![reg(module, "r1", 1), imm(7), imm(-2)]
                });
                structured_round_trip(&mut module, &bytes);
                let bytes = encode(&mut module, mnemonic, |module| {
                    vec![reg(module, "r1", 1), reg(module, "r2", 2), imm(-2)]
                });
                structured_round_trip(&mut module, &bytes);
            }
        }

        for subtype in 0..=6 {
            let operands = if subtype == 0 {
                vec![reg(&mut module, "r1", 1), imm(-1)]
            } else {
                vec![reg(&mut module, "r1", 1), imm(-1), imm(subtype)]
            };
            let mut instruction = Instruction::new(0, must!(module.intern("lddw")));
            instruction.operands = operands;
            let bytes = must!(backend().encode_instruction(&module, &instruction));
            structured_round_trip(&mut module, &bytes);
        }
        for subtype in 0..=2 {
            let operands = if subtype == 0 {
                vec![imm(5)]
            } else {
                vec![imm(5), imm(subtype)]
            };
            let mut instruction = Instruction::new(0, must!(module.intern("call")));
            instruction.operands = operands;
            let bytes = must!(backend().encode_instruction(&module, &instruction));
            structured_round_trip(&mut module, &bytes);
        }
        for (mnemonic, operands) in [
            ("ja", vec![imm(-1)]),
            ("gotol", vec![imm(-1)]),
            ("exit", Vec::new()),
        ] {
            let mut instruction = Instruction::new(0, must!(module.intern(mnemonic)));
            instruction.operands = operands;
            let bytes = must!(backend().encode_instruction(&module, &instruction));
            structured_round_trip(&mut module, &bytes);
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "BPF direct edge coverage keeps helper cases in one fixture"
    )]
    fn direct_edges_and_error_paths_are_covered() {
        let backend = Backend;
        assert_eq!(backend.family(), super::METADATA.family);
        assert_eq!(backend.instruction_count(), super::INSTRUCTION_FORMS);
        assert_eq!(
            backend.metadata().instruction_forms,
            super::INSTRUCTION_FORMS
        );

        let mut module = AsmModule::from_target_spec(TargetSpec::bpf());
        let mut encoded = Instruction::new(0, must!(module.intern("exit")));
        encoded.encoding = Some(InstructionEncoding {
            bytes: vec![0xde, 0xad],
            canonical: false,
        });
        assert_eq!(
            must!(backend.encode_instruction(&module, &encoded)),
            [0xde, 0xad]
        );
        assert!(must!(backend.decode_instruction(&mut module, &[])).is_none());
        assert!(
            must!(backend.decode_instruction(&mut module, &[0x18, 0x01, 0, 0, 1, 0, 0, 0],))
                .is_none()
        );

        assert_eq!(
            encode(&mut module, ".insn", |_| vec![imm(0x1122_3344_5566_7788)]),
            0x1122_3344_5566_7788_u64.to_le_bytes()
        );
        assert_eq!(
            encode(&mut module, ".insn128", |_| vec![imm(1), imm(2)]),
            [1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]
        );
        let bytes = encode(&mut module, "ldindw", |module| vec![reg(module, "r1", 1)]);
        structured_round_trip(&mut module, &bytes);
        encode_err(&mut module, "unknown", |_| Vec::new());
        encode_err(&mut module, "lddw", |_| Vec::new());
        encode_err(&mut module, "neg32", |_| Vec::new());
        encode_err(&mut module, "movsx8_32", |module| {
            vec![reg(module, "r1", 1)]
        });
        encode_err(&mut module, "le16", |_| Vec::new());
        encode_err(&mut module, "bswap16", |_| Vec::new());
        encode_err(&mut module, "add64", |module| vec![reg(module, "r1", 1)]);
        encode_err(&mut module, "ldxw", |module| vec![reg(module, "r1", 1)]);
        encode_err(&mut module, "stw", |_| Vec::new());
        encode_err(&mut module, "stxw", |_| Vec::new());
        encode_err(&mut module, "ldabsw", |_| Vec::new());
        encode_err(&mut module, "ldindw", |_| vec![imm(1), imm(2), imm(3)]);
        encode_err(&mut module, "atomic_addw", |_| Vec::new());
        encode_err(&mut module, "ja", |_| Vec::new());
        encode_err(&mut module, "gotol", |_| Vec::new());
        encode_err(&mut module, "jeq", |_| Vec::new());
        encode_err(&mut module, "call", |_| Vec::new());
        encode_err(&mut module, "callx", |module| vec![reg(module, "r1", 1)]);
        encode_err(&mut module, "exit", |_| vec![imm(1)]);
        encode_err(&mut module, ".insn", |_| Vec::new());
        encode_err(&mut module, ".insn128", |_| vec![imm(1)]);

        let invalid_memory = Operand::Memory(MemoryOperand {
            base: Some(Register {
                name: must!(module.intern("r1")),
                class: None,
                index: Some(1),
            }),
            index: Some(Register {
                name: must!(module.intern("r2")),
                class: None,
                index: Some(2),
            }),
            scale: 2,
            displacement: Some(Expr::Integer(0)),
        });
        let missing_base = Operand::Memory(MemoryOperand::default());
        let bad_displacement = Operand::Memory(MemoryOperand {
            base: Some(Register {
                name: must!(module.intern("r1")),
                class: None,
                index: Some(1),
            }),
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(i128::from(i16::MAX) + 1)),
        });
        encode_err(&mut module, "ldxw", |module| {
            vec![reg(module, "r0", 0), missing_base]
        });
        encode_err(&mut module, "ldxw", |module| {
            vec![reg(module, "r0", 0), invalid_memory]
        });
        encode_err(&mut module, "ldxw", |module| {
            vec![reg(module, "r0", 0), bad_displacement]
        });
        encode_err(&mut module, "add64", |module| {
            vec![reg(module, "r1", 20), opaque(module)]
        });
        encode_err(&mut module, "add64", |module| {
            vec![reg(module, "r1", 1), symbolic(module)]
        });
        encode_err(&mut module, "call", |_| vec![imm(1), imm(16)]);
        encode_err(&mut module, "ja", |_| vec![imm(i128::from(i16::MAX) + 1)]);
        encode_err(&mut module, "lddw", |_| vec![imm(0), imm(-1_i128 << 80)]);

        assert_eq!(super::parse_register_name("fp"), Some(10));
        assert_eq!(super::parse_register_name("r10"), Some(10));
        assert_eq!(super::parse_register_name("w10"), Some(10));
        assert_eq!(super::parse_register_name("r15"), None);
        assert_eq!(super::parse_register_name("w15"), None);
        assert_eq!(super::parse_register_name("r16"), None);
        assert_eq!(super::parse_register_name("x1"), None);
        let inconsistent_register = reg(&mut module, "r7", 20);
        assert!(super::register_operand(&module, &inconsistent_register, "register").is_err());
        let named_register = Operand::Register(Register {
            name: must!(module.intern("r8")),
            class: None,
            index: None,
        });
        assert_eq!(
            must!(super::register_operand(
                &module,
                &named_register,
                "register"
            )),
            8
        );
        let oversized_index_register = reg(&mut module, "r1", 300);
        assert!(super::register_operand(&module, &oversized_index_register, "register").is_err());
        let opaque_operand = opaque(&mut module);
        assert!(super::source_operand(&module, &opaque_operand, "opaque").is_err());
        assert!(super::memory_base_offset(&module, &opaque_operand, "memory").is_err());
        let memory_without_displacement = Operand::Memory(MemoryOperand {
            base: Some(Register {
                name: must!(module.intern("r1")),
                class: None,
                index: Some(1),
            }),
            index: None,
            scale: 1,
            displacement: None,
        });
        assert_eq!(
            must!(super::memory_base_offset(
                &module,
                &memory_without_displacement,
                "memory"
            )),
            (1, 0)
        );
        assert!(super::expr_integer(&Expr::Symbol(must!(module.intern("bad"))), "expr").is_err());
        assert_eq!(
            must!(super::instruction_subtype(&module, &imm(6), 6, "subtype")),
            6
        );
        assert!(super::instruction_subtype(&module, &imm(7), 6, "subtype").is_err());
        assert!(super::instruction_subtype(&module, &imm(256), 6, "subtype").is_err());
        assert!(super::immediate_i16(&module, &imm(i128::from(i16::MAX) + 1), "i16").is_err());
        assert!(
            super::immediate_u32_bits(&module, &imm(i128::from(u32::MAX) + 1), "u32 bits").is_err()
        );
        assert!(super::immediate_u32_bits(&module, &imm(-1_i128 << 40), "u32 bits").is_err());
        assert!(
            super::immediate_u64_bits(&module, &imm(i128::from(u64::MAX) + 1), "u64 bits").is_err()
        );
        assert!(super::immediate_u64_bits(&module, &imm(-1_i128 << 80), "u64 bits").is_err());
        let opaque_operand = opaque(&mut module);
        assert!(super::immediate_value(&module, &opaque_operand, "imm").is_err());
        assert_eq!(super::Size::Double.signed_ldx_mnemonic(), "ldxsdw");
        assert_eq!(super::Size::Double.ldabs_mnemonic(), "ldabsdw");
        assert_eq!(super::Size::Double.ldind_mnemonic(), "ldinddw");
        assert!(
            super::encode_packet_load(&module, super::Size::Word, super::BPF_MEM, &[]).is_err()
        );
        assert_eq!(super::alu_mnemonic_for(super::Width::Bits32, 0xff, 1), None);
        assert_eq!(super::alu_mnemonic_for(super::Width::Bits32, 0xff, 0), None);
        assert_eq!(super::endian_mnemonic(true, 128), None);
        assert_eq!(super::bswap_mnemonic(128), None);
        assert_eq!(
            super::atomic_mnemonic_for(super::Size::Half, super::BPF_ADD.into()),
            None
        );
        assert_eq!(super::atomic_mnemonic_for(super::Size::Word, 0xffff), None);
        assert_eq!(
            super::jump_mnemonic_for(super::BPF_LD, super::BPF_JEQ),
            None
        );
        assert_eq!(super::jump_mnemonic_for(super::BPF_JMP, 0xff), None);

        for index in 0..=10 {
            assert!(super::decoded_register(&mut module, index, super::Width::Bits64).is_ok());
            assert!(super::decoded_register(&mut module, index, super::Width::Bits32).is_ok());
        }
        assert!(super::decoded_register(&mut module, 15, super::Width::Bits64).is_err());
        assert!(super::decoded_register(&mut module, 15, super::Width::Bits32).is_err());
        assert_eq!(
            must!(super::decoded_memory(&mut module, 1, 0)),
            Operand::Memory(MemoryOperand {
                base: Some(Register {
                    name: must!(module.intern("r1")),
                    class: Some(must!(module.intern("gpr64"))),
                    index: Some(1),
                }),
                index: None,
                scale: 1,
                displacement: None,
            })
        );

        let mut big = AsmModule::from_target_spec(TargetSpec::bpfeb());
        structured_round_trip(&mut big, &[0x07, 0x10, 0, 0, 0, 0, 0, 42]);

        let lddw_first = synthetic_insn(
            &module,
            super::BPF_LD | super::BPF_DW | super::BPF_IMM,
            1,
            0,
            1,
            0,
        );
        let lddw_second = synthetic_insn(&module, 0, 0, 0, 0, 0);
        assert_eq!(
            must!(super::decode_lddw(&mut module, lddw_first, lddw_second))
                .operands
                .len(),
            3
        );
        let invalid_stx = synthetic_insn(
            &module,
            super::BPF_STX | super::BPF_W | super::BPF_MEM,
            15,
            1,
            0,
            0,
        );
        let invalid_stx = must!(super::decode_stx(&mut module, invalid_stx));
        assert_eq!(must!(module.resolve(invalid_stx.mnemonic)), "insn");

        for insn in [
            synthetic_insn(&module, super::BPF_LD | super::BPF_MEM, 0, 0, 0, 0),
            synthetic_insn(
                &module,
                super::BPF_LDX | super::BPF_H | super::BPF_ATOMIC,
                1,
                2,
                0,
                0,
            ),
            synthetic_insn(&module, super::BPF_ST | super::BPF_ABS, 0, 0, 0, 0),
            synthetic_insn(
                &module,
                super::BPF_STX | super::BPF_H | super::BPF_ATOMIC,
                1,
                2,
                0,
                0,
            ),
            synthetic_insn(
                &module,
                super::BPF_STX | super::BPF_W | super::BPF_ATOMIC,
                1,
                2,
                0,
                0xffff,
            ),
            synthetic_insn(
                &module,
                super::BPF_ALU64 | super::BPF_END | super::BPF_X,
                1,
                0,
                0,
                16,
            ),
            synthetic_insn(
                &module,
                super::BPF_ALU64 | super::BPF_END | super::BPF_K,
                1,
                0,
                0,
                128,
            ),
            synthetic_insn(
                &module,
                super::BPF_ALU | super::BPF_END | super::BPF_K,
                1,
                0,
                1,
                16,
            ),
            synthetic_insn(
                &module,
                super::BPF_ALU | super::BPF_END | super::BPF_K,
                1,
                0,
                0,
                128,
            ),
            synthetic_insn(
                &module,
                super::BPF_ALU64 | super::BPF_NEG | super::BPF_X,
                1,
                0,
                0,
                0,
            ),
            synthetic_insn(
                &module,
                super::BPF_ALU64 | super::BPF_DIV | super::BPF_K,
                1,
                0,
                2,
                1,
            ),
            synthetic_insn(&module, super::BPF_ALU64 | 0xe0 | super::BPF_K, 1, 0, 0, 0),
            synthetic_insn(
                &module,
                super::BPF_JMP | super::BPF_JA | super::BPF_X,
                0,
                0,
                0,
                0,
            ),
            synthetic_insn(
                &module,
                super::BPF_JMP | super::BPF_CALL | super::BPF_X,
                1,
                1,
                0,
                0,
            ),
            synthetic_insn(
                &module,
                super::BPF_JMP | super::BPF_CALL | super::BPF_K,
                1,
                0,
                0,
                0,
            ),
            synthetic_insn(
                &module,
                super::BPF_JMP | super::BPF_EXIT | super::BPF_X,
                0,
                0,
                0,
                0,
            ),
            synthetic_insn(&module, super::BPF_JMP | 0xe0 | super::BPF_K, 0, 0, 0, 0),
        ] {
            assert_decodes_to_raw(&mut module, insn);
        }

        let raw = synthetic_insn(&module, super::BPF_LD, 0, 0, 0, 0);
        let raw = must!(super::decode_alu(&mut module, raw));
        assert_eq!(must!(module.resolve(raw.mnemonic)), "insn");

        let legacy_word = encode(&mut module, "xaddw", |module| {
            vec![mem(module, "r1", 1, 8), reg(module, "w2", 2)]
        });
        let atomic_word = encode(&mut module, "atomic_addw", |module| {
            vec![mem(module, "r1", 1, 8), reg(module, "w2", 2)]
        });
        assert_eq!(legacy_word, atomic_word);

        let legacy_double = encode(&mut module, "xadddw", |module| {
            vec![mem(module, "r1", 1, 16), reg(module, "r2", 2)]
        });
        let atomic_double = encode(&mut module, "atomic_adddw", |module| {
            vec![mem(module, "r1", 1, 16), reg(module, "r2", 2)]
        });
        assert_eq!(legacy_double, atomic_double);
    }

    #[test]
    fn malformed_lddw_first_slot_decodes_to_raw128() {
        let mut module = AsmModule::from_target_spec(TargetSpec::bpf());
        let lddw_code = super::BPF_LD | super::BPF_DW | super::BPF_IMM;
        let second = synthetic_insn(&module, 0, 0, 0, 0, 2);
        for (label, first) in [
            (
                "lddw invalid destination register",
                synthetic_insn(&module, lddw_code, 11, 0, 0, 1),
            ),
            (
                "lddw unassigned source subtype",
                synthetic_insn(&module, lddw_code, 1, 7, 0, 1),
            ),
            (
                "lddw nonzero offset",
                synthetic_insn(&module, lddw_code, 1, 0, 1, 1),
            ),
        ] {
            let mut bytes = first.raw.to_vec();
            bytes.extend_from_slice(&second.raw);
            let (mut instruction, len) =
                some!(must!(backend().decode_instruction(&mut module, &bytes)));
            assert_eq!(len, 16, "{label}");
            assert_eq!(
                must!(module.resolve(instruction.mnemonic)),
                "insn128",
                "{label}"
            );
            instruction.encoding = None;
            assert_eq!(
                must!(backend().encode_instruction(&module, &instruction)),
                bytes,
                "{label}"
            );
        }
    }

    #[test]
    fn reserved_fields_in_alu_and_memory_decoders_are_raw() {
        use super::{
            BPF_ABS, BPF_ADD, BPF_ALU64, BPF_DW, BPF_END, BPF_IND, BPF_K, BPF_LD, BPF_LDX, BPF_MEM,
            BPF_MOV, BPF_NEG, BPF_ST, BPF_STX, BPF_W, BPF_X,
        };

        let mut module = AsmModule::from_target_spec(TargetSpec::bpf());
        for (label, code, dst, src, off, imm) in [
            (
                "bswap nonzero src",
                BPF_ALU64 | BPF_END | BPF_K,
                1,
                1,
                0,
                16,
            ),
            (
                "bswap nonzero off",
                BPF_ALU64 | BPF_END | BPF_K,
                1,
                0,
                1,
                16,
            ),
            ("neg nonzero src", BPF_ALU64 | BPF_NEG | BPF_K, 1, 1, 0, 0),
            ("neg nonzero off", BPF_ALU64 | BPF_NEG | BPF_K, 1, 0, 1, 0),
            ("neg nonzero imm", BPF_ALU64 | BPF_NEG | BPF_K, 1, 0, 0, 1),
            (
                "movsx invalid src register",
                BPF_ALU64 | BPF_MOV | BPF_X,
                1,
                11,
                8,
                0,
            ),
            ("movsx nonzero imm", BPF_ALU64 | BPF_MOV | BPF_X, 1, 2, 8, 1),
            (
                "alu register invalid src",
                BPF_ALU64 | BPF_ADD | BPF_X,
                1,
                11,
                0,
                0,
            ),
            ("ldx invalid dst register", BPF_LDX | BPF_MEM, 11, 2, 0, 0),
            ("ldx invalid src register", BPF_LDX | BPF_MEM, 1, 11, 0, 0),
            ("st invalid dst register", BPF_ST | BPF_MEM, 11, 0, 0, 1),
            (
                "stx invalid src register",
                BPF_STX | BPF_W | BPF_MEM,
                1,
                11,
                0,
                0,
            ),
            (
                "ldabs doubleword size",
                BPF_LD | BPF_DW | BPF_ABS,
                0,
                0,
                0,
                0,
            ),
            ("ldabs nonzero src", BPF_LD | BPF_W | BPF_ABS, 0, 1, 0, 0),
            ("ldabs nonzero off", BPF_LD | BPF_W | BPF_ABS, 0, 0, 1, 0),
            (
                "ldind doubleword size",
                BPF_LD | BPF_DW | BPF_IND,
                0,
                1,
                0,
                0,
            ),
            ("ldind nonzero dst", BPF_LD | BPF_W | BPF_IND, 1, 1, 0, 0),
            (
                "ldind invalid src register",
                BPF_LD | BPF_W | BPF_IND,
                0,
                11,
                0,
                0,
            ),
        ] {
            let insn = synthetic_insn(&module, code, dst, src, off, imm);
            let instruction = some!(must!(backend().decode_instruction(&mut module, &insn.raw))).0;
            assert_eq!(
                must!(module.resolve(instruction.mnemonic)),
                "insn",
                "{label}"
            );
        }
    }

    #[test]
    fn reserved_fields_in_jump_decoders_are_raw() {
        use super::{BPF_CALL, BPF_EXIT, BPF_JA, BPF_JEQ, BPF_JMP, BPF_JMP32, BPF_K, BPF_X};

        let mut module = AsmModule::from_target_spec(TargetSpec::bpf());
        for (label, code, dst, src, off, imm) in [
            ("ja nonzero dst", BPF_JMP | BPF_JA | BPF_K, 1, 0, 0, 0),
            ("ja nonzero src", BPF_JMP | BPF_JA | BPF_K, 0, 1, 0, 0),
            ("ja nonzero imm", BPF_JMP | BPF_JA | BPF_K, 0, 0, 0, 1),
            (
                "gotol register source",
                BPF_JMP32 | BPF_JA | BPF_X,
                0,
                0,
                0,
                0,
            ),
            ("gotol nonzero dst", BPF_JMP32 | BPF_JA | BPF_K, 1, 0, 0, 0),
            ("gotol nonzero src", BPF_JMP32 | BPF_JA | BPF_K, 0, 1, 0, 0),
            ("gotol nonzero off", BPF_JMP32 | BPF_JA | BPF_K, 0, 0, 1, 0),
            ("call nonzero off", BPF_JMP | BPF_CALL | BPF_K, 0, 0, 1, 1),
            ("exit nonzero dst", BPF_JMP | BPF_EXIT | BPF_K, 1, 0, 0, 0),
            ("exit nonzero src", BPF_JMP | BPF_EXIT | BPF_K, 0, 1, 0, 0),
            ("exit nonzero off", BPF_JMP | BPF_EXIT | BPF_K, 0, 0, 1, 0),
            ("exit nonzero imm", BPF_JMP | BPF_EXIT | BPF_K, 0, 0, 0, 1),
            (
                "reg jump invalid dst",
                BPF_JMP | BPF_JEQ | BPF_X,
                11,
                2,
                1,
                0,
            ),
            (
                "reg jump invalid src",
                BPF_JMP | BPF_JEQ | BPF_X,
                1,
                11,
                1,
                0,
            ),
            (
                "imm jump invalid dst",
                BPF_JMP | BPF_JEQ | BPF_K,
                11,
                0,
                1,
                1,
            ),
        ] {
            let insn = synthetic_insn(&module, code, dst, src, off, imm);
            let instruction = some!(must!(backend().decode_instruction(&mut module, &insn.raw))).0;
            assert_eq!(
                must!(module.resolve(instruction.mnemonic)),
                "insn",
                "{label}"
            );
        }
    }

    #[test]
    fn encodes_mov_alias_and_rejects_scaled_memory() {
        let mut module = AsmModule::from_target_spec(TargetSpec::bpf());
        let mov_alias = encode(&mut module, "mov", |module| {
            vec![reg(module, "r2", 2), reg(module, "r1", 1)]
        });
        let mov64 = encode(&mut module, "mov64", |module| {
            vec![reg(module, "r2", 2), reg(module, "r1", 1)]
        });
        assert_eq!(mov_alias, mov64);

        let scaled_memory = Operand::Memory(MemoryOperand {
            base: Some(Register {
                name: must!(module.intern("r1")),
                class: None,
                index: Some(1),
            }),
            index: None,
            scale: 2,
            displacement: Some(Expr::Integer(0)),
        });
        encode_err(&mut module, "ldxw", |module| {
            vec![reg(module, "r0", 0), scaled_memory]
        });
    }
}
