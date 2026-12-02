#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    MemoryOperand, Operand, Register, Result, TableProvenance, TargetBackend,
};
use stratum_oir::Architecture;

mod codec;
mod table;

pub use table::INSTRUCTIONS;

/// Numeric opcode constants for the core structured x86 instruction forms.
pub mod opcode {
    /// Raw 1- to 15-byte passthrough instruction form.
    pub const RAW: u32 = 0;
    /// One-byte `nop` (`0x90`).
    pub const NOP: u32 = 1;
    /// Near return `ret` (`0xc3` / `0xc2 imm16`).
    pub const RET: u32 = 2;
    /// Far return `retf` (`0xcb` / `0xca imm16`).
    pub const RETF: u32 = 3;
    /// Breakpoint trap `int3` (`0xcc`).
    pub const INT3: u32 = 4;
    /// 64-bit system call `syscall` (`0x0f 0x05`).
    pub const SYSCALL: u32 = 5;
    /// Undefined instruction trap `ud2` (`0x0f 0x0b`).
    pub const UD2: u32 = 6;
    /// 16-bit `add r/m16, r16` form.
    pub const ADD_RM16_R16: u32 = 16;
    /// 64-bit `mov r64, r/m64` (`0x8b`).
    pub const MOV_R64_RM64: u32 = 32;
    /// 64-bit `mov r/m64, r64` (`0x89`).
    pub const MOV_RM64_R64: u32 = 33;
    /// 64-bit `mov r64, imm64` (`0xb8+rd`).
    pub const MOV_R64_IMM64: u32 = 34;
}

const STRUCTURED_FORMS: usize = 13;
const RAW_BYTE_STREAM_FORMS: usize = 1;
const MAX_X86_INSTRUCTION_LEN: usize = 15;

/// Total number of instruction forms exposed by the x86 backend.
pub const INSTRUCTION_FORMS: usize = RAW_BYTE_STREAM_FORMS + STRUCTURED_FORMS + table::FORMS.len();

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Intel 64 and IA-32 Architectures Software Developer's Manual Combined Volumes (325462-093US, September 2026) and AMD64 Architecture Programmer's Manual Volume 3 (24594, Revision 3.39, October 2026)",
        license: "Copyrighted official vendor specifications; Stratum records only uncopyrightable bare hardware encoding facts",
        baseline: "Intel SDM 325462-093US (PDF SHA-256 a4a62e6a7ba11a76c7753a195b825087306812aac39b930973f9168ee599f321); AMD64 APM Vol. 3 24594 Rev. 3.39 (PDF SHA-256 b598514b19f204d973040d9867a7ffc48c949009a8b3dc86b20c9188e721ee45); 13 core forms + 5,326 table forms",
    },
    TableProvenance {
        source: "Stratum first-party x86 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "First-party Rust tables and hardware codec for 13 core baseline forms, 5,326 legacy/REX/ModRM/SIB/moffs/rel/+rd/imm/VEX/EVEX/x87 table forms, and the exact 1-15 byte raw form",
    },
];

const OPERANDS: &[&str] = &["register", "immediate", "raw_byte"];

const FEATURES: &[&str] = &[
    "fixed-control-mov",
    "base-fixed-control",
    "x86_64-register-mov",
    "raw",
];

/// Family metadata (aliases, modes, features, and provenance) for x86.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::X86,
    aliases: &["i8086", "i386", "i486", "i586", "i686", "x86_64", "amd64"],
    modes: &["x86_16", "x86_32", "x86_64"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Zero-sized x86 assembly backend implementing `stratum_asm::TargetBackend`.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the `IsaFamily` handled by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::X86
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

        let bitness = bitness(module)?;
        let mnemonic = module.resolve(instruction.mnemonic)?;
        if is_raw_mnemonic(mnemonic) {
            return encode_raw_instruction(module, &instruction.operands);
        }
        encode_known_instruction(
            module,
            bitness,
            instruction.opcode,
            mnemonic,
            &instruction.operands,
        )
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        if bytes.is_empty() {
            return Ok(None);
        }

        let bitness = bitness(module)?;
        if let Some(decoded) = decode_known_instruction(module, bitness, bytes)? {
            return Ok(Some(decoded));
        }

        let len = instruction_len(bytes, bitness);
        let len = len.min(bytes.len()).min(MAX_X86_INSTRUCTION_LEN);
        if len == 0 {
            return Ok(None);
        }
        Ok(Some((
            decoded_raw(module, byte_slice(bytes, 0, len)?)?,
            len,
        )))
    }
}

/// Constructs a new x86 [`Backend`] instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

fn encode_known_instruction(
    module: &AsmModule,
    bitness: u32,
    opcode: u32,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    let mnemonic = canonical_mnemonic(mnemonic);
    if opcode >= 100 {
        return codec::encode_table_form(module, bitness, opcode, &mnemonic, operands)?
            .ok_or(Error::Unsupported("x86 instruction encoding"));
    }
    match mnemonic.as_str() {
        "nop" if opcode == 0 || opcode == opcode::NOP => encode_no_operands(operands, &[0x90]),
        "ret" | "retn" if opcode == 0 || opcode == opcode::RET => encode_ret(module, operands),
        "retf" if opcode == 0 || opcode == opcode::RETF => encode_retf(module, bitness, operands),
        "int3" if opcode == 0 || opcode == opcode::INT3 => encode_no_operands(operands, &[0xcc]),
        "syscall" if (opcode == 0 || opcode == opcode::SYSCALL) && bitness == 64 => {
            encode_no_operands(operands, &[0x0f, 0x05])
        }
        "ud2" if opcode == 0 || opcode == opcode::UD2 => {
            encode_no_operands(operands, &[0x0f, 0x0b])
        }
        "mov" => encode_mov(module, bitness, opcode, operands),
        _ => codec::encode_table_form(module, bitness, opcode, &mnemonic, operands)?
            .ok_or(Error::Unsupported("x86 instruction encoding")),
    }
}

fn encode_no_operands(operands: &[Operand], bytes: &[u8]) -> Result<Vec<u8>> {
    expect_operands(operands, 0, "x86 instruction operand form")?;
    Ok(bytes.to_vec())
}

fn encode_ret(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    match operands {
        [] => Ok(vec![0xc3]),
        [operand] => {
            let value = u16_operand(module, operand, "x86 ret immediate")?;
            let mut bytes = vec![0xc2];
            bytes.extend_from_slice(&value.to_le_bytes());
            Ok(bytes)
        }
        _ => Err(Error::Unsupported("x86 ret operand form")),
    }
}

fn encode_retf(module: &AsmModule, bitness: u32, operands: &[Operand]) -> Result<Vec<u8>> {
    if bitness == 64 {
        return Err(Error::Unsupported("x86 retf mode"));
    }
    match operands {
        [] => Ok(vec![0xcb]),
        [operand] => {
            let value = u16_operand(module, operand, "x86 retf immediate")?;
            let mut bytes = vec![0xca];
            bytes.extend_from_slice(&value.to_le_bytes());
            Ok(bytes)
        }
        _ => Err(Error::Unsupported("x86 retf operand form")),
    }
}

fn encode_mov(
    module: &AsmModule,
    bitness: u32,
    opcode_id: u32,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    let [first, second] = operands else {
        return Err(Error::Unsupported("x86 mov operand form"));
    };

    if (matches!(opcode_id, opcode::MOV_R64_RM64 | opcode::MOV_R64_IMM64)
        || (opcode_id == 0 && matches!(first, Operand::Register(_))))
        && let Operand::Register(register) = first
    {
        let core_res = if let Operand::Immediate(expr) | Operand::Expression(expr) = second {
            let value = u64::try_from(integer(expr)?)
                .map_err(|_| Error::ValueOutOfRange("x86 mov immediate"))?;
            encode_mov_reg_imm64(module, bitness, register, value)
        } else {
            encode_reg_rm(module, bitness, 0x8b, register, second)
        };
        if core_res.is_ok() || opcode_id != 0 {
            return core_res;
        }
    }

    if (opcode_id == opcode::MOV_RM64_R64
        || (opcode_id == 0 && matches!(first, Operand::Memory(_))))
        && let Operand::Register(register) = second
    {
        let core_res = encode_reg_rm(module, bitness, 0x89, register, first);
        if core_res.is_ok() || opcode_id != 0 {
            return core_res;
        }
    }

    if opcode_id == 0 {
        return codec::encode_table_form(module, bitness, 0, "mov", operands)?
            .ok_or(Error::Unsupported("x86 mov operand form"));
    }

    Err(Error::Unsupported("x86 mov operand form"))
}

fn encode_mov_reg_imm64(
    module: &AsmModule,
    bitness: u32,
    register: &Register,
    value: u64,
) -> Result<Vec<u8>> {
    if bitness != 64 {
        return Err(Error::Unsupported("x86 mov immediate mode"));
    }
    let register = x86_register(module, register)?;
    if register.class != RegisterClass::Gpr || register.width != 64 {
        return Err(Error::Unsupported("x86 mov immediate register"));
    }
    let mut bytes = Vec::new();
    push_rex(
        &mut bytes,
        RexBits::from_byte(0x40 | rex_flag(true, 0x08) | rex_flag(register.extended, 0x01)),
    );
    bytes.push(
        0xb8_u8
            .checked_add(register.low3)
            .ok_or(Error::ValueOutOfRange("x86 mov immediate register"))?,
    );
    bytes.extend_from_slice(&value.to_le_bytes());
    Ok(bytes)
}

fn encode_reg_rm(
    module: &AsmModule,
    bitness: u32,
    opcode_byte: u8,
    reg_operand: &Register,
    rm_operand: &Operand,
) -> Result<Vec<u8>> {
    if bitness != 64 {
        return Err(Error::Unsupported("x86 structured encoder mode"));
    }
    let reg = x86_register(module, reg_operand)?;
    if reg.class != RegisterClass::Gpr || reg.width != 64 {
        return Err(Error::Unsupported("x86 register operand"));
    }

    let encoded_rm = encode_rm_operand(module, rm_operand, 64)?;
    let mut bytes = Vec::new();
    push_rex(
        &mut bytes,
        RexBits::from_byte(
            0x40 | rex_flag(true, 0x08)
                | rex_flag(reg.extended, 0x04)
                | rex_flag(encoded_rm.index_ext, 0x02)
                | rex_flag(encoded_rm.base_ext, 0x01),
        ),
    );
    bytes.push(opcode_byte);
    bytes.push(modrm_byte(encoded_rm.mode, reg.low3, encoded_rm.rm));
    bytes.extend_from_slice(&encoded_rm.extra);
    Ok(bytes)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EncodedRm {
    pub(crate) mode: u8,
    pub(crate) rm: u8,
    pub(crate) base_ext: bool,
    pub(crate) index_ext: bool,
    pub(crate) extra: Vec<u8>,
}

pub(crate) fn encode_memory_operand_for_bitness(
    module: &AsmModule,
    memory: &MemoryOperand,
    bitness: u32,
) -> Result<EncodedRm> {
    match bitness {
        16 => encode_memory_operand_16(module, memory),
        32 => encode_memory_operand_32(module, memory),
        _ => encode_memory_operand(module, memory),
    }
}

fn optional_gpr_width(
    module: &AsmModule,
    register: Option<&Register>,
    width: u16,
) -> Result<Option<X86Register>> {
    register
        .map(|register| {
            let register = x86_register(module, register)?;
            if register.class != RegisterClass::Gpr || register.width != width || register.extended
            {
                return Err(Error::Unsupported("x86 memory register"));
            }
            Ok(register)
        })
        .transpose()
}

fn encode_memory_operand_32(module: &AsmModule, memory: &MemoryOperand) -> Result<EncodedRm> {
    let base = optional_gpr_width(module, memory.base.as_ref(), 32)?;
    let index = optional_gpr_width(module, memory.index.as_ref(), 32)?;
    if index.is_some_and(|register| register.low3 == 0b100) {
        return Err(Error::Unsupported("x86 esp cannot be a SIB index"));
    }
    if index.is_none() && memory.scale != 1 {
        return Err(Error::ValueOutOfRange("x86 memory scale"));
    }
    let displacement = memory_displacement(memory)?;
    let mut extra = Vec::new();

    if base.is_none() && index.is_none() {
        extra.extend_from_slice(&i32_bytes(displacement.unwrap_or(0), "x86 displacement")?);
        return Ok(EncodedRm {
            mode: 0,
            rm: 0b101,
            base_ext: false,
            index_ext: false,
            extra,
        });
    }

    if index.is_none() && base.is_some_and(|register| register.low3 != 0b100) {
        let base = base.ok_or(Error::Unsupported("x86 memory base"))?;
        let mode = displacement_mode(displacement, base.low3 == 0b101)?;
        let mut encoded = EncodedRm {
            mode,
            rm: base.low3,
            base_ext: false,
            index_ext: false,
            extra,
        };
        push_displacement(&mut encoded.extra, mode, displacement)?;
        return Ok(encoded);
    }

    if base.is_none() {
        let index_field = index.map_or(0b100, |register| register.low3);
        extra.push(sib_byte(scale_bits(memory.scale)?, index_field, 0b101));
        extra.extend_from_slice(&i32_bytes(displacement.unwrap_or(0), "x86 displacement")?);
        return Ok(EncodedRm {
            mode: 0,
            rm: 0b100,
            base_ext: false,
            index_ext: false,
            extra,
        });
    }

    let base = base.ok_or(Error::Unsupported("x86 memory base"))?;
    let mode = displacement_mode(displacement, base.low3 == 0b101)?;
    let index_field = index.map_or(0b100, |register| register.low3);
    extra.push(sib_byte(scale_bits(memory.scale)?, index_field, base.low3));
    push_displacement(&mut extra, mode, displacement)?;
    Ok(EncodedRm {
        mode,
        rm: 0b100,
        base_ext: false,
        index_ext: false,
        extra,
    })
}

fn i16_or_u16_bytes(value: i128, what: &'static str) -> Result<[u8; 2]> {
    if let Ok(v) = i16::try_from(value) {
        Ok(v.to_le_bytes())
    } else if let Ok(v) = u16::try_from(value) {
        Ok(v.to_le_bytes())
    } else {
        Err(Error::ValueOutOfRange(what))
    }
}

fn encode_memory_operand_16(module: &AsmModule, memory: &MemoryOperand) -> Result<EncodedRm> {
    if memory.scale != 1 {
        return Err(Error::ValueOutOfRange("x86 16-bit memory scale"));
    }
    let base = optional_gpr_width(module, memory.base.as_ref(), 16)?;
    let index = optional_gpr_width(module, memory.index.as_ref(), 16)?;
    let displacement = memory_displacement(memory)?;

    let (rm, force_disp) = match (base.map(|r| r.name), index.map(|r| r.name)) {
        (None, None) => {
            let extra =
                i16_or_u16_bytes(displacement.unwrap_or(0), "x86 16-bit displacement")?.to_vec();
            return Ok(EncodedRm {
                mode: 0,
                rm: 0b110,
                base_ext: false,
                index_ext: false,
                extra,
            });
        }
        (Some("bx"), Some("si")) | (Some("si"), Some("bx")) => (0, false),
        (Some("bx"), Some("di")) | (Some("di"), Some("bx")) => (1, false),
        (Some("bp"), Some("si")) | (Some("si"), Some("bp")) => (2, false),
        (Some("bp"), Some("di")) | (Some("di"), Some("bp")) => (3, false),
        (Some("si"), None) | (None, Some("si")) => (4, false),
        (Some("di"), None) | (None, Some("di")) => (5, false),
        (Some("bp"), None) | (None, Some("bp")) => (6, true),
        (Some("bx"), None) | (None, Some("bx")) => (7, false),
        _ => return Err(Error::Unsupported("x86 16-bit memory addressing mode")),
    };

    let mut extra = Vec::new();
    let mode = match displacement {
        None if force_disp => {
            extra.push(0);
            0b01
        }
        None => 0b00,
        Some(0) if !force_disp => 0b00,
        Some(value) => {
            if let Ok(v) = i8::try_from(value) {
                extra.push(v.to_le_bytes()[0]);
                0b01
            } else {
                extra.extend_from_slice(&i16_or_u16_bytes(value, "x86 16-bit displacement")?);
                0b10
            }
        }
    };
    Ok(EncodedRm {
        mode,
        rm,
        base_ext: false,
        index_ext: false,
        extra,
    })
}

fn encode_rm_operand(module: &AsmModule, operand: &Operand, width: u16) -> Result<EncodedRm> {
    match operand {
        Operand::Register(register) => {
            let register = x86_register(module, register)?;
            if register.class != RegisterClass::Gpr || register.width != width {
                return Err(Error::Unsupported("x86 register operand"));
            }
            Ok(EncodedRm {
                mode: 0b11,
                rm: register.low3,
                base_ext: register.extended,
                index_ext: false,
                extra: Vec::new(),
            })
        }
        Operand::Memory(memory) => encode_memory_operand(module, memory),
        _ => Err(Error::Unsupported("x86 r/m operand")),
    }
}

fn encode_memory_operand(module: &AsmModule, memory: &MemoryOperand) -> Result<EncodedRm> {
    if let Some(base) = memory.base.as_ref() {
        let base = x86_register(module, base)?;
        if base.class == RegisterClass::Ip {
            if base.name != "rip" || memory.index.is_some() || memory.scale != 1 {
                return Err(Error::Unsupported("x86 instruction-pointer memory operand"));
            }
            return Ok(EncodedRm {
                mode: 0,
                rm: 0b101,
                base_ext: false,
                index_ext: false,
                extra: i32_bytes(
                    memory_displacement(memory)?.unwrap_or(0),
                    "x86 displacement",
                )?
                .to_vec(),
            });
        }
    }
    let base = optional_gpr64(module, memory.base.as_ref())?;
    let index = optional_gpr64(module, memory.index.as_ref())?;
    if index.is_some_and(|register| register.low3 == 0b100 && !register.extended) {
        return Err(Error::Unsupported("x86 rsp cannot be a SIB index"));
    }
    if index.is_none() && memory.scale != 1 {
        return Err(Error::ValueOutOfRange("x86 memory scale"));
    }
    let displacement = memory_displacement(memory)?;
    let mut extra = Vec::new();

    if base.is_none() && index.is_none() {
        extra.push(sib_byte(scale_bits(memory.scale)?, 0b100, 0b101));
        extra.extend_from_slice(&i32_bytes(displacement.unwrap_or(0), "x86 displacement")?);
        return Ok(EncodedRm {
            mode: 0,
            rm: 0b100,
            base_ext: false,
            index_ext: false,
            extra,
        });
    }

    if index.is_none() && base.is_some_and(|register| register.low3 != 0b100) {
        let base = base.ok_or(Error::Unsupported("x86 memory base"))?;
        let mode = displacement_mode(displacement, base.low3 == 0b101)?;
        let mut encoded = EncodedRm {
            mode,
            rm: base.low3,
            base_ext: base.extended,
            index_ext: false,
            extra,
        };
        push_displacement(&mut encoded.extra, mode, displacement)?;
        return Ok(encoded);
    }

    if base.is_none() {
        let index_field = index.map_or(0b100, |register| register.low3);
        extra.push(sib_byte(scale_bits(memory.scale)?, index_field, 0b101));
        extra.extend_from_slice(&i32_bytes(displacement.unwrap_or(0), "x86 displacement")?);
        return Ok(EncodedRm {
            mode: 0,
            rm: 0b100,
            base_ext: false,
            index_ext: index.is_some_and(|register| register.extended),
            extra,
        });
    }

    let base = base.ok_or(Error::Unsupported("x86 memory base"))?;
    let base_field = base.low3;
    let mode = displacement_mode(displacement, base.low3 == 0b101)?;
    let index_field = index.map_or(0b100, |register| register.low3);
    extra.push(sib_byte(scale_bits(memory.scale)?, index_field, base_field));
    push_displacement(&mut extra, mode, displacement)?;
    Ok(EncodedRm {
        mode,
        rm: 0b100,
        base_ext: base.extended,
        index_ext: index.is_some_and(|register| register.extended),
        extra,
    })
}

fn optional_gpr64(module: &AsmModule, register: Option<&Register>) -> Result<Option<X86Register>> {
    register
        .map(|register| {
            let register = x86_register(module, register)?;
            if register.class != RegisterClass::Gpr || register.width != 64 {
                return Err(Error::Unsupported("x86 memory register"));
            }
            Ok(register)
        })
        .transpose()
}

fn displacement_mode(displacement: Option<i128>, force: bool) -> Result<u8> {
    match displacement {
        None if force => Ok(0b01),
        None => Ok(0b00),
        Some(value) if !force && value == 0 => Ok(0b00),
        Some(value) if i8::try_from(value).is_ok() => Ok(0b01),
        Some(value) => {
            let _ = i32::try_from(value).map_err(|_| Error::ValueOutOfRange("x86 displacement"))?;
            Ok(0b10)
        }
    }
}

fn push_displacement(bytes: &mut Vec<u8>, mode: u8, displacement: Option<i128>) -> Result<()> {
    let value = displacement.unwrap_or(0);
    match mode {
        0 => Ok(()),
        1 => {
            bytes.push(
                i8::try_from(value)
                    .map_err(|_| Error::ValueOutOfRange("x86 displacement"))?
                    .to_le_bytes()[0],
            );
            Ok(())
        }
        2 => {
            bytes.extend_from_slice(&i32_bytes(value, "x86 displacement")?);
            Ok(())
        }
        _ => Err(Error::Malformed("x86 displacement mode")),
    }
}

fn i32_bytes(value: i128, what: &'static str) -> Result<[u8; 4]> {
    Ok(i32::try_from(value)
        .map_err(|_| Error::ValueOutOfRange(what))?
        .to_le_bytes())
}

fn memory_displacement(memory: &MemoryOperand) -> Result<Option<i128>> {
    memory.displacement.as_ref().map(integer).transpose()
}

fn scale_bits(scale: u8) -> Result<u8> {
    match scale {
        1 => Ok(0),
        2 => Ok(1),
        4 => Ok(2),
        8 => Ok(3),
        _ => Err(Error::ValueOutOfRange("x86 memory scale")),
    }
}

const fn modrm_byte(mode: u8, reg: u8, rm: u8) -> u8 {
    (mode << 6) | ((reg & 0b111) << 3) | (rm & 0b111)
}

const fn sib_byte(scale: u8, index: u8, base: u8) -> u8 {
    ((scale & 0b11) << 6) | ((index & 0b111) << 3) | (base & 0b111)
}

fn push_rex(bytes: &mut Vec<u8>, rex: RexBits) {
    let rex = rex.byte();
    if rex != 0x40 {
        bytes.push(rex);
    }
}

fn decode_known_instruction(
    module: &mut AsmModule,
    bitness: u32,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let Some(decoded) = DecodedPrefix::parse(bytes, bitness) else {
        return Ok(None);
    };
    let Some(opcode_byte) = bytes.get(decoded.opcode_offset).copied() else {
        return Ok(None);
    };

    let core = match opcode_byte {
        0x90 if decoded.opcode_offset == 0 => decoded_simple(module, opcode::NOP, "nop", bytes, 1)?,
        0xc3 if decoded.opcode_offset == 0 => decoded_simple(module, opcode::RET, "ret", bytes, 1)?,
        0xcb if decoded.opcode_offset == 0 && bitness != 64 => {
            decoded_simple(module, opcode::RETF, "retf", bytes, 1)?
        }
        0xcc if decoded.opcode_offset == 0 => {
            decoded_simple(module, opcode::INT3, "int3", bytes, 1)?
        }
        0xc2 if decoded.opcode_offset == 0 => {
            decoded_ret_imm(module, opcode::RET, "ret", bytes, 1)?
        }
        0xca if decoded.opcode_offset == 0 && bitness != 64 => {
            decoded_ret_imm(module, opcode::RETF, "retf", bytes, 1)?
        }
        0x8b if bitness == 64 && decoded.opcode_offset == 1 && decoded.rex_w() => {
            let op = opcode::MOV_R64_RM64;
            decode_binary_rm_reg(module, &decoded, bytes, op, "mov", 64, OperandOrder::RegRm)?
        }
        0x89 if bitness == 64 && decoded.opcode_offset == 1 && decoded.rex_w() => {
            let op = opcode::MOV_RM64_R64;
            decode_binary_rm_reg(module, &decoded, bytes, op, "mov", 64, OperandOrder::RmReg)?
        }
        0xb8..=0xbf if bitness == 64 && decoded.opcode_offset == 1 && decoded.rex_w() => {
            decode_mov_reg_imm64(module, &decoded, bytes, opcode_byte)?
        }
        0x0f if decoded.opcode_offset == 0 => decode_two_byte_simple(module, bitness, bytes)?,
        _ => None,
    };
    if core.is_some() {
        return Ok(core);
    }
    codec::decode_table_form(module, bitness, bytes)
}

fn decode_two_byte_simple(
    module: &mut AsmModule,
    bitness: u32,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let Some(second) = bytes.get(1).copied() else {
        return Ok(None);
    };
    match second {
        0x05 if bitness == 64 => decoded_simple(module, opcode::SYSCALL, "syscall", bytes, 2),
        0x0b => decoded_simple(module, opcode::UD2, "ud2", bytes, 2),
        _ => Ok(None),
    }
}

fn decode_mov_reg_imm64(
    module: &mut AsmModule,
    prefix: &DecodedPrefix,
    bytes: &[u8],
    opcode_byte: u8,
) -> Result<Option<(Instruction, usize)>> {
    let immediate_offset = prefix.opcode_offset + 1;
    let Some(raw_immediate) = bytes.get(immediate_offset..immediate_offset + 8) else {
        return Ok(None);
    };
    let immediate = <[u8; 8]>::try_from(raw_immediate)
        .ok()
        .ok_or(Error::Malformed("x86 mov immediate"))?;
    let register_code = (opcode_byte - 0xb8) | (u8::from(prefix.rex_b()) << 3);
    let raw = byte_slice(bytes, 0, immediate_offset + 8)?;
    let mut instruction = decoded_instruction(module, opcode::MOV_R64_IMM64, "mov", raw)?;
    let register = register_operand(module, register_code, 64)?;
    instruction.operands.push(Operand::Register(register));
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(
            u64::from_le_bytes(immediate),
        ))));
    Ok(Some((instruction, immediate_offset + 8)))
}

fn decoded_simple(
    module: &mut AsmModule,
    opcode: u32,
    mnemonic: &str,
    bytes: &[u8],
    len: usize,
) -> Result<Option<(Instruction, usize)>> {
    let raw = byte_slice(bytes, 0, len)?;
    let instruction = decoded_instruction(module, opcode, mnemonic, raw)?;
    Ok(Some((instruction, len)))
}

fn decoded_ret_imm(
    module: &mut AsmModule,
    opcode: u32,
    mnemonic: &str,
    bytes: &[u8],
    offset: usize,
) -> Result<Option<(Instruction, usize)>> {
    let Some(raw_imm) = bytes.get(offset..offset.saturating_add(2)) else {
        return Ok(None);
    };
    let imm = <[u8; 2]>::try_from(raw_imm)
        .ok()
        .ok_or(Error::Malformed("x86 ret immediate"))?;
    let len = offset + 2;
    let mut instruction =
        decoded_instruction(module, opcode, mnemonic, byte_slice(bytes, 0, len)?)?;
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(
            u16::from_le_bytes(imm),
        ))));
    Ok(Some((instruction, len)))
}

#[derive(Debug, Clone, Copy)]
enum OperandOrder {
    RegRm,
    RmReg,
}

fn decode_binary_rm_reg(
    module: &mut AsmModule,
    prefix: &DecodedPrefix,
    bytes: &[u8],
    opcode: u32,
    mnemonic: &str,
    width: u16,
    order: OperandOrder,
) -> Result<Option<(Instruction, usize)>> {
    let modrm_offset = prefix.opcode_offset + 1;
    let Some(modrm) = bytes.get(modrm_offset).copied() else {
        return Ok(None);
    };
    let reg_code = ((modrm >> 3) & 0b111) | (u8::from(prefix.rex_r()) << 3);
    let reg = Operand::Register(register_operand(module, reg_code, width)?);
    let (rm, len) = decode_rm_operand(module, bytes, modrm_offset, width, prefix)?;
    let mut instruction =
        decoded_instruction(module, opcode, mnemonic, byte_slice(bytes, 0, len)?)?;
    match order {
        OperandOrder::RegRm => {
            instruction.operands.push(reg);
            instruction.operands.push(rm);
        }
        OperandOrder::RmReg => {
            instruction.operands.push(rm);
            instruction.operands.push(reg);
        }
    }
    Ok(Some((instruction, len)))
}

fn decode_rm_operand(
    module: &mut AsmModule,
    bytes: &[u8],
    modrm_offset: usize,
    width: u16,
    prefix: &DecodedPrefix,
) -> Result<(Operand, usize)> {
    let modrm = *bytes
        .get(modrm_offset)
        .ok_or(Error::Malformed("x86 modrm operand"))?;
    let mode = modrm >> 6;
    let rm_field = modrm & 0b111;
    let mut offset = modrm_offset + 1;
    if mode == 0b11 {
        let reg_code = rm_field | (u8::from(prefix.rex_b()) << 3);
        return Ok((
            Operand::Register(register_operand(module, reg_code, width)?),
            offset,
        ));
    }

    if prefix.bitness == 16 || prefix.address_override {
        return decode_rm16_operand(module, bytes, offset, mode, rm_field);
    }

    let mut memory = MemoryOperand::new();
    if rm_field == 0b100 {
        let sib = *bytes
            .get(offset)
            .ok_or(Error::Malformed("x86 sib operand"))?;
        offset += 1;
        let scale = 1_u8
            .checked_shl(u32::from(sib >> 6))
            .ok_or(Error::ValueOutOfRange("x86 sib scale"))?;
        memory.scale = scale;

        let index_code = ((sib >> 3) & 0b111) | (u8::from(prefix.rex_x()) << 3);
        if index_code != 0b100 {
            memory.index = Some(register_operand(module, index_code, 64)?);
        }

        let base_field = sib & 0b111;
        if !(mode == 0 && base_field == 0b101) {
            let base_code = base_field | (u8::from(prefix.rex_b()) << 3);
            memory.base = Some(register_operand(module, base_code, 64)?);
        }
        let disp_size = displacement_bytes(mode, base_field == 0b101)?;
        read_displacement(bytes, &mut offset, disp_size, &mut memory)?;
    } else {
        if mode == 0 && rm_field == 0b101 {
            memory.base = Some(register_by_name(module, "rip")?);
        } else {
            let base_code = rm_field | (u8::from(prefix.rex_b()) << 3);
            memory.base = Some(register_operand(module, base_code, 64)?);
        }
        let disp_size = displacement_bytes(mode, rm_field == 0b101)?;
        read_displacement(bytes, &mut offset, disp_size, &mut memory)?;
    }
    Ok((Operand::Memory(memory), offset))
}

#[expect(
    clippy::too_many_arguments,
    reason = "matches decoded ModRM/REX addressing inputs directly"
)]
pub(crate) fn decode_mem_operand(
    module: &mut AsmModule,
    bytes: &[u8],
    offset: &mut usize,
    bitness: u32,
    mode: u8,
    rm_field: u8,
    rex_b: bool,
    rex_x: bool,
) -> Result<Option<MemoryOperand>> {
    match bitness {
        16 => decode_mem16_operand(module, bytes, offset, mode, rm_field),
        32 => decode_mem32_operand(module, bytes, offset, mode, rm_field),
        _ => decode_mem64_operand(module, bytes, offset, mode, rm_field, rex_b, rex_x),
    }
}

fn decode_mem32_operand(
    module: &mut AsmModule,
    bytes: &[u8],
    offset: &mut usize,
    mode: u8,
    rm_field: u8,
) -> Result<Option<MemoryOperand>> {
    let mut memory = MemoryOperand::new();
    let mut cur = *offset;
    if rm_field == 0b100 {
        let Some(&sib) = bytes.get(cur) else {
            return Ok(None);
        };
        cur += 1;
        memory.scale = 1_u8
            .checked_shl(u32::from(sib >> 6))
            .ok_or(Error::ValueOutOfRange("x86 sib scale"))?;
        let index_code = (sib >> 3) & 0b111;
        if index_code != 0b100 {
            memory.index = Some(register_operand(module, index_code, 32)?);
        }
        let base_field = sib & 0b111;
        if !(mode == 0 && base_field == 0b101) {
            memory.base = Some(register_operand(module, base_field, 32)?);
        }
        let disp_size = displacement_bytes(mode, base_field == 0b101)?;
        if cur.saturating_add(disp_size) > bytes.len() {
            return Ok(None);
        }
        read_displacement(bytes, &mut cur, disp_size, &mut memory)?;
    } else {
        if !(mode == 0 && rm_field == 0b101) {
            memory.base = Some(register_operand(module, rm_field, 32)?);
        }
        let disp_size = displacement_bytes(mode, rm_field == 0b101)?;
        if cur.saturating_add(disp_size) > bytes.len() {
            return Ok(None);
        }
        read_displacement(bytes, &mut cur, disp_size, &mut memory)?;
    }
    *offset = cur;
    Ok(Some(memory))
}

fn decode_mem16_operand(
    module: &mut AsmModule,
    bytes: &[u8],
    offset: &mut usize,
    mode: u8,
    rm_field: u8,
) -> Result<Option<MemoryOperand>> {
    let disp_size = displacement_bytes_16(mode, rm_field == 6)?;
    if offset.saturating_add(disp_size) > bytes.len() {
        return Ok(None);
    }
    let (memory, next) = decode_rm16_memory(module, bytes, *offset, mode, rm_field)?;
    *offset = next;
    Ok(Some(memory))
}

fn decode_mem64_operand(
    module: &mut AsmModule,
    bytes: &[u8],
    offset: &mut usize,
    mode: u8,
    rm_field: u8,
    rex_b: bool,
    rex_x: bool,
) -> Result<Option<MemoryOperand>> {
    let mut memory = MemoryOperand::new();
    let mut cur = *offset;
    if rm_field == 0b100 {
        let Some(&sib) = bytes.get(cur) else {
            return Ok(None);
        };
        cur += 1;
        memory.scale = 1_u8
            .checked_shl(u32::from(sib >> 6))
            .ok_or(Error::ValueOutOfRange("x86 sib scale"))?;
        let index_code = ((sib >> 3) & 0b111) | (u8::from(rex_x) << 3);
        if index_code != 0b100 {
            memory.index = Some(register_operand(module, index_code, 64)?);
        }
        let base_field = sib & 0b111;
        if !(mode == 0 && base_field == 0b101) {
            let base_code = base_field | (u8::from(rex_b) << 3);
            memory.base = Some(register_operand(module, base_code, 64)?);
        }
        let disp_size = displacement_bytes(mode, base_field == 0b101)?;
        if cur.saturating_add(disp_size) > bytes.len() {
            return Ok(None);
        }
        read_displacement(bytes, &mut cur, disp_size, &mut memory)?;
    } else {
        if mode == 0 && rm_field == 0b101 {
            memory.base = Some(register_by_name(module, "rip")?);
        } else {
            let base_code = rm_field | (u8::from(rex_b) << 3);
            memory.base = Some(register_operand(module, base_code, 64)?);
        }
        let disp_size = displacement_bytes(mode, rm_field == 0b101)?;
        if cur.saturating_add(disp_size) > bytes.len() {
            return Ok(None);
        }
        read_displacement(bytes, &mut cur, disp_size, &mut memory)?;
    }
    *offset = cur;
    Ok(Some(memory))
}

fn decode_rm16_operand(
    module: &mut AsmModule,
    bytes: &[u8],
    offset: usize,
    mode: u8,
    rm_field: u8,
) -> Result<(Operand, usize)> {
    let (memory, next) = decode_rm16_memory(module, bytes, offset, mode, rm_field)?;
    Ok((Operand::Memory(memory), next))
}

fn decode_rm16_memory(
    module: &mut AsmModule,
    bytes: &[u8],
    mut offset: usize,
    mode: u8,
    rm_field: u8,
) -> Result<(MemoryOperand, usize)> {
    let mut memory = MemoryOperand::new();
    let (base, index) = match rm_field {
        0 => (Some("bx"), Some("si")),
        1 => (Some("bx"), Some("di")),
        2 => (Some("bp"), Some("si")),
        3 => (Some("bp"), Some("di")),
        4 => (Some("si"), None),
        5 => (Some("di"), None),
        6 if mode == 0 => (None, None),
        6 => (Some("bp"), None),
        7 => (Some("bx"), None),
        _ => return Err(Error::Malformed("x86 16-bit r/m operand")),
    };
    memory.base = match base {
        Some(name) => Some(register_by_name(module, name)?),
        None => None,
    };
    memory.index = match index {
        Some(name) => Some(register_by_name(module, name)?),
        None => None,
    };
    let disp_size = displacement_bytes_16(mode, rm_field == 6)?;
    read_displacement(bytes, &mut offset, disp_size, &mut memory)?;
    Ok((memory, offset))
}

fn displacement_bytes_16(mode: u8, no_base: bool) -> Result<usize> {
    match (mode, no_base) {
        (0, false) => Ok(0),
        (1, _) => Ok(1),
        (0, true) | (2, _) => Ok(2),
        _ => Err(Error::Malformed("x86 16-bit addressing mode")),
    }
}

fn displacement_bytes(mode: u8, no_base: bool) -> Result<usize> {
    match (mode, no_base) {
        (0, false) => Ok(0),
        (1, _) => Ok(1),
        (0, true) | (2, _) => Ok(4),
        _ => Err(Error::Malformed("x86 addressing mode")),
    }
}

fn read_displacement(
    bytes: &[u8],
    offset: &mut usize,
    size: usize,
    memory: &mut MemoryOperand,
) -> Result<()> {
    if size == 0 {
        return Ok(());
    }
    let raw = byte_slice(bytes, *offset, size)?;
    let value = match size {
        1 => {
            let byte = raw
                .first()
                .copied()
                .ok_or(Error::Malformed("x86 displacement"))?;
            i128::from(i8::from_le_bytes([byte]))
        }
        2 => i128::from(i16::from_le_bytes(
            <[u8; 2]>::try_from(raw)
                .ok()
                .ok_or(Error::Malformed("x86 displacement"))?,
        )),
        4 => i128::from(i32::from_le_bytes(
            <[u8; 4]>::try_from(raw)
                .ok()
                .ok_or(Error::Malformed("x86 displacement"))?,
        )),
        _ => return Err(Error::Malformed("x86 displacement")),
    };
    memory.displacement = Some(Expr::Integer(value));
    *offset = offset.saturating_add(size);
    Ok(())
}

fn decoded_instruction(
    module: &mut AsmModule,
    opcode: u32,
    mnemonic: &str,
    raw: &[u8],
) -> Result<Instruction> {
    let mut instruction = Instruction::new(opcode, module.intern(mnemonic)?);
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok(instruction)
}

fn decoded_raw(module: &mut AsmModule, raw: &[u8]) -> Result<Instruction> {
    let mut instruction = decoded_instruction(module, opcode::RAW, "insn", raw)?;
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: false,
    });
    instruction.features.push(module.intern("raw")?);
    for byte in raw {
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(i128::from(*byte))));
    }
    Ok(instruction)
}

fn encode_raw_instruction(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    if operands.is_empty() || operands.len() > MAX_X86_INSTRUCTION_LEN {
        return Err(Error::Malformed("x86 raw instruction"));
    }
    let mut bytes = Vec::with_capacity(operands.len());
    for operand in operands {
        bytes.push(u8_operand(module, operand, "x86 raw instruction")?);
    }
    Ok(bytes)
}

fn instruction_len(bytes: &[u8], bitness: u32) -> usize {
    let Some(prefix) = DecodedPrefix::parse(bytes, bitness) else {
        return 0;
    };
    let Some(opcode) = bytes.get(prefix.opcode_offset).copied() else {
        return 0;
    };

    let len = if matches!(opcode, 0xc4 | 0xc5 | 0x62) {
        vector_instruction_len(bytes, prefix.opcode_offset)
    } else if opcode == 0x0f {
        escaped_instruction_len(bytes, prefix.opcode_offset + 1, prefix.operand_size())
    } else {
        let layout = primary_layout(opcode, prefix.operand_size(), prefix.address_size());
        layout_len(bytes, prefix.opcode_offset + 1, layout)
    };
    if len == 0 { 1 } else { len }
}

fn vector_instruction_len(bytes: &[u8], offset: usize) -> usize {
    let prefix_len = match bytes.get(offset).copied() {
        Some(0xc5) => 2,
        Some(0xc4 | 0x8f) => 3,
        Some(0x62) => 4,
        _ => return 1,
    };
    let opcode_offset = offset + prefix_len;
    let Some(opcode) = bytes.get(opcode_offset).copied() else {
        return 0;
    };
    let imm = usize::from(vector_opcode_has_imm(opcode));
    layout_len(
        bytes,
        opcode_offset + 1,
        X86Layout {
            modrm: true,
            imm,
            moffs: 0,
        },
    )
}

fn escaped_instruction_len(bytes: &[u8], offset: usize, operand_size: usize) -> usize {
    let Some(opcode) = bytes.get(offset).copied() else {
        return 0;
    };
    if opcode == 0x38 {
        let Some(second) = bytes.get(offset + 1).copied() else {
            return 0;
        };
        return layout_len(bytes, offset + 2, map38_layout(second));
    }
    if opcode == 0x3a {
        let Some(second) = bytes.get(offset + 1).copied() else {
            return 0;
        };
        return layout_len(bytes, offset + 2, map3a_layout(second));
    }
    layout_len(bytes, offset + 1, map0f_layout(opcode, operand_size))
}

#[derive(Debug, Clone, Copy)]
struct X86Layout {
    modrm: bool,
    imm: usize,
    moffs: usize,
}

fn layout_len(bytes: &[u8], mut offset: usize, layout: X86Layout) -> usize {
    offset = match offset.checked_add(layout.moffs) {
        Some(offset) => offset,
        None => return 0,
    };
    if layout.modrm {
        let Some(modrm) = bytes.get(offset).copied() else {
            return 0;
        };
        offset += 1;
        let mode = modrm >> 6;
        let rm = modrm & 0b111;
        if mode != 0b11 && rm == 0b100 {
            let Some(sib) = bytes.get(offset).copied() else {
                return 0;
            };
            offset += 1;
            let base = sib & 0b111;
            offset = offset.saturating_add(displacement_len(mode, base == 0b101));
        } else if mode != 0b11 {
            offset = offset.saturating_add(displacement_len(mode, rm == 0b101));
        }
    }
    offset
        .checked_add(layout.imm)
        .filter(|len| *len <= bytes.len())
        .unwrap_or(0)
}

const fn displacement_len(mode: u8, no_base: bool) -> usize {
    match mode {
        1 => 1,
        2 => 4,
        0 if no_base => 4,
        _ => 0,
    }
}

const fn no_operands() -> X86Layout {
    X86Layout {
        modrm: false,
        imm: 0,
        moffs: 0,
    }
}

const fn modrm() -> X86Layout {
    X86Layout {
        modrm: true,
        imm: 0,
        moffs: 0,
    }
}

const fn imm(imm: usize) -> X86Layout {
    X86Layout {
        modrm: false,
        imm,
        moffs: 0,
    }
}

const fn modrm_imm(imm: usize) -> X86Layout {
    X86Layout {
        modrm: true,
        imm,
        moffs: 0,
    }
}

const fn moffs(size: usize) -> X86Layout {
    X86Layout {
        modrm: false,
        imm: 0,
        moffs: size,
    }
}

fn primary_layout(opcode: u8, operand_size: usize, address_size: usize) -> X86Layout {
    let imm32_size = operand_size.min(4);
    match opcode {
        0x00..=0x03
        | 0x08..=0x0b
        | 0x10..=0x13
        | 0x18..=0x1b
        | 0x20..=0x23
        | 0x28..=0x2b
        | 0x30..=0x33
        | 0x38..=0x3b
        | 0x62
        | 0x63
        | 0x69
        | 0x6b
        | 0x80..=0x83
        | 0x84..=0x8f
        | 0xc0
        | 0xc1
        | 0xc4
        | 0xc5
        | 0xc6
        | 0xc7
        | 0xd0..=0xd3
        | 0xd8..=0xdf
        | 0xf6
        | 0xf7
        | 0xfe
        | 0xff => grouped_primary_layout(opcode, imm32_size),
        0x04
        | 0x0c
        | 0x14
        | 0x1c
        | 0x24
        | 0x2c
        | 0x34
        | 0x3c
        | 0x6a
        | 0xa8
        | 0xb0..=0xb7
        | 0xcd
        | 0xd4
        | 0xd5
        | 0xe0..=0xe3
        | 0xe4..=0xe7
        | 0xeb => imm(1),
        0x05 | 0x0d | 0x15 | 0x1d | 0x25 | 0x2d | 0x35 | 0x3d | 0x68 | 0xa9 | 0xe8 | 0xe9 => {
            imm(imm32_size)
        }
        0xb8..=0xbf => imm(operand_size),
        0xa0..=0xa3 => moffs(address_size),
        0xc2 | 0xca => imm(2),
        0xc8 => imm(3),
        0xea | 0x9a => imm(imm32_size + 2),
        _ => no_operands(),
    }
}

fn grouped_primary_layout(opcode: u8, operand_size: usize) -> X86Layout {
    let imm32_size = operand_size.min(4);
    match opcode {
        0x6b | 0x80 | 0x82 | 0x83 | 0xc0 | 0xc1 | 0xc6 => modrm_imm(1),
        0x69 | 0x81 | 0xc7 => modrm_imm(imm32_size),
        _ => modrm(),
    }
}

fn map0f_layout(opcode: u8, operand_size: usize) -> X86Layout {
    let imm32_size = operand_size.min(4);
    match opcode {
        0x00..=0x03
        | 0x10..=0x1f
        | 0x20..=0x24
        | 0x26
        | 0x28..=0x2f
        | 0x38
        | 0x3a
        | 0x40..=0x4f
        | 0x50..=0x7f
        | 0x90..=0x9f
        | 0xa3..=0xa5
        | 0xab
        | 0xac
        | 0xad
        | 0xae
        | 0xaf
        | 0xb0..=0xb7
        | 0xba
        | 0xbb..=0xbf
        | 0xc0..=0xc7
        | 0xd0..=0xff => grouped_map0f_layout(opcode),
        0x05 | 0x06 | 0x07 | 0x08 | 0x09 | 0x0b | 0x30..=0x37 | 0xa0..=0xa2 | 0xa8..=0xaa => {
            no_operands()
        }
        0x80..=0x8f => imm(imm32_size),
        _ => no_operands(),
    }
}

fn grouped_map0f_layout(opcode: u8) -> X86Layout {
    match opcode {
        0x70 | 0x71..=0x73 | 0xa4 | 0xac | 0xba | 0xc2 | 0xc4..=0xc6 => modrm_imm(1),
        _ => modrm(),
    }
}

fn map38_layout(opcode: u8) -> X86Layout {
    match opcode {
        0xf0 | 0xf1 => no_operands(),
        _ => modrm(),
    }
}

fn map3a_layout(_opcode: u8) -> X86Layout {
    modrm_imm(1)
}

fn vector_opcode_has_imm(opcode: u8) -> bool {
    matches!(
        opcode,
        0x0a | 0x0b | 0x0c | 0x0d | 0x0e | 0x0f | 0x14 | 0x15 | 0x16 | 0x17 | 0x20..=0x23
            | 0x38..=0x3f | 0x4a | 0x4b | 0x4c | 0x4d | 0x4e | 0x4f | 0x70 | 0x71 | 0x72
            | 0x73 | 0xc2 | 0xc4 | 0xc5 | 0xc6 | 0xcc | 0xce | 0xdf
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DecodedPrefix {
    bitness: u32,
    opcode_offset: usize,
    operand_override: bool,
    address_override: bool,
    rex: RexBits,
}

impl DecodedPrefix {
    fn parse(bytes: &[u8], bitness: u32) -> Option<Self> {
        let mut offset = 0_usize;
        let mut operand_override = false;
        let mut address_override = false;
        let mut rex = 0_u8;
        while offset < bytes.len() {
            let byte = *bytes.get(offset)?;
            match byte {
                0xf0 | 0xf2 | 0xf3 | 0x2e | 0x36 | 0x3e | 0x26 | 0x64 | 0x65 => offset += 1,
                0x66 => {
                    operand_override = true;
                    offset += 1;
                }
                0x67 => {
                    address_override = true;
                    offset += 1;
                }
                0x40..=0x4f if bitness == 64 => {
                    rex = byte;
                    offset += 1;
                }
                _ => break,
            }
            if offset >= MAX_X86_INSTRUCTION_LEN {
                return None;
            }
        }
        Some(Self {
            bitness,
            opcode_offset: offset,
            operand_override,
            address_override,
            rex: RexBits(rex),
        })
    }

    const fn operand_size(self) -> usize {
        match (self.bitness, self.rex_w(), self.operand_override) {
            (64, true, _) => 8,
            (16, false, false) | (_, false, true) => 2,
            _ => 4,
        }
    }

    const fn address_size(self) -> usize {
        match (self.bitness, self.address_override) {
            (16, false) | (32, true) => 2,
            (16 | 64, true) | (32, false) => 4,
            _ => 8,
        }
    }

    const fn rex_w(self) -> bool {
        self.rex.w()
    }

    const fn rex_r(self) -> bool {
        self.rex.r()
    }

    const fn rex_x(self) -> bool {
        self.rex.x()
    }

    const fn rex_b(self) -> bool {
        self.rex.b()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RexBits(u8);

impl RexBits {
    const fn from_byte(byte: u8) -> Self {
        Self(byte)
    }

    const fn byte(self) -> u8 {
        self.0
    }

    const fn w(self) -> bool {
        self.0 & 0b1000 != 0
    }

    const fn r(self) -> bool {
        self.0 & 0b0100 != 0
    }

    const fn x(self) -> bool {
        self.0 & 0b0010 != 0
    }

    const fn b(self) -> bool {
        self.0 & 0b0001 != 0
    }
}

const fn rex_flag(enabled: bool, bit: u8) -> u8 {
    if enabled { bit } else { 0 }
}

fn bitness(module: &AsmModule) -> Result<u32> {
    if let Some(mode) = module.target().mode {
        match module.resolve(mode)? {
            "x86_16" | "i8086" | "8086" | "real" => return Ok(16),
            "x86_32" | "i386" | "i486" | "i586" | "i686" => return Ok(32),
            "x86_64" | "amd64" | "long" => return Ok(64),
            _ => return Err(Error::Unsupported("x86 mode")),
        }
    }

    if module.target().spec.map(|spec| spec.arch) == Some(Architecture::X86) {
        Ok(32)
    } else {
        Ok(64)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegisterClass {
    Gpr,
    Segment,
    Vector,
    Mask,
    Control,
    Debug,
    Test,
    Fpu,
    Mmx,
    Bounds,
    Tile,
    Ip,
}

impl RegisterClass {
    const fn name(self) -> &'static str {
        match self {
            Self::Gpr => "gpr",
            Self::Segment => "segment",
            Self::Vector => "vector",
            Self::Mask => "mask",
            Self::Control => "control",
            Self::Debug => "debug",
            Self::Test => "test",
            Self::Fpu => "fpu",
            Self::Mmx => "mmx",
            Self::Bounds => "bounds",
            Self::Tile => "tile",
            Self::Ip => "ip",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct X86Register {
    name: &'static str,
    class: RegisterClass,
    low3: u8,
    extended: bool,
    width: u16,
    index: u16,
}

fn x86_register(module: &AsmModule, register: &Register) -> Result<X86Register> {
    let name = module.resolve(register.name)?;
    let by_name = register_info(name).ok_or(Error::Unsupported("x86 register"))?;
    if register.index.is_some_and(|index| index != by_name.index) {
        return Err(Error::Unsupported("x86 register name/index mismatch"));
    }
    if let Some(class) = register.class
        && module.resolve(class)? != by_name.class.name()
    {
        return Err(Error::Unsupported("x86 register class"));
    }
    Ok(by_name)
}

pub(crate) fn register_operand(module: &mut AsmModule, code: u8, width: u16) -> Result<Register> {
    let register = gpr_by_code(code, width).ok_or(Error::Unsupported("x86 decoded register"))?;
    stratum_register(module, register)
}

fn register_by_name(module: &mut AsmModule, name: &str) -> Result<Register> {
    let register = register_info(name).ok_or(Error::Unsupported("x86 decoded register"))?;
    stratum_register(module, register)
}

fn stratum_register(module: &mut AsmModule, register: X86Register) -> Result<Register> {
    Ok(Register {
        name: module.intern(register.name)?,
        class: Some(module.intern(register.class.name())?),
        index: Some(register.index),
    })
}

#[cfg(test)]
fn register_by_index(index: u16) -> Option<X86Register> {
    let mut current = 0_u16;
    for register in REGISTER_TABLE {
        if current == index {
            return Some(*register);
        }
        current = current.checked_add(1)?;
    }
    None
}

fn register_info(name: &str) -> Option<X86Register> {
    let lower = lower_ascii(name);
    REGISTER_TABLE
        .iter()
        .copied()
        .find(|register| register.name == lower.as_str())
}

fn gpr_by_code(code: u8, width: u16) -> Option<X86Register> {
    REGISTER_TABLE.iter().copied().find(|register| {
        register.class == RegisterClass::Gpr && register.width == width && register.code() == code
    })
}

impl X86Register {
    const fn code(self) -> u8 {
        self.low3 | ((if self.extended { 1 } else { 0 }) << 3)
    }
}

macro_rules! reg {
    ($name:literal, $class:ident, $low3:expr, $extended:expr, $width:expr, $index:expr) => {
        X86Register {
            name: $name,
            class: RegisterClass::$class,
            low3: $low3,
            extended: $extended,
            width: $width,
            index: $index,
        }
    };
}

const REGISTER_TABLE: &[X86Register] = &[
    reg!("al", Gpr, 0, false, 8, 0),
    reg!("cl", Gpr, 1, false, 8, 1),
    reg!("dl", Gpr, 2, false, 8, 2),
    reg!("bl", Gpr, 3, false, 8, 3),
    reg!("spl", Gpr, 4, false, 8, 4),
    reg!("bpl", Gpr, 5, false, 8, 5),
    reg!("sil", Gpr, 6, false, 8, 6),
    reg!("dil", Gpr, 7, false, 8, 7),
    reg!("r8b", Gpr, 0, true, 8, 8),
    reg!("r9b", Gpr, 1, true, 8, 9),
    reg!("r10b", Gpr, 2, true, 8, 10),
    reg!("r11b", Gpr, 3, true, 8, 11),
    reg!("r12b", Gpr, 4, true, 8, 12),
    reg!("r13b", Gpr, 5, true, 8, 13),
    reg!("r14b", Gpr, 6, true, 8, 14),
    reg!("r15b", Gpr, 7, true, 8, 15),
    reg!("ax", Gpr, 0, false, 16, 16),
    reg!("cx", Gpr, 1, false, 16, 17),
    reg!("dx", Gpr, 2, false, 16, 18),
    reg!("bx", Gpr, 3, false, 16, 19),
    reg!("sp", Gpr, 4, false, 16, 20),
    reg!("bp", Gpr, 5, false, 16, 21),
    reg!("si", Gpr, 6, false, 16, 22),
    reg!("di", Gpr, 7, false, 16, 23),
    reg!("r8w", Gpr, 0, true, 16, 24),
    reg!("r9w", Gpr, 1, true, 16, 25),
    reg!("r10w", Gpr, 2, true, 16, 26),
    reg!("r11w", Gpr, 3, true, 16, 27),
    reg!("r12w", Gpr, 4, true, 16, 28),
    reg!("r13w", Gpr, 5, true, 16, 29),
    reg!("r14w", Gpr, 6, true, 16, 30),
    reg!("r15w", Gpr, 7, true, 16, 31),
    reg!("eax", Gpr, 0, false, 32, 32),
    reg!("ecx", Gpr, 1, false, 32, 33),
    reg!("edx", Gpr, 2, false, 32, 34),
    reg!("ebx", Gpr, 3, false, 32, 35),
    reg!("esp", Gpr, 4, false, 32, 36),
    reg!("ebp", Gpr, 5, false, 32, 37),
    reg!("esi", Gpr, 6, false, 32, 38),
    reg!("edi", Gpr, 7, false, 32, 39),
    reg!("r8d", Gpr, 0, true, 32, 40),
    reg!("r9d", Gpr, 1, true, 32, 41),
    reg!("r10d", Gpr, 2, true, 32, 42),
    reg!("r11d", Gpr, 3, true, 32, 43),
    reg!("r12d", Gpr, 4, true, 32, 44),
    reg!("r13d", Gpr, 5, true, 32, 45),
    reg!("r14d", Gpr, 6, true, 32, 46),
    reg!("r15d", Gpr, 7, true, 32, 47),
    reg!("rax", Gpr, 0, false, 64, 48),
    reg!("rcx", Gpr, 1, false, 64, 49),
    reg!("rdx", Gpr, 2, false, 64, 50),
    reg!("rbx", Gpr, 3, false, 64, 51),
    reg!("rsp", Gpr, 4, false, 64, 52),
    reg!("rbp", Gpr, 5, false, 64, 53),
    reg!("rsi", Gpr, 6, false, 64, 54),
    reg!("rdi", Gpr, 7, false, 64, 55),
    reg!("r8", Gpr, 0, true, 64, 56),
    reg!("r9", Gpr, 1, true, 64, 57),
    reg!("r10", Gpr, 2, true, 64, 58),
    reg!("r11", Gpr, 3, true, 64, 59),
    reg!("r12", Gpr, 4, true, 64, 60),
    reg!("r13", Gpr, 5, true, 64, 61),
    reg!("r14", Gpr, 6, true, 64, 62),
    reg!("r15", Gpr, 7, true, 64, 63),
    reg!("rip", Ip, 0, false, 64, 64),
    reg!("eip", Ip, 0, false, 32, 65),
    reg!("ip", Ip, 0, false, 16, 66),
    reg!("es", Segment, 0, false, 16, 67),
    reg!("cs", Segment, 1, false, 16, 68),
    reg!("ss", Segment, 2, false, 16, 69),
    reg!("ds", Segment, 3, false, 16, 70),
    reg!("fs", Segment, 4, false, 16, 71),
    reg!("gs", Segment, 5, false, 16, 72),
    reg!("xmm0", Vector, 0, false, 128, 73),
    reg!("ymm0", Vector, 0, false, 256, 74),
    reg!("zmm0", Vector, 0, false, 512, 75),
    reg!("k0", Mask, 0, false, 64, 76),
    reg!("k1", Mask, 1, false, 64, 77),
    reg!("cr0", Control, 0, false, 64, 78),
    reg!("dr0", Debug, 0, false, 64, 79),
    reg!("tr0", Test, 0, false, 64, 80),
    reg!("st0", Fpu, 0, false, 80, 81),
    reg!("mm0", Mmx, 0, false, 64, 82),
    reg!("bnd0", Bounds, 0, false, 128, 83),
    reg!("tmm0", Tile, 0, false, 8192, 84),
];

fn expect_operands(operands: &[Operand], expected: usize, what: &'static str) -> Result<()> {
    if operands.len() == expected {
        Ok(())
    } else {
        Err(Error::Unsupported(what))
    }
}

fn u8_operand(module: &AsmModule, operand: &Operand, what: &'static str) -> Result<u8> {
    u8::try_from(operand_integer(module, operand)?).map_err(|_| Error::ValueOutOfRange(what))
}

fn u16_operand(module: &AsmModule, operand: &Operand, what: &'static str) -> Result<u16> {
    u16::try_from(operand_integer(module, operand)?).map_err(|_| Error::ValueOutOfRange(what))
}

fn operand_integer(module: &AsmModule, operand: &Operand) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => integer(expr),
        Operand::Opaque(symbol) => module
            .resolve(*symbol)?
            .parse::<i128>()
            .map_err(|_| Error::Unsupported("x86 integer operand")),
        _ => Err(Error::Unsupported("x86 integer operand")),
    }
}

fn integer(expr: &Expr) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        _ => Err(Error::Unsupported("x86 integer expression")),
    }
}

fn byte_slice(bytes: &[u8], offset: usize, len: usize) -> Result<&[u8]> {
    let end = offset
        .checked_add(len)
        .ok_or(Error::ValueOutOfRange("x86 byte slice"))?;
    bytes
        .get(offset..end)
        .ok_or(Error::Malformed("x86 byte slice"))
}

fn canonical_mnemonic(mnemonic: &str) -> String {
    lower_ascii(mnemonic)
}

fn lower_ascii(text: &str) -> String {
    let mut lowered = String::from(text);
    lowered.make_ascii_lowercase();
    lowered
}

fn is_raw_mnemonic(mnemonic: &str) -> bool {
    matches!(
        canonical_mnemonic(mnemonic).as_str(),
        "insn" | ".inst" | ".byte" | ".db"
    )
}

#[cfg(test)]
mod tests {
    use super::{backend, bitness, opcode};
    use alloc::vec;
    use alloc::vec::Vec;
    use stratum_asm::{
        AsmModule, AsmTarget, Expr, Instruction, InstructionEncoding, IsaFamily, MemoryOperand,
        Operand, Register, TargetBackend,
    };
    use stratum_oir::{Endianness, PtrWidth, TargetSpec};

    #[cfg(coverage)]
    fn must_result<T, E>(result: Result<T, E>) -> T {
        result.ok().unwrap()
    }

    #[cfg(not(coverage))]
    fn must_result<T, E>(result: Result<T, E>) -> T {
        match result {
            Ok(value) => value,
            Err(_) => std::process::abort(),
        }
    }

    #[cfg(coverage)]
    fn some_option<T>(option: Option<T>) -> T {
        option.unwrap()
    }

    #[cfg(not(coverage))]
    fn some_option<T>(option: Option<T>) -> T {
        match option {
            Some(value) => value,
            None => std::process::abort(),
        }
    }

    macro_rules! must {
        ($result:expr $(,)?) => {
            must_result($result)
        };
    }

    macro_rules! some {
        ($option:expr $(,)?) => {
            some_option($option)
        };
    }

    fn reg(module: &mut AsmModule, name: &str) -> Register {
        Register {
            name: must!(module.intern(name)),
            class: None,
            index: None,
        }
    }

    fn imm(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }

    fn form_by_id(opcode_id: u32) -> &'static crate::table::InstructionForm {
        let index = must!(usize::try_from(opcode_id - 100));
        some!(crate::table::FORMS.get(index))
    }

    fn x86_16_module() -> AsmModule {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::X86));
        let mode = must!(module.intern("x86_16"));
        module.target_mut().mode = Some(mode);
        module
    }

    fn cache_free_roundtrip(module: &mut AsmModule, instruction: &Instruction) -> Vec<u8> {
        let bytes = must!(backend().encode_instruction(module, instruction));
        let (mut decoded, consumed) = some!(must!(backend().decode_instruction(module, &bytes)));
        assert_eq!(consumed, bytes.len());
        decoded.encoding = None;
        assert_eq!(must!(backend().encode_instruction(module, &decoded)), bytes);
        bytes
    }

    #[test]
    fn declared_core_and_static_inventory_match_form_count() {
        const {
            assert!(super::INSTRUCTION_FORMS >= 5108);
            assert!(super::table::FORMS.len() >= 5094);
        }
        assert_eq!(super::INSTRUCTIONS.len(), super::INSTRUCTION_FORMS);
        assert_eq!(some!(super::INSTRUCTIONS.first()).opcode, opcode::RAW);
        assert_eq!(some!(super::INSTRUCTIONS.get(1)).opcode, opcode::NOP);
        assert_eq!(some!(super::INSTRUCTIONS.get(1)).mnemonic, "nop");
        assert_eq!(some!(super::INSTRUCTIONS.get(7)).opcode, opcode::SYSCALL);
        assert_eq!(some!(super::INSTRUCTIONS.get(8)).opcode, opcode::UD2);
        for (idx, form) in crate::table::FORMS.iter().enumerate() {
            assert_eq!(form.opcode_id, 100 + must!(u32::try_from(idx)));
            if form.encoding == crate::table::ENCODING_FIXED {
                assert!(form.mod_c <= 1);
                if form.rex_w != 0 {
                    assert_eq!(form.modes, 0b100);
                }
            }
            if form.encoding == crate::table::ENCODING_EVEX {
                assert_eq!(form.modes, 0b100);
            }
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one proof enumerates all declared selector families and address boundaries"
    )]
    fn every_declared_selector_and_canonical_address_round_trips_cache_free() {
        const GPR64: &[&str] = &[
            "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11",
            "r12", "r13", "r14", "r15",
        ];

        for mut module in [
            x86_16_module(),
            AsmModule::from_target_spec(TargetSpec::x86()),
            AsmModule::from_target_spec(TargetSpec::x86_64()),
        ] {
            for (opcode, mnemonic) in [
                (opcode::NOP, "nop"),
                (opcode::RET, "ret"),
                (opcode::INT3, "int3"),
                (opcode::UD2, "ud2"),
            ] {
                let mnemonic = must!(module.intern(mnemonic));
                let instruction = Instruction::new(opcode, mnemonic);
                let _bytes = cache_free_roundtrip(&mut module, &instruction);
            }
        }

        for mut module in [
            x86_16_module(),
            AsmModule::from_target_spec(TargetSpec::x86()),
        ] {
            let retf = must!(module.intern("retf"));
            let instruction = Instruction::new(opcode::RETF, retf);
            let _bytes = cache_free_roundtrip(&mut module, &instruction);
        }

        let mut mode64 = AsmModule::from_target_spec(TargetSpec::x86_64());
        let syscall = must!(mode64.intern("syscall"));
        let syscall = Instruction::new(opcode::SYSCALL, syscall);
        let _bytes = cache_free_roundtrip(&mut mode64, &syscall);
        let retf = must!(mode64.intern("retf"));
        assert!(
            backend()
                .encode_instruction(&mode64, &Instruction::new(opcode::RETF, retf))
                .is_err()
        );

        let mut mode32 = AsmModule::from_target_spec(TargetSpec::x86());
        let syscall = must!(mode32.intern("syscall"));
        assert!(
            backend()
                .encode_instruction(&mode32, &Instruction::new(opcode::SYSCALL, syscall))
                .is_err()
        );
        let (raw_syscall, _) = some!(must!(
            backend().decode_instruction(&mut mode32, &[0x0f, 0x05])
        ));
        assert_eq!(must!(mode32.resolve(raw_syscall.mnemonic)), "insn");

        for mut module in [
            x86_16_module(),
            AsmModule::from_target_spec(TargetSpec::x86()),
            AsmModule::from_target_spec(TargetSpec::x86_64()),
        ] {
            let ret = must!(module.intern("ret"));
            for value in 0..=u16::MAX {
                let mut instruction = Instruction::new(opcode::RET, ret);
                instruction
                    .operands
                    .push(Operand::Immediate(Expr::Integer(i128::from(value))));
                let _bytes = cache_free_roundtrip(&mut module, &instruction);
            }
        }

        for mut module in [
            x86_16_module(),
            AsmModule::from_target_spec(TargetSpec::x86()),
        ] {
            let retf = must!(module.intern("retf"));
            for value in 0..=u16::MAX {
                let mut instruction = Instruction::new(opcode::RETF, retf);
                instruction
                    .operands
                    .push(Operand::Immediate(Expr::Integer(i128::from(value))));
                let _bytes = cache_free_roundtrip(&mut module, &instruction);
            }
        }

        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let mov = must!(module.intern("mov"));
        for destination in GPR64 {
            for source in GPR64 {
                for opcode in [opcode::MOV_R64_RM64, opcode::MOV_RM64_R64] {
                    let mut instruction = Instruction::new(opcode, mov);
                    instruction
                        .operands
                        .push(Operand::Register(reg(&mut module, destination)));
                    instruction
                        .operands
                        .push(Operand::Register(reg(&mut module, source)));
                    let _bytes = cache_free_roundtrip(&mut module, &instruction);
                }
            }
        }

        for destination in GPR64 {
            for value in [0_u64, 1, u64::from(u32::MAX), u64::MAX] {
                let mut instruction = Instruction::new(opcode::MOV_R64_IMM64, mov);
                instruction
                    .operands
                    .push(Operand::Register(reg(&mut module, destination)));
                instruction
                    .operands
                    .push(Operand::Immediate(Expr::Integer(i128::from(value))));
                let _bytes = cache_free_roundtrip(&mut module, &instruction);
            }
        }

        let destination = reg(&mut module, "r15");
        for base_name in GPR64 {
            for index_name in GPR64.iter().copied().filter(|name| *name != "rsp") {
                for scale in [1, 2, 4, 8] {
                    for displacement in
                        [None, Some(-129), Some(-128), Some(0), Some(127), Some(128)]
                    {
                        let mut memory = MemoryOperand::new();
                        memory.base = Some(reg(&mut module, base_name));
                        memory.index = Some(reg(&mut module, index_name));
                        memory.scale = scale;
                        memory.displacement = displacement.map(Expr::Integer);
                        for opcode in [opcode::MOV_R64_RM64, opcode::MOV_RM64_R64] {
                            let mut instruction = Instruction::new(opcode, mov);
                            if opcode == opcode::MOV_R64_RM64 {
                                instruction.operands.push(Operand::Register(destination));
                                instruction.operands.push(Operand::Memory(memory.clone()));
                            } else {
                                instruction.operands.push(Operand::Memory(memory.clone()));
                                instruction.operands.push(Operand::Register(destination));
                            }
                            let _bytes = cache_free_roundtrip(&mut module, &instruction);
                        }
                    }
                }
            }
        }

        for (base_name, displacement) in
            [("rip", i128::from(i32::MIN)), ("rip", i128::from(i32::MAX))]
        {
            let mut memory = MemoryOperand::new();
            memory.base = Some(reg(&mut module, base_name));
            memory.displacement = Some(Expr::Integer(displacement));
            let mut instruction = Instruction::new(opcode::MOV_R64_RM64, mov);
            instruction.operands.push(Operand::Register(destination));
            instruction.operands.push(Operand::Memory(memory));
            let _bytes = cache_free_roundtrip(&mut module, &instruction);
        }
    }

    #[test]
    fn target_mode_selects_16_bit_decoder() {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::X86));
        let mode = must!(module.intern("x86_16"));
        module.target_mut().mode = Some(mode);
        assert_eq!(must!(bitness(&module)), 16);

        let (decoded, len) = some!(must!(
            backend().decode_instruction(&mut module, &[0xc2, 0x34, 0x12]),
        ));
        assert_eq!(len, 3);
        assert_eq!(must!(module.resolve(decoded.mnemonic)), "ret");
        assert_eq!(decoded.opcode, opcode::RET);
        assert_eq!(decoded.operands, [imm(0x1234)]);
    }

    #[test]
    fn x86_64_decoder_covers_modrm_and_rex_forms() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let (decoded, len) = some!(must!(
            backend().decode_instruction(&mut module, &[0x48, 0x8b, 0xc3]),
        ));
        assert_eq!(len, 3);
        assert_eq!(must!(module.resolve(decoded.mnemonic)), "mov");
        assert_eq!(decoded.opcode, opcode::MOV_R64_RM64);
        assert!(decoded.encoding.is_some());

        let (absolute, absolute_len) = some!(must!(backend().decode_instruction(
            &mut module,
            &[0x48, 0x8b, 0x04, 0x25, 0x78, 0x56, 0x34, 0x12],
        )));
        assert_eq!(absolute_len, 8);
        assert_eq!(absolute.opcode, opcode::MOV_R64_RM64);
        assert_eq!(must!(module.resolve(absolute.mnemonic)), "mov");
    }

    #[test]
    fn exact_local_opcode_encodes_register_forms() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let mov = must!(module.intern("mov"));
        let mut instruction = Instruction::new(opcode::MOV_R64_RM64, mov);
        instruction
            .operands
            .push(Operand::Register(reg(&mut module, "rax")));
        instruction
            .operands
            .push(Operand::Register(reg(&mut module, "rbx")));

        let encoded = must!(backend().encode_instruction(&module, &instruction));
        assert_eq!(encoded, [0x48, 0x8b, 0xc3]);
    }

    #[test]
    fn memory_mov_forms_encode_and_decode_in_the_declared_subset() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let mov = must!(module.intern("mov"));
        let mut memory = MemoryOperand::new();
        memory.base = Some(reg(&mut module, "rax"));
        memory.index = Some(reg(&mut module, "rcx"));
        memory.scale = 4;
        memory.displacement = Some(Expr::Integer(8));

        let mut instruction = Instruction::new(opcode::MOV_RM64_R64, mov);
        instruction.operands.push(Operand::Memory(memory));
        instruction
            .operands
            .push(Operand::Register(reg(&mut module, "rdx")));

        assert_eq!(
            must!(backend().encode_instruction(&module, &instruction)),
            [0x48, 0x89, 0x54, 0x88, 0x08]
        );
        let (decoded, consumed) = some!(must!(
            backend().decode_instruction(&mut module, &[0x48, 0x89, 0x54, 0x88, 0x08],)
        ));
        assert_eq!(consumed, 5);
        assert_eq!(must!(module.resolve(decoded.mnemonic)), "mov");
    }

    #[test]
    fn decoded_instruction_reencodes_from_preserved_bytes() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        // AVX-512 EVEX `vaddps zmm0, zmm0, zmm1` now decodes structurally and round-trips cache-free.
        let (mut decoded, len) = some!(must!(
            backend().decode_instruction(&mut module, &[0x62, 0xf1, 0x7c, 0x48, 0x58, 0xc1]),
        ));
        assert_eq!(len, 6);
        assert_eq!(must!(module.resolve(decoded.mnemonic)), "vaddps");
        decoded.encoding = None;
        let encoded = must!(backend().encode_instruction(&module, &decoded));
        assert_eq!(encoded, [0x62, 0xf1, 0x7c, 0x48, 0x58, 0xc1]);

        // Unallocated byte sequences preserve raw bytes losslessly.
        let (raw, raw_len) = some!(must!(backend().decode_instruction(&mut module, &[0x06]),));
        assert_eq!(raw_len, 1);
        assert_eq!(must!(module.resolve(raw.mnemonic)), "insn");
        assert_eq!(must!(backend().encode_instruction(&module, &raw)), [0x06]);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "single table-wide round-trip harness covers all x86 encoding schemes"
    )]
    fn every_table_form_round_trips_cache_free() {
        let mut m64 = AsmModule::from_target_spec(TargetSpec::x86_64());
        let mut m32 = AsmModule::from_target_spec(TargetSpec::x86());
        let mut m16 = x86_16_module();
        for form in crate::table::FORMS {
            let (module, bitness) = if (form.modes & 0b100) != 0 {
                (&mut m64, 64u32)
            } else if (form.modes & 0b010) != 0 {
                (&mut m32, 32u32)
            } else {
                assert_ne!(form.modes & 0b001, 0);
                (&mut m16, 16u32)
            };
            let mut insn = Instruction::new(form.opcode_id, must!(module.intern(form.mnemonic)));
            let is_vec = matches!(
                form.encoding,
                crate::table::ENCODING_VEX | crate::table::ENCODING_EVEX
            );
            let make_reg = |m: &mut AsmModule, idx: u8| -> Operand {
                let name = if is_vec {
                    alloc::format!("xmm{idx}")
                } else {
                    alloc::format!("r{idx}")
                };
                Operand::Register(Register {
                    name: must!(m.intern(&name)),
                    class: None,
                    index: Some(u16::from(idx)),
                })
            };
            let make_rm = |m: &mut AsmModule| -> Operand {
                if form.mod_c == 2 {
                    let mut mem = MemoryOperand::new();
                    mem.base = Some(reg(m, if bitness == 32 { "eax" } else { "rax" }));
                    mem.displacement = Some(Expr::Integer(8));
                    Operand::Memory(mem)
                } else {
                    make_reg(m, if bitness == 64 { 3 } else { 2 })
                }
            };
            let sample_imm = |imm_bytes: u8| -> Operand {
                match imm_bytes {
                    1 => imm(0x2a),
                    2 => imm(0x1234),
                    _ => imm(0x1234_5678),
                }
            };
            match form.encoding {
                crate::table::ENCODING_LEGACY_MODRM => {
                    if form.reg_ext == 0xff {
                        insn.operands.push(make_reg(module, 1));
                    }
                    insn.operands.push(make_rm(module));
                    if form.imm_bytes > 0 {
                        insn.operands.push(sample_imm(form.imm_bytes));
                    }
                }
                crate::table::ENCODING_VEX => {
                    if form.reg_ext == 0xff {
                        insn.operands.push(make_reg(module, 1));
                    }
                    insn.operands.push(make_reg(module, 2));
                    insn.operands.push(make_rm(module));
                    if form.imm_bytes == 1 {
                        insn.operands.push(imm(0x5a));
                    }
                }
                crate::table::ENCODING_EVEX => {
                    if form.reg_ext == 0xff {
                        insn.operands.push(make_reg(module, 17));
                    }
                    insn.operands.push(make_reg(module, 18));
                    insn.operands.push(make_rm(module));
                    insn.operands.push(imm(0x13));
                    if form.imm_bytes == 1 {
                        insn.operands.push(imm(0x7f));
                    }
                }
                crate::table::ENCODING_MOFFS => {
                    let acc = make_reg(module, 0);
                    let mut mem = MemoryOperand::new();
                    mem.displacement = Some(Expr::Integer(0x0011_2233_4455_6677));
                    let mem = Operand::Memory(mem);
                    if matches!(form.reg_ext, 0 | 1) {
                        insn.operands.push(acc);
                        insn.operands.push(mem);
                    } else {
                        insn.operands.push(mem);
                        insn.operands.push(acc);
                    }
                }
                crate::table::ENCODING_REL => {
                    insn.operands.push(imm(match form.imm_bytes {
                        1 => -16,
                        2 => -1024,
                        _ => 0x0001_0000,
                    }));
                }
                crate::table::ENCODING_REG_OP => {
                    if form.reg_ext == 1 {
                        insn.operands.push(make_reg(module, 0));
                        insn.operands.push(make_reg(module, 3));
                    } else {
                        insn.operands
                            .push(make_reg(module, if bitness == 64 { 9 } else { 2 }));
                        if form.imm_bytes > 0 {
                            insn.operands.push(sample_imm(form.imm_bytes));
                        }
                    }
                }
                crate::table::ENCODING_IMM => {
                    if form.reg_ext != 0xff {
                        insn.operands.push(make_reg(module, 0));
                    }
                    insn.operands.push(sample_imm(form.imm_bytes));
                }
                _ => {}
            }
            let encoded = must!(backend().encode_instruction(module, &insn));
            let (mut decoded, consumed) =
                some!(must!(backend().decode_instruction(module, &encoded),));
            assert_eq!(
                consumed,
                encoded.len(),
                "form {} ({})",
                form.opcode_id,
                form.mnemonic
            );
            assert_eq!(
                decoded.opcode, form.opcode_id,
                "form {} ({})",
                form.opcode_id, form.mnemonic
            );
            assert_eq!(must!(module.resolve(decoded.mnemonic)), form.mnemonic);
            decoded.encoding = None;
            let reencoded = must!(backend().encode_instruction(module, &decoded));
            assert_eq!(
                reencoded, encoded,
                "reencode form {} ({})",
                form.opcode_id, form.mnemonic
            );
        }
    }

    #[test]
    fn table_codec_edge_and_error_paths_are_complete() {
        // Runtime exercise of InstructionForm::new so const-only ctor is covered.
        let sample_form =
            crate::table::InstructionForm::new(100, "nop", 7, 0, 0, 0, 0x90, 0xff, 0, 0, 0, 0);
        assert_eq!(sample_form.opcode_id, 100);

        let mut m64 = AsmModule::from_target_spec(TargetSpec::x86_64());

        // Name-based register lookup (no explicit index) across GPR and vector names
        let add_form = form_by_id(330);
        let mut by_name =
            Instruction::new(add_form.opcode_id, must!(m64.intern(add_form.mnemonic)));
        by_name.operands.push(Operand::Register(Register {
            name: must!(m64.intern("rax")),
            class: None,
            index: None,
        }));
        by_name.operands.push(Operand::Register(Register {
            name: must!(m64.intern("xmm5")),
            class: None,
            index: None,
        }));
        assert!(backend().encode_instruction(&m64, &by_name).is_ok());

        // SIB + RIP-relative memory decoding via table (exercises decode_mem64_operand fully)
        let mem_form = form_by_id(417);
        let mut sib_mem = MemoryOperand::new();
        sib_mem.base = Some(reg(&mut m64, "r8"));
        sib_mem.index = Some(reg(&mut m64, "r9"));
        sib_mem.scale = 4;
        sib_mem.displacement = Some(Expr::Integer(16));
        let mut sib_insn =
            Instruction::new(mem_form.opcode_id, must!(m64.intern(mem_form.mnemonic)));
        sib_insn
            .operands
            .push(Operand::Register(reg(&mut m64, "rax")));
        sib_insn.operands.push(Operand::Memory(sib_mem));
        let sib_bytes = must!(backend().encode_instruction(&m64, &sib_insn));
        let (sib_dec, sib_len) = some!(must!(backend().decode_instruction(&mut m64, &sib_bytes)));
        assert_eq!(sib_len, sib_bytes.len());
        assert_eq!(sib_dec.opcode, mem_form.opcode_id);

        // RIP-relative memory operand through table
        let mut rip_mem = MemoryOperand::new();
        rip_mem.base = Some(reg(&mut m64, "rip"));
        rip_mem.displacement = Some(Expr::Integer(32));
        let mut rip_insn =
            Instruction::new(mem_form.opcode_id, must!(m64.intern(mem_form.mnemonic)));
        rip_insn
            .operands
            .push(Operand::Register(reg(&mut m64, "rbx")));
        rip_insn.operands.push(Operand::Memory(rip_mem));
        let rip_bytes = must!(backend().encode_instruction(&m64, &rip_insn));
        let (rip_dec, rip_len) = some!(must!(backend().decode_instruction(&mut m64, &rip_bytes)));
        assert_eq!(rip_len, rip_bytes.len());
        assert_eq!(rip_dec.opcode, mem_form.opcode_id);

        // Absolute SIB (no base, no index, disp32)
        let mut abs_mem = MemoryOperand::new();
        abs_mem.displacement = Some(Expr::Integer(0x1234));
        let mut abs_insn =
            Instruction::new(mem_form.opcode_id, must!(m64.intern(mem_form.mnemonic)));
        abs_insn
            .operands
            .push(Operand::Register(reg(&mut m64, "rcx")));
        abs_insn.operands.push(Operand::Memory(abs_mem));
        let abs_bytes = must!(backend().encode_instruction(&m64, &abs_insn));
        let (abs_dec, abs_len) = some!(must!(backend().decode_instruction(&mut m64, &abs_bytes)));
        assert_eq!(abs_len, abs_bytes.len());
        assert_eq!(abs_dec.opcode, mem_form.opcode_id);

        // Truncated SIB & disp32 fall back cleanly to raw
        for truncated in [
            some!(sib_bytes.get(..sib_bytes.len() - 2)),
            some!(sib_bytes.get(..sib_bytes.len() - 1)),
            some!(rip_bytes.get(..rip_bytes.len() - 1)),
        ] {
            assert!(backend().decode_instruction(&mut m64, truncated).is_ok());
        }
    }

    #[test]
    fn table_codec_error_and_decode_edges_are_complete() {
        let mut m64 = AsmModule::from_target_spec(TargetSpec::x86_64());
        let add_form = form_by_id(330);
        let mem_form = form_by_id(417);

        // Encode by mnemonic (opcode == 0) + invalid opcode >= 100
        let fixed_form = form_by_id(113);
        let by_mnem = Instruction::new(0, must!(m64.intern(fixed_form.mnemonic)));
        assert!(backend().encode_instruction(&m64, &by_mnem).is_ok());
        let bad_fixed = {
            let mut i =
                Instruction::new(fixed_form.opcode_id, must!(m64.intern(fixed_form.mnemonic)));
            i.operands.push(imm(1));
            i
        };
        assert!(backend().encode_instruction(&m64, &bad_fixed).is_err());
        let bad_id = Instruction::new(999_999, must!(m64.intern("nop")));
        assert!(backend().encode_instruction(&m64, &bad_id).is_err());

        // Error branches across register parsing, mode checks, VEX, EVEX, ModRM
        let mut bad_reg =
            Instruction::new(add_form.opcode_id, must!(m64.intern(add_form.mnemonic)));
        bad_reg.operands.push(imm(0));
        bad_reg
            .operands
            .push(Operand::Register(reg(&mut m64, "rax")));
        assert!(backend().encode_instruction(&m64, &bad_reg).is_err());

        let mut bad_reg_name =
            Instruction::new(add_form.opcode_id, must!(m64.intern(add_form.mnemonic)));
        bad_reg_name.operands.push(Operand::Register(Register {
            name: must!(m64.intern("bogus")),
            class: None,
            index: None,
        }));
        bad_reg_name
            .operands
            .push(Operand::Register(reg(&mut m64, "rax")));
        assert!(backend().encode_instruction(&m64, &bad_reg_name).is_err());

        let mut big_reg =
            Instruction::new(add_form.opcode_id, must!(m64.intern(add_form.mnemonic)));
        big_reg.operands.push(Operand::Register(Register {
            name: must!(m64.intern("r32")),
            class: None,
            index: Some(32),
        }));
        big_reg
            .operands
            .push(Operand::Register(reg(&mut m64, "rax")));
        assert!(backend().encode_instruction(&m64, &big_reg).is_err());

        let mut reg_in_mem_only =
            Instruction::new(mem_form.opcode_id, must!(m64.intern(mem_form.mnemonic)));
        reg_in_mem_only
            .operands
            .push(Operand::Register(reg(&mut m64, "rax")));
        reg_in_mem_only
            .operands
            .push(Operand::Register(reg(&mut m64, "rbx")));
        assert!(
            backend()
                .encode_instruction(&m64, &reg_in_mem_only)
                .is_err()
        );
    }

    #[test]
    fn table_codec_modrm_mode_error_edges_are_complete() {
        let mut m64 = AsmModule::from_target_spec(TargetSpec::x86_64());
        let add_form = form_by_id(330);

        let reg_only_form = form_by_id(673);
        let mut mem_in_reg_only = Instruction::new(
            reg_only_form.opcode_id,
            must!(m64.intern(reg_only_form.mnemonic)),
        );
        mem_in_reg_only
            .operands
            .push(Operand::Register(reg(&mut m64, "rax")));
        mem_in_reg_only
            .operands
            .push(Operand::Memory(MemoryOperand::new()));
        assert!(
            backend()
                .encode_instruction(&m64, &mem_in_reg_only)
                .is_err()
        );

        // Memory operand in 32-bit mode now encodes and round-trips through the table codec
        let mut m32 = AsmModule::from_target_spec(TargetSpec::x86());
        let modrm32 = form_by_id(330);
        let mut mem32 = Instruction::new(modrm32.opcode_id, must!(m32.intern(modrm32.mnemonic)));
        mem32.operands.push(Operand::Register(reg(&mut m32, "eax")));
        let mut disp32_mem = MemoryOperand::new();
        disp32_mem.displacement = Some(Expr::Integer(0x1234));
        mem32.operands.push(Operand::Memory(disp32_mem));
        let mem32_bytes = cache_free_roundtrip(&mut m32, &mem32);
        assert_eq!(mem32_bytes, [0x00, 0x05, 0x34, 0x12, 0x00, 0x00]);

        let mut imm_as_rm =
            Instruction::new(add_form.opcode_id, must!(m64.intern(add_form.mnemonic)));
        imm_as_rm
            .operands
            .push(Operand::Register(reg(&mut m64, "rax")));
        imm_as_rm.operands.push(imm(1));
        assert!(backend().encode_instruction(&m64, &imm_as_rm).is_err());

        // Wrong operand count for LegacyModRM
        let add_sym = must!(m64.intern(add_form.mnemonic));
        assert!(
            backend()
                .encode_instruction(&m64, &Instruction::new(add_form.opcode_id, add_sym))
                .is_err()
        );
    }

    #[test]
    fn table_codec_vex_evex_error_edges_are_complete() {
        let mut m64 = AsmModule::from_target_spec(TargetSpec::x86_64());
        let mut m32 = AsmModule::from_target_spec(TargetSpec::x86());
        let mut m16 = x86_16_module();
        let vex_form = form_by_id(1201);
        let vex_sym = must!(m64.intern(vex_form.mnemonic));
        assert!(
            backend()
                .encode_instruction(&m64, &Instruction::new(vex_form.opcode_id, vex_sym))
                .is_err()
        );
        let evex_form = form_by_id(2040);
        let evex_sym64 = must!(m64.intern(evex_form.mnemonic));
        assert!(
            backend()
                .encode_instruction(&m64, &Instruction::new(evex_form.opcode_id, evex_sym64))
                .is_err()
        );
        let evex_sym32 = must!(m32.intern(evex_form.mnemonic));
        assert!(
            backend()
                .encode_instruction(&m32, &Instruction::new(evex_form.opcode_id, evex_sym32))
                .is_err()
        );
        let wrong_mnem = must!(m64.intern("not_this_mnemonic"));
        assert!(
            backend()
                .encode_instruction(&m64, &Instruction::new(evex_form.opcode_id, wrong_mnem))
                .is_err()
        );

        // EVEX meta > 31 rejected
        let mut bad_evex_meta =
            Instruction::new(evex_form.opcode_id, must!(m64.intern(evex_form.mnemonic)));
        bad_evex_meta
            .operands
            .push(Operand::Register(reg(&mut m64, "rax")));
        bad_evex_meta
            .operands
            .push(Operand::Register(reg(&mut m64, "rax")));
        bad_evex_meta
            .operands
            .push(Operand::Register(reg(&mut m64, "rbx")));
        bad_evex_meta.operands.push(imm(32));
        assert!(backend().encode_instruction(&m64, &bad_evex_meta).is_err());

        // Decode edge cases for EVEX/VEX/Legacy invalid/truncated encodings
        assert!(backend().decode_instruction(&mut m16, &[0x66]).is_ok());
    }

    #[test]
    fn table_codec_decode_invalid_bytes_are_complete() {
        let mut m64 = AsmModule::from_target_spec(TargetSpec::x86_64());
        let mut m32 = AsmModule::from_target_spec(TargetSpec::x86());
        assert!(
            crate::codec::decode_table_form(&mut m64, 64, &[])
                .unwrap()
                .is_none()
        );
        // Construct truncated EVEX/VEX/ModRM mem & imm8 sequences from real table forms
        let evex_imm = form_by_id(2197);
        let mut ev_mem = Instruction::new(evex_imm.opcode_id, must!(m64.intern(evex_imm.mnemonic)));
        let mut mdisp = MemoryOperand::new();
        mdisp.base = Some(reg(&mut m64, "rax"));
        mdisp.displacement = Some(Expr::Integer(0x1234));
        ev_mem
            .operands
            .push(Operand::Register(reg(&mut m64, "rax")));
        ev_mem
            .operands
            .push(Operand::Register(reg(&mut m64, "rbx")));
        ev_mem.operands.push(Operand::Memory(mdisp.clone()));
        ev_mem.operands.push(imm(0));
        ev_mem.operands.push(imm(7));
        let ev_bytes = must!(backend().encode_instruction(&m64, &ev_mem));
        // Missing imm8 and truncated disp32 on EVEX
        assert!(
            backend()
                .decode_instruction(&mut m64, some!(ev_bytes.get(..ev_bytes.len() - 1)))
                .is_ok()
        );
        assert!(
            backend()
                .decode_instruction(&mut m64, some!(ev_bytes.get(..ev_bytes.len() - 2)))
                .is_ok()
        );

        let vex_imm = form_by_id(1281);
        let mut vx_mem = Instruction::new(vex_imm.opcode_id, must!(m64.intern(vex_imm.mnemonic)));
        vx_mem
            .operands
            .push(Operand::Register(reg(&mut m64, "rax")));
        vx_mem
            .operands
            .push(Operand::Register(reg(&mut m64, "rbx")));
        vx_mem.operands.push(Operand::Memory(mdisp));
        vx_mem.operands.push(imm(7));
        let vx_bytes = must!(backend().encode_instruction(&m64, &vx_mem));
        // Missing imm8, truncated disp32, and 32-bit VEX memory fallback
        assert!(
            backend()
                .decode_instruction(&mut m64, some!(vx_bytes.get(..vx_bytes.len() - 1)))
                .is_ok()
        );
        assert!(
            backend()
                .decode_instruction(&mut m64, some!(vx_bytes.get(..vx_bytes.len() - 2)))
                .is_ok()
        );
        assert!(backend().decode_instruction(&mut m32, &vx_bytes).is_ok());
    }

    #[test]
    fn table_codec_decode_legacy_and_prefix_invalid_bytes_are_complete() {
        let mut m64 = AsmModule::from_target_spec(TargetSpec::x86_64());
        let mut m32 = AsmModule::from_target_spec(TargetSpec::x86());
        let mut m16 = x86_16_module();
        let modrm_imm = form_by_id(381);
        let mut lm_reg =
            Instruction::new(modrm_imm.opcode_id, must!(m64.intern(modrm_imm.mnemonic)));
        lm_reg
            .operands
            .push(Operand::Register(reg(&mut m64, "rax")));
        lm_reg.operands.push(imm(5));
        let lm_bytes = must!(backend().encode_instruction(&m64, &lm_reg));
        assert!(
            backend()
                .decode_instruction(&mut m64, some!(lm_bytes.get(..lm_bytes.len() - 1)))
                .is_ok()
        );
        // REX.R on fixed reg_ext form + 32-bit ModRM memory fallback
        let mut rex_r_bad = alloc::vec![0x44];
        rex_r_bad.extend_from_slice(&lm_bytes);
        assert!(backend().decode_instruction(&mut m64, &rex_r_bad).is_ok());
        assert!(
            backend()
                .decode_instruction(&mut m32, &[modrm_imm.opcode, modrm_imm.reg_ext << 3, 0x05])
                .is_ok()
        );

        for raw in [
            &[0x62, 0xf1][..],
            &[0x62, 0xff, 0x7c, 0x48, 0x58, 0xc1][..],
            &[0x62, 0xf1, 0x78, 0x48, 0x58, 0xc1][..],
            &[0x62, 0xf1, 0x7c, 0x48, 0xff, 0xc1][..],
            &[0xc5][..],
            &[0xc5, 0xf8][..],
            &[0xc4, 0xe2][..],
            &[0xc4, 0xe1, 0x78, 0xff, 0xc1][..],
            &[0x66][..],
            &[0x66, 0x0f][..],
            &[0x66, 0x0f, 0x38][..],
            &[0x66, 0x0f, 0x3a][..],
            &[0x42, 0x01, 0xc0][..],
        ] {
            assert!(backend().decode_instruction(&mut m64, raw).is_ok());
        }
        // 32-bit VEX with R=0/X=0 rejected as VEX
        assert!(
            backend()
                .decode_instruction(&mut m32, &[0xc5, 0x78, 0x58, 0xc1])
                .is_ok()
        );
        assert!(
            backend()
                .decode_instruction(&mut m32, &[0xc4, 0x41, 0x78, 0x58, 0xc1])
                .is_ok()
        );
        assert!(
            backend()
                .decode_instruction(&mut m16, &[0x66, 0x0f])
                .is_ok()
        );
    }

    #[test]
    fn legacy_seed_aliases_still_encode() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let nop = must!(module.intern("nop"));
        let ret = must!(module.intern("ret"));

        assert_eq!(
            must!(backend().encode_instruction(&module, &Instruction::new(1, nop))),
            [0x90]
        );
        assert_eq!(
            must!(backend().encode_instruction(&module, &Instruction::new(2, ret))),
            [0xc3]
        );
    }

    #[test]
    fn raw_instruction_operands_cover_all_byte_patterns() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let insn = must!(module.intern("insn"));
        let mut instruction = Instruction::new(opcode::RAW, insn);
        instruction.operands = (0_u8..15_u8)
            .map(|byte| Operand::Immediate(Expr::Integer(i128::from(byte))))
            .collect();
        assert_eq!(
            must!(backend().encode_instruction(&module, &instruction)),
            (0_u8..15_u8).collect::<Vec<_>>()
        );

        instruction.operands = Vec::new();
        assert!(backend().encode_instruction(&module, &instruction).is_err());
        instruction.operands = (0_u8..16_u8)
            .map(|byte| Operand::Immediate(Expr::Integer(i128::from(byte))))
            .collect();
        assert!(backend().encode_instruction(&module, &instruction).is_err());
        instruction.operands = vec![imm(256)];
        assert!(backend().encode_instruction(&module, &instruction).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "x86 coverage uses a table-shaped helper fixture"
    )]
    fn helper_mappings_and_error_paths_are_covered() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let backend = backend();
        assert_eq!(backend.family(), IsaFamily::X86);
        assert_eq!(backend.instruction_count(), super::INSTRUCTION_FORMS);
        assert_eq!(
            backend.metadata().instruction_forms,
            super::INSTRUCTION_FORMS
        );

        let mut encoded = Instruction::new(0, must!(module.intern("nop")));
        encoded.encoding = Some(InstructionEncoding {
            bytes: vec![0xcc],
            canonical: false,
        });
        assert_eq!(must!(backend.encode_instruction(&module, &encoded)), [0xcc]);
        assert!(must!(backend.decode_instruction(&mut module, &[])).is_none());

        let bad_mode = must!(module.intern("not_x86"));
        module.target_mut().mode = Some(bad_mode);
        assert!(bitness(&module).is_err());
        module.target_mut().mode = None;
        let mut mode_module = AsmModule::new(AsmTarget::new(IsaFamily::X86));
        let mode = must!(mode_module.intern("x86_32"));
        mode_module.target_mut().mode = Some(mode);
        assert_eq!(must!(bitness(&mode_module)), 32);
        let mode = must!(mode_module.intern("amd64"));
        mode_module.target_mut().mode = Some(mode);
        assert_eq!(must!(bitness(&mode_module)), 64);
        assert_eq!(
            must!(bitness(&AsmModule::from_target_spec(TargetSpec::new(
                stratum_oir::Architecture::X86,
                Endianness::Little,
                PtrWidth::W32,
            )))),
            32
        );
        assert_eq!(
            must!(bitness(&AsmModule::new(AsmTarget::new(IsaFamily::X86)))),
            64
        );

        let int3 = must!(module.intern("int3"));
        let syscall = must!(module.intern("syscall"));
        let ud2 = must!(module.intern("ud2"));
        assert_eq!(
            must!(backend.encode_instruction(&module, &Instruction::new(opcode::INT3, int3))),
            [0xcc]
        );
        assert_eq!(
            must!(backend.encode_instruction(&module, &Instruction::new(opcode::SYSCALL, syscall))),
            [0x0f, 0x05]
        );
        assert_eq!(
            must!(backend.encode_instruction(&module, &Instruction::new(opcode::UD2, ud2))),
            [0x0f, 0x0b]
        );
        assert_eq!(
            must!(backend.decode_instruction(&mut module, &[0x0f, 0x05]))
                .map(|(instruction, _)| must!(module.resolve(instruction.mnemonic))),
            Some("syscall")
        );

        let ret = must!(module.intern("ret"));
        let mut near_return = Instruction::new(opcode::RET, ret);
        near_return.operands.push(imm(8));
        assert_eq!(
            must!(backend.encode_instruction(&module, &near_return)),
            [0xc2, 0x08, 0x00]
        );
        let retf = must!(module.intern("retf"));
        let mut legacy_module = AsmModule::new(AsmTarget::new(IsaFamily::X86));
        let legacy_mode = must!(legacy_module.intern("x86_32"));
        legacy_module.target_mut().mode = Some(legacy_mode);
        let legacy_retf = must!(legacy_module.intern("retf"));
        let mut far_return = Instruction::new(opcode::RETF, legacy_retf);
        far_return.operands.push(imm(8));
        assert_eq!(
            must!(backend.encode_instruction(&legacy_module, &far_return)),
            [0xca, 0x08, 0x00]
        );
        assert!(
            backend
                .encode_instruction(&module, &Instruction::new(99, retf))
                .is_err()
        );

        let mov = must!(module.intern("mov"));
        let mut mov_imm = Instruction::new(opcode::MOV_R64_IMM64, mov);
        mov_imm
            .operands
            .push(Operand::Register(reg(&mut module, "r8")));
        mov_imm.operands.push(imm(0x1234));
        assert_eq!(
            must!(backend.encode_instruction(&module, &mov_imm)),
            [0x49, 0xb8, 0x34, 0x12, 0, 0, 0, 0, 0, 0]
        );

        let mut bad_mov = Instruction::new(opcode::MOV_R64_RM64, mov);
        bad_mov.operands.push(imm(1));
        bad_mov.operands.push(imm(2));
        assert!(backend.encode_instruction(&module, &bad_mov).is_err());

        let mut bad_memory = MemoryOperand::new();
        bad_memory.base = Some(reg(&mut module, "rax"));
        bad_memory.scale = 3;
        let mut bad_mem_mov = Instruction::new(opcode::MOV_RM64_R64, mov);
        bad_mem_mov.operands.push(Operand::Memory(bad_memory));
        bad_mem_mov
            .operands
            .push(Operand::Register(reg(&mut module, "rdx")));
        assert!(backend.encode_instruction(&module, &bad_mem_mov).is_err());

        assert_eq!(super::scale_bits(1).unwrap_or_default(), 0);
        assert_eq!(super::scale_bits(8).unwrap_or_default(), 3);
        assert!(super::scale_bits(3).is_err());
        assert_eq!(super::instruction_len(&[0xe8, 1, 2, 3, 4], 64), 5);
        assert_eq!(super::instruction_len(&[0x0f, 0x84, 1, 2, 3, 4], 64), 6);
        assert_eq!(super::instruction_len(&[0x0f, 0x3a, 0x0f, 0xc0, 1], 64), 5);
        assert_eq!(super::instruction_len(&[0xc5, 0xf8, 0x58, 0xc1], 64), 4);
        assert_eq!(super::instruction_len(&[0x66, 0xb8, 1, 2], 64), 4);
        assert_eq!(super::instruction_len(&[0x0f], 64), 1);

        assert_eq!(
            super::register_info("rax").map(|register| register.class.name()),
            Some("gpr")
        );
        assert_eq!(
            super::register_info("CS").map(|register| register.class.name()),
            Some("segment")
        );
        assert_eq!(
            super::register_info("xmm0").map(|register| register.class.name()),
            Some("vector")
        );
        assert_eq!(
            super::register_info("k1").map(|register| register.class.name()),
            Some("mask")
        );
        assert_eq!(
            super::register_info("cr0").map(|register| register.class.name()),
            Some("control")
        );
        assert_eq!(
            super::register_info("dr0").map(|register| register.class.name()),
            Some("debug")
        );
        assert_eq!(
            super::register_info("tr0").map(|register| register.class.name()),
            Some("test")
        );
        assert_eq!(
            super::register_info("st0").map(|register| register.class.name()),
            Some("fpu")
        );
        assert_eq!(
            super::register_info("mm0").map(|register| register.class.name()),
            Some("mmx")
        );
        assert_eq!(
            super::register_info("bnd0").map(|register| register.class.name()),
            Some("bounds")
        );
        assert_eq!(
            super::register_info("tmm0").map(|register| register.class.name()),
            Some("tile")
        );
        assert_eq!(
            super::register_info("rip").map(|register| register.class.name()),
            Some("ip")
        );
        assert!(super::register_info("notareg").is_none());

        let opaque = Operand::Opaque(must!(module.intern("9")));
        assert_eq!(must!(super::operand_integer(&module, &opaque)), 9);
        let bad_opaque = Operand::Opaque(must!(module.intern("nan")));
        assert!(super::operand_integer(&module, &bad_opaque).is_err());
        assert!(super::operand_integer(&module, &Operand::Memory(MemoryOperand::new())).is_err());
        assert!(super::integer(&Expr::Symbol(must!(module.intern("sym")))).is_err());
        assert_eq!(
            must!(super::u16_operand(&module, &imm(0x1234), "test")),
            0x1234
        );
        assert!(super::u16_operand(&module, &imm(i128::from(u16::MAX) + 1), "test").is_err());
        assert_eq!(
            must!(super::i32_bytes(0x1234, "test")),
            0x1234_i32.to_le_bytes()
        );
        assert!(super::i32_bytes(i128::from(i32::MAX) + 1, "test").is_err());
        assert_eq!(super::canonical_mnemonic("MoV"), "mov");
        assert!(super::is_raw_mnemonic(".inst"));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "x86 coverage intentionally drives table and error dispatch paths"
    )]
    fn x86_table_and_error_edges_are_covered() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let backend = backend();
        let mov = must!(module.intern("mov"));
        let nop = must!(module.intern("nop"));
        let ret = must!(module.intern("ret"));
        let retf = must!(module.intern("retf"));

        let mut bad_nop = Instruction::new(opcode::NOP, nop);
        bad_nop.operands.push(imm(1));
        assert!(backend.encode_instruction(&module, &bad_nop).is_err());

        let mut bad_ret = Instruction::new(opcode::RET, ret);
        bad_ret.operands = vec![imm(1), imm(2)];
        assert!(backend.encode_instruction(&module, &bad_ret).is_err());
        let mut bad_retf = Instruction::new(opcode::RETF, retf);
        bad_retf.operands = vec![imm(1), imm(2)];
        assert!(backend.encode_instruction(&module, &bad_retf).is_err());
        assert!(super::encode_retf(&module, 32, &[imm(1), imm(2)]).is_err());

        let mut bad_mov = Instruction::new(opcode::MOV_R64_RM64, mov);
        assert!(backend.encode_instruction(&module, &bad_mov).is_err());
        bad_mov.operands = vec![
            Operand::Register(reg(&mut module, "rax")),
            Operand::Immediate(Expr::Integer(i128::from(u64::MAX) + 1)),
        ];
        assert!(backend.encode_instruction(&module, &bad_mov).is_err());

        let mut x86_32 = AsmModule::from_target_spec(TargetSpec::x86());
        let mov32 = must!(x86_32.intern("mov"));
        let mut mov_imm_32 = Instruction::new(opcode::MOV_R64_IMM64, mov32);
        mov_imm_32
            .operands
            .push(Operand::Register(reg(&mut x86_32, "rax")));
        mov_imm_32.operands.push(imm(1));
        assert!(backend.encode_instruction(&x86_32, &mov_imm_32).is_err());
        let mut mov_reg_32 = Instruction::new(opcode::MOV_R64_RM64, mov32);
        mov_reg_32
            .operands
            .push(Operand::Register(reg(&mut x86_32, "rax")));
        mov_reg_32
            .operands
            .push(Operand::Register(reg(&mut x86_32, "rbx")));
        assert!(backend.encode_instruction(&x86_32, &mov_reg_32).is_err());

        let mut mov_xmm = Instruction::new(opcode::MOV_R64_IMM64, mov);
        mov_xmm
            .operands
            .push(Operand::Register(reg(&mut module, "xmm0")));
        mov_xmm.operands.push(imm(1));
        assert!(backend.encode_instruction(&module, &mov_xmm).is_err());

        let mut mov_eax = Instruction::new(opcode::MOV_R64_RM64, mov);
        mov_eax
            .operands
            .push(Operand::Register(reg(&mut module, "eax")));
        mov_eax
            .operands
            .push(Operand::Register(reg(&mut module, "ebx")));
        assert!(backend.encode_instruction(&module, &mov_eax).is_err());
        let eax_operand = Operand::Register(reg(&mut module, "eax"));
        assert!(super::encode_rm_operand(&module, &eax_operand, 64).is_err());

        let mut mov_bad_rm = Instruction::new(opcode::MOV_R64_RM64, mov);
        mov_bad_rm
            .operands
            .push(Operand::Register(reg(&mut module, "rax")));
        mov_bad_rm.operands.push(Operand::VectorLane(0));
        assert!(backend.encode_instruction(&module, &mov_bad_rm).is_err());

        let mut absolute = MemoryOperand::new();
        absolute.displacement = Some(Expr::Integer(0x1234));
        let mut mov_absolute = Instruction::new(opcode::MOV_RM64_R64, mov);
        mov_absolute.operands.push(Operand::Memory(absolute));
        mov_absolute
            .operands
            .push(Operand::Register(reg(&mut module, "rax")));
        assert_eq!(
            must!(backend.encode_instruction(&module, &mov_absolute)),
            [0x48, 0x89, 0x04, 0x25, 0x34, 0x12, 0x00, 0x00]
        );

        let mut base_only = MemoryOperand::new();
        base_only.base = Some(reg(&mut module, "rbx"));
        let mut mov_base = Instruction::new(opcode::MOV_RM64_R64, mov);
        mov_base.operands.push(Operand::Memory(base_only));
        mov_base
            .operands
            .push(Operand::Register(reg(&mut module, "rax")));
        assert_eq!(
            must!(backend.encode_instruction(&module, &mov_base)),
            [0x48, 0x89, 0x03]
        );

        let mut base_disp32 = MemoryOperand::new();
        base_disp32.base = Some(reg(&mut module, "rbx"));
        base_disp32.displacement = Some(Expr::Integer(0x1234));
        let mut mov_base_disp32 = Instruction::new(opcode::MOV_RM64_R64, mov);
        mov_base_disp32.operands.push(Operand::Memory(base_disp32));
        mov_base_disp32
            .operands
            .push(Operand::Register(reg(&mut module, "rax")));
        assert_eq!(
            must!(backend.encode_instruction(&module, &mov_base_disp32)),
            [0x48, 0x89, 0x83, 0x34, 0x12, 0x00, 0x00]
        );

        let mut base_requires_disp = MemoryOperand::new();
        base_requires_disp.base = Some(reg(&mut module, "rbp"));
        let mut mov_rbp = Instruction::new(opcode::MOV_RM64_R64, mov);
        mov_rbp.operands.push(Operand::Memory(base_requires_disp));
        mov_rbp
            .operands
            .push(Operand::Register(reg(&mut module, "rax")));
        assert_eq!(
            must!(backend.encode_instruction(&module, &mov_rbp)),
            [0x48, 0x89, 0x45, 0x00]
        );

        let mut sib_no_base = MemoryOperand::new();
        sib_no_base.index = Some(reg(&mut module, "rcx"));
        sib_no_base.scale = 2;
        sib_no_base.displacement = Some(Expr::Integer(4));
        let mut mov_sib_no_base = Instruction::new(opcode::MOV_RM64_R64, mov);
        mov_sib_no_base.operands.push(Operand::Memory(sib_no_base));
        mov_sib_no_base
            .operands
            .push(Operand::Register(reg(&mut module, "rax")));
        assert_eq!(
            must!(backend.encode_instruction(&module, &mov_sib_no_base)),
            [0x48, 0x89, 0x04, 0x4d, 0x04, 0x00, 0x00, 0x00]
        );

        let mut bad_memory_register = MemoryOperand::new();
        bad_memory_register.base = Some(reg(&mut module, "xmm0"));
        let mut mov_bad_memory_register = Instruction::new(opcode::MOV_RM64_R64, mov);
        mov_bad_memory_register
            .operands
            .push(Operand::Memory(bad_memory_register));
        mov_bad_memory_register
            .operands
            .push(Operand::Register(reg(&mut module, "rax")));
        assert!(
            backend
                .encode_instruction(&module, &mov_bad_memory_register)
                .is_err()
        );

        let mut invalid_rip = MemoryOperand::new();
        invalid_rip.base = Some(reg(&mut module, "rip"));
        invalid_rip.index = Some(reg(&mut module, "rcx"));
        assert!(super::encode_memory_operand(&module, &invalid_rip).is_err());
        let mut wide_rip = MemoryOperand::new();
        wide_rip.base = Some(reg(&mut module, "rip"));
        wide_rip.displacement = Some(Expr::Integer(i128::from(i32::MAX) + 1));
        assert!(super::encode_memory_operand(&module, &wide_rip).is_err());
        let mut rsp_index = MemoryOperand::new();
        rsp_index.base = Some(reg(&mut module, "rax"));
        rsp_index.index = Some(reg(&mut module, "rsp"));
        assert!(super::encode_memory_operand(&module, &rsp_index).is_err());

        let mut huge_displacement = MemoryOperand::new();
        huge_displacement.base = Some(reg(&mut module, "rbx"));
        huge_displacement.displacement = Some(Expr::Integer(i128::from(i32::MAX) + 1));
        let mut mov_huge_displacement = Instruction::new(opcode::MOV_RM64_R64, mov);
        mov_huge_displacement
            .operands
            .push(Operand::Memory(huge_displacement));
        mov_huge_displacement
            .operands
            .push(Operand::Register(reg(&mut module, "rax")));
        assert!(
            backend
                .encode_instruction(&module, &mov_huge_displacement)
                .is_err()
        );

        assert!(must!(backend.decode_instruction(&mut module, &[0x66; 15])).is_none());
        assert_eq!(
            must!(backend.decode_instruction(&mut module, &[0xcb]))
                .map(|(instruction, len)| (must!(module.resolve(instruction.mnemonic)), len)),
            Some(("insn", 1))
        );
        assert_eq!(
            must!(backend.decode_instruction(&mut module, &[0xcc]))
                .map(|(instruction, len)| (must!(module.resolve(instruction.mnemonic)), len)),
            Some(("int3", 1))
        );
        assert_eq!(
            must!(backend.decode_instruction(&mut module, &[0xc2, 0x08, 0x00]))
                .map(|(instruction, len)| (instruction.operands.len(), len)),
            Some((1, 3))
        );
        assert_eq!(
            must!(backend.decode_instruction(&mut module, &[0xca, 0x08, 0x00]))
                .map(|(instruction, len)| (instruction.operands.len(), len)),
            Some((3, 3))
        );
        assert!(must!(backend.decode_instruction(&mut module, &[0xc2])).is_some());
        assert!(
            must!(backend.decode_instruction(&mut module, &[0x48, 0xb8, 0, 0, 0, 0])).is_some()
        );
        assert_eq!(
            must!(backend.decode_instruction(&mut module, &[0x48, 0x89, 0xd8]))
                .map(|(instruction, _)| instruction.opcode),
            Some(opcode::MOV_RM64_R64)
        );
        assert_eq!(
            must!(backend.decode_instruction(&mut module, &[0x0f, 0x0b]))
                .map(|(instruction, _)| must!(module.resolve(instruction.mnemonic))),
            Some("ud2")
        );
        assert!(must!(backend.decode_instruction(&mut module, &[0x0f, 0xff])).is_some());

        let prefix = some!(super::DecodedPrefix::parse(&[0x48, 0x8b, 0xc0], 64));
        assert!(super::decode_rm_operand(&mut module, &[0xc0], 4, 64, &prefix).is_err());
        assert!(super::decode_rm_operand(&mut module, &[0x04], 0, 64, &prefix).is_err());

        let prefix16 = some!(super::DecodedPrefix::parse(&[0x01, 0x00], 16));
        for rm in [0_u8, 1, 2, 3, 4, 5, 7] {
            let modrm = rm;
            assert!(super::decode_rm_operand(&mut module, &[modrm], 0, 16, &prefix16).is_ok());
        }
        assert!(
            super::decode_rm_operand(&mut module, &[0x06, 0, 0, 0, 0], 0, 16, &prefix16).is_ok()
        );
        assert!(super::decode_rm_operand(&mut module, &[0x46, 0x7f], 0, 16, &prefix16).is_ok());
        assert!(
            super::decode_rm_operand(&mut module, &[0x86, 1, 2, 3, 4], 0, 16, &prefix16).is_ok()
        );
        assert!(super::decode_rm16_operand(&mut module, &[0], 0, 0, 8).is_err());
        assert!(super::displacement_bytes(3, false).is_err());
        assert!(super::push_displacement(&mut Vec::new(), 3, None).is_err());
        assert!(super::push_displacement(&mut Vec::new(), 1, Some(200)).is_err());
        let mut rex_bytes = Vec::new();
        super::push_rex(&mut rex_bytes, super::RexBits::from_byte(0x40));
        assert_eq!(rex_bytes, Vec::new());
        let wide_reg = Operand::Register(Register {
            name: must!(module.intern("rax")),
            class: Some(must!(module.intern("gpr"))),
            index: Some(256),
        });
        let rax_op = Operand::Register(must!(super::register_by_name(&mut module, "rax")));
        let mut bad_add = Instruction::new(0, must!(module.intern("add")));
        bad_add.operands = vec![wide_reg, rax_op];
        assert!(backend.encode_instruction(&module, &bad_add).is_err());

        let mut offset = 0_usize;
        let mut memory = MemoryOperand::new();
        must!(super::read_displacement(
            &[0xfe],
            &mut offset,
            1,
            &mut memory
        ));
        assert_eq!(memory.displacement, Some(Expr::Integer(-2)));
        offset = 0;
        must!(super::read_displacement(
            &[0x34, 0x12],
            &mut offset,
            2,
            &mut memory
        ));
        offset = 0;
        assert!(super::read_displacement(&[0], &mut offset, 3, &mut memory).is_err());
        assert!(super::read_displacement(&[0, 0, 0], &mut offset, 3, &mut memory).is_err());
        offset = usize::MAX;
        assert!(super::read_displacement(&[0], &mut offset, 1, &mut memory).is_err());

        assert!(must!(super::decode_known_instruction(&mut module, 64, &[0x66])).is_none());
        assert_eq!(
            must!(backend.decode_instruction(&mut module, &[0x90]))
                .map(|(instruction, len)| (must!(module.resolve(instruction.mnemonic)), len)),
            Some(("nop", 1))
        );
        assert_eq!(
            must!(backend.decode_instruction(&mut module, &[0xc3]))
                .map(|(instruction, len)| (must!(module.resolve(instruction.mnemonic)), len)),
            Some(("ret", 1))
        );
        assert!(must!(super::decode_two_byte_simple(&mut module, 64, &[0x0f])).is_none());
        let short_mov_prefix = some!(super::DecodedPrefix::parse(&[0x48, 0x8b], 64));
        assert!(
            must!(super::decode_binary_rm_reg(
                &mut module,
                &short_mov_prefix,
                &[0x48, 0x8b],
                opcode::MOV_R64_RM64,
                "mov",
                64,
                super::OperandOrder::RegRm,
            ))
            .is_none()
        );
        assert!(
            must!(
                backend
                    .decode_instruction(&mut module, &[0x48, 0x8b, 0x05, 0x01, 0x00, 0x00, 0x00])
            )
            .is_some()
        );
        assert!(must!(backend.decode_instruction(&mut module, &[0x48, 0x8b, 0x03])).is_some());

        assert_eq!(super::vector_instruction_len(&[0x90], 0), 1);
        assert_eq!(super::vector_instruction_len(&[0xc4, 0xe1, 0x78], 0), 0);
        assert_eq!(super::instruction_len(&[0x66], 64), 0);
        assert_eq!(
            super::instruction_len(&[0xc4, 0xe1, 0x78, 0x58, 0xc1], 64),
            5
        );
        assert_eq!(
            super::instruction_len(&[0x8f, 0xe1, 0x78, 0x58, 0xc1], 64),
            2
        );
        assert_eq!(
            super::vector_instruction_len(&[0x8f, 0xe1, 0x78, 0x58, 0xc1], 0),
            5
        );
        assert_eq!(
            super::instruction_len(&[0xc5, 0xf8, 0x70, 0xc1, 0x01], 64),
            5
        );
        assert_eq!(super::escaped_instruction_len(&[0x38], 0, 4), 0);
        assert_eq!(super::escaped_instruction_len(&[0x3a], 0, 4), 0);
        assert_eq!(super::instruction_len(&[0x0f, 0x38, 0xf0], 64), 3);
        assert_eq!(super::instruction_len(&[0x0f, 0x38, 0x00, 0xc0], 64), 4);
        assert_eq!(super::layout_len(&[], usize::MAX, super::moffs(1)), 0);
        assert_eq!(super::layout_len(&[], 0, super::modrm()), 0);
        assert_eq!(super::layout_len(&[0x04], 0, super::modrm()), 0);
        assert_eq!(
            super::layout_len(&[0x04, 0x25, 0, 0, 0, 0], 0, super::modrm()),
            6
        );
        assert_eq!(super::layout_len(&[0x80], 0, super::modrm_imm(1)), 0);
        assert_eq!(super::layout_len(&[0], 0, super::imm(1)), 1);
        assert_eq!(super::layout_len(&[], 0, super::imm(1)), 0);
        assert_eq!(super::layout_len(&[], usize::MAX, super::imm(1)), 0);
        assert_eq!(super::displacement_len(0, true), 4);
        assert_eq!(super::displacement_len(1, false), 1);
        assert_eq!(super::displacement_len(2, false), 4);
        assert_eq!(super::displacement_len(3, false), 0);

        for opcode in [
            0x00, 0x08, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38, 0x62, 0x63, 0x69, 0x6b, 0x80, 0x84,
            0xc0, 0xc1, 0xc4, 0xc5, 0xc6, 0xc7, 0xd0, 0xd8, 0xf6, 0xf7, 0xfe, 0xff, 0x04, 0x0c,
            0x14, 0x1c, 0x24, 0x2c, 0x34, 0x3c, 0x6a, 0xa8, 0xb0, 0xcd, 0xd4, 0xd5, 0xe0, 0xe4,
            0xeb, 0x05, 0x0d, 0x15, 0x1d, 0x25, 0x2d, 0x35, 0x3d, 0x68, 0xa9, 0xb8, 0xe8, 0xe9,
            0xa0, 0xc2, 0xc8, 0xea, 0x90,
        ] {
            let _layout = super::primary_layout(opcode, 4, 8);
        }
        for opcode in [
            0x00, 0x10, 0x20, 0x26, 0x28, 0x38, 0x3a, 0x40, 0x50, 0x90, 0xa3, 0xab, 0xac, 0xad,
            0xae, 0xaf, 0xb0, 0xba, 0xbb, 0xc0, 0xd0, 0x05, 0x30, 0xa0, 0xa8, 0x80, 0x70, 0x71,
            0xa4, 0xc2, 0xc4, 0xff, 0x27,
        ] {
            let _layout = super::map0f_layout(opcode, 4);
        }
        let _layout = super::map38_layout(0xf0);
        assert!(!super::vector_opcode_has_imm(0x58));

        assert!(
            super::DecodedPrefix::parse(
                &[0xf0, 0xf2, 0xf3, 0x2e, 0x36, 0x3e, 0x26, 0x64, 0x65, 0x90],
                64
            )
            .is_some()
        );
        let operand_override = some!(super::DecodedPrefix::parse(&[0x66, 0x90], 64));
        assert_eq!(operand_override.operand_size(), 2);
        let address_override_16 = some!(super::DecodedPrefix::parse(&[0x67, 0x90], 16));
        assert_eq!(address_override_16.address_size(), 4);
        let address_override_32 = some!(super::DecodedPrefix::parse(&[0x67, 0x90], 32));
        assert_eq!(address_override_32.address_size(), 2);
        let rex = some!(super::DecodedPrefix::parse(&[0x4f, 0x90], 64));
        assert_eq!(rex.operand_size(), 8);
        assert!(rex.rex_w());
        assert!(rex.rex_r());
        assert!(rex.rex_x());
        assert!(rex.rex_b());

        let indexed = Register {
            name: must!(module.intern("not_used")),
            class: None,
            index: Some(48),
        };
        assert!(super::x86_register(&module, &indexed).is_err());
        let matched = Register {
            name: must!(module.intern("rax")),
            class: Some(must!(module.intern("gpr"))),
            index: Some(48),
        };
        assert_eq!(must!(super::x86_register(&module, &matched)).name, "rax");
        let inconsistent = Register {
            name: must!(module.intern("rax")),
            class: None,
            index: Some(49),
        };
        assert!(super::x86_register(&module, &inconsistent).is_err());
        let wrong_class = Register {
            name: must!(module.intern("rax")),
            class: Some(must!(module.intern("xmm"))),
            index: Some(48),
        };
        assert!(super::x86_register(&module, &wrong_class).is_err());
        assert!(super::register_by_index(0).is_some());
        assert!(super::register_by_index(999).is_none());
        assert!(super::gpr_by_code(15, 64).is_some());
        assert!(super::gpr_by_code(16, 64).is_none());
        assert_eq!(super::rex_flag(true, 0x08), 0x08);
        assert_eq!(super::rex_flag(false, 0x08), 0);
    }

    #[test]
    fn hardware_encodings_across_all_schemes_decode_and_round_trip() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let cases: &[(&str, &[u8])] = &[
            ("nop", &[0x90]),
            ("ret", &[0xc3]),
            ("int3", &[0xcc]),
            ("syscall", &[0x0f, 0x05]),
            ("ud2", &[0x0f, 0x0b]),
            ("mov", &[0x48, 0x89, 0xd8]),
            ("mov", &[0x48, 0x89, 0x54, 0x88, 0x08]),
            (
                "mov",
                &[0x49, 0xb8, 0x34, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            ),
            ("cpuid", &[0x0f, 0xa2]),
            ("rdtsc", &[0x0f, 0x31]),
            ("rdtscp", &[0x0f, 0x01, 0xf9]),
            ("mfence", &[0x0f, 0xae, 0xf0]),
            ("lfence", &[0x0f, 0xae, 0xe8]),
            ("sfence", &[0x0f, 0xae, 0xf8]),
            ("endbr64", &[0xf3, 0x0f, 0x1e, 0xfa]),
            ("vzeroupper", &[0xc5, 0xf8, 0x77]),
            ("fchs", &[0xd9, 0xe0]),
            ("fldz", &[0xd9, 0xee]),
            ("add", &[0x48, 0x01, 0xd9]),
            ("sub", &[0x29, 0xf2]),
            ("add", &[0x83, 0xc0, 0x2a]),
            ("popcnt", &[0xf3, 0x4d, 0x0f, 0xb8, 0xca]),
            ("paddd", &[0x66, 0x0f, 0xfe, 0xca]),
            ("crc32", &[0xf2, 0x4c, 0x0f, 0x38, 0xf1, 0x40, 0x08]),
            ("vaddps", &[0xc5, 0xe8, 0x58, 0xcb]),
            ("vaddps", &[0xc5, 0xec, 0x58, 0xcb]),
            ("vpaddd", &[0xc4, 0x41, 0x2d, 0xfe, 0xcb]),
            ("vpermilps", &[0xc4, 0xe3, 0x79, 0x04, 0xca, 0x5a]),
            ("vshufps", &[0xc5, 0xec, 0xc6, 0xcb, 0x5a]),
            ("vaddps", &[0x62, 0xf1, 0x7c, 0x48, 0x58, 0xc1]),
            ("vaddps", &[0x62, 0xa1, 0x6c, 0xc3, 0x58, 0xcb]),
            ("vpaddq", &[0x62, 0xf1, 0xed, 0x2a, 0xd4, 0xcb]),
            ("vshufps", &[0x62, 0xa1, 0x6c, 0xc3, 0xc6, 0xcb, 0x7f]),
            ("vaddph", &[0x62, 0xf5, 0x6c, 0x48, 0x58, 0xcb]),
        ];
        for (expected_mnem, bytes) in cases {
            let (mut decoded, consumed) =
                some!(must!(backend().decode_instruction(&mut module, bytes)));
            assert_eq!(consumed, bytes.len(), "{expected_mnem} {bytes:02x?}");
            assert_eq!(
                must!(module.resolve(decoded.mnemonic)),
                *expected_mnem,
                "{bytes:02x?}"
            );
            assert_ne!(
                decoded.opcode,
                opcode::RAW,
                "decoded as raw: {expected_mnem} {bytes:02x?}"
            );
            decoded.encoding = None;
            let reencoded = must!(backend().encode_instruction(&module, &decoded));
            assert_eq!(reencoded, *bytes, "{expected_mnem}");
        }
    }

    #[test]
    fn rex_w_imm32_and_rel32_stream_lengths_do_not_overread_trailing_instructions() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        // All 13 REX.W + imm32/rel32 opcodes + additional accumulator ALU opcodes:
        // canonical REX.W imm32 forms now decode structurally, while non-canonical REX.W
        // push/call/jmp/je remain raw with exact byte lengths.
        let cases: &[(&[u8], usize, &str)] = &[
            (&[0x48, 0x05, 0x80, 0x00, 0x00, 0x00], 6, "add"), // addq $128, %rax
            (&[0x48, 0x0d, 0x80, 0x00, 0x00, 0x00], 6, "or"),  // orq $128, %rax
            (&[0x48, 0x15, 0x80, 0x00, 0x00, 0x00], 6, "adc"), // adcq $128, %rax
            (&[0x48, 0x1d, 0x80, 0x00, 0x00, 0x00], 6, "sbb"), // sbbq $128, %rax
            (&[0x48, 0x25, 0x80, 0x00, 0x00, 0x00], 6, "and"), // andq $128, %rax
            (&[0x48, 0x2d, 0x80, 0x00, 0x00, 0x00], 6, "sub"), // subq $128, %rax
            (&[0x48, 0x35, 0x80, 0x00, 0x00, 0x00], 6, "xor"), // xorq $128, %rax
            (&[0x48, 0x3d, 0x80, 0x00, 0x00, 0x00], 6, "cmp"), // cmpq $128, %rax
            (&[0x48, 0xa9, 0x80, 0x00, 0x00, 0x00], 6, "test"), // testq $128, %rax
            (&[0x48, 0x68, 0x80, 0x00, 0x00, 0x00], 6, "insn"), // rex.w pushq $128
            (&[0x48, 0xe8, 0x04, 0x00, 0x00, 0x00], 6, "insn"), // rex.w call rel32
            (&[0x48, 0xe9, 0x04, 0x00, 0x00, 0x00], 6, "insn"), // rex.w jmp rel32
            (&[0x48, 0x81, 0xc0, 0x80, 0x00, 0x00, 0x00], 7, "add"), // addq $128, %rax
            (&[0x48, 0xc7, 0xc0, 0x80, 0x00, 0x00, 0x00], 7, "mov"), // movq $128, %rax
            (&[0x48, 0x69, 0xc0, 0x80, 0x00, 0x00, 0x00], 7, "imul"), // imulq $128, %rax, %rax
            (&[0x48, 0x0f, 0x84, 0x04, 0x00, 0x00, 0x00], 7, "insn"), // rex.w je rel32
        ];

        for &(insn_bytes, expected_len, expected_mnem) in cases {
            assert_eq!(super::instruction_len(insn_bytes, 64), expected_len);

            let mut stream = insn_bytes.to_vec();
            stream.extend_from_slice(&[0x90, 0x00, 0x00, 0x00]);
            let (first, first_len) =
                some!(must!(backend().decode_instruction(&mut module, &stream)));
            assert_eq!(first_len, expected_len, "first len for {insn_bytes:02x?}");
            assert_eq!(must!(module.resolve(first.mnemonic)), expected_mnem);

            let (second, second_len) = some!(must!(
                backend().decode_instruction(&mut module, some!(stream.get(first_len..))),
            ));
            assert_eq!(second_len, 1);
            assert_eq!(second.opcode, opcode::NOP);
            assert_eq!(must!(module.resolve(second.mnemonic)), "nop");
        }

        // Only 0xb8..=0xbf takes an 8-byte immediate with REX.W
        let mov_imm64 = [0x48, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8, 0x90];
        assert_eq!(super::instruction_len(&mov_imm64, 64), 10);
        let (mov_decoded, mov_len) =
            some!(must!(backend().decode_instruction(&mut module, &mov_imm64)));
        assert_eq!(mov_len, 10);
        assert_eq!(mov_decoded.opcode, opcode::MOV_R64_IMM64);
        let (trailing_nop, nop_len) = some!(must!(
            backend().decode_instruction(&mut module, some!(mov_imm64.get(mov_len..))),
        ));
        assert_eq!(nop_len, 1);
        assert_eq!(trailing_nop.opcode, opcode::NOP);
    }

    #[test]
    fn codec_branch_and_mode_edges_are_covered() {
        let mut m64 = AsmModule::from_target_spec(TargetSpec::x86_64());
        let mut m32 = AsmModule::from_target_spec(TargetSpec::x86());
        let mut m16 = x86_16_module();
        let backend = backend();

        // 16-bit table encode + decode (bitness_mode_bit(16))
        let ins16 = Instruction::new(113, must!(m16.intern("ins")));
        let ins16_bytes = cache_free_roundtrip(&mut m16, &ins16);
        assert_eq!(ins16_bytes, [0x6c]);

        // parse_generic_reg_index false branches: empty suffix, non-numeric, index > 31
        let add_form = form_by_id(330);
        for bad_name in ["zmm", "zmmX", "zmm32"] {
            let mut insn = Instruction::new(add_form.opcode_id, must!(m64.intern("add")));
            insn.operands
                .push(Operand::Register(reg(&mut m64, bad_name)));
            insn.operands.push(Operand::Register(reg(&mut m64, "rax")));
            assert!(backend.encode_instruction(&m64, &insn).is_err());
        }

        // lookup_form_for_encode with empty mnemonic on explicit opcode_id >= 100
        let empty_mnem = Instruction::new(113, must!(m64.intern("")));
        assert_eq!(must!(backend.encode_instruction(&m64, &empty_mnem)), [0x6c]);

        // form_matches_operands & lookup_form_for_encode fallback across VEX, EVEX, and mode mismatch
        let mut vex_wrong_len = Instruction::new(0, must!(m64.intern("vmovups")));
        vex_wrong_len
            .operands
            .push(Operand::Register(reg(&mut m64, "xmm0")));
        assert!(backend.encode_instruction(&m64, &vex_wrong_len).is_err());

        let mut vex_by_mnem = Instruction::new(0, must!(m64.intern("vmovups")));
        vex_by_mnem.operands = vec![
            Operand::Register(reg(&mut m64, "xmm0")),
            Operand::Register(reg(&mut m64, "xmm1")),
            Operand::Register(reg(&mut m64, "xmm2")),
        ];
        assert!(backend.encode_instruction(&m64, &vex_by_mnem).is_ok());

        let mut evex_by_mnem = Instruction::new(0, must!(m64.intern("vcvtqq2ps")));
        evex_by_mnem.operands = vec![
            Operand::Register(reg(&mut m64, "zmm0")),
            Operand::Register(reg(&mut m64, "zmm1")),
            Operand::Register(reg(&mut m64, "zmm2")),
            imm(0),
        ];
        assert!(backend.encode_instruction(&m64, &evex_by_mnem).is_ok());

        // Mode mismatch during mnemonic lookup (daa is 16/32-bit only, not 64-bit)
        let daa64 = Instruction::new(0, must!(m64.intern("daa")));
        assert!(backend.encode_instruction(&m64, &daa64).is_err());

        // encode_vex in 32-bit mode (max_reg = 7)
        let mut vex32 = Instruction::new(1201, must!(m32.intern("vmovups")));
        vex32.operands = vec![
            Operand::Register(reg(&mut m32, "xmm0")),
            Operand::Register(reg(&mut m32, "xmm1")),
            Operand::Register(reg(&mut m32, "xmm2")),
        ];
        let _ = cache_free_roundtrip(&mut m32, &vex32);

        // encode_vex map=1, rex_w=0 with extended SIB index (rm_x = true -> 3-byte VEX 0xc4)
        let mut ext_idx_mem = MemoryOperand::new();
        ext_idx_mem.base = Some(reg(&mut m64, "rax"));
        ext_idx_mem.index = Some(reg(&mut m64, "r8"));
        let mut vex_ext_idx = Instruction::new(1201, must!(m64.intern("vmovups")));
        vex_ext_idx.operands = vec![
            Operand::Register(reg(&mut m64, "xmm0")),
            Operand::Register(reg(&mut m64, "xmm1")),
            Operand::Memory(ext_idx_mem),
        ];
        let vex_ext_bytes = cache_free_roundtrip(&mut m64, &vex_ext_idx);
        assert_eq!(vex_ext_bytes.first().copied(), Some(0xc4));

        // decode_table_form: 0x62 in 32-bit mode, 3-byte VEX in 32-bit mode, truncated VEX ModRM
        assert!(
            backend
                .decode_instruction(&mut m32, &[0x62, 0xf1, 0x7c, 0x48, 0x58, 0xc1])
                .is_ok()
        );
        assert!(
            backend
                .decode_instruction(&mut m32, &[0xc4, 0xe1, 0x78, 0x10, 0xc1])
                .is_ok()
        );
        assert!(
            backend
                .decode_instruction(&mut m64, &[0xc5, 0xf8, 0x58])
                .is_ok()
        );

        // decode_vex_fixed false branches for each VEX header guard on opcode 0x77
        for raw in [
            &[0xc4, 0xe2, 0x78, 0x77, 0xc0][..], // map != 1
            &[0xc5, 0xf9, 0x77, 0xc0][..],       // pp != 0
            &[0xc4, 0xe1, 0xf8, 0x77, 0xc0][..], // w != 0
            &[0xc5, 0x78, 0x77, 0xc0][..],       // r_bit = true
            &[0xc4, 0xa1, 0x78, 0x77, 0xc0][..], // x_bit = true
            &[0xc4, 0xc1, 0x78, 0x77, 0xc0][..], // b_bit = true
            &[0xc5, 0xf0, 0x77, 0xc0][..],       // vvvv != 0
        ] {
            assert!(backend.decode_instruction(&mut m64, raw).is_ok());
        }

        // parse_legacy_header prefix-only slice in 64-bit mode & decode_legacy REX.B=1
        assert!(must!(crate::codec::decode_table_form(&mut m64, 64, &[0x66])).is_none());
        assert!(
            backend
                .decode_instruction(&mut m64, &[0x41, 0x01, 0xc0])
                .is_ok()
        );
    }

    #[test]
    fn core_encode_decode_branch_edges_are_covered() {
        let mut m64 = AsmModule::from_target_spec(TargetSpec::x86_64());
        let mut m32 = AsmModule::from_target_spec(TargetSpec::x86());
        let backend = backend();

        // Core mnemonic guards with opcode == 0 and mismatched non-zero opcode
        for (mnem, expected) in [
            ("nop", &[0x90][..]),
            ("ret", &[0xc3][..]),
            ("retn", &[0xc3][..]),
            ("int3", &[0xcc][..]),
            ("syscall", &[0x0f, 0x05][..]),
            ("ud2", &[0x0f, 0x0b][..]),
        ] {
            let sym = must!(m64.intern(mnem));
            assert_eq!(
                must!(backend.encode_instruction(&m64, &Instruction::new(0, sym))),
                expected
            );
            assert!(
                backend
                    .encode_instruction(&m64, &Instruction::new(99, sym))
                    .is_err()
            );
        }
        let retn_sym = must!(m64.intern("retn"));
        assert_eq!(
            must!(backend.encode_instruction(&m64, &Instruction::new(opcode::RET, retn_sym))),
            [0xc3]
        );
        let retf32 = must!(m32.intern("retf"));
        assert_eq!(
            must!(backend.encode_instruction(&m32, &Instruction::new(0, retf32))),
            [0xcb]
        );

        // encode_mov with opcode_id == 0 (reg, mem, invalid) and non-register second operand
        let mov = must!(m64.intern("mov"));
        let mut mov_rr = Instruction::new(0, mov);
        mov_rr.operands = vec![
            Operand::Register(reg(&mut m64, "rax")),
            Operand::Register(reg(&mut m64, "rbx")),
        ];
        assert_eq!(
            must!(backend.encode_instruction(&m64, &mov_rr)),
            [0x48, 0x8b, 0xc3]
        );

        let mut mem_rax = MemoryOperand::new();
        mem_rax.base = Some(reg(&mut m64, "rax"));
        let mut mov_store = Instruction::new(0, mov);
        mov_store.operands = vec![
            Operand::Memory(mem_rax.clone()),
            Operand::Register(reg(&mut m64, "rbx")),
        ];
        assert_eq!(
            must!(backend.encode_instruction(&m64, &mov_store)),
            [0x48, 0x89, 0x18]
        );

        let mut mov_bad0 = Instruction::new(0, mov);
        mov_bad0.operands = vec![imm(1), imm(2)];
        assert!(backend.encode_instruction(&m64, &mov_bad0).is_err());

        let mut mov_mi = Instruction::new(opcode::MOV_RM64_R64, mov);
        mov_mi.operands = vec![Operand::Memory(mem_rax), imm(1)];
        assert!(backend.encode_instruction(&m64, &mov_mi).is_err());

        // Register class/width checks in encode_mov_reg_imm64, encode_reg_rm, encode_rm_operand, optional_gpr64
        let mut mov_eax_imm = Instruction::new(opcode::MOV_R64_IMM64, mov);
        mov_eax_imm.operands = vec![Operand::Register(reg(&mut m64, "eax")), imm(1)];
        assert!(backend.encode_instruction(&m64, &mov_eax_imm).is_err());

        let mut mov_xmm_reg = Instruction::new(opcode::MOV_R64_RM64, mov);
        mov_xmm_reg.operands = vec![
            Operand::Register(reg(&mut m64, "xmm0")),
            Operand::Register(reg(&mut m64, "rax")),
        ];
        assert!(backend.encode_instruction(&m64, &mov_xmm_reg).is_err());

        let xmm_op = Operand::Register(reg(&mut m64, "xmm0"));
        assert!(super::encode_rm_operand(&m64, &xmm_op, 64).is_err());

        let mut mem_narrow = MemoryOperand::new();
        mem_narrow.base = Some(reg(&mut m64, "eax"));
        assert!(super::encode_memory_operand(&m64, &mem_narrow).is_err());

        // IP-relative errors (eip base, rip with scale != 1) and [rsp] SIB without index
        let mut mem_eip = MemoryOperand::new();
        mem_eip.base = Some(reg(&mut m64, "eip"));
        assert!(super::encode_memory_operand(&m64, &mem_eip).is_err());

        let mut mem_rip_scale = MemoryOperand::new();
        mem_rip_scale.base = Some(reg(&mut m64, "rip"));
        mem_rip_scale.scale = 2;
        assert!(super::encode_memory_operand(&m64, &mem_rip_scale).is_err());

        let mut mem_rsp = MemoryOperand::new();
        mem_rsp.base = Some(reg(&mut m64, "rsp"));
        let mut mov_rsp = Instruction::new(opcode::MOV_RM64_R64, mov);
        mov_rsp.operands = vec![
            Operand::Memory(mem_rsp),
            Operand::Register(reg(&mut m64, "rax")),
        ];
        assert_eq!(
            must!(backend.encode_instruction(&m64, &mov_rsp)),
            [0x48, 0x89, 0x04, 0x24]
        );
    }

    #[test]
    fn core_decoder_guard_and_addressing_edges_are_covered() {
        let mut m64 = AsmModule::from_target_spec(TargetSpec::x86_64());
        let mut m32 = AsmModule::from_target_spec(TargetSpec::x86());
        let backend = backend();

        // Prefixed core opcodes (opcode_offset != 0) and non-REX.W / 32-bit mov forms
        for raw in [
            &[0xf3, 0xc3][..],
            &[0x66, 0xcc][..],
            &[0x66, 0xc2, 0x04, 0x00][..],
            &[0xb8, 1, 2, 3, 4][..],
            &[0x41, 0xb8, 1, 2, 3, 4][..],
        ] {
            assert!(backend.decode_instruction(&mut m64, raw).is_ok());
        }
        for raw in [
            &[0x66, 0xcb][..],
            &[0x66, 0xca, 0x04, 0x00][..],
            &[0x8b, 0xc0][..],
            &[0x89, 0xc0][..],
            &[0xb8, 1, 2, 3, 4][..],
            &[0x40][..],
        ] {
            assert!(backend.decode_instruction(&mut m32, raw).is_ok());
        }

        // DecodedPrefix address_override path in decode_rm_operand & non-SIB disp8 (mode != 0)
        let addr_override = some!(super::DecodedPrefix::parse(&[0x67, 0x8b, 0x00], 32));
        assert!(super::decode_rm_operand(&mut m64, &[0x00], 0, 16, &addr_override).is_ok());
        let (disp8_mov, disp8_len) = some!(must!(
            backend.decode_instruction(&mut m64, &[0x48, 0x8b, 0x43, 0x08])
        ));
        assert_eq!(disp8_len, 4);
        assert_eq!(disp8_mov.opcode, opcode::MOV_R64_RM64);

        // decode_mem64_operand mode == 0 with SIB base != rbp and non-SIB rm != rip
        let mem_form = form_by_id(417);
        let mut sib_no_disp = MemoryOperand::new();
        sib_no_disp.base = Some(reg(&mut m64, "rax"));
        sib_no_disp.index = Some(reg(&mut m64, "rcx"));
        let mut insn_sib =
            Instruction::new(mem_form.opcode_id, must!(m64.intern(mem_form.mnemonic)));
        insn_sib.operands = vec![
            Operand::Register(reg(&mut m64, "rdx")),
            Operand::Memory(sib_no_disp),
        ];
        let _ = cache_free_roundtrip(&mut m64, &insn_sib);

        let mut base_no_disp = MemoryOperand::new();
        base_no_disp.base = Some(reg(&mut m64, "rax"));
        let mut insn_base =
            Instruction::new(mem_form.opcode_id, must!(m64.intern(mem_form.mnemonic)));
        insn_base.operands = vec![
            Operand::Register(reg(&mut m64, "rdx")),
            Operand::Memory(base_no_disp),
        ];
        let _ = cache_free_roundtrip(&mut m64, &insn_base);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive coverage of moffs, rel, +rd, imm16/32/64, and 16/32-bit memory forms"
    )]
    fn moffs_imm_rel_reg_op_and_16_32_memory_forms_are_fully_covered() {
        let mut m64 = AsmModule::from_target_spec(TargetSpec::x86_64());
        let mut m32 = AsmModule::from_target_spec(TargetSpec::x86());
        let mut m16 = x86_16_module();
        let backend = backend();

        // 1. Fixed 0xa0..=0xa3 mov moffs forms in 16-, 32-, and 64-bit modes
        let mut moffs16 = MemoryOperand::new();
        moffs16.displacement = Some(Expr::Integer(0x1234));
        let mut insn = Instruction::new(126, must!(m16.intern("mov")));
        insn.operands = vec![
            Operand::Register(reg(&mut m16, "al")),
            Operand::Memory(moffs16),
        ];
        assert_eq!(cache_free_roundtrip(&mut m16, &insn), [0xa0, 0x34, 0x12]);

        let mut insn = Instruction::new(130, must!(m32.intern("mov")));
        let mut moffs32 = MemoryOperand::new();
        moffs32.displacement = Some(Expr::Integer(0x1234_5678));
        insn.operands = vec![
            Operand::Memory(moffs32),
            Operand::Register(reg(&mut m32, "al")),
        ];
        assert_eq!(
            cache_free_roundtrip(&mut m32, &insn),
            [0xa2, 0x78, 0x56, 0x34, 0x12]
        );

        // moffs64 with immediate operand and empty MemoryOperand (disp=0)
        let mut insn = Instruction::new(129, must!(m64.intern("mov")));
        insn.operands = vec![Operand::Register(reg(&mut m64, "rax")), imm(-1)];
        assert_eq!(
            must!(backend.encode_instruction(&m64, &insn)),
            [0x48, 0xa1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]
        );
        let mut insn_zero = Instruction::new(126, must!(m64.intern("mov")));
        insn_zero.operands = vec![
            Operand::Register(reg(&mut m64, "al")),
            Operand::Memory(MemoryOperand::new()),
        ];
        assert_eq!(
            must!(backend.encode_instruction(&m64, &insn_zero)),
            [0xa0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        // mov by mnemonic=0 falls through to table forms (moffs64, imm32, +rd)
        let mut moffs64_hi = MemoryOperand::new();
        moffs64_hi.displacement = Some(Expr::Integer(0x0011_2233_4455_6677));
        let mut mov_mnem = Instruction::new(0, must!(m64.intern("mov")));
        mov_mnem.operands = vec![
            Operand::Register(reg(&mut m64, "al")),
            Operand::Memory(moffs64_hi),
        ];
        assert_eq!(
            must!(backend.encode_instruction(&m64, &mov_mnem)),
            [0xa0, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00]
        );
        let mut mov_store_mnem = Instruction::new(0, must!(m32.intern("mov")));
        mov_store_mnem.operands = vec![
            Operand::Memory(MemoryOperand::new()),
            Operand::Register(reg(&mut m32, "al")),
        ];
        assert_eq!(
            must!(backend.encode_instruction(&m32, &mov_store_mnem)),
            [0xa2, 0, 0, 0, 0]
        );
        let mut mov_r32_imm = Instruction::new(0, must!(m64.intern("mov")));
        mov_r32_imm.operands = vec![Operand::Register(reg(&mut m64, "eax")), imm(0x1234_5678)];
        assert_eq!(
            must!(backend.encode_instruction(&m64, &mov_r32_imm)),
            [0xb8, 0x78, 0x56, 0x34, 0x12]
        );
        // moffs error paths: non-accumulator, base/index/scale set, wrong op kind/count, truncated decode
        let mut bad_moffs = Instruction::new(126, must!(m64.intern("mov")));
        bad_moffs.operands = vec![Operand::Register(reg(&mut m64, "rbx")), imm(0)];
        assert!(backend.encode_instruction(&m64, &bad_moffs).is_err());
        bad_moffs.operands = vec![Operand::Register(reg(&mut m64, "rax"))];
        assert!(backend.encode_instruction(&m64, &bad_moffs).is_err());
        bad_moffs.operands = vec![
            Operand::Register(reg(&mut m64, "rax")),
            Operand::Register(reg(&mut m64, "rbx")),
        ];
        assert!(backend.encode_instruction(&m64, &bad_moffs).is_err());
        let mut bad_mem = MemoryOperand::new();
        bad_mem.base = Some(reg(&mut m64, "rax"));
        bad_moffs.operands = vec![
            Operand::Register(reg(&mut m64, "rax")),
            Operand::Memory(bad_mem),
        ];
        assert!(backend.encode_instruction(&m64, &bad_moffs).is_err());
        assert!(must!(crate::codec::decode_table_form(&mut m64, 64, &[0xa0, 0x01])).is_none());

        // 2. rel8/rel16/rel32 branches & calls
        let mut jmp_rel8 = Instruction::new(0, must!(m64.intern("jmp")));
        jmp_rel8.operands = vec![imm(-4)];
        assert_eq!(cache_free_roundtrip(&mut m64, &jmp_rel8), [0xeb, 0xfc]);
        let mut call_rel32 = Instruction::new(0, must!(m64.intern("call")));
        call_rel32.operands = vec![imm(0x100)];
        assert_eq!(
            cache_free_roundtrip(&mut m64, &call_rel32),
            [0xe8, 0x00, 0x01, 0x00, 0x00]
        );
        let mut je_rel32 = Instruction::new(0, must!(m64.intern("je")));
        je_rel32.operands = vec![imm(0x200)];
        assert_eq!(
            cache_free_roundtrip(&mut m64, &je_rel32),
            [0x0f, 0x84, 0x00, 0x02, 0x00, 0x00]
        );
        let mut call_rel16 = Instruction::new(0, must!(m16.intern("call")));
        call_rel16.operands = vec![imm(-32)];
        assert_eq!(
            cache_free_roundtrip(&mut m16, &call_rel16),
            [0xe8, 0xe0, 0xff]
        );
        // rel error paths & truncated decode
        let mut bad_rel = Instruction::new(5258, must!(m64.intern("jmp")));
        bad_rel.operands = vec![];
        assert!(backend.encode_instruction(&m64, &bad_rel).is_err());
        bad_rel.operands = vec![imm(200)];
        assert!(backend.encode_instruction(&m64, &bad_rel).is_err());
        bad_rel.operands = vec![Operand::Register(reg(&mut m64, "rax"))];
        assert!(backend.encode_instruction(&m64, &bad_rel).is_err());
        let mut bad_rel16 = Instruction::new(5279, must!(m16.intern("call")));
        bad_rel16.operands = vec![imm(40_000)];
        assert!(backend.encode_instruction(&m16, &bad_rel16).is_err());
        let mut bad_rel32 = Instruction::new(5280, must!(m64.intern("call")));
        bad_rel32.operands = vec![imm(i128::from(i64::MAX))];
        assert!(backend.encode_instruction(&m64, &bad_rel32).is_err());
        assert!(must!(crate::codec::decode_table_form(&mut m64, 64, &[0xeb])).is_none());
        assert!(must!(crate::codec::decode_table_form(&mut m64, 64, &[0xe8, 1, 2])).is_none());

        // 3. +rd/+rb/+rw forms (push, pop, inc, dec, xchg, bswap, mov r, imm)
        let mut push_r12 = Instruction::new(0, must!(m64.intern("push")));
        push_r12.operands = vec![Operand::Register(reg(&mut m64, "r12"))];
        assert_eq!(cache_free_roundtrip(&mut m64, &push_r12), [0x41, 0x54]);
        let mut pop_rbx = Instruction::new(0, must!(m64.intern("pop")));
        pop_rbx.operands = vec![Operand::Register(reg(&mut m64, "rbx"))];
        assert_eq!(cache_free_roundtrip(&mut m64, &pop_rbx), [0x5b]);
        let mut xchg_r8 = Instruction::new(0, must!(m64.intern("xchg")));
        xchg_r8.operands = vec![
            Operand::Register(reg(&mut m64, "rax")),
            Operand::Register(reg(&mut m64, "r8")),
        ];
        assert_eq!(
            must!(backend.encode_instruction(&m64, &xchg_r8)),
            [0x49, 0x90]
        );
        // +rd error edges & xchg r0 rejection on encode and decode
        let xchg_id = 5323;
        let mut bad_xchg = Instruction::new(xchg_id, must!(m64.intern("xchg")));
        bad_xchg.operands = vec![Operand::Register(reg(&mut m64, "rax"))];
        assert!(backend.encode_instruction(&m64, &bad_xchg).is_err());
        bad_xchg.operands = vec![
            Operand::Register(reg(&mut m64, "rbx")),
            Operand::Register(reg(&mut m64, "rcx")),
        ];
        assert!(backend.encode_instruction(&m64, &bad_xchg).is_err());
        bad_xchg.operands = vec![
            Operand::Register(reg(&mut m64, "rax")),
            Operand::Register(reg(&mut m64, "rax")),
        ];
        assert!(backend.encode_instruction(&m64, &bad_xchg).is_err());
        assert!(must!(crate::codec::decode_table_form(&mut m64, 64, &[0x48, 0x90])).is_none());
        let mut bad_regop = Instruction::new(5315, must!(m64.intern("push")));
        bad_regop.operands = vec![];
        assert!(backend.encode_instruction(&m64, &bad_regop).is_err());
        let mut bad_regimm = Instruction::new(5326, must!(m64.intern("mov")));
        bad_regimm.operands = vec![Operand::Register(reg(&mut m64, "al"))];
        assert!(backend.encode_instruction(&m64, &bad_regimm).is_err());
        // Signed negative immediates and out-of-range checks across imm8/imm16/imm32/imm64
        bad_regimm.operands = vec![Operand::Register(reg(&mut m64, "al")), imm(-1)];
        assert_eq!(
            must!(backend.encode_instruction(&m64, &bad_regimm)),
            [0xb0, 0xff]
        );
        bad_regimm.operands = vec![Operand::Register(reg(&mut m64, "al")), imm(300)];
        assert!(backend.encode_instruction(&m64, &bad_regimm).is_err());
        let mut mov16_imm = Instruction::new(5328, must!(m64.intern("mov")));
        mov16_imm.operands = vec![Operand::Register(reg(&mut m64, "ax")), imm(-2)];
        assert_eq!(
            must!(backend.encode_instruction(&m64, &mov16_imm)),
            [0x66, 0xb8, 0xfe, 0xff]
        );
        mov16_imm.operands = vec![Operand::Register(reg(&mut m64, "ax")), imm(100_000)];
        assert!(backend.encode_instruction(&m64, &mov16_imm).is_err());
        let mut mov32_imm = Instruction::new(5329, must!(m64.intern("mov")));
        mov32_imm.operands = vec![Operand::Register(reg(&mut m64, "eax")), imm(-3)];
        assert_eq!(
            must!(backend.encode_instruction(&m64, &mov32_imm)),
            [0xb8, 0xfd, 0xff, 0xff, 0xff]
        );
        mov32_imm.operands = vec![
            Operand::Register(reg(&mut m64, "eax")),
            imm(i128::from(i64::MAX)),
        ];
        assert!(backend.encode_instruction(&m64, &mov32_imm).is_err());
        // imm64 out-of-range via moffs64
        let mut bad_moffs64 = Instruction::new(129, must!(m64.intern("mov")));
        bad_moffs64.operands = vec![Operand::Register(reg(&mut m64, "rax")), imm(i128::MAX)];
        assert!(backend.encode_instruction(&m64, &bad_moffs64).is_err());
        assert!(must!(crate::codec::decode_table_form(&mut m64, 64, &[0xb8, 1, 2])).is_none());

        // 4. ENCODING_IMM (push imm, int imm, accum ALU) + error/truncated edges
        let mut push_imm8 = Instruction::new(0, must!(m64.intern("push")));
        push_imm8.operands = vec![imm(0x10)];
        assert_eq!(cache_free_roundtrip(&mut m64, &push_imm8), [0x6a, 0x10]);
        let mut int_imm = Instruction::new(0, must!(m64.intern("int")));
        int_imm.operands = vec![imm(0x80)];
        assert_eq!(cache_free_roundtrip(&mut m64, &int_imm), [0xcd, 0x80]);
        let mut add_acc = Instruction::new(0, must!(m64.intern("add")));
        add_acc.operands = vec![Operand::Register(reg(&mut m64, "al")), imm(5)];
        assert_eq!(cache_free_roundtrip(&mut m64, &add_acc), [0x04, 0x05]);
        let mut bad_imm = Instruction::new(5332, must!(m64.intern("push")));
        bad_imm.operands = vec![];
        assert!(backend.encode_instruction(&m64, &bad_imm).is_err());
        let mut bad_acc = Instruction::new(5337, must!(m64.intern("add")));
        bad_acc.operands = vec![Operand::Register(reg(&mut m64, "al"))];
        assert!(backend.encode_instruction(&m64, &bad_acc).is_err());
        bad_acc.operands = vec![Operand::Register(reg(&mut m64, "bl")), imm(1)];
        assert!(backend.encode_instruction(&m64, &bad_acc).is_err());
        assert!(must!(crate::codec::decode_table_form(&mut m64, 64, &[0x68, 1, 2])).is_none());

        // 5. 32-bit memory operand encoding & decoding (direct, base, ebp, esp, SIB, index-only, errors)
        let add32_form = form_by_id(330);
        let roundtrip_mem32 = |m: &mut AsmModule, mem: MemoryOperand| -> Vec<u8> {
            let mut i = Instruction::new(add32_form.opcode_id, must!(m.intern("add")));
            i.operands = vec![Operand::Register(reg(m, "eax")), Operand::Memory(mem)];
            cache_free_roundtrip(m, &i)
        };
        let mut mem = MemoryOperand::new();
        mem.base = Some(reg(&mut m32, "ebx"));
        assert_eq!(roundtrip_mem32(&mut m32, mem), [0x00, 0x03]);
        let mut mem = MemoryOperand::new();
        mem.base = Some(reg(&mut m32, "ebp"));
        assert_eq!(roundtrip_mem32(&mut m32, mem), [0x00, 0x45, 0x00]);
        let mut mem = MemoryOperand::new();
        mem.base = Some(reg(&mut m32, "esp"));
        assert_eq!(roundtrip_mem32(&mut m32, mem), [0x00, 0x04, 0x24]);
        let mut mem = MemoryOperand::new();
        mem.base = Some(reg(&mut m32, "eax"));
        mem.index = Some(reg(&mut m32, "ecx"));
        mem.scale = 4;
        mem.displacement = Some(Expr::Integer(16));
        assert_eq!(roundtrip_mem32(&mut m32, mem), [0x00, 0x44, 0x88, 0x10]);
        let mut mem = MemoryOperand::new();
        mem.index = Some(reg(&mut m32, "ecx"));
        mem.scale = 2;
        mem.displacement = Some(Expr::Integer(0x40));
        assert_eq!(
            roundtrip_mem32(&mut m32, mem),
            [0x00, 0x04, 0x4d, 0x40, 0x00, 0x00, 0x00]
        );
        // 32-bit VEX memory round-trip
        let mut vex_mem32 = MemoryOperand::new();
        vex_mem32.base = Some(reg(&mut m32, "eax"));
        let mut vex32_m = Instruction::new(1201, must!(m32.intern("vmovups")));
        vex32_m.operands = vec![
            Operand::Register(reg(&mut m32, "xmm0")),
            Operand::Register(reg(&mut m32, "xmm1")),
            Operand::Memory(vex_mem32),
        ];
        let _ = cache_free_roundtrip(&mut m32, &vex32_m);
        // 32-bit memory error paths & truncated decode
        let mut bad32 = MemoryOperand::new();
        bad32.index = Some(reg(&mut m32, "esp"));
        assert!(super::encode_memory_operand_for_bitness(&m32, &bad32, 32).is_err());
        let mut bad32_scale = MemoryOperand::new();
        bad32_scale.base = Some(reg(&mut m32, "eax"));
        bad32_scale.scale = 2;
        assert!(super::encode_memory_operand_for_bitness(&m32, &bad32_scale, 32).is_err());
        let mut bad32_reg = MemoryOperand::new();
        bad32_reg.base = Some(reg(&mut m32, "rax"));
        assert!(super::encode_memory_operand_for_bitness(&m32, &bad32_reg, 32).is_err());
        let mut bad32_xmm = MemoryOperand::new();
        bad32_xmm.base = Some(reg(&mut m32, "xmm0"));
        assert!(super::encode_memory_operand_for_bitness(&m32, &bad32_xmm, 32).is_err());
        let mut bad32_ext = MemoryOperand::new();
        bad32_ext.base = Some(reg(&mut m32, "r8d"));
        assert!(super::encode_memory_operand_for_bitness(&m32, &bad32_ext, 32).is_err());
        // moffs memory operand validation (index and non-unit scale rejected)
        let mut bad_moffs_idx = MemoryOperand::new();
        bad_moffs_idx.index = Some(reg(&mut m64, "rax"));
        let mut bad_moffs_inst = Instruction::new(126, must!(m64.intern("mov")));
        bad_moffs_inst.operands = vec![
            Operand::Register(reg(&mut m64, "al")),
            Operand::Memory(bad_moffs_idx),
        ];
        assert!(backend.encode_instruction(&m64, &bad_moffs_inst).is_err());
        let mut bad_moffs_scale = MemoryOperand::new();
        bad_moffs_scale.scale = 2;
        bad_moffs_inst.operands = vec![
            Operand::Register(reg(&mut m64, "al")),
            Operand::Memory(bad_moffs_scale),
        ];
        assert!(backend.encode_instruction(&m64, &bad_moffs_inst).is_err());
        assert_eq!(core::hint::black_box(super::displacement_len)(0, false), 0);
        assert!(must!(crate::codec::decode_table_form(&mut m32, 32, &[0x00, 0x04])).is_none());
        assert!(
            must!(crate::codec::decode_table_form(
                &mut m32,
                32,
                &[0x00, 0x05, 0x01]
            ))
            .is_none()
        );
        assert!(
            must!(crate::codec::decode_table_form(
                &mut m32,
                32,
                &[0x00, 0x44, 0x24]
            ))
            .is_none()
        );

        // 6. 16-bit memory operand encoding & decoding (all 8 rm modes, disp0/8/16, errors)
        let roundtrip_mem16 = |m: &mut AsmModule, mem: MemoryOperand| -> Vec<u8> {
            let mut i = Instruction::new(add32_form.opcode_id, must!(m.intern("add")));
            i.operands = vec![Operand::Register(reg(m, "ax")), Operand::Memory(mem)];
            cache_free_roundtrip(m, &i)
        };
        for (base_name, idx_name, disp, expected) in [
            (None, None, Some(0x1234_i128), vec![0x00, 0x06, 0x34, 0x12]),
            (Some("bx"), Some("si"), None, vec![0x00, 0x00]),
            (Some("bx"), Some("di"), Some(0), vec![0x00, 0x01]),
            (Some("bp"), Some("si"), Some(8), vec![0x00, 0x42, 0x08]),
            (
                Some("bp"),
                Some("di"),
                Some(0x1000),
                vec![0x00, 0x83, 0x00, 0x10],
            ),
            (Some("si"), None, None, vec![0x00, 0x04]),
            (Some("di"), None, None, vec![0x00, 0x05]),
            (Some("bp"), None, None, vec![0x00, 0x46, 0x00]),
            (Some("bx"), None, Some(0x9000), vec![0x00, 0x87, 0x00, 0x90]),
        ] {
            let mut mem = MemoryOperand::new();
            mem.base = base_name.map(|n| reg(&mut m16, n));
            mem.index = idx_name.map(|n| reg(&mut m16, n));
            mem.displacement = disp.map(Expr::Integer);
            assert_eq!(roundtrip_mem16(&mut m16, mem), expected);
        }
        // 16-bit memory error paths & truncated decode
        let mut bad16_scale = MemoryOperand::new();
        bad16_scale.base = Some(reg(&mut m16, "bx"));
        bad16_scale.scale = 2;
        assert!(super::encode_memory_operand_for_bitness(&m16, &bad16_scale, 16).is_err());
        let mut bad16_reg = MemoryOperand::new();
        bad16_reg.base = Some(reg(&mut m16, "ax"));
        assert!(super::encode_memory_operand_for_bitness(&m16, &bad16_reg, 16).is_err());
        let mut bad16_disp = MemoryOperand::new();
        bad16_disp.base = Some(reg(&mut m16, "bx"));
        bad16_disp.displacement = Some(Expr::Integer(100_000));
        assert!(super::encode_memory_operand_for_bitness(&m16, &bad16_disp, 16).is_err());
        assert!(super::displacement_bytes_16(3, false).is_err());
        assert!(
            must!(crate::codec::decode_table_form(
                &mut m16,
                16,
                &[0x00, 0x06, 0x01]
            ))
            .is_none()
        );

        // Also check generic synthetic register without explicit index (r5) + out-of-u8 index
        let mut syn = Instruction::new(330, must!(m64.intern("add")));
        syn.operands = vec![
            Operand::Register(Register {
                name: must!(m64.intern("r5")),
                class: None,
                index: None,
            }),
            Operand::Register(reg(&mut m64, "rax")),
        ];
        assert!(backend.encode_instruction(&m64, &syn).is_ok());
        let mut syn_bad = Instruction::new(330, must!(m64.intern("add")));
        syn_bad.operands = vec![
            Operand::Register(Register {
                name: must!(m64.intern("r99")),
                class: None,
                index: Some(256),
            }),
            Operand::Register(reg(&mut m64, "rax")),
        ];
        assert!(backend.encode_instruction(&m64, &syn_bad).is_err());
        // Truncated ModRM imm32 decode
        assert!(
            must!(crate::codec::decode_table_form(
                &mut m64,
                64,
                &[0x81, 0xc0, 1, 2]
            ))
            .is_none()
        );
    }
}
