#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod generated;

use alloc::vec;
use alloc::vec::Vec;

use generated::{DEFS, DOCUMENTED_OPCODES};
use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    MemoryOperand, Operand, Register, Result, StaticInstructionDef, TableProvenance, TargetBackend,
};

const RAW_FORMS: usize = 1;

/// Total number of instruction forms exposed by the Motorola 6805 backend.
pub const INSTRUCTION_FORMS: usize = DOCUMENTED_OPCODES + RAW_FORMS;

const SPEC_PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Motorola 6805 neutral architecture facts; see docs/provenance/cleanroom/m6805.toml and AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "2026-12-04; clean-room 8-bit big-endian M6805/M146805 ISA specification covering 205 structured forms (including CMOS STOP/WAIT) plus 51 raw preservation byte slots",
    },
    TableProvenance {
        source: "Stratum first-party M6805 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "2026-12-04; neutral clean-room specification facts and validation evidence are maintained in docs/provenance/cleanroom/m6805.toml and docs/provenance/backends/families.json",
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

const FEATURES: &[&str] = &["base", "cmos", "raw"];

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x9d,
        mnemonic: "nop",
        operands: &[],
        little: &[0x9d],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x81,
        mnemonic: "rts",
        operands: &[],
        little: &[0x81],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x83,
        mnemonic: "swi",
        operands: &[],
        little: &[0x83],
        big: None,
    },
];

/// Family metadata (aliases, modes, features, and provenance) for Motorola 6805.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::M6805,
    aliases: &["m6805", "mc6805", "6805", "motorola6805", "motorola-6805"],
    modes: &["mc6805", "m6805", "m146805"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: SPEC_PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Zero-sized Motorola 6805 assembly backend implementing `stratum_asm::TargetBackend`.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the `IsaFamily` handled by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::M6805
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

/// Constructs a new Motorola 6805 [`Backend`] instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Inherent,
    Immediate,
    Direct,
    Extended,
    Indexed0,
    Indexed8,
    Indexed16,
    Relative,
    BitDirect,
    BitBranch,
}

impl Mode {
    const fn len(self) -> usize {
        match self {
            Self::Inherent | Self::Indexed0 => 1,
            Self::Immediate | Self::Direct | Self::Indexed8 | Self::Relative | Self::BitDirect => 2,
            Self::Extended | Self::Indexed16 | Self::BitBranch => 3,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct OpDef {
    mnemonic: &'static str,
    mode: Mode,
    opcode: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegisterKind {
    A,
    X,
    Sp,
}

#[derive(Debug, Clone, Copy)]
enum AddressRequest {
    Inherent,
    Register(RegisterKind),
    Immediate(i128),
    Address(i128),
    Indexed0,
    Indexed(i128),
    Relative(i128),
    BitBranch {
        address: i128,
        displacement: i128,
    },
    Exact {
        mode: Mode,
        first: Option<i128>,
        second: Option<i128>,
    },
}

#[derive(Debug, Clone, Copy)]
struct Selected {
    def: &'static OpDef,
    first: Option<i128>,
    second: Option<i128>,
}

const fn def(mnemonic: &'static str, mode: Mode, opcode: u8) -> OpDef {
    OpDef {
        mnemonic,
        mode,
        opcode,
    }
}

fn encode_instruction(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<Vec<u8>> {
    if is_raw_mnemonic(mnemonic) {
        return encode_raw(operands);
    }

    let request = request_for_operands(module, mnemonic, operands)?;
    let selected = select_def(mnemonic, request)?;
    if !form_enabled(module, selected.def)? {
        return Err(Error::Unsupported("M6805 CMOS instruction"));
    }
    encode_selected(selected)
}

fn decode_instruction(
    module: &mut AsmModule,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let Some(opcode) = bytes.first().copied() else {
        return Ok(None);
    };
    let Some(def) = DEFS.iter().find(|def| def.opcode == opcode) else {
        return raw_instruction(module, opcode).map(Some);
    };
    if !form_enabled(module, def)? {
        return raw_instruction(module, opcode).map(Some);
    }
    let len = def.mode.len();
    if bytes.len() < len {
        return Ok(None);
    }
    let operands = decoded_operands(module, def.mode, bytes)?;
    decoded_instruction(module, def, operands, bytes, len).map(Some)
}

fn encode_raw(operands: &[Operand]) -> Result<Vec<u8>> {
    if operands.is_empty() {
        return Err(Error::Malformed("m6805 raw instruction"));
    }
    let mut bytes = Vec::new();
    for operand in operands {
        let value = operand_value_without_module(operand, "m6805 raw instruction")?;
        bytes.push(byte_value(value, "m6805 raw instruction")?);
    }
    Ok(bytes)
}

fn request_for_operands(
    module: &AsmModule,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<AddressRequest> {
    match operands {
        [] => Ok(AddressRequest::Inherent),
        [Operand::Immediate(expr)] => {
            let value = expr_value(module, expr, "m6805 immediate")?;
            if has_mode(mnemonic, Mode::Relative) {
                Ok(AddressRequest::Relative(value))
            } else {
                Ok(AddressRequest::Immediate(value))
            }
        }
        [Operand::Expression(expr)] => {
            let value = expr_value(module, expr, "m6805 expression")?;
            if has_mode(mnemonic, Mode::Relative) {
                Ok(AddressRequest::Relative(value))
            } else {
                Ok(AddressRequest::Address(value))
            }
        }
        [Operand::Memory(memory)] => memory_request(module, memory),
        [Operand::Register(register)] => {
            Ok(AddressRequest::Register(register_kind(module, register)?))
        }
        [Operand::TargetSpecific { kind, fields }] => {
            target_specific_request(module, *kind, fields)
        }
        [address, displacement] if has_mode(mnemonic, Mode::BitBranch) => {
            let address = address_value(module, address, "m6805 bit address")?;
            let displacement = branch_value(module, displacement, "m6805 bit branch displacement")?;
            Ok(AddressRequest::BitBranch {
                address,
                displacement,
            })
        }
        _ => Err(Error::Malformed("m6805 instruction operands")),
    }
}

fn memory_request(module: &AsmModule, memory: &MemoryOperand) -> Result<AddressRequest> {
    if memory.scale != 1 {
        return Err(Error::Unsupported("m6805 memory operand"));
    }

    let indexed = match (&memory.base, &memory.index) {
        (None, None) => false,
        (Some(register), None) | (None, Some(register)) => match register_kind(module, register)? {
            RegisterKind::X => true,
            RegisterKind::A | RegisterKind::Sp => {
                return Err(Error::Malformed("m6805 indexed register"));
            }
        },
        (Some(_), Some(_)) => return Err(Error::Unsupported("m6805 memory operand")),
    };

    match (&memory.displacement, indexed) {
        (None, true) => Ok(AddressRequest::Indexed0),
        (Some(expr), true) => {
            let value = expr_value(module, expr, "m6805 indexed displacement")?;
            Ok(AddressRequest::Indexed(value))
        }
        (Some(expr), false) => {
            let value = expr_value(module, expr, "m6805 memory displacement")?;
            Ok(AddressRequest::Address(value))
        }
        (None, false) => Err(Error::Malformed("m6805 memory displacement")),
    }
}

fn target_specific_request(
    module: &AsmModule,
    kind: stratum_asm::Symbol,
    fields: &[Operand],
) -> Result<AddressRequest> {
    let kind = module.resolve(kind)?;
    if matches_kind(kind, &["direct", "dir"]) {
        return exact_value(Mode::Direct, fields, "m6805 direct operand");
    }
    if matches_kind(kind, &["extended", "ext"]) {
        return exact_value(Mode::Extended, fields, "m6805 extended operand");
    }
    if matches_kind(kind, &["indexed", "idx", "indexed0", "ix", "ix0"]) {
        return exact_value(Mode::Indexed0, fields, "m6805 indexed operand");
    }
    if matches_kind(kind, &["indexed8", "idx8", "ix1"]) {
        return exact_value(Mode::Indexed8, fields, "m6805 indexed 8-bit operand");
    }
    if matches_kind(kind, &["indexed16", "idx16", "ix2"]) {
        return exact_value(Mode::Indexed16, fields, "m6805 indexed 16-bit operand");
    }
    if matches_kind(kind, &["relative", "rel"]) {
        return exact_value(Mode::Relative, fields, "m6805 relative operand");
    }
    if matches_kind(kind, &["imm", "immediate"]) {
        return exact_value(Mode::Immediate, fields, "m6805 immediate operand");
    }
    if matches_kind(kind, &["bit", "bitdirect", "bsc", "bbc"]) {
        return exact_value(Mode::BitDirect, fields, "m6805 bit operand");
    }
    if matches_kind(kind, &["bitbranch", "btb"]) {
        return exact_pair(Mode::BitBranch, fields, "m6805 bit branch operand");
    }
    Err(Error::Malformed("m6805 target-specific operand"))
}

fn exact_value(mode: Mode, fields: &[Operand], what: &'static str) -> Result<AddressRequest> {
    match fields {
        [] if mode == Mode::Indexed0 => Ok(AddressRequest::Exact {
            mode,
            first: None,
            second: None,
        }),
        [operand] => {
            let value = operand_value_without_module(operand, what)?;
            Ok(AddressRequest::Exact {
                mode,
                first: Some(value),
                second: None,
            })
        }
        _ => Err(Error::Malformed(what)),
    }
}

fn exact_pair(mode: Mode, fields: &[Operand], what: &'static str) -> Result<AddressRequest> {
    let [first, second] = fields else {
        return Err(Error::Malformed(what));
    };
    Ok(AddressRequest::Exact {
        mode,
        first: Some(operand_value_without_module(first, what)?),
        second: Some(operand_value_without_module(second, what)?),
    })
}

fn select_def(mnemonic: &str, request: AddressRequest) -> Result<Selected> {
    match request {
        AddressRequest::Inherent => selected_exact(mnemonic, Mode::Inherent, None, None),
        AddressRequest::Register(register) => {
            let mnemonic = register_mnemonic(mnemonic, register)?;
            selected_exact(mnemonic, Mode::Inherent, None, None)
        }
        AddressRequest::Immediate(value) => selected_immediate(mnemonic, value),
        AddressRequest::Address(value) => selected_address(mnemonic, value),
        AddressRequest::Indexed0 => selected_exact(mnemonic, Mode::Indexed0, None, None),
        AddressRequest::Indexed(value) => selected_indexed(mnemonic, value),
        AddressRequest::Relative(value) => {
            selected_exact(mnemonic, Mode::Relative, Some(value), None)
        }
        AddressRequest::BitBranch {
            address,
            displacement,
        } => selected_exact(mnemonic, Mode::BitBranch, Some(address), Some(displacement)),
        AddressRequest::Exact {
            mode,
            first,
            second,
        } => selected_exact(mnemonic, mode, first, second),
    }
}

fn selected_immediate(mnemonic: &str, value: i128) -> Result<Selected> {
    selected_exact(mnemonic, Mode::Immediate, Some(value), None)
}

fn selected_address(mnemonic: &str, value: i128) -> Result<Selected> {
    if direct_fits(value) {
        if let Some(def) = find_def(mnemonic, Mode::Direct) {
            return Ok(Selected {
                def,
                first: Some(value),
                second: None,
            });
        }
        if let Some(def) = find_def(mnemonic, Mode::BitDirect) {
            return Ok(Selected {
                def,
                first: Some(value),
                second: None,
            });
        }
    }
    find_def(mnemonic, Mode::Extended)
        .map(|def| Selected {
            def,
            first: Some(value),
            second: None,
        })
        .ok_or(Error::Unsupported("m6805 instruction addressing mode"))
}

fn selected_indexed(mnemonic: &str, value: i128) -> Result<Selected> {
    if direct_fits(value)
        && let Some(def) = find_def(mnemonic, Mode::Indexed8)
    {
        return Ok(Selected {
            def,
            first: Some(value),
            second: None,
        });
    }
    find_def(mnemonic, Mode::Indexed16)
        .map(|def| Selected {
            def,
            first: Some(value),
            second: None,
        })
        .ok_or(Error::Unsupported("m6805 instruction addressing mode"))
}

fn selected_exact(
    mnemonic: &str,
    mode: Mode,
    first: Option<i128>,
    second: Option<i128>,
) -> Result<Selected> {
    find_def(mnemonic, mode)
        .map(|def| Selected { def, first, second })
        .ok_or(Error::Unsupported("m6805 instruction addressing mode"))
}

fn encode_selected(selected: Selected) -> Result<Vec<u8>> {
    let mut bytes = vec![selected.def.opcode];
    match selected.def.mode {
        Mode::Inherent => {}
        Mode::Immediate => {
            let value = selected_first(selected)?;
            bytes.push(byte_value(value, "m6805 immediate")?);
        }
        Mode::Direct | Mode::BitDirect => {
            let value = selected_first(selected)?;
            bytes.push(direct_byte(value, "m6805 direct address")?);
        }
        Mode::Extended => {
            let value = selected_first(selected)?;
            bytes.extend_from_slice(&word_value(value, "m6805 extended address")?.to_be_bytes());
        }
        Mode::Indexed0 => {
            if selected.first.is_some_and(|value| value != 0) {
                return Err(Error::Malformed("m6805 indexed operand"));
            }
        }
        Mode::Indexed8 => {
            let value = selected_first(selected)?;
            bytes.push(direct_byte(value, "m6805 indexed 8-bit offset")?);
        }
        Mode::Indexed16 => {
            let value = selected_first(selected)?;
            bytes.extend_from_slice(
                &word_value(value, "m6805 indexed 16-bit offset")?.to_be_bytes(),
            );
        }
        Mode::Relative => {
            let value = selected_first(selected)?;
            bytes.push(relative_byte(value, "m6805 branch displacement")?);
        }
        Mode::BitBranch => {
            let address = selected_first(selected)?;
            let displacement = selected_second(selected)?;
            bytes.push(direct_byte(address, "m6805 bit address")?);
            bytes.push(relative_byte(
                displacement,
                "m6805 bit branch displacement",
            )?);
        }
    }
    Ok(bytes)
}

fn selected_first(selected: Selected) -> Result<i128> {
    selected
        .first
        .ok_or(Error::Malformed("m6805 missing operand value"))
}

fn selected_second(selected: Selected) -> Result<i128> {
    selected
        .second
        .ok_or(Error::Malformed("m6805 missing operand value"))
}

fn decoded_operands(module: &mut AsmModule, mode: Mode, bytes: &[u8]) -> Result<Vec<Operand>> {
    let operands = match mode {
        Mode::Inherent | Mode::Indexed0 => {
            if mode == Mode::Indexed0 {
                vec![decoded_indexed(module, None)?]
            } else {
                Vec::new()
            }
        }
        Mode::Immediate => {
            let value = i128::from(byte_at(bytes, 1)?);
            vec![Operand::Immediate(Expr::Integer(value))]
        }
        Mode::Direct | Mode::BitDirect => {
            let displacement = u16::from(byte_at(bytes, 1)?);
            vec![decoded_memory(displacement)]
        }
        Mode::Extended => vec![decoded_memory(word_at(bytes, 1)?)],
        Mode::Indexed8 => {
            let displacement = u16::from(byte_at(bytes, 1)?);
            vec![decoded_indexed(module, Some(displacement))?]
        }
        Mode::Indexed16 => vec![decoded_indexed(module, Some(word_at(bytes, 1)?))?],
        Mode::Relative => {
            let raw = byte_at(bytes, 1)?;
            let value = i8::from_ne_bytes([raw]);
            vec![Operand::Immediate(Expr::Integer(i128::from(value)))]
        }
        Mode::BitBranch => {
            let address = u16::from(byte_at(bytes, 1)?);
            let raw = byte_at(bytes, 2)?;
            let value = i8::from_ne_bytes([raw]);
            vec![
                decoded_memory(address),
                Operand::Immediate(Expr::Integer(i128::from(value))),
            ]
        }
    };
    Ok(operands)
}

fn decoded_memory(displacement: u16) -> Operand {
    let mut memory = MemoryOperand::new();
    memory.displacement = Some(Expr::Integer(i128::from(displacement)));
    Operand::Memory(memory)
}

fn decoded_indexed(module: &mut AsmModule, displacement: Option<u16>) -> Result<Operand> {
    let mut memory = MemoryOperand::new();
    memory.index = Some(decoded_register(module, RegisterKind::X)?);
    memory.displacement = displacement.map(|value| Expr::Integer(i128::from(value)));
    Ok(Operand::Memory(memory))
}

fn decoded_register(module: &mut AsmModule, register: RegisterKind) -> Result<Register> {
    Ok(Register {
        name: module.intern(register.name())?,
        class: Some(module.intern(register.class_name())?),
        index: Some(register.index()),
    })
}

fn decoded_instruction(
    module: &mut AsmModule,
    def: &OpDef,
    operands: Vec<Operand>,
    bytes: &[u8],
    len: usize,
) -> Result<(Instruction, usize)> {
    let mut instruction = Instruction::new(u32::from(def.opcode), module.intern(def.mnemonic)?);
    instruction.features.push(module.intern("base")?);
    if is_cmos_only(def) {
        instruction.features.push(module.intern("cmos")?);
    }
    instruction.operands = operands;
    instruction.encoding = Some(InstructionEncoding {
        bytes: bytes
            .get(..len)
            .ok_or(Error::ValueOutOfRange("m6805 instruction length"))?
            .to_vec(),
        canonical: true,
    });
    Ok((instruction, len))
}

fn raw_instruction(module: &mut AsmModule, opcode: u8) -> Result<(Instruction, usize)> {
    let mut instruction = Instruction::new(0, module.intern("insn")?);
    instruction.features.push(module.intern("raw")?);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(opcode))));
    instruction.encoding = Some(InstructionEncoding {
        bytes: vec![opcode],
        canonical: true,
    });
    Ok((instruction, 1))
}

fn find_def(mnemonic: &str, mode: Mode) -> Option<&'static OpDef> {
    let mnemonic = canonical_mnemonic(mnemonic);
    DEFS.iter()
        .find(|def| def.mode == mode && def.mnemonic.eq_ignore_ascii_case(mnemonic))
}

fn has_mode(mnemonic: &str, mode: Mode) -> bool {
    find_def(mnemonic, mode).is_some()
}

const fn is_cmos_only(def: &OpDef) -> bool {
    matches!(def.opcode, 0x8e | 0x8f)
}

fn form_enabled(module: &AsmModule, def: &OpDef) -> Result<bool> {
    if !is_cmos_only(def) {
        return Ok(true);
    }
    if let Some(mode) = module.target().mode {
        let mode = module.resolve(mode)?;
        if matches_kind(mode, &["m146805", "cmos", "m6805-cmos"]) {
            return Ok(true);
        }
    }
    for feature in &module.target().features {
        if module.resolve(*feature)?.eq_ignore_ascii_case("cmos") {
            return Ok(true);
        }
    }
    Ok(false)
}

fn canonical_mnemonic(mnemonic: &str) -> &str {
    if matches_kind(mnemonic, &["bhs"]) {
        "bcc"
    } else if matches_kind(mnemonic, &["blo"]) {
        "bcs"
    } else if matches_kind(mnemonic, &["asl"]) {
        "lsl"
    } else if matches_kind(mnemonic, &["asla"]) {
        "lsla"
    } else if matches_kind(mnemonic, &["aslx"]) {
        "lslx"
    } else if matches_kind(mnemonic, &["inx"]) {
        "incx"
    } else if matches_kind(mnemonic, &["dex"]) {
        "decx"
    } else {
        mnemonic
    }
}

fn is_raw_mnemonic(mnemonic: &str) -> bool {
    matches_kind(mnemonic, &["insn", ".byte", ".db", ".inst"])
}

fn register_mnemonic(mnemonic: &str, register: RegisterKind) -> Result<&'static str> {
    match register {
        RegisterKind::A => match mnemonic {
            name if matches_kind(name, &["neg"]) => Ok("nega"),
            name if matches_kind(name, &["com"]) => Ok("coma"),
            name if matches_kind(name, &["lsr"]) => Ok("lsra"),
            name if matches_kind(name, &["ror"]) => Ok("rora"),
            name if matches_kind(name, &["asr"]) => Ok("asra"),
            name if matches_kind(name, &["lsl", "asl"]) => Ok("lsla"),
            name if matches_kind(name, &["rol"]) => Ok("rola"),
            name if matches_kind(name, &["dec"]) => Ok("deca"),
            name if matches_kind(name, &["inc"]) => Ok("inca"),
            name if matches_kind(name, &["tst"]) => Ok("tsta"),
            name if matches_kind(name, &["clr"]) => Ok("clra"),
            _ => Err(Error::Unsupported("m6805 accumulator instruction")),
        },
        RegisterKind::X => match mnemonic {
            name if matches_kind(name, &["neg"]) => Ok("negx"),
            name if matches_kind(name, &["com"]) => Ok("comx"),
            name if matches_kind(name, &["lsr"]) => Ok("lsrx"),
            name if matches_kind(name, &["ror"]) => Ok("rorx"),
            name if matches_kind(name, &["asr"]) => Ok("asrx"),
            name if matches_kind(name, &["lsl", "asl"]) => Ok("lslx"),
            name if matches_kind(name, &["rol"]) => Ok("rolx"),
            name if matches_kind(name, &["dec", "dex"]) => Ok("decx"),
            name if matches_kind(name, &["inc", "inx"]) => Ok("incx"),
            name if matches_kind(name, &["tst"]) => Ok("tstx"),
            name if matches_kind(name, &["clr"]) => Ok("clrx"),
            _ => Err(Error::Unsupported("m6805 index-register instruction")),
        },
        RegisterKind::Sp => Err(Error::Unsupported("m6805 stack-register instruction")),
    }
}

fn register_kind(module: &AsmModule, register: &Register) -> Result<RegisterKind> {
    let name = module.resolve(register.name)?;
    if let Some(kind) = register_name(name) {
        return Ok(kind);
    }
    if let (Some(class), Some(index)) = (register.class, register.index) {
        let class = module.resolve(class)?;
        return classed_register_kind(class, index);
    }
    Err(Error::Malformed("m6805 register"))
}

fn classed_register_kind(class: &str, index: u16) -> Result<RegisterKind> {
    if matches_kind(class, &["accumulator", "acc"]) {
        match index {
            0 => Ok(RegisterKind::A),
            _ => Err(Error::ValueOutOfRange("m6805 accumulator register")),
        }
    } else if matches_kind(class, &["index", "idx"]) && index == 0 {
        Ok(RegisterKind::X)
    } else if matches_kind(class, &["stack", "sp"]) && index == 0 {
        Ok(RegisterKind::Sp)
    } else {
        Err(Error::Malformed("m6805 register"))
    }
}

fn register_name(name: &str) -> Option<RegisterKind> {
    let name = name.trim_start_matches(['%', '$']);
    if matches_kind(name, &["a", "acca"]) {
        Some(RegisterKind::A)
    } else if name.eq_ignore_ascii_case("x") {
        Some(RegisterKind::X)
    } else if matches_kind(name, &["s", "sp"]) {
        Some(RegisterKind::Sp)
    } else {
        None
    }
}

impl RegisterKind {
    const fn name(self) -> &'static str {
        match self {
            Self::A => "a",
            Self::X => "x",
            Self::Sp => "sp",
        }
    }

    const fn class_name(self) -> &'static str {
        match self {
            Self::A => "accumulator",
            Self::X => "index",
            Self::Sp => "stack",
        }
    }

    const fn index(self) -> u16 {
        match self {
            Self::A => 0,
            Self::X => 1,
            Self::Sp => 2,
        }
    }
}

fn operand_value_without_module(operand: &Operand, what: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => {
            expr_value_without_module(expr, what)
        }
        _ => Err(Error::Malformed(what)),
    }
}

fn address_value(module: &AsmModule, operand: &Operand, what: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => expr_value(module, expr, what),
        Operand::Memory(memory) => absolute_memory_value(module, memory, what),
        _ => Err(Error::Malformed(what)),
    }
}

fn branch_value(module: &AsmModule, operand: &Operand, what: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => expr_value(module, expr, what),
        _ => Err(Error::Malformed(what)),
    }
}

fn absolute_memory_value(
    module: &AsmModule,
    memory: &MemoryOperand,
    what: &'static str,
) -> Result<i128> {
    if memory.scale != 1 || memory.base.is_some() || memory.index.is_some() {
        return Err(Error::Unsupported(what));
    }
    let Some(displacement) = &memory.displacement else {
        return Err(Error::Malformed(what));
    };
    expr_value(module, displacement, what)
}

fn expr_value_without_module(expr: &Expr, what: &'static str) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        Expr::SectionOffset { offset, .. } => Ok(i128::from(*offset)),
        _ => Err(Error::Unsupported(what)),
    }
}

fn expr_value(module: &AsmModule, expr: &Expr, what: &'static str) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        Expr::SectionOffset { offset, .. } => Ok(i128::from(*offset)),
        Expr::Symbol(symbol) => module
            .resolve(*symbol)?
            .parse::<i128>()
            .map_err(|_| Error::Unsupported(what)),
        _ => Err(Error::Unsupported(what)),
    }
}

fn byte_value(value: i128, what: &'static str) -> Result<u8> {
    if !(-128..=255).contains(&value) {
        return Err(Error::ValueOutOfRange(what));
    }
    Ok(low_byte(value))
}

fn direct_byte(value: i128, what: &'static str) -> Result<u8> {
    if !direct_fits(value) {
        return Err(Error::ValueOutOfRange(what));
    }
    Ok(low_byte(value))
}

fn direct_fits(value: i128) -> bool {
    (0..=255).contains(&value)
}

fn relative_byte(value: i128, what: &'static str) -> Result<u8> {
    if !(-128..=127).contains(&value) {
        return Err(Error::ValueOutOfRange(what));
    }
    Ok(low_byte(value))
}

fn word_value(value: i128, what: &'static str) -> Result<u16> {
    if !(-32_768..=65_535).contains(&value) {
        return Err(Error::ValueOutOfRange(what));
    }
    Ok(low_word(value))
}

fn low_byte(value: i128) -> u8 {
    let [_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, byte] = value.to_be_bytes();
    byte
}

fn low_word(value: i128) -> u16 {
    let [_, _, _, _, _, _, _, _, _, _, _, _, _, _, high, low] = value.to_be_bytes();
    u16::from_be_bytes([high, low])
}

fn byte_at(bytes: &[u8], index: usize) -> Result<u8> {
    bytes
        .get(index)
        .copied()
        .ok_or(Error::Malformed("m6805 instruction length"))
}

fn word_at(bytes: &[u8], index: usize) -> Result<u16> {
    let high = byte_at(bytes, index)?;
    let low = byte_at(bytes, index + 1)?;
    Ok(u16::from_be_bytes([high, low]))
}

fn matches_kind(value: &str, candidates: &[&str]) -> bool {
    candidates
        .iter()
        .any(|candidate| value.eq_ignore_ascii_case(candidate))
}

#[cfg(test)]
mod tests {
    use super::{
        Backend, DEFS, DOCUMENTED_OPCODES, Expr, INSTRUCTION_FORMS, INSTRUCTIONS, METADATA, Mode,
        Operand, RAW_FORMS, Register, RegisterKind, address_value, backend, byte_at, byte_value,
        canonical_mnemonic, decoded_memory, direct_byte, direct_fits, expr_value,
        expr_value_without_module, find_def, has_mode, register_kind, register_mnemonic,
        register_name, relative_byte, word_at, word_value,
    };
    use alloc::vec;
    use alloc::vec::Vec;
    use stratum_asm::{
        AsmModule, AsmSectionId, AsmTarget, Instruction, IsaFamily, MemoryOperand, TargetBackend,
    };
    use stratum_oir::{Architecture, Endianness, PtrWidth, TargetSpec};

    #[rustfmt::skip]
    fn must<T, E>(result: Result<T, E>) -> T { match result { Ok(value) => value, Err(_) => std::process::abort() } }

    #[rustfmt::skip]
    fn some<T>(option: Option<T>) -> T { match option { Some(value) => value, None => std::process::abort() } }

    fn module() -> AsmModule {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::M6805));
        let cmos = must(module.intern("cmos"));
        module.target_mut().add_feature(cmos);
        module
    }

    fn hmos_module() -> AsmModule {
        AsmModule::new(AsmTarget::new(IsaFamily::M6805))
    }

    fn reg(module: &mut AsmModule, name: &str) -> Operand {
        Operand::Register(Register {
            name: must(module.intern(name)),
            class: None,
            index: None,
        })
    }

    fn classed_reg(module: &mut AsmModule, name: &str, class: &str, index: u16) -> Register {
        Register {
            name: must(module.intern(name)),
            class: Some(must(module.intern(class))),
            index: Some(index),
        }
    }

    fn memory(value: i128) -> Operand {
        let mut memory = MemoryOperand::new();
        memory.displacement = Some(Expr::Integer(value));
        Operand::Memory(memory)
    }

    fn indexed(module: &mut AsmModule, displacement: Option<i128>) -> Operand {
        let mut memory = MemoryOperand::new();
        memory.index = Some(Register {
            name: must(module.intern("x")),
            class: Some(must(module.intern("index"))),
            index: Some(0),
        });
        memory.displacement = displacement.map(Expr::Integer);
        Operand::Memory(memory)
    }

    fn target(module: &mut AsmModule, kind: &str, values: &[i128]) -> Operand {
        Operand::TargetSpecific {
            kind: must(module.intern(kind)),
            fields: values
                .iter()
                .map(|value| Operand::Expression(Expr::Integer(*value)))
                .collect(),
        }
    }

    fn target_empty(module: &mut AsmModule, kind: &str) -> Operand {
        Operand::TargetSpecific {
            kind: must(module.intern(kind)),
            fields: Vec::new(),
        }
    }

    fn sample_operands(module: &mut AsmModule, def: &super::OpDef) -> Vec<Operand> {
        match def.mode {
            Mode::Inherent => Vec::new(),
            Mode::Immediate => vec![Operand::Immediate(Expr::Integer(0x7f))],
            Mode::Direct | Mode::BitDirect => vec![memory(0x12)],
            Mode::Extended => vec![memory(0x1234)],
            Mode::Indexed0 => vec![indexed(module, None)],
            Mode::Indexed8 => vec![indexed(module, Some(0x34))],
            Mode::Indexed16 => vec![indexed(module, Some(0x1234))],
            Mode::Relative => vec![Operand::Immediate(Expr::Integer(-2))],
            Mode::BitBranch => vec![memory(0x12), Operand::Immediate(Expr::Integer(-2))],
        }
    }

    fn sample_bytes(def: &super::OpDef) -> Vec<u8> {
        match def.mode {
            Mode::Inherent | Mode::Indexed0 => vec![def.opcode],
            Mode::Immediate => vec![def.opcode, 0x7f],
            Mode::Direct | Mode::BitDirect => vec![def.opcode, 0x12],
            Mode::Extended | Mode::Indexed16 => vec![def.opcode, 0x12, 0x34],
            Mode::Indexed8 => vec![def.opcode, 0x34],
            Mode::Relative => vec![def.opcode, 0xfe],
            Mode::BitBranch => vec![def.opcode, 0x12, 0xfe],
        }
    }

    #[test]
    fn metadata_and_backend_report_raw_lossless_m6805() {
        let target_backend = Backend;
        assert_eq!(target_backend.family(), IsaFamily::M6805);
        assert_eq!(
            target_backend.instruction_count(),
            DOCUMENTED_OPCODES + RAW_FORMS
        );
        assert_eq!(target_backend.metadata().family, IsaFamily::M6805);
        assert_eq!(backend().family(), IsaFamily::M6805);
        assert_eq!(METADATA.instruction_forms, INSTRUCTION_FORMS);
        assert_eq!(INSTRUCTIONS.len(), 3);
        assert_eq!(
            INSTRUCTIONS.first().map(|instruction| instruction.opcode),
            Some(0x9d)
        );
    }

    #[test]
    fn raw_and_preserved_forms_round_trip() {
        let backend = backend();
        let mut module = module();
        let mnemonic = must(module.intern("nop"));
        let mut preserved = Instruction::new(0x9d, mnemonic);
        preserved.encoding = Some(stratum_asm::InstructionEncoding {
            bytes: vec![0x9d],
            canonical: true,
        });
        assert_eq!(
            must(backend.encode_instruction(&module, &preserved)),
            [0x9d]
        );

        let (decoded, len) = some(must(backend.decode_instruction(&mut module, &[0x9d, 0xff])));
        assert_eq!(len, 1);
        assert_eq!(must(module.resolve(decoded.mnemonic)), "nop");
        assert!(must(backend.decode_instruction(&mut module, &[0xa6])).is_none());
        assert!(must(backend.decode_instruction(&mut module, &[0x00, 0x12])).is_none());

        let (raw, len) = some(must(backend.decode_instruction(&mut module, &[0x31])));
        assert_eq!(len, 1);
        assert_eq!(must(module.resolve(raw.mnemonic)), "insn");
        assert_eq!(must(backend.encode_instruction(&module, &raw)), [0x31]);

        let raw_mnemonic = must(module.intern(".db"));
        let mut raw = Instruction::new(0, raw_mnemonic);
        raw.operands = vec![
            Operand::Expression(Expr::Integer(0x12)),
            Operand::Immediate(Expr::Integer(-1)),
        ];
        assert_eq!(
            must(backend.encode_instruction(&module, &raw)),
            [0x12, 0xff]
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "single table-style smoke test keeps common M6805 forms visible"
    )]
    fn common_forms_encode_and_decode() {
        let backend = backend();
        let mut module = module();
        let cases = [
            ("nop", Vec::new(), vec![0x9d]),
            (
                "lda",
                vec![Operand::Immediate(Expr::Integer(0x44))],
                vec![0xa6, 0x44],
            ),
            ("lda", vec![memory(0x20)], vec![0xb6, 0x20]),
            ("lda", vec![memory(0x1234)], vec![0xc6, 0x12, 0x34]),
            ("sta", vec![indexed(&mut module, None)], vec![0xf7]),
            ("jsr", vec![indexed(&mut module, Some(5))], vec![0xed, 0x05]),
            (
                "jsr",
                vec![indexed(&mut module, Some(0x1234))],
                vec![0xdd, 0x12, 0x34],
            ),
            (
                "bsr",
                vec![Operand::Immediate(Expr::Integer(-4))],
                vec![0xad, 0xfc],
            ),
            (
                "brset3",
                vec![memory(0x10), Operand::Immediate(Expr::Integer(-2))],
                vec![0x06, 0x10, 0xfe],
            ),
            ("bclr7", vec![memory(0x20)], vec![0x1f, 0x20]),
            (
                "bhs",
                vec![Operand::Immediate(Expr::Integer(4))],
                vec![0x24, 0x04],
            ),
            (
                "blo",
                vec![Operand::Immediate(Expr::Integer(4))],
                vec![0x25, 0x04],
            ),
            ("asl", vec![reg(&mut module, "a")], vec![0x48]),
            ("inc", vec![reg(&mut module, "x")], vec![0x5c]),
            ("inx", Vec::new(), vec![0x5c]),
            ("dex", Vec::new(), vec![0x5a]),
            (
                "lda",
                vec![target(&mut module, "indexed", &[0])],
                vec![0xf6],
            ),
            (
                "lda",
                vec![target_empty(&mut module, "indexed")],
                vec![0xf6],
            ),
            (
                "lda",
                vec![target(&mut module, "indexed8", &[0])],
                vec![0xe6, 0x00],
            ),
            (
                "lda",
                vec![target(&mut module, "indexed16", &[0x1234])],
                vec![0xd6, 0x12, 0x34],
            ),
            (
                "brclr0",
                vec![target(&mut module, "bitbranch", &[0x22, -1])],
                vec![0x01, 0x22, 0xff],
            ),
            (
                "bset0",
                vec![target(&mut module, "bit", &[0x22])],
                vec![0x10, 0x22],
            ),
            (
                "lda",
                vec![target(&mut module, "imm", &[-1])],
                vec![0xa6, 0xff],
            ),
            (
                "jmp",
                vec![target(&mut module, "extended", &[0x12])],
                vec![0xcc, 0x00, 0x12],
            ),
            (
                "jmp",
                vec![target(&mut module, "direct", &[0x12])],
                vec![0xbc, 0x12],
            ),
            (
                "bra",
                vec![target(&mut module, "relative", &[-1])],
                vec![0x20, 0xff],
            ),
            (
                "bra",
                vec![Operand::Expression(Expr::Integer(-2))],
                vec![0x20, 0xfe],
            ),
        ];

        for (mnemonic, operands, expected) in cases {
            let symbol = must(module.intern(mnemonic));
            let mut instruction = Instruction::new(0, symbol);
            instruction.operands = operands;
            assert_eq!(
                must(backend.encode_instruction(&module, &instruction)),
                expected
            );

            let (decoded, len) = some(must(backend.decode_instruction(&mut module, &expected)));
            assert_eq!(len, expected.len());
            assert_eq!(
                must(backend.encode_instruction(&module, &decoded)),
                expected
            );
        }
    }

    #[test]
    fn all_documented_opcode_slots_are_covered() {
        for (position, def) in DEFS.iter().enumerate() {
            assert!(
                !DEFS
                    .iter()
                    .skip(position + 1)
                    .any(|other| other.opcode == def.opcode)
            );
        }
        let documented = (0u8..=u8::MAX)
            .filter(|opcode| DEFS.iter().any(|def| def.opcode == *opcode))
            .count();
        let unassigned = usize::from(u8::MAX) + 1 - documented;
        assert_eq!(documented, DOCUMENTED_OPCODES);
        assert_eq!(unassigned, 51);
        assert!(DEFS.iter().any(|def| def.opcode == 0x00));
        assert!(!DEFS.iter().any(|def| def.opcode == 0x31));
        assert!(!DEFS.iter().any(|def| def.opcode == 0xa7));
        assert!(DEFS.iter().any(|def| def.opcode == 0xff));
    }

    #[test]
    fn every_documented_opcode_decodes_and_reencodes() {
        let backend = backend();
        let mut module = module();
        for def in DEFS {
            let bytes = sample_bytes(def);
            let (instruction, len) = some(must(backend.decode_instruction(&mut module, &bytes)));
            assert_eq!(len, bytes.len());
            assert_eq!(
                must(backend.encode_instruction(&module, &instruction)),
                bytes
            );
        }
    }

    #[test]
    fn all_256_opcode_slots_follow_the_documented_or_raw_policy() {
        let backend = backend();
        let mut module = module();
        let mut documented = 0;
        let mut raw = 0;

        for opcode in u8::MIN..=u8::MAX {
            if let Some(def) = DEFS.iter().find(|def| def.opcode == opcode) {
                documented += 1;
                let bytes = sample_bytes(def);
                let (decoded, len) = some(must(backend.decode_instruction(&mut module, &bytes)));
                assert_eq!(len, def.mode.len());
                assert_eq!(must(module.resolve(decoded.mnemonic)), def.mnemonic);
                assert_eq!(must(backend.encode_instruction(&module, &decoded)), bytes);
            } else {
                raw += 1;
                let (decoded, len) = some(must(backend.decode_instruction(&mut module, &[opcode])));
                assert_eq!(len, 1);
                assert_eq!(must(module.resolve(decoded.mnemonic)), "insn");
                assert_eq!(
                    must(backend.encode_instruction(&module, &decoded)),
                    [opcode]
                );
            }
        }

        assert_eq!(documented, DOCUMENTED_OPCODES);
        assert_eq!(raw, 51);
    }

    #[test]
    fn stop_and_wait_are_gated_to_the_cmos_family() {
        let backend = backend();
        let mut hmos = hmos_module();

        for (mnemonic, opcode) in [("stop", 0x8e), ("wait", 0x8f)] {
            let instruction = Instruction::new(0, must(hmos.intern(mnemonic)));
            assert!(backend.encode_instruction(&hmos, &instruction).is_err());
            let (decoded, len) = some(must(backend.decode_instruction(&mut hmos, &[opcode])));
            assert_eq!(len, 1);
            assert_eq!(must(hmos.resolve(decoded.mnemonic)), "insn");
        }

        let mut cmos = module();
        for (mnemonic, opcode) in [("stop", 0x8e), ("wait", 0x8f)] {
            let instruction = Instruction::new(0, must(cmos.intern(mnemonic)));
            assert_eq!(
                must(backend.encode_instruction(&cmos, &instruction)),
                [opcode]
            );
            let (decoded, len) = some(must(backend.decode_instruction(&mut cmos, &[opcode])));
            assert_eq!(len, 1);
            assert_eq!(must(cmos.resolve(decoded.mnemonic)), mnemonic);
            assert!(
                decoded
                    .features
                    .iter()
                    .any(|feature| must(cmos.resolve(*feature)) == "cmos")
            );
        }

        let mut mode_selected = hmos_module();
        let mode = must(mode_selected.intern("m146805"));
        mode_selected.target_mut().mode = Some(mode);
        let wait = Instruction::new(0, must(mode_selected.intern("wait")));
        assert_eq!(
            must(backend.encode_instruction(&mode_selected, &wait)),
            [0x8f]
        );
    }

    #[test]
    fn every_documented_form_encodes_to_table_opcode() {
        let backend = backend();
        let mut module = module();
        for def in DEFS {
            let symbol = must(module.intern(def.mnemonic));
            let mut instruction = Instruction::new(u32::from(def.opcode), symbol);
            instruction.operands = sample_operands(&mut module, def);
            let encoded = must(backend.encode_instruction(&module, &instruction));
            assert_eq!(encoded, sample_bytes(def));
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "edge coverage keeps the backend's private validation helpers exercised"
    )]
    fn private_validation_edges_are_covered() {
        let backend = backend();
        let mut module = module();

        let made = super::def("nop", Mode::Inherent, 0x9d);
        assert_eq!(made.mnemonic, "nop");
        assert_eq!(made.mode, Mode::Inherent);
        assert_eq!(made.opcode, 0x9d);
        assert!(must(backend.decode_instruction(&mut module, &[])).is_none());

        let cmos_def = some(DEFS.iter().find(|def| def.opcode == 0x8e));
        let mut donor = hmos_module();
        let mut unresolved = must(donor.intern("donor-0"));
        for index in 1..32 {
            unresolved = must(donor.intern(&alloc::format!("donor-{index}")));
        }
        let mut invalid_mode = hmos_module();
        invalid_mode.target_mut().mode = Some(unresolved);
        assert!(super::form_enabled(&invalid_mode, cmos_def).is_err());
        let mut invalid_feature = hmos_module();
        invalid_feature.target_mut().features.push(unresolved);
        assert!(super::form_enabled(&invalid_feature, cmos_def).is_err());
        let mut non_cmos_mode = hmos_module();
        let hmos_mode = must(non_cmos_mode.intern("hmos"));
        non_cmos_mode.target_mut().mode = Some(hmos_mode);
        assert!(!must(super::form_enabled(&non_cmos_mode, cmos_def)));
        let mut non_cmos_feature = hmos_module();
        let hmos_feature = must(non_cmos_feature.intern("hmos"));
        non_cmos_feature.target_mut().features.push(hmos_feature);
        assert!(!must(super::form_enabled(&non_cmos_feature, cmos_def)));

        let raw_symbol = must(module.intern("insn"));
        let mut raw = Instruction::new(0, raw_symbol);
        assert!(backend.encode_instruction(&module, &raw).is_err());
        raw.operands = vec![Operand::Immediate(Expr::Integer(256))];
        assert!(backend.encode_instruction(&module, &raw).is_err());
        raw.operands = vec![Operand::Memory(MemoryOperand::new())];
        assert!(backend.encode_instruction(&module, &raw).is_err());

        let lda_symbol = must(module.intern("lda"));
        let mut lda = Instruction::new(0, lda_symbol);
        lda.operands = vec![Operand::Immediate(Expr::Integer(256))];
        assert!(backend.encode_instruction(&module, &lda).is_err());
        lda.operands = vec![Operand::Immediate(Expr::Integer(-129))];
        assert!(backend.encode_instruction(&module, &lda).is_err());
        lda.operands = vec![target(&mut module, "bad", &[1])];
        assert!(backend.encode_instruction(&module, &lda).is_err());
        lda.operands = vec![target(&mut module, "direct", &[1, 2])];
        assert!(backend.encode_instruction(&module, &lda).is_err());
        lda.operands = vec![target(&mut module, "indexed", &[1])];
        assert!(backend.encode_instruction(&module, &lda).is_err());
        lda.operands = vec![target(&mut module, "indexed8", &[256])];
        assert!(backend.encode_instruction(&module, &lda).is_err());
        lda.operands = vec![target(&mut module, "imm", &[256])];
        assert!(backend.encode_instruction(&module, &lda).is_err());

        let sta_symbol = must(module.intern("sta"));
        let mut sta = Instruction::new(0, sta_symbol);
        sta.operands = vec![Operand::Immediate(Expr::Integer(1))];
        assert!(backend.encode_instruction(&module, &sta).is_err());
        sta.operands = vec![Operand::Register(classed_reg(&mut module, "x", "index", 0))];
        assert!(backend.encode_instruction(&module, &sta).is_err());
        sta.operands = vec![
            Operand::Expression(Expr::Integer(1)),
            Operand::Expression(Expr::Integer(2)),
        ];
        assert!(backend.encode_instruction(&module, &sta).is_err());

        let nop_symbol = must(module.intern("nop"));
        let mut nop = Instruction::new(0, nop_symbol);
        nop.operands = vec![Operand::Expression(Expr::Integer(1))];
        assert!(backend.encode_instruction(&module, &nop).is_err());

        let bsr_symbol = must(module.intern("bsr"));
        let mut bsr = Instruction::new(0, bsr_symbol);
        bsr.operands = vec![Operand::Immediate(Expr::Integer(128))];
        assert!(backend.encode_instruction(&module, &bsr).is_err());

        let brset_symbol = must(module.intern("brset0"));
        let mut brset = Instruction::new(0, brset_symbol);
        brset.operands = vec![memory(256), Operand::Immediate(Expr::Integer(1))];
        assert!(backend.encode_instruction(&module, &brset).is_err());
        brset.operands = vec![memory(1), Operand::Immediate(Expr::Integer(128))];
        assert!(backend.encode_instruction(&module, &brset).is_err());
        brset.operands = vec![memory(1), memory(2)];
        assert!(backend.encode_instruction(&module, &brset).is_err());
        brset.operands = vec![target(&mut module, "bitbranch", &[1])];
        assert!(backend.encode_instruction(&module, &brset).is_err());

        let set_symbol = must(module.intern("bset0"));
        let mut bset = Instruction::new(0, set_symbol);
        bset.operands = vec![memory(256)];
        assert!(backend.encode_instruction(&module, &bset).is_err());

        let mut bad_memory = MemoryOperand::new();
        assert!(address_value(&module, &Operand::Memory(bad_memory.clone()), "test").is_err());
        bad_memory.scale = 2;
        bad_memory.displacement = Some(Expr::Integer(1));
        assert!(address_value(&module, &Operand::Memory(bad_memory), "test").is_err());

        let mut scaled = MemoryOperand::new();
        scaled.scale = 2;
        scaled.displacement = Some(Expr::Integer(1));
        lda.operands = vec![Operand::Memory(scaled)];
        assert!(backend.encode_instruction(&module, &lda).is_err());

        let empty_memory = MemoryOperand::new();
        lda.operands = vec![Operand::Memory(empty_memory)];
        assert!(backend.encode_instruction(&module, &lda).is_err());

        let mut indexed_a = MemoryOperand::new();
        indexed_a.index = Some(classed_reg(&mut module, "a", "accumulator", 0));
        indexed_a.displacement = Some(Expr::Integer(0));
        lda.operands = vec![Operand::Memory(indexed_a)];
        assert!(backend.encode_instruction(&module, &lda).is_err());

        let mut indexed_two = MemoryOperand::new();
        indexed_two.base = Some(classed_reg(&mut module, "x", "index", 0));
        indexed_two.index = Some(classed_reg(&mut module, "x", "index", 0));
        indexed_two.displacement = Some(Expr::Integer(0));
        lda.operands = vec![Operand::Memory(indexed_two)];
        assert!(backend.encode_instruction(&module, &lda).is_err());

        let bad_reg = classed_reg(&mut module, "r2", "accumulator", 2);
        assert!(register_kind(&module, &bad_reg).is_err());
        let class_acc = classed_reg(&mut module, "r0", "accumulator", 0);
        assert_eq!(must(register_kind(&module, &class_acc)), RegisterKind::A);
        let class_index = classed_reg(&mut module, "r0", "idx", 0);
        assert_eq!(must(register_kind(&module, &class_index)), RegisterKind::X);
        let class_stack = classed_reg(&mut module, "r0", "sp", 0);
        assert_eq!(must(register_kind(&module, &class_stack)), RegisterKind::Sp);
        let plain_unknown = Register {
            name: must(module.intern("r2")),
            class: None,
            index: None,
        };
        assert!(register_kind(&module, &plain_unknown).is_err());
        let unknown_reg = classed_reg(&mut module, "r2", "general", 0);
        assert!(register_kind(&module, &unknown_reg).is_err());
        let bad_index = classed_reg(&mut module, "r2", "index", 1);
        assert!(register_kind(&module, &bad_index).is_err());
        let bad_stack_index = classed_reg(&mut module, "r2", "sp", 1);
        assert!(register_kind(&module, &bad_stack_index).is_err());
        let stack_reg = classed_reg(&mut module, "sp", "stack", 0);
        assert!(register_kind(&module, &stack_reg).is_ok());
        assert!(register_mnemonic("lda", RegisterKind::A).is_err());
        assert!(register_mnemonic("lda", RegisterKind::X).is_err());
        assert!(register_mnemonic("lda", RegisterKind::Sp).is_err());
        assert_eq!(must(register_mnemonic("asl", RegisterKind::A)), "lsla");
        assert_eq!(must(register_mnemonic("dex", RegisterKind::X)), "decx");
        assert_eq!(register_name("%a"), Some(RegisterKind::A));
        assert_eq!(register_name("$x"), Some(RegisterKind::X));
        assert_eq!(register_name("sp"), Some(RegisterKind::Sp));
        assert_eq!(register_name("b"), None);

        assert_eq!(canonical_mnemonic("BHS"), "bcc");
        assert_eq!(canonical_mnemonic("BLO"), "bcs");
        assert_eq!(canonical_mnemonic("ASL"), "lsl");
        assert_eq!(canonical_mnemonic("ASLA"), "lsla");
        assert_eq!(canonical_mnemonic("ASLX"), "lslx");
        assert_eq!(canonical_mnemonic("INX"), "incx");
        assert_eq!(canonical_mnemonic("DEX"), "decx");
        assert_eq!(canonical_mnemonic("lda"), "lda");
        assert!(has_mode("lda", Mode::Immediate));
        assert!(!has_mode("sta", Mode::Immediate));
        assert!(has_mode("bset0", Mode::BitDirect));
        assert!(find_def("asl", Mode::Direct).is_some());

        assert_eq!(RegisterKind::A.name(), "a");
        assert_eq!(RegisterKind::X.name(), "x");
        assert_eq!(RegisterKind::Sp.name(), "sp");
        assert_eq!(RegisterKind::A.class_name(), "accumulator");
        assert_eq!(RegisterKind::X.class_name(), "index");
        assert_eq!(RegisterKind::Sp.class_name(), "stack");
        assert_eq!(RegisterKind::A.index(), 0);
        assert_eq!(RegisterKind::X.index(), 1);
        assert_eq!(RegisterKind::Sp.index(), 2);

        assert_eq!(decoded_memory(0x12), memory(0x12));
        assert_eq!(
            must(address_value(
                &module,
                &Operand::Immediate(Expr::Integer(3)),
                "test",
            )),
            3
        );
        assert_eq!(must(address_value(&module, &memory(3), "test")), 3);
        let register_operand = reg(&mut module, "x");
        assert!(address_value(&module, &register_operand, "test").is_err());

        let section_expr = Expr::SectionOffset {
            section: AsmSectionId::from_raw(0),
            offset: 7,
        };
        assert_eq!(must(expr_value_without_module(&section_expr, "test")), 7);
        assert_eq!(must(expr_value(&module, &section_expr, "test")), 7);
        let symbol = must(module.intern("123"));
        assert_eq!(
            must(expr_value(&module, &Expr::Symbol(symbol), "test")),
            123
        );
        let bad_symbol = must(module.intern("abc"));
        assert!(expr_value(&module, &Expr::Symbol(bad_symbol), "test").is_err());
        assert!(expr_value_without_module(&Expr::Symbol(symbol), "test").is_err());
        assert!(
            expr_value(
                &module,
                &Expr::unary(stratum_asm::UnaryOp::Neg, Expr::Integer(1)),
                "test",
            )
            .is_err()
        );

        assert_eq!(must(byte_value(-1, "test")), 0xff);
        assert!(byte_value(-129, "test").is_err());
        assert_eq!(must(direct_byte(255, "test")), 0xff);
        assert!(direct_byte(-1, "test").is_err());
        assert!(direct_fits(255));
        assert!(!direct_fits(256));
        assert_eq!(must(relative_byte(-1, "test")), 0xff);
        assert!(relative_byte(128, "test").is_err());
        assert_eq!(must(word_value(-1, "test")), 0xffff);
        assert!(word_value(-32_769, "test").is_err());
        assert!(byte_at(&[], 0).is_err());
        assert!(word_at(&[0x12], 0).is_err());

        let target_spec = TargetSpec::new(Architecture::M6805, Endianness::Big, PtrWidth::W16);
        assert_eq!(target_spec.arch, Architecture::M6805);
    }

    #[test]
    fn register_mnemonics_and_edge_branches_are_covered() {
        let backend = backend();
        let mut module = module();

        // Relative and Immediate addressing modes are disjoint across all M6805 mnemonics.
        assert!(
            DEFS.iter()
                .filter(|def| def.mode == Mode::Relative)
                .all(|def| !has_mode(def.mnemonic, Mode::Immediate))
        );

        // Non-Indexed0 target-specific operand rejects an empty field list.
        let lda_symbol = must(module.intern("lda"));
        let mut lda = Instruction::new(0, lda_symbol);
        lda.operands = vec![target_empty(&mut module, "direct")];
        assert!(backend.encode_instruction(&module, &lda).is_err());

        // Small indexed displacement on a mnemonic without Indexed8/Indexed16 is rejected.
        let nop_symbol = must(module.intern("nop"));
        let mut nop = Instruction::new(0, nop_symbol);
        nop.operands = vec![indexed(&mut module, Some(1))];
        assert!(backend.encode_instruction(&module, &nop).is_err());

        // All accumulator and index register-operand forms map to their inherent opcodes.
        for (mnemonic, expected_name, opcode) in [
            ("neg", "nega", 0x40_u8),
            ("com", "coma", 0x43),
            ("lsr", "lsra", 0x44),
            ("ror", "rora", 0x46),
            ("asr", "asra", 0x47),
            ("lsl", "lsla", 0x48),
            ("asl", "lsla", 0x48),
            ("rol", "rola", 0x49),
            ("dec", "deca", 0x4a),
            ("inc", "inca", 0x4c),
            ("tst", "tsta", 0x4d),
            ("clr", "clra", 0x4f),
        ] {
            assert_eq!(
                must(register_mnemonic(mnemonic, RegisterKind::A)),
                expected_name
            );
            let mut instruction = Instruction::new(0, must(module.intern(mnemonic)));
            instruction.operands = vec![reg(&mut module, "a")];
            assert_eq!(
                must(backend.encode_instruction(&module, &instruction)),
                [opcode]
            );
        }

        for (mnemonic, expected_name, opcode) in [
            ("neg", "negx", 0x50_u8),
            ("com", "comx", 0x53),
            ("lsr", "lsrx", 0x54),
            ("ror", "rorx", 0x56),
            ("asr", "asrx", 0x57),
            ("lsl", "lslx", 0x58),
            ("asl", "lslx", 0x58),
            ("rol", "rolx", 0x59),
            ("dec", "decx", 0x5a),
            ("dex", "decx", 0x5a),
            ("inc", "incx", 0x5c),
            ("inx", "incx", 0x5c),
            ("tst", "tstx", 0x5d),
            ("clr", "clrx", 0x5f),
        ] {
            assert_eq!(
                must(register_mnemonic(mnemonic, RegisterKind::X)),
                expected_name
            );
            let mut instruction = Instruction::new(0, must(module.intern(mnemonic)));
            instruction.operands = vec![reg(&mut module, "x")];
            assert_eq!(
                must(backend.encode_instruction(&module, &instruction)),
                [opcode]
            );
        }

        // Bit-branch absolute memory operands reject base or index registers.
        let mut base_memory = MemoryOperand::new();
        base_memory.base = Some(classed_reg(&mut module, "x", "index", 0));
        base_memory.displacement = Some(Expr::Integer(1));
        assert!(address_value(&module, &Operand::Memory(base_memory), "test").is_err());

        let mut index_memory = MemoryOperand::new();
        index_memory.index = Some(classed_reg(&mut module, "x", "index", 0));
        index_memory.displacement = Some(Expr::Integer(1));
        assert!(address_value(&module, &Operand::Memory(index_memory), "test").is_err());
    }
}
