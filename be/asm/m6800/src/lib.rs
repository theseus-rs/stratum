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

const RAW_FORMS: usize = 1;
const DOCUMENTED_OPCODES: usize = 197;

/// Total number of instruction forms exposed by the Motorola 6800 backend.
pub const INSTRUCTION_FORMS: usize = DOCUMENTED_OPCODES + RAW_FORMS;

const SPEC_PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Motorola 6800 neutral architecture facts; see docs/provenance/cleanroom/m6800.toml and AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "2026-12-04; clean-room 8-bit big-endian M6800 ISA specification covering 197 structured forms across inherent, accumulator, immediate, direct, indexed, extended, and relative addressing modes plus 59 raw preservation byte slots",
    },
    TableProvenance {
        source: "Stratum first-party M6800 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "2026-12-04; neutral clean-room specification facts and validation evidence are maintained in docs/provenance/cleanroom/m6800.toml and docs/provenance/backends/families.json",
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

const FEATURES: &[&str] = &["base", "raw"];

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x01,
        mnemonic: "nop",
        operands: &[],
        little: &[0x01],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x39,
        mnemonic: "rts",
        operands: &[],
        little: &[0x39],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x3f,
        mnemonic: "swi",
        operands: &[],
        little: &[0x3f],
        big: None,
    },
];

/// Family metadata (aliases, modes, features, and provenance) for Motorola 6800.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::M6800,
    aliases: &["m6800", "mc6800", "6800", "motorola6800", "motorola-6800"],
    modes: &["mc6800", "m6800"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: SPEC_PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Zero-sized Motorola 6800 assembly backend implementing `stratum_asm::TargetBackend`.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the `IsaFamily` handled by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::M6800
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

/// Constructs a new Motorola 6800 [`Backend`] instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Inherent,
    Immediate8,
    Immediate16,
    Direct,
    Indexed,
    Extended,
    Relative,
}

impl Mode {
    const fn len(self) -> usize {
        match self {
            Self::Inherent => 1,
            Self::Immediate8 | Self::Direct | Self::Indexed | Self::Relative => 2,
            Self::Immediate16 | Self::Extended => 3,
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
enum Accumulator {
    A,
    B,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegisterKind {
    Accumulator(Accumulator),
    X,
    Sp,
}

#[derive(Debug, Clone, Copy)]
enum AddressRequest {
    Inherent,
    Accumulator(Accumulator),
    Immediate(i128),
    Address(i128),
    Indexed(i128),
    Relative(i128),
    Exact { mode: Mode, value: Option<i128> },
}

#[derive(Debug, Clone, Copy)]
struct Selected {
    def: &'static OpDef,
    value: Option<i128>,
}

const DEFS: &[OpDef] = &[
    def("nop", Mode::Inherent, 0x01),
    def("tap", Mode::Inherent, 0x06),
    def("tpa", Mode::Inherent, 0x07),
    def("inx", Mode::Inherent, 0x08),
    def("dex", Mode::Inherent, 0x09),
    def("clv", Mode::Inherent, 0x0a),
    def("sev", Mode::Inherent, 0x0b),
    def("clc", Mode::Inherent, 0x0c),
    def("sec", Mode::Inherent, 0x0d),
    def("cli", Mode::Inherent, 0x0e),
    def("sei", Mode::Inherent, 0x0f),
    def("sba", Mode::Inherent, 0x10),
    def("cba", Mode::Inherent, 0x11),
    def("tab", Mode::Inherent, 0x16),
    def("tba", Mode::Inherent, 0x17),
    def("daa", Mode::Inherent, 0x19),
    def("aba", Mode::Inherent, 0x1b),
    def("bra", Mode::Relative, 0x20),
    def("bhi", Mode::Relative, 0x22),
    def("bls", Mode::Relative, 0x23),
    def("bcc", Mode::Relative, 0x24),
    def("bcs", Mode::Relative, 0x25),
    def("bne", Mode::Relative, 0x26),
    def("beq", Mode::Relative, 0x27),
    def("bvc", Mode::Relative, 0x28),
    def("bvs", Mode::Relative, 0x29),
    def("bpl", Mode::Relative, 0x2a),
    def("bmi", Mode::Relative, 0x2b),
    def("bge", Mode::Relative, 0x2c),
    def("blt", Mode::Relative, 0x2d),
    def("bgt", Mode::Relative, 0x2e),
    def("ble", Mode::Relative, 0x2f),
    def("tsx", Mode::Inherent, 0x30),
    def("ins", Mode::Inherent, 0x31),
    def("pula", Mode::Inherent, 0x32),
    def("pulb", Mode::Inherent, 0x33),
    def("des", Mode::Inherent, 0x34),
    def("txs", Mode::Inherent, 0x35),
    def("psha", Mode::Inherent, 0x36),
    def("pshb", Mode::Inherent, 0x37),
    def("rts", Mode::Inherent, 0x39),
    def("rti", Mode::Inherent, 0x3b),
    def("wai", Mode::Inherent, 0x3e),
    def("swi", Mode::Inherent, 0x3f),
    def("nega", Mode::Inherent, 0x40),
    def("coma", Mode::Inherent, 0x43),
    def("lsra", Mode::Inherent, 0x44),
    def("rora", Mode::Inherent, 0x46),
    def("asra", Mode::Inherent, 0x47),
    def("asla", Mode::Inherent, 0x48),
    def("rola", Mode::Inherent, 0x49),
    def("deca", Mode::Inherent, 0x4a),
    def("inca", Mode::Inherent, 0x4c),
    def("tsta", Mode::Inherent, 0x4d),
    def("clra", Mode::Inherent, 0x4f),
    def("negb", Mode::Inherent, 0x50),
    def("comb", Mode::Inherent, 0x53),
    def("lsrb", Mode::Inherent, 0x54),
    def("rorb", Mode::Inherent, 0x56),
    def("asrb", Mode::Inherent, 0x57),
    def("aslb", Mode::Inherent, 0x58),
    def("rolb", Mode::Inherent, 0x59),
    def("decb", Mode::Inherent, 0x5a),
    def("incb", Mode::Inherent, 0x5c),
    def("tstb", Mode::Inherent, 0x5d),
    def("clrb", Mode::Inherent, 0x5f),
    def("neg", Mode::Indexed, 0x60),
    def("com", Mode::Indexed, 0x63),
    def("lsr", Mode::Indexed, 0x64),
    def("ror", Mode::Indexed, 0x66),
    def("asr", Mode::Indexed, 0x67),
    def("asl", Mode::Indexed, 0x68),
    def("rol", Mode::Indexed, 0x69),
    def("dec", Mode::Indexed, 0x6a),
    def("inc", Mode::Indexed, 0x6c),
    def("tst", Mode::Indexed, 0x6d),
    def("jmp", Mode::Indexed, 0x6e),
    def("clr", Mode::Indexed, 0x6f),
    def("neg", Mode::Extended, 0x70),
    def("com", Mode::Extended, 0x73),
    def("lsr", Mode::Extended, 0x74),
    def("ror", Mode::Extended, 0x76),
    def("asr", Mode::Extended, 0x77),
    def("asl", Mode::Extended, 0x78),
    def("rol", Mode::Extended, 0x79),
    def("dec", Mode::Extended, 0x7a),
    def("inc", Mode::Extended, 0x7c),
    def("tst", Mode::Extended, 0x7d),
    def("jmp", Mode::Extended, 0x7e),
    def("clr", Mode::Extended, 0x7f),
    def("suba", Mode::Immediate8, 0x80),
    def("cmpa", Mode::Immediate8, 0x81),
    def("sbca", Mode::Immediate8, 0x82),
    def("anda", Mode::Immediate8, 0x84),
    def("bita", Mode::Immediate8, 0x85),
    def("ldaa", Mode::Immediate8, 0x86),
    def("eora", Mode::Immediate8, 0x88),
    def("adca", Mode::Immediate8, 0x89),
    def("oraa", Mode::Immediate8, 0x8a),
    def("adda", Mode::Immediate8, 0x8b),
    def("cpx", Mode::Immediate16, 0x8c),
    def("bsr", Mode::Relative, 0x8d),
    def("lds", Mode::Immediate16, 0x8e),
    def("suba", Mode::Direct, 0x90),
    def("cmpa", Mode::Direct, 0x91),
    def("sbca", Mode::Direct, 0x92),
    def("anda", Mode::Direct, 0x94),
    def("bita", Mode::Direct, 0x95),
    def("ldaa", Mode::Direct, 0x96),
    def("staa", Mode::Direct, 0x97),
    def("eora", Mode::Direct, 0x98),
    def("adca", Mode::Direct, 0x99),
    def("oraa", Mode::Direct, 0x9a),
    def("adda", Mode::Direct, 0x9b),
    def("cpx", Mode::Direct, 0x9c),
    def("lds", Mode::Direct, 0x9e),
    def("sts", Mode::Direct, 0x9f),
    def("suba", Mode::Indexed, 0xa0),
    def("cmpa", Mode::Indexed, 0xa1),
    def("sbca", Mode::Indexed, 0xa2),
    def("anda", Mode::Indexed, 0xa4),
    def("bita", Mode::Indexed, 0xa5),
    def("ldaa", Mode::Indexed, 0xa6),
    def("staa", Mode::Indexed, 0xa7),
    def("eora", Mode::Indexed, 0xa8),
    def("adca", Mode::Indexed, 0xa9),
    def("oraa", Mode::Indexed, 0xaa),
    def("adda", Mode::Indexed, 0xab),
    def("cpx", Mode::Indexed, 0xac),
    def("jsr", Mode::Indexed, 0xad),
    def("lds", Mode::Indexed, 0xae),
    def("sts", Mode::Indexed, 0xaf),
    def("suba", Mode::Extended, 0xb0),
    def("cmpa", Mode::Extended, 0xb1),
    def("sbca", Mode::Extended, 0xb2),
    def("anda", Mode::Extended, 0xb4),
    def("bita", Mode::Extended, 0xb5),
    def("ldaa", Mode::Extended, 0xb6),
    def("staa", Mode::Extended, 0xb7),
    def("eora", Mode::Extended, 0xb8),
    def("adca", Mode::Extended, 0xb9),
    def("oraa", Mode::Extended, 0xba),
    def("adda", Mode::Extended, 0xbb),
    def("cpx", Mode::Extended, 0xbc),
    def("jsr", Mode::Extended, 0xbd),
    def("lds", Mode::Extended, 0xbe),
    def("sts", Mode::Extended, 0xbf),
    def("subb", Mode::Immediate8, 0xc0),
    def("cmpb", Mode::Immediate8, 0xc1),
    def("sbcb", Mode::Immediate8, 0xc2),
    def("andb", Mode::Immediate8, 0xc4),
    def("bitb", Mode::Immediate8, 0xc5),
    def("ldab", Mode::Immediate8, 0xc6),
    def("eorb", Mode::Immediate8, 0xc8),
    def("adcb", Mode::Immediate8, 0xc9),
    def("orab", Mode::Immediate8, 0xca),
    def("addb", Mode::Immediate8, 0xcb),
    def("ldx", Mode::Immediate16, 0xce),
    def("subb", Mode::Direct, 0xd0),
    def("cmpb", Mode::Direct, 0xd1),
    def("sbcb", Mode::Direct, 0xd2),
    def("andb", Mode::Direct, 0xd4),
    def("bitb", Mode::Direct, 0xd5),
    def("ldab", Mode::Direct, 0xd6),
    def("stab", Mode::Direct, 0xd7),
    def("eorb", Mode::Direct, 0xd8),
    def("adcb", Mode::Direct, 0xd9),
    def("orab", Mode::Direct, 0xda),
    def("addb", Mode::Direct, 0xdb),
    def("ldx", Mode::Direct, 0xde),
    def("stx", Mode::Direct, 0xdf),
    def("subb", Mode::Indexed, 0xe0),
    def("cmpb", Mode::Indexed, 0xe1),
    def("sbcb", Mode::Indexed, 0xe2),
    def("andb", Mode::Indexed, 0xe4),
    def("bitb", Mode::Indexed, 0xe5),
    def("ldab", Mode::Indexed, 0xe6),
    def("stab", Mode::Indexed, 0xe7),
    def("eorb", Mode::Indexed, 0xe8),
    def("adcb", Mode::Indexed, 0xe9),
    def("orab", Mode::Indexed, 0xea),
    def("addb", Mode::Indexed, 0xeb),
    def("ldx", Mode::Indexed, 0xee),
    def("stx", Mode::Indexed, 0xef),
    def("subb", Mode::Extended, 0xf0),
    def("cmpb", Mode::Extended, 0xf1),
    def("sbcb", Mode::Extended, 0xf2),
    def("andb", Mode::Extended, 0xf4),
    def("bitb", Mode::Extended, 0xf5),
    def("ldab", Mode::Extended, 0xf6),
    def("stab", Mode::Extended, 0xf7),
    def("eorb", Mode::Extended, 0xf8),
    def("adcb", Mode::Extended, 0xf9),
    def("orab", Mode::Extended, 0xfa),
    def("addb", Mode::Extended, 0xfb),
    def("ldx", Mode::Extended, 0xfe),
    def("stx", Mode::Extended, 0xff),
];

const fn def(mnemonic: &'static str, mode: Mode, opcode: u8) -> OpDef {
    OpDef {
        mnemonic,
        mode,
        opcode,
    }
}

fn encode_instruction(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<Vec<u8>> {
    if is_raw_mnemonic(mnemonic) {
        return encode_raw(module, operands);
    }

    let request = request_for_operands(module, mnemonic, operands)?;
    let selected = select_def(mnemonic, request)?;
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
    let len = def.mode.len();
    if bytes.len() < len {
        return Ok(None);
    }
    let operands = decoded_operands(module, def.mode, bytes)?;
    decoded_instruction(module, def, operands, bytes, len).map(Some)
}

fn encode_raw(_module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    if operands.is_empty() {
        return Err(Error::Malformed("m6800 raw instruction"));
    }
    let mut bytes = Vec::new();
    for operand in operands {
        let value = operand_value(operand, "m6800 raw instruction")?;
        bytes.push(byte_value(value, "m6800 raw instruction")?);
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
            let value = expr_value(module, expr, "m6800 immediate")?;
            if has_mode(mnemonic, Mode::Relative) {
                Ok(AddressRequest::Relative(value))
            } else {
                Ok(AddressRequest::Immediate(value))
            }
        }
        [Operand::Expression(expr)] => {
            let value = expr_value(module, expr, "m6800 expression")?;
            if has_mode(mnemonic, Mode::Relative) {
                Ok(AddressRequest::Relative(value))
            } else {
                Ok(AddressRequest::Address(value))
            }
        }
        [Operand::Memory(memory)] => memory_request(module, memory),
        [Operand::Register(register)] => match register_kind(module, register)? {
            RegisterKind::Accumulator(accumulator) => Ok(AddressRequest::Accumulator(accumulator)),
            RegisterKind::X | RegisterKind::Sp => {
                Err(Error::Malformed("m6800 accumulator operand"))
            }
        },
        [Operand::TargetSpecific { kind, fields }] => {
            target_specific_request(module, *kind, fields)
        }
        _ => Err(Error::Malformed("m6800 instruction operands")),
    }
}

fn memory_request(module: &AsmModule, memory: &MemoryOperand) -> Result<AddressRequest> {
    if memory.scale != 1 {
        return Err(Error::Unsupported("m6800 memory operand"));
    }

    let indexed = match (&memory.base, &memory.index) {
        (None, None) => false,
        (Some(register), None) | (None, Some(register)) => match register_kind(module, register)? {
            RegisterKind::X => true,
            RegisterKind::Accumulator(_) | RegisterKind::Sp => {
                return Err(Error::Malformed("m6800 indexed register"));
            }
        },
        (Some(_), Some(_)) => return Err(Error::Unsupported("m6800 memory operand")),
    };

    let value = match &memory.displacement {
        Some(expr) => expr_value(module, expr, "m6800 memory displacement")?,
        None if indexed => 0,
        None => return Err(Error::Malformed("m6800 memory displacement")),
    };

    if indexed {
        Ok(AddressRequest::Indexed(value))
    } else {
        Ok(AddressRequest::Address(value))
    }
}

fn target_specific_request(
    module: &AsmModule,
    kind: stratum_asm::Symbol,
    fields: &[Operand],
) -> Result<AddressRequest> {
    let kind = module.resolve(kind)?;
    if matches_kind(kind, &["direct", "dir"]) {
        return exact_value(Mode::Direct, fields, "m6800 direct operand");
    }
    if matches_kind(kind, &["extended", "ext"]) {
        return exact_value(Mode::Extended, fields, "m6800 extended operand");
    }
    if matches_kind(kind, &["indexed", "idx"]) {
        return exact_value(Mode::Indexed, fields, "m6800 indexed operand");
    }
    if matches_kind(kind, &["relative", "rel"]) {
        return exact_value(Mode::Relative, fields, "m6800 relative operand");
    }
    if matches_kind(kind, &["imm8", "immediate8"]) {
        return exact_value(Mode::Immediate8, fields, "m6800 8-bit immediate operand");
    }
    if matches_kind(kind, &["imm16", "immediate16"]) {
        return exact_value(Mode::Immediate16, fields, "m6800 16-bit immediate operand");
    }
    Err(Error::Malformed("m6800 target-specific operand"))
}

fn exact_value(mode: Mode, fields: &[Operand], what: &'static str) -> Result<AddressRequest> {
    let [operand] = fields else {
        return Err(Error::Malformed(what));
    };
    let value = operand_value(operand, what)?;
    Ok(AddressRequest::Exact {
        mode,
        value: Some(value),
    })
}

fn select_def(mnemonic: &str, request: AddressRequest) -> Result<Selected> {
    match request {
        AddressRequest::Inherent => selected_exact(mnemonic, Mode::Inherent, None),
        AddressRequest::Accumulator(accumulator) => {
            let mnemonic = accumulator_mnemonic(mnemonic, accumulator)?;
            selected_exact(mnemonic, Mode::Inherent, None)
        }
        AddressRequest::Immediate(value) => selected_immediate(mnemonic, value),
        AddressRequest::Address(value) => selected_address(mnemonic, value),
        AddressRequest::Indexed(value) => selected_exact(mnemonic, Mode::Indexed, Some(value)),
        AddressRequest::Relative(value) => selected_exact(mnemonic, Mode::Relative, Some(value)),
        AddressRequest::Exact { mode, value } => selected_exact(mnemonic, mode, value),
    }
}

fn selected_immediate(mnemonic: &str, value: i128) -> Result<Selected> {
    if let Some(def) = find_def(mnemonic, Mode::Immediate8) {
        return Ok(Selected {
            def,
            value: Some(value),
        });
    }
    if let Some(def) = find_def(mnemonic, Mode::Immediate16) {
        return Ok(Selected {
            def,
            value: Some(value),
        });
    }
    Err(Error::Unsupported("m6800 instruction addressing mode"))
}

fn selected_address(mnemonic: &str, value: i128) -> Result<Selected> {
    if direct_fits(value)
        && let Some(def) = find_def(mnemonic, Mode::Direct)
    {
        return Ok(Selected {
            def,
            value: Some(value),
        });
    }
    find_def(mnemonic, Mode::Extended)
        .map(|def| Selected {
            def,
            value: Some(value),
        })
        .ok_or(Error::Unsupported("m6800 instruction addressing mode"))
}

fn selected_exact(mnemonic: &str, mode: Mode, value: Option<i128>) -> Result<Selected> {
    find_def(mnemonic, mode)
        .map(|def| Selected { def, value })
        .ok_or(Error::Unsupported("m6800 instruction addressing mode"))
}

fn encode_selected(selected: Selected) -> Result<Vec<u8>> {
    let mut bytes = vec![selected.def.opcode];
    match selected.def.mode {
        Mode::Inherent => {}
        Mode::Immediate8 => {
            let value = selected_value(selected)?;
            bytes.push(byte_value(value, "m6800 8-bit immediate")?);
        }
        Mode::Immediate16 => {
            let value = selected_value(selected)?;
            bytes.extend_from_slice(&word_value(value, "m6800 16-bit immediate")?.to_be_bytes());
        }
        Mode::Direct => {
            let value = selected_value(selected)?;
            bytes.push(direct_byte(value, "m6800 direct address")?);
        }
        Mode::Indexed => {
            let value = selected_value(selected)?;
            bytes.push(direct_byte(value, "m6800 indexed offset")?);
        }
        Mode::Extended => {
            let value = selected_value(selected)?;
            bytes.extend_from_slice(&word_value(value, "m6800 extended address")?.to_be_bytes());
        }
        Mode::Relative => {
            let value = selected_value(selected)?;
            bytes.push(relative_byte(value, "m6800 branch displacement")?);
        }
    }
    Ok(bytes)
}

fn selected_value(selected: Selected) -> Result<i128> {
    selected
        .value
        .ok_or(Error::Malformed("m6800 missing operand value"))
}

fn decoded_operands(module: &mut AsmModule, mode: Mode, bytes: &[u8]) -> Result<Vec<Operand>> {
    let operands = match mode {
        Mode::Inherent => Vec::new(),
        Mode::Immediate8 => {
            let value = i128::from(byte_at(bytes, 1)?);
            vec![Operand::Immediate(Expr::Integer(value))]
        }
        Mode::Immediate16 => {
            let value = i128::from(word_at(bytes, 1)?);
            vec![Operand::Immediate(Expr::Integer(value))]
        }
        Mode::Direct => {
            let displacement = u16::from(byte_at(bytes, 1)?);
            vec![decoded_memory(module, false, displacement)?]
        }
        Mode::Indexed => {
            let displacement = u16::from(byte_at(bytes, 1)?);
            vec![decoded_memory(module, true, displacement)?]
        }
        Mode::Extended => vec![decoded_memory(module, false, word_at(bytes, 1)?)?],
        Mode::Relative => {
            let raw = byte_at(bytes, 1)?;
            let value = i8::from_ne_bytes([raw]);
            vec![Operand::Immediate(Expr::Integer(i128::from(value)))]
        }
    };
    Ok(operands)
}

fn decoded_memory(module: &mut AsmModule, indexed: bool, displacement: u16) -> Result<Operand> {
    let mut memory = MemoryOperand::new();
    memory.displacement = Some(Expr::Integer(i128::from(displacement)));
    memory.index = if indexed {
        Some(decoded_register(module, RegisterKind::X)?)
    } else {
        None
    };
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
    instruction.operands = operands;
    instruction.encoding = Some(InstructionEncoding {
        bytes: bytes
            .get(..len)
            .ok_or(Error::ValueOutOfRange("m6800 instruction length"))?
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

fn canonical_mnemonic(mnemonic: &str) -> &str {
    if matches_kind(mnemonic, &["bhs"]) {
        "bcc"
    } else if matches_kind(mnemonic, &["blo"]) {
        "bcs"
    } else {
        mnemonic
    }
}

fn is_raw_mnemonic(mnemonic: &str) -> bool {
    matches_kind(mnemonic, &["insn", ".byte", ".db", ".inst"])
}

fn accumulator_mnemonic(mnemonic: &str, accumulator: Accumulator) -> Result<&'static str> {
    let suffix = accumulator.suffix();
    match mnemonic {
        name if matches_kind(name, &["neg"]) => Ok(if suffix == "a" { "nega" } else { "negb" }),
        name if matches_kind(name, &["com"]) => Ok(if suffix == "a" { "coma" } else { "comb" }),
        name if matches_kind(name, &["lsr"]) => Ok(if suffix == "a" { "lsra" } else { "lsrb" }),
        name if matches_kind(name, &["ror"]) => Ok(if suffix == "a" { "rora" } else { "rorb" }),
        name if matches_kind(name, &["asr"]) => Ok(if suffix == "a" { "asra" } else { "asrb" }),
        name if matches_kind(name, &["asl"]) => Ok(if suffix == "a" { "asla" } else { "aslb" }),
        name if matches_kind(name, &["rol"]) => Ok(if suffix == "a" { "rola" } else { "rolb" }),
        name if matches_kind(name, &["dec"]) => Ok(if suffix == "a" { "deca" } else { "decb" }),
        name if matches_kind(name, &["inc"]) => Ok(if suffix == "a" { "inca" } else { "incb" }),
        name if matches_kind(name, &["tst"]) => Ok(if suffix == "a" { "tsta" } else { "tstb" }),
        name if matches_kind(name, &["clr"]) => Ok(if suffix == "a" { "clra" } else { "clrb" }),
        _ => Err(Error::Unsupported("m6800 accumulator instruction")),
    }
}

fn register_kind(module: &AsmModule, register: &Register) -> Result<RegisterKind> {
    let name = module.resolve(register.name)?;
    if let Some(kind) = register_name(name) {
        return Ok(kind);
    }
    if let (Some(class), Some(index)) = (register.class, register.index) {
        let class = module.resolve(class)?;
        if matches_kind(class, &["accumulator", "acc"]) {
            return match index {
                0 => Ok(RegisterKind::Accumulator(Accumulator::A)),
                1 => Ok(RegisterKind::Accumulator(Accumulator::B)),
                _ => Err(Error::ValueOutOfRange("m6800 accumulator register")),
            };
        }
        if matches_kind(class, &["index", "idx"]) && index == 0 {
            return Ok(RegisterKind::X);
        }
        if matches_kind(class, &["stack", "sp"]) && index == 0 {
            return Ok(RegisterKind::Sp);
        }
    }
    Err(Error::Malformed("m6800 register"))
}

fn register_name(name: &str) -> Option<RegisterKind> {
    let name = name.trim_start_matches(['%', '$']);
    if matches_kind(name, &["a", "acca"]) {
        Some(RegisterKind::Accumulator(Accumulator::A))
    } else if matches_kind(name, &["b", "accb"]) {
        Some(RegisterKind::Accumulator(Accumulator::B))
    } else if name.eq_ignore_ascii_case("x") {
        Some(RegisterKind::X)
    } else if matches_kind(name, &["s", "sp"]) {
        Some(RegisterKind::Sp)
    } else {
        None
    }
}

impl Accumulator {
    const fn suffix(self) -> &'static str {
        match self {
            Self::A => "a",
            Self::B => "b",
        }
    }
}

impl RegisterKind {
    const fn name(self) -> &'static str {
        match self {
            Self::Accumulator(Accumulator::A) => "a",
            Self::Accumulator(Accumulator::B) => "b",
            Self::X => "x",
            Self::Sp => "sp",
        }
    }

    const fn class_name(self) -> &'static str {
        match self {
            Self::Accumulator(_) => "accumulator",
            Self::X => "index",
            Self::Sp => "stack",
        }
    }

    const fn index(self) -> u16 {
        match self {
            Self::Accumulator(Accumulator::A) | Self::X | Self::Sp => 0,
            Self::Accumulator(Accumulator::B) => 1,
        }
    }
}

fn operand_value(operand: &Operand, what: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => {
            expr_value_without_module(expr, what)
        }
        _ => Err(Error::Malformed(what)),
    }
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
        .ok_or(Error::Malformed("m6800 instruction length"))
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
        Accumulator, Backend, DEFS, DOCUMENTED_OPCODES, Expr, INSTRUCTION_FORMS, INSTRUCTIONS,
        METADATA, Mode, Operand, RAW_FORMS, Register, RegisterKind, backend, byte_value,
        canonical_mnemonic, def, direct_byte, direct_fits, expr_value, expr_value_without_module,
        find_def, has_mode, memory_request, register_kind, register_name, relative_byte,
        selected_exact, word_at, word_value,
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
        AsmModule::new(AsmTarget::new(IsaFamily::M6800))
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

    fn indexed(module: &mut AsmModule, value: i128) -> Operand {
        let mut memory = MemoryOperand::new();
        memory.displacement = Some(Expr::Integer(value));
        memory.index = Some(classed_reg(module, "x", "index", 0));
        Operand::Memory(memory)
    }

    fn target(module: &mut AsmModule, kind: &str, value: i128) -> Operand {
        Operand::TargetSpecific {
            kind: must(module.intern(kind)),
            fields: vec![Operand::Expression(Expr::Integer(value))],
        }
    }

    fn sample_operands(module: &mut AsmModule, mode: Mode) -> Vec<Operand> {
        match mode {
            Mode::Inherent => Vec::new(),
            Mode::Immediate8 => vec![Operand::Immediate(Expr::Integer(0x7f))],
            Mode::Immediate16 => vec![Operand::Immediate(Expr::Integer(0x1234))],
            Mode::Direct => vec![memory(0x12)],
            Mode::Indexed => vec![indexed(module, 0x34)],
            Mode::Extended => vec![memory(0x1234)],
            Mode::Relative => vec![Operand::Immediate(Expr::Integer(-2))],
        }
    }

    fn sample_bytes(def: &super::OpDef) -> Vec<u8> {
        match def.mode {
            Mode::Inherent => vec![def.opcode],
            Mode::Immediate8 => vec![def.opcode, 0x7f],
            Mode::Immediate16 | Mode::Extended => vec![def.opcode, 0x12, 0x34],
            Mode::Direct => vec![def.opcode, 0x12],
            Mode::Indexed => vec![def.opcode, 0x34],
            Mode::Relative => vec![def.opcode, 0xfe],
        }
    }

    #[test]
    fn metadata_and_backend_report_raw_lossless_m6800() {
        let backend = backend();
        assert_eq!(backend.family(), IsaFamily::M6800);
        assert_eq!(backend.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(backend.metadata(), METADATA);
        assert_eq!(METADATA.instruction_forms, DOCUMENTED_OPCODES + RAW_FORMS);
        assert_eq!(DEFS.len(), DOCUMENTED_OPCODES);
        assert_eq!(INSTRUCTIONS.len(), 3);
        let synthetic = def("synthetic", Mode::Inherent, 0xfe);
        assert_eq!(synthetic.mnemonic, "synthetic");
        assert_eq!(synthetic.mode, Mode::Inherent);
        assert_eq!(synthetic.opcode, 0xfe);
    }

    #[test]
    fn fixed_raw_and_preserved_forms_round_trip() {
        let backend = Backend;
        let mut module = module();
        let nop = must(module.intern("nop"));
        assert_eq!(
            must(backend.encode_instruction(&module, &Instruction::new(0, nop))),
            [0x01]
        );
        let (decoded, len) = some(must(backend.decode_instruction(&mut module, &[0x01, 0xff])));
        assert_eq!(len, 1);
        assert_eq!(must(module.resolve(decoded.mnemonic)), "nop");
        assert!(must(backend.decode_instruction(&mut module, &[0x8b])).is_none());

        let (decoded, len) = some(must(backend.decode_instruction(&mut module, &[0x00])));
        assert_eq!(len, 1);
        assert_eq!(must(module.resolve(decoded.mnemonic)), "insn");
        assert_eq!(must(backend.encode_instruction(&module, &decoded)), [0x00]);

        let mut raw = Instruction::new(0, must(module.intern(".byte")));
        raw.operands = vec![
            Operand::Immediate(Expr::Integer(0x12)),
            Operand::Expression(Expr::Integer(-1)),
        ];
        assert_eq!(
            must(backend.encode_instruction(&module, &raw)),
            [0x12, 0xff]
        );

        let mut preserved = Instruction::new(0, nop);
        preserved.encoding = Some(stratum_asm::InstructionEncoding {
            bytes: vec![0x12, 0x34],
            canonical: false,
        });
        assert_eq!(
            must(backend.encode_instruction(&module, &preserved)),
            [0x12, 0x34]
        );
        assert!(must(backend.decode_instruction(&mut module, &[])).is_none());
    }

    #[test]
    fn common_forms_encode_and_decode() {
        let backend = Backend;
        let mut module = module();

        for (mnemonic, operands, expected) in [
            (
                "adda",
                vec![Operand::Immediate(Expr::Integer(0x44))],
                vec![0x8b, 0x44],
            ),
            (
                "ldx",
                vec![Operand::Immediate(Expr::Integer(0x1234))],
                vec![0xce, 0x12, 0x34],
            ),
            ("staa", vec![memory(0x20)], vec![0x97, 0x20]),
            ("staa", vec![memory(0x1234)], vec![0xb7, 0x12, 0x34]),
            ("jsr", vec![indexed(&mut module, 5)], vec![0xad, 0x05]),
            ("jmp", vec![memory(0x1234)], vec![0x7e, 0x12, 0x34]),
            (
                "bra",
                vec![Operand::Immediate(Expr::Integer(-4))],
                vec![0x20, 0xfc],
            ),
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
            (
                "bra",
                vec![Operand::Expression(Expr::Integer(-2))],
                vec![0x20, 0xfe],
            ),
            (
                "jmp",
                vec![Operand::Expression(Expr::Integer(0x1234))],
                vec![0x7e, 0x12, 0x34],
            ),
            ("clr", vec![reg(&mut module, "b")], vec![0x5f]),
            ("asl", vec![reg(&mut module, "a")], vec![0x48]),
            (
                "ldaa",
                vec![target(&mut module, "extended", 0x12)],
                vec![0xb6, 0x00, 0x12],
            ),
            (
                "ldaa",
                vec![target(&mut module, "direct", 0x12)],
                vec![0x96, 0x12],
            ),
            (
                "adda",
                vec![target(&mut module, "imm8", -1)],
                vec![0x8b, 0xff],
            ),
            (
                "ldx",
                vec![target(&mut module, "imm16", -1)],
                vec![0xce, 0xff, 0xff],
            ),
            (
                "bsr",
                vec![target(&mut module, "relative", -1)],
                vec![0x8d, 0xff],
            ),
            (
                "ldab",
                vec![target(&mut module, "indexed", 0)],
                vec![0xe6, 0x00],
            ),
            (
                "ldab",
                vec![{
                    let mut memory = MemoryOperand::new();
                    memory.index = Some(classed_reg(&mut module, "x", "index", 0));
                    Operand::Memory(memory)
                }],
                vec![0xe6, 0x00],
            ),
        ] {
            let mut instruction = Instruction::new(0, must(module.intern(mnemonic)));
            instruction.operands = operands;
            let encoded = must(backend.encode_instruction(&module, &instruction));
            assert_eq!(encoded, expected);

            let (decoded, len) = some(must(backend.decode_instruction(&mut module, &encoded)));
            assert_eq!(len, encoded.len());
            assert_eq!(must(backend.encode_instruction(&module, &decoded)), encoded);
        }
    }

    #[test]
    fn accumulator_register_operand_forms_encode_and_decode() {
        let backend = Backend;
        let mut module = module();

        for (mnemonic, reg_name, expected_mnemonic, expected_opcode) in [
            ("neg", "a", "nega", 0x40),
            ("neg", "b", "negb", 0x50),
            ("com", "a", "coma", 0x43),
            ("com", "b", "comb", 0x53),
            ("lsr", "a", "lsra", 0x44),
            ("lsr", "b", "lsrb", 0x54),
            ("ror", "a", "rora", 0x46),
            ("ror", "b", "rorb", 0x56),
            ("asr", "a", "asra", 0x47),
            ("asr", "b", "asrb", 0x57),
            ("asl", "a", "asla", 0x48),
            ("asl", "b", "aslb", 0x58),
            ("rol", "a", "rola", 0x49),
            ("rol", "b", "rolb", 0x59),
            ("dec", "a", "deca", 0x4a),
            ("dec", "b", "decb", 0x5a),
            ("inc", "a", "inca", 0x4c),
            ("inc", "b", "incb", 0x5c),
            ("tst", "a", "tsta", 0x4d),
            ("tst", "b", "tstb", 0x5d),
            ("clr", "a", "clra", 0x4f),
            ("clr", "b", "clrb", 0x5f),
        ] {
            let mut instruction = Instruction::new(0, must(module.intern(mnemonic)));
            instruction.operands = vec![reg(&mut module, reg_name)];
            let encoded = must(backend.encode_instruction(&module, &instruction));
            assert_eq!(encoded, [expected_opcode]);

            let (decoded, len) = some(must(backend.decode_instruction(&mut module, &encoded)));
            assert_eq!(len, 1);
            assert_eq!(must(module.resolve(decoded.mnemonic)), expected_mnemonic);
            assert_eq!(must(backend.encode_instruction(&module, &decoded)), encoded);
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
        assert_eq!(unassigned, 59);
        assert!(!DEFS.iter().any(|def| def.opcode == 0x00));
        assert!(!DEFS.iter().any(|def| def.opcode == 0xcd));
        assert!(DEFS.iter().any(|def| def.opcode == 0x8d));
        assert!(DEFS.iter().any(|def| def.opcode == 0xff));
    }

    #[test]
    fn every_documented_opcode_decodes_and_reencodes() {
        let backend = Backend;
        let mut module = module();
        for def in DEFS {
            let bytes = sample_bytes(def);
            let (decoded, len) = some(must(backend.decode_instruction(&mut module, &bytes)));
            assert_eq!(len, def.mode.len());
            assert_eq!(must(module.resolve(decoded.mnemonic)), def.mnemonic);
            assert_eq!(must(backend.encode_instruction(&module, &decoded)), bytes);
        }
    }

    #[test]
    fn all_256_opcode_slots_follow_the_documented_or_raw_policy() {
        let backend = Backend;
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
        assert_eq!(raw, 59);
    }

    #[test]
    fn every_documented_form_encodes_to_table_opcode() {
        let backend = Backend;
        let mut module = module();
        for def in DEFS {
            let mut instruction = Instruction::new(0, must(module.intern(def.mnemonic)));
            instruction.operands = sample_operands(&mut module, def.mode);
            let encoded = must(backend.encode_instruction(&module, &instruction));
            assert_eq!(encoded, sample_bytes(def));
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "single edge test covers private backend validation paths"
    )]
    fn private_validation_edges_are_covered() {
        let backend = Backend;
        let mut module = module();

        let bad = must(module.intern("bad"));
        assert!(
            backend
                .encode_instruction(&module, &Instruction::new(0, bad))
                .is_err()
        );
        let raw_mnemonic = must(module.intern(".byte"));
        assert!(
            backend
                .encode_instruction(&module, &Instruction::new(0, raw_mnemonic))
                .is_err()
        );

        let mut raw = Instruction::new(0, must(module.intern("insn")));
        raw.operands = vec![Operand::Immediate(Expr::Integer(256))];
        assert!(backend.encode_instruction(&module, &raw).is_err());
        raw.operands = vec![Operand::Memory(MemoryOperand::new())];
        assert!(backend.encode_instruction(&module, &raw).is_err());

        let mut adda = Instruction::new(0, must(module.intern("adda")));
        adda.operands = vec![Operand::Immediate(Expr::Integer(256))];
        assert!(backend.encode_instruction(&module, &adda).is_err());
        adda.operands = vec![
            Operand::Immediate(Expr::Integer(1)),
            Operand::Immediate(Expr::Integer(2)),
        ];
        assert!(backend.encode_instruction(&module, &adda).is_err());
        adda.operands = vec![target(&mut module, "bad", 1)];
        assert!(backend.encode_instruction(&module, &adda).is_err());
        adda.operands = vec![Operand::TargetSpecific {
            kind: must(module.intern("direct")),
            fields: Vec::new(),
        }];
        assert!(backend.encode_instruction(&module, &adda).is_err());
        let mut staa_immediate = Instruction::new(0, must(module.intern("staa")));
        staa_immediate.operands = vec![Operand::Immediate(Expr::Integer(1))];
        assert!(
            backend
                .encode_instruction(&module, &staa_immediate)
                .is_err()
        );
        let mut nop_address = Instruction::new(0, must(module.intern("nop")));
        nop_address.operands = vec![Operand::Expression(Expr::Integer(1))];
        assert!(backend.encode_instruction(&module, &nop_address).is_err());

        let mut bsr = Instruction::new(0, must(module.intern("bsr")));
        bsr.operands = vec![Operand::Immediate(Expr::Integer(128))];
        assert!(backend.encode_instruction(&module, &bsr).is_err());

        let mut ldx = Instruction::new(0, must(module.intern("ldx")));
        ldx.operands = vec![Operand::Immediate(Expr::Integer(65_536))];
        assert!(backend.encode_instruction(&module, &ldx).is_err());

        let mut staa = Instruction::new(0, must(module.intern("staa")));
        staa.operands = vec![target(&mut module, "direct", 256)];
        assert!(backend.encode_instruction(&module, &staa).is_err());
        staa.operands = vec![target(&mut module, "indexed", 256)];
        assert!(backend.encode_instruction(&module, &staa).is_err());
        staa.operands = vec![Operand::Register(classed_reg(&mut module, "x", "index", 0))];
        assert!(backend.encode_instruction(&module, &staa).is_err());
        let mut adda_acc = Instruction::new(0, must(module.intern("adda")));
        adda_acc.operands = vec![reg(&mut module, "a")];
        assert!(backend.encode_instruction(&module, &adda_acc).is_err());

        let mut bad_memory = MemoryOperand::new();
        bad_memory.scale = 2;
        assert!(memory_request(&module, &bad_memory).is_err());
        bad_memory.scale = 1;
        assert!(memory_request(&module, &bad_memory).is_err());
        bad_memory.displacement = Some(Expr::Integer(0));
        bad_memory.base = Some(classed_reg(&mut module, "sp", "stack", 0));
        assert!(memory_request(&module, &bad_memory).is_err());
        bad_memory.base = Some(classed_reg(&mut module, "x", "index", 0));
        bad_memory.index = Some(classed_reg(&mut module, "x", "index", 0));
        assert!(memory_request(&module, &bad_memory).is_err());

        assert_eq!(canonical_mnemonic("bhs"), "bcc");
        assert_eq!(canonical_mnemonic("blo"), "bcs");
        assert_eq!(canonical_mnemonic("bra"), "bra");
        assert!(has_mode("adda", Mode::Immediate8));
        assert!(has_mode("ldx", Mode::Immediate16));
        assert!(!has_mode("staa", Mode::Immediate8));
        assert!(!has_mode("staa", Mode::Immediate16));
        for def in DEFS {
            if def.mode == Mode::Relative {
                assert!(!has_mode(def.mnemonic, Mode::Immediate8));
                assert!(!has_mode(def.mnemonic, Mode::Immediate16));
            }
        }
        assert!(find_def("bhs", Mode::Relative).is_some());
        assert!(selected_exact("adda", Mode::Direct, None).is_ok());

        assert_eq!(
            register_name("%acca"),
            Some(RegisterKind::Accumulator(Accumulator::A))
        );
        assert_eq!(
            register_name("$accb"),
            Some(RegisterKind::Accumulator(Accumulator::B))
        );
        assert_eq!(register_name("sp"), Some(RegisterKind::Sp));
        assert_eq!(register_name("nope"), None);
        let acc_a = classed_reg(&mut module, "unused", "accumulator", 0);
        assert_eq!(
            must(register_kind(&module, &acc_a)),
            RegisterKind::Accumulator(Accumulator::A)
        );
        let acc_b = classed_reg(&mut module, "unused", "accumulator", 1);
        assert_eq!(
            must(register_kind(&module, &acc_b)),
            RegisterKind::Accumulator(Accumulator::B)
        );
        let index = classed_reg(&mut module, "unused", "index", 0);
        assert_eq!(must(register_kind(&module, &index)), RegisterKind::X);
        let bad_index = classed_reg(&mut module, "unused", "index", 1);
        assert!(register_kind(&module, &bad_index).is_err());
        let stack = classed_reg(&mut module, "unused", "stack", 0);
        assert_eq!(must(register_kind(&module, &stack)), RegisterKind::Sp);
        let bad_stack = classed_reg(&mut module, "unused", "stack", 1);
        assert!(register_kind(&module, &bad_stack).is_err());
        let bad_acc = classed_reg(&mut module, "unused", "accumulator", 2);
        assert!(register_kind(&module, &bad_acc).is_err());
        let bad_register = classed_reg(&mut module, "unused", "bad", 0);
        assert!(register_kind(&module, &bad_register).is_err());
        let unclassed = Register {
            name: must(module.intern("unused")),
            class: None,
            index: None,
        };
        assert!(register_kind(&module, &unclassed).is_err());
        assert_eq!(RegisterKind::Accumulator(Accumulator::A).name(), "a");
        assert_eq!(RegisterKind::Accumulator(Accumulator::B).name(), "b");
        assert_eq!(RegisterKind::Sp.name(), "sp");
        assert_eq!(
            RegisterKind::Accumulator(Accumulator::A).class_name(),
            "accumulator"
        );
        assert_eq!(RegisterKind::Sp.class_name(), "stack");
        assert_eq!(RegisterKind::Accumulator(Accumulator::B).index(), 1);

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
        assert!(word_at(&[0x12], 0).is_err());

        let target_spec = TargetSpec::new(Architecture::M6800, Endianness::Big, PtrWidth::W16);
        assert_eq!(target_spec.arch, Architecture::M6800);
    }
}
