#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

#[doc(hidden)]
pub mod alloc_prelude {
    pub use alloc::string::String;
    pub use alloc::vec::Vec;
}

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use stratum_asm::{AsmModule, Instruction, Operand, TargetBackend};
use stratum_oir::TargetSpec;

/// A classification of a M68HC11/M68HC12/HCS12X GAS adapter failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The mnemonic is not one of the covered instructions.
    UnknownMnemonic,
    /// The instruction was given the wrong number of operands.
    OperandCount,
    /// The operand combination is outside the covered seed.
    UnsupportedForm,
    /// The backend rejected the instruction for a non-parser reason.
    Backend,
}

impl ErrorKind {
    /// Returns a short, human-readable description of the error kind.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::UnknownMnemonic => "unknown or unsupported mnemonic",
            Self::OperandCount => "wrong number of operands",
            Self::UnsupportedForm => "unsupported instruction form",
            Self::Backend => "backend encoding failed",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl core::error::Error for ErrorKind {}

/// A M68HC11/M68HC12/HCS12X GAS adapter failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
}

impl Error {
    /// Creates an error of `kind`.
    #[must_use]
    pub const fn new(kind: ErrorKind) -> Self {
        Self { kind }
    }

    /// Returns the classification of this error.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.kind)
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.kind)
    }
}

impl From<stratum_asm::Error> for Error {
    fn from(error: stratum_asm::Error) -> Self {
        match error {
            stratum_asm::Error::Malformed(what) => {
                if what.contains("operand count") {
                    Self::new(ErrorKind::OperandCount)
                } else {
                    Self::new(ErrorKind::UnsupportedForm)
                }
            }
            stratum_asm::Error::Unsupported(what) => {
                if what.contains("instruction") {
                    Self::new(ErrorKind::UnknownMnemonic)
                } else {
                    Self::new(ErrorKind::UnsupportedForm)
                }
            }
            stratum_asm::Error::ValueOutOfRange(_)
            | stratum_asm::Error::Arena(_)
            | stratum_asm::Error::Oir(_)
            | stratum_asm::Error::UnknownSection
            | stratum_asm::Error::UnknownItem
            | stratum_asm::Error::UnknownSymbol => Self::new(ErrorKind::Backend),
        }
    }
}

/// Convenience result alias for fallible M68HC11/HCS12X GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single M68HC12/HCS12X GAS source line into big-endian machine bytes.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand syntax or count is invalid,
/// or an immediate/offset is out of range.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnem = mnemonic.trim().to_ascii_lowercase();
    let operand_text = operands.trim();

    if let Some(bytes) = encode_directive(&mnem, operand_text)? {
        return Ok(bytes);
    }

    if let Some(bytes) = encode_hcs12x(&mnem, operand_text)? {
        return Ok(bytes);
    }

    let mut module = AsmModule::from_target_spec(TargetSpec::m68hc11());
    let sym = module.intern(&mnem)?;
    let mut instruction = Instruction::new(0, sym);
    if !operand_text.is_empty() {
        instruction
            .operands
            .push(Operand::Opaque(module.intern(operand_text)?));
    }
    Ok(stratum_asm_m68hc11::backend().encode_instruction(&module, &instruction)?)
}

fn encode_directive(mnem: &str, operand_text: &str) -> Result<Option<Vec<u8>>> {
    match mnem {
        ".byte" | "dc.b" => {
            let value = eval_expr(operand_text)?;
            return Ok(Some(vec![encode_u8_or_i8(value)?]));
        }
        ".short" | ".2byte" | ".word" | "dc.w" => {
            let value = eval_expr(operand_text)?;
            return Ok(Some(encode_u16_or_i16(value)?.to_be_bytes().to_vec()));
        }
        ".long" | ".int" | ".4byte" | "dc.l" => {
            let value = eval_expr(operand_text)?;
            return Ok(Some(encode_u32_or_i32(value)?.to_be_bytes().to_vec()));
        }
        "dcb.b" => {
            let parts = split_top_level(operand_text);
            let [count_text, val_text] = parts.as_slice() else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            let count = usize::try_from(eval_expr(count_text)?)
                .ok()
                .ok_or(Error::new(ErrorKind::Backend))?;
            let val = encode_u8_or_i8(eval_expr(val_text)?)?;
            return Ok(Some(vec![val; count]));
        }
        "ds" | "ds.b" | "ds.w" | "ds.l" => {
            let count = usize::try_from(eval_expr(operand_text)?)
                .ok()
                .ok_or(Error::new(ErrorKind::Backend))?;
            let unit = match mnem {
                "ds.b" => 1_usize,
                "ds.l" => 4_usize,
                _ => 2_usize,
            };
            let total = count
                .checked_mul(unit)
                .ok_or(Error::new(ErrorKind::Backend))?;
            return Ok(Some(vec![0_u8; total]));
        }
        "ascii" => {
            let bytes = parse_quoted_string(operand_text)?;
            return Ok(Some(bytes));
        }
        "float" => {
            let value: f32 = operand_text
                .parse()
                .ok()
                .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
            return Ok(Some(value.to_be_bytes().to_vec()));
        }
        _ => {}
    }
    Ok(None)
}

fn parse_quoted_string(text: &str) -> Result<Vec<u8>> {
    let inner = text
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    Ok(inner.as_bytes().to_vec())
}

fn encode_hcs12x(mnem: &str, operand_text: &str) -> Result<Option<Vec<u8>>> {
    if let Some(bytes) = inherent_bytes(mnem) {
        if !operand_text.is_empty() {
            return Err(Error::new(ErrorKind::OperandCount));
        }
        return Ok(Some(bytes.to_vec()));
    }

    if let Some(op) = short_branch_opcode(mnem) {
        let offset = parse_branch_offset(operand_text)?;
        let rel = i8::try_from(offset)
            .ok()
            .ok_or(Error::new(ErrorKind::Backend))?;
        return Ok(Some(vec![op, rel.cast_unsigned()]));
    }

    if let Some(op) = long_branch_opcode(mnem) {
        let offset = parse_branch_offset(operand_text)?;
        let rel = i16::try_from(offset)
            .ok()
            .ok_or(Error::new(ErrorKind::Backend))?;
        let [hi, lo] = rel.to_be_bytes();
        return Ok(Some(vec![0x18, op, hi, lo]));
    }

    if let Some((page2, imm_bytes, ops)) = alu_opcodes(mnem) {
        return Ok(Some(encode_alu(page2, imm_bytes, ops, operand_text)?));
    }

    if let Some((page2, ops)) = store_opcodes(mnem) {
        return Ok(Some(encode_store(page2, ops, operand_text)?));
    }

    if let Some((page2, idx_op, ext_op)) = unary_mem_opcodes(mnem) {
        return Ok(Some(encode_unary_mem(page2, idx_op, ext_op, operand_text)?));
    }

    if let Some((page2, op)) = indexed_only_opcode(mnem) {
        let idx = parse_indexed(operand_text)?;
        let mut out = Vec::new();
        if page2 {
            out.push(0x18);
        }
        out.push(op);
        out.extend_from_slice(&idx);
        return Ok(Some(out));
    }

    match mnem {
        "emacs" => {
            let addr = encode_u16_or_i16(eval_expr(operand_text)?)?;
            let [hi, lo] = addr.to_be_bytes();
            return Ok(Some(vec![0x18, 0x12, hi, lo]));
        }
        "trap" => {
            let raw = operand_text
                .strip_prefix('#')
                .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
            let val = u8::try_from(eval_expr(raw)?)
                .ok()
                .ok_or(Error::new(ErrorKind::Backend))?;
            if !((0x30..=0x39).contains(&val) || (0x40..=0xff).contains(&val)) {
                return Err(Error::new(ErrorKind::Backend));
            }
            return Ok(Some(vec![0x18, val]));
        }
        "btas" => {
            return Ok(Some(encode_btas(operand_text)?));
        }
        "tfr" | "exg" | "sex" => {
            return Ok(Some(encode_tfr_exg_sex(mnem, operand_text)?));
        }
        "movb" | "movw" => {
            return Ok(Some(encode_mov(mnem == "movw", operand_text)?));
        }
        _ => {}
    }

    Ok(None)
}

#[expect(
    clippy::too_many_lines,
    reason = "flat lookup table of HCS12X inherent opcodes"
)]
fn inherent_bytes(mnem: &str) -> Option<&'static [u8]> {
    Some(match mnem {
        "aba" => &[0x18, 0x06],
        "abx" => &[0x1a, 0xe5],
        "aby" => &[0x19, 0xed],
        "asla" | "lsla" => &[0x48],
        "aslb" | "lslb" => &[0x58],
        "asld" | "lsld" => &[0x59],
        "aslx" | "lslx" => &[0x18, 0x48],
        "asly" | "lsly" => &[0x18, 0x58],
        "asra" => &[0x47],
        "asrb" => &[0x57],
        "asrx" => &[0x18, 0x47],
        "asry" => &[0x18, 0x57],
        "bgnd" => &[0x00],
        "cba" => &[0x18, 0x17],
        "clc" => &[0x10, 0xfe],
        "cli" => &[0x10, 0xef],
        "clra" => &[0x87],
        "clrb" => &[0xc7],
        "clrx" => &[0x18, 0x87],
        "clry" => &[0x18, 0xc7],
        "clv" => &[0x10, 0xfd],
        "coma" => &[0x41],
        "comb" => &[0x51],
        "comx" => &[0x18, 0x41],
        "comy" => &[0x18, 0x51],
        "daa" => &[0x18, 0x07],
        "deca" => &[0x43],
        "decb" => &[0x53],
        "decx" => &[0x18, 0x43],
        "decy" => &[0x18, 0x53],
        "des" => &[0x1b, 0x9f],
        "dex" => &[0x09],
        "dey" => &[0x03],
        "emul" => &[0x13],
        "emuls" => &[0x18, 0x13],
        "fdiv" => &[0x18, 0x11],
        "idiv" => &[0x18, 0x10],
        "inca" => &[0x42],
        "incb" => &[0x52],
        "incx" => &[0x18, 0x42],
        "incy" => &[0x18, 0x52],
        "ins" => &[0x1b, 0x81],
        "inx" => &[0x08],
        "iny" => &[0x02],
        "lsra" => &[0x44],
        "lsrb" => &[0x54],
        "lsrd" => &[0x49],
        "lsrx" => &[0x18, 0x44],
        "lsry" => &[0x18, 0x54],
        "mul" => &[0x12],
        "nega" => &[0x40],
        "negb" => &[0x50],
        "negx" => &[0x18, 0x40],
        "negy" => &[0x18, 0x50],
        "nop" => &[0xa7],
        "psha" => &[0x36],
        "pshb" => &[0x37],
        "pshcw" => &[0x18, 0x39],
        "pshx" => &[0x34],
        "pshy" => &[0x35],
        "pula" => &[0x32],
        "pulb" => &[0x33],
        "pulcw" => &[0x18, 0x38],
        "pulx" => &[0x30],
        "puly" => &[0x31],
        "rev" => &[0x18, 0x3a],
        "revw" => &[0x18, 0x3b],
        "rola" => &[0x45],
        "rolb" => &[0x55],
        "rolx" => &[0x18, 0x45],
        "roly" => &[0x18, 0x55],
        "rora" => &[0x46],
        "rorb" => &[0x56],
        "rorx" => &[0x18, 0x46],
        "rory" => &[0x18, 0x56],
        "rtc" => &[0x0a],
        "rti" => &[0x0b],
        "rts" => &[0x3d],
        "sba" => &[0x18, 0x16],
        "sec" => &[0x14, 0x01],
        "sei" => &[0x14, 0x10],
        "sev" => &[0x14, 0x02],
        "stop" => &[0x18, 0x3e],
        "swi" => &[0x3f],
        "sys" => &[0x18, 0xa7],
        "tab" => &[0x18, 0x0e],
        "tap" => &[0xb7, 0x02],
        "tba" => &[0x18, 0x0f],
        "tpa" => &[0xb7, 0x20],
        "tsta" => &[0x97],
        "tstb" => &[0xd7],
        "tstx" => &[0x18, 0x97],
        "tsty" => &[0x18, 0xd7],
        "tsx" => &[0xb7, 0x75],
        "tsy" => &[0xb7, 0x76],
        "txs" => &[0xb7, 0x57],
        "tys" => &[0xb7, 0x67],
        "wai" => &[0x3e],
        "wav" => &[0x18, 0x3c],
        "xgdx" => &[0xb7, 0xc5],
        "xgdy" => &[0xb7, 0xc6],
        _ => return None,
    })
}

fn short_branch_opcode(mnem: &str) -> Option<u8> {
    Some(match mnem {
        "bsr" | "jbsr" => 0x07,
        "bra" => 0x20,
        "brn" => 0x21,
        "bhi" => 0x22,
        "bls" => 0x23,
        "bcc" | "bhs" | "jbcc" => 0x24,
        "bcs" | "blo" | "jbcs" => 0x25,
        "bne" | "jbne" => 0x26,
        "beq" | "jbeq" => 0x27,
        "bvc" => 0x28,
        "bvs" => 0x29,
        "bpl" => 0x2a,
        "bmi" => 0x2b,
        "bge" => 0x2c,
        "blt" => 0x2d,
        "bgt" => 0x2e,
        "ble" => 0x2f,
        _ => return None,
    })
}

fn long_branch_opcode(mnem: &str) -> Option<u8> {
    let rest = mnem.strip_prefix('l')?;
    let op = short_branch_opcode(rest)?;
    if op == 0x07 { None } else { Some(op) }
}

/// Returns `(page2, imm_bytes, [imm_op, dir_op, idx_op, ext_op])`.
/// `imm_bytes == 0` disables immediate mode (e.g., `gld*`).
fn alu_opcodes(mnem: &str) -> Option<(bool, u8, [u8; 4])> {
    Some(match mnem {
        "suba" => (false, 1, [0x80, 0x90, 0xa0, 0xb0]),
        "cmpa" => (false, 1, [0x81, 0x91, 0xa1, 0xb1]),
        "sbca" => (false, 1, [0x82, 0x92, 0xa2, 0xb2]),
        "subd" => (false, 2, [0x83, 0x93, 0xa3, 0xb3]),
        "anda" => (false, 1, [0x84, 0x94, 0xa4, 0xb4]),
        "bita" => (false, 1, [0x85, 0x95, 0xa5, 0xb5]),
        "ldaa" => (false, 1, [0x86, 0x96, 0xa6, 0xb6]),
        "eora" => (false, 1, [0x88, 0x98, 0xa8, 0xb8]),
        "adca" => (false, 1, [0x89, 0x99, 0xa9, 0xb9]),
        "oraa" => (false, 1, [0x8a, 0x9a, 0xaa, 0xba]),
        "adda" => (false, 1, [0x8b, 0x9b, 0xab, 0xbb]),
        "cpd" | "cmpd" => (false, 2, [0x8c, 0x9c, 0xac, 0xbc]),
        "cpy" | "cmpy" => (false, 2, [0x8d, 0x9d, 0xad, 0xbd]),
        "cpx" | "cmpx" => (false, 2, [0x8e, 0x9e, 0xae, 0xbe]),
        "subb" => (false, 1, [0xc0, 0xd0, 0xe0, 0xf0]),
        "cmpb" => (false, 1, [0xc1, 0xd1, 0xe1, 0xf1]),
        "sbcb" => (false, 1, [0xc2, 0xd2, 0xe2, 0xf2]),
        "addd" => (false, 2, [0xc3, 0xd3, 0xe3, 0xf3]),
        "andb" => (false, 1, [0xc4, 0xd4, 0xe4, 0xf4]),
        "bitb" => (false, 1, [0xc5, 0xd5, 0xe5, 0xf5]),
        "ldab" => (false, 1, [0xc6, 0xd6, 0xe6, 0xf6]),
        "eorb" => (false, 1, [0xc8, 0xd8, 0xe8, 0xf8]),
        "adcb" => (false, 1, [0xc9, 0xd9, 0xe9, 0xf9]),
        "orab" => (false, 1, [0xca, 0xda, 0xea, 0xfa]),
        "addb" => (false, 1, [0xcb, 0xdb, 0xeb, 0xfb]),
        "ldd" => (false, 2, [0xcc, 0xdc, 0xec, 0xfc]),
        "ldy" => (false, 2, [0xcd, 0xdd, 0xed, 0xfd]),
        "ldx" => (false, 2, [0xce, 0xde, 0xee, 0xfe]),
        "lds" => (false, 2, [0xcf, 0xdf, 0xef, 0xff]),
        // S12X page-2 (0x18) 16-bit ALU & global loads
        "subx" => (true, 2, [0x80, 0x90, 0xa0, 0xb0]),
        "sbex" => (true, 2, [0x82, 0x92, 0xa2, 0xb2]),
        "sbed" => (true, 2, [0x83, 0x93, 0xa3, 0xb3]),
        "andx" => (true, 2, [0x84, 0x94, 0xa4, 0xb4]),
        "bitx" => (true, 2, [0x85, 0x95, 0xa5, 0xb5]),
        "gldaa" => (true, 0, [0x00, 0x96, 0xa6, 0xb6]),
        "eorx" => (true, 2, [0x88, 0x98, 0xa8, 0xb8]),
        "adex" => (true, 2, [0x89, 0x99, 0xa9, 0xb9]),
        "orx" => (true, 2, [0x8a, 0x9a, 0xaa, 0xba]),
        "addx" => (true, 2, [0x8b, 0x9b, 0xab, 0xbb]),
        "cped" => (true, 2, [0x8c, 0x9c, 0xac, 0xbc]),
        "cpey" => (true, 2, [0x8d, 0x9d, 0xad, 0xbd]),
        "cpex" => (true, 2, [0x8e, 0x9e, 0xae, 0xbe]),
        "cpes" => (true, 2, [0x8f, 0x9f, 0xaf, 0xbf]),
        "suby" => (true, 2, [0xc0, 0xd0, 0xe0, 0xf0]),
        "sbey" => (true, 2, [0xc2, 0xd2, 0xe2, 0xf2]),
        "aded" => (true, 2, [0xc3, 0xd3, 0xe3, 0xf3]),
        "andy" => (true, 2, [0xc4, 0xd4, 0xe4, 0xf4]),
        "bity" => (true, 2, [0xc5, 0xd5, 0xe5, 0xf5]),
        "gldab" => (true, 0, [0x00, 0xd6, 0xe6, 0xf6]),
        "eory" => (true, 2, [0xc8, 0xd8, 0xe8, 0xf8]),
        "adey" => (true, 2, [0xc9, 0xd9, 0xe9, 0xf9]),
        "ory" => (true, 2, [0xca, 0xda, 0xea, 0xfa]),
        "addy" => (true, 2, [0xcb, 0xdb, 0xeb, 0xfb]),
        "gldd" => (true, 0, [0x00, 0xdc, 0xec, 0xfc]),
        "gldy" => (true, 0, [0x00, 0xdd, 0xed, 0xfd]),
        "gldx" => (true, 0, [0x00, 0xde, 0xee, 0xfe]),
        "glds" => (true, 0, [0x00, 0xdf, 0xef, 0xff]),
        _ => return None,
    })
}

fn store_opcodes(mnem: &str) -> Option<(bool, [u8; 3])> {
    Some(match mnem {
        "staa" => (false, [0x5a, 0x6a, 0x7a]),
        "stab" => (false, [0x5b, 0x6b, 0x7b]),
        "std" => (false, [0x5c, 0x6c, 0x7c]),
        "sty" => (false, [0x5d, 0x6d, 0x7d]),
        "stx" => (false, [0x5e, 0x6e, 0x7e]),
        "sts" => (false, [0x5f, 0x6f, 0x7f]),
        "gstaa" => (true, [0x5a, 0x6a, 0x7a]),
        "gstab" => (true, [0x5b, 0x6b, 0x7b]),
        "gstd" => (true, [0x5c, 0x6c, 0x7c]),
        "gsty" => (true, [0x5d, 0x6d, 0x7d]),
        "gstx" => (true, [0x5e, 0x6e, 0x7e]),
        "gsts" => (true, [0x5f, 0x6f, 0x6f]),
        _ => return None,
    })
}

fn unary_mem_opcodes(mnem: &str) -> Option<(bool, u8, u8)> {
    Some(match mnem {
        "neg" => (false, 0x60, 0x70),
        "com" => (false, 0x61, 0x71),
        "inc" => (false, 0x62, 0x72),
        "dec" => (false, 0x63, 0x73),
        "lsr" => (false, 0x64, 0x74),
        "rol" => (false, 0x65, 0x75),
        "ror" => (false, 0x66, 0x76),
        "asr" => (false, 0x67, 0x77),
        "asl" | "lsl" => (false, 0x68, 0x78),
        "clr" => (false, 0x69, 0x79),
        "tst" => (false, 0xe7, 0xf7),
        "negw" => (true, 0x60, 0x70),
        "comw" => (true, 0x61, 0x71),
        "incw" => (true, 0x62, 0x72),
        "decw" => (true, 0x63, 0x73),
        "lsrw" => (true, 0x64, 0x74),
        "rolw" => (true, 0x65, 0x75),
        "rorw" => (true, 0x66, 0x76),
        "asrw" => (true, 0x67, 0x77),
        "aslw" | "lslw" => (true, 0x68, 0x78),
        "clrw" => (true, 0x69, 0x79),
        "tstw" => (true, 0xe7, 0xf7),
        _ => return None,
    })
}

fn indexed_only_opcode(mnem: &str) -> Option<(bool, u8)> {
    Some(match mnem {
        "leay" => (false, 0x19),
        "leax" => (false, 0x1a),
        "leas" => (false, 0x1b),
        "maxa" => (true, 0x18),
        "mina" => (true, 0x19),
        "emaxd" => (true, 0x1a),
        "emind" => (true, 0x1b),
        "maxm" => (true, 0x1c),
        "minm" => (true, 0x1d),
        "emaxm" => (true, 0x1e),
        "etbl" => (true, 0x3f),
        _ => return None,
    })
}

fn encode_alu(page2: bool, imm_bytes: u8, ops: [u8; 4], operand_text: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    if page2 {
        out.push(0x18);
    }
    if let Some(imm_text) = operand_text.strip_prefix('#') {
        if imm_bytes == 0 {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        let val = eval_expr(imm_text)?;
        out.push(ops[0]);
        if imm_bytes == 1 {
            out.push(encode_u8_or_i8(val)?);
        } else {
            out.extend_from_slice(&encode_u16_or_i16(val)?.to_be_bytes());
        }
        return Ok(out);
    }
    if let Some(dir_text) = operand_text.strip_prefix('*') {
        let val = u8::try_from(eval_expr(dir_text)?)
            .ok()
            .ok_or(Error::new(ErrorKind::Backend))?;
        out.push(ops[1]);
        out.push(val);
        return Ok(out);
    }
    if looks_indexed(operand_text) {
        let idx = parse_indexed(operand_text)?;
        out.push(ops[2]);
        out.extend_from_slice(&idx);
        return Ok(out);
    }
    let addr = encode_u16_or_i16(eval_expr(operand_text)?)?;
    out.push(ops[3]);
    out.extend_from_slice(&addr.to_be_bytes());
    Ok(out)
}

fn encode_store(page2: bool, ops: [u8; 3], operand_text: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    if page2 {
        out.push(0x18);
    }
    if let Some(dir_text) = operand_text.strip_prefix('*') {
        let val = u8::try_from(eval_expr(dir_text)?)
            .ok()
            .ok_or(Error::new(ErrorKind::Backend))?;
        out.push(ops[0]);
        out.push(val);
        return Ok(out);
    }
    if looks_indexed(operand_text) {
        let idx = parse_indexed(operand_text)?;
        out.push(ops[1]);
        out.extend_from_slice(&idx);
        return Ok(out);
    }
    let addr = encode_u16_or_i16(eval_expr(operand_text)?)?;
    out.push(ops[2]);
    out.extend_from_slice(&addr.to_be_bytes());
    Ok(out)
}

fn encode_unary_mem(page2: bool, idx_op: u8, ext_op: u8, operand_text: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    if page2 {
        out.push(0x18);
    }
    if looks_indexed(operand_text) {
        let idx = parse_indexed(operand_text)?;
        out.push(idx_op);
        out.extend_from_slice(&idx);
        return Ok(out);
    }
    let addr = encode_u16_or_i16(eval_expr(operand_text)?)?;
    out.push(ext_op);
    out.extend_from_slice(&addr.to_be_bytes());
    Ok(out)
}

fn encode_btas(operand_text: &str) -> Result<Vec<u8>> {
    let (addr_text, mask_text) = operand_text
        .rsplit_once(',')
        .ok_or(Error::new(ErrorKind::OperandCount))?;
    let mask_raw = mask_text
        .trim()
        .strip_prefix('#')
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let mask = encode_u8_or_i8(eval_expr(mask_raw)?)?;
    let addr_text = addr_text.trim();
    if let Some(dir_text) = addr_text.strip_prefix('*') {
        let dir = u8::try_from(eval_expr(dir_text)?)
            .ok()
            .ok_or(Error::new(ErrorKind::Backend))?;
        return Ok(vec![0x18, 0x35, dir, mask]);
    }
    if looks_indexed(addr_text) {
        let idx = parse_indexed(addr_text)?;
        let mut out = vec![0x18, 0x37];
        out.extend_from_slice(&idx);
        out.push(mask);
        return Ok(out);
    }
    let addr = encode_u16_or_i16(eval_expr(addr_text)?)?;
    let [hi, lo] = addr.to_be_bytes();
    Ok(vec![0x18, 0x36, hi, lo, mask])
}

fn encode_tfr_exg_sex(mnem: &str, operand_text: &str) -> Result<Vec<u8>> {
    let parts = split_top_level(operand_text);
    let [src_text, dst_text] = parts.as_slice() else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let src = parse_tfr_reg(src_text)?;
    let dst = parse_tfr_reg(dst_text)?;
    let postbyte = match mnem {
        "tfr" => (src << 4) | dst,
        "exg" => 0x80 | (src << 4) | dst,
        _ => {
            let sex_bit = if src >= 4 && dst >= 4 { 0x08 } else { 0x00 };
            (src << 4) | sex_bit | dst
        }
    };
    Ok(vec![0xb7, postbyte])
}

fn parse_tfr_reg(text: &str) -> Result<u8> {
    Ok(match text.trim().to_ascii_lowercase().as_str() {
        "a" => 0,
        "b" => 1,
        "ccr" | "ccrl" => 2,
        "ccrh" => 3,
        "d" => 4,
        "x" => 5,
        "y" => 6,
        "sp" => 7,
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    })
}

enum MovOperand {
    Imm(i128),
    Idx(Vec<u8>),
    Ext(u16),
}

fn encode_mov(is_word: bool, operand_text: &str) -> Result<Vec<u8>> {
    let (src, dst) = split_mov_operands(operand_text)?;
    let base: u8 = if is_word { 0x00 } else { 0x08 };
    let mut out = vec![0x18];
    match (src, dst) {
        (MovOperand::Imm(imm), MovOperand::Idx(idx)) => {
            out.push(base);
            out.extend_from_slice(&idx);
            push_imm(&mut out, imm, is_word)?;
        }
        (MovOperand::Ext(ext), MovOperand::Idx(idx)) => {
            out.push(base + 1);
            out.extend_from_slice(&idx);
            out.extend_from_slice(&ext.to_be_bytes());
        }
        (MovOperand::Idx(src_idx), MovOperand::Idx(dst_idx)) => {
            out.push(base + 2);
            out.extend_from_slice(&src_idx);
            out.extend_from_slice(&dst_idx);
        }
        (MovOperand::Imm(imm), MovOperand::Ext(ext)) => {
            out.push(base + 3);
            push_imm(&mut out, imm, is_word)?;
            out.extend_from_slice(&ext.to_be_bytes());
        }
        (MovOperand::Ext(src_ext), MovOperand::Ext(dst_ext)) => {
            out.push(base + 4);
            out.extend_from_slice(&src_ext.to_be_bytes());
            out.extend_from_slice(&dst_ext.to_be_bytes());
        }
        (MovOperand::Idx(idx), MovOperand::Ext(ext)) => {
            out.push(base + 5);
            out.extend_from_slice(&idx);
            out.extend_from_slice(&ext.to_be_bytes());
        }
        (_, MovOperand::Imm(_)) => return Err(Error::new(ErrorKind::UnsupportedForm)),
    }
    Ok(out)
}

fn push_imm(out: &mut Vec<u8>, value: i128, is_word: bool) -> Result<()> {
    if is_word {
        out.extend_from_slice(&encode_u16_or_i16(value)?.to_be_bytes());
    } else {
        out.push(encode_u8_or_i8(value)?);
    }
    Ok(())
}

fn split_mov_operands(text: &str) -> Result<(MovOperand, MovOperand)> {
    let tokens = split_top_level(text);
    let mut idx = 0_usize;
    let first = consume_mov_operand(&tokens, &mut idx)?;
    let second = consume_mov_operand(&tokens, &mut idx)?;
    if idx != tokens.len() {
        return Err(Error::new(ErrorKind::OperandCount));
    }
    Ok((first, second))
}

fn consume_mov_operand(tokens: &[&str], pos: &mut usize) -> Result<MovOperand> {
    let first = *tokens
        .get(*pos)
        .ok_or(Error::new(ErrorKind::OperandCount))?;
    if let Some(imm_text) = first.strip_prefix('#') {
        *pos += 1;
        return Ok(MovOperand::Imm(eval_expr(imm_text)?));
    }
    if first.starts_with('[') && first.ends_with(']') {
        *pos += 1;
        return Ok(MovOperand::Idx(parse_indexed(first)?));
    }
    if let Some(next) = tokens.get(*pos + 1)
        && is_indexed_reg_token(next)
    {
        let combined = alloc::format!("{first},{next}");
        *pos += 2;
        return Ok(MovOperand::Idx(parse_indexed(&combined)?));
    }
    *pos += 1;
    Ok(MovOperand::Ext(encode_u16_or_i16(eval_expr(first)?)?))
}

fn is_indexed_reg_token(text: &str) -> bool {
    let lower = text.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "x" | "y"
            | "sp"
            | "pc"
            | "+x"
            | "-x"
            | "x+"
            | "x-"
            | "+y"
            | "-y"
            | "y+"
            | "y-"
            | "+sp"
            | "-sp"
            | "sp+"
            | "sp-"
    )
}

fn looks_indexed(text: &str) -> bool {
    let t = text.trim();
    t.starts_with('[') || t.contains(',')
}

fn parse_indexed(text: &str) -> Result<Vec<u8>> {
    let t = text.trim();
    if let Some(inner) = t.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let (off_text, reg_text) = inner
            .split_once(',')
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let rr = parse_base_reg(reg_text)?;
        if off_text.trim().eq_ignore_ascii_case("d") {
            return Ok(vec![0xe7 | (rr << 3)]);
        }
        let disp = encode_u16_or_i16(eval_expr(off_text)?)?;
        let [hi, lo] = disp.to_be_bytes();
        return Ok(vec![0xe3 | (rr << 3), hi, lo]);
    }

    let (off_text, reg_text) = t
        .split_once(',')
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let off_trimmed = off_text.trim();
    let reg_lower = reg_text.trim().to_ascii_lowercase();

    // Auto pre/post increment/decrement: n,+r | n,-r | n,r+ | n,r-
    if let Some((rr, is_post, is_dec)) = parse_auto_reg(&reg_lower) {
        let n = eval_expr(off_trimmed)?;
        if !(1..=8).contains(&n) {
            return Err(Error::new(ErrorKind::Backend));
        }
        let n_u8 = u8::try_from(n).unwrap_or(1);
        let low = if is_dec { (16 - n_u8) & 0x0f } else { n_u8 - 1 };
        let mode = if is_post { 0x30 } else { 0x20 };
        return Ok(vec![(rr << 6) | mode | low]);
    }

    let rr = parse_base_reg(&reg_lower)?;
    // Accumulator offset: a,r | b,r | d,r
    match off_trimmed.to_ascii_lowercase().as_str() {
        "a" => return Ok(vec![0xe4 | (rr << 3)]),
        "b" => return Ok(vec![0xe5 | (rr << 3)]),
        "d" => return Ok(vec![0xe6 | (rr << 3)]),
        _ => {}
    }

    let disp = if off_trimmed.is_empty() {
        0
    } else {
        eval_expr(off_trimmed)?
    };
    if (-16..=15).contains(&disp) {
        let low = u8::try_from(disp & 0x1f).unwrap_or(0);
        return Ok(vec![(rr << 6) | low]);
    }
    if (-256..=255).contains(&disp) {
        let sign_bit = u8::from(disp < 0);
        let low = u8::try_from(disp & 0xff).unwrap_or(0);
        return Ok(vec![0xe0 | (rr << 3) | sign_bit, low]);
    }
    let disp16 = encode_u16_or_i16(disp)?;
    let [hi, lo] = disp16.to_be_bytes();
    Ok(vec![0xe2 | (rr << 3), hi, lo])
}

fn parse_base_reg(text: &str) -> Result<u8> {
    Ok(match text.trim().to_ascii_lowercase().as_str() {
        "x" => 0,
        "y" => 1,
        "sp" => 2,
        "pc" => 3,
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    })
}

fn parse_auto_reg(lower: &str) -> Option<(u8, bool, bool)> {
    Some(match lower {
        "+x" => (0, false, false),
        "-x" => (0, false, true),
        "x+" => (0, true, false),
        "x-" => (0, true, true),
        "+y" => (1, false, false),
        "-y" => (1, false, true),
        "y+" => (1, true, false),
        "y-" => (1, true, true),
        "+sp" => (2, false, false),
        "-sp" => (2, false, true),
        "sp+" => (2, true, false),
        "sp-" => (2, true, true),
        _ => return None,
    })
}

fn split_top_level(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut parts = Vec::new();
    let mut depth = 0_u32;
    let mut start = 0_usize;
    for (index, ch) in text.char_indices() {
        match ch {
            '(' | '[' => depth = depth.saturating_add(1),
            ')' | ']' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.extend(text.get(start..index).map(str::trim));
                start = index + ch.len_utf8();
            }
            _ => {}
        }
    }
    parts.extend(text.get(start..).map(str::trim));
    parts
}

fn parse_branch_offset(text: &str) -> Result<i128> {
    let t = text.trim();
    if t == "." {
        return Ok(0);
    }
    if let Some(rest) = t.strip_prefix('.') {
        return eval_expr(rest);
    }
    eval_expr(t)
}

fn encode_u8_or_i8(value: i128) -> Result<u8> {
    if !(-128..=255).contains(&value) {
        return Err(Error::new(ErrorKind::Backend));
    }
    Ok(u8::try_from(value & 0xff).unwrap_or(0))
}

fn encode_u16_or_i16(value: i128) -> Result<u16> {
    if !(-32_768..=65_535).contains(&value) {
        return Err(Error::new(ErrorKind::Backend));
    }
    Ok(u16::try_from(value & 0xffff).unwrap_or(0))
}

fn encode_u32_or_i32(value: i128) -> Result<u32> {
    if !(i128::from(i32::MIN)..=i128::from(u32::MAX)).contains(&value) {
        return Err(Error::new(ErrorKind::Backend));
    }
    Ok(u32::try_from(value & 0xffff_ffff).unwrap_or(0))
}

struct ExprParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> ExprParser<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            bytes: text.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_whitespace() {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn rest(&mut self) -> &'a str {
        self.skip_ws();
        core::str::from_utf8(self.bytes.get(self.pos..).unwrap_or(&[])).unwrap_or("")
    }

    fn parse_or(&mut self) -> Result<i128> {
        let mut lhs = self.parse_xor()?;
        while self.peek() == Some(b'|') {
            self.pos += 1;
            lhs |= self.parse_xor()?;
        }
        Ok(lhs)
    }

    fn parse_xor(&mut self) -> Result<i128> {
        let mut lhs = self.parse_and()?;
        while self.peek() == Some(b'^') {
            self.pos += 1;
            lhs ^= self.parse_and()?;
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<i128> {
        let mut lhs = self.parse_shift()?;
        while self.peek() == Some(b'&') {
            self.pos += 1;
            lhs &= self.parse_shift()?;
        }
        Ok(lhs)
    }

    fn parse_shift(&mut self) -> Result<i128> {
        let mut lhs = self.parse_add()?;
        loop {
            let rest = self.rest();
            if rest.starts_with("<<") {
                self.pos += 2;
                let rhs = u32::try_from(self.parse_add()?)
                    .ok()
                    .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
                lhs = lhs.wrapping_shl(rhs);
            } else if rest.starts_with(">>") {
                self.pos += 2;
                let rhs = u32::try_from(self.parse_add()?)
                    .ok()
                    .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
                lhs = lhs.wrapping_shr(rhs);
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_add(&mut self) -> Result<i128> {
        let mut lhs = self.parse_mul()?;
        while let Some(op @ (b'+' | b'-')) = self.peek() {
            self.pos += 1;
            let rhs = self.parse_mul()?;
            lhs = if op == b'+' { lhs + rhs } else { lhs - rhs };
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> Result<i128> {
        let mut lhs = self.parse_unary()?;
        while let Some(op @ (b'*' | b'/')) = self.peek() {
            self.pos += 1;
            let rhs = self.parse_unary()?;
            lhs = if op == b'*' {
                lhs * rhs
            } else if rhs == 0 {
                return Err(Error::new(ErrorKind::Backend));
            } else {
                lhs / rhs
            };
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<i128> {
        match self.peek() {
            Some(b'+') => {
                self.pos += 1;
                self.parse_unary()
            }
            Some(b'-') => {
                self.pos += 1;
                Ok(-self.parse_unary()?)
            }
            Some(b'~') => {
                self.pos += 1;
                Ok(!self.parse_unary()?)
            }
            _ => self.parse_atom(),
        }
    }

    fn parse_atom(&mut self) -> Result<i128> {
        self.skip_ws();
        let rest = self.rest();
        if let Some(after) = rest.strip_prefix("%addr(") {
            let _ = after;
            self.pos += 6;
            let val = self.parse_or()?;
            if self.peek() != Some(b')') {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            self.pos += 1;
            return Ok(val & 0xffff);
        }
        if self.peek() == Some(b'(') {
            self.pos += 1;
            let val = self.parse_or()?;
            if self.peek() != Some(b')') {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            self.pos += 1;
            return Ok(val);
        }
        let start = self.pos;
        if rest.starts_with("0x") || rest.starts_with("0X") {
            self.pos += 2;
            let digit_start = self.pos;
            while let Some(&b) = self.bytes.get(self.pos) {
                if b.is_ascii_hexdigit() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            let digits = core::str::from_utf8(self.bytes.get(digit_start..self.pos).unwrap_or(&[]))
                .ok()
                .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
            return i128::from_str_radix(digits, 16)
                .ok()
                .ok_or(Error::new(ErrorKind::UnsupportedForm));
        }
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        let digits = core::str::from_utf8(self.bytes.get(start..self.pos).unwrap_or(&[]))
            .ok()
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        digits
            .parse::<i128>()
            .ok()
            .ok_or(Error::new(ErrorKind::UnsupportedForm))
    }
}

fn eval_expr(text: &str) -> Result<i128> {
    let mut parser = ExprParser::new(text.trim());
    let val = parser.parse_or()?;
    if parser.peek().is_some() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind, encode, eval_expr};
    use alloc::{format, string::String, vec};
    use core::error::Error as _;
    use core::fmt::Write as _;

    #[test]
    fn encodes_representative_hcs12x_forms() {
        assert_eq!(encode("nop", ""), Ok(vec![0xa7]));
        assert_eq!(encode("rts", ""), Ok(vec![0x3d]));
        assert_eq!(encode("aba", ""), Ok(vec![0x18, 0x06]));
        assert_eq!(encode(".byte", "0x12"), Ok(vec![0x12]));
        assert_eq!(encode(".short", "0x1234"), Ok(vec![0x12, 0x34]));
        assert_eq!(encode(".word", "0x1234"), Ok(vec![0x12, 0x34]));
        assert_eq!(
            encode(".long", "0x12345678"),
            Ok(vec![0x12, 0x34, 0x56, 0x78])
        );
    }

    #[test]
    fn encodes_every_core_fixture_line() {
        let fixture = include_str!("../../../../fixtures/gas/m68hc11/insn/core.txt");
        let mut count = 0usize;
        for (expected, insn) in fixture
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with('#'))
            .filter_map(|line| line.split_once('\t'))
        {
            let (mnemonic, operands) = insn
                .split_once(char::is_whitespace)
                .map_or((insn, ""), |(m, o)| (m, o.trim()));
            let bytes = encode(mnemonic, operands).unwrap_or_default();
            let mut actual = String::new();
            for byte in bytes {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "fmt::Write for String is infallible"
                )]
                let _ = write!(&mut actual, "{byte:02x}");
            }
            assert_eq!(actual, expected, "{insn}");
            count += 1;
        }
        assert_eq!(count, 104);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises all M68HC11/HCS12X edge and error paths in one test"
    )]
    fn covers_hcs12x_edge_and_error_paths() {
        assert_eq!(
            encode("unknown", "1").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnknownMnemonic)
        );
        assert_eq!(
            encode("dcb.b", "1").err().as_ref().map(Error::kind),
            Some(ErrorKind::OperandCount)
        );
        assert_eq!(
            encode("nop", "1").err().as_ref().map(Error::kind),
            Some(ErrorKind::OperandCount)
        );
        assert_eq!(
            encode("trap", "#0x20").err().as_ref().map(Error::kind),
            Some(ErrorKind::Backend)
        );
        assert_eq!(encode("ldaa", "1").map(|b| b.len()), Ok(3));
        assert_eq!(
            encode("adda", "#1,2").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("btas", "*0x10,#0x20"),
            Ok(vec![0x18, 0x35, 0x10, 0x20])
        );
        assert_eq!(
            encode("btas", "0,x,#0x20"),
            Ok(vec![0x18, 0x37, 0x00, 0x20])
        );
        assert_eq!(
            encode("tfr", "a").err().as_ref().map(Error::kind),
            Some(ErrorKind::OperandCount)
        );
        assert_eq!(
            encode("tfr", "z,a").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("movb", "0x1000,#1").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("movb", "0x1000").err().as_ref().map(Error::kind),
            Some(ErrorKind::OperandCount)
        );
        assert_eq!(
            encode("ldaa", "9,x+").err().as_ref().map(Error::kind),
            Some(ErrorKind::Backend)
        );
        assert_eq!(encode("ldaa", ",x"), Ok(vec![0xa6, 0x00]));
        assert_eq!(
            encode("ldaa", "0,z").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("tfr", "").err().as_ref().map(Error::kind),
            Some(ErrorKind::OperandCount)
        );
        assert_eq!(encode("bra", "."), Ok(vec![0x20, 0x00]));
        assert_eq!(
            encode(".byte", "300").err().as_ref().map(Error::kind),
            Some(ErrorKind::Backend)
        );
        assert_eq!(
            encode(".word", "70000").err().as_ref().map(Error::kind),
            Some(ErrorKind::Backend)
        );
        assert_eq!(
            encode(".long", "5000000000")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::Backend)
        );
        assert_eq!(
            eval_expr(" ( 5 ^ 3 ) + ( 16 >> 2 ) + ( 20 / 4 ) + ~0 "),
            Ok(14)
        );
        assert_eq!(
            eval_expr("10/0").err().as_ref().map(Error::kind),
            Some(ErrorKind::Backend)
        );
        assert_eq!(
            eval_expr("(1+2").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            eval_expr("%addr(1").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            eval_expr("1 2").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            eval_expr("?").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(encode("ldaa", "#1").map(|b| b.len()), Ok(2));
        assert_eq!(
            encode("staa", "#1").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("gldd", "#1").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("movb", "0x100,0x200,0x300")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::OperandCount)
        );
        assert_eq!(
            encode("movb", "[0x10,0x2000")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
    }

    #[test]
    fn rejects_unseeded_forms() {
        let error = encode("unknown", "").unwrap_err();
        assert_eq!(error.kind(), ErrorKind::UnknownMnemonic);
    }

    #[test]
    fn expr_and_error_contract_are_complete() {
        assert_eq!(eval_expr("(1<<3)|2"), Ok(10));
        assert_eq!(eval_expr("0x2a"), Ok(42));
        assert_eq!(eval_expr("-0x2a"), Ok(-42));
        assert!(eval_expr("invalid").is_err());

        for (kind, message) in [
            (
                ErrorKind::UnknownMnemonic,
                "unknown or unsupported mnemonic",
            ),
            (ErrorKind::OperandCount, "wrong number of operands"),
            (ErrorKind::UnsupportedForm, "unsupported instruction form"),
            (ErrorKind::Backend, "backend encoding failed"),
        ] {
            let error = Error::new(kind);
            assert_eq!(kind.message(), message);
            assert_eq!(format!("{kind}"), message);
            assert_eq!(format!("{error}"), message);
            assert_eq!(error.kind(), kind);
            assert!(error.source().is_some());
        }
        for (source, expected) in [
            (
                stratum_asm::Error::Malformed("operand count"),
                ErrorKind::OperandCount,
            ),
            (
                stratum_asm::Error::Malformed("syntax"),
                ErrorKind::UnsupportedForm,
            ),
            (
                stratum_asm::Error::Unsupported("instruction"),
                ErrorKind::UnknownMnemonic,
            ),
            (
                stratum_asm::Error::Unsupported("mode"),
                ErrorKind::UnsupportedForm,
            ),
            (stratum_asm::Error::UnknownItem, ErrorKind::Backend),
        ] {
            assert_eq!(Error::from(source).kind(), expected);
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises all remaining HCS12X directives, opcodes, addressing modes, and expressions"
    )]
    fn encodes_directives_branches_alu_mov_and_indexed_modes() {
        // Directives: dcb.b, ds/ds.b/ds.w/ds.l, ascii, float
        assert_eq!(encode("dcb.b", "3,0x55"), Ok(vec![0x55, 0x55, 0x55]));
        assert_eq!(encode("dcb.b", "(1+1),0xaa"), Ok(vec![0xaa, 0xaa]));
        assert_eq!(
            encode("dcb.b", "-1,0").err().as_ref().map(Error::kind),
            Some(ErrorKind::Backend)
        );
        assert_eq!(encode("ds", "2"), Ok(vec![0, 0, 0, 0]));
        assert_eq!(encode("ds.b", "3"), Ok(vec![0, 0, 0]));
        assert_eq!(encode("ds.w", "1"), Ok(vec![0, 0]));
        assert_eq!(encode("ds.l", "1"), Ok(vec![0, 0, 0, 0]));
        assert_eq!(
            encode("ds", "-1").err().as_ref().map(Error::kind),
            Some(ErrorKind::Backend)
        );
        assert_eq!(encode("ascii", "\"hi\""), Ok(b"hi".to_vec()));
        assert_eq!(
            encode("ascii", "unquoted").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(encode("float", "1.5"), Ok(1.5_f32.to_be_bytes().to_vec()));
        assert_eq!(
            encode("float", "nan_bad").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );

        // Long branches, short branches, and branch offset forms
        for (mnem, op) in [
            ("bsr", 0x07_u8),
            ("brn", 0x21),
            ("bhi", 0x22),
            ("bls", 0x23),
            ("bcc", 0x24),
            ("bcs", 0x25),
            ("bne", 0x26),
            ("beq", 0x27),
            ("bvc", 0x28),
            ("bvs", 0x29),
            ("bpl", 0x2a),
            ("bmi", 0x2b),
            ("bge", 0x2c),
            ("blt", 0x2d),
            ("bgt", 0x2e),
            ("ble", 0x2f),
        ] {
            assert_eq!(encode(mnem, ".+4"), Ok(vec![op, 0x04]), "{mnem}");
        }
        assert_eq!(encode("bra", "4"), Ok(vec![0x20, 0x04]));
        assert_eq!(encode("lbra", "0x0102"), Ok(vec![0x18, 0x20, 0x01, 0x02]));
        assert_eq!(encode("lbeq", "-4"), Ok(vec![0x18, 0x27, 0xff, 0xfc]));
        assert!(encode("lbsr", "0").is_err());

        // Inherent opcodes (page-1 and S12X page-2)
        for (mnem, expected) in [
            ("aslx", &[0x18_u8, 0x48][..]),
            ("asly", &[0x18, 0x58]),
            ("asrx", &[0x18, 0x47]),
            ("asry", &[0x18, 0x57]),
            ("bgnd", &[0x00]),
            ("clrx", &[0x18, 0x87]),
            ("clry", &[0x18, 0xc7]),
            ("comx", &[0x18, 0x41]),
            ("comy", &[0x18, 0x51]),
            ("decx", &[0x18, 0x43]),
            ("decy", &[0x18, 0x53]),
            ("emul", &[0x13]),
            ("emuls", &[0x18, 0x13]),
            ("incx", &[0x18, 0x42]),
            ("incy", &[0x18, 0x52]),
            ("lsrx", &[0x18, 0x44]),
            ("lsry", &[0x18, 0x54]),
            ("negx", &[0x18, 0x40]),
            ("negy", &[0x18, 0x50]),
            ("pshcw", &[0x18, 0x39]),
            ("pulcw", &[0x18, 0x38]),
            ("rev", &[0x18, 0x3a]),
            ("revw", &[0x18, 0x3b]),
            ("rolx", &[0x18, 0x45]),
            ("roly", &[0x18, 0x55]),
            ("rorx", &[0x18, 0x46]),
            ("rory", &[0x18, 0x56]),
            ("rtc", &[0x0a]),
            ("sys", &[0x18, 0xa7]),
            ("tstx", &[0x18, 0x97]),
            ("tsty", &[0x18, 0xd7]),
            ("tsx", &[0xb7, 0x75]),
            ("tsy", &[0xb7, 0x76]),
            ("txs", &[0xb7, 0x57]),
            ("tys", &[0xb7, 0x67]),
            ("wav", &[0x18, 0x3c]),
        ] {
            assert_eq!(encode(mnem, ""), Ok(expected.to_vec()), "{mnem}");
        }

        // ALU opcodes (remaining page-1 and all S12X page-2 ALU + global loads)
        assert_eq!(encode("sbcb", "#1"), Ok(vec![0xc2, 0x01]));
        assert_eq!(encode("adcb", "#1"), Ok(vec![0xc9, 0x01]));
        for mnem in [
            "subx", "sbex", "sbed", "andx", "bitx", "eorx", "adex", "orx", "addx", "cped", "cpey",
            "cpex", "cpes", "suby", "sbey", "aded", "andy", "bity", "eory", "adey", "ory", "addy",
        ] {
            assert_eq!(encode(mnem, "#0x1234").map(|b| b.len()), Ok(4), "{mnem}");
        }
        for mnem in ["gldaa", "gldab", "gldy", "gldx", "glds"] {
            assert_eq!(encode(mnem, "*0x10").map(|b| b.len()), Ok(3), "{mnem}");
        }

        // Store opcodes (sts + global stores)
        assert_eq!(encode("sts", "*0x10"), Ok(vec![0x5f, 0x10]));
        for mnem in ["gstaa", "gstab", "gstd", "gsty", "gstx", "gsts"] {
            assert_eq!(encode(mnem, "*0x10").map(|b| b.len()), Ok(3), "{mnem}");
        }

        // Unary memory opcodes (indexed + extended, page-1 and page-2)
        for mnem in [
            "neg", "com", "inc", "dec", "lsr", "rol", "ror", "asr", "asl", "clr", "tst", "negw",
            "comw", "incw", "decw", "lsrw", "rolw", "rorw", "asrw", "aslw", "clrw", "tstw",
        ] {
            assert!(encode(mnem, "0,x").is_ok(), "{mnem} idx");
            assert!(encode(mnem, "0x1234").is_ok(), "{mnem} ext");
        }

        // Indexed-only opcodes (page-1 and page-2)
        for mnem in [
            "leay", "leax", "leas", "maxa", "mina", "emaxd", "emind", "maxm", "minm", "emaxm",
            "etbl",
        ] {
            assert!(encode(mnem, "0,x").is_ok(), "{mnem}");
        }

        // emacs, trap, btas extended
        assert_eq!(encode("emacs", "0x1234"), Ok(vec![0x18, 0x12, 0x12, 0x34]));
        assert_eq!(encode("trap", "#0x30"), Ok(vec![0x18, 0x30]));
        assert_eq!(encode("trap", "#0x40"), Ok(vec![0x18, 0x40]));
        assert_eq!(
            encode("btas", "0x1234,#0x20"),
            Ok(vec![0x18, 0x36, 0x12, 0x34, 0x20])
        );

        // tfr / exg / sex and all register spellings
        assert_eq!(encode("tfr", "a,b"), Ok(vec![0xb7, 0x01]));
        assert_eq!(encode("exg", "ccr,ccrh"), Ok(vec![0xb7, 0xa3]));
        assert_eq!(encode("sex", "d,x"), Ok(vec![0xb7, 0x4d]));
        assert_eq!(encode("sex", "d,a"), Ok(vec![0xb7, 0x40]));
        assert_eq!(encode("sex", "a,y"), Ok(vec![0xb7, 0x06]));
        assert_eq!(encode("tfr", "y,sp"), Ok(vec![0xb7, 0x67]));

        // movb / movw across all 6 valid operand-pair forms + bracketed indirect
        assert_eq!(
            encode("movw", "#0x1234,0,x"),
            Ok(vec![0x18, 0x00, 0x00, 0x12, 0x34])
        );
        assert_eq!(
            encode("movb", "#0x12,0,x"),
            Ok(vec![0x18, 0x08, 0x00, 0x12])
        );
        assert_eq!(
            encode("movb", "0x1000,0,x"),
            Ok(vec![0x18, 0x09, 0x00, 0x10, 0x00])
        );
        assert_eq!(
            encode("movb", "[0x10,x],0,y"),
            Ok(vec![0x18, 0x0a, 0xe3, 0x00, 0x10, 0x40])
        );
        assert_eq!(
            encode("movb", "#0x12,0x2000"),
            Ok(vec![0x18, 0x0b, 0x12, 0x20, 0x00])
        );
        assert_eq!(
            encode("movw", "0x1000,0x2000"),
            Ok(vec![0x18, 0x04, 0x10, 0x00, 0x20, 0x00])
        );
        assert_eq!(
            encode("movb", "0,x,0x2000"),
            Ok(vec![0x18, 0x0d, 0x00, 0x20, 0x00])
        );

        // Indexed modes: indirect [d,r] / [disp16,r], auto pre/post inc/dec, accumulator offsets, 9/16-bit disp
        assert_eq!(encode("ldaa", "[d,x]"), Ok(vec![0xa6, 0xe7]));
        assert_eq!(
            encode("ldaa", "[0x0102,y]"),
            Ok(vec![0xa6, 0xeb, 0x01, 0x02])
        );
        for op in [
            "1,+x", "1,-x", "1,x+", "1,x-", "1,+y", "1,-y", "1,y+", "1,y-", "1,+sp", "1,-sp",
            "1,sp+", "1,sp-",
        ] {
            assert_eq!(encode("ldaa", op).map(|b| b.len()), Ok(2), "{op}");
        }
        assert_eq!(encode("ldaa", "a,x"), Ok(vec![0xa6, 0xe4]));
        assert_eq!(encode("ldaa", "b,y"), Ok(vec![0xa6, 0xed]));
        assert_eq!(encode("ldaa", "d,sp"), Ok(vec![0xa6, 0xf6]));
        assert_eq!(encode("ldaa", "0,pc"), Ok(vec![0xa6, 0xc0]));
        assert_eq!(encode("ldaa", "100,x"), Ok(vec![0xa6, 0xe0, 0x64]));
        assert_eq!(encode("ldaa", "-100,x"), Ok(vec![0xa6, 0xe1, 0x9c]));
        assert_eq!(encode("ldaa", "1000,x"), Ok(vec![0xa6, 0xe2, 0x03, 0xe8]));

        // Expression operators: &, *, unary +, %addr(...), hex followed by operator
        assert_eq!(eval_expr("0xff & 0x0f"), Ok(0x0f));
        assert_eq!(eval_expr("3 * 4"), Ok(12));
        assert_eq!(eval_expr("+5"), Ok(5));
        assert_eq!(eval_expr("%addr(0x12345)"), Ok(0x2345));
        assert_eq!(eval_expr("0x10 + 1"), Ok(17));
        assert_eq!(eval_expr("10 - 3"), Ok(7));
        assert_eq!(eval_expr("0X2A"), Ok(42));
    }
}
