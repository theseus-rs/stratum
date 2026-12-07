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

use alloc::vec::Vec;
use core::fmt;
use stratum_asm::{AsmModule, Expr, Instruction, Operand, Register, TargetBackend};
use stratum_oir::TargetSpec;

const RAW_MNEMONICS: &[&str] = &[
    ".byte", ".dc.b", ".data8", ".short", ".2byte", ".hword", ".data16", ".dc", ".dc.w", ".word",
    ".long", ".int", ".4byte", ".data32", ".dc.l", ".quad", ".8byte",
];

/// A classification of a MicroBlaze GAS adapter failure.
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

/// A MicroBlaze GAS adapter failure.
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

/// Convenience result alias for fallible MicroBlaze GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single MicroBlaze source line into the instruction bytes emitted by GNU `as`.
///
/// MicroBlaze GAS source is case-insensitive for instruction and register spellings.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand count or syntax is invalid,
/// or an immediate is out of range.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let raw_mnemonic = mnemonic.trim().to_ascii_lowercase();
    let operand_text = operands.trim();
    if RAW_MNEMONICS.contains(&raw_mnemonic.as_str()) {
        return encode_raw(&raw_mnemonic, parse_integer(operand_text)?);
    }

    let ops = split_operands(operand_text);
    if let Some(bytes) = encode_stream_or_ext(&raw_mnemonic, &ops)? {
        return Ok(bytes);
    }

    let mut module = configured_module()?;
    if let Some(bytes) = encode_pseudo(&mut module, &raw_mnemonic, &ops)? {
        return Ok(bytes);
    }

    let mnemonic = module.intern(&raw_mnemonic)?;
    let mut instruction = Instruction::new(0, mnemonic);
    for operand in ops {
        instruction
            .operands
            .push(parse_operand(&mut module, operand)?);
    }
    Ok(stratum_asm_microblaze::backend().encode_instruction(&module, &instruction)?)
}

fn configured_module() -> Result<AsmModule> {
    let mut module = AsmModule::from_target_spec(TargetSpec::microblaze());
    for feature in stratum_asm_microblaze::METADATA.features {
        let interned = module.intern(feature)?;
        module.target_mut().features.push(interned);
    }
    Ok(module)
}

fn split_operands(operands: &str) -> Vec<&str> {
    if operands.is_empty() {
        return Vec::new();
    }
    operands.split(',').map(str::trim).collect()
}

fn encode_backend(
    module: &mut AsmModule,
    mnemonic: &str,
    operands: Vec<Operand>,
) -> Result<Vec<u8>> {
    let sym = module.intern(mnemonic)?;
    let mut insn = Instruction::new(0, sym);
    insn.operands = operands;
    Ok(stratum_asm_microblaze::backend().encode_instruction(module, &insn)?)
}

#[expect(
    clippy::too_many_lines,
    clippy::similar_names,
    reason = "MicroBlaze pseudo-instruction lowering uses architectural rd/ra/rb register names"
)]
fn encode_pseudo(module: &mut AsmModule, mnemonic: &str, ops: &[&str]) -> Result<Option<Vec<u8>>> {
    match mnemonic {
        "nop" => {
            if !ops.is_empty() {
                return Err(Error::new(ErrorKind::OperandCount));
            }
            let r0 = gpr_operand(module, 0)?;
            encode_backend(module, "or", alloc::vec![r0.clone(), r0.clone(), r0]).map(Some)
        }
        "sleep" | "hibernate" | "suspend" => {
            if !ops.is_empty() {
                return Err(Error::new(ErrorKind::OperandCount));
            }
            let imm = match mnemonic {
                "hibernate" => 8,
                "sleep" => 16,
                _ => 24,
            };
            encode_backend(
                module,
                "mbar",
                alloc::vec![Operand::Immediate(Expr::Integer(imm))],
            )
            .map(Some)
        }
        "tuqula" => {
            let [rd_text] = ops else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            let rd = gpr_operand(module, parse_gpr(rd_text)?)?;
            let r0 = gpr_operand(module, 0)?;
            encode_backend(
                module,
                "addik",
                alloc::vec![rd, r0, Operand::Immediate(Expr::Integer(42))],
            )
            .map(Some)
        }
        "not" => {
            let [rd_text, ra_text] = ops else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            let rd = gpr_operand(module, parse_gpr(rd_text)?)?;
            let ra = gpr_operand(module, parse_gpr(ra_text)?)?;
            encode_backend(
                module,
                "xori",
                alloc::vec![rd, ra, Operand::Immediate(Expr::Integer(-1))],
            )
            .map(Some)
        }
        "neg" => {
            let [rd_text, ra_text] = ops else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            let rd = gpr_operand(module, parse_gpr(rd_text)?)?;
            let ra = gpr_operand(module, parse_gpr(ra_text)?)?;
            let r0 = gpr_operand(module, 0)?;
            encode_backend(module, "rsub", alloc::vec![rd, ra, r0]).map(Some)
        }
        "rtb" => {
            let [ra_text] = ops else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            let ra = gpr_operand(module, parse_gpr(ra_text)?)?;
            encode_backend(
                module,
                "rtsd",
                alloc::vec![ra, Operand::Immediate(Expr::Integer(4))],
            )
            .map(Some)
        }
        "sub" => {
            let [rd_text, ra_text, rb_text] = ops else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            let rd = gpr_operand(module, parse_gpr(rd_text)?)?;
            let ra = gpr_operand(module, parse_gpr(ra_text)?)?;
            let rb = gpr_operand(module, parse_gpr(rb_text)?)?;
            encode_backend(module, "rsub", alloc::vec![rd, rb, ra]).map(Some)
        }
        "la" => {
            let [rd_text, ra_text, imm_text] = ops else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            let rd = gpr_operand(module, parse_gpr(rd_text)?)?;
            let ra = gpr_operand(module, parse_gpr(ra_text)?)?;
            let imm = parse_integer(imm_text)?;
            encode_backend(
                module,
                "addik",
                alloc::vec![rd, ra, Operand::Immediate(Expr::Integer(imm))],
            )
            .map(Some)
        }
        "lmi" | "smi" => {
            let [rd_text, ra_text, imm_text] = ops else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            let start = parse_gpr(rd_text)?;
            let ra_idx = parse_gpr(ra_text)?;
            let base_imm = parse_integer(imm_text)?;
            let target = if mnemonic == "lmi" { "lwi" } else { "swi" };
            let mut bytes = Vec::new();
            for reg in start..=31 {
                let offset = base_imm + i128::from(reg - start) * 4;
                let rd = gpr_operand(module, reg)?;
                let ra = gpr_operand(module, ra_idx)?;
                let encoded = encode_backend(
                    module,
                    target,
                    alloc::vec![rd, ra, Operand::Immediate(Expr::Integer(offset))],
                )?;
                bytes.extend(encoded);
            }
            Ok(Some(bytes))
        }
        _ => Ok(None),
    }
}

#[expect(
    clippy::similar_names,
    reason = "MicroBlaze FSL/cache instructions use architectural rd/ra/rb register names"
)]
fn encode_stream_or_ext(mnemonic: &str, ops: &[&str]) -> Result<Option<Vec<u8>>> {
    match mnemonic {
        "pcmpbc" => {
            let [rd_text, ra_text, rb_text] = ops else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            let rd = u32::from(parse_gpr(rd_text)?);
            let ra = u32::from(parse_gpr(ra_text)?);
            let rb = u32::from(parse_gpr(rb_text)?);
            let word = 0x8400_0400_u32 | (rd << 21) | (ra << 16) | (rb << 11);
            return Ok(Some(word.to_be_bytes().to_vec()));
        }
        "wdc.ext.clear" | "wdc.ext.flush" => {
            let [ra_text, rb_text] = ops else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            let ra = u32::from(parse_gpr(ra_text)?);
            let rb = u32::from(parse_gpr(rb_text)?);
            let low = if mnemonic == "wdc.ext.clear" {
                0x0466_u32
            } else {
                0x0476_u32
            };
            let word = 0x9000_0000_u32 | (ra << 16) | (rb << 11) | low;
            return Ok(Some(word.to_be_bytes().to_vec()));
        }
        _ => {}
    }

    let Some((base, flags)) = parse_stream_mnemonic(mnemonic) else {
        return Ok(None);
    };

    let word = match base {
        StreamBase::Get => {
            let [rd_text, fsl_text] = ops else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            let rd = u32::from(parse_gpr(rd_text)?);
            let fsl = parse_fsl(fsl_text)?;
            0x6c00_0000_u32 | (rd << 21) | flags.static_bits() | fsl
        }
        StreamBase::Put => {
            let (ra, fsl_text) = if flags.test {
                let [fsl_text] = ops else {
                    return Err(Error::new(ErrorKind::OperandCount));
                };
                (0_u32, *fsl_text)
            } else {
                let [ra_text, fsl_text] = ops else {
                    return Err(Error::new(ErrorKind::OperandCount));
                };
                (u32::from(parse_gpr(ra_text)?), *fsl_text)
            };
            let fsl = parse_fsl(fsl_text)?;
            0x6c00_8000_u32 | (ra << 16) | flags.static_bits() | fsl
        }
        StreamBase::Getd => {
            let [rd_text, rb_text] = ops else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            let rd = u32::from(parse_gpr(rd_text)?);
            let rb = u32::from(parse_gpr(rb_text)?);
            0x4c00_0000_u32 | (rd << 21) | (rb << 11) | flags.dynamic_bits()
        }
        StreamBase::Putd => {
            let (ra, rb) = if flags.test {
                let [rb_text] = ops else {
                    return Err(Error::new(ErrorKind::OperandCount));
                };
                (0_u32, u32::from(parse_gpr(rb_text)?))
            } else {
                let [ra_text, rb_text] = ops else {
                    return Err(Error::new(ErrorKind::OperandCount));
                };
                (
                    u32::from(parse_gpr(ra_text)?),
                    u32::from(parse_gpr(rb_text)?),
                )
            };
            0x4c00_0400_u32 | (ra << 16) | (rb << 11) | flags.dynamic_bits()
        }
    };
    Ok(Some(word.to_be_bytes().to_vec()))
}

#[derive(Clone, Copy)]
enum StreamBase {
    Get,
    Put,
    Getd,
    Putd,
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "models the five orthogonal MicroBlaze UG984 FSL stream modifier flags (t/n/e/c/a)"
)]
#[derive(Clone, Copy)]
struct StreamFlags {
    nonblocking: bool,
    control: bool,
    test: bool,
    atomic: bool,
    exception: bool,
}

impl StreamFlags {
    const fn static_bits(self) -> u32 {
        (if self.nonblocking { 0x4000 } else { 0 })
            | (if self.control { 0x2000 } else { 0 })
            | (if self.test { 0x1000 } else { 0 })
            | (if self.atomic { 0x0800 } else { 0 })
            | (if self.exception { 0x0400 } else { 0 })
    }

    const fn dynamic_bits(self) -> u32 {
        (if self.nonblocking { 0x0200 } else { 0 })
            | (if self.control { 0x0100 } else { 0 })
            | (if self.test { 0x0080 } else { 0 })
            | (if self.atomic { 0x0040 } else { 0 })
            | (if self.exception { 0x0020 } else { 0 })
    }
}

fn parse_stream_mnemonic(mnemonic: &str) -> Option<(StreamBase, StreamFlags)> {
    let (prefix, base) = if let Some(prefix) = mnemonic.strip_suffix("getd") {
        (prefix, StreamBase::Getd)
    } else if let Some(prefix) = mnemonic.strip_suffix("putd") {
        (prefix, StreamBase::Putd)
    } else if let Some(prefix) = mnemonic.strip_suffix("get") {
        (prefix, StreamBase::Get)
    } else {
        let prefix = mnemonic.strip_suffix("put")?;
        (prefix, StreamBase::Put)
    };

    let (test, rest) = match prefix.strip_prefix('t') {
        Some(rest) => (true, rest),
        None => (false, prefix),
    };
    let (nonblocking, rest) = match rest.strip_prefix('n') {
        Some(rest) => (true, rest),
        None => (false, rest),
    };
    let (exception, rest) = match rest.strip_prefix('e') {
        Some(rest) => (true, rest),
        None => (false, rest),
    };
    let (control, rest) = match rest.strip_prefix('c') {
        Some(rest) => (true, rest),
        None => (false, rest),
    };
    let (atomic, rest) = match rest.strip_prefix('a') {
        Some(rest) => (true, rest),
        None => (false, rest),
    };
    if !rest.is_empty() {
        return None;
    }
    Some((
        base,
        StreamFlags {
            nonblocking,
            control,
            test,
            atomic,
            exception,
        },
    ))
}

fn parse_fsl(text: &str) -> Result<u32> {
    let lower = text.trim().to_ascii_lowercase();
    let num_text = lower
        .strip_prefix("rfsl")
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let index = num_text
        .parse::<u32>()
        .map_err(|_| Error::new(ErrorKind::UnsupportedForm))?;
    if index <= 15 {
        Ok(index)
    } else {
        Err(Error::new(ErrorKind::Backend))
    }
}

fn parse_gpr(text: &str) -> Result<u16> {
    let lower = text.trim().to_ascii_lowercase();
    let num_text = lower
        .strip_prefix('r')
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let index = num_text
        .parse::<u16>()
        .map_err(|_| Error::new(ErrorKind::UnsupportedForm))?;
    if index <= 31 {
        Ok(index)
    } else {
        Err(Error::new(ErrorKind::Backend))
    }
}

fn gpr_operand(module: &mut AsmModule, index: u16) -> Result<Operand> {
    let name = alloc::format!("r{index}");
    Ok(Operand::Register(Register {
        name: module.intern(&name)?,
        class: Some(module.intern("general")?),
        index: Some(index),
    }))
}

fn encode_raw(mnemonic: &str, value: i128) -> Result<Vec<u8>> {
    let width = match mnemonic {
        ".byte" | ".dc.b" | ".data8" => 1,
        ".short" | ".2byte" | ".hword" | ".data16" | ".dc" | ".dc.w" => 2,
        ".word" | ".long" | ".int" | ".4byte" | ".data32" | ".dc.l" => 4,
        ".quad" | ".8byte" => 8,
        _ => return Err(Error::new(ErrorKind::UnknownMnemonic)),
    };
    let bits = width * 8;
    let minimum = -(1_i128 << (bits - 1));
    let modulus = 1_i128 << bits;
    if value < minimum || value >= modulus {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let encoded = if value < 0 { modulus + value } else { value };
    let bytes = encoded.to_be_bytes();
    let encoded = bytes
        .get(bytes.len() - width..)
        .ok_or(Error::new(ErrorKind::Backend))?;
    Ok(encoded.to_vec())
}

fn special_register_index(lower: &str) -> Option<u16> {
    if let Some(index) = lower
        .strip_prefix("spr")
        .and_then(|value| value.parse::<u16>().ok())
    {
        return Some(index);
    }
    if let Some(pvr) = lower
        .strip_prefix("rpvr")
        .and_then(|value| value.parse::<u16>().ok())
        && pvr <= 11
    {
        return Some(0x2000 + pvr);
    }
    Some(match lower {
        "rpc" => 0x0000,
        "rmsr" => 0x0001,
        "rear" => 0x0003,
        "resr" => 0x0005,
        "rfsr" => 0x0007,
        "rbtr" => 0x000b,
        "redr" => 0x000d,
        "rslr" => 0x0800,
        "rshr" => 0x0802,
        "rpid" => 0x1000,
        "rzpr" => 0x1001,
        "rtlbx" => 0x1002,
        "rtlbsx" => 0x1003,
        "rtlblo" => 0x1004,
        "rtlbhi" => 0x1005,
        _ => return None,
    })
}

fn parse_operand(module: &mut AsmModule, text: &str) -> Result<Operand> {
    let text = text.trim();
    let lower = text.to_ascii_lowercase();
    if let Some(index) = lower.strip_prefix('r').and_then(|value| value.parse().ok()) {
        return Ok(Operand::Register(Register {
            name: module.intern(&lower)?,
            class: Some(module.intern("general")?),
            index: Some(index),
        }));
    }
    if let Some(index) = special_register_index(&lower) {
        return Ok(Operand::Register(Register {
            name: module.intern(&lower)?,
            class: Some(module.intern("special")?),
            index: Some(index),
        }));
    }
    if matches!(lower.as_bytes().first(), Some(b'+' | b'-' | b'0'..=b'9')) {
        return Ok(Operand::Immediate(Expr::Integer(parse_integer(&lower)?)));
    }
    Ok(Operand::Opaque(module.intern(text)?))
}

fn parse_integer(text: &str) -> Result<i128> {
    let text = text
        .trim()
        .strip_prefix('#')
        .unwrap_or_else(|| text.trim())
        .trim();
    let (negative, digits) = if let Some(rest) = text.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = text.strip_prefix('+') {
        (false, rest)
    } else {
        (false, text)
    };
    let (radix, digits) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
        .map_or((10, digits), |digits| (16, digits));
    if !digits.starts_with('+')
        && let Ok(magnitude) = u128::from_str_radix(digits, radix)
        && let Ok(value) = i128::try_from(magnitude)
    {
        return Ok(if negative { -value } else { value });
    }
    Err(Error::new(ErrorKind::UnsupportedForm))
}

#[cfg(test)]
mod tests {
    use super::{
        Error, ErrorKind, encode, encode_raw, parse_fsl, parse_gpr, parse_integer, parse_operand,
        special_register_index,
    };
    use alloc::{format, string::String, vec, vec::Vec};
    use core::error::Error as _;
    use core::fmt::Write as _;
    use stratum_asm::{AsmModule, Operand};
    use stratum_oir::TargetSpec;

    #[test]
    fn encodes_representative_microblaze_forms() {
        assert_eq!(encode("add", "r5,r6,r7"), Ok(vec![0x00, 0xa6, 0x38, 0x00]));
        assert_eq!(
            encode("ADD", "R5, R6, R7"),
            Ok(vec![0x00, 0xa6, 0x38, 0x00])
        );
        assert_eq!(encode("addi", "r5,r6,12"), Ok(vec![0x20, 0xa6, 0x00, 0x0c]));
        assert_eq!(encode("lwi", "r5,r6,12"), Ok(vec![0xe8, 0xa6, 0x00, 0x0c]));
        assert_eq!(encode(".byte", "0x12"), Ok(vec![0x12]));
        assert_eq!(encode(".hword", "0x9abc"), Ok(vec![0x9a, 0xbc]));
        assert_eq!(
            encode(".word", "0x12345678"),
            Ok(vec![0x12, 0x34, 0x56, 0x78])
        );
        assert_eq!(
            encode(".quad", "0x1122334455667788"),
            Ok(vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])
        );
    }

    #[test]
    fn assembles_executable_microblaze_linux_program() {
        let program = [
            ("addik", "r5,r0,19"),
            ("addik", "r6,r0,23"),
            ("add", "r7,r5,r6"),
            ("muli", "r7,r7,2"),
            ("sub", "r5,r7,r5"),
            ("sub", "r5,r5,r6"),
            ("addik", "r12,r0,1"),
            ("brki", "r14,8"),
            ("nop", ""),
        ];
        let mut code = Vec::new();
        for (mnemonic, operands) in program {
            code.extend(encode(mnemonic, operands).unwrap_or_default());
        }
        assert_eq!(
            code,
            vec![
                0x30, 0xa0, 0x00, 0x13, // addik r5, r0, 19
                0x30, 0xc0, 0x00, 0x17, // addik r6, r0, 23
                0x00, 0xe5, 0x30, 0x00, // add r7, r5, r6
                0x60, 0xe7, 0x00, 0x02, // muli r7, r7, 2
                0x04, 0xa5, 0x38, 0x00, // sub r5, r7, r5 (rsub r5, r5, r7)
                0x04, 0xa6, 0x28, 0x00, // sub r5, r5, r6 (rsub r5, r6, r5)
                0x31, 0x80, 0x00, 0x01, // addik r12, r0, 1 (__NR_exit)
                0xb9, 0xcc, 0x00, 0x08, // brki r14, 8 (syscall)
                0x80, 0x00, 0x00, 0x00, // nop
            ]
        );
    }

    #[test]
    fn encodes_every_core_fixture_line() {
        let fixture = include_str!("../../../../fixtures/gas/microblaze/insn/core.txt");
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
        assert_eq!(count, 78);
        assert_eq!(
            encode("get", "r1,rfslx").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("get", "rx,rfsl0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert!(encode("lmi", "r31, r1, 0x100000").is_err());
    }

    #[test]
    fn rejects_unseeded_forms() {
        let error = encode("unknown", "").unwrap_err();
        assert_eq!(error.kind(), ErrorKind::UnknownMnemonic);
        assert_eq!(
            encode("nop", "r1").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("sleep", "r1").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("tuqula", "").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("not", "r1").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("neg", "r1").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("rtb", "").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("sub", "r1,r2").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("la", "r1,r2").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("lmi", "r1,r2").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("pcmpbc", "r1,r2").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("wdc.ext.clear", "r1").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("get", "r1").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("put", "r1").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("tput", "r1,rfsl0").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("getd", "r1").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("putd", "r1").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("tputd", "r1,r2").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("zzget", "r1,rfsl0").unwrap_err().kind(),
            ErrorKind::UnknownMnemonic
        );
    }

    #[test]
    fn raw_operand_and_error_boundaries_are_complete() {
        assert_eq!(encode(".byte", "-1"), Ok(vec![0xff]));
        assert_eq!(encode(".short", "-32768"), Ok(vec![0x80, 0x00]));
        assert_eq!(encode(".long", "-1"), Ok(vec![0xff; 4]));
        assert_eq!(encode(".8byte", "-1"), Ok(vec![0xff; 8]));
        assert!(encode(".byte", "256").is_err());
        assert!(encode(".byte", "-129").is_err());
        assert_eq!(
            encode_raw("unknown", 0).err().map(|error| error.kind()),
            Some(ErrorKind::UnknownMnemonic)
        );

        assert_eq!(parse_fsl("rfsl15"), Ok(15));
        assert!(parse_fsl("rfsl16").is_err());
        assert!(parse_fsl("bad").is_err());
        assert_eq!(parse_gpr("r31"), Ok(31));
        assert!(parse_gpr("r32").is_err());
        assert!(parse_gpr("bad").is_err());

        for (name, expected) in [
            ("rpc", 0x0000),
            ("rmsr", 0x0001),
            ("rear", 0x0003),
            ("resr", 0x0005),
            ("rfsr", 0x0007),
            ("rbtr", 0x000b),
            ("redr", 0x000d),
            ("rslr", 0x0800),
            ("rshr", 0x0802),
            ("rpid", 0x1000),
            ("rzpr", 0x1001),
            ("rtlbx", 0x1002),
            ("rtlbsx", 0x1003),
            ("rtlblo", 0x1004),
            ("rtlbhi", 0x1005),
            ("rpvr0", 0x2000),
            ("rpvr11", 0x200b),
        ] {
            assert_eq!(special_register_index(name), Some(expected));
        }
        assert_eq!(special_register_index("rpvr12"), None);

        assert_eq!(parse_integer(" #+0X2a "), Ok(42));
        assert_eq!(parse_integer("-0x2a"), Ok(-42));
        assert!(parse_integer("invalid").is_err());

        let mut module = AsmModule::from_target_spec(TargetSpec::microblaze());
        assert!(matches!(
            parse_operand(&mut module, "r31"),
            Ok(Operand::Register(_))
        ));
        assert!(matches!(
            parse_operand(&mut module, "spr7"),
            Ok(Operand::Register(_))
        ));
        assert!(matches!(
            parse_operand(&mut module, "+7"),
            Ok(Operand::Immediate(_))
        ));
        assert!(matches!(
            parse_operand(&mut module, "label"),
            Ok(Operand::Opaque(_))
        ));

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
            (
                stratum_asm::Error::ValueOutOfRange("value"),
                ErrorKind::Backend,
            ),
            (stratum_asm::Error::UnknownSymbol, ErrorKind::Backend),
        ] {
            assert_eq!(Error::from(source).kind(), expected);
        }
    }

    #[test]
    fn encodes_pseudo_stream_and_extension_instructions() {
        // Pseudo-instructions: mbar sleep/hibernate/suspend, tuqula, not, neg, rtb, la, lmi/smi
        assert_eq!(encode("hibernate", ""), Ok(vec![0xb9, 0x02, 0x00, 0x04]));
        assert_eq!(encode("sleep", ""), Ok(vec![0xba, 0x02, 0x00, 0x04]));
        assert_eq!(encode("suspend", ""), Ok(vec![0xbb, 0x02, 0x00, 0x04]));
        assert_eq!(encode("tuqula", "r5"), Ok(vec![0x30, 0xa0, 0x00, 0x2a]));
        assert_eq!(encode("not", "r5,r6"), Ok(vec![0xa8, 0xa6, 0xff, 0xff]));
        assert_eq!(encode("neg", "r5,r6"), Ok(vec![0x04, 0xa6, 0x00, 0x00]));
        assert_eq!(encode("rtb", "r15"), Ok(vec![0xb6, 0x0f, 0x00, 0x04]));
        assert_eq!(encode("la", "r5,r6,16"), Ok(vec![0x30, 0xa6, 0x00, 0x10]));
        assert_eq!(
            encode("lmi", "r30,r1,8"),
            Ok(vec![0xeb, 0xc1, 0x00, 0x08, 0xeb, 0xe1, 0x00, 0x0c])
        );
        assert_eq!(
            encode("smi", "r30,r1,8"),
            Ok(vec![0xfb, 0xc1, 0x00, 0x08, 0xfb, 0xe1, 0x00, 0x0c])
        );

        // Pattern compare byte & extended cache instructions
        assert_eq!(
            encode("pcmpbc", "r5,r6,r7"),
            Ok(vec![0x84, 0xa6, 0x3c, 0x00])
        );
        assert_eq!(
            encode("wdc.ext.clear", "r5,r6"),
            Ok(vec![0x90, 0x05, 0x34, 0x66])
        );
        assert_eq!(
            encode("wdc.ext.flush", "r5,r6"),
            Ok(vec![0x90, 0x05, 0x34, 0x76])
        );

        // Static and dynamic FSL stream instructions with all modifier flags (t/n/e/c/a)
        assert_eq!(encode("get", "r5,rfsl0"), Ok(vec![0x6c, 0xa0, 0x00, 0x00]));
        assert_eq!(
            encode("tnecaget", "r5,rfsl3"),
            Ok(vec![0x6c, 0xa0, 0x7c, 0x03])
        );
        assert_eq!(encode("put", "r5,rfsl2"), Ok(vec![0x6c, 0x05, 0x80, 0x02]));
        assert_eq!(encode("tput", "rfsl2"), Ok(vec![0x6c, 0x00, 0x90, 0x02]));
        assert_eq!(
            encode("tnecaput", "rfsl4"),
            Ok(vec![0x6c, 0x00, 0xfc, 0x04])
        );
        assert_eq!(encode("getd", "r5,r6"), Ok(vec![0x4c, 0xa0, 0x30, 0x00]));
        assert_eq!(
            encode("tnecagetd", "r5,r6"),
            Ok(vec![0x4c, 0xa0, 0x33, 0xe0])
        );
        assert_eq!(encode("putd", "r5,r6"), Ok(vec![0x4c, 0x05, 0x34, 0x00]));
        assert_eq!(encode("tputd", "r6"), Ok(vec![0x4c, 0x00, 0x34, 0x80]));
        assert_eq!(encode("tnecaputd", "r6"), Ok(vec![0x4c, 0x00, 0x37, 0xe0]));
    }

    #[test]
    fn rejects_malformed_and_overflowing_integers() {
        for text in ["++1", "0x+1", "0x80000000000000000000000000000000"] {
            assert!(parse_integer(text).is_err(), "{text}");
        }
    }
}
