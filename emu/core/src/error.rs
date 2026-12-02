//! Error, trap, and execution status types shared across Stratum emulators.

use core::fmt;

use crate::MemorySpace;

/// Architectural runtime fault raised while executing an instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Trap {
    /// Execution encountered an illegal or unimplemented opcode or encoding.
    IllegalInstruction(&'static str),
    /// Instruction fetch, jump, or memory access exceeded mapped bounds.
    MemoryOutOfBounds(&'static str),
    /// Integer division or remainder by zero.
    DivisionByZero(&'static str),
    /// Architectural stack underflow or overflow.
    StackError(&'static str),
    /// Invalid register, addressing mode, or operand encoding.
    InvalidOperand(&'static str),
    /// Any other architectural fault.
    Other(&'static str),
}

impl Trap {
    /// Returns the static diagnostic message describing this trap.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::IllegalInstruction(msg)
            | Self::MemoryOutOfBounds(msg)
            | Self::DivisionByZero(msg)
            | Self::StackError(msg)
            | Self::InvalidOperand(msg)
            | Self::Other(msg) => msg,
        }
    }
}

impl fmt::Display for Trap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IllegalInstruction(msg) => write!(f, "illegal instruction: {msg}"),
            Self::MemoryOutOfBounds(msg) => write!(f, "memory out of bounds: {msg}"),
            Self::DivisionByZero(msg) => write!(f, "division by zero: {msg}"),
            Self::StackError(msg) => write!(f, "stack error: {msg}"),
            Self::InvalidOperand(msg) => write!(f, "invalid operand: {msg}"),
            Self::Other(msg) => write!(f, "trap: {msg}"),
        }
    }
}

impl core::error::Error for Trap {}

/// Host-side API error returned by fallible [`crate::Emulator`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EmuError {
    /// Requested byte range exceeds the bounds of `space`.
    MemoryOutOfBounds {
        /// Target memory space.
        space: MemorySpace,
        /// Starting byte address.
        addr: u64,
        /// Requested byte length.
        len: usize,
    },
    /// Address or length violates the target's alignment requirement.
    UnalignedAddress {
        /// Misaligned byte address or length.
        addr: u64,
        /// Required alignment in bytes.
        align: u64,
    },
    /// Register name is not recognized by this emulator.
    UnknownRegister,
    /// Value exceeds the valid range for the target register or address width.
    ValueOutOfRange {
        /// Provided value.
        value: u64,
        /// Maximum permitted value.
        max: u64,
    },
    /// Requested memory space is not supported by this emulator.
    UnsupportedSpace(MemorySpace),
}

impl fmt::Display for EmuError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MemoryOutOfBounds { space, addr, len } => {
                write!(
                    f,
                    "{space} memory access out of bounds at {addr:#x} (len {len})"
                )
            }
            Self::UnalignedAddress { addr, align } => {
                write!(f, "address {addr:#x} is not aligned to {align} bytes")
            }
            Self::UnknownRegister => f.write_str("unknown register"),
            Self::ValueOutOfRange { value, max } => {
                write!(f, "value {value:#x} exceeds maximum {max:#x}")
            }
            Self::UnsupportedSpace(space) => {
                write!(f, "memory space {space} is not supported")
            }
        }
    }
}

impl core::error::Error for EmuError {}

/// Outcome of executing a single instruction via [`crate::Emulator::step`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StepStatus {
    /// One instruction executed cleanly; execution may continue.
    Continue,
    /// Execution reached an architectural halt, exit, break, or return instruction.
    Halted,
    /// Execution encountered an architectural fault.
    Trap(Trap),
}

/// Reason why bounded execution via [`crate::Emulator::run`] terminated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HaltReason {
    /// Execution reached an architectural halt, exit, break, or return instruction.
    Halted,
    /// Execution exhausted the configured instruction step budget.
    StepLimit,
    /// Execution encountered an architectural trap.
    Trap(Trap),
}

/// Summary returned by [`crate::Emulator::run`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RunResult {
    /// Reason execution stopped.
    pub reason: HaltReason,
    /// Number of [`crate::Emulator::step`] invocations performed before stopping.
    pub steps: usize,
}

/// Validates that `value` fits in an 8-bit unsigned register.
///
/// # Errors
/// Returns [`EmuError::ValueOutOfRange`] if `value > u8::MAX`.
pub const fn checked_u8(value: u64) -> Result<u8, EmuError> {
    if value > 0xff {
        return Err(EmuError::ValueOutOfRange { value, max: 0xff });
    }
    #[expect(clippy::cast_possible_truncation, reason = "checked <= 0xff")]
    Ok(value as u8)
}

/// Validates that `value` fits in a 16-bit unsigned register or address.
///
/// # Errors
/// Returns [`EmuError::ValueOutOfRange`] if `value > u16::MAX`.
pub const fn checked_u16(value: u64) -> Result<u16, EmuError> {
    if value > 0xffff {
        return Err(EmuError::ValueOutOfRange { value, max: 0xffff });
    }
    #[expect(clippy::cast_possible_truncation, reason = "checked <= 0xffff")]
    Ok(value as u16)
}

/// Validates that `value` fits in a 32-bit unsigned register or address.
///
/// # Errors
/// Returns [`EmuError::ValueOutOfRange`] if `value > u32::MAX`.
pub const fn checked_u32(value: u64) -> Result<u32, EmuError> {
    if value > 0xffff_ffff {
        return Err(EmuError::ValueOutOfRange {
            value,
            max: 0xffff_ffff,
        });
    }
    #[expect(clippy::cast_possible_truncation, reason = "checked <= 0xffff_ffff")]
    Ok(value as u32)
}

/// Validates that `value` fits within an arbitrary unsigned bit width (`1..=64`).
///
/// # Errors
/// Returns [`EmuError::ValueOutOfRange`] if `value` exceeds `(1 << bits) - 1`.
pub const fn checked_bits(value: u64, bits: u32) -> Result<u64, EmuError> {
    let max = if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    };
    if value > max {
        return Err(EmuError::ValueOutOfRange { value, max });
    }
    Ok(value)
}
