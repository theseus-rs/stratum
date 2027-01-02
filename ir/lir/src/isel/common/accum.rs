//! Shared virtual register-file constants for 8-/16-bit accumulator ISA emitters.

/// Virtual register file base address in zero-page / RAM for 16-bit accumulator targets.
pub(in crate::isel) const ACCUM16_REG_BASE: u16 = 0x0020;
/// Virtual register file base address in IRAM for 8-bit MCS-48 (`0x18..0x1F`).
pub(in crate::isel) const MCS48_REG_BASE: u8 = 0x18;

pub(in crate::isel) const ACCUM_FP: u8 = 6;
pub(in crate::isel) const ACCUM_SP: u8 = 7;
