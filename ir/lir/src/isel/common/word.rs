//! Endian-aware 32-bit fixed-width instruction word encoding and branch-displacement helpers.

use crate::alloc_prelude::*;
use crate::error::{Error, Result};

pub(in crate::isel) fn enc32(w: u32, be: bool) -> Vec<u8> {
    if be {
        w.to_be_bytes().to_vec()
    } else {
        w.to_le_bytes().to_vec()
    }
}

pub(in crate::isel) fn dec32(bytes: &[u8], be: bool) -> u32 {
    #[expect(clippy::indexing_slicing, reason = "32-bit fixed instruction slice")]
    let arr = [bytes[0], bytes[1], bytes[2], bytes[3]];
    if be {
        u32::from_be_bytes(arr)
    } else {
        u32::from_le_bytes(arr)
    }
}

pub(in crate::isel) fn write32(bytes: &mut [u8], w: u32, be: bool) {
    let enc = if be { w.to_be_bytes() } else { w.to_le_bytes() };
    bytes.copy_from_slice(&enc);
}

/// Computes a signed, scaled PC-relative branch displacement
/// `(target_offset - (inst_offset + pc_bias)) >> shift`, verifying both alignment
/// (`delta & ((1 << shift) - 1) == 0`) and signed `bits`-bit range
/// (`-(1 << (bits - 1)) ..= (1 << (bits - 1)) - 1`).
pub(in crate::isel) fn checked_branch_disp(
    isa: &str,
    inst_offset: u64,
    target_offset: u64,
    pc_bias: i64,
    shift: u32,
    bits: u32,
) -> Result<i32> {
    let base = i128::from(inst_offset) + i128::from(pc_bias);
    let delta = i128::from(target_offset) - base;
    let align_mask = (1_i128 << shift) - 1;
    if (delta & align_mask) != 0 {
        return Err(Error::Codegen(format!(
            "{isa} branch displacement {delta} is not {}-byte aligned",
            1_u64 << shift
        )));
    }
    let scaled = delta >> shift;
    let min = -(1_i128 << (bits - 1));
    let max = (1_i128 << (bits - 1)) - 1;
    if !(min..=max).contains(&scaled) {
        return Err(Error::Codegen(format!(
            "{isa} branch displacement {scaled} out of signed {bits}-bit range ({min}..={max})"
        )));
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "checked within signed `bits`-bit range (bits <= 32)"
    )]
    Ok(scaled as i32)
}

/// Computes an unsigned, scaled absolute intra-function branch address `addr >> shift`,
/// verifying both alignment and unsigned `bits`-bit range (`0 ..= (1 << bits) - 1`).
pub(crate) fn checked_abs_branch_addr(isa: &str, addr: u64, shift: u32, bits: u32) -> Result<u32> {
    let align_mask = (1_u64 << shift) - 1;
    if (addr & align_mask) != 0 {
        return Err(Error::Codegen(format!(
            "{isa} branch target address {addr:#x} is not {}-byte aligned",
            1_u64 << shift
        )));
    }
    let scaled = addr >> shift;
    let max = (1_u64 << bits) - 1;
    if scaled > max {
        return Err(Error::Codegen(format!(
            "{isa} branch target {scaled:#x} exceeds {bits}-bit address space"
        )));
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "checked within unsigned `bits`-bit range (bits <= 32)"
    )]
    Ok(scaled as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_branch_disp_validates_alignment_and_signed_bounds() {
        assert_eq!(checked_branch_disp("T", 0, 128, 0, 2, 16).unwrap(), 32);
        assert_eq!(checked_branch_disp("T", 128, 0, 0, 2, 16).unwrap(), -32);
        // Signed 16-bit word range: -32768..=32767 words (-131072..=+131068 bytes).
        assert_eq!(
            checked_branch_disp("T", 0, 32767 * 4, 0, 2, 16).unwrap(),
            i32::from(i16::MAX)
        );
        assert_eq!(
            checked_branch_disp("T", 32768 * 4, 0, 0, 2, 16).unwrap(),
            i32::from(i16::MIN)
        );
        // Overflow positive & negative.
        assert!(matches!(
            checked_branch_disp("T", 0, 32768 * 4, 0, 2, 16),
            Err(Error::Codegen(_))
        ));
        assert!(matches!(
            checked_branch_disp("T", 32769 * 4, 0, 0, 2, 16),
            Err(Error::Codegen(_))
        ));
        // Misaligned target.
        assert!(matches!(
            checked_branch_disp("T", 0, 6, 0, 2, 16),
            Err(Error::Codegen(_))
        ));
        // Full 32-bit signed byte range.
        assert_eq!(
            checked_branch_disp("T", 0, i32::MAX as u64, 0, 0, 32).unwrap(),
            i32::MAX
        );
        assert!(matches!(
            checked_branch_disp("T", 0, (i32::MAX as u64) + 1, 0, 0, 32),
            Err(Error::Codegen(_))
        ));
    }

    #[test]
    fn checked_abs_branch_addr_validates_alignment_and_unsigned_bounds() {
        assert_eq!(
            checked_abs_branch_addr("T", 0x00ff_ffff, 0, 24).unwrap(),
            0x00ff_ffff
        );
        assert!(matches!(
            checked_abs_branch_addr("T", 0x0100_0000, 0, 24),
            Err(Error::Codegen(_))
        ));
        assert_eq!(checked_abs_branch_addr("T", 0x100, 2, 16).unwrap(), 0x40);
        assert!(matches!(
            checked_abs_branch_addr("T", 0x102, 2, 16),
            Err(Error::Codegen(_))
        ));
    }
}
