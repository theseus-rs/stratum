//! Canonical target instruction padding shared by assembly and object emitters.

use crate::alloc_prelude::*;
use crate::{Error, Result};

/// Appends GNU-compatible x86 code padding for an exact byte count.
///
/// Short runs use the same ordered multi-byte NOP sequences as GNU `as`. Long runs use GNU's
/// branch-over prefix at the 89-byte boundary, which keeps a fall-through entry at the first NOP.
///
/// # Errors
///
/// Returns an error if the requested run cannot be represented or reserved in `bytes`.
pub fn append_x86_gnu_nops(bytes: &mut Vec<u8>, mut count: usize) -> Result<()> {
    let final_len = bytes
        .len()
        .checked_add(count)
        .filter(|length| isize::try_from(*length).is_ok())
        .ok_or(Error::ValueOutOfRange("x86 alignment padding"))?;
    let long_displacement = if count > 130 {
        Some(
            i32::try_from(count - 6)
                .map_err(|_| Error::ValueOutOfRange("x86 alignment padding"))?,
        )
    } else {
        None
    };
    bytes
        .try_reserve_exact(final_len - bytes.len())
        .ok()
        .ok_or(Error::ValueOutOfRange("x86 alignment padding"))?;

    if count >= 89 {
        bytes.push(0x90);
        if let Some(displacement) = long_displacement {
            bytes.push(0xe9);
            bytes.extend_from_slice(&displacement.to_le_bytes());
            count -= 6;
        } else {
            bytes.extend_from_slice(&[0xeb, u8::try_from(count - 3).unwrap_or_default()]);
            count -= 3;
        }
        append_standard_nops(bytes, count);
        return Ok(());
    }

    let mut first = true;
    while count > 15 {
        let mut chunk = count % 11;
        if chunk < 4 {
            chunk += 11;
        }
        if first {
            append_gas_nop(bytes, chunk);
            first = false;
        } else {
            append_standard_nop(bytes, chunk);
        }
        count -= chunk;
    }
    if first {
        append_gas_nop(bytes, count);
    } else {
        append_standard_nop(bytes, count);
    }
    Ok(())
}

fn append_standard_nops(bytes: &mut Vec<u8>, mut count: usize) {
    let leading = count % 11;
    append_standard_nop(bytes, leading);
    count -= leading;
    while count != 0 {
        append_standard_nop(bytes, 11);
        count -= 11;
    }
}

fn append_gas_nop(bytes: &mut Vec<u8>, count: usize) {
    let nop = match count {
        0 => &[][..],
        1 => &[0x90],
        2 => &[0x90, 0x90],
        3 => &[0x90, 0x66, 0x90],
        4 => &[0x90, 0x0f, 0x1f, 0x00],
        5 => &[0x90, 0x0f, 0x1f, 0x40, 0x00],
        6 => &[0x90, 0x0f, 0x1f, 0x44, 0x00, 0x00],
        7 => &[0x90, 0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00],
        8 => &[0x90, 0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00, 0x00],
        9 => &[0x90, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
        10 => &[0x90, 0x66, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
        11 => &[
            0x90, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
        ],
        12 => &[
            0x90, 0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
        ],
        13 => &[
            0x90, 0x90, 0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
        ],
        14 => &[
            0x90, 0x66, 0x90, 0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
        ],
        _ => &[
            0x90, 0x0f, 0x1f, 0x00, 0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00,
            0x00,
        ],
    };
    bytes.extend_from_slice(nop);
}

fn append_standard_nop(bytes: &mut Vec<u8>, count: usize) {
    let nop = match count {
        0 => &[][..],
        1 => &[0x90],
        2 => &[0x66, 0x90],
        3 => &[0x0f, 0x1f, 0x00],
        4 => &[0x0f, 0x1f, 0x40, 0x00],
        5 => &[0x0f, 0x1f, 0x44, 0x00, 0x00],
        6 => &[0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00],
        7 => &[0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00, 0x00],
        8 => &[0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
        9 => &[0x66, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
        10 => &[0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
        _ => &[
            0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
        ],
    };
    bytes.extend_from_slice(nop);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_short_and_long_run_has_the_requested_size() {
        for count in 0..=160 {
            let mut bytes = vec![1];
            append_x86_gnu_nops(&mut bytes, count).unwrap();
            assert_eq!(bytes.len(), count + 1);
        }
    }

    #[test]
    fn branch_over_boundaries_match_gnu() {
        for (count, prefix) in [
            (88, &[0x90, 0x66, 0x2e][..]),
            (89, &[0x90, 0xeb, 0x56]),
            (130, &[0x90, 0xeb, 0x7f]),
            (131, &[0x90, 0xe9, 0x7d, 0, 0, 0]),
        ] {
            let mut bytes = Vec::new();
            append_x86_gnu_nops(&mut bytes, count).unwrap();
            assert!(bytes.starts_with(prefix));
        }
    }

    #[test]
    fn impossible_runs_are_rejected_without_allocation() {
        assert!(append_x86_gnu_nops(&mut vec![0], usize::MAX).is_err());
        let too_far = usize::try_from(i64::from(i32::MAX) + 7).unwrap();
        assert!(append_x86_gnu_nops(&mut Vec::new(), too_far).is_err());
    }
}
