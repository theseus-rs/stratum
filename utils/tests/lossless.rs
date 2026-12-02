//! External-crate integration tests verifying macro hygiene, `#![no_std]` compatibility,
//! `#![deny(missing_docs)]` compatibility, and full behavior of `lossless_enum!` and
//! `lossless_flags!`.

#![deny(missing_docs)]

use stratum_utils::{Hasher, lossless_enum, lossless_flags};

// Deliberately avoid importing `core::cmp::Ordering`, `core::hash::*`, or `core::ops::*`
// so these invocations verify that both macros are fully hygienic from external crates.

lossless_enum! {
    /// Unsigned 16-bit enum without aliases.
    pub enum ExternalSimple: u16 {
        /// Default unset value.
        None = 0,
        /// First variant.
        First = 1,
        /// High-bit variant.
        High = 0xFF00,
        ;
        /// Unknown value preserved verbatim.
        Unknown(u16),
    }
    default 0;
}

lossless_enum! {
    /// Signed 32-bit enum with aliased names and an explicit canonical table.
    pub enum ExternalAliased: i32 {
        /// Negative sentinel.
        Sentinel = -1,
        /// Primary name for value 4.
        Primary = 4,
        /// Secondary alias for value 4.
        Alias = 4,
        ;
        /// Unknown signed value.
        Other(i32),
    }
    canonical {
        Sentinel = -1,
        Primary = 4,
    }
    default 4;
}

lossless_flags! {
    /// 32-bit flags tested from outside `stratum_utils`.
    pub struct ExternalFlags: u32 {
        /// Read permission.
        const READ = 1 << 0;
        /// Write permission.
        const WRITE = 1 << 1;
        /// Execute permission.
        const EXEC = 1 << 2;
        /// Combined read-write mask.
        const RW = 0x3;
    }
}

fn hash_value<T: core::hash::Hash>(value: T) -> u64 {
    use core::hash::Hasher as _;
    let mut hasher = Hasher::default();
    value.hash(&mut hasher);
    hasher.finish()
}

#[test]
fn external_lossless_enum_preserves_unknown_values_and_canonical_aliases() {
    assert_eq!(ExternalSimple::default(), ExternalSimple::None);
    assert_eq!(ExternalSimple::from_raw(0xFF00), ExternalSimple::High);
    assert_eq!(
        ExternalSimple::from(0x1234),
        ExternalSimple::Unknown(0x1234)
    );
    assert_eq!(ExternalSimple::Unknown(0x1234).raw(), 0x1234);
    assert_eq!(ExternalSimple::Unknown(1), ExternalSimple::First);
    assert_eq!(
        hash_value(ExternalSimple::Unknown(1)),
        hash_value(ExternalSimple::First)
    );
    assert!(ExternalSimple::None < ExternalSimple::First);

    assert_eq!(ExternalAliased::default(), ExternalAliased::Primary);
    assert_eq!(ExternalAliased::from_raw(-1), ExternalAliased::Sentinel);
    assert_eq!(ExternalAliased::from_raw(4), ExternalAliased::Primary);
    assert_eq!(ExternalAliased::Alias, ExternalAliased::Primary);
    assert_eq!(ExternalAliased::Alias.raw(), 4);
    assert_eq!(
        hash_value(ExternalAliased::Alias),
        hash_value(ExternalAliased::Primary)
    );
    assert_eq!(ExternalAliased::from_raw(-99), ExternalAliased::Other(-99));
    assert!(ExternalAliased::Sentinel < ExternalAliased::Primary);
}

#[test]
fn external_lossless_flags_supports_all_methods_and_operators() {
    let mut flags = ExternalFlags::empty();
    assert!(flags.is_empty());
    assert_eq!(flags, ExternalFlags::default());

    flags.insert(ExternalFlags::READ);
    flags |= ExternalFlags::WRITE;
    assert_eq!(flags, ExternalFlags::RW);
    assert!(flags.contains(ExternalFlags::READ));
    assert!(flags.contains(ExternalFlags::RW));
    assert!(!flags.contains(ExternalFlags::EXEC));
    assert!(flags.intersects(ExternalFlags::WRITE | ExternalFlags::EXEC));

    flags.remove(ExternalFlags::READ);
    assert_eq!(flags, ExternalFlags::WRITE);

    let toggled = flags ^ ExternalFlags::RW;
    assert_eq!(toggled, ExternalFlags::READ);
    assert_eq!(
        (ExternalFlags::RW & ExternalFlags::WRITE),
        ExternalFlags::WRITE
    );

    let mut work = ExternalFlags::from_raw(0xABCD_0007);
    assert_eq!(work.raw(), 0xABCD_0007);
    assert_eq!(work.bits(), 0xABCD_0007);
    work &= ExternalFlags::from_raw(0xABCD_0005);
    assert_eq!(work.raw(), 0xABCD_0005);
    work ^= ExternalFlags::EXEC;
    assert_eq!(work.raw(), 0xABCD_0001);
    assert_eq!((!ExternalFlags::empty()).raw(), u32::MAX);
}
