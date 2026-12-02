//! Macros for lossless binary-format enums and bitflags.
//!
//! Binary formats (ELF, Mach-O, PE, DWARF, WebAssembly, etc.) frequently contain
//! reserved, processor-specific, OS-specific, or future values that must survive
//! `parse -> represent -> serialize` round trips intact. This module provides two
//! `no_std`-compatible macros for modeling such fields without dropping unknown values:
//!
//! - [`lossless_enum!`](crate::lossless_enum) defines a `Copy` enum with named variants plus a
//!   catch-all variant (such as `Other(u32)`) that preserves unrecognized raw values verbatim.
//! - [`lossless_flags!`](crate::lossless_flags) defines a `Copy` integer newtype with named flag constants,
//!   bit-query helpers, and standard bitwise operators while retaining unknown bits.

/// Defines a `Copy` enum that preserves unknown raw integer values losslessly.
///
/// # Overview
///
/// `lossless_enum!` generates an enum backed by any primitive integer type (for example
/// `u8`, `u16`, `u32`, `u64`, `i64`, or `usize`) together with:
///
/// - `const fn from_raw(raw: $raw) -> Self` — decodes a raw value into its canonical
///   named variant, or wraps it in the catch-all `$other(raw)` variant.
/// - `const fn raw(self) -> $raw` — converts any variant back to its raw integer value.
/// - `From<$raw>` — delegates to `Self::from_raw`.
/// - `Default` — returns `Self::from_raw($default)`.
/// - `PartialEq`, `Eq`, `PartialOrd`, `Ord`, and `Hash` — defined by `self.raw()`, so
///   aliased variants and `Other(known_value)` compare and hash identically to their
///   canonical variant.
/// - `#[derive(Debug, Clone, Copy)]`.
///
/// # Forms
///
/// ## Simple form (unique variant values)
///
/// When every named variant has a distinct raw value, omit the `canonical { ... }` block
/// and every named variant is automatically decoded by `from_raw`:
///
/// ```
/// use stratum_utils::lossless_enum;
///
/// lossless_enum! {
///     /// Example binary-format tag.
///     pub enum Tag: u8 {
///         /// Empty tag.
///         None = 0,
///         /// Code payload.
///         Code = 1,
///         /// Data payload.
///         Data = 2,
///         ;
///         /// Unrecognized raw tag value preserved verbatim.
///         Other(u8),
///     }
///     default 0;
/// }
///
/// assert_eq!(Tag::default(), Tag::None);
/// assert_eq!(Tag::from_raw(1), Tag::Code);
/// assert_eq!(Tag::from_raw(99), Tag::Other(99));
/// assert_eq!(Tag::Other(99).raw(), 99);
/// assert_eq!(Tag::from(2), Tag::Data);
/// ```
///
/// ## Aliased form (explicit `canonical` mapping)
///
/// When multiple variant names share the same raw value (for example historical or
/// specification aliases), supply an explicit `canonical { ... }` block specifying which
/// variant `from_raw` should produce:
///
/// ```
/// use stratum_utils::lossless_enum;
///
/// lossless_enum! {
///     /// Example enum with aliased variants.
///     pub enum ObjectKind: u16 {
///         None = 0,
///         Relocatable = 1,
///         Rel = 1,
///         Executable = 2,
///         Exec = 2,
///         ;
///         Other(u16),
///     }
///     canonical {
///         None = 0,
///         Relocatable = 1,
///         Executable = 2,
///     }
///     default 0;
/// }
///
/// assert_eq!(ObjectKind::from_raw(1), ObjectKind::Relocatable);
/// assert_eq!(ObjectKind::Rel, ObjectKind::Relocatable);
/// assert_eq!(ObjectKind::Exec.raw(), 2);
/// assert_eq!(ObjectKind::from_raw(0xfe00), ObjectKind::Other(0xfe00));
/// ```
#[macro_export]
macro_rules! lossless_enum {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident : $raw:ty {
            $($(#[$variant_meta:meta])* $variant:ident = $value:expr,)*
            ;
            $(#[$other_meta:meta])* $other:ident($other_ty:ty),
        }
        canonical {
            $($canonical_variant:ident = $canonical_value:expr,)*
        }
        default $default:expr;
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy)]
        $vis enum $name {
            $(
                $(#[$variant_meta])*
                $variant,
            )*
            $(#[$other_meta])*
            $other($other_ty),
        }

        impl $name {
            /// Constructs the canonical variant for `raw`, preserving unknown values in the catch-all variant.
            #[must_use]
            $vis const fn from_raw(raw: $raw) -> Self {
                $(if raw == $canonical_value {
                    return Self::$canonical_variant;
                })*
                Self::$other(raw)
            }

            /// Returns the underlying raw integer value.
            #[must_use]
            $vis const fn raw(self) -> $raw {
                match self {
                    $(Self::$variant => $value,)*
                    Self::$other(raw) => raw,
                }
            }
        }

        impl ::core::convert::From<$raw> for $name {
            fn from(raw: $raw) -> Self {
                Self::from_raw(raw)
            }
        }

        impl ::core::default::Default for $name {
            fn default() -> Self {
                Self::from_raw($default)
            }
        }

        impl ::core::cmp::PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                self.raw() == other.raw()
            }
        }

        impl ::core::cmp::Eq for $name {}

        impl ::core::cmp::PartialOrd for $name {
            fn partial_cmp(&self, other: &Self) -> ::core::option::Option<::core::cmp::Ordering> {
                ::core::option::Option::Some(self.cmp(other))
            }
        }

        impl ::core::cmp::Ord for $name {
            fn cmp(&self, other: &Self) -> ::core::cmp::Ordering {
                self.raw().cmp(&other.raw())
            }
        }

        impl ::core::hash::Hash for $name {
            fn hash<H: ::core::hash::Hasher>(&self, state: &mut H) {
                self.raw().hash(state);
            }
        }
    };
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident : $raw:ty {
            $($(#[$variant_meta:meta])* $variant:ident = $value:expr,)*
            ;
            $(#[$other_meta:meta])* $other:ident($other_ty:ty),
        }
        default $default:expr;
    ) => {
        $crate::lossless_enum! {
            $(#[$meta])*
            $vis enum $name : $raw {
                $($(#[$variant_meta])* $variant = $value,)*
                ;
                $(#[$other_meta])* $other($other_ty),
            }
            canonical {
                $($variant = $value,)*
            }
            default $default;
        }
    };
}

/// Defines a `Copy` integer bitflags newtype that retains unknown bits losslessly.
///
/// # Overview
///
/// `lossless_flags!` generates a tuple struct wrapping a primitive integer type (`u8`,
/// `u16`, `u32`, `u64`, `u128`, or `usize`) with:
///
/// - Associated `const` flag values for every declared constant.
/// - `const fn empty() -> Self` — returns zero (no bits set).
/// - `const fn from_raw(raw: $raw) -> Self` — wraps `raw` without clearing unknown bits.
/// - `const fn raw(self) -> $raw` and `const fn bits(self) -> $raw` — return the underlying integer.
/// - `const fn is_empty(self) -> bool` — returns `true` when no bits are set.
/// - `const fn contains(self, other: Self) -> bool` — returns `true` when all bits in `other` are set in `self`.
/// - `const fn intersects(self, other: Self) -> bool` — returns `true` when any bit in `other` is set in `self`.
/// - `const fn insert(&mut self, other: Self)` — sets all bits from `other`.
/// - `const fn remove(&mut self, other: Self)` — clears all bits from `other`.
/// - `From<$raw>` — delegates to `Self::from_raw`.
/// - Bitwise operators: `|`, `|=`, `&`, `&=`, `^`, `^=`, and `!`.
/// - `#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]`.
///
/// Unlike strict bitset types that mask out unknown bits or assume every named constant
/// is a disjoint single-bit flag, `lossless_flags!` preserves arbitrary bit patterns,
/// overlapping architecture masks, and multi-bit bitfield values verbatim.
///
/// # Example
///
/// ```
/// use stratum_utils::lossless_flags;
///
/// lossless_flags! {
///     /// Memory protection flags.
///     pub struct ProtFlags: u32 {
///         /// Readable.
///         const READ = 1 << 0;
///         /// Writable.
///         const WRITE = 1 << 1;
///         /// Executable.
///         const EXEC = 1 << 2;
///     }
/// }
///
/// let mut flags = ProtFlags::READ | ProtFlags::WRITE;
/// assert!(flags.contains(ProtFlags::READ));
/// assert!(!flags.contains(ProtFlags::EXEC));
/// assert!(flags.intersects(ProtFlags::WRITE | ProtFlags::EXEC));
///
/// flags.insert(ProtFlags::EXEC);
/// flags.remove(ProtFlags::WRITE);
/// assert_eq!(flags, ProtFlags::READ | ProtFlags::EXEC);
///
/// // Unknown upper bits are preserved losslessly.
/// let raw_unknown = ProtFlags::from_raw(0x8000_0001);
/// assert_eq!(raw_unknown.raw(), 0x8000_0001);
/// assert!(raw_unknown.contains(ProtFlags::READ));
/// ```
#[macro_export]
macro_rules! lossless_flags {
    (
        $(#[$meta:meta])*
        $vis:vis struct $name:ident : $raw:ty {
            $($(#[$flag_meta:meta])* const $flag:ident = $value:expr;)*
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
        $vis struct $name($raw);

        impl $name {
            $(
                $(#[$flag_meta])*
                $vis const $flag: Self = Self($value);
            )*

            /// Returns an empty flag set with no bits set.
            #[must_use]
            $vis const fn empty() -> Self {
                Self(0)
            }

            /// Wraps a raw integer value while retaining all bits, including unknown ones.
            #[must_use]
            $vis const fn from_raw(raw: $raw) -> Self {
                Self(raw)
            }

            /// Returns the underlying raw integer value.
            #[must_use]
            $vis const fn raw(self) -> $raw {
                self.0
            }

            /// Returns the underlying raw integer bits (alias for [`Self::raw`]).
            #[must_use]
            $vis const fn bits(self) -> $raw {
                self.0
            }

            /// Returns `true` if no bits are set.
            #[must_use]
            $vis const fn is_empty(self) -> bool {
                self.0 == 0
            }

            /// Returns `true` if every bit set in `other` is also set in `self`.
            #[must_use]
            $vis const fn contains(self, other: Self) -> bool {
                (self.0 & other.0) == other.0
            }

            /// Returns `true` if at least one bit set in `other` is also set in `self`.
            #[must_use]
            $vis const fn intersects(self, other: Self) -> bool {
                (self.0 & other.0) != 0
            }

            /// Sets all bits from `other` in `self`.
            $vis const fn insert(&mut self, other: Self) {
                self.0 |= other.0;
            }

            /// Clears all bits from `other` in `self`.
            $vis const fn remove(&mut self, other: Self) {
                self.0 &= !other.0;
            }
        }

        impl ::core::convert::From<$raw> for $name {
            fn from(raw: $raw) -> Self {
                Self::from_raw(raw)
            }
        }

        impl ::core::ops::BitOr for $name {
            type Output = Self;

            fn bitor(self, rhs: Self) -> Self::Output {
                Self(self.0 | rhs.0)
            }
        }

        impl ::core::ops::BitOrAssign for $name {
            fn bitor_assign(&mut self, rhs: Self) {
                self.0 |= rhs.0;
            }
        }

        impl ::core::ops::BitAnd for $name {
            type Output = Self;

            fn bitand(self, rhs: Self) -> Self::Output {
                Self(self.0 & rhs.0)
            }
        }

        impl ::core::ops::BitAndAssign for $name {
            fn bitand_assign(&mut self, rhs: Self) {
                self.0 &= rhs.0;
            }
        }

        impl ::core::ops::BitXor for $name {
            type Output = Self;

            fn bitxor(self, rhs: Self) -> Self::Output {
                Self(self.0 ^ rhs.0)
            }
        }

        impl ::core::ops::BitXorAssign for $name {
            fn bitxor_assign(&mut self, rhs: Self) {
                self.0 ^= rhs.0;
            }
        }

        impl ::core::ops::Not for $name {
            type Output = Self;

            fn not(self) -> Self::Output {
                Self(!self.0)
            }
        }
    };
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use crate::Hasher;
    use alloc::format;
    use core::cmp::Ordering;
    use core::hash::{Hash, Hasher as _};

    fn hash_of<T: Hash>(value: T) -> u64 {
        let mut hasher = Hasher::default();
        value.hash(&mut hasher);
        hasher.finish()
    }

    lossless_enum! {
        /// Simple enum without aliases.
        enum SimpleEnum: u8 {
            /// Zero variant.
            Zero = 0,
            /// One variant.
            One = 1,
            /// Two variant.
            Two = 2,
            ;
            /// Unknown byte.
            Other(u8),
        }
        default 1;
    }

    lossless_enum! {
        /// Signed enum with aliases and explicit canonical table.
        pub(crate) enum SignedAliasedEnum: i64 {
            Negative = -1,
            Zero = 0,
            Alpha = 10,
            AlphaAlias = 10,
            ;
            Other(i64),
        }
        canonical {
            Negative = -1,
            Zero = 0,
            Alpha = 10,
        }
        default -1;
    }

    lossless_flags! {
        /// Test 8-bit flags.
        struct ByteFlags: u8 {
            /// Low bit.
            const LOW = 0x01;
            /// Mid bit.
            const MID = 0x04;
            /// Multi-bit mask.
            const MASK = 0x05;
        }
    }

    lossless_flags! {
        /// Test 64-bit flags with overlapping constants.
        pub(crate) struct WideFlags: u64 {
            const BIT_A = 1 << 0;
            const BIT_B = 1 << 63;
            const ALIAS_A = 1 << 0;
        }
    }

    #[test]
    fn lossless_enum_simple_round_trips_and_orders() {
        assert_eq!(SimpleEnum::default(), SimpleEnum::One);
        assert_eq!(SimpleEnum::from_raw(0), SimpleEnum::Zero);
        assert_eq!(SimpleEnum::from_raw(1), SimpleEnum::One);
        assert_eq!(SimpleEnum::from_raw(2), SimpleEnum::Two);
        assert_eq!(SimpleEnum::from_raw(250), SimpleEnum::Other(250));
        assert_eq!(SimpleEnum::from(2), SimpleEnum::Two);
        assert_eq!(SimpleEnum::Other(250).raw(), 250);

        // Catch-all variant holding a known value compares and hashes equal to the canonical variant.
        assert_eq!(SimpleEnum::Other(1), SimpleEnum::One);
        assert_eq!(hash_of(SimpleEnum::Other(1)), hash_of(SimpleEnum::One));
        assert_eq!(SimpleEnum::Zero.cmp(&SimpleEnum::One), Ordering::Less);
        assert_eq!(
            SimpleEnum::Two.partial_cmp(&SimpleEnum::Other(2)),
            Some(Ordering::Equal)
        );
        assert_eq!(format!("{:?}", SimpleEnum::Two), "Two");
    }

    #[test]
    fn lossless_enum_aliased_signed_preserves_canonical_and_negative_values() {
        assert_eq!(SignedAliasedEnum::default(), SignedAliasedEnum::Negative);
        assert_eq!(SignedAliasedEnum::default().raw(), -1);
        assert_eq!(SignedAliasedEnum::from_raw(10), SignedAliasedEnum::Alpha);
        assert_eq!(SignedAliasedEnum::Alpha, SignedAliasedEnum::AlphaAlias);
        assert_eq!(
            hash_of(SignedAliasedEnum::Alpha),
            hash_of(SignedAliasedEnum::AlphaAlias)
        );
        assert_eq!(
            SignedAliasedEnum::Negative.cmp(&SignedAliasedEnum::Zero),
            Ordering::Less
        );
        assert_eq!(
            SignedAliasedEnum::from(i64::MIN),
            SignedAliasedEnum::Other(i64::MIN)
        );
        assert_eq!(SignedAliasedEnum::Other(i64::MIN).raw(), i64::MIN);
    }

    #[test]
    fn lossless_flags_const_queries_and_bitwise_ops() {
        const COMBINED: ByteFlags =
            ByteFlags::from_raw(ByteFlags::LOW.raw() | ByteFlags::MID.raw());
        assert_eq!(COMBINED, ByteFlags::MASK);
        assert!(ByteFlags::empty().is_empty());
        assert_eq!(ByteFlags::default(), ByteFlags::empty());
        assert!(ByteFlags::empty().contains(ByteFlags::empty()));
        assert!(!ByteFlags::empty().intersects(ByteFlags::empty()));
        assert!(!ByteFlags::empty().intersects(ByteFlags::LOW));

        let mut flags = ByteFlags::LOW | ByteFlags::MID;
        assert!(!flags.is_empty());
        assert_eq!(flags.raw(), 0x05);
        assert_eq!(flags.bits(), 0x05);
        assert!(flags.contains(ByteFlags::LOW));
        assert!(flags.contains(ByteFlags::MASK));
        assert!(flags.intersects(ByteFlags::MID));
        assert!(!ByteFlags::LOW.intersects(ByteFlags::MID));

        flags.remove(ByteFlags::LOW);
        assert_eq!(flags, ByteFlags::MID);
        flags.insert(ByteFlags::LOW);
        assert_eq!(flags, ByteFlags::MASK);

        flags &= ByteFlags::LOW;
        assert_eq!(flags, ByteFlags::LOW);
        flags |= ByteFlags::MID;
        assert_eq!(flags, ByteFlags::MASK);
        assert_eq!(flags & ByteFlags::MID, ByteFlags::MID);
        assert_eq!(flags ^ ByteFlags::LOW, ByteFlags::MID);

        flags ^= ByteFlags::MID;
        assert_eq!(flags, ByteFlags::LOW);
        assert_eq!((!ByteFlags::LOW).raw(), !0x01_u8);
    }

    #[test]
    fn lossless_flags_preserves_unknown_bits_and_ordering() {
        assert!(WideFlags::empty().is_empty());
        let mut unknown = WideFlags::from(0x00FF_0000_0000_0001_u64);
        assert_eq!(unknown.raw(), 0x00FF_0000_0000_0001);
        assert_eq!(unknown.bits(), 0x00FF_0000_0000_0001);
        assert!(unknown.contains(WideFlags::BIT_A));
        assert!(unknown.contains(WideFlags::ALIAS_A));
        assert!(unknown.intersects(WideFlags::BIT_A));
        assert!(!unknown.contains(WideFlags::BIT_B));
        unknown.insert(WideFlags::BIT_B);
        assert!(unknown.contains(WideFlags::BIT_B));
        unknown.remove(WideFlags::BIT_B);
        assert!(!unknown.contains(WideFlags::BIT_B));
        assert_eq!(WideFlags::BIT_A, WideFlags::ALIAS_A);
        assert_eq!(hash_of(WideFlags::BIT_A), hash_of(WideFlags::ALIAS_A));
        assert!(WideFlags::BIT_A < WideFlags::BIT_B);
        assert_eq!(format!("{:?}", WideFlags::BIT_A), "WideFlags(1)");
    }
}
