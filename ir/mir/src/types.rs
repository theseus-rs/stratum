//! Target-neutral MIR type system.
//!
//! MIR uses opaque pointers (`ptr`), signless arbitrary-width integers (`i1`–`i128`), exact
//! IEEE-754 floating-point kinds (`f32`, `f64`, `f128`), fixed-width SIMD vectors (`vec<N x T>`),
//! symbolic aggregates (`struct`, `union`, `array`), and function signatures.

use crate::alloc_prelude::*;
use core::fmt;
use stratum_arena::{Id, Symbol};

/// Identifies a canonical [`MirType`] within a [`MirModule`](crate::MirModule).
pub type MirTypeId = Id<MirType>;

/// Validated bit width for a signless MIR integer type (`1..=128`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IntBits(u8);

impl IntBits {
    /// 1-bit integer (`i1`, used for booleans and branch conditions).
    pub const I1: Self = Self(1);
    /// 8-bit integer (`i8`).
    pub const I8: Self = Self(8);
    /// 16-bit integer (`i16`).
    pub const I16: Self = Self(16);
    /// 32-bit integer (`i32`).
    pub const I32: Self = Self(32);
    /// 64-bit integer (`i64`).
    pub const I64: Self = Self(64);
    /// 128-bit integer (`i128`).
    pub const I128: Self = Self(128);

    /// Creates a validated bit width in `1..=128`, returning `None` otherwise.
    #[must_use]
    pub const fn new(bits: u8) -> Option<Self> {
        if bits >= 1 && bits <= 128 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Returns the bit width as a `u8` (`1..=128`).
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Returns the storage size in bytes (`ceil(bits / 8)`).
    #[must_use]
    pub const fn byte_size(self) -> u64 {
        (self.0 as u64).div_ceil(8)
    }

    /// Returns a bitmask with the lowest `self.bits()` bits set.
    #[must_use]
    pub const fn mask(self) -> u128 {
        if self.0 == 128 {
            u128::MAX
        } else {
            (1_u128 << self.0) - 1
        }
    }

    /// Returns the bitmask of the sign bit (`1 << (bits - 1)`).
    #[must_use]
    pub const fn sign_bit(self) -> u128 {
        1_u128 << (self.0 - 1)
    }

    /// Truncates `value` to `self.bits()` unsigned bits.
    #[must_use]
    pub const fn trunc(self, value: u128) -> u128 {
        value & self.mask()
    }

    /// Interprets the low `self.bits()` bits of `value` as a two's-complement signed integer.
    #[must_use]
    #[expect(
        clippy::cast_possible_wrap,
        reason = "sign-extension intentionally reinterprets two's-complement u128 bit patterns as i128"
    )]
    pub const fn sext(self, value: u128) -> i128 {
        let masked = self.trunc(value);
        if self.0 == 128 {
            masked as i128
        } else if (masked & self.sign_bit()) != 0 {
            (masked | !self.mask()) as i128
        } else {
            masked as i128
        }
    }
}

impl fmt::Display for IntBits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "i{}", self.0)
    }
}

/// Floating-point format supported by MIR.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FloatKind {
    /// IEEE-754 binary32 (`f32`).
    F32,
    /// IEEE-754 binary64 (`f64`).
    F64,
    /// IEEE-754 binary128 (`f128`).
    F128,
}

impl FloatKind {
    /// Returns the bit width (`32`, `64`, or `128`).
    #[must_use]
    pub const fn bits(self) -> u32 {
        match self {
            Self::F32 => 32,
            Self::F64 => 64,
            Self::F128 => 128,
        }
    }

    /// Returns the storage size in bytes (`4`, `8`, or `16`).
    #[must_use]
    pub const fn byte_size(self) -> u64 {
        match self {
            Self::F32 => 4,
            Self::F64 => 8,
            Self::F128 => 16,
        }
    }

    /// Returns the canonical textual spelling (`"f32"`, `"f64"`, or `"f128"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::F32 => "f32",
            Self::F64 => "f64",
            Self::F128 => "f128",
        }
    }
}

impl fmt::Display for FloatKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A single member of a symbolic [`MirType::Struct`] or [`MirType::Union`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StructField {
    /// Optional source field name for provenance and textual clarity.
    pub name: Option<Symbol>,
    /// Field type.
    pub ty: MirTypeId,
    /// Optional bit-field width in bits (for C bit-fields).
    pub bit_width: Option<u32>,
}

/// A canonical, target-neutral MIR type.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum MirType {
    /// Absence of a value (valid as a function return type only).
    Void,
    /// Opaque pointer (`ptr`). Access types live on `load`/`store`/GEP instructions.
    Ptr,
    /// Signless integer of `1..=128` bits (`i1` serves as boolean).
    Int(IntBits),
    /// Floating-point scalar (`f32`, `f64`, `f128`).
    Float(FloatKind),
    /// Fixed-width SIMD vector (`vec<lanes x elem>`), where `lanes >= 2` and `elem` is a scalar.
    Vector {
        /// Element scalar type (`Int`, `Float`, or `Ptr`).
        elem: MirTypeId,
        /// Number of lanes (`>= 2`).
        lanes: u16,
    },
    /// Fixed-length array (`[elem; len]`).
    Array {
        /// Element type.
        elem: MirTypeId,
        /// Element count.
        len: u64,
    },
    /// Symbolic structure type.
    Struct {
        /// Optional symbolic name.
        name: Option<Symbol>,
        /// Ordered fields.
        fields: Vec<StructField>,
        /// Whether fields are packed without alignment padding.
        packed: bool,
    },
    /// Symbolic union type (all fields share offset 0).
    Union {
        /// Optional symbolic name.
        name: Option<Symbol>,
        /// Union variants.
        fields: Vec<StructField>,
    },
    /// Function signature type.
    Func {
        /// Parameter types in order.
        params: Vec<MirTypeId>,
        /// Return type (`Void` for functions returning no value).
        ret: MirTypeId,
        /// Whether trailing variadic arguments are accepted.
        variadic: bool,
    },
}

impl MirType {
    /// Returns `true` if `self` is a valid first-class scalar (`Ptr`, `Int`, or `Float`).
    #[must_use]
    pub const fn is_scalar(&self) -> bool {
        matches!(self, Self::Ptr | Self::Int(_) | Self::Float(_))
    }

    /// Returns `true` if `self` is a first-class SSA value type (scalar, vector, or aggregate).
    #[must_use]
    pub const fn is_value_type(&self) -> bool {
        !matches!(self, Self::Void | Self::Func { .. })
    }

    /// Returns `true` if `self` is a union or bit-field struct represented as a raw byte image,
    /// where `extract_value` may reinterpret pointer bytes as integers and expose provenance.
    #[must_use]
    pub fn is_raw_record(&self) -> bool {
        match self {
            Self::Union { .. } => true,
            Self::Struct { fields, .. } => fields.iter().any(|f| f.bit_width.is_some()),
            _ => false,
        }
    }

    pub(crate) fn struct_fields(&self) -> &[StructField] {
        match self {
            Self::Struct { fields, .. } => fields,
            _ => &[],
        }
    }

    pub(crate) fn record_fields(&self) -> &[StructField] {
        match self {
            Self::Struct { fields, .. } | Self::Union { fields, .. } => fields,
            _ => &[],
        }
    }

    pub(crate) fn int_bits(&self) -> IntBits {
        match *self {
            Self::Int(bits) => bits,
            _ => IntBits::I64,
        }
    }
}
