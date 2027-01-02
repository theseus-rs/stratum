//! Machine-level scalar types, virtual registers, addressing modes, LIR instructions, and terminators.

use crate::alloc_prelude::*;
use crate::frame::FrameSlotId;
use crate::model::{LirBlockId, LirFuncId, LirGlobalId};
use crate::target::{AbiLocation, PhysReg, RegClass, RegRole};
use core::fmt;
use stratum_arena::Id;
use stratum_diagnostics::Span;
use stratum_mir::{AtomicOrdering, AtomicRmwOp};

/// Identifies a [`VRegData`] within a [`LirFunction`](crate::LirFunction).
pub type VReg = Id<VRegData>;

/// Machine-legal integer widths supported directly by LIR.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IntWidth {
    /// 8-bit integer (`i8`).
    I8,
    /// 16-bit integer (`i16`).
    I16,
    /// 32-bit integer (`i32`).
    I32,
    /// 64-bit integer (`i64`).
    I64,
}

impl IntWidth {
    /// Returns the bit width (`8`, `16`, `32`, or `64`).
    #[must_use]
    pub const fn bits(self) -> u8 {
        match self {
            Self::I8 => 8,
            Self::I16 => 16,
            Self::I32 => 32,
            Self::I64 => 64,
        }
    }

    /// Returns the storage size in bytes (`1`, `2`, `4`, or `8`).
    #[must_use]
    pub const fn bytes(self) -> u8 {
        self.bits() / 8
    }

    /// Returns the bitmask covering all valid bits of this width.
    #[must_use]
    pub const fn mask(self) -> u64 {
        match self {
            Self::I8 => 0xff,
            Self::I16 => 0xffff,
            Self::I32 => 0xffff_ffff,
            Self::I64 => u64::MAX,
        }
    }

    /// Truncates `value` to this width.
    #[must_use]
    pub const fn trunc(self, value: u64) -> u64 {
        value & self.mask()
    }

    /// Sign-extends the low bits of `value` to `i64`.
    #[must_use]
    #[expect(
        clippy::cast_possible_wrap,
        clippy::cast_possible_truncation,
        reason = "sign-extension intentionally truncates low bits and reinterprets two's-complement bit patterns"
    )]
    pub const fn sext(self, value: u64) -> i64 {
        match self {
            Self::I8 => (value as u8 as i8) as i64,
            Self::I16 => (value as u16 as i16) as i64,
            Self::I32 => (value as u32 as i32) as i64,
            Self::I64 => value as i64,
        }
    }

    /// Canonical textual spelling (`"i8"`, `"i16"`, `"i32"`, `"i64"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::I8 => "i8",
            Self::I16 => "i16",
            Self::I32 => "i32",
            Self::I64 => "i64",
        }
    }

    /// Parses an integer width from its canonical spelling.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "i8" => Some(Self::I8),
            "i16" => Some(Self::I16),
            "i32" => Some(Self::I32),
            "i64" => Some(Self::I64),
            _ => None,
        }
    }

    /// Converts to the matching [`LirType`].
    #[must_use]
    pub const fn to_lir_type(self) -> LirType {
        match self {
            Self::I8 => LirType::I8,
            Self::I16 => LirType::I16,
            Self::I32 => LirType::I32,
            Self::I64 => LirType::I64,
        }
    }

    /// Converts to the matching [`MemSize`].
    #[must_use]
    pub const fn to_mem_size(self) -> MemSize {
        match self {
            Self::I8 => MemSize::B1,
            Self::I16 => MemSize::B2,
            Self::I32 => MemSize::B4,
            Self::I64 => MemSize::B8,
        }
    }
}

impl fmt::Display for IntWidth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Machine-legal IEEE-754 floating-point kinds in LIR.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LirFloatKind {
    /// IEEE-754 binary32 (`f32`).
    F32,
    /// IEEE-754 binary64 (`f64`).
    F64,
}

impl LirFloatKind {
    /// Canonical textual spelling (`"f32"` or `"f64"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::F32 => "f32",
            Self::F64 => "f64",
        }
    }

    /// Parses a float kind from its canonical spelling.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "f32" => Some(Self::F32),
            "f64" => Some(Self::F64),
            _ => None,
        }
    }

    /// Converts to the matching [`LirType`].
    #[must_use]
    pub const fn to_lir_type(self) -> LirType {
        match self {
            Self::F32 => LirType::F32,
            Self::F64 => LirType::F64,
        }
    }

    /// Converts to the matching [`MemSize`].
    #[must_use]
    pub const fn to_mem_size(self) -> MemSize {
        match self {
            Self::F32 => MemSize::B4,
            Self::F64 => MemSize::B8,
        }
    }
}

impl fmt::Display for LirFloatKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Machine-legal scalar value type carried by a [`VReg`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LirType {
    /// 8-bit integer (also used for normalized `0`/`1` booleans).
    I8,
    /// 16-bit integer.
    I16,
    /// 32-bit integer.
    I32,
    /// 64-bit integer.
    I64,
    /// 32-bit IEEE-754 float.
    F32,
    /// 64-bit IEEE-754 float.
    F64,
    /// Machine pointer (64-bit on supported 64-bit targets).
    Ptr,
}

impl LirType {
    /// Register bank required by values of this type.
    #[must_use]
    pub const fn reg_class(self) -> RegClass {
        match self {
            Self::I8 | Self::I16 | Self::I32 | Self::I64 | Self::Ptr => RegClass::Gpr,
            Self::F32 | Self::F64 => RegClass::Fpr,
        }
    }

    /// Storage size in bytes on 64-bit targets.
    #[must_use]
    pub const fn byte_size(self) -> u32 {
        match self {
            Self::I8 => 1,
            Self::I16 => 2,
            Self::I32 | Self::F32 => 4,
            Self::I64 | Self::F64 | Self::Ptr => 8,
        }
    }

    /// Target-aware storage size in bytes (`Ptr` uses `target.ptr_bytes()`).
    #[must_use]
    pub const fn byte_size_for(self, target: crate::target::LirTarget) -> u32 {
        match self {
            Self::I8 => 1,
            Self::I16 => 2,
            Self::I32 | Self::F32 => 4,
            Self::I64 | Self::F64 => 8,
            Self::Ptr => target.ptr_bytes() as u32,
        }
    }

    /// Memory access width for loads and stores of this type on 64-bit targets.
    #[must_use]
    pub const fn mem_size(self) -> MemSize {
        match self {
            Self::I8 => MemSize::B1,
            Self::I16 => MemSize::B2,
            Self::I32 | Self::F32 => MemSize::B4,
            Self::I64 | Self::F64 | Self::Ptr => MemSize::B8,
        }
    }

    /// Target-aware memory access width (`Ptr` uses `target.ptr_mem_size()`).
    #[must_use]
    pub const fn mem_size_for(self, target: crate::target::LirTarget) -> MemSize {
        match self {
            Self::I8 => MemSize::B1,
            Self::I16 => MemSize::B2,
            Self::I32 | Self::F32 => MemSize::B4,
            Self::I64 | Self::F64 => MemSize::B8,
            Self::Ptr => target.ptr_mem_size(),
        }
    }

    /// Returns the integer width if this type is an integer or pointer (`Ptr` -> `I64`).
    #[must_use]
    pub const fn as_int_width(self) -> Option<IntWidth> {
        match self {
            Self::I8 => Some(IntWidth::I8),
            Self::I16 => Some(IntWidth::I16),
            Self::I32 => Some(IntWidth::I32),
            Self::I64 | Self::Ptr => Some(IntWidth::I64),
            Self::F32 | Self::F64 => None,
        }
    }

    /// Target-aware integer width (`Ptr` uses `target.ptr_int_width()`).
    #[must_use]
    pub const fn as_int_width_for(self, target: crate::target::LirTarget) -> Option<IntWidth> {
        match self {
            Self::I8 => Some(IntWidth::I8),
            Self::I16 => Some(IntWidth::I16),
            Self::I32 => Some(IntWidth::I32),
            Self::I64 => Some(IntWidth::I64),
            Self::Ptr => Some(target.ptr_int_width()),
            Self::F32 | Self::F64 => None,
        }
    }

    /// Returns the float kind if this type is `F32` or `F64`.
    #[must_use]
    pub const fn as_float_kind(self) -> Option<LirFloatKind> {
        match self {
            Self::F32 => Some(LirFloatKind::F32),
            Self::F64 => Some(LirFloatKind::F64),
            _ => None,
        }
    }

    /// Canonical textual spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::I8 => "i8",
            Self::I16 => "i16",
            Self::I32 => "i32",
            Self::I64 => "i64",
            Self::F32 => "f32",
            Self::F64 => "f64",
            Self::Ptr => "ptr",
        }
    }

    /// Parses a [`LirType`] from its canonical spelling.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "i8" => Some(Self::I8),
            "i16" => Some(Self::I16),
            "i32" => Some(Self::I32),
            "i64" => Some(Self::I64),
            "f32" => Some(Self::F32),
            "f64" => Some(Self::F64),
            "ptr" => Some(Self::Ptr),
            _ => None,
        }
    }
}

impl fmt::Display for LirType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Concrete byte width for scalar memory loads, stores, and atomics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MemSize {
    /// 1 byte.
    B1,
    /// 2 bytes.
    B2,
    /// 4 bytes.
    B4,
    /// 8 bytes.
    B8,
}

impl MemSize {
    /// Returns the access width in bytes (`1`, `2`, `4`, or `8`).
    #[must_use]
    pub const fn bytes(self) -> u8 {
        match self {
            Self::B1 => 1,
            Self::B2 => 2,
            Self::B4 => 4,
            Self::B8 => 8,
        }
    }

    /// Canonical textual suffix (`"1"`, `"2"`, `"4"`, or `"8"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::B1 => "1",
            Self::B2 => "2",
            Self::B4 => "4",
            Self::B8 => "8",
        }
    }

    /// Parses a [`MemSize`] from its byte-count string.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "1" => Some(Self::B1),
            "2" => Some(Self::B2),
            "4" => Some(Self::B4),
            "8" => Some(Self::B8),
            _ => None,
        }
    }
}

/// Physical location assigned to a [`VReg`] by register allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Allocation {
    /// Assigned to an architectural register.
    Reg(PhysReg),
    /// Spilled to a dedicated stack frame slot.
    Stack(FrameSlotId),
}

/// Metadata stored for each virtual register in a [`LirFunction`](crate::LirFunction).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VRegData {
    /// Scalar machine type.
    pub ty: LirType,
    /// Required register bank (`Gpr` or `Fpr`).
    pub class: RegClass,
    /// ABI or fixed-register role constraint.
    pub role: RegRole,
    /// Physical assignment populated by register allocation (`None` in `Virtual` stage).
    pub assigned: Option<Allocation>,
}

/// Committed memory addressing mode for `Load` and `Store`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddrMode {
    /// `[base + offset]` using a pointer register plus signed 32-bit byte offset.
    BaseOffset {
        /// Base pointer virtual register.
        base: VReg,
        /// Signed byte displacement.
        offset: i32,
    },
    /// `[slot + offset]` addressing directly into a committed stack frame slot.
    FrameOffset {
        /// Frame slot id.
        slot: FrameSlotId,
        /// Signed byte offset within or relative to `slot`.
        offset: i32,
    },
    /// `[global + offset]` addressing directly into a module global symbol.
    GlobalOffset {
        /// Global variable id.
        global: LirGlobalId,
        /// Signed byte offset within `global`.
        offset: i32,
    },
}

/// One argument passed to a [`LirInstKind::Call`] or [`LirTerm::TailCall`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CallArg {
    /// Virtual register holding the argument value.
    pub vreg: VReg,
    /// Committed ABI location for this argument.
    pub loc: AbiLocation,
}

/// One return value produced by a [`LirInstKind::Call`] or returned by [`LirTerm::Return`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CallRet {
    /// Virtual register receiving (or providing) the return value.
    pub vreg: VReg,
    /// Committed ABI location for this return value.
    pub loc: AbiLocation,
}

/// Direct or indirect call target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LirCallee {
    /// Direct call to a function in this module.
    Direct(LirFuncId),
    /// Indirect call through a pointer register.
    Indirect(VReg),
}

/// Binary integer operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IntBinOp {
    /// Wrapping addition.
    Add,
    /// Wrapping subtraction.
    Sub,
    /// Wrapping multiplication.
    Mul,
    /// Signed division (truncating toward zero).
    SDiv,
    /// Unsigned division.
    UDiv,
    /// Signed remainder.
    SRem,
    /// Unsigned remainder.
    URem,
    /// Bitwise AND.
    And,
    /// Bitwise OR.
    Or,
    /// Bitwise XOR.
    Xor,
    /// Shift left (shift count masked by width).
    Shl,
    /// Logical shift right (shift count masked by width).
    LShr,
    /// Arithmetic shift right (shift count masked by width).
    AShr,
}

impl IntBinOp {
    /// Canonical textual mnemonic.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Sub => "sub",
            Self::Mul => "mul",
            Self::SDiv => "sdiv",
            Self::UDiv => "udiv",
            Self::SRem => "srem",
            Self::URem => "urem",
            Self::And => "and",
            Self::Or => "or",
            Self::Xor => "xor",
            Self::Shl => "shl",
            Self::LShr => "lshr",
            Self::AShr => "ashr",
        }
    }

    /// Parses an integer binary operator from its mnemonic.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "add" => Some(Self::Add),
            "sub" => Some(Self::Sub),
            "mul" => Some(Self::Mul),
            "sdiv" => Some(Self::SDiv),
            "udiv" => Some(Self::UDiv),
            "srem" => Some(Self::SRem),
            "urem" => Some(Self::URem),
            "and" => Some(Self::And),
            "or" => Some(Self::Or),
            "xor" => Some(Self::Xor),
            "shl" => Some(Self::Shl),
            "lshr" => Some(Self::LShr),
            "ashr" => Some(Self::AShr),
            _ => None,
        }
    }
}

/// Unary integer operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IntUnOp {
    /// Two's-complement negation.
    Neg,
    /// Bitwise complement.
    Not,
    /// Count leading zeroes.
    Clz,
    /// Count trailing zeroes.
    Ctz,
    /// Population count (number of set bits).
    Popcnt,
    /// Byte swap.
    Bswap,
    /// Bit reversal.
    BitReverse,
}

impl IntUnOp {
    /// Canonical textual mnemonic.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Neg => "neg",
            Self::Not => "not",
            Self::Clz => "clz",
            Self::Ctz => "ctz",
            Self::Popcnt => "popcnt",
            Self::Bswap => "bswap",
            Self::BitReverse => "bitreverse",
        }
    }

    /// Parses a unary integer operator from its mnemonic.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "neg" => Some(Self::Neg),
            "not" => Some(Self::Not),
            "clz" => Some(Self::Clz),
            "ctz" => Some(Self::Ctz),
            "popcnt" => Some(Self::Popcnt),
            "bswap" => Some(Self::Bswap),
            "bitreverse" => Some(Self::BitReverse),
            _ => None,
        }
    }
}

/// Binary floating-point operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FloatBinOp {
    /// IEEE-754 addition.
    FAdd,
    /// IEEE-754 subtraction.
    FSub,
    /// IEEE-754 multiplication.
    FMul,
    /// IEEE-754 division.
    FDiv,
    /// IEEE-754 minimum.
    FMin,
    /// IEEE-754 maximum.
    FMax,
}

impl FloatBinOp {
    /// Canonical textual mnemonic.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FAdd => "fadd",
            Self::FSub => "fsub",
            Self::FMul => "fmul",
            Self::FDiv => "fdiv",
            Self::FMin => "fmin",
            Self::FMax => "fmax",
        }
    }

    /// Parses a binary float operator from its mnemonic.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "fadd" => Some(Self::FAdd),
            "fsub" => Some(Self::FSub),
            "fmul" => Some(Self::FMul),
            "fdiv" => Some(Self::FDiv),
            "fmin" => Some(Self::FMin),
            "fmax" => Some(Self::FMax),
            _ => None,
        }
    }
}

/// Unary floating-point operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FloatUnOp {
    /// Negation (flips sign bit).
    FNeg,
    /// Absolute value (clears sign bit).
    FAbs,
    /// Square root.
    FSqrt,
}

impl FloatUnOp {
    /// Canonical textual mnemonic.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FNeg => "fneg",
            Self::FAbs => "fabs",
            Self::FSqrt => "fsqrt",
        }
    }

    /// Parses a unary float operator from its mnemonic.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "fneg" => Some(Self::FNeg),
            "fabs" => Some(Self::FAbs),
            "fsqrt" => Some(Self::FSqrt),
            _ => None,
        }
    }
}

/// Integer / pointer comparison predicates producing `i8` (`0` or `1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IntPred {
    /// Equal.
    Eq,
    /// Not equal.
    Ne,
    /// Signed less than.
    SLt,
    /// Signed less than or equal.
    SLe,
    /// Signed greater than.
    SGt,
    /// Signed greater than or equal.
    SGe,
    /// Unsigned less than.
    ULt,
    /// Unsigned less than or equal.
    ULe,
    /// Unsigned greater than.
    UGt,
    /// Unsigned greater than or equal.
    UGe,
}

impl IntPred {
    /// Canonical textual mnemonic.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Eq => "eq",
            Self::Ne => "ne",
            Self::SLt => "slt",
            Self::SLe => "sle",
            Self::SGt => "sgt",
            Self::SGe => "sge",
            Self::ULt => "ult",
            Self::ULe => "ule",
            Self::UGt => "ugt",
            Self::UGe => "uge",
        }
    }

    /// Parses an integer comparison predicate from its mnemonic.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "eq" => Some(Self::Eq),
            "ne" => Some(Self::Ne),
            "slt" => Some(Self::SLt),
            "sle" => Some(Self::SLe),
            "sgt" => Some(Self::SGt),
            "sge" => Some(Self::SGe),
            "ult" => Some(Self::ULt),
            "ule" => Some(Self::ULe),
            "ugt" => Some(Self::UGt),
            "uge" => Some(Self::UGe),
            _ => None,
        }
    }
}

/// Floating-point comparison predicates producing `i8` (`0` or `1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FloatPred {
    /// Ordered equal.
    OEq,
    /// Ordered not equal.
    ONe,
    /// Ordered less than.
    OLt,
    /// Ordered less than or equal.
    OLe,
    /// Ordered greater than.
    OGt,
    /// Ordered greater than or equal.
    OGe,
    /// Unordered or equal.
    UEq,
    /// Unordered or not equal.
    UNe,
    /// Unordered or less than.
    ULt,
    /// Unordered or less than or equal.
    ULe,
    /// Unordered or greater than.
    UGt,
    /// Unordered or greater than or equal.
    UGe,
    /// Ordered (neither operand is NaN).
    Ord,
    /// Unordered (either operand is NaN).
    Uno,
}

impl FloatPred {
    /// Canonical textual mnemonic.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::OEq => "foeq",
            Self::ONe => "fone",
            Self::OLt => "folt",
            Self::OLe => "fole",
            Self::OGt => "fogt",
            Self::OGe => "foge",
            Self::UEq => "fueq",
            Self::UNe => "fune",
            Self::ULt => "fult",
            Self::ULe => "fule",
            Self::UGt => "fugt",
            Self::UGe => "fuge",
            Self::Ord => "ford",
            Self::Uno => "funo",
        }
    }

    /// Parses a floating-point comparison predicate from its mnemonic.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "foeq" => Some(Self::OEq),
            "fone" => Some(Self::ONe),
            "folt" => Some(Self::OLt),
            "fole" => Some(Self::OLe),
            "fogt" => Some(Self::OGt),
            "foge" => Some(Self::OGe),
            "fueq" => Some(Self::UEq),
            "fune" => Some(Self::UNe),
            "fult" => Some(Self::ULt),
            "fule" => Some(Self::ULe),
            "fugt" => Some(Self::UGt),
            "fuge" => Some(Self::UGe),
            "ford" => Some(Self::Ord),
            "funo" => Some(Self::Uno),
            _ => None,
        }
    }
}

/// Symbolic reference inside a static global data relocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LirSymbolRef {
    /// References a global variable in this module.
    Global(LirGlobalId),
    /// References a function in this module.
    Func(LirFuncId),
}

/// Committed byte-level initializer item inside a [`LirGlobal`](crate::LirGlobal).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum LirDataItem {
    /// Literal initialized bytes.
    Bytes(Vec<u8>),
    /// Run of `u64` zero bytes.
    Zero(u64),
    /// Pointer-width (or explicit width) relocation referencing `target + addend`.
    Reloc {
        /// Target global or function symbol.
        target: LirSymbolRef,
        /// Signed byte addend.
        addend: i64,
        /// Patched relocation width in bytes (`4` or `8`).
        width: u8,
    },
}

impl LirDataItem {
    /// Returns the number of bytes occupied by this data item.
    #[must_use]
    pub fn byte_len(&self) -> u64 {
        match self {
            Self::Bytes(b) => u64::try_from(b.len()).unwrap_or(u64::MAX),
            Self::Zero(n) => *n,
            Self::Reloc { width, .. } => u64::from(*width),
        }
    }
}

/// One low-level instruction inside a [`LirBlock`](crate::LirBlock).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LirInstKind {
    /// Materialize an integer or pointer constant into `dst`.
    ConstInt {
        /// Destination register (`I8`/`I16`/`I32`/`I64`/`Ptr`).
        dst: VReg,
        /// Constant bit pattern (masked to `dst`'s width).
        value: u64,
    },
    /// Materialize an IEEE-754 `f32` constant bit pattern into `dst`.
    ConstFloat32 {
        /// Destination `F32` register.
        dst: VReg,
        /// Raw IEEE-754 bits.
        bits: u32,
    },
    /// Materialize an IEEE-754 `f64` constant bit pattern into `dst`.
    ConstFloat64 {
        /// Destination `F64` register.
        dst: VReg,
        /// Raw IEEE-754 bits.
        bits: u64,
    },
    /// Compute the runtime address (`Ptr`) of a committed stack frame slot.
    FrameAddr {
        /// Destination `Ptr` register.
        dst: VReg,
        /// Target frame slot.
        slot: FrameSlotId,
    },
    /// Compute the runtime address (`Ptr`) of a module global variable.
    GlobalAddr {
        /// Destination `Ptr` register.
        dst: VReg,
        /// Target global.
        global: LirGlobalId,
    },
    /// Compute the runtime address (`Ptr`) of a module function.
    FuncAddr {
        /// Destination `Ptr` register.
        dst: VReg,
        /// Target function.
        func: LirFuncId,
    },
    /// Copy `src` into `dst` (matching register class and type).
    Move {
        /// Destination register.
        dst: VReg,
        /// Source register.
        src: VReg,
    },
    /// Simultaneous parallel assignment `dst_i <- src_i` (present in `Virtual` LIR for edge
    /// parameter destruction; lowered to cycle-free sequential `Move`s during register allocation).
    ParallelCopy(Vec<(VReg, VReg)>),
    /// Integer binary arithmetic or bitwise operation.
    IntBin {
        /// Operator.
        op: IntBinOp,
        /// Operation width.
        width: IntWidth,
        /// Destination register.
        dst: VReg,
        /// Left operand.
        lhs: VReg,
        /// Right operand.
        rhs: VReg,
    },
    /// Integer unary operation.
    IntUnary {
        /// Operator.
        op: IntUnOp,
        /// Operation width.
        width: IntWidth,
        /// Destination register.
        dst: VReg,
        /// Source operand.
        src: VReg,
    },
    /// Floating-point binary operation.
    FloatBin {
        /// Operator.
        op: FloatBinOp,
        /// Float precision.
        kind: LirFloatKind,
        /// Destination register.
        dst: VReg,
        /// Left operand.
        lhs: VReg,
        /// Right operand.
        rhs: VReg,
    },
    /// Floating-point unary operation.
    FloatUnary {
        /// Operator.
        op: FloatUnOp,
        /// Float precision.
        kind: LirFloatKind,
        /// Destination register.
        dst: VReg,
        /// Source operand.
        src: VReg,
    },
    /// Integer or pointer comparison producing `0`/`1` in `dst` (`I8`).
    IntCmp {
        /// Predicate.
        pred: IntPred,
        /// Operand comparison width.
        width: IntWidth,
        /// Destination `I8` register.
        dst: VReg,
        /// Left operand.
        lhs: VReg,
        /// Right operand.
        rhs: VReg,
    },
    /// Floating-point comparison producing `0`/`1` in `dst` (`I8`).
    FloatCmp {
        /// Predicate.
        pred: FloatPred,
        /// Operand precision.
        kind: LirFloatKind,
        /// Destination `I8` register.
        dst: VReg,
        /// Left operand.
        lhs: VReg,
        /// Right operand.
        rhs: VReg,
    },
    /// Branchless conditional selection (`cond != 0 ? then_val : else_val`).
    Select {
        /// Destination register.
        dst: VReg,
        /// Condition (`I8`).
        cond: VReg,
        /// Value selected when `cond != 0`.
        then_val: VReg,
        /// Value selected when `cond == 0`.
        else_val: VReg,
    },
    /// Integer widening conversion (zero- or sign-extension).
    IntExtend {
        /// `true` for sign-extension, `false` for zero-extension.
        signed: bool,
        /// Source width (narrower than `to`).
        from: IntWidth,
        /// Destination width.
        to: IntWidth,
        /// Destination register.
        dst: VReg,
        /// Source register.
        src: VReg,
    },
    /// Integer narrowing truncation.
    IntTrunc {
        /// Source width (wider than `to`).
        from: IntWidth,
        /// Destination width.
        to: IntWidth,
        /// Destination register.
        dst: VReg,
        /// Source register.
        src: VReg,
    },
    /// Float-to-float precision conversion (`f32 <-> f64`).
    FloatCast {
        /// Source precision.
        from: LirFloatKind,
        /// Destination precision.
        to: LirFloatKind,
        /// Destination register.
        dst: VReg,
        /// Source register.
        src: VReg,
    },
    /// Integer to floating-point conversion.
    IntToFloat {
        /// `true` for signed integer input, `false` for unsigned.
        signed: bool,
        /// Source integer width.
        from: IntWidth,
        /// Destination float kind.
        to: LirFloatKind,
        /// Destination register.
        dst: VReg,
        /// Source register.
        src: VReg,
    },
    /// Floating-point to integer conversion (truncating toward zero).
    FloatToInt {
        /// `true` for signed integer output, `false` for unsigned.
        signed: bool,
        /// Source float kind.
        from: LirFloatKind,
        /// Destination integer width.
        to: IntWidth,
        /// Destination register.
        dst: VReg,
        /// Source register.
        src: VReg,
    },
    /// Equal-width bitwise reinterpretation (`i32 <-> f32`, `i64 <-> f64`, `ptr <-> i64`).
    BitCast {
        /// Destination register.
        dst: VReg,
        /// Source register.
        src: VReg,
    },
    /// Pointer byte-offset addition (`dst = base + offset`).
    PtrAdd {
        /// Destination `Ptr` register.
        dst: VReg,
        /// Base `Ptr` register.
        base: VReg,
        /// Signed 64-bit byte offset register (`I64`).
        offset: VReg,
    },
    /// Pointer immediate byte-offset addition (`dst = base + imm`).
    PtrAddImm {
        /// Destination `Ptr` register.
        dst: VReg,
        /// Base `Ptr` register.
        base: VReg,
        /// Constant signed byte offset.
        offset: i64,
    },
    /// Scalar load from memory into `dst`.
    Load {
        /// Destination register.
        dst: VReg,
        /// Committed addressing mode.
        addr: AddrMode,
        /// Access size in bytes.
        size: MemSize,
        /// Whether the load is `volatile`.
        volatile: bool,
    },
    /// Scalar store from `val` into memory.
    Store {
        /// Committed addressing mode.
        addr: AddrMode,
        /// Value register to store.
        val: VReg,
        /// Access size in bytes.
        size: MemSize,
        /// Whether the store is `volatile`.
        volatile: bool,
    },
    /// Bulk non-overlapping byte copy (`memcpy`).
    MemCopy {
        /// Destination pointer (`Ptr`).
        dst: VReg,
        /// Source pointer (`Ptr`).
        src: VReg,
        /// Byte count (`I64`).
        len: VReg,
        /// Whether volatile.
        volatile: bool,
    },
    /// Bulk possibly-overlapping byte copy (`memmove`).
    MemMove {
        /// Destination pointer (`Ptr`).
        dst: VReg,
        /// Source pointer (`Ptr`).
        src: VReg,
        /// Byte count (`I64`).
        len: VReg,
        /// Whether volatile.
        volatile: bool,
    },
    /// Bulk byte fill (`memset`).
    MemSet {
        /// Destination pointer (`Ptr`).
        dst: VReg,
        /// Fill byte (`I8`).
        byte: VReg,
        /// Byte count (`I64`).
        len: VReg,
        /// Whether volatile.
        volatile: bool,
    },
    /// Dynamic stack allocation returning aligned `Ptr` (`bytes` is `I64`).
    DynAlloca {
        /// Destination `Ptr` register.
        dst: VReg,
        /// Byte count (`I64`).
        bytes: VReg,
        /// Power-of-two byte alignment.
        align: u32,
    },
    /// Capture current stack pointer watermark into `dst` (`Ptr`).
    StackSave {
        /// Destination `Ptr` register.
        dst: VReg,
    },
    /// Restore dynamic stack pointer to `ptr` (`Ptr`).
    StackRestore {
        /// Previously saved watermark (`Ptr`).
        ptr: VReg,
    },
    /// Atomic scalar load.
    AtomicLoad {
        /// Destination register.
        dst: VReg,
        /// Address (`Ptr`).
        ptr: VReg,
        /// Access size.
        size: MemSize,
        /// Memory ordering.
        ordering: AtomicOrdering,
    },
    /// Atomic scalar store.
    AtomicStore {
        /// Address (`Ptr`).
        ptr: VReg,
        /// Value register.
        val: VReg,
        /// Access size.
        size: MemSize,
        /// Memory ordering.
        ordering: AtomicOrdering,
    },
    /// Atomic read-modify-write returning the previous value in `dst`.
    AtomicRmw {
        /// Operation.
        op: AtomicRmwOp,
        /// Destination register receiving old value.
        dst: VReg,
        /// Address (`Ptr`).
        ptr: VReg,
        /// Operand register.
        val: VReg,
        /// Access size.
        size: MemSize,
        /// Memory ordering.
        ordering: AtomicOrdering,
    },
    /// Atomic compare-exchange producing `(old_val, succeeded: i8)`.
    AtomicCmpXchg {
        /// Destination receiving previous memory value.
        old_dst: VReg,
        /// Destination `I8` receiving `1` on exchange, `0` otherwise.
        ok_dst: VReg,
        /// Address (`Ptr`).
        ptr: VReg,
        /// Expected value.
        expected: VReg,
        /// Desired replacement value.
        desired: VReg,
        /// Access size.
        size: MemSize,
        /// Success memory ordering.
        success: AtomicOrdering,
        /// Failure memory ordering.
        failure: AtomicOrdering,
    },
    /// Atomic memory barrier fence.
    Fence {
        /// Memory ordering.
        ordering: AtomicOrdering,
    },
    /// ABI-lowered function call with explicit argument/return locations and clobbers.
    Call {
        /// Direct or indirect target.
        callee: LirCallee,
        /// Arguments with committed ABI locations.
        args: Vec<CallArg>,
        /// Return values with committed ABI locations.
        rets: Vec<CallRet>,
        /// Physical registers clobbered by the call.
        clobbers: Vec<PhysReg>,
    },
    /// Store register `src` into spill slot `slot` (inserted by register allocation).
    Spill {
        /// Destination spill frame slot.
        slot: FrameSlotId,
        /// Source register.
        src: VReg,
    },
    /// Load register `dst` from spill slot `slot` (inserted by register allocation).
    Reload {
        /// Destination register.
        dst: VReg,
        /// Source spill frame slot.
        slot: FrameSlotId,
    },
}

impl LirInstKind {
    /// Visits every [`VReg`] read (used) by this instruction.
    pub fn for_each_use(&self, mut f: impl FnMut(VReg)) {
        match self {
            Self::ConstInt { .. }
            | Self::ConstFloat32 { .. }
            | Self::ConstFloat64 { .. }
            | Self::FrameAddr { .. }
            | Self::GlobalAddr { .. }
            | Self::FuncAddr { .. }
            | Self::StackSave { .. }
            | Self::Fence { .. }
            | Self::Reload { .. } => {}
            Self::Move { src, .. }
            | Self::IntUnary { src, .. }
            | Self::FloatUnary { src, .. }
            | Self::IntExtend { src, .. }
            | Self::IntTrunc { src, .. }
            | Self::FloatCast { src, .. }
            | Self::IntToFloat { src, .. }
            | Self::FloatToInt { src, .. }
            | Self::BitCast { src, .. }
            | Self::Spill { src, .. } => f(*src),
            Self::PtrAddImm { base, .. } => f(*base),
            Self::DynAlloca { bytes, .. } => f(*bytes),
            Self::StackRestore { ptr } | Self::AtomicLoad { ptr, .. } => f(*ptr),
            Self::ParallelCopy(pairs) => {
                for &(_, src) in pairs {
                    f(src);
                }
            }
            Self::IntBin { lhs, rhs, .. }
            | Self::FloatBin { lhs, rhs, .. }
            | Self::IntCmp { lhs, rhs, .. }
            | Self::FloatCmp { lhs, rhs, .. } => {
                f(*lhs);
                f(*rhs);
            }
            Self::PtrAdd { base, offset, .. } => {
                f(*base);
                f(*offset);
            }
            Self::Select {
                cond,
                then_val,
                else_val,
                ..
            } => {
                f(*cond);
                f(*then_val);
                f(*else_val);
            }
            Self::Load { addr, .. } => {
                if let AddrMode::BaseOffset { base, .. } = addr {
                    f(*base);
                }
            }
            Self::Store { addr, val, .. } => {
                if let AddrMode::BaseOffset { base, .. } = addr {
                    f(*base);
                }
                f(*val);
            }
            Self::MemCopy { dst, src, len, .. } | Self::MemMove { dst, src, len, .. } => {
                f(*dst);
                f(*src);
                f(*len);
            }
            Self::MemSet { dst, byte, len, .. } => {
                f(*dst);
                f(*byte);
                f(*len);
            }
            Self::AtomicStore { ptr, val, .. } | Self::AtomicRmw { ptr, val, .. } => {
                f(*ptr);
                f(*val);
            }
            Self::AtomicCmpXchg {
                ptr,
                expected,
                desired,
                ..
            } => {
                f(*ptr);
                f(*expected);
                f(*desired);
            }
            Self::Call { callee, args, .. } => {
                if let LirCallee::Indirect(ptr) = callee {
                    f(*ptr);
                }
                for arg in args {
                    f(arg.vreg);
                }
            }
        }
    }

    /// Visits every [`VReg`] written (defined) by this instruction.
    pub fn for_each_def(&self, mut f: impl FnMut(VReg)) {
        match self {
            Self::Store { .. }
            | Self::MemCopy { .. }
            | Self::MemMove { .. }
            | Self::MemSet { .. }
            | Self::StackRestore { .. }
            | Self::AtomicStore { .. }
            | Self::Fence { .. }
            | Self::Spill { .. } => {}
            Self::ConstInt { dst, .. }
            | Self::ConstFloat32 { dst, .. }
            | Self::ConstFloat64 { dst, .. }
            | Self::FrameAddr { dst, .. }
            | Self::GlobalAddr { dst, .. }
            | Self::FuncAddr { dst, .. }
            | Self::Move { dst, .. }
            | Self::IntBin { dst, .. }
            | Self::IntUnary { dst, .. }
            | Self::FloatBin { dst, .. }
            | Self::FloatUnary { dst, .. }
            | Self::IntCmp { dst, .. }
            | Self::FloatCmp { dst, .. }
            | Self::Select { dst, .. }
            | Self::IntExtend { dst, .. }
            | Self::IntTrunc { dst, .. }
            | Self::FloatCast { dst, .. }
            | Self::IntToFloat { dst, .. }
            | Self::FloatToInt { dst, .. }
            | Self::BitCast { dst, .. }
            | Self::PtrAdd { dst, .. }
            | Self::PtrAddImm { dst, .. }
            | Self::Load { dst, .. }
            | Self::DynAlloca { dst, .. }
            | Self::StackSave { dst }
            | Self::AtomicLoad { dst, .. }
            | Self::AtomicRmw { dst, .. }
            | Self::Reload { dst, .. } => f(*dst),
            Self::ParallelCopy(pairs) => {
                for &(dst, _) in pairs {
                    f(dst);
                }
            }
            Self::AtomicCmpXchg {
                old_dst, ok_dst, ..
            } => {
                f(*old_dst);
                f(*ok_dst);
            }
            Self::Call { rets, .. } => {
                for ret in rets {
                    f(ret.vreg);
                }
            }
        }
    }
}

/// Stored representation of one LIR instruction with its originating source [`Span`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LirInstData {
    /// Operation and operands.
    pub kind: LirInstKind,
    /// Source provenance span.
    pub span: Span,
}

/// Control-flow terminator ending every [`LirBlock`](crate::LirBlock).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LirTerm {
    /// Unconditional branch to `target`.
    Jump(LirBlockId),
    /// Conditional branch testing `cond != 0`.
    CondBranch {
        /// Condition register (`I8`).
        cond: VReg,
        /// Target taken when `cond != 0`.
        then_bb: LirBlockId,
        /// Target taken when `cond == 0`.
        else_bb: LirBlockId,
    },
    /// Multi-way integer switch.
    SwitchTable {
        /// Integer scrutinee register.
        scrutinee: VReg,
        /// Default target when no case matches.
        default_bb: LirBlockId,
        /// Ordered `(value, target)` dispatch arms.
        cases: Vec<(i64, LirBlockId)>,
    },
    /// Return from the current function with explicit ABI return locations.
    Return(Vec<CallRet>),
    /// Tail call replacing the current frame with explicit ABI argument locations.
    TailCall {
        /// Direct or indirect callee.
        callee: LirCallee,
        /// Outgoing ABI arguments.
        args: Vec<CallArg>,
    },
    /// Deterministic trap with numeric code.
    Trap(u32),
    /// Unreachable control-flow marker.
    Unreachable,
}

impl LirTerm {
    /// Visits every [`VReg`] read by this terminator.
    pub fn for_each_use(&self, mut f: impl FnMut(VReg)) {
        match self {
            Self::Jump(_) | Self::Trap(_) | Self::Unreachable => {}
            Self::CondBranch { cond, .. } => f(*cond),
            Self::SwitchTable { scrutinee, .. } => f(*scrutinee),
            Self::Return(rets) => {
                for ret in rets {
                    f(ret.vreg);
                }
            }
            Self::TailCall { callee, args } => {
                if let LirCallee::Indirect(ptr) = callee {
                    f(*ptr);
                }
                for arg in args {
                    f(arg.vreg);
                }
            }
        }
    }

    /// Visits every outgoing successor [`LirBlockId`].
    pub fn for_each_successor(&self, mut f: impl FnMut(LirBlockId)) {
        match self {
            Self::Jump(bb) => f(*bb),
            Self::CondBranch {
                then_bb, else_bb, ..
            } => {
                f(*then_bb);
                f(*else_bb);
            }
            Self::SwitchTable {
                default_bb, cases, ..
            } => {
                f(*default_bb);
                for &(_, bb) in cases {
                    f(bb);
                }
            }
            Self::Return(_) | Self::TailCall { .. } | Self::Trap(_) | Self::Unreachable => {}
        }
    }
}
