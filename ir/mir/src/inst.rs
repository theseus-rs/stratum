//! MIR SSA instructions, intrinsics, memory/atomic modifiers, and block terminators.

use crate::alloc_prelude::*;
use crate::model::{BlockId, FuncId, GlobalId, StackSlotId, ValueId};
use crate::types::MirTypeId;
use crate::value::ConstValue;

/// Binary arithmetic and bitwise operators.
///
/// All integer operations use defined two's-complement wrapping semantics. Both integer and
/// floating-point operators also apply lane-wise to [`MirType::Vector`](crate::MirType::Vector)
/// operands of matching element type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BinOp {
    /// Wrapping integer addition (`add`).
    Add,
    /// Wrapping integer subtraction (`sub`).
    Sub,
    /// Wrapping integer multiplication (`mul`).
    Mul,
    /// Signed integer division (`sdiv`; traps on divisor `0`).
    SDiv,
    /// Unsigned integer division (`udiv`; traps on divisor `0`).
    UDiv,
    /// Signed integer remainder (`srem`; traps on divisor `0`).
    SRem,
    /// Unsigned integer remainder (`urem`; traps on divisor `0`).
    URem,
    /// Bitwise AND (`and`).
    And,
    /// Bitwise OR (`or`).
    Or,
    /// Bitwise XOR (`xor`).
    Xor,
    /// Logical left shift (`shl`; shift count masked modulo bit width).
    Shl,
    /// Logical right shift (`lshr`; shift count masked modulo bit width).
    LShr,
    /// Arithmetic right shift (`ashr`; shift count masked modulo bit width).
    AShr,
    /// IEEE-754 floating-point addition (`fadd`).
    FAdd,
    /// IEEE-754 floating-point subtraction (`fsub`).
    FSub,
    /// IEEE-754 floating-point multiplication (`fmul`).
    FMul,
    /// IEEE-754 floating-point division (`fdiv`).
    FDiv,
    /// IEEE-754 floating-point remainder (`frem`).
    FRem,
}

impl BinOp {
    /// Returns the canonical textual mnemonic.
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
            Self::FAdd => "fadd",
            Self::FSub => "fsub",
            Self::FMul => "fmul",
            Self::FDiv => "fdiv",
            Self::FRem => "frem",
        }
    }

    /// Parses a binary operator from its canonical mnemonic.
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
            "fadd" => Some(Self::FAdd),
            "fsub" => Some(Self::FSub),
            "fmul" => Some(Self::FMul),
            "fdiv" => Some(Self::FDiv),
            "frem" => Some(Self::FRem),
            _ => None,
        }
    }

    /// Returns `true` if this is a floating-point operator.
    #[must_use]
    pub const fn is_float(self) -> bool {
        matches!(
            self,
            Self::FAdd | Self::FSub | Self::FMul | Self::FDiv | Self::FRem
        )
    }

    /// Returns `true` if this operator is commutative.
    #[must_use]
    pub const fn is_commutative(self) -> bool {
        matches!(
            self,
            Self::Add | Self::Mul | Self::And | Self::Or | Self::Xor | Self::FAdd | Self::FMul
        )
    }

    /// Returns `true` if this operator can trap at runtime (integer division/remainder by zero).
    #[must_use]
    pub const fn may_trap(self) -> bool {
        matches!(self, Self::SDiv | Self::UDiv | Self::SRem | Self::URem)
    }
}

/// Unary arithmetic and bitwise operators (scalar or lane-wise vector).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnOp {
    /// Two's-complement wrapping integer negation (`neg`).
    Neg,
    /// Bitwise complement (`not`).
    Not,
    /// IEEE-754 floating-point negation (`fneg`).
    FNeg,
}

impl UnOp {
    /// Returns the canonical textual mnemonic.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Neg => "neg",
            Self::Not => "not",
            Self::FNeg => "fneg",
        }
    }

    /// Parses a unary operator from its canonical mnemonic.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "neg" => Some(Self::Neg),
            "not" => Some(Self::Not),
            "fneg" => Some(Self::FNeg),
            _ => None,
        }
    }

    /// Returns `true` if this is a floating-point operator.
    #[must_use]
    pub const fn is_float(self) -> bool {
        matches!(self, Self::FNeg)
    }
}

/// Comparison predicates producing `i1` (or `vec<N x i1>` for vector operands).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CmpOp {
    /// Integer or pointer equality (`eq`).
    Eq,
    /// Integer or pointer inequality (`ne`).
    Ne,
    /// Signed integer less-than (`slt`).
    SLt,
    /// Signed integer less-than-or-equal (`sle`).
    SLe,
    /// Signed integer greater-than (`sgt`).
    SGt,
    /// Signed integer greater-than-or-equal (`sge`).
    SGe,
    /// Unsigned integer or pointer less-than (`ult`).
    ULt,
    /// Unsigned integer or pointer less-than-or-equal (`ule`).
    ULe,
    /// Unsigned integer or pointer greater-than (`ugt`).
    UGt,
    /// Unsigned integer or pointer greater-than-or-equal (`uge`).
    UGe,
    /// Floating-point ordered equal (`foeq`).
    FOEq,
    /// Floating-point ordered not-equal (`fone`).
    FONe,
    /// Floating-point ordered less-than (`folt`).
    FOLt,
    /// Floating-point ordered less-than-or-equal (`fole`).
    FOLe,
    /// Floating-point ordered greater-than (`fogt`).
    FOGt,
    /// Floating-point ordered greater-than-or-equal (`foge`).
    FOGe,
    /// Floating-point unordered or equal (`fueq`).
    FUEq,
    /// Floating-point unordered or not-equal (`fune`).
    FUNe,
    /// Floating-point unordered or less-than (`fult`).
    FULt,
    /// Floating-point unordered or less-than-or-equal (`fule`).
    FULe,
    /// Floating-point unordered or greater-than (`fugt`).
    FUGt,
    /// Floating-point unordered or greater-than-or-equal (`fuge`).
    FUGe,
    /// Floating-point ordered (neither operand is NaN, `ford`).
    FOrd,
    /// Floating-point unordered (either operand is NaN, `funo`).
    FUno,
}

impl CmpOp {
    /// Returns the canonical textual mnemonic.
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
            Self::FOEq => "foeq",
            Self::FONe => "fone",
            Self::FOLt => "folt",
            Self::FOLe => "fole",
            Self::FOGt => "fogt",
            Self::FOGe => "foge",
            Self::FUEq => "fueq",
            Self::FUNe => "fune",
            Self::FULt => "fult",
            Self::FULe => "fule",
            Self::FUGt => "fugt",
            Self::FUGe => "fuge",
            Self::FOrd => "ford",
            Self::FUno => "funo",
        }
    }

    /// Parses a comparison predicate from its canonical mnemonic.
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
            "foeq" => Some(Self::FOEq),
            "fone" => Some(Self::FONe),
            "folt" => Some(Self::FOLt),
            "fole" => Some(Self::FOLe),
            "fogt" => Some(Self::FOGt),
            "foge" => Some(Self::FOGe),
            "fueq" => Some(Self::FUEq),
            "fune" => Some(Self::FUNe),
            "fult" => Some(Self::FULt),
            "fule" => Some(Self::FULe),
            "fugt" => Some(Self::FUGt),
            "fuge" => Some(Self::FUGe),
            "ford" => Some(Self::FOrd),
            "funo" => Some(Self::FUno),
            _ => None,
        }
    }

    /// Returns `true` if this is a floating-point comparison predicate.
    #[must_use]
    pub const fn is_float(self) -> bool {
        matches!(
            self,
            Self::FOEq
                | Self::FONe
                | Self::FOLt
                | Self::FOLe
                | Self::FOGt
                | Self::FOGe
                | Self::FUEq
                | Self::FUNe
                | Self::FULt
                | Self::FULe
                | Self::FUGt
                | Self::FUGe
                | Self::FOrd
                | Self::FUno
        )
    }

    /// Returns `true` if this predicate accepts opaque pointer operands.
    #[must_use]
    pub const fn supports_ptr(self) -> bool {
        matches!(
            self,
            Self::Eq | Self::Ne | Self::ULt | Self::ULe | Self::UGt | Self::UGe
        )
    }

    /// Returns the logical inverse of this comparison predicate.
    #[must_use]
    pub const fn invert(self) -> Self {
        match self {
            Self::Eq => Self::Ne,
            Self::Ne => Self::Eq,
            Self::SLt => Self::SGe,
            Self::SLe => Self::SGt,
            Self::SGt => Self::SLe,
            Self::SGe => Self::SLt,
            Self::ULt => Self::UGe,
            Self::ULe => Self::UGt,
            Self::UGt => Self::ULe,
            Self::UGe => Self::ULt,
            Self::FOEq => Self::FUNe,
            Self::FONe => Self::FUEq,
            Self::FOLt => Self::FUGe,
            Self::FOLe => Self::FUGt,
            Self::FOGt => Self::FULe,
            Self::FOGe => Self::FULt,
            Self::FUEq => Self::FONe,
            Self::FUNe => Self::FOEq,
            Self::FULt => Self::FOGe,
            Self::FULe => Self::FOGt,
            Self::FUGt => Self::FOLe,
            Self::FUGe => Self::FOLt,
            Self::FOrd => Self::FUno,
            Self::FUno => Self::FOrd,
        }
    }
}

/// Explicit value conversion operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CastOp {
    /// Integer truncation to a narrower width (`trunc`).
    Trunc,
    /// Zero-extension to a wider integer width (`zext`).
    ZExt,
    /// Sign-extension to a wider integer width (`sext`).
    SExt,
    /// Floating-point narrowing conversion (`fptrunc`).
    FpTrunc,
    /// Floating-point widening conversion (`fpext`).
    FpExt,
    /// Signed integer to floating-point (`sitofp`).
    SiToFp,
    /// Unsigned integer to floating-point (`uitofp`).
    UiToFp,
    /// Floating-point to signed integer (`fptosi`).
    FpToSi,
    /// Floating-point to unsigned integer (`fptoui`).
    FpToUi,
    /// Opaque pointer to integer (`ptrtoint`).
    PtrToInt,
    /// Integer to opaque pointer (`inttoptr`).
    IntToPtr,
    /// Bitwise reinterpretation between equal-width scalar/vector types (`bitcast`).
    BitCast,
}

impl CastOp {
    /// Returns the canonical textual mnemonic.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Trunc => "trunc",
            Self::ZExt => "zext",
            Self::SExt => "sext",
            Self::FpTrunc => "fptrunc",
            Self::FpExt => "fpext",
            Self::SiToFp => "sitofp",
            Self::UiToFp => "uitofp",
            Self::FpToSi => "fptosi",
            Self::FpToUi => "fptoui",
            Self::PtrToInt => "ptrtoint",
            Self::IntToPtr => "inttoptr",
            Self::BitCast => "bitcast",
        }
    }

    /// Parses a cast operator from its canonical mnemonic.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "trunc" => Some(Self::Trunc),
            "zext" => Some(Self::ZExt),
            "sext" => Some(Self::SExt),
            "fptrunc" => Some(Self::FpTrunc),
            "fpext" => Some(Self::FpExt),
            "sitofp" => Some(Self::SiToFp),
            "uitofp" => Some(Self::UiToFp),
            "fptosi" => Some(Self::FpToSi),
            "fptoui" => Some(Self::FpToUi),
            "ptrtoint" => Some(Self::PtrToInt),
            "inttoptr" => Some(Self::IntToPtr),
            "bitcast" => Some(Self::BitCast),
            _ => None,
        }
    }
}

/// Memory access flags carried by [`InstKind::Load`] and [`InstKind::Store`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct MemFlags {
    /// Whether the access is `volatile` (cannot be eliminated or reordered).
    pub volatile: bool,
    /// Optional explicit alignment in bytes (must be a power of two when set).
    pub align: Option<u32>,
}

/// C11/Rust memory ordering for atomic memory operations and fences.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AtomicOrdering {
    /// `relaxed` (`memory_order_relaxed`).
    Relaxed,
    /// `acquire` (`memory_order_acquire`).
    Acquire,
    /// `release` (`memory_order_release`).
    Release,
    /// `acq_rel` (`memory_order_acq_rel`).
    AcqRel,
    /// `seq_cst` (`memory_order_seq_cst`).
    SeqCst,
}

impl AtomicOrdering {
    /// Returns the canonical textual spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Relaxed => "relaxed",
            Self::Acquire => "acquire",
            Self::Release => "release",
            Self::AcqRel => "acq_rel",
            Self::SeqCst => "seq_cst",
        }
    }

    /// Parses a memory ordering from its canonical spelling.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "relaxed" => Some(Self::Relaxed),
            "acquire" => Some(Self::Acquire),
            "release" => Some(Self::Release),
            "acq_rel" => Some(Self::AcqRel),
            "seq_cst" => Some(Self::SeqCst),
            _ => None,
        }
    }
}

/// Atomic read-modify-write operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AtomicRmwOp {
    /// Swap (`xchg`).
    Xchg,
    /// Wrapping add (`add`).
    Add,
    /// Wrapping sub (`sub`).
    Sub,
    /// Bitwise AND (`and`).
    And,
    /// Bitwise NAND (`nand`).
    Nand,
    /// Bitwise OR (`or`).
    Or,
    /// Bitwise XOR (`xor`).
    Xor,
    /// Signed maximum (`smax`).
    SMax,
    /// Signed minimum (`smin`).
    SMin,
    /// Unsigned maximum (`umax`).
    UMax,
    /// Unsigned minimum (`umin`).
    UMin,
}

impl AtomicRmwOp {
    /// Returns the canonical textual mnemonic.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Xchg => "xchg",
            Self::Add => "add",
            Self::Sub => "sub",
            Self::And => "and",
            Self::Nand => "nand",
            Self::Or => "or",
            Self::Xor => "xor",
            Self::SMax => "smax",
            Self::SMin => "smin",
            Self::UMax => "umax",
            Self::UMin => "umin",
        }
    }

    /// Parses an atomic RMW operator from its canonical mnemonic.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "xchg" => Some(Self::Xchg),
            "add" => Some(Self::Add),
            "sub" => Some(Self::Sub),
            "and" => Some(Self::And),
            "nand" => Some(Self::Nand),
            "or" => Some(Self::Or),
            "xor" => Some(Self::Xor),
            "smax" => Some(Self::SMax),
            "smin" => Some(Self::SMin),
            "umax" => Some(Self::UMax),
            "umin" => Some(Self::UMin),
            _ => None,
        }
    }
}

/// Built-in MIR intrinsics invoked via [`InstKind::CallIntrinsic`].
///
/// Bulk memory operations (`memcpy`, `memmove`, `memset`) are modeled as intrinsics so they lower
/// cleanly to runtime calls or inline loops without complicating the core memory instruction set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Intrinsic {
    /// Copy non-overlapping memory `(dst: ptr, src: ptr, len: int) -> void`.
    MemCopy {
        /// Whether accesses are volatile.
        volatile: bool,
    },
    /// Copy possibly overlapping memory `(dst: ptr, src: ptr, len: int) -> void`.
    MemMove {
        /// Whether accesses are volatile.
        volatile: bool,
    },
    /// Fill memory `(dst: ptr, byte: i8, len: int) -> void`.
    MemSet {
        /// Whether accesses are volatile.
        volatile: bool,
    },
    /// Initialize a variadic argument list `(va_list_ptr: ptr) -> void`.
    VaStart,
    /// Read the next variadic argument of type `ty` `(va_list_ptr: ptr) -> ty`.
    VaArg {
        /// Type of the argument to read.
        ty: MirTypeId,
    },
    /// Finalize a variadic argument list `(va_list_ptr: ptr) -> void`.
    VaEnd,
    /// Copy a variadic argument list `(dst_va: ptr, src_va: ptr) -> void`.
    VaCopy,
    /// Load a bit-field from a record pointer `(base_ptr: ptr) -> field_int_ty`.
    BitFieldLoad {
        /// Record (`struct` or `union`) type containing the bit-field.
        record_ty: MirTypeId,
        /// Zero-based field index within `record_ty`.
        field: usize,
        /// Whether the access is volatile.
        volatile: bool,
    },
    /// Store a bit-field into a record pointer `(base_ptr: ptr, val: field_int_ty) -> void`.
    BitFieldStore {
        /// Record (`struct` or `union`) type containing the bit-field.
        record_ty: MirTypeId,
        /// Zero-based field index within `record_ty`.
        field: usize,
        /// Whether the access is volatile.
        volatile: bool,
    },
    /// Count leading zeroes (`(iN) -> iN`).
    Clz,
    /// Count trailing zeroes (`(iN) -> iN`).
    Ctz,
    /// Population count (`(iN) -> iN`).
    Popcnt,
    /// Byte swap (`(iN) -> iN`, byte-aligned width).
    Bswap,
    /// Bit reverse (`(iN) -> iN`).
    BitReverse,
    /// Rotate left (`(iN, iN) -> iN`).
    Rotl,
    /// Rotate right (`(iN, iN) -> iN`).
    Rotr,
    /// Signed addition with overflow flag (`(iN, iN) -> { iN, i1 }`).
    SAddOverflow,
    /// Unsigned addition with overflow flag (`(iN, iN) -> { iN, i1 }`).
    UAddOverflow,
    /// Signed subtraction with overflow flag (`(iN, iN) -> { iN, i1 }`).
    SSubOverflow,
    /// Unsigned subtraction with overflow flag (`(iN, iN) -> { iN, i1 }`).
    USubOverflow,
    /// Signed multiplication with overflow flag (`(iN, iN) -> { iN, i1 }`).
    SMulOverflow,
    /// Unsigned multiplication with overflow flag (`(iN, iN) -> { iN, i1 }`).
    UMulOverflow,
    /// Floating-point absolute value (`(fN) -> fN`).
    FAbs,
    /// Floating-point square root (`(fN) -> fN`).
    FSqrt,
    /// Floating-point minimum (`(fN, fN) -> fN`).
    FMin,
    /// Floating-point maximum (`(fN, fN) -> fN`).
    FMax,
    /// Fused multiply-add (`(fN, fN, fN) -> fN`).
    Fma,
    /// Floating-point floor (`(fN) -> fN`).
    FFloor,
    /// Floating-point ceiling (`(fN) -> fN`).
    FCeil,
    /// Floating-point truncate toward zero (`(fN) -> fN`).
    FTrunc,
    /// Floating-point round to nearest (`(fN) -> fN`).
    FRound,
}

impl Intrinsic {
    /// Returns the canonical intrinsic name (without leading `@mir.`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MemCopy { volatile: false } => "memcpy",
            Self::MemCopy { volatile: true } => "memcpy.volatile",
            Self::MemMove { volatile: false } => "memmove",
            Self::MemMove { volatile: true } => "memmove.volatile",
            Self::MemSet { volatile: false } => "memset",
            Self::MemSet { volatile: true } => "memset.volatile",
            Self::VaStart => "va_start",
            Self::VaArg { .. } => "va_arg",
            Self::VaEnd => "va_end",
            Self::VaCopy => "va_copy",
            Self::BitFieldLoad {
                volatile: false, ..
            } => "bitfield.load",
            Self::BitFieldLoad { volatile: true, .. } => "bitfield.load.volatile",
            Self::BitFieldStore {
                volatile: false, ..
            } => "bitfield.store",
            Self::BitFieldStore { volatile: true, .. } => "bitfield.store.volatile",
            Self::Clz => "clz",
            Self::Ctz => "ctz",
            Self::Popcnt => "popcnt",
            Self::Bswap => "bswap",
            Self::BitReverse => "bitreverse",
            Self::Rotl => "rotl",
            Self::Rotr => "rotr",
            Self::SAddOverflow => "sadd.overflow",
            Self::UAddOverflow => "uadd.overflow",
            Self::SSubOverflow => "ssub.overflow",
            Self::USubOverflow => "usub.overflow",
            Self::SMulOverflow => "smul.overflow",
            Self::UMulOverflow => "umul.overflow",
            Self::FAbs => "fabs",
            Self::FSqrt => "fsqrt",
            Self::FMin => "fmin",
            Self::FMax => "fmax",
            Self::Fma => "fma",
            Self::FFloor => "ffloor",
            Self::FCeil => "fceil",
            Self::FTrunc => "ftrunc",
            Self::FRound => "fround",
        }
    }

    /// Parses a non-parameterized intrinsic from its canonical name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "memcpy" => Some(Self::MemCopy { volatile: false }),
            "memcpy.volatile" => Some(Self::MemCopy { volatile: true }),
            "memmove" => Some(Self::MemMove { volatile: false }),
            "memmove.volatile" => Some(Self::MemMove { volatile: true }),
            "memset" => Some(Self::MemSet { volatile: false }),
            "memset.volatile" => Some(Self::MemSet { volatile: true }),
            "va_start" => Some(Self::VaStart),
            "va_end" => Some(Self::VaEnd),
            "va_copy" => Some(Self::VaCopy),
            "clz" => Some(Self::Clz),
            "ctz" => Some(Self::Ctz),
            "popcnt" => Some(Self::Popcnt),
            "bswap" => Some(Self::Bswap),
            "bitreverse" => Some(Self::BitReverse),
            "rotl" => Some(Self::Rotl),
            "rotr" => Some(Self::Rotr),
            "sadd.overflow" => Some(Self::SAddOverflow),
            "uadd.overflow" => Some(Self::UAddOverflow),
            "ssub.overflow" => Some(Self::SSubOverflow),
            "usub.overflow" => Some(Self::USubOverflow),
            "smul.overflow" => Some(Self::SMulOverflow),
            "umul.overflow" => Some(Self::UMulOverflow),
            "fabs" => Some(Self::FAbs),
            "fsqrt" => Some(Self::FSqrt),
            "fmin" => Some(Self::FMin),
            "fmax" => Some(Self::FMax),
            "fma" => Some(Self::Fma),
            "ffloor" => Some(Self::FFloor),
            "fceil" => Some(Self::FCeil),
            "ftrunc" => Some(Self::FTrunc),
            "fround" => Some(Self::FRound),
            _ => None,
        }
    }

    /// Returns `true` if this intrinsic is pure (reads/writes no memory and never traps).
    #[must_use]
    pub const fn is_pure(self) -> bool {
        !matches!(
            self,
            Self::MemCopy { .. }
                | Self::MemMove { .. }
                | Self::MemSet { .. }
                | Self::VaStart
                | Self::VaArg { .. }
                | Self::VaEnd
                | Self::VaCopy
                | Self::BitFieldLoad { .. }
                | Self::BitFieldStore { .. }
        )
    }
}

/// Target of a [`InstKind::Call`], [`Terminator::ReturnCall`], or [`Terminator::Invoke`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Callee {
    /// Direct call to a function defined or declared in the module.
    Direct(FuncId),
    /// Indirect call through a function pointer with explicit [`MirType::Func`](crate::MirType::Func) signature.
    Indirect {
        /// Pointer value (`ptr`).
        ptr: ValueId,
        /// Function signature type id.
        sig: MirTypeId,
    },
}

/// One SSA instruction inside a [`BasicBlock`](crate::BasicBlock).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum InstKind {
    /// Materializes a compile-time constant.
    Const(ConstValue),
    /// Value copy/alias (`copy %v`).
    Copy(ValueId),
    /// Binary arithmetic or bitwise operation.
    Binary {
        /// Operator.
        op: BinOp,
        /// Left operand.
        lhs: ValueId,
        /// Right operand.
        rhs: ValueId,
    },
    /// Unary arithmetic or bitwise operation.
    Unary {
        /// Operator.
        op: UnOp,
        /// Operand.
        operand: ValueId,
    },
    /// Comparison producing `i1` (or `vec<N x i1>`).
    Cmp {
        /// Predicate.
        op: CmpOp,
        /// Left operand.
        lhs: ValueId,
        /// Right operand.
        rhs: ValueId,
    },
    /// Conditional value selection (`select %cond, %then, %else`).
    Select {
        /// Condition (`i1` or matching `vec<N x i1>`).
        cond: ValueId,
        /// Selected when true.
        then_val: ValueId,
        /// Selected when false.
        else_val: ValueId,
    },
    /// Explicit type conversion.
    Cast {
        /// Cast kind.
        op: CastOp,
        /// Source value.
        val: ValueId,
        /// Destination type.
        to: MirTypeId,
    },
    /// Target-neutral `sizeof(ty)` producing an integer of type `result_ty`.
    SizeOf {
        /// Queried type.
        ty: MirTypeId,
        /// Result integer type.
        result_ty: MirTypeId,
    },
    /// Target-neutral `alignof(ty)` producing an integer of type `result_ty`.
    AlignOf {
        /// Queried type.
        ty: MirTypeId,
        /// Result integer type.
        result_ty: MirTypeId,
    },
    /// Address (`ptr`) of a function-scoped [`StackSlot`](crate::StackSlot).
    StackAddr(StackSlotId),
    /// Address (`ptr`) of a module-scoped [`GlobalVar`](crate::GlobalVar).
    GlobalAddr(GlobalId),
    /// Address (`ptr`) of a module-scoped [`MirFunction`](crate::MirFunction).
    FuncAddr(FuncId),
    /// Dynamic stack allocation (`alloca ty, count [, align N]`) for VLAs.
    Alloca {
        /// Element type.
        ty: MirTypeId,
        /// Unsigned element count (integer value).
        count: ValueId,
        /// Optional explicit alignment in bytes.
        align: Option<u32>,
    },
    /// Captures the current dynamic stack allocation watermark (`ptr`).
    StackSave,
    /// Restores dynamic stack allocations back to a watermark produced by `StackSave`.
    StackRestore(ValueId),
    /// Symbolic field address (`field_addr base, record_ty, field -> ptr`).
    FieldAddr {
        /// Base pointer to a `Struct` or `Union`.
        base: ValueId,
        /// Record type being projected.
        record_ty: MirTypeId,
        /// Zero-based field index.
        field: usize,
    },
    /// Symbolic indexed element address (`elem_addr base, elem_ty, index -> ptr`).
    ElemAddr {
        /// Base pointer.
        base: ValueId,
        /// Element stride type.
        elem_ty: MirTypeId,
        /// Signed integer element index.
        index: ValueId,
    },
    /// Load a value of type `ty` from `ptr`.
    Load {
        /// Address (`ptr`).
        ptr: ValueId,
        /// Loaded value type.
        ty: MirTypeId,
        /// Volatility and alignment flags.
        flags: MemFlags,
    },
    /// Store `val` into `ptr`.
    Store {
        /// Address (`ptr`).
        ptr: ValueId,
        /// Stored value.
        val: ValueId,
        /// Volatility and alignment flags.
        flags: MemFlags,
    },
    /// Atomic load of a scalar type with memory ordering.
    AtomicLoad {
        /// Address (`ptr`).
        ptr: ValueId,
        /// Loaded scalar type.
        ty: MirTypeId,
        /// Memory ordering.
        ordering: AtomicOrdering,
    },
    /// Atomic store of a scalar value with memory ordering.
    AtomicStore {
        /// Address (`ptr`).
        ptr: ValueId,
        /// Stored scalar value.
        val: ValueId,
        /// Memory ordering.
        ordering: AtomicOrdering,
    },
    /// Atomic read-modify-write returning the previous value.
    AtomicRmw {
        /// Operation.
        op: AtomicRmwOp,
        /// Address (`ptr`).
        ptr: ValueId,
        /// Operand value.
        val: ValueId,
        /// Memory ordering.
        ordering: AtomicOrdering,
    },
    /// Atomic compare-exchange returning `{ T, i1 }` (`(old_value, succeeded)`).
    AtomicCmpXchg {
        /// Address (`ptr`).
        ptr: ValueId,
        /// Expected value.
        expected: ValueId,
        /// Desired replacement value.
        desired: ValueId,
        /// Ordering on success.
        success: AtomicOrdering,
        /// Ordering on failure.
        failure: AtomicOrdering,
        /// Whether spurious failure is permitted.
        weak: bool,
    },
    /// Atomic memory fence.
    Fence {
        /// Memory ordering.
        ordering: AtomicOrdering,
    },
    /// Extract a field/element from an SSA `Struct`, `Union`, or `Array` value.
    ExtractValue {
        /// Aggregate value.
        agg: ValueId,
        /// Zero-based field or element index.
        index: usize,
    },
    /// Return a copy of an SSA `Struct`, `Union`, or `Array` with one element replaced.
    InsertValue {
        /// Aggregate value.
        agg: ValueId,
        /// Replacement field/element value.
        val: ValueId,
        /// Zero-based field or element index.
        index: usize,
    },
    /// Broadcast a scalar value across `lanes` lanes of a SIMD vector.
    VecSplat {
        /// Scalar lane value.
        val: ValueId,
        /// Vector lane count (`>= 2`).
        lanes: u16,
    },
    /// Extract a lane from a SIMD vector.
    VecExtract {
        /// Vector operand.
        vec: ValueId,
        /// Integer lane index.
        lane: ValueId,
    },
    /// Replace a lane in a SIMD vector.
    VecInsert {
        /// Vector operand.
        vec: ValueId,
        /// Replacement scalar value.
        val: ValueId,
        /// Integer lane index.
        lane: ValueId,
    },
    /// Shuffle lanes from `lhs` and `rhs` using constant indices in `0..(2 * lanes)`.
    VecShuffle {
        /// First source vector.
        lhs: ValueId,
        /// Second source vector.
        rhs: ValueId,
        /// Constant lane selection indices (length `>= 2`).
        mask: Vec<u16>,
    },
    /// Function call (with optional tail-call optimization hint).
    Call {
        /// Direct or indirect target.
        callee: Callee,
        /// Argument values in order.
        args: Vec<ValueId>,
        /// Non-mandatory tail-call hint.
        tail: bool,
    },
    /// Built-in MIR intrinsic invocation.
    CallIntrinsic {
        /// Intrinsic identifier.
        intrinsic: Intrinsic,
        /// Argument values in order.
        args: Vec<ValueId>,
    },
}

impl InstKind {
    /// Visits every [`ValueId`] used as an operand of this instruction.
    pub fn for_each_use(&self, mut f: impl FnMut(ValueId)) {
        match self {
            Self::Const(_)
            | Self::SizeOf { .. }
            | Self::AlignOf { .. }
            | Self::StackAddr(_)
            | Self::GlobalAddr(_)
            | Self::FuncAddr(_)
            | Self::StackSave
            | Self::Fence { .. } => {}
            Self::Copy(v)
            | Self::Unary { operand: v, .. }
            | Self::Cast { val: v, .. }
            | Self::Alloca { count: v, .. }
            | Self::StackRestore(v)
            | Self::FieldAddr { base: v, .. }
            | Self::Load { ptr: v, .. }
            | Self::AtomicLoad { ptr: v, .. }
            | Self::ExtractValue { agg: v, .. }
            | Self::VecSplat { val: v, .. } => f(*v),
            Self::Binary { lhs, rhs, .. }
            | Self::Cmp { lhs, rhs, .. }
            | Self::VecShuffle { lhs, rhs, .. } => {
                f(*lhs);
                f(*rhs);
            }
            Self::ElemAddr {
                base: a, index: b, ..
            }
            | Self::Store { ptr: a, val: b, .. }
            | Self::AtomicStore { ptr: a, val: b, .. }
            | Self::AtomicRmw { ptr: a, val: b, .. }
            | Self::InsertValue { agg: a, val: b, .. }
            | Self::VecExtract { vec: a, lane: b } => {
                f(*a);
                f(*b);
            }
            Self::Select {
                cond: a,
                then_val: b,
                else_val: c,
            }
            | Self::AtomicCmpXchg {
                ptr: a,
                expected: b,
                desired: c,
                ..
            }
            | Self::VecInsert {
                vec: a,
                val: b,
                lane: c,
            } => {
                f(*a);
                f(*b);
                f(*c);
            }
            Self::Call { callee, args, .. } => {
                if let Callee::Indirect { ptr, .. } = callee {
                    f(*ptr);
                }
                for &arg in args {
                    f(arg);
                }
            }
            Self::CallIntrinsic { args, .. } => {
                for &arg in args {
                    f(arg);
                }
            }
        }
    }

    /// Visits every [`ValueId`] operand mutably (for value replacement passes).
    pub fn for_each_use_mut(&mut self, mut f: impl FnMut(&mut ValueId)) {
        match self {
            Self::Const(_)
            | Self::SizeOf { .. }
            | Self::AlignOf { .. }
            | Self::StackAddr(_)
            | Self::GlobalAddr(_)
            | Self::FuncAddr(_)
            | Self::StackSave
            | Self::Fence { .. } => {}
            Self::Copy(v)
            | Self::Unary { operand: v, .. }
            | Self::Cast { val: v, .. }
            | Self::Alloca { count: v, .. }
            | Self::StackRestore(v)
            | Self::FieldAddr { base: v, .. }
            | Self::Load { ptr: v, .. }
            | Self::AtomicLoad { ptr: v, .. }
            | Self::ExtractValue { agg: v, .. }
            | Self::VecSplat { val: v, .. } => f(v),
            Self::Binary { lhs, rhs, .. }
            | Self::Cmp { lhs, rhs, .. }
            | Self::VecShuffle { lhs, rhs, .. } => {
                f(lhs);
                f(rhs);
            }
            Self::ElemAddr {
                base: a, index: b, ..
            }
            | Self::Store { ptr: a, val: b, .. }
            | Self::AtomicStore { ptr: a, val: b, .. }
            | Self::AtomicRmw { ptr: a, val: b, .. }
            | Self::InsertValue { agg: a, val: b, .. }
            | Self::VecExtract { vec: a, lane: b } => {
                f(a);
                f(b);
            }
            Self::Select {
                cond: a,
                then_val: b,
                else_val: c,
            }
            | Self::AtomicCmpXchg {
                ptr: a,
                expected: b,
                desired: c,
                ..
            }
            | Self::VecInsert {
                vec: a,
                val: b,
                lane: c,
            } => {
                f(a);
                f(b);
                f(c);
            }
            Self::Call { callee, args, .. } => {
                if let Callee::Indirect { ptr, .. } = callee {
                    f(ptr);
                }
                for arg in args {
                    f(arg);
                }
            }
            Self::CallIntrinsic { args, .. } => {
                for arg in args {
                    f(arg);
                }
            }
        }
    }

    /// Returns `true` if this instruction is completely pure (no memory reads/writes, no traps,
    /// no observable side effects), so it can be freely hoisted, deduplicated, or eliminated when
    /// unused.
    ///
    /// Conservatively returns `false` for [`Self::ExtractValue`] because extracting from a
    /// [`MirType::Union`](crate::MirType::Union) or bit-field [`MirType::Struct`](crate::MirType::Struct)
    /// may expose pointer provenance; use [`Self::is_pure_in`] when type information is available.
    #[must_use]
    pub const fn is_pure(&self) -> bool {
        match self {
            Self::Const(_)
            | Self::Copy(_)
            | Self::Unary { .. }
            | Self::Cmp { .. }
            | Self::Select { .. }
            | Self::SizeOf { .. }
            | Self::AlignOf { .. }
            | Self::StackAddr(_)
            | Self::GlobalAddr(_)
            | Self::FuncAddr(_)
            | Self::FieldAddr { .. }
            | Self::ElemAddr { .. }
            | Self::InsertValue { .. }
            | Self::VecSplat { .. }
            | Self::VecShuffle { .. } => true,
            Self::Cast { op, .. } => !matches!(op, CastOp::PtrToInt | CastOp::IntToPtr),
            Self::Binary { op, .. } => !op.may_trap(),
            Self::CallIntrinsic { intrinsic, .. } => intrinsic.is_pure(),
            Self::ExtractValue { .. }
            | Self::Alloca { .. }
            | Self::StackSave
            | Self::StackRestore(_)
            | Self::Load { .. }
            | Self::Store { .. }
            | Self::AtomicLoad { .. }
            | Self::AtomicStore { .. }
            | Self::AtomicRmw { .. }
            | Self::AtomicCmpXchg { .. }
            | Self::Fence { .. }
            | Self::VecExtract { .. }
            | Self::VecInsert { .. }
            | Self::Call { .. } => false,
        }
    }

    /// Type-aware purity check: identical to [`Self::is_pure`], except [`Self::ExtractValue`] is
    /// pure when extracting from a non-raw aggregate (arrays and non-bit-field structs) and impure
    /// on unions or bit-field structs whose field extraction may expose pointer provenance.
    #[must_use]
    pub fn is_pure_in(
        &self,
        module: &crate::model::MirModule,
        func: &crate::model::MirFunction,
    ) -> bool {
        if let Self::ExtractValue { agg, .. } = self {
            !module.ty(func.value_ty(*agg)).is_raw_record()
        } else {
            self.is_pure()
        }
    }

    /// Returns `true` if this instruction may trap at runtime (e.g., division by zero, memory
    /// access faults, out-of-bounds vector lane indexing, dynamic stack operations, or calls).
    #[must_use]
    pub const fn may_trap(&self) -> bool {
        match self {
            Self::Binary { op, .. } => op.may_trap(),
            Self::Load { .. }
            | Self::Store { .. }
            | Self::AtomicLoad { .. }
            | Self::AtomicStore { .. }
            | Self::AtomicRmw { .. }
            | Self::AtomicCmpXchg { .. }
            | Self::Alloca { .. }
            | Self::StackSave
            | Self::StackRestore(_)
            | Self::VecExtract { .. }
            | Self::VecInsert { .. }
            | Self::Call { .. } => true,
            Self::CallIntrinsic { intrinsic, .. } => !intrinsic.is_pure(),
            _ => false,
        }
    }

    /// Returns `true` if this instruction may write to memory, expose pointer provenance, or
    /// perform synchronization/IO.
    ///
    /// Conservatively returns `true` for [`Self::ExtractValue`] because extracting from a
    /// [`MirType::Union`](crate::MirType::Union) or bit-field [`MirType::Struct`](crate::MirType::Struct)
    /// may expose pointer provenance; use [`Self::has_side_effects_in`] when type information is
    /// available.
    #[must_use]
    pub const fn has_side_effects(&self) -> bool {
        match self {
            Self::Store { .. }
            | Self::AtomicLoad { .. }
            | Self::AtomicStore { .. }
            | Self::AtomicRmw { .. }
            | Self::AtomicCmpXchg { .. }
            | Self::Fence { .. }
            | Self::Alloca { .. }
            | Self::StackSave
            | Self::StackRestore(_)
            | Self::VecExtract { .. }
            | Self::VecInsert { .. }
            | Self::Call { .. }
            | Self::ExtractValue { .. }
            | Self::Cast {
                op: CastOp::PtrToInt,
                ..
            } => true,
            Self::Load { flags, .. } => flags.volatile,
            Self::Binary { op, .. } => op.may_trap(),
            Self::CallIntrinsic { intrinsic, .. } => !intrinsic.is_pure(),
            _ => false,
        }
    }

    /// Type-aware side-effect check: identical to [`Self::has_side_effects`], except
    /// [`Self::ExtractValue`] only has side effects when extracting from a union or bit-field
    /// struct (which may expose pointer provenance).
    #[must_use]
    pub fn has_side_effects_in(
        &self,
        module: &crate::model::MirModule,
        func: &crate::model::MirFunction,
    ) -> bool {
        if let Self::ExtractValue { agg, .. } = self {
            module.ty(func.value_ty(*agg)).is_raw_record()
        } else {
            self.has_side_effects()
        }
    }
}

/// A CFG edge target carrying arguments for the destination block's parameters.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BlockTarget {
    /// Destination basic block.
    pub block: BlockId,
    /// Arguments passed to `block`'s parameters in order.
    pub args: Vec<ValueId>,
}

impl BlockTarget {
    /// Creates a target with no block arguments.
    #[must_use]
    pub const fn new(block: BlockId) -> Self {
        Self {
            block,
            args: Vec::new(),
        }
    }

    /// Creates a target with explicit block arguments.
    #[must_use]
    pub const fn with_args(block: BlockId, args: Vec<ValueId>) -> Self {
        Self { block, args }
    }
}

/// Control-flow terminator ending every [`BasicBlock`](crate::BasicBlock).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Terminator {
    /// Unconditional branch (`jump bbN(args...)`).
    Jump(BlockTarget),
    /// Conditional branch on an `i1` condition (`br %cond, bbT(args...), bbF(args...)`).
    Branch {
        /// `i1` condition value.
        cond: ValueId,
        /// Target taken when `cond == 1`.
        then_target: BlockTarget,
        /// Target taken when `cond == 0`.
        else_target: BlockTarget,
    },
    /// Multi-way integer switch (`switch %v, default bbD(...), [k => bbK(...), ...]`).
    Switch {
        /// Integer scrutinee value.
        scrutinee: ValueId,
        /// Fallback target when no case matches.
        default: BlockTarget,
        /// Distinct `(constant_key, target)` arms.
        cases: Vec<(u128, BlockTarget)>,
    },
    /// Return from the current function.
    Return(Option<ValueId>),
    /// Guaranteed tail call replacing the current stack frame.
    ReturnCall {
        /// Direct or indirect callee whose return type matches the caller's return type.
        callee: Callee,
        /// Argument values in order.
        args: Vec<ValueId>,
    },
    /// Unwinding-aware call terminator.
    ///
    /// On normal return, control transfers to `normal` passing the call's return value (if non-void)
    /// as `normal`'s first block parameter followed by `normal.args`. On exception unwind, control
    /// transfers to `unwind` passing `(exception_ptr: ptr, selector: i32)` as `unwind`'s first two
    /// block parameters followed by `unwind.args`.
    Invoke {
        /// Direct or indirect callee.
        callee: Callee,
        /// Argument values in order.
        args: Vec<ValueId>,
        /// Normal return continuation.
        normal: BlockTarget,
        /// Exception unwind continuation.
        unwind: BlockTarget,
    },
    /// Re-throw an active exception payload `(ptr, i32)` to the caller's unwind edge.
    Resume {
        /// Opaque exception object pointer (`ptr`).
        exception: ValueId,
        /// Language-specific selector (`i32`).
        selector: ValueId,
    },
    /// Initiate exception unwinding with payload `(ptr, i32)`.
    Throw {
        /// Opaque exception object pointer (`ptr`).
        exception: ValueId,
        /// Language-specific selector (`i32`).
        selector: ValueId,
    },
    /// Deterministic runtime trap with an application/compiler code.
    Trap {
        /// Numeric trap code (`0` by default).
        code: u32,
    },
    /// Marks control flow that must never be reached.
    Unreachable,
}

impl Terminator {
    /// Visits every [`ValueId`] used by this terminator (including edge arguments).
    pub fn for_each_use(&self, mut f: impl FnMut(ValueId)) {
        match self {
            Self::Jump(target) => {
                for &arg in &target.args {
                    f(arg);
                }
            }
            Self::Branch {
                cond,
                then_target,
                else_target,
            } => {
                f(*cond);
                for &arg in &then_target.args {
                    f(arg);
                }
                for &arg in &else_target.args {
                    f(arg);
                }
            }
            Self::Switch {
                scrutinee,
                default,
                cases,
            } => {
                f(*scrutinee);
                for &arg in &default.args {
                    f(arg);
                }
                for (_, target) in cases {
                    for &arg in &target.args {
                        f(arg);
                    }
                }
            }
            Self::Return(val) => {
                if let Some(v) = val {
                    f(*v);
                }
            }
            Self::ReturnCall { callee, args } => {
                if let Callee::Indirect { ptr, .. } = callee {
                    f(*ptr);
                }
                for &arg in args {
                    f(arg);
                }
            }
            Self::Invoke {
                callee,
                args,
                normal,
                unwind,
            } => {
                if let Callee::Indirect { ptr, .. } = callee {
                    f(*ptr);
                }
                for &arg in args {
                    f(arg);
                }
                for &arg in &normal.args {
                    f(arg);
                }
                for &arg in &unwind.args {
                    f(arg);
                }
            }
            Self::Resume {
                exception,
                selector,
            }
            | Self::Throw {
                exception,
                selector,
            } => {
                f(*exception);
                f(*selector);
            }
            Self::Trap { .. } | Self::Unreachable => {}
        }
    }

    /// Visits every [`ValueId`] used by this terminator mutably.
    pub fn for_each_use_mut(&mut self, mut f: impl FnMut(&mut ValueId)) {
        match self {
            Self::Jump(target) => {
                for arg in &mut target.args {
                    f(arg);
                }
            }
            Self::Branch {
                cond,
                then_target,
                else_target,
            } => {
                f(cond);
                for arg in &mut then_target.args {
                    f(arg);
                }
                for arg in &mut else_target.args {
                    f(arg);
                }
            }
            Self::Switch {
                scrutinee,
                default,
                cases,
            } => {
                f(scrutinee);
                for arg in &mut default.args {
                    f(arg);
                }
                for (_, target) in cases {
                    for arg in &mut target.args {
                        f(arg);
                    }
                }
            }
            Self::Return(val) => {
                if let Some(v) = val {
                    f(v);
                }
            }
            Self::ReturnCall { callee, args } => {
                if let Callee::Indirect { ptr, .. } = callee {
                    f(ptr);
                }
                for arg in args {
                    f(arg);
                }
            }
            Self::Invoke {
                callee,
                args,
                normal,
                unwind,
            } => {
                if let Callee::Indirect { ptr, .. } = callee {
                    f(ptr);
                }
                for arg in args {
                    f(arg);
                }
                for arg in &mut normal.args {
                    f(arg);
                }
                for arg in &mut unwind.args {
                    f(arg);
                }
            }
            Self::Resume {
                exception,
                selector,
            }
            | Self::Throw {
                exception,
                selector,
            } => {
                f(exception);
                f(selector);
            }
            Self::Trap { .. } | Self::Unreachable => {}
        }
    }

    /// Visits every outgoing [`BlockTarget`] of this terminator.
    pub fn for_each_target(&self, mut f: impl FnMut(&BlockTarget)) {
        match self {
            Self::Jump(target) => f(target),
            Self::Branch {
                then_target,
                else_target,
                ..
            } => {
                f(then_target);
                f(else_target);
            }
            Self::Switch { default, cases, .. } => {
                f(default);
                for (_, target) in cases {
                    f(target);
                }
            }
            Self::Invoke { normal, unwind, .. } => {
                f(normal);
                f(unwind);
            }
            Self::Return(_)
            | Self::ReturnCall { .. }
            | Self::Resume { .. }
            | Self::Throw { .. }
            | Self::Trap { .. }
            | Self::Unreachable => {}
        }
    }

    /// Visits every outgoing [`BlockTarget`] mutably.
    pub fn for_each_target_mut(&mut self, mut f: impl FnMut(&mut BlockTarget)) {
        match self {
            Self::Jump(target) => f(target),
            Self::Branch {
                then_target,
                else_target,
                ..
            } => {
                f(then_target);
                f(else_target);
            }
            Self::Switch { default, cases, .. } => {
                f(default);
                for (_, target) in cases {
                    f(target);
                }
            }
            Self::Invoke { normal, unwind, .. } => {
                f(normal);
                f(unwind);
            }
            Self::Return(_)
            | Self::ReturnCall { .. }
            | Self::Resume { .. }
            | Self::Throw { .. }
            | Self::Trap { .. }
            | Self::Unreachable => {}
        }
    }

    /// Collects all outgoing successor [`BlockId`]s (preserving order, possibly with duplicates).
    #[must_use]
    pub fn successors(&self) -> Vec<BlockId> {
        let mut out = Vec::new();
        self.for_each_target(|t| out.push(t.block));
        out
    }
}
