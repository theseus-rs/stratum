//! Compile-time constant values used by MIR instructions and global initializers.

use crate::alloc_prelude::*;
use crate::model::{FuncId, GlobalId};
use crate::types::{IntBits, MirTypeId};
use core::fmt;
use core::hash::{Hash, Hasher};

/// A constant value in MIR.
///
/// Integers are stored as compact masked `u128` bit patterns (`1..=128` bits); floating-point
/// scalars store exact IEEE-754 bit representations so `NaN` payloads and `-0.0` stay
/// deterministic across hashing, equality, and serialization.
pub enum ConstValue {
    /// Signless integer constant of `bits` (`value` is always masked to `bits`).
    Int {
        /// Bit width (`1..=128`).
        bits: IntBits,
        /// Masked unsigned bit pattern.
        value: u128,
    },
    /// Exact IEEE-754 `f32` bit pattern.
    Float32(u32),
    /// Exact IEEE-754 `f64` bit pattern.
    Float64(u64),
    /// Exact IEEE-754 `f128` bit pattern.
    Float128(u128),
    /// Null opaque pointer (`null`).
    NullPtr,
    /// Zero-initialized constant of type `MirTypeId`.
    Zero(MirTypeId),
    /// Undefined/uninitialized value of type `MirTypeId`.
    Undef(MirTypeId),
    /// Address of a function in the module.
    FuncAddr(FuncId),
    /// Address of a global variable plus a constant byte offset.
    GlobalAddr {
        /// Referenced global variable.
        global: GlobalId,
        /// Constant byte offset added to the global's base address.
        offset: i64,
    },
    /// Structured aggregate or SIMD vector constant.
    Aggregate {
        /// Aggregate (`Array`, `Struct`, `Union`) or `Vector` type.
        ty: MirTypeId,
        /// Element constants in index/field order.
        elements: Vec<Self>,
    },
    /// Union constant initializing a specific member `field` with `value`.
    Union {
        /// Union type (`MirType::Union`).
        ty: MirTypeId,
        /// Zero-based active member index in the union.
        field: usize,
        /// Initializer constant for `field`.
        value: Box<Self>,
    },
    /// Compact byte-array constant (typically NUL-terminated strings or raw data).
    Bytes(Vec<u8>),
}

impl Drop for ConstValue {
    fn drop(&mut self) {
        let mut stack: Vec<Self> = Vec::new();
        let take_children = |node: &mut Self, stack: &mut Vec<Self>| match node {
            Self::Aggregate { elements, .. } => {
                stack.extend(core::mem::take(elements));
            }
            Self::Union { value, .. } => {
                stack.push(core::mem::replace(value.as_mut(), Self::NullPtr));
            }
            _ => {}
        };
        take_children(self, &mut stack);
        while let Some(mut node) = stack.pop() {
            take_children(&mut node, &mut stack);
        }
    }
}

impl Clone for ConstValue {
    #[expect(
        clippy::too_many_lines,
        reason = "explicit-stack iterative clone avoids call-stack overflow on deeply nested constants"
    )]
    fn clone(&self) -> Self {
        enum Frame<'a> {
            Aggregate {
                ty: MirTypeId,
                elements: &'a [ConstValue],
                next_idx: usize,
                out: Vec<ConstValue>,
            },
            Union {
                ty: MirTypeId,
                field: usize,
            },
        }
        match self {
            Self::Int { bits, value } => {
                return Self::Int {
                    bits: *bits,
                    value: *value,
                };
            }
            Self::Float32(b) => return Self::Float32(*b),
            Self::Float64(b) => return Self::Float64(*b),
            Self::Float128(b) => return Self::Float128(*b),
            Self::NullPtr => return Self::NullPtr,
            Self::Zero(ty) => return Self::Zero(*ty),
            Self::Undef(ty) => return Self::Undef(*ty),
            Self::FuncAddr(fid) => return Self::FuncAddr(*fid),
            Self::GlobalAddr { global, offset } => {
                return Self::GlobalAddr {
                    global: *global,
                    offset: *offset,
                };
            }
            Self::Bytes(b) => return Self::Bytes(b.clone()),
            Self::Aggregate { .. } | Self::Union { .. } => {}
        }
        let mut stack: Vec<Frame<'_>> = Vec::new();
        let mut cur = self;
        'outer: loop {
            let mut val = match cur {
                Self::Int { bits, value } => Self::Int {
                    bits: *bits,
                    value: *value,
                },
                Self::Float32(b) => Self::Float32(*b),
                Self::Float64(b) => Self::Float64(*b),
                Self::Float128(b) => Self::Float128(*b),
                Self::NullPtr => Self::NullPtr,
                Self::Zero(ty) => Self::Zero(*ty),
                Self::Undef(ty) => Self::Undef(*ty),
                Self::FuncAddr(fid) => Self::FuncAddr(*fid),
                Self::GlobalAddr { global, offset } => Self::GlobalAddr {
                    global: *global,
                    offset: *offset,
                },
                Self::Bytes(b) => Self::Bytes(b.clone()),
                Self::Aggregate { ty, elements } => {
                    if let Some(first) = elements.first() {
                        stack.push(Frame::Aggregate {
                            ty: *ty,
                            elements,
                            next_idx: 1,
                            out: Vec::with_capacity(elements.len()),
                        });
                        cur = first;
                        continue;
                    }
                    Self::Aggregate {
                        ty: *ty,
                        elements: Vec::new(),
                    }
                }
                Self::Union { ty, field, value } => {
                    stack.push(Frame::Union {
                        ty: *ty,
                        field: *field,
                    });
                    cur = value.as_ref();
                    continue;
                }
            };
            while let Some(frame) = stack.pop() {
                match frame {
                    Frame::Aggregate {
                        ty,
                        elements,
                        next_idx,
                        mut out,
                    } => {
                        out.push(val);
                        if let Some(next) = elements.get(next_idx) {
                            stack.push(Frame::Aggregate {
                                ty,
                                elements,
                                next_idx: next_idx + 1,
                                out,
                            });
                            cur = next;
                            continue 'outer;
                        }
                        val = Self::Aggregate { ty, elements: out };
                    }
                    Frame::Union { ty, field } => {
                        val = Self::Union {
                            ty,
                            field,
                            value: Box::new(val),
                        };
                    }
                }
            }
            return val;
        }
    }
}

impl PartialEq for ConstValue {
    fn eq(&self, other: &Self) -> bool {
        let mut stack = vec![(self, other)];
        while let Some((a, b)) = stack.pop() {
            match (a, b) {
                (
                    Self::Int {
                        bits: ba,
                        value: va,
                    },
                    Self::Int {
                        bits: bb,
                        value: vb,
                    },
                ) if ba == bb && va == vb => {}
                (Self::Float32(x), Self::Float32(y)) if x == y => {}
                (Self::Float64(x), Self::Float64(y)) if x == y => {}
                (Self::Float128(x), Self::Float128(y)) if x == y => {}
                (Self::NullPtr, Self::NullPtr) => {}
                (Self::Zero(x), Self::Zero(y)) if x == y => {}
                (Self::Undef(x), Self::Undef(y)) if x == y => {}
                (Self::FuncAddr(x), Self::FuncAddr(y)) if x == y => {}
                (
                    Self::GlobalAddr {
                        global: ga,
                        offset: oa,
                    },
                    Self::GlobalAddr {
                        global: gb,
                        offset: ob,
                    },
                ) if ga == gb && oa == ob => {}
                (Self::Bytes(x), Self::Bytes(y)) if x == y => {}
                (
                    Self::Aggregate {
                        ty: ta,
                        elements: ea,
                    },
                    Self::Aggregate {
                        ty: tb,
                        elements: eb,
                    },
                ) if ta == tb && ea.len() == eb.len() => {
                    for (x, y) in ea.iter().zip(eb.iter()).rev() {
                        stack.push((x, y));
                    }
                }
                (
                    Self::Union {
                        ty: ta,
                        field: fa,
                        value: va,
                    },
                    Self::Union {
                        ty: tb,
                        field: fb,
                        value: vb,
                    },
                ) if ta == tb && fa == fb => {
                    stack.push((va.as_ref(), vb.as_ref()));
                }
                _ => return false,
            }
        }
        true
    }
}

impl Eq for ConstValue {}

impl Hash for ConstValue {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let mut stack = vec![self];
        while let Some(node) = stack.pop() {
            match node {
                Self::Int { bits, value } => {
                    0_u8.hash(state);
                    bits.hash(state);
                    value.hash(state);
                }
                Self::Float32(b) => {
                    1_u8.hash(state);
                    b.hash(state);
                }
                Self::Float64(b) => {
                    2_u8.hash(state);
                    b.hash(state);
                }
                Self::Float128(b) => {
                    3_u8.hash(state);
                    b.hash(state);
                }
                Self::NullPtr => {
                    4_u8.hash(state);
                }
                Self::Zero(ty) => {
                    5_u8.hash(state);
                    ty.hash(state);
                }
                Self::Undef(ty) => {
                    6_u8.hash(state);
                    ty.hash(state);
                }
                Self::FuncAddr(fid) => {
                    7_u8.hash(state);
                    fid.hash(state);
                }
                Self::GlobalAddr { global, offset } => {
                    8_u8.hash(state);
                    global.hash(state);
                    offset.hash(state);
                }
                Self::Aggregate { ty, elements } => {
                    9_u8.hash(state);
                    ty.hash(state);
                    elements.len().hash(state);
                    for elem in elements.iter().rev() {
                        stack.push(elem);
                    }
                }
                Self::Union { ty, field, value } => {
                    10_u8.hash(state);
                    ty.hash(state);
                    field.hash(state);
                    stack.push(value.as_ref());
                }
                Self::Bytes(b) => {
                    11_u8.hash(state);
                    b.hash(state);
                }
            }
        }
    }
}

impl fmt::Debug for ConstValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        enum Dbg<'a> {
            Val(&'a ConstValue),
            Str(&'static str),
        }
        let mut stack = vec![Dbg::Val(self)];
        while let Some(item) = stack.pop() {
            match item {
                Dbg::Str(s) => f.write_str(s)?,
                Dbg::Val(v) => match v {
                    Self::Int { bits, value } => {
                        write!(f, "Int {{ bits: {bits:?}, value: {value:?} }}")?;
                    }
                    Self::Float32(b) => write!(f, "Float32({b:?})")?,
                    Self::Float64(b) => write!(f, "Float64({b:?})")?,
                    Self::Float128(b) => write!(f, "Float128({b:?})")?,
                    Self::NullPtr => f.write_str("NullPtr")?,
                    Self::Zero(ty) => write!(f, "Zero({ty:?})")?,
                    Self::Undef(ty) => write!(f, "Undef({ty:?})")?,
                    Self::FuncAddr(fid) => write!(f, "FuncAddr({fid:?})")?,
                    Self::GlobalAddr { global, offset } => {
                        write!(f, "GlobalAddr {{ global: {global:?}, offset: {offset:?} }}")?;
                    }
                    Self::Bytes(b) => write!(f, "Bytes({b:?})")?,
                    Self::Aggregate { ty, elements } => {
                        write!(f, "Aggregate {{ ty: {ty:?}, elements: [")?;
                        stack.push(Dbg::Str("] }"));
                        for (idx, elem) in elements.iter().enumerate().rev() {
                            stack.push(Dbg::Val(elem));
                            if idx > 0 {
                                stack.push(Dbg::Str(", "));
                            }
                        }
                    }
                    Self::Union { ty, field, value } => {
                        write!(f, "Union {{ ty: {ty:?}, field: {field:?}, value: ")?;
                        stack.push(Dbg::Str(" }"));
                        stack.push(Dbg::Val(value.as_ref()));
                    }
                },
            }
        }
        Ok(())
    }
}

impl ConstValue {
    /// Constructs a masked integer constant of `bits`.
    #[must_use]
    pub const fn int(bits: IntBits, value: u128) -> Self {
        Self::Int {
            bits,
            value: bits.trunc(value),
        }
    }

    /// Constructs an `i1` boolean constant.
    #[must_use]
    pub const fn bool(value: bool) -> Self {
        Self::Int {
            bits: IntBits::I1,
            value: if value { 1 } else { 0 },
        }
    }

    /// Constructs an `f32` constant from a Rust `f32`.
    #[must_use]
    pub const fn f32(value: f32) -> Self {
        Self::Float32(value.to_bits())
    }

    /// Constructs an `f64` constant from a Rust `f64`.
    #[must_use]
    pub const fn f64(value: f64) -> Self {
        Self::Float64(value.to_bits())
    }
}
