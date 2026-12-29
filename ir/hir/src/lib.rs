#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

#[doc(hidden)]
pub mod alloc_prelude {
    pub use alloc::format;
    pub use alloc::string::{String, ToString};
    pub use alloc::vec;
    pub use alloc::vec::Vec;
}

mod bridge;
mod context;
mod dump;
mod error;
pub mod float_lit;
mod node;
mod sema;
mod sema_analyzer;
#[cfg(test)]
mod sema_tests;
mod types;

pub use bridge::HirBridge;
pub use context::{CharEncoding, HirContext, HirNodeId, HirTypeId, StringEncoding};
pub use error::{Error, Result};
pub use node::{
    BinaryOp, DeclFlags, Designator, EnumVariant, Field, GenericAssociation, HirInit, HirNode,
    InitEntry, Param, PostfixOp, QualifiedType, RecordKind, StorageClass, UnaryOp,
};
pub use sema::{
    EnumDef, EnumDefId, HirSymbol, HirSymbolId, HirSymbolKind, RecordDef, RecordDefId,
    ResolveLayout, ResolvedEnumVariant, ResolvedField, ResolvedHir, ResolvedType, ResolvedTypeId,
    resolve, resolve_with_layout,
};
pub use types::{FloatRank, HirType, IntRank, IntWidth, Qualifiers, TagKind};
