#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

// `stratum_gas_expr` is a declared frontend dependency; the layout engine folds
// `stratum_asm::Expr` directly, so the crate is referenced here only to keep the
// dependency wired for downstream frontend stages.
use stratum_gas_expr as _;

#[doc(hidden)]
pub mod alloc_prelude {
    pub use alloc::boxed::Box;
    pub use alloc::collections::BTreeMap;
    pub use alloc::format;
    pub use alloc::vec;
    pub use alloc::vec::Vec;
}

mod engine;
mod error;
mod fold;
mod relocs;
mod size;

pub use engine::{Layout, LayoutContext, SymbolValue, lay_out, lay_out_and_apply, lay_out_with};
pub use error::{Error, Result};
pub use fold::fold;
pub use relocs::{LayoutOptions, reloc_kind};
pub use size::{DefaultSizer, InstructionSizer};
