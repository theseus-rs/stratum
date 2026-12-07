#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

#[doc(hidden)]
pub mod alloc_prelude {
    pub use alloc::boxed::Box;
    pub use alloc::format;
    pub use alloc::string::{String, ToString};
    pub use alloc::vec;
    pub use alloc::vec::Vec;
}

pub mod bridge;
/// Error and result types for C AST ↔ HIR lowering and raising.
pub mod error;
mod expr;
mod lit;
pub mod lower;
pub mod raise;
mod stmt;
#[cfg(test)]
mod test_utils;
mod ty;

pub use bridge::CBridge;
pub use error::{Error, Result};
pub use lower::{CDataModel, LowerResult, lower, lower_with_data_model};
pub use raise::raise;
