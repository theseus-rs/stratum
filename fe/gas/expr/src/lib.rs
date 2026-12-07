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

mod ast;
mod error;
mod eval;
mod lower;
mod parser;

pub use ast::{BinaryOp, Expr, UnaryOp};
pub use error::{Error, ErrorKind, Result};
pub use eval::{
    EvalWarning, FoldValue, contains_location, eval, eval_dot_relative, eval_with_location,
    eval_with_location_and_warnings, eval_with_warnings, try_eval_with_location,
    try_eval_with_location_and_warnings,
};
pub use lower::{lower, lower_with_location};
pub use parser::{Parser, parse, parse_one};
