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

mod args;
mod completeness;
mod engine;
mod error;
mod subst;
mod text;

pub use completeness::{BlockCompleteness, MacroBlockTracker};
pub use engine::{
    ExpandedSource, ExpansionOriginRun, InjectedSource, MacroWarning, Macros, expand,
    expand_with_syntax,
};
pub use error::{Error, ErrorKind, Result};
