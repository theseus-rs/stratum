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

mod environment;
mod error;
mod pass;

pub use environment::Environment;
pub use error::{Error, ErrorKind, Result};
pub use pass::{Resolver, Warning, resolve, resolve_with_syntax};
