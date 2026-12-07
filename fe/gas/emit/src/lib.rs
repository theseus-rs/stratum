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

mod arch;
mod consts;
mod containers;
mod error;
mod writer;

#[cfg(test)]
mod byte_identity;

pub use containers::{
    write_aout, write_coff, write_default_object, write_macho, write_object, write_wasm,
};
pub use error::{Error, ErrorKind, Result};
pub use writer::write_elf;
