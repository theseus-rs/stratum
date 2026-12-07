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

mod encode;
mod error;
mod operand;
mod reg;
mod reloc;

pub use encode::{encode, encode_with_relocs};
pub use error::{Error, ErrorKind, Result};
pub use operand::{AddrIndex, AsiSpec, Mem, Operand, SymExpr, parse as parse_operands};
pub use reg::{RegClass, Register};
pub use reloc::{Encoded, RelocKind, RelocReq};
