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

mod compressed;
mod csr;
mod encode;
mod error;
mod operand;
mod reg;
mod reloc;
mod vector;

pub use encode::{
    BranchForm, encode, encode_for_target, encode_full, encode_with_relocs,
    patch_compressed_branch, promote_branch,
};
pub use error::{Error, ErrorKind, Result};
pub use operand::{Mem, Operand, parse as parse_operands};
pub use reg::{RegClass, Register};
pub use reloc::{ElfRelocKind, ElfRelocReq, Encoded, FullEncoded, RelocKind, RelocReq};
