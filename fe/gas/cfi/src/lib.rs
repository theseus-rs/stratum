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

mod cfi;
mod error;
mod line;
mod model;
mod process;

pub use cfi::{
    CfiEscapeItem, CfiEscapeKind, CfiInstruction, CfiOp, Fde, Lsda, Personality, Register,
};
pub use error::{Error, ErrorKind, Result};
pub use line::{FileEntry, LineProgram, LocEntry, LocOptions, LocView, MarkLabelsEntry};
pub use model::{CfiSections, DebugModel, GnuAttribute, Stab, StabKind};
pub use process::{
    process, process_tokens, process_tokens_with_registers, process_tokens_with_resolvers,
    process_with_syntax, process_with_syntax_and_registers,
};
