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

mod assembler;
mod cfi_registers;
mod error;

pub use assembler::{
    AssembleResult, BinaryIncludeLoader, EncodedInstruction, InstructionContext,
    InstructionEncoder, InstructionFixup, RiscvProfile, assemble, assemble_configured,
    assemble_with, assemble_with_defines, assemble_with_defines_and_incbin,
    riscv_arch_uses_compressed, riscv_relax_padding, syntax_for_target, target_instruction_head,
};
pub use error::{Error, ErrorKind, Result};
