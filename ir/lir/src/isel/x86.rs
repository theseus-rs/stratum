//! x86 (`x86_32` and `x86_64`) instruction selection and machine-code emission.

mod x86_32;
mod x86_64;

use crate::emit_asm::EmittedFunc;
use crate::error::Result;
use crate::model::{LirFunction, LirModule};

/// Dispatches 32-bit and 64-bit x86 targets to their dedicated instruction selectors.
pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    if module.target().ptr_bytes() == 8 {
        x86_64::emit_function(module, func)
    } else {
        x86_32::emit_function(module, func)
    }
}
