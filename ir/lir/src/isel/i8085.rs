//! Intel 8085 (`i8085-unknown-elf`) hardware instruction emitter.

use crate::emit_asm::EmittedFunc;
use crate::error::Result;
use crate::isel::common::i8080;
use crate::model::{LirFunction, LirModule};

pub(crate) fn emit_function(
    module: &LirModule,
    func: &LirFunction,
    base_addr: u64,
) -> Result<EmittedFunc> {
    i8080::emit_function(module, func, base_addr)
}
