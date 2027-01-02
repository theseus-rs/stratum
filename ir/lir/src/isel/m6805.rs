//! Motorola 6805 (`m6805-unknown-elf`) hardware instruction emitter.

use crate::emit_asm::EmittedFunc;
use crate::error::Result;
use crate::isel::common::moto8::{self, MotoKind};
use crate::model::{LirFunction, LirModule};

pub(crate) fn emit_function(
    module: &LirModule,
    func: &LirFunction,
    base_addr: u64,
) -> Result<EmittedFunc> {
    moto8::emit_function(module, func, MotoKind::M6805, base_addr)
}
