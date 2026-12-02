//! Integration tests exercising the public `stratum_asm_metag` backend API.

extern crate alloc;

#[cfg(test)]
mod tests {
    use stratum_asm_metag::{Backend, INSTRUCTION_FORMS, INSTRUCTIONS, METADATA, backend};

    const MEM_NO_UPDATE: u8 = 1;
    const MEM_POST_UPDATE: u8 = 2;
    const MEM_PRE_UPDATE: u8 = 3;
    const MEM_POST_DEC: u8 = 4;
    const MEM_PRE_DEC: u8 = 5;

    include!("support/codec_suite.rs");
}
