# `stratum_emu_mcs48`

Clean-room Intel MCS-48 (8048 / 8039) 8-bit Harvard microcontroller emulator (`Mcs48`) for Stratum.

Implements the `stratum_emu::Emulator` interface (`#![no_std]` with `alloc`) from neutral
architectural facts under Stratum's two-team clean-room black-box specification policy
(`cleanroom-black-box`; see `THIRD_PARTY_NOTICES.md`):

- 4096-byte Program ROM (`MemorySpace::Code`, two 2 KiB banks with 11-bit bank-wrapping PC incrementer)
- 256-byte Internal Data RAM (`MemorySpace::Data`, with RAM-backed Register Bank 0 at `0x00..=0x07`,
  8-level call stack at `0x08..=0x17`, Register Bank 1 at `0x18..=0x1F`, and scratchpad `0x20..=0xFF`)
- 256-byte External Data RAM (`MOVX A, @Ri` / `MOVX @Ri, A`)
- Complete 230-opcode execution engine (ALU, BCD `da a`, rotates, data movement, `xch`/`xchd`,
  `movp`/`movp3`, `jmp`/`call`/`ret`/`retr`/`jmpp`, conditional/bit/loop jumps, bank selects,
  ports `bus`/`p1`/`p2` and 4-bit expander ports `p4..p7`, 8-bit timer/counter with divide-by-32
  prescaler, and external/timer interrupt vectors `0x003` and `0x007`)
- Traps with `Trap::IllegalInstruction` on all 26 unassigned opcode bytes without advancing `PC`

## Compatibility

This crate is `#![no_std]` (with `alloc`) and implements `stratum_emu::Emulator`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.
