#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use stratum_emu::{LinearMemory, checked_u32};

pub use stratum_emu::{
    Architecture, EmuError, Emulator, Endianness, HaltReason, MemorySpace, PtrWidth, RunResult,
    StepStatus, TargetSpec, Trap,
};

const REGISTER_NAMES: &[&str] = &[
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
    "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26", "r27",
    "r28", "r29", "r30", "r31", "pc",
];

const GPR_NAMES: [&str; 32] = [
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
    "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26", "r27",
    "r28", "r29", "r30", "r31",
];

const fn sign_ext_u32(val: u32, bits: u32) -> u32 {
    let shift = 32 - bits;
    ((val << shift).cast_signed() >> shift).cast_unsigned()
}

fn gpr_index(name: &str) -> Option<usize> {
    GPR_NAMES
        .iter()
        .position(|&reg| reg.eq_ignore_ascii_case(name))
}

/// Clean-room `LatticeMico32` (`Lm32`) 32-bit big-endian RISC CPU emulator.
#[derive(Clone, Debug)]
pub struct Lm32 {
    /// 32 general-purpose registers (`r0` is hardwired to 0, `r28` = sp, `r29` = ra).
    pub regs: [u32; 32],
    /// Program counter.
    pub pc: u32,
    mem: LinearMemory,
}

impl Lm32 {
    /// Creates a new LM32 CPU with `mem_size` bytes of zeroed RAM.
    #[must_use]
    pub fn new(mem_size: usize) -> Self {
        Self {
            regs: [0u32; 32],
            pc: 0,
            mem: LinearMemory::new(mem_size, Endianness::Big),
        }
    }

    fn reg(&self, idx: usize) -> u32 {
        #[expect(clippy::indexing_slicing, reason = "register index masked to 0..32")]
        self.regs[idx & 31]
    }

    fn set_reg(&mut self, idx: usize, val: u32) {
        let i = idx & 31;
        if i != 0 {
            #[expect(clippy::indexing_slicing, reason = "register index masked to 0..32")]
            {
                self.regs[i] = val;
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        clippy::cast_possible_truncation,
        reason = "single LM32 opcode dispatch keeps 6-bit opcodes aligned with Stratum backend"
    )]
    fn step_inner(&mut self) -> Result<StepStatus, Trap> {
        let insn_pc = self.pc;
        let word = self.mem.read_u32(insn_pc)?;
        self.pc = insn_pc.wrapping_add(4);

        let op = word >> 26;
        let rx = ((word >> 21) & 31) as usize;
        let ry = ((word >> 16) & 31) as usize;
        let rz = ((word >> 11) & 31) as usize;
        let imm_u = word & 0xffff;
        let imm_s = sign_ext_u32(imm_u, 16);
        let vx = self.reg(rx);
        let vy = self.reg(ry);

        match op {
            0x2b => return Ok(StepStatus::Halted), // BREAK / SCALL -> halt
            // RRI
            0x00 => self.set_reg(ry, vx.wrapping_shr(imm_u & 31)), // SRUI
            0x01 => self.set_reg(ry, !(vx | imm_u)),               // NORI
            0x02 => self.set_reg(ry, vx.wrapping_mul(imm_s)),      // MULI
            0x05 => self.set_reg(
                ry,
                vx.cast_signed().wrapping_shr(imm_u & 31).cast_unsigned(),
            ), // SRI
            0x06 => self.set_reg(ry, vx ^ imm_u),                  // XORI
            0x08 => self.set_reg(ry, vx & imm_u),                  // ANDI
            0x09 => self.set_reg(ry, !(vx ^ imm_u)),               // XNORI
            0x0d => self.set_reg(ry, vx.wrapping_add(imm_s)),      // ADDI
            0x0e => self.set_reg(ry, vx | imm_u),                  // ORI
            0x0f => self.set_reg(ry, vx.wrapping_shl(imm_u & 31)), // SLI
            0x18 => self.set_reg(ry, vx & (imm_u << 16)),          // ANDHI
            0x1e => self.set_reg(ry, vx | (imm_u << 16)),          // ORHI
            0x19 => self.set_reg(ry, u32::from(vx == imm_s)),      // CMPEI
            0x1a => self.set_reg(ry, u32::from(vx.cast_signed() > imm_s.cast_signed())), // CMPGI
            0x1b => self.set_reg(ry, u32::from(vx.cast_signed() >= imm_s.cast_signed())), // CMPGEI
            0x1c => self.set_reg(ry, u32::from(vx >= imm_u)),      // CMPGEUI
            0x1d => self.set_reg(ry, u32::from(vx > imm_u)),       // CMPGUI
            0x1f => self.set_reg(ry, u32::from(vx != imm_s)),      // CMPNEI

            // RRR
            0x20 => self.set_reg(rz, vx.wrapping_shr(vy & 31)), // SRU
            0x21 => self.set_reg(rz, !(vx | vy)),               // NOR
            0x22 => self.set_reg(rz, vx.wrapping_mul(vy)),      // MUL
            0x23 => {
                let q = vx
                    .checked_div(vy)
                    .ok_or(Trap::DivisionByZero("lm32 divide by zero"))?;
                self.set_reg(rz, q);
            }
            0x25 => self.set_reg(rz, vx.cast_signed().wrapping_shr(vy & 31).cast_unsigned()), // SR
            0x26 => self.set_reg(rz, vx ^ vy),                                                // XOR
            0x27 => {
                if vy == 0 {
                    return Err(Trap::DivisionByZero("lm32 divide by zero"));
                }
                self.set_reg(
                    rz,
                    vx.cast_signed()
                        .wrapping_div(vy.cast_signed())
                        .cast_unsigned(),
                );
            }
            0x28 => self.set_reg(rz, vx & vy),    // AND
            0x29 => self.set_reg(rz, !(vx ^ vy)), // XNOR
            0x2c => self.set_reg(rz, i32::from((vx as u8).cast_signed()).cast_unsigned()), // SEXTB
            0x2d => self.set_reg(rz, vx.wrapping_add(vy)), // ADD
            0x2e => self.set_reg(rz, vx | vy),    // OR
            0x2f => self.set_reg(rz, vx.wrapping_shl(vy & 31)), // SL
            0x31 => {
                let r = vx
                    .checked_rem(vy)
                    .ok_or(Trap::DivisionByZero("lm32 divide by zero"))?;
                self.set_reg(rz, r);
            }
            0x32 => self.set_reg(rz, vx.wrapping_sub(vy)), // SUB
            0x35 => {
                if vy == 0 {
                    return Err(Trap::DivisionByZero("lm32 divide by zero"));
                }
                self.set_reg(
                    rz,
                    vx.cast_signed()
                        .wrapping_rem(vy.cast_signed())
                        .cast_unsigned(),
                );
            }
            0x37 => self.set_reg(rz, i32::from((vx as u16).cast_signed()).cast_unsigned()), // SEXTH
            0x39 => self.set_reg(rz, u32::from(vx == vy)),                                  // CMPE
            0x3a => self.set_reg(rz, u32::from(vx.cast_signed() > vy.cast_signed())),       // CMPG
            0x3b => self.set_reg(rz, u32::from(vx.cast_signed() >= vy.cast_signed())),      // CMPGE
            0x3c => self.set_reg(rz, u32::from(vx >= vy)), // CMPGEU
            0x3d => self.set_reg(rz, u32::from(vx > vy)),  // CMPGU
            0x3f => self.set_reg(rz, u32::from(vx != vy)), // CMPNE

            // Loads & Stores
            0x04 => {
                let v = i32::from(self.mem.read_u8(vx.wrapping_add(imm_s))?.cast_signed())
                    .cast_unsigned();
                self.set_reg(ry, v);
            }
            0x10 => self.set_reg(ry, u32::from(self.mem.read_u8(vx.wrapping_add(imm_s))?)),
            0x07 => {
                let v = i32::from(self.mem.read_u16(vx.wrapping_add(imm_s))?.cast_signed())
                    .cast_unsigned();
                self.set_reg(ry, v);
            }
            0x0b => self.set_reg(ry, u32::from(self.mem.read_u16(vx.wrapping_add(imm_s))?)),
            0x0a => self.set_reg(ry, self.mem.read_u32(vx.wrapping_add(imm_s))?),
            0x0c => self.mem.write_u8(vx.wrapping_add(imm_s), vy as u8)?,
            0x03 => self.mem.write_u16(vx.wrapping_add(imm_s), vy as u16)?,
            0x16 => self.mem.write_u32(vx.wrapping_add(imm_s), vy)?,

            // Branches & Calls
            0x30 => self.pc = vx, // B / RET
            0x38 => {
                let disp = sign_ext_u32(word & 0x03ff_ffff, 26).wrapping_shl(2);
                self.pc = insn_pc.wrapping_add(disp);
            }
            0x36 => {
                self.set_reg(29, self.pc);
                self.pc = vx;
            }
            0x3e => {
                let disp = sign_ext_u32(word & 0x03ff_ffff, 26).wrapping_shl(2);
                self.set_reg(29, self.pc);
                self.pc = insn_pc.wrapping_add(disp);
            }
            0x11..=0x15 | 0x17 => {
                let taken = match op {
                    0x11 => vx == vy,
                    0x12 => vx.cast_signed() > vy.cast_signed(),
                    0x13 => vx.cast_signed() >= vy.cast_signed(),
                    0x14 => vx >= vy,
                    0x15 => vx > vy,
                    _ => vx != vy,
                };
                if taken {
                    self.pc = insn_pc.wrapping_add(imm_s.wrapping_shl(2));
                }
            }

            _ => return Err(Trap::IllegalInstruction("illegal lm32 opcode")),
        }
        Ok(StepStatus::Continue)
    }
}

impl Emulator for Lm32 {
    fn target(&self) -> TargetSpec {
        TargetSpec::lm32()
    }

    fn pc(&self) -> u64 {
        u64::from(self.pc)
    }

    fn set_pc(&mut self, addr: u64) -> Result<(), EmuError> {
        self.pc = checked_u32(addr)?;
        Ok(())
    }

    fn register_names(&self) -> &'static [&'static str] {
        REGISTER_NAMES
    }

    fn read_reg(&self, name: &str) -> Result<u64, EmuError> {
        if name.eq_ignore_ascii_case("pc") {
            return Ok(u64::from(self.pc));
        }
        let Some(idx) = gpr_index(name) else {
            return Err(EmuError::UnknownRegister);
        };
        Ok(u64::from(self.reg(idx)))
    }

    fn write_reg(&mut self, name: &str, value: u64) -> Result<(), EmuError> {
        if name.eq_ignore_ascii_case("pc") {
            return self.set_pc(value);
        }
        let Some(idx) = gpr_index(name) else {
            return Err(EmuError::UnknownRegister);
        };
        let val = checked_u32(value)?;
        self.set_reg(idx, val);
        Ok(())
    }

    fn read_space(&self, space: MemorySpace, addr: u64, buf: &mut [u8]) -> Result<(), EmuError> {
        self.mem.read_checked(space, addr, buf)
    }

    fn write_space(&mut self, space: MemorySpace, addr: u64, data: &[u8]) -> Result<(), EmuError> {
        self.mem.write_checked(space, addr, data)
    }

    fn step(&mut self) -> StepStatus {
        match self.step_inner() {
            Ok(status) => status,
            Err(trap) => StepStatus::Trap(trap),
        }
    }

    fn reset(&mut self) {
        self.regs = [0u32; 32];
        self.pc = 0;
    }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::vec::Vec;

    use super::*;

    fn be32(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_be_bytes()).collect()
    }

    fn lm_rrr(op: u32, rx: u32, ry: u32, rz: u32) -> u32 {
        (op << 26) | (rx << 21) | (ry << 16) | (rz << 11)
    }

    fn lm_rri(op: u32, rx: u32, ry: u32, imm: u16) -> u32 {
        (op << 26) | (rx << 21) | (ry << 16) | u32::from(imm)
    }

    #[test]
    #[expect(clippy::too_many_lines, reason = "comprehensive LM32 ISA test")]
    fn lm32_factorial_and_full_isa() {
        let mut cpu = Lm32::new(4096);
        let prog = be32(&[
            lm_rri(0x0d, 0, 1, 6),     // 0x00: addi r1, r0, 6
            (0x3e << 26) | 4,          // 0x04: calli +4 words -> 0x14
            lm_rri(0x16, 0, 2, 0x200), // 0x08: sw (r0+0x200), r2
            (0x38 << 26) | 1,          // 0x0c: bi +1 -> 0x10
            0xac00_0002,               // 0x10: break
            // fact at 0x14:
            lm_rri(0x0d, 0, 2, 1), // 0x14: r2 = 1
            // loop 0x18:
            lm_rrr(0x22, 2, 1, 2),                       // 0x18: mul r2, r2, r1
            lm_rri(0x0d, 1, 1, (-1i16).cast_unsigned()), // 0x1c: addi r1, r1, -1
            lm_rri(0x17, 1, 0, (-2i16).cast_unsigned()), // 0x20: bne r1, r0, -2 -> 0x18
            lm_rrr(0x30, 29, 0, 0),                      // 0x24: b r29 (ret)
        ]);
        assert_eq!(cpu.load_program(0, &prog), Ok(()));
        assert_eq!(cpu.run(200).reason, HaltReason::Halted);
        assert_eq!(cpu.regs[2], 720);
        assert_eq!(cpu.read_u32(0x200), Ok(720));

        // Exercise remaining LM32 ops
        let mut c2 = Lm32::new(1024);
        let p2 = be32(&[
            lm_rri(0x0d, 0, 0, 1), // write r0 ignored
            lm_rri(0x0d, 0, 1, 20),
            lm_rri(0x0d, 0, 2, 3),
            lm_rri(0x00, 1, 3, 1),
            lm_rri(0x01, 1, 3, 1),
            lm_rri(0x02, 1, 3, 2),
            lm_rri(0x05, 1, 3, 1),
            lm_rri(0x06, 1, 3, 5),
            lm_rri(0x08, 1, 3, 0xff),
            lm_rri(0x09, 1, 3, 1),
            lm_rri(0x0e, 1, 3, 1),
            lm_rri(0x0f, 1, 3, 1),
            lm_rri(0x18, 1, 3, 1),
            lm_rri(0x1e, 1, 3, 1),
            lm_rri(0x19, 1, 3, 20),
            lm_rri(0x1a, 1, 3, 10),
            lm_rri(0x1b, 1, 3, 20),
            lm_rri(0x1c, 1, 3, 20),
            lm_rri(0x1d, 1, 3, 10),
            lm_rri(0x1f, 1, 3, 10),
            lm_rrr(0x20, 1, 2, 4),
            lm_rrr(0x21, 1, 2, 4),
            lm_rrr(0x23, 1, 2, 4),
            lm_rrr(0x25, 1, 2, 4),
            lm_rrr(0x26, 1, 2, 4),
            lm_rrr(0x27, 1, 2, 4),
            lm_rrr(0x28, 1, 2, 4),
            lm_rrr(0x29, 1, 2, 4),
            lm_rrr(0x2c, 1, 4, 4),
            lm_rrr(0x2d, 1, 2, 4),
            lm_rrr(0x2e, 1, 2, 4),
            lm_rrr(0x2f, 1, 2, 4),
            lm_rrr(0x31, 1, 2, 4),
            lm_rrr(0x32, 1, 2, 4),
            lm_rrr(0x35, 1, 2, 4),
            lm_rrr(0x37, 1, 4, 4),
            lm_rrr(0x39, 1, 2, 4),
            lm_rrr(0x3a, 1, 2, 4),
            lm_rrr(0x3b, 1, 2, 4),
            lm_rrr(0x3c, 1, 2, 4),
            lm_rrr(0x3d, 1, 2, 4),
            lm_rrr(0x3f, 1, 2, 4),
            lm_rri(0x0c, 0, 1, 0x200), // sb
            lm_rri(0x03, 0, 1, 0x204), // sh
            lm_rri(0x04, 0, 5, 0x200), // lb
            lm_rri(0x10, 0, 5, 0x200), // lbu
            lm_rri(0x07, 0, 5, 0x204), // lh
            lm_rri(0x0b, 0, 5, 0x204), // lhu
            lm_rri(0x0a, 0, 5, 0x200), // lw
            lm_rri(0x11, 1, 2, 1),     // be (not taken)
            lm_rri(0x12, 1, 2, 1),     // bg (taken +1)
            lm_rri(0x13, 1, 2, 1),     // bge
            lm_rri(0x14, 1, 2, 1),     // bgeu
            lm_rri(0x15, 1, 2, 1),     // bgu
            lm_rri(0x0d, 0, 6, 228),   // addr of break
            lm_rrr(0x36, 6, 0, 0),     // call r6 -> 228
            0xac00_0002,               // 224
            0xac00_0002,               // 228: break
        ]);
        assert_eq!(c2.load_program(0, &p2), Ok(()));
        assert_eq!(c2.run(200).reason, HaltReason::Halted);

        // Traps & StepLimit
        for (word, expected) in [
            (
                lm_rrr(0x23, 1, 0, 2),
                Trap::DivisionByZero("lm32 divide by zero"),
            ),
            (
                lm_rrr(0x27, 1, 0, 2),
                Trap::DivisionByZero("lm32 divide by zero"),
            ),
            (
                lm_rrr(0x31, 1, 0, 2),
                Trap::DivisionByZero("lm32 divide by zero"),
            ),
            (
                lm_rrr(0x35, 1, 0, 2),
                Trap::DivisionByZero("lm32 divide by zero"),
            ),
            (0x9000_0000, Trap::IllegalInstruction("illegal lm32 opcode")),
            (
                lm_rri(0x04, 0, 1, 0x2000),
                Trap::MemoryOutOfBounds("memory address out of bounds"),
            ),
            (
                lm_rri(0x10, 0, 1, 0x2000),
                Trap::MemoryOutOfBounds("memory address out of bounds"),
            ),
            (
                lm_rri(0x07, 0, 1, 0x2000),
                Trap::MemoryOutOfBounds("memory address out of bounds"),
            ),
            (
                lm_rri(0x0b, 0, 1, 0x2000),
                Trap::MemoryOutOfBounds("memory address out of bounds"),
            ),
            (
                lm_rri(0x0a, 0, 1, 0x2000),
                Trap::MemoryOutOfBounds("memory address out of bounds"),
            ),
            (
                lm_rri(0x0c, 0, 1, 0x2000),
                Trap::MemoryOutOfBounds("memory address out of bounds"),
            ),
            (
                lm_rri(0x03, 0, 1, 0x2000),
                Trap::MemoryOutOfBounds("memory address out of bounds"),
            ),
            (
                lm_rri(0x16, 0, 1, 0x2000),
                Trap::MemoryOutOfBounds("memory address out of bounds"),
            ),
        ] {
            let mut b = Lm32::new(64);
            assert_eq!(b.load_program(0, &be32(&[word])), Ok(()));
            assert_eq!(
                b.run(5),
                RunResult {
                    reason: HaltReason::Trap(expected),
                    steps: 1,
                }
            );
        }
        let mut oob = Lm32::new(4);
        oob.pc = 100;
        assert_eq!(
            oob.run(5),
            RunResult {
                reason: HaltReason::Trap(Trap::MemoryOutOfBounds("memory address out of bounds")),
                steps: 1,
            }
        );

        let mut inf = Lm32::new(16);
        assert_eq!(inf.load_program(0, &be32(&[0x38 << 26])), Ok(())); // bi 0 (loop to self)
        assert_eq!(
            inf.run(5),
            RunResult {
                reason: HaltReason::StepLimit,
                steps: 5,
            }
        );
    }

    #[test]
    fn lm32_emulator_trait_contract() {
        let mut emu: Box<dyn Emulator> = Box::new(Lm32::new(256));
        assert_eq!(emu.target(), TargetSpec::lm32());
        assert_eq!(emu.pc(), 0);
        assert_eq!(emu.set_pc(0x10), Ok(()));
        assert_eq!(emu.pc(), 0x10);
        assert_eq!(
            emu.set_pc(0x1_0000_0000),
            Err(EmuError::ValueOutOfRange {
                value: 0x1_0000_0000,
                max: 0xffff_ffff,
            })
        );

        let names = emu.register_names();
        assert_eq!(names.len(), 33);
        assert_eq!(names.first().copied(), Some("r0"));
        assert_eq!(names.last().copied(), Some("pc"));

        // Case-insensitive GPR & PC access + overflow & unknown register errors
        assert_eq!(emu.write_reg("R7", 0xcafe_babe), Ok(()));
        assert_eq!(emu.read_reg("r7"), Ok(0xcafe_babe));
        assert_eq!(emu.write_reg("PC", 0x20), Ok(()));
        assert_eq!(emu.read_reg("pc"), Ok(0x20));
        assert_eq!(
            emu.write_reg("r7", 0x1_0000_0000),
            Err(EmuError::ValueOutOfRange {
                value: 0x1_0000_0000,
                max: 0xffff_ffff,
            })
        );
        assert_eq!(emu.read_reg("r32"), Err(EmuError::UnknownRegister));
        assert_eq!(emu.write_reg("sp", 1), Err(EmuError::UnknownRegister));

        // r0 is hardwired to zero: valid write is a no-op, overflow still fails
        assert_eq!(emu.write_reg("r0", 0x5678), Ok(()));
        assert_eq!(emu.read_reg("R0"), Ok(0));
        assert_eq!(
            emu.write_reg("R0", 0x1_0000_0000),
            Err(EmuError::ValueOutOfRange {
                value: 0x1_0000_0000,
                max: 0xffff_ffff,
            })
        );

        // Unified MemorySpace::Code and MemorySpace::Data
        let prog = be32(&[lm_rri(0x0d, 0, 1, 9), 0xac00_0002]);
        assert_eq!(emu.write_space(MemorySpace::Code, 0, &prog), Ok(()));
        let mut buf = [0u8; 8];
        assert_eq!(emu.read_space(MemorySpace::Data, 0, &mut buf), Ok(()));
        assert_eq!(buf.as_slice(), prog.as_slice());
        assert_eq!(
            emu.write_space(MemorySpace::Data, 0x80, &[0x11, 0x22]),
            Ok(())
        );
        let mut d = [0u8; 2];
        assert_eq!(emu.read_space(MemorySpace::Code, 0x80, &mut d), Ok(()));
        assert_eq!(d, [0x11, 0x22]);
        assert!(emu.read_space(MemorySpace::Data, 252, &mut buf).is_err());

        // step(), run(), and reset() preserving loaded memory
        assert_eq!(emu.set_pc(0), Ok(()));
        assert_eq!(emu.step(), StepStatus::Continue);
        assert_eq!(emu.read_reg("r1"), Ok(9));
        assert_eq!(emu.step(), StepStatus::Halted);

        emu.reset();
        assert_eq!(emu.pc(), 0);
        assert_eq!(emu.read_reg("r1"), Ok(0));
        assert_eq!(emu.read_reg("r7"), Ok(0));
        assert_eq!(
            emu.run(10),
            RunResult {
                reason: HaltReason::Halted,
                steps: 2,
            }
        );
        assert_eq!(emu.read_reg("r1"), Ok(9));
    }
}
