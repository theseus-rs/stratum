#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use stratum_emu::{LinearMemory, checked_u8, checked_u32};

pub use stratum_emu::{
    Architecture, EmuError, Emulator, Endianness, HaltReason, MemorySpace, PtrWidth, RunResult,
    StepStatus, TargetSpec, Trap,
};

const CC_EQ: u8 = 0x01;
const CC_LT: u8 = 0x02;
const CC_GT: u8 = 0x04;
const CC_LTU: u8 = 0x08;
const CC_GTU: u8 = 0x10;

const REGISTER_NAMES: &[&str] = &[
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
    "r15", "cc", "pc",
];

const GPR_NAMES: [&str; 16] = [
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
    "r15",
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

/// Clean-room Moxie 32-bit big-endian RISC CPU emulator.
#[derive(Clone, Debug)]
pub struct Moxie {
    /// 16 registers (`r0` = `$fp`, `r1` = `$sp`, `r2..r15` = `$r0..$r13`).
    pub regs: [u32; 16],
    /// Condition code register set by `CMP`.
    pub cc: u8,
    /// Program counter.
    pub pc: u32,
    mem: LinearMemory,
}

impl Moxie {
    /// Creates a new Moxie CPU with `mem_size` bytes of zeroed RAM.
    #[must_use]
    pub fn new(mem_size: usize) -> Self {
        Self {
            regs: [0u32; 16],
            cc: 0,
            pc: 0,
            mem: LinearMemory::new(mem_size, Endianness::Big),
        }
    }

    fn reg(&self, idx: usize) -> u32 {
        #[expect(clippy::indexing_slicing, reason = "register index masked to 0..16")]
        self.regs[idx & 15]
    }

    fn set_reg(&mut self, idx: usize, val: u32) {
        #[expect(clippy::indexing_slicing, reason = "register index masked to 0..16")]
        {
            self.regs[idx & 15] = val;
        }
    }

    fn fetch_u16(&mut self) -> Result<u16, Trap> {
        let v = self.mem.read_u16(self.pc)?;
        self.pc = self.pc.wrapping_add(2);
        Ok(v)
    }

    fn fetch_u32(&mut self) -> Result<u32, Trap> {
        let v = self.mem.read_u32(self.pc)?;
        self.pc = self.pc.wrapping_add(4);
        Ok(v)
    }

    fn push_frame(&mut self, ret_pc: u32) -> Result<(), Trap> {
        let sp = self.regs[1].wrapping_sub(4);
        self.mem.write_u32(sp, ret_pc)?;
        let sp2 = sp.wrapping_sub(4);
        self.mem.write_u32(sp2, self.regs[0])?;
        self.regs[1] = sp2;
        self.regs[0] = sp2;
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        clippy::cast_possible_truncation,
        reason = "single Moxie form 1/2/3 dispatch matches Stratum Moxie backend"
    )]
    fn step_inner(&mut self) -> Result<StepStatus, Trap> {
        let word = self.fetch_u16()?;

        // Form 3: PC-relative conditional branches (bits 15..14 == 11)
        if (word & 0xc000) == 0xc000 {
            let op = (word >> 10) & 0x0f;
            let taken = match op {
                0 => (self.cc & CC_EQ) != 0,
                1 => (self.cc & CC_EQ) == 0,
                2 => (self.cc & CC_LT) != 0,
                3 => (self.cc & CC_GT) != 0,
                4 => (self.cc & CC_LTU) != 0,
                5 => (self.cc & CC_GTU) != 0,
                6 => (self.cc & (CC_GT | CC_EQ)) != 0,
                7 => (self.cc & (CC_LT | CC_EQ)) != 0,
                8 => (self.cc & (CC_GTU | CC_EQ)) != 0,
                9 => (self.cc & (CC_LTU | CC_EQ)) != 0,
                _ => return Err(Trap::IllegalInstruction("illegal moxie branch opcode")),
            };
            if taken {
                let disp = sign_ext_u32(u32::from(word & 0x03ff), 10).wrapping_shl(1);
                self.pc = self.pc.wrapping_add(disp);
            }
            return Ok(StepStatus::Continue);
        }

        // Form 2: INC / DEC (bits 15..14 == 10)
        if (word & 0xc000) == 0x8000 {
            let op = (word >> 12) & 0x03;
            let a = usize::from((word >> 8) & 0x0f);
            let imm = u32::from(word & 0xff);
            match op {
                0 => self.set_reg(a, self.reg(a).wrapping_add(imm)),
                1 => self.set_reg(a, self.reg(a).wrapping_sub(imm)),
                _ => return Err(Trap::IllegalInstruction("illegal moxie form2 opcode")),
            }
            return Ok(StepStatus::Continue);
        }

        // Form 1 (bit 15 == 0)
        let op = word >> 8;
        let a = usize::from((word >> 4) & 0x0f);
        let b = usize::from(word & 0x0f);
        let va = self.reg(a);
        let vb = self.reg(b);

        match op {
            0x01 => {
                let imm = self.fetch_u32()?;
                self.set_reg(a, imm);
            }
            0x02 => self.set_reg(a, vb),
            0x03 => {
                let target = self.fetch_u32()?;
                self.push_frame(self.pc)?;
                self.pc = target;
            }
            0x04 => {
                let sp = self.regs[0];
                let old_fp = self.mem.read_u32(sp)?;
                let ret_pc = self.mem.read_u32(sp.wrapping_add(4))?;
                self.regs[0] = old_fp;
                self.regs[1] = sp.wrapping_add(8);
                self.pc = ret_pc;
            }
            0x05 => self.set_reg(a, va.wrapping_add(vb)),
            0x06 => {
                let sp = va.wrapping_sub(4);
                self.mem.write_u32(sp, vb)?;
                self.set_reg(a, sp);
            }
            0x07 => {
                let v = self.mem.read_u32(va)?;
                self.set_reg(b, v);
                self.set_reg(a, va.wrapping_add(4));
            }
            0x08 => {
                let addr = self.fetch_u32()?;
                self.set_reg(a, self.mem.read_u32(addr)?);
            }
            0x09 => {
                let addr = self.fetch_u32()?;
                self.mem.write_u32(addr, va)?;
            }
            0x0a => self.set_reg(a, self.mem.read_u32(vb)?),
            0x0b => self.mem.write_u32(va, vb)?,
            0x0c => {
                let disp = i32::from(self.fetch_u16()?.cast_signed()).cast_unsigned();
                self.set_reg(a, self.mem.read_u32(vb.wrapping_add(disp))?);
            }
            0x0d => {
                let disp = i32::from(self.fetch_u16()?.cast_signed()).cast_unsigned();
                self.mem.write_u32(va.wrapping_add(disp), vb)?;
            }
            0x0e => {
                let mut cc = 0u8;
                if va == vb {
                    cc |= CC_EQ;
                }
                if va.cast_signed() < vb.cast_signed() {
                    cc |= CC_LT;
                }
                if va.cast_signed() > vb.cast_signed() {
                    cc |= CC_GT;
                }
                if va < vb {
                    cc |= CC_LTU;
                }
                if va > vb {
                    cc |= CC_GTU;
                }
                self.cc = cc;
            }
            0x0f => {} // NOP
            0x10 => self.set_reg(a, i32::from((vb as u8).cast_signed()).cast_unsigned()),
            0x11 => self.set_reg(a, i32::from((vb as u16).cast_signed()).cast_unsigned()),
            0x12 => self.set_reg(a, vb & 0xff),
            0x13 => self.set_reg(a, vb & 0xffff),
            0x19 => {
                self.push_frame(self.pc)?;
                self.pc = va;
            }
            0x1a => self.pc = self.fetch_u32()?,
            0x1b => {
                let imm = self.fetch_u32()?;
                self.set_reg(a, imm & 0xff);
            }
            0x1c => self.set_reg(a, u32::from(self.mem.read_u8(vb)?)),
            0x1d => {
                let addr = self.fetch_u32()?;
                self.set_reg(a, u32::from(self.mem.read_u8(addr)?));
            }
            0x1e => self.mem.write_u8(va, vb as u8)?,
            0x1f => {
                let addr = self.fetch_u32()?;
                self.mem.write_u8(addr, va as u8)?;
            }
            0x20 => {
                let imm = self.fetch_u32()?;
                self.set_reg(a, imm & 0xffff);
            }
            0x21 => self.set_reg(a, u32::from(self.mem.read_u16(vb)?)),
            0x22 => {
                let addr = self.fetch_u32()?;
                self.set_reg(a, u32::from(self.mem.read_u16(addr)?));
            }
            0x23 => self.mem.write_u16(va, vb as u16)?,
            0x24 => {
                let addr = self.fetch_u32()?;
                self.mem.write_u16(addr, va as u16)?;
            }
            0x25 => self.pc = va,
            0x26 => self.set_reg(a, va & vb),
            0x27 => self.set_reg(a, va.wrapping_shr(vb & 31)),
            0x28 => self.set_reg(a, va.wrapping_shl(vb & 31)),
            0x29 => self.set_reg(a, va.wrapping_sub(vb)),
            0x2a => self.set_reg(a, 0u32.wrapping_sub(vb)),
            0x2b => self.set_reg(a, va | vb),
            0x2c => self.set_reg(a, !vb),
            0x2d => self.set_reg(a, va.cast_signed().wrapping_shr(vb & 31).cast_unsigned()),
            0x2e => self.set_reg(a, va ^ vb),
            0x2f => self.set_reg(a, va.wrapping_mul(vb)),
            0x30 => {
                let _ = self.fetch_u32()?;
                return Ok(StepStatus::Halted);
            }
            0x31 => {
                if vb == 0 {
                    return Err(Trap::DivisionByZero("moxie divide by zero"));
                }
                self.set_reg(
                    a,
                    va.cast_signed()
                        .wrapping_div(vb.cast_signed())
                        .cast_unsigned(),
                );
            }
            0x32 => {
                let q = va
                    .checked_div(vb)
                    .ok_or(Trap::DivisionByZero("moxie divide by zero"))?;
                self.set_reg(a, q);
            }
            0x33 => {
                if vb == 0 {
                    return Err(Trap::DivisionByZero("moxie divide by zero"));
                }
                self.set_reg(
                    a,
                    va.cast_signed()
                        .wrapping_rem(vb.cast_signed())
                        .cast_unsigned(),
                );
            }
            0x34 => {
                let r = va
                    .checked_rem(vb)
                    .ok_or(Trap::DivisionByZero("moxie divide by zero"))?;
                self.set_reg(a, r);
            }
            0x35 => return Ok(StepStatus::Halted), // BRK -> halt
            0x36 => {
                let disp = i32::from(self.fetch_u16()?.cast_signed()).cast_unsigned();
                self.set_reg(a, u32::from(self.mem.read_u8(vb.wrapping_add(disp))?));
            }
            0x37 => {
                let disp = i32::from(self.fetch_u16()?.cast_signed()).cast_unsigned();
                self.mem.write_u8(va.wrapping_add(disp), vb as u8)?;
            }
            0x38 => {
                let disp = i32::from(self.fetch_u16()?.cast_signed()).cast_unsigned();
                self.set_reg(a, u32::from(self.mem.read_u16(vb.wrapping_add(disp))?));
            }
            0x39 => {
                let disp = i32::from(self.fetch_u16()?.cast_signed()).cast_unsigned();
                self.mem.write_u16(va.wrapping_add(disp), vb as u16)?;
            }
            _ => return Err(Trap::IllegalInstruction("illegal moxie opcode")),
        }
        Ok(StepStatus::Continue)
    }
}

impl Emulator for Moxie {
    fn target(&self) -> TargetSpec {
        TargetSpec::moxie()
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
        if name.eq_ignore_ascii_case("cc") {
            return Ok(u64::from(self.cc));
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
        if name.eq_ignore_ascii_case("cc") {
            self.cc = checked_u8(value)?;
            return Ok(());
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
        self.regs = [0u32; 16];
        self.cc = 0;
        self.pc = 0;
    }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::vec::Vec;

    use super::*;

    fn mx1(op: u16, a: u16, b: u16) -> [u8; 2] {
        ((op << 8) | (a << 4) | b).to_be_bytes()
    }

    fn mx2(op: u16, a: u16, v: u8) -> [u8; 2] {
        (0x8000 | (op << 12) | (a << 8) | u16::from(v)).to_be_bytes()
    }

    fn mx3(op: u16, disp_words: i16) -> [u8; 2] {
        (0xc000 | (op << 10) | (disp_words.cast_unsigned() & 0x03ff)).to_be_bytes()
    }

    #[test]
    #[expect(clippy::too_many_lines, reason = "comprehensive Moxie ISA test")]
    fn moxie_subroutine_and_full_isa() {
        let mut cpu = Moxie::new(4096);
        cpu.regs[1] = 0x0f00; // $sp
        let mut main = Vec::new();
        main.extend_from_slice(&mx1(0x01, 2, 0)); // ldi.l r2, 10
        main.extend_from_slice(&10u32.to_be_bytes());
        main.extend_from_slice(&mx1(0x03, 0, 0)); // jsra 0x0040
        main.extend_from_slice(&0x0040u32.to_be_bytes());
        main.extend_from_slice(&mx1(0x09, 3, 0)); // sta.l 0x0200, r3
        main.extend_from_slice(&0x0200u32.to_be_bytes());
        main.extend_from_slice(&mx1(0x35, 0, 0)); // brk

        // Sum 1..=r2 into r3 at 0x0040 using INC/DEC/CMP/BNE/RET
        let mut sub = Vec::new();
        sub.extend_from_slice(&mx1(0x01, 3, 0)); // ldi.l r3, 0
        sub.extend_from_slice(&0u32.to_be_bytes());
        sub.extend_from_slice(&mx1(0x01, 4, 0)); // ldi.l r4, 0
        sub.extend_from_slice(&0u32.to_be_bytes());
        // loop at offset 12 (0x004C):
        sub.extend_from_slice(&mx1(0x05, 3, 2)); // add r3, r2
        sub.extend_from_slice(&mx2(0x01, 2, 1)); // dec r2, 1
        sub.extend_from_slice(&mx1(0x0e, 2, 4)); // cmp r2, r4
        sub.extend_from_slice(&mx3(0x01, -4)); // bne -4 words -> 0x004C
        sub.extend_from_slice(&mx1(0x04, 0, 0)); // ret

        assert_eq!(cpu.load_program(0, &main), Ok(()));
        assert_eq!(cpu.load_program(0x40, &sub), Ok(()));
        assert_eq!(cpu.run(200).reason, HaltReason::Halted);
        assert_eq!(cpu.regs[3], 55);
        assert_eq!(cpu.read_u32(0x0200), Ok(55));

        // Cover remaining Moxie ops
        let mut c2 = Moxie::new(4096);
        c2.regs[1] = 0x0f00;
        let mut p = Vec::new();
        p.extend_from_slice(&mx1(0x0f, 0, 0)); // nop
        p.extend_from_slice(&mx1(0x01, 2, 0)); // r2 = 20
        p.extend_from_slice(&20u32.to_be_bytes());
        p.extend_from_slice(&mx1(0x01, 3, 0)); // r3 = 3
        p.extend_from_slice(&3u32.to_be_bytes());
        p.extend_from_slice(&mx1(0x02, 4, 2)); // mov r4, r2
        p.extend_from_slice(&mx2(0x00, 4, 5)); // inc r4, 5
        p.extend_from_slice(&mx1(0x06, 1, 4)); // push sp, r4
        p.extend_from_slice(&mx1(0x07, 1, 5)); // pop sp, r5
        p.extend_from_slice(&mx1(0x01, 6, 0)); // r6 = 0x0300 (ptr)
        p.extend_from_slice(&0x0300u32.to_be_bytes());
        p.extend_from_slice(&mx1(0x0b, 6, 5)); // st.l (r6), r5
        p.extend_from_slice(&mx1(0x0a, 7, 6)); // ld.l r7, (r6)
        p.extend_from_slice(&mx1(0x08, 7, 0)); // lda.l r7, 0x0300
        p.extend_from_slice(&0x0300u32.to_be_bytes());
        p.extend_from_slice(&mx1(0x0d, 6, 5)); // sto.l 4(r6), r5
        p.extend_from_slice(&4u16.to_be_bytes());
        p.extend_from_slice(&mx1(0x0c, 7, 6)); // ldo.l r7, 4(r6)
        p.extend_from_slice(&4u16.to_be_bytes());
        p.extend_from_slice(&mx1(0x1b, 8, 0)); // ldi.b r8, 0x80
        p.extend_from_slice(&0x80u32.to_be_bytes());
        p.extend_from_slice(&mx1(0x1e, 6, 8)); // st.b
        p.extend_from_slice(&mx1(0x1c, 8, 6)); // ld.b
        p.extend_from_slice(&mx1(0x1f, 8, 0)); // sta.b 0x0310
        p.extend_from_slice(&0x0310u32.to_be_bytes());
        p.extend_from_slice(&mx1(0x1d, 8, 0)); // lda.b 0x0310
        p.extend_from_slice(&0x0310u32.to_be_bytes());
        p.extend_from_slice(&mx1(0x37, 6, 8)); // sto.b
        p.extend_from_slice(&8u16.to_be_bytes());
        p.extend_from_slice(&mx1(0x36, 8, 6)); // ldo.b
        p.extend_from_slice(&8u16.to_be_bytes());
        p.extend_from_slice(&mx1(0x20, 8, 0)); // ldi.s
        p.extend_from_slice(&0x8001u32.to_be_bytes());
        p.extend_from_slice(&mx1(0x23, 6, 8)); // st.s
        p.extend_from_slice(&mx1(0x21, 8, 6)); // ld.s
        p.extend_from_slice(&mx1(0x24, 8, 0)); // sta.s
        p.extend_from_slice(&0x0312u32.to_be_bytes());
        p.extend_from_slice(&mx1(0x22, 8, 0)); // lda.s
        p.extend_from_slice(&0x0312u32.to_be_bytes());
        p.extend_from_slice(&mx1(0x39, 6, 8)); // sto.s
        p.extend_from_slice(&10u16.to_be_bytes());
        p.extend_from_slice(&mx1(0x38, 8, 6)); // ldo.s
        p.extend_from_slice(&10u16.to_be_bytes());
        // Ext, logic, shifts, arithmetic
        for op in [
            0x10u16, 0x11, 0x12, 0x13, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
            0x31, 0x32, 0x33, 0x34,
        ] {
            p.extend_from_slice(&mx1(op, 2, 3));
        }
        // CMP (lt/gt/eq/ltu/gtu) and all 10 Form 3 branches
        p.extend_from_slice(&mx1(0x01, 9, 0));
        p.extend_from_slice(&(-5i32).cast_unsigned().to_be_bytes());
        p.extend_from_slice(&mx1(0x0e, 9, 3)); // -5 vs 3 -> LT & GTU
        p.extend_from_slice(&mx1(0x0e, 3, 9)); // 3 vs -5 -> GT & LTU
        for bop in 0..=9u16 {
            p.extend_from_slice(&mx3(bop, 0));
        }
        // JSR reg -> 0x0500 (RET), JMP reg -> 0x0510, JMPA -> 0x0520 -> SWI
        p.extend_from_slice(&mx1(0x01, 10, 0));
        p.extend_from_slice(&0x0500u32.to_be_bytes());
        p.extend_from_slice(&mx1(0x19, 10, 0)); // jsr r10
        p.extend_from_slice(&mx1(0x01, 11, 0));
        p.extend_from_slice(&0x0510u32.to_be_bytes());
        p.extend_from_slice(&mx1(0x25, 11, 0)); // jmp r11
        assert_eq!(c2.load_program(0, &p), Ok(()));
        assert_eq!(c2.load_program(0x0500, &mx1(0x04, 0, 0)), Ok(())); // ret
        let mut j = Vec::new();
        j.extend_from_slice(&mx1(0x1a, 0, 0)); // jmpa 0x0520
        j.extend_from_slice(&0x0520u32.to_be_bytes());
        assert_eq!(c2.load_program(0x0510, &j), Ok(()));
        let mut s = Vec::new();
        s.extend_from_slice(&mx1(0x30, 0, 0)); // swi 0
        s.extend_from_slice(&0u32.to_be_bytes());
        assert_eq!(c2.load_program(0x0520, &s), Ok(()));
        assert_eq!(c2.run(200).reason, HaltReason::Halted);

        // Traps & StepLimit
        let moxie_traps: &[(&[u8], Trap)] = &[
            (
                &mx3(15, 0),
                Trap::IllegalInstruction("illegal moxie branch opcode"),
            ),
            (
                &mx2(3, 0, 0),
                Trap::IllegalInstruction("illegal moxie form2 opcode"),
            ),
            (
                &mx1(0x3f, 0, 0),
                Trap::IllegalInstruction("illegal moxie opcode"),
            ),
            (
                &mx1(0x31, 2, 3),
                Trap::DivisionByZero("moxie divide by zero"),
            ),
            (
                &mx1(0x32, 2, 3),
                Trap::DivisionByZero("moxie divide by zero"),
            ),
            (
                &mx1(0x33, 2, 3),
                Trap::DivisionByZero("moxie divide by zero"),
            ),
            (
                &mx1(0x34, 2, 3),
                Trap::DivisionByZero("moxie divide by zero"),
            ),
            (
                &mx1(0x01, 2, 0),
                Trap::MemoryOutOfBounds("memory address out of bounds"),
            ), // truncated imm32
            (
                &mx1(0x0c, 2, 3),
                Trap::MemoryOutOfBounds("memory address out of bounds"),
            ), // truncated imm16
        ];
        for &(bytes, expected) in moxie_traps {
            let mut b = Moxie::new(bytes.len());
            assert_eq!(b.load_program(0, bytes), Ok(()));
            assert_eq!(
                b.run(5),
                RunResult {
                    reason: HaltReason::Trap(expected),
                    steps: 1,
                }
            );
        }

        // OOB memory accesses for Moxie load/store/push/pop/ret/frame
        let oob_ops: &[(&[u8], u32)] = &[
            (&mx1(0x03, 0, 0), 0),      // jsra truncated
            (&mx1(0x19, 2, 0), 0),      // jsr push_frame sp=0 wraps to 0xfffffffc
            (&mx1(0x04, 0, 0), 0x1000), // ret fp out of bounds
            (&mx1(0x06, 1, 2), 0),      // push sp=0 wraps
            (&mx1(0x07, 1, 2), 0x1000), // pop
            (&mx1(0x0a, 2, 1), 0x1000), // ld.l
            (&mx1(0x0b, 1, 2), 0x1000), // st.l
            (&mx1(0x1c, 2, 1), 0x1000), // ld.b
            (&mx1(0x1e, 1, 2), 0x1000), // st.b
            (&mx1(0x21, 2, 1), 0x1000), // ld.s
            (&mx1(0x23, 1, 2), 0x1000), // st.s
            (&mx1(0x08, 2, 0), 0),      // lda.l truncated
            (&mx1(0x09, 2, 0), 0),      // sta.l truncated
            (&mx1(0x1a, 0, 0), 0),      // jmpa truncated
            (&mx1(0x1b, 2, 0), 0),      // ldi.b truncated
            (&mx1(0x1d, 2, 0), 0),      // lda.b truncated
            (&mx1(0x1f, 2, 0), 0),      // sta.b truncated
            (&mx1(0x20, 2, 0), 0),      // ldi.s truncated
            (&mx1(0x22, 2, 0), 0),      // lda.s truncated
            (&mx1(0x24, 2, 0), 0),      // sta.s truncated
            (&mx1(0x30, 0, 0), 0),      // swi truncated
            (&mx1(0x0d, 1, 2), 0),      // sto.l truncated
            (&mx1(0x36, 2, 1), 0),      // ldo.b truncated
            (&mx1(0x37, 1, 2), 0),      // sto.b truncated
            (&mx1(0x38, 2, 1), 0),      // ldo.s truncated
            (&mx1(0x39, 1, 2), 0),      // sto.s truncated
        ];
        for &(bytes, r1) in oob_ops {
            let mut b = Moxie::new(bytes.len());
            assert_eq!(b.load_program(0, bytes), Ok(()));
            b.regs[0] = r1;
            b.regs[1] = r1;
            assert_eq!(
                b.run(5),
                RunResult {
                    reason: HaltReason::Trap(Trap::MemoryOutOfBounds(
                        "memory address out of bounds"
                    )),
                    steps: 1,
                }
            );
        }

        // Also cover second write/read failure in push_frame, ret, lda/sta/ldo/sto
        for (bytes, r0, r1) in [
            ([0x03, 0x00, 0x00, 0x00, 0x00, 0x00].as_slice(), 0, 4u32), // jsra: 1st write ok (sp=0), 2nd write OOB (sp=-4)!
            ([0x04, 0x00, 0x00, 0x00, 0x00, 0x00].as_slice(), 2, 2u32), // ret: 1st read ok, 2nd read OOB!
            ([0x08, 0x20, 0x00, 0x00, 0x10, 0x00].as_slice(), 0, 0u32), // lda.l OOB
            ([0x09, 0x20, 0x00, 0x00, 0x10, 0x00].as_slice(), 0, 0u32), // sta.l OOB
            ([0x0c, 0x21, 0x10, 0x00].as_slice(), 0, 0u32),             // ldo.l OOB
            ([0x0d, 0x12, 0x10, 0x00].as_slice(), 0, 0u32),             // sto.l OOB
            ([0x1d, 0x20, 0x00, 0x00, 0x10, 0x00].as_slice(), 0, 0u32), // lda.b OOB
            ([0x1f, 0x20, 0x00, 0x00, 0x10, 0x00].as_slice(), 0, 0u32), // sta.b OOB
            ([0x22, 0x20, 0x00, 0x00, 0x10, 0x00].as_slice(), 0, 0u32), // lda.s OOB
            ([0x24, 0x20, 0x00, 0x00, 0x10, 0x00].as_slice(), 0, 0u32), // sta.s OOB
            ([0x36, 0x21, 0x10, 0x00].as_slice(), 0, 0u32),             // ldo.b OOB
            ([0x37, 0x12, 0x10, 0x00].as_slice(), 0, 0u32),             // sto.b OOB
            ([0x38, 0x21, 0x10, 0x00].as_slice(), 0, 0u32),             // ldo.s OOB
            ([0x39, 0x12, 0x10, 0x00].as_slice(), 0, 0u32),             // sto.s OOB
        ] {
            let mut b = Moxie::new(bytes.len());
            assert_eq!(b.load_program(0, bytes), Ok(()));
            b.regs[0] = r0;
            b.regs[1] = r1;
            assert_eq!(
                b.run(5),
                RunResult {
                    reason: HaltReason::Trap(Trap::MemoryOutOfBounds(
                        "memory address out of bounds"
                    )),
                    steps: 1,
                }
            );
        }

        let mut inf = Moxie::new(8);
        assert_eq!(inf.load_program(0, &mx3(0x01, -1)), Ok(())); // bne -1 (cc=0 -> EQ=0 -> loops!)
        assert_eq!(
            inf.run(5),
            RunResult {
                reason: HaltReason::StepLimit,
                steps: 5,
            }
        );

        let mut empty = Moxie::new(0);
        assert_eq!(
            empty.run(5),
            RunResult {
                reason: HaltReason::Trap(Trap::MemoryOutOfBounds("memory address out of bounds")),
                steps: 1,
            }
        );
    }

    #[test]
    fn moxie_emulator_trait_contract() {
        let mut emu: Box<dyn Emulator> = Box::new(Moxie::new(256));
        assert_eq!(emu.target(), TargetSpec::moxie());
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
        assert_eq!(names.len(), 18);
        assert_eq!(names.first().copied(), Some("r0"));
        assert_eq!(names.get(16).copied(), Some("cc"));
        assert_eq!(names.last().copied(), Some("pc"));

        // Case-insensitive GPR, CC, & PC access + overflow & unknown register errors
        assert_eq!(emu.write_reg("R0", 0x0f00), Ok(()));
        assert_eq!(emu.read_reg("r0"), Ok(0x0f00));
        assert_eq!(emu.write_reg("R15", 0x1234_5678), Ok(()));
        assert_eq!(emu.read_reg("r15"), Ok(0x1234_5678));
        assert_eq!(emu.write_reg("CC", 0x1f), Ok(()));
        assert_eq!(emu.read_reg("cc"), Ok(0x1f));
        assert_eq!(
            emu.write_reg("cc", 0x100),
            Err(EmuError::ValueOutOfRange {
                value: 0x100,
                max: 0xff,
            })
        );
        assert_eq!(emu.write_reg("PC", 0x20), Ok(()));
        assert_eq!(emu.read_reg("pc"), Ok(0x20));
        assert_eq!(
            emu.write_reg("r2", 0x1_0000_0000),
            Err(EmuError::ValueOutOfRange {
                value: 0x1_0000_0000,
                max: 0xffff_ffff,
            })
        );
        assert_eq!(emu.read_reg("r16"), Err(EmuError::UnknownRegister));
        assert_eq!(emu.write_reg("foo", 1), Err(EmuError::UnknownRegister));

        // Unified MemorySpace::Code and MemorySpace::Data
        let mut prog = Vec::new();
        prog.extend_from_slice(&mx2(0x00, 2, 11)); // inc r2, 11
        prog.extend_from_slice(&mx1(0x35, 0, 0)); // brk
        assert_eq!(emu.write_space(MemorySpace::Code, 0, &prog), Ok(()));
        let mut buf = [0u8; 4];
        assert_eq!(emu.read_space(MemorySpace::Data, 0, &mut buf), Ok(()));
        assert_eq!(buf.as_slice(), prog.as_slice());
        assert_eq!(
            emu.write_space(MemorySpace::Data, 0x80, &[0x33, 0x44]),
            Ok(())
        );
        let mut d = [0u8; 2];
        assert_eq!(emu.read_space(MemorySpace::Code, 0x80, &mut d), Ok(()));
        assert_eq!(d, [0x33, 0x44]);
        assert!(emu.read_space(MemorySpace::Data, 254, &mut buf).is_err());

        // step(), run(), and reset() clearing regs/cc/pc while preserving loaded memory
        assert_eq!(emu.set_pc(0), Ok(()));
        assert_eq!(emu.step(), StepStatus::Continue);
        assert_eq!(emu.read_reg("r2"), Ok(11));
        assert_eq!(emu.step(), StepStatus::Halted);

        emu.reset();
        assert_eq!(emu.pc(), 0);
        assert_eq!(emu.read_reg("r0"), Ok(0));
        assert_eq!(emu.read_reg("r2"), Ok(0));
        assert_eq!(emu.read_reg("cc"), Ok(0));
        assert_eq!(
            emu.run(10),
            RunResult {
                reason: HaltReason::Halted,
                steps: 2,
            }
        );
        assert_eq!(emu.read_reg("r2"), Ok(11));
    }
}
