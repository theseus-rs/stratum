#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

pub use stratum_emu::{
    Architecture, EmuError, Emulator, Endianness, HaltReason, MemorySpace, PtrWidth, RunResult,
    StepStatus, TargetSpec, Trap,
};
use stratum_emu::{Ram64k, checked_u8, checked_u16};

/// Sign flag (`S`, bit 7).
pub const FLAG_S: u8 = 0x80;
/// Zero flag (`Z`, bit 6).
pub const FLAG_Z: u8 = 0x40;
/// Auxiliary carry flag (`AC`, bit 4).
pub const FLAG_AC: u8 = 0x10;
/// Parity flag (`P`, bit 2; set on even parity).
pub const FLAG_P: u8 = 0x04;
/// Carry flag (`C`, bit 0).
pub const FLAG_C: u8 = 0x01;

const REGISTER_NAMES: &[&str] = &["a", "b", "c", "d", "e", "h", "l", "sp", "pc", "flags"];

/// Clean-room Intel 8085 CPU emulator.
#[derive(Clone, Debug)]
pub struct I8085 {
    /// Accumulator `A`.
    pub a: u8,
    /// Register `B`.
    pub b: u8,
    /// Register `C`.
    pub c: u8,
    /// Register `D`.
    pub d: u8,
    /// Register `E`.
    pub e: u8,
    /// Register `H`.
    pub h: u8,
    /// Register `L`.
    pub l: u8,
    /// Stack pointer `SP`.
    pub sp: u16,
    /// Program counter `PC`.
    pub pc: u16,
    /// Status flags (`SZ0A0P0C`).
    pub flags: u8,
    ram: Ram64k,
}

impl Default for I8085 {
    fn default() -> Self {
        Self::new()
    }
}

impl I8085 {
    /// Creates a new Intel 8085 CPU with zeroed 64 KiB RAM.
    #[must_use]
    pub fn new() -> Self {
        Self {
            a: 0,
            b: 0,
            c: 0,
            d: 0,
            e: 0,
            h: 0,
            l: 0,
            sp: 0,
            pc: 0,
            flags: 0,
            ram: Ram64k::new(),
        }
    }

    /// Returns register pair `HL`.
    #[must_use]
    pub const fn hl(&self) -> u16 {
        u16::from_be_bytes([self.h, self.l])
    }

    const fn bc(&self) -> u16 {
        u16::from_be_bytes([self.b, self.c])
    }

    const fn de(&self) -> u16 {
        u16::from_be_bytes([self.d, self.e])
    }

    fn fetch_u8(&mut self) -> u8 {
        let b = self.ram.read_u8(self.pc);
        self.pc = self.pc.wrapping_add(1);
        b
    }

    fn fetch_u16(&mut self) -> u16 {
        let lo = self.fetch_u8();
        let hi = self.fetch_u8();
        u16::from_le_bytes([lo, hi])
    }

    fn push_u16(&mut self, val: u16) {
        let [lo, hi] = val.to_le_bytes();
        self.sp = self.sp.wrapping_sub(1);
        self.ram.write_u8(self.sp, hi);
        self.sp = self.sp.wrapping_sub(1);
        self.ram.write_u8(self.sp, lo);
    }

    fn pop_u16(&mut self) -> u16 {
        let lo = self.ram.read_u8(self.sp);
        self.sp = self.sp.wrapping_add(1);
        let hi = self.ram.read_u8(self.sp);
        self.sp = self.sp.wrapping_add(1);
        u16::from_le_bytes([lo, hi])
    }

    fn set_flag(&mut self, mask: u8, cond: bool) {
        if cond {
            self.flags |= mask;
        } else {
            self.flags &= !mask;
        }
    }

    fn set_szp(&mut self, val: u8) {
        self.set_flag(FLAG_S, (val & 0x80) != 0);
        self.set_flag(FLAG_Z, val == 0);
        self.set_flag(FLAG_P, val.count_ones().is_multiple_of(2));
    }

    fn get_reg(&self, idx: u8) -> u8 {
        match idx & 0x07 {
            0 => self.b,
            1 => self.c,
            2 => self.d,
            3 => self.e,
            4 => self.h,
            5 => self.l,
            6 => self.ram.read_u8(self.hl()),
            _ => self.a,
        }
    }

    fn set_reg(&mut self, idx: u8, val: u8) {
        match idx & 0x07 {
            0 => self.b = val,
            1 => self.c = val,
            2 => self.d = val,
            3 => self.e = val,
            4 => self.h = val,
            5 => self.l = val,
            6 => self.ram.write_u8(self.hl(), val),
            _ => self.a = val,
        }
    }

    fn get_rp(&self, rp: u8) -> u16 {
        match rp & 0x03 {
            0 => self.bc(),
            1 => self.de(),
            2 => self.hl(),
            _ => self.sp,
        }
    }

    fn set_rp(&mut self, rp: u8, val: u16) {
        let [hi, lo] = val.to_be_bytes();
        match rp & 0x03 {
            0 => {
                self.b = hi;
                self.c = lo;
            }
            1 => {
                self.d = hi;
                self.e = lo;
            }
            2 => {
                self.h = hi;
                self.l = lo;
            }
            _ => self.sp = val,
        }
    }

    fn cond(&self, cc: u8) -> bool {
        match cc & 0x07 {
            0 => (self.flags & FLAG_Z) == 0, // NZ
            1 => (self.flags & FLAG_Z) != 0, // Z
            2 => (self.flags & FLAG_C) == 0, // NC
            3 => (self.flags & FLAG_C) != 0, // C
            4 => (self.flags & FLAG_P) == 0, // PO
            5 => (self.flags & FLAG_P) != 0, // PE
            6 => (self.flags & FLAG_S) == 0, // P
            _ => (self.flags & FLAG_S) != 0, // M
        }
    }

    fn alu(&mut self, op: u8, val: u8) {
        match op & 0x07 {
            0 | 1 => {
                let carry = if (op & 1) != 0 {
                    self.flags & FLAG_C
                } else {
                    0
                };
                let sum = u16::from(self.a) + u16::from(val) + u16::from(carry);
                #[expect(clippy::cast_possible_truncation, reason = "8-bit ALU result")]
                let res = sum as u8;
                self.set_flag(FLAG_AC, ((self.a & 0x0f) + (val & 0x0f) + carry) > 0x0f);
                self.set_flag(FLAG_C, sum > 0xff);
                self.a = res;
                self.set_szp(res);
            }
            2 | 3 | 7 => {
                let borrow = if (op & 0x07) == 3 {
                    self.flags & FLAG_C
                } else {
                    0
                };
                let rhs = u16::from(val) + u16::from(borrow);
                let diff = u16::from(self.a).wrapping_sub(rhs);
                #[expect(clippy::cast_possible_truncation, reason = "8-bit ALU result")]
                let res = diff as u8;
                self.set_flag(FLAG_AC, (self.a & 0x0f) < (val & 0x0f) + borrow);
                self.set_flag(FLAG_C, u16::from(self.a) < rhs);
                if (op & 0x07) != 7 {
                    self.a = res;
                }
                self.set_szp(res);
            }
            4 => {
                let ac = ((self.a | val) & 0x08) != 0;
                self.a &= val;
                self.set_flag(FLAG_C, false);
                self.set_flag(FLAG_AC, ac);
                self.set_szp(self.a);
            }
            5 => {
                self.a ^= val;
                self.set_flag(FLAG_C, false);
                self.set_flag(FLAG_AC, false);
                self.set_szp(self.a);
            }
            _ => {
                self.a |= val;
                self.set_flag(FLAG_C, false);
                self.set_flag(FLAG_AC, false);
                self.set_szp(self.a);
            }
        }
    }
}

impl Emulator for I8085 {
    fn target(&self) -> TargetSpec {
        TargetSpec::i8085()
    }

    fn pc(&self) -> u64 {
        u64::from(self.pc)
    }

    fn set_pc(&mut self, addr: u64) -> Result<(), EmuError> {
        self.pc = checked_u16(addr)?;
        Ok(())
    }

    fn register_names(&self) -> &'static [&'static str] {
        REGISTER_NAMES
    }

    fn read_reg(&self, name: &str) -> Result<u64, EmuError> {
        if name.eq_ignore_ascii_case("a") {
            Ok(u64::from(self.a))
        } else if name.eq_ignore_ascii_case("b") {
            Ok(u64::from(self.b))
        } else if name.eq_ignore_ascii_case("c") {
            Ok(u64::from(self.c))
        } else if name.eq_ignore_ascii_case("d") {
            Ok(u64::from(self.d))
        } else if name.eq_ignore_ascii_case("e") {
            Ok(u64::from(self.e))
        } else if name.eq_ignore_ascii_case("h") {
            Ok(u64::from(self.h))
        } else if name.eq_ignore_ascii_case("l") {
            Ok(u64::from(self.l))
        } else if name.eq_ignore_ascii_case("sp") {
            Ok(u64::from(self.sp))
        } else if name.eq_ignore_ascii_case("pc") {
            Ok(u64::from(self.pc))
        } else if name.eq_ignore_ascii_case("flags") {
            Ok(u64::from(self.flags))
        } else if name.eq_ignore_ascii_case("bc") {
            Ok(u64::from(self.bc()))
        } else if name.eq_ignore_ascii_case("de") {
            Ok(u64::from(self.de()))
        } else if name.eq_ignore_ascii_case("hl") {
            Ok(u64::from(self.hl()))
        } else {
            Err(EmuError::UnknownRegister)
        }
    }

    fn write_reg(&mut self, name: &str, value: u64) -> Result<(), EmuError> {
        if name.eq_ignore_ascii_case("a") {
            self.a = checked_u8(value)?;
        } else if name.eq_ignore_ascii_case("b") {
            self.b = checked_u8(value)?;
        } else if name.eq_ignore_ascii_case("c") {
            self.c = checked_u8(value)?;
        } else if name.eq_ignore_ascii_case("d") {
            self.d = checked_u8(value)?;
        } else if name.eq_ignore_ascii_case("e") {
            self.e = checked_u8(value)?;
        } else if name.eq_ignore_ascii_case("h") {
            self.h = checked_u8(value)?;
        } else if name.eq_ignore_ascii_case("l") {
            self.l = checked_u8(value)?;
        } else if name.eq_ignore_ascii_case("sp") {
            self.sp = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("pc") {
            self.pc = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("flags") {
            self.flags = checked_u8(value)?;
        } else if name.eq_ignore_ascii_case("bc") {
            self.set_rp(0, checked_u16(value)?);
        } else if name.eq_ignore_ascii_case("de") {
            self.set_rp(1, checked_u16(value)?);
        } else if name.eq_ignore_ascii_case("hl") {
            self.set_rp(2, checked_u16(value)?);
        } else {
            return Err(EmuError::UnknownRegister);
        }
        Ok(())
    }

    fn read_space(&self, space: MemorySpace, addr: u64, buf: &mut [u8]) -> Result<(), EmuError> {
        self.ram.read_checked(space, addr, buf)
    }

    fn write_space(&mut self, space: MemorySpace, addr: u64, data: &[u8]) -> Result<(), EmuError> {
        self.ram.write_checked(space, addr, data)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "single Intel 8085 opcode dispatch keeps instruction decoding readable"
    )]
    fn step(&mut self) -> StepStatus {
        let op = self.fetch_u8();
        match op {
            0x00 => {}                         // NOP
            0x76 => return StepStatus::Halted, // HLT

            // MOV r, r' (0x40..=0x7F except 0x76)
            0x40..=0x7f => {
                let val = self.get_reg(op & 0x07);
                self.set_reg((op >> 3) & 0x07, val);
            }

            // ALU r (0x80..=0xBF)
            0x80..=0xbf => {
                let val = self.get_reg(op & 0x07);
                self.alu((op >> 3) & 0x07, val);
            }

            // MVI r, d8
            0x06 | 0x0e | 0x16 | 0x1e | 0x26 | 0x2e | 0x36 | 0x3e => {
                let v = self.fetch_u8();
                self.set_reg((op >> 3) & 0x07, v);
            }

            // INR r
            0x04 | 0x0c | 0x14 | 0x1c | 0x24 | 0x2c | 0x34 | 0x3c => {
                let r = (op >> 3) & 0x07;
                let old = self.get_reg(r);
                let res = old.wrapping_add(1);
                self.set_reg(r, res);
                self.set_flag(FLAG_AC, (old & 0x0f) == 0x0f);
                self.set_szp(res);
            }

            // DCR r
            0x05 | 0x0d | 0x15 | 0x1d | 0x25 | 0x2d | 0x35 | 0x3d => {
                let r = (op >> 3) & 0x07;
                let old = self.get_reg(r);
                let res = old.wrapping_sub(1);
                self.set_reg(r, res);
                self.set_flag(FLAG_AC, old.trailing_zeros() >= 4);
                self.set_szp(res);
            }

            // LXI rp, d16
            0x01 | 0x11 | 0x21 | 0x31 => {
                let v = self.fetch_u16();
                self.set_rp(op >> 4, v);
            }

            // INX rp / DCX rp
            0x03 | 0x13 | 0x23 | 0x33 => {
                let rp = op >> 4;
                let v = self.get_rp(rp).wrapping_add(1);
                self.set_rp(rp, v);
            }
            0x0b | 0x1b | 0x2b | 0x3b => {
                let rp = op >> 4;
                let v = self.get_rp(rp).wrapping_sub(1);
                self.set_rp(rp, v);
            }

            // DAD rp (HL += rp)
            0x09 | 0x19 | 0x29 | 0x39 => {
                let lhs = u32::from(self.hl());
                let rhs = u32::from(self.get_rp(op >> 4));
                let sum = lhs + rhs;
                self.set_flag(FLAG_C, sum > 0xffff);
                #[expect(clippy::cast_possible_truncation, reason = "16-bit HL result")]
                self.set_rp(2, sum as u16);
            }

            // Direct & indirect loads/stores
            0x02 => self.ram.write_u8(self.bc(), self.a), // STAX B
            0x12 => self.ram.write_u8(self.de(), self.a), // STAX D
            0x0a => self.a = self.ram.read_u8(self.bc()), // LDAX B
            0x1a => self.a = self.ram.read_u8(self.de()), // LDAX D
            0x22 => {
                let a = self.fetch_u16();
                self.ram.write_le16(a, self.hl());
            } // SHLD
            0x2a => {
                let a = self.fetch_u16();
                let v = self.ram.read_le16(a);
                self.set_rp(2, v);
            } // LHLD
            0x32 => {
                let a = self.fetch_u16();
                self.ram.write_u8(a, self.a);
            } // STA
            0x3a => {
                let a = self.fetch_u16();
                self.a = self.ram.read_u8(a);
            } // LDA
            0xeb => {
                core::mem::swap(&mut self.d, &mut self.h);
                core::mem::swap(&mut self.e, &mut self.l);
            } // XCHG

            // Rotates & accumulator/carry ops
            0x07 => {
                let bit7 = self.a >> 7;
                self.a = self.a.rotate_left(1);
                self.set_flag(FLAG_C, bit7 != 0);
            } // RLC
            0x0f => {
                let bit0 = self.a & 1;
                self.a = self.a.rotate_right(1);
                self.set_flag(FLAG_C, bit0 != 0);
            } // RRC
            0x17 => {
                let old_c = self.flags & FLAG_C;
                self.set_flag(FLAG_C, (self.a & 0x80) != 0);
                self.a = (self.a << 1) | old_c;
            } // RAL
            0x1f => {
                let old_c = (self.flags & FLAG_C) << 7;
                self.set_flag(FLAG_C, (self.a & 0x01) != 0);
                self.a = (self.a >> 1) | old_c;
            } // RAR
            0x2f => self.a = !self.a,            // CMA
            0x37 => self.set_flag(FLAG_C, true), // STC
            0x3f => self.flags ^= FLAG_C,        // CMC

            // Immediate ALU: ADI/ACI/SUI/SBI/ANI/XRI/ORI/CPI
            0xc6 | 0xce | 0xd6 | 0xde | 0xe6 | 0xee | 0xf6 | 0xfe => {
                let v = self.fetch_u8();
                self.alu((op >> 3) & 0x07, v);
            }

            // PUSH / POP
            0xc5 | 0xd5 | 0xe5 => self.push_u16(self.get_rp((op >> 4) & 0x03)),
            0xf5 => self.push_u16(u16::from_be_bytes([self.a, self.flags])),
            0xc1 | 0xd1 | 0xe1 => {
                let v = self.pop_u16();
                self.set_rp((op >> 4) & 0x03, v);
            }
            0xf1 => {
                let [a, f] = self.pop_u16().to_be_bytes();
                self.a = a;
                self.flags = f;
            }

            // Jumps, Calls, Returns, RST, PCHL, SPHL
            0xc3 => self.pc = self.fetch_u16(), // JMP
            0xc2 | 0xca | 0xd2 | 0xda | 0xe2 | 0xea | 0xf2 | 0xfa => {
                let target = self.fetch_u16();
                if self.cond((op >> 3) & 0x07) {
                    self.pc = target;
                }
            }
            0xcd => {
                let target = self.fetch_u16();
                self.push_u16(self.pc);
                self.pc = target;
            }
            0xc4 | 0xcc | 0xd4 | 0xdc | 0xe4 | 0xec | 0xf4 | 0xfc => {
                let target = self.fetch_u16();
                if self.cond((op >> 3) & 0x07) {
                    self.push_u16(self.pc);
                    self.pc = target;
                }
            }
            0xc9 => self.pc = self.pop_u16(),
            0xc0 | 0xc8 | 0xd0 | 0xd8 | 0xe0 | 0xe8 | 0xf0 | 0xf8 => {
                if self.cond((op >> 3) & 0x07) {
                    self.pc = self.pop_u16();
                }
            }
            0xc7 | 0xcf | 0xd7 | 0xdf | 0xe7 | 0xef | 0xf7 | 0xff => {
                self.push_u16(self.pc);
                self.pc = u16::from(op & 0x38);
            }
            0xe9 => self.pc = self.hl(),
            0xf9 => self.sp = self.hl(),

            _ => return StepStatus::Trap(Trap::IllegalInstruction("illegal 8085 opcode")),
        }
        StepStatus::Continue
    }

    fn reset(&mut self) {
        self.a = 0;
        self.b = 0;
        self.c = 0;
        self.d = 0;
        self.e = 0;
        self.h = 0;
        self.l = 0;
        self.sp = 0;
        self.pc = 0;
        self.flags = 0;
    }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;

    use super::*;

    #[test]
    fn sum_array_subroutine_and_stack() {
        // Compute sum of [10, 20, 30, 40] = 100 via CALL/RET + MVI/LXI/ADD M/INX H/DCR B/JNZ
        let mut cpu = I8085::default();
        assert_eq!(cpu.load_program(0x0300, &[10, 20, 30, 40]), Ok(()));
        assert_eq!(
            cpu.load_program(
                0x0100,
                &[
                    0x31, 0x00, 0x10, // LXI SP, $1000
                    0x21, 0x00, 0x03, // LXI H, $0300
                    0x06, 0x04, // MVI B, 4
                    0xcd, 0x20, 0x01, // CALL $0120
                    0x32, 0x00, 0x04, // STA $0400
                    0x76, // HLT
                ],
            ),
            Ok(())
        );
        assert_eq!(
            cpu.load_program(
                0x0120,
                &[
                    0x3e, 0x00, // MVI A, 0
                    0x86, // loop: ADD M
                    0x23, // INX H
                    0x05, // DCR B
                    0xc2, 0x22, 0x01, // JNZ $0122
                    0xc9, // RET
                ],
            ),
            Ok(())
        );
        cpu.pc = 0x0100;
        assert_eq!(cpu.run(200).reason, HaltReason::Halted);
        assert_eq!(cpu.a, 100);
        assert_eq!(cpu.read_u8(0x0400), Ok(100));
    }

    #[test]
    fn full_instruction_coverage_and_traps() {
        let mut cpu = I8085::new();
        // RST 1 handler at 0x0008: RET
        assert_eq!(cpu.load_program(0x0008, &[0xc9]), Ok(()));
        // Subroutine at 0x0500: RNC (taken when C=0), RET
        assert_eq!(cpu.load_program(0x0500, &[0xd0, 0xc9]), Ok(()));
        // Target of PCHL at 0x0600: HLT
        assert_eq!(cpu.load_program(0x0600, &[0x76]), Ok(()));

        assert_eq!(
            cpu.load_program(
                0x0200,
                &[
                    0x00, // NOP
                    0x31, 0x00, 0x20, // LXI SP, $2000
                    0x01, 0x00, 0x04, // LXI B, $0400
                    0x11, 0x10, 0x04, // LXI D, $0410
                    0x21, 0x20, 0x04, // LXI H, $0420
                    // MOV & MVI across all 8 regs (B,C,D,E,H,L,M,A)
                    0x3e, 0x55, // MVI A, 0x55
                    0x47, 0x48, 0x51, 0x5a, 0x77, // MOV B,A; C,B; D,C; E,D; M,A
                    0x63, 0x6c, 0x7d, 0x7e, // MOV H,E; L,H; A,L; A,M
                    0x21, 0x20, 0x04, // restore HL
                    // STAX/LDAX/SHLD/LHLD/STA/LDA/XCHG
                    0x02, 0x12, 0x0a, 0x1a, 0x22, 0x30, 0x04, 0x2a, 0x30, 0x04, 0x32, 0x32, 0x04,
                    0x3a, 0x32, 0x04, 0xeb, 0xeb, // XCHG twice
                    // INX/DCX/DAD for BC/DE/HL/SP
                    0x03, 0x13, 0x23, 0x33, 0x0b, 0x1b, 0x2b, 0x3b, 0x09, 0x19, 0x29, 0x39,
                    // INR/DCR
                    0x04, 0x05, 0x3c, 0x3d,
                    // ALU immediate: ADI, ACI, SUI, SBI, ANI, XRI, ORI, CPI
                    0xc6, 0x10, 0x37, 0xce, 0x05, 0xd6, 0x02, 0x37, 0xde, 0x01, 0xe6, 0x0f, 0xee,
                    0x55, 0xf6, 0x02, 0xfe, 0x57, // ALU reg
                    0x80, 0x88, 0x90, 0x98, 0xa0, 0xa8, 0xb0, 0xb8,
                    // Rotates, CMA, STC, CMC
                    0x3e, 0x81, 0x07, 0x0f, 0x17, 0x1f, 0x2f, 0x37, 0x3f,
                    // PUSH/POP BC, DE, HL, PSW
                    0xc5, 0xd5, 0xe5, 0xf5, 0xf1, 0xe1, 0xd1, 0xc1, // RST 1
                    0xcf, // Conditional calls & returns & jumps covering all 8 cc values
                    0x3e, 0x00, 0xc6, 0x00, // Z=1, C=0, P=1, S=0
                    0xc4, 0x00, 0x05, // CNZ (not taken)
                    0xcc, 0x00, 0x05, // CZ (taken -> RNC taken!)
                    0xc3, 0x80, 0x04, // JMP $0480
                ],
            ),
            Ok(())
        );
        cpu.pc = 0x0200;
        assert_eq!(
            cpu.load_program(
                0x0480,
                &[
                    // Test all 8 condition codes via Jcc (both taken and not taken):
                    // flags = 0x00 (Z=0,C=0,P=0,S=0) -> NZ(t), Z(nt), NC(t), C(nt), PO(t), PE(nt), P(t), M(nt)
                    0x3e, 0x01, 0xc6, 0x00, // A=1 -> S=0, Z=0, P=0, C=0
                    0xc2, 0x87, 0x04, // JNZ +0 (next at 0x0487)
                    0xca, 0x00, 0x00, // JZ (not taken)
                    0xd2, 0x8d, 0x04, // JNC (next at 0x048d)
                    0xda, 0x00, 0x00, // JC (not taken)
                    0xe2, 0x93, 0x04, // JPO (next at 0x0493)
                    0xea, 0x00, 0x00, // JPE (not taken)
                    0xf2, 0x99, 0x04, // JP (next at 0x0499)
                    0xfa, 0x00, 0x00, // JM (not taken)
                    // Call $0500 with C=1 so RNC is NOT taken and falls through to RET
                    0x37, // STC (C=1)
                    0xcd, 0x00, 0x05, // CALL $0500
                    // SPHL & PCHL
                    0x21, 0x00, 0x30, // LXI H, $3000
                    0xf9, // SPHL
                    0x21, 0x00, 0x06, // LXI H, $0600
                    0xe9, // PCHL -> $0600 -> HLT
                ],
            ),
            Ok(())
        );
        assert_eq!(cpu.run(500).reason, HaltReason::Halted);
        assert_eq!(cpu.sp, 0x3000);
        assert_eq!(cpu.pc, 0x0601);

        // Illegal opcode & step limit
        let mut bad = I8085::new();
        assert_eq!(bad.load_program(0x0000, &[0x08]), Ok(())); // undocumented on 8085
        assert_eq!(
            bad.run(5),
            RunResult {
                reason: HaltReason::Trap(Trap::IllegalInstruction("illegal 8085 opcode")),
                steps: 1,
            }
        );

        let mut inf = I8085::new();
        assert_eq!(inf.load_program(0x0000, &[0xc3, 0x00, 0x00]), Ok(()));
        assert_eq!(
            inf.run(5),
            RunResult {
                reason: HaltReason::StepLimit,
                steps: 5,
            }
        );
    }

    #[test]
    fn emulator_trait_contract() {
        let mut emu: Box<dyn Emulator> = Box::new(I8085::new());
        assert_eq!(emu.target(), TargetSpec::i8085());
        assert_eq!(emu.pc(), 0);
        assert_eq!(emu.set_pc(0x0100), Ok(()));
        assert_eq!(emu.pc(), 0x0100);
        assert_eq!(
            emu.set_pc(0x1_0000),
            Err(EmuError::ValueOutOfRange {
                value: 0x1_0000,
                max: 0xffff,
            })
        );

        for &name in emu.register_names() {
            assert!(emu.read_reg(name).is_ok());
        }
        assert_eq!(emu.write_reg("A", 0x42), Ok(()));
        assert_eq!(emu.read_reg("a"), Ok(0x42));
        assert_eq!(emu.write_reg("B", 0x11), Ok(()));
        assert_eq!(emu.write_reg("C", 0x22), Ok(()));
        assert_eq!(emu.read_reg("bc"), Ok(0x1122));
        assert_eq!(emu.write_reg("BC", 0x3344), Ok(()));
        assert_eq!(emu.read_reg("b"), Ok(0x33));
        assert_eq!(emu.read_reg("c"), Ok(0x44));
        assert_eq!(emu.write_reg("D", 0x55), Ok(()));
        assert_eq!(emu.write_reg("E", 0x66), Ok(()));
        assert_eq!(emu.read_reg("de"), Ok(0x5566));
        assert_eq!(emu.write_reg("DE", 0x7788), Ok(()));
        assert_eq!(emu.read_reg("d"), Ok(0x77));
        assert_eq!(emu.read_reg("e"), Ok(0x88));
        assert_eq!(emu.write_reg("H", 0x99), Ok(()));
        assert_eq!(emu.write_reg("L", 0xaa), Ok(()));
        assert_eq!(emu.read_reg("hl"), Ok(0x99aa));
        assert_eq!(emu.write_reg("SP", 0x1234), Ok(()));
        assert_eq!(emu.read_reg("sp"), Ok(0x1234));
        assert_eq!(emu.write_reg("PC", 0x0123), Ok(()));
        assert_eq!(emu.read_reg("pc"), Ok(0x0123));
        assert_eq!(emu.write_reg("FLAGS", 0x81), Ok(()));
        assert_eq!(emu.read_reg("flags"), Ok(0x81));
        assert_eq!(emu.write_reg("HL", 0xabcd), Ok(()));
        assert_eq!(emu.read_reg("h"), Ok(0xab));
        assert_eq!(emu.read_reg("l"), Ok(0xcd));
        assert_eq!(emu.read_reg("HL"), Ok(0xabcd));
        assert_eq!(
            emu.write_reg("a", 0x100),
            Err(EmuError::ValueOutOfRange {
                value: 0x100,
                max: 0xff,
            })
        );
        assert_eq!(
            emu.write_reg("sp", 0x1_0000),
            Err(EmuError::ValueOutOfRange {
                value: 0x1_0000,
                max: 0xffff,
            })
        );
        assert_eq!(emu.read_reg("bogus"), Err(EmuError::UnknownRegister));
        assert_eq!(emu.write_reg("bogus", 0), Err(EmuError::UnknownRegister));

        // Unified Von Neumann Code/Data spaces
        assert_eq!(
            emu.write_space(MemorySpace::Code, 0x0200, &[0x3e, 0x77, 0x76]),
            Ok(())
        );
        let mut buf = [0u8; 3];
        assert_eq!(emu.read_space(MemorySpace::Data, 0x0200, &mut buf), Ok(()));
        assert_eq!(buf, [0x3e, 0x77, 0x76]);
        assert!(emu.read_space(MemorySpace::Data, 0xffff, &mut buf).is_err());

        // Step & Run
        assert_eq!(emu.set_pc(0x0200), Ok(()));
        assert_eq!(emu.step(), StepStatus::Continue);
        assert_eq!(emu.read_reg("a"), Ok(0x77));
        assert_eq!(emu.step(), StepStatus::Halted);

        // Reset zeroes registers while preserving RAM
        emu.reset();
        assert_eq!(emu.pc(), 0);
        assert_eq!(emu.read_reg("a"), Ok(0));
        assert_eq!(emu.read_reg("sp"), Ok(0));
        assert_eq!(emu.read_u8(0x0200), Ok(0x3e));
        assert_eq!(emu.set_pc(0x0200), Ok(()));
        assert_eq!(
            emu.run(10),
            RunResult {
                reason: HaltReason::Halted,
                steps: 2,
            }
        );
        assert_eq!(emu.read_reg("a"), Ok(0x77));
    }
}
