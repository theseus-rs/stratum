#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use stratum_emu::{Ram64k, checked_u8, checked_u16};

pub use stratum_emu::{
    Architecture, EmuError, Emulator, Endianness, HaltReason, MemorySpace, PtrWidth, RunResult,
    StepStatus, TargetSpec, Trap,
};

const CC_C: u8 = 0x01;
const CC_V: u8 = 0x02;
const CC_Z: u8 = 0x04;
const CC_N: u8 = 0x08;

fn set_flag_u8(cc: &mut u8, mask: u8, cond: bool) {
    if cond {
        *cc |= mask;
    } else {
        *cc &= !mask;
    }
}

fn moto_nzv(cc: &mut u8, val: u8) {
    set_flag_u8(cc, CC_N, (val & 0x80) != 0);
    set_flag_u8(cc, CC_Z, val == 0);
    set_flag_u8(cc, CC_V, false);
}

fn moto_add(cc: &mut u8, a: u8, b: u8) -> u8 {
    let sum = u16::from(a) + u16::from(b);
    #[expect(clippy::cast_possible_truncation, reason = "8-bit accumulator result")]
    let res = sum as u8;
    set_flag_u8(cc, CC_C, sum > 0xff);
    set_flag_u8(cc, CC_V, ((!(a ^ b)) & (a ^ res) & 0x80) != 0);
    set_flag_u8(cc, CC_N, (res & 0x80) != 0);
    set_flag_u8(cc, CC_Z, res == 0);
    res
}

fn moto_sub(cc: &mut u8, a: u8, b: u8) -> u8 {
    let res = a.wrapping_sub(b);
    set_flag_u8(cc, CC_C, a < b);
    set_flag_u8(cc, CC_V, ((a ^ b) & (a ^ res) & 0x80) != 0);
    set_flag_u8(cc, CC_N, (res & 0x80) != 0);
    set_flag_u8(cc, CC_Z, res == 0);
    res
}

fn moto_unary(cc: &mut u8, sub: u8, val: u8) -> Result<u8, &'static str> {
    let res = match sub {
        0x0 => moto_sub(cc, 0, val), // NEG
        0x3 => {
            let r = !val;
            moto_nzv(cc, r);
            set_flag_u8(cc, CC_C, true);
            r
        } // COM
        0x4 => {
            set_flag_u8(cc, CC_C, (val & 1) != 0);
            let r = val >> 1;
            moto_nzv(cc, r);
            r
        } // LSR
        0x8 => {
            set_flag_u8(cc, CC_C, (val & 0x80) != 0);
            let r = val << 1;
            moto_nzv(cc, r);
            r
        } // ASL
        0xa => {
            let r = val.wrapping_sub(1);
            set_flag_u8(cc, CC_N, (r & 0x80) != 0);
            set_flag_u8(cc, CC_Z, r == 0);
            set_flag_u8(cc, CC_V, val == 0x80);
            r
        } // DEC
        0xc => {
            let r = val.wrapping_add(1);
            set_flag_u8(cc, CC_N, (r & 0x80) != 0);
            set_flag_u8(cc, CC_Z, r == 0);
            set_flag_u8(cc, CC_V, val == 0x7f);
            r
        } // INC
        0xf => {
            moto_nzv(cc, 0);
            set_flag_u8(cc, CC_C, false);
            0
        } // CLR
        _ => return Err("illegal motorola unary opcode"),
    };
    Ok(res)
}

fn moto_branch_cond(cc: u8, op: u8) -> Result<bool, &'static str> {
    let n = (cc & CC_N) != 0;
    let z = (cc & CC_Z) != 0;
    let v = (cc & CC_V) != 0;
    let c = (cc & CC_C) != 0;
    Ok(match op {
        0x20 => true,   // BRA
        0x24 => !c,     // BCC
        0x25 => c,      // BCS
        0x26 => !z,     // BNE
        0x27 => z,      // BEQ
        0x2a => !n,     // BPL
        0x2b => n,      // BMI
        0x2c => n == v, // BGE
        0x2d => n != v, // BLT
        _ => return Err("illegal motorola branch opcode"),
    })
}

fn moto_alu8(cc: &mut u8, sub: u8, reg: u8, val: u8) -> Result<Option<u8>, &'static str> {
    Ok(match sub {
        0x0 => Some(moto_sub(cc, reg, val)),
        0x1 => {
            let _ = moto_sub(cc, reg, val);
            None
        }
        0x4 => {
            let r = reg & val;
            moto_nzv(cc, r);
            Some(r)
        }
        0x6 => {
            moto_nzv(cc, val);
            Some(val)
        }
        0x8 => {
            let r = reg ^ val;
            moto_nzv(cc, r);
            Some(r)
        }
        0xa => {
            let r = reg | val;
            moto_nzv(cc, r);
            Some(r)
        }
        0xb => Some(moto_add(cc, reg, val)),
        _ => return Err("illegal motorola alu opcode"),
    })
}

/// Clean-room Motorola 6809 8/16-bit CPU emulator.
#[derive(Clone, Debug)]
pub struct M6809 {
    /// Accumulator `A` (high byte of `D`).
    pub a: u8,
    /// Accumulator `B` (low byte of `D`).
    pub b: u8,
    /// Index register `X`.
    pub x: u16,
    /// Index register `Y`.
    pub y: u16,
    /// User stack pointer `U`.
    pub u: u16,
    /// System stack pointer `S`.
    pub s: u16,
    /// Direct page register `DP`.
    pub dp: u8,
    /// Program counter `PC`.
    pub pc: u16,
    /// Condition codes (`EFHINZVC`).
    pub cc: u8,
    ram: Ram64k,
}

impl Default for M6809 {
    fn default() -> Self {
        Self::new()
    }
}

impl M6809 {
    /// Creates a new Motorola 6809 CPU with zeroed 64 KiB RAM.
    #[must_use]
    pub fn new() -> Self {
        Self {
            a: 0,
            b: 0,
            x: 0,
            y: 0,
            u: 0,
            s: 0x0400,
            dp: 0,
            pc: 0,
            cc: 0,
            ram: Ram64k::new(),
        }
    }

    /// Returns 16-bit combined accumulator `D` (`A:B`).
    #[must_use]
    pub const fn d(&self) -> u16 {
        u16::from_be_bytes([self.a, self.b])
    }

    fn set_d(&mut self, val: u16) {
        let [hi, lo] = val.to_be_bytes();
        self.a = hi;
        self.b = lo;
    }

    fn fetch_u8(&mut self) -> u8 {
        let v = self.ram.read_u8(self.pc);
        self.pc = self.pc.wrapping_add(1);
        v
    }

    fn fetch_u16(&mut self) -> u16 {
        let v = self.ram.read_be16(self.pc);
        self.pc = self.pc.wrapping_add(2);
        v
    }

    fn push_s8(&mut self, val: u8) {
        self.s = self.s.wrapping_sub(1);
        self.ram.write_u8(self.s, val);
    }

    fn pop_s8(&mut self) -> u8 {
        let v = self.ram.read_u8(self.s);
        self.s = self.s.wrapping_add(1);
        v
    }

    fn push_s16(&mut self, val: u16) {
        let [hi, lo] = val.to_be_bytes();
        self.push_s8(lo);
        self.push_s8(hi);
    }

    fn pop_s16(&mut self) -> u16 {
        let hi = self.pop_s8();
        let lo = self.pop_s8();
        u16::from_be_bytes([hi, lo])
    }

    fn dp_addr(&mut self) -> u16 {
        u16::from_be_bytes([self.dp, self.fetch_u8()])
    }

    fn get_tfr(&self, code: u8) -> u16 {
        match code & 0x0f {
            0x0 => self.d(),
            0x1 => self.x,
            0x2 => self.y,
            0x3 => self.u,
            0x4 => self.s,
            0x5 => self.pc,
            0x8 => u16::from(self.a),
            0x9 => u16::from(self.b),
            0xa => u16::from(self.cc),
            _ => u16::from(self.dp),
        }
    }

    #[expect(clippy::cast_possible_truncation, reason = "8-bit register transfer")]
    fn set_tfr(&mut self, code: u8, val: u16) {
        match code & 0x0f {
            0x0 => self.set_d(val),
            0x1 => self.x = val,
            0x2 => self.y = val,
            0x3 => self.u = val,
            0x4 => self.s = val,
            0x5 => self.pc = val,
            0x8 => self.a = val as u8,
            0x9 => self.b = val as u8,
            0xa => self.cc = val as u8,
            _ => self.dp = val as u8,
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "single M6809 opcode dispatch covers 8-bit, 16-bit, stack, and page-2 forms"
    )]
    fn step_inner(&mut self) -> Result<bool, &'static str> {
        let op = self.fetch_u8();
        match op {
            0x12 => {}                       // NOP
            0x3c | 0x3f => return Ok(false), // CWAI / SWI -> halt
            0x10 => {
                // Page 2 (LDY / STY)
                match self.fetch_u8() {
                    0x8e => {
                        self.y = self.fetch_u16();
                        set_flag_u8(&mut self.cc, CC_Z, self.y == 0);
                    }
                    0xbf => {
                        let a = self.fetch_u16();
                        self.ram.write_be16(a, self.y);
                    }
                    _ => return Err("illegal m6809 page2 opcode"),
                }
            }
            0x16 => {
                let disp = self.fetch_u16().cast_signed();
                self.pc = self.pc.wrapping_add_signed(disp);
            } // LBRA
            0x1e => {
                let post = self.fetch_u8();
                let r1 = post >> 4;
                let r2 = post & 0x0f;
                let v1 = self.get_tfr(r1);
                let v2 = self.get_tfr(r2);
                self.set_tfr(r1, v2);
                self.set_tfr(r2, v1);
            } // EXG
            0x1f => {
                let post = self.fetch_u8();
                let v = self.get_tfr(post >> 4);
                self.set_tfr(post & 0x0f, v);
            } // TFR
            0x20..=0x2f => {
                let disp = self.fetch_u8().cast_signed();
                if moto_branch_cond(self.cc, op)? {
                    self.pc = self.pc.wrapping_add_signed(i16::from(disp));
                }
            }
            0x34 => {
                let mask = self.fetch_u8();
                if (mask & 0x80) != 0 {
                    self.push_s16(self.pc);
                }
                if (mask & 0x20) != 0 {
                    self.push_s16(self.y);
                }
                if (mask & 0x10) != 0 {
                    self.push_s16(self.x);
                }
                if (mask & 0x04) != 0 {
                    self.push_s8(self.b);
                }
                if (mask & 0x02) != 0 {
                    self.push_s8(self.a);
                }
                if (mask & 0x01) != 0 {
                    self.push_s8(self.cc);
                }
            } // PSHS
            0x35 => {
                let mask = self.fetch_u8();
                if (mask & 0x01) != 0 {
                    self.cc = self.pop_s8();
                }
                if (mask & 0x02) != 0 {
                    self.a = self.pop_s8();
                }
                if (mask & 0x04) != 0 {
                    self.b = self.pop_s8();
                }
                if (mask & 0x10) != 0 {
                    self.x = self.pop_s16();
                }
                if (mask & 0x20) != 0 {
                    self.y = self.pop_s16();
                }
                if (mask & 0x80) != 0 {
                    self.pc = self.pop_s16();
                }
            } // PULS
            0x39 => self.pc = self.pop_s16(), // RTS
            0x3a => self.x = self.x.wrapping_add(u16::from(self.b)), // ABX
            0x3d => {
                let prod = u16::from(self.a) * u16::from(self.b);
                self.set_d(prod);
                set_flag_u8(&mut self.cc, CC_Z, prod == 0);
                set_flag_u8(&mut self.cc, CC_C, (self.b & 0x80) != 0);
            } // MUL
            0x40..=0x4f => self.a = moto_unary(&mut self.cc, op & 0x0f, self.a)?,
            0x50..=0x5f => self.b = moto_unary(&mut self.cc, op & 0x0f, self.b)?,
            0x7e => self.pc = self.fetch_u16(),
            0x83 => {
                let rhs = self.fetch_u16();
                let d_val = self.d();
                let res = d_val.wrapping_sub(rhs);
                set_flag_u8(&mut self.cc, CC_C, d_val < rhs);
                set_flag_u8(&mut self.cc, CC_Z, res == 0);
                set_flag_u8(&mut self.cc, CC_N, (res & 0x8000) != 0);
                self.set_d(res);
            } // SUBD imm
            0x8d => {
                let disp = self.fetch_u8().cast_signed();
                self.push_s16(self.pc);
                self.pc = self.pc.wrapping_add_signed(i16::from(disp));
            }
            0x8e | 0xbe => {
                self.x = if op == 0x8e {
                    self.fetch_u16()
                } else {
                    let a = self.fetch_u16();
                    self.ram.read_be16(a)
                };
                set_flag_u8(&mut self.cc, CC_Z, self.x == 0);
            }
            0xbd => {
                let target = self.fetch_u16();
                self.push_s16(self.pc);
                self.pc = target;
            }
            0xbf => {
                let a = self.fetch_u16();
                self.ram.write_be16(a, self.x);
            }
            0xc3 => {
                let rhs = self.fetch_u16();
                let sum = u32::from(self.d()) + u32::from(rhs);
                #[expect(clippy::cast_possible_truncation, reason = "16-bit D result")]
                let res = sum as u16;
                set_flag_u8(&mut self.cc, CC_C, sum > 0xffff);
                set_flag_u8(&mut self.cc, CC_Z, res == 0);
                set_flag_u8(&mut self.cc, CC_N, (res & 0x8000) != 0);
                self.set_d(res);
            } // ADDD imm
            0xcc | 0xfc => {
                let v = if op == 0xcc {
                    self.fetch_u16()
                } else {
                    let a = self.fetch_u16();
                    self.ram.read_be16(a)
                };
                self.set_d(v);
                set_flag_u8(&mut self.cc, CC_Z, v == 0);
            }
            0xfd => {
                let a = self.fetch_u16();
                self.ram.write_be16(a, self.d());
            }
            0x80..=0x9f | 0xb0..=0xdf | 0xf0..=0xff => {
                let is_b = op >= 0xc0;
                let mode = (op >> 4) & 0x03;
                let sub = op & 0x0f;
                if sub == 0x7 && mode != 0 {
                    let a = if mode == 1 {
                        self.dp_addr()
                    } else {
                        self.fetch_u16()
                    };
                    let v = if is_b { self.b } else { self.a };
                    self.ram.write_u8(a, v);
                    moto_nzv(&mut self.cc, v);
                } else {
                    let v = match mode {
                        0 => self.fetch_u8(),
                        1 => {
                            let a = self.dp_addr();
                            self.ram.read_u8(a)
                        }
                        _ => {
                            let a = self.fetch_u16();
                            self.ram.read_u8(a)
                        }
                    };
                    let cur = if is_b { self.b } else { self.a };
                    if let Some(res) = moto_alu8(&mut self.cc, sub, cur, v)? {
                        if is_b {
                            self.b = res;
                        } else {
                            self.a = res;
                        }
                    }
                }
            }
            _ => return Err("illegal m6809 opcode"),
        }
        Ok(true)
    }
}

impl Emulator for M6809 {
    fn target(&self) -> TargetSpec {
        TargetSpec::m6809()
    }

    fn pc(&self) -> u64 {
        u64::from(self.pc)
    }

    fn set_pc(&mut self, addr: u64) -> Result<(), EmuError> {
        self.pc = checked_u16(addr)?;
        Ok(())
    }

    fn register_names(&self) -> &'static [&'static str] {
        &["a", "b", "d", "x", "y", "u", "s", "dp", "pc", "cc"]
    }

    fn read_reg(&self, name: &str) -> Result<u64, EmuError> {
        if name.eq_ignore_ascii_case("a") {
            Ok(u64::from(self.a))
        } else if name.eq_ignore_ascii_case("b") {
            Ok(u64::from(self.b))
        } else if name.eq_ignore_ascii_case("d") {
            Ok(u64::from(self.d()))
        } else if name.eq_ignore_ascii_case("x") {
            Ok(u64::from(self.x))
        } else if name.eq_ignore_ascii_case("y") {
            Ok(u64::from(self.y))
        } else if name.eq_ignore_ascii_case("u") {
            Ok(u64::from(self.u))
        } else if name.eq_ignore_ascii_case("s") {
            Ok(u64::from(self.s))
        } else if name.eq_ignore_ascii_case("dp") {
            Ok(u64::from(self.dp))
        } else if name.eq_ignore_ascii_case("pc") {
            Ok(u64::from(self.pc))
        } else if name.eq_ignore_ascii_case("cc") {
            Ok(u64::from(self.cc))
        } else {
            Err(EmuError::UnknownRegister)
        }
    }

    fn write_reg(&mut self, name: &str, value: u64) -> Result<(), EmuError> {
        if name.eq_ignore_ascii_case("a") {
            self.a = checked_u8(value)?;
        } else if name.eq_ignore_ascii_case("b") {
            self.b = checked_u8(value)?;
        } else if name.eq_ignore_ascii_case("d") {
            self.set_d(checked_u16(value)?);
        } else if name.eq_ignore_ascii_case("x") {
            self.x = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("y") {
            self.y = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("u") {
            self.u = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("s") {
            self.s = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("dp") {
            self.dp = checked_u8(value)?;
        } else if name.eq_ignore_ascii_case("pc") {
            self.pc = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("cc") {
            self.cc = checked_u8(value)?;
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

    fn step(&mut self) -> StepStatus {
        match self.step_inner() {
            Ok(true) => StepStatus::Continue,
            Ok(false) => StepStatus::Halted,
            Err(msg) => StepStatus::Trap(Trap::IllegalInstruction(msg)),
        }
    }

    fn reset(&mut self) {
        self.a = 0;
        self.b = 0;
        self.x = 0;
        self.y = 0;
        self.u = 0;
        self.s = 0x0400;
        self.dp = 0;
        self.pc = 0;
        self.cc = 0;
    }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;

    use super::*;

    #[test]
    fn m6809_mul_stack_tfr_and_traps() {
        let mut cpu = M6809 {
            pc: 0x0100,
            ..Default::default()
        };
        assert_eq!(cpu.load_program(0x0180, &[0x39]), Ok(())); // RTS
        assert_eq!(
            cpu.load_program(
                0x0100,
                &[
                    0x12, // NOP
                    0x86, 6, // LDA #6
                    0xc6, 7,    // LDB #7
                    0x3d, // MUL -> D = 42
                    0xcc, 0x01, 0x00, // LDD #$0100
                    0xc3, 0x00, 0x20, // ADDD #$0020
                    0x83, 0x00, 0x10, // SUBD #$0010 -> D = $0110
                    0xfd, 0x03, 0x00, // STD $0300
                    0xfc, 0x03, 0x00, // LDD $0300
                    0x8e, 0x02, 0x00, // LDX #$0200
                    0x3a, // ABX -> X = $0210
                    0xbf, 0x03, 0x02, // STX $0302
                    0xbe, 0x03, 0x02, // LDX $0302
                    0x10, 0x8e, 0x04, 0x00, // LDY #$0400
                    0x10, 0xbf, 0x03, 0x04, // STY $0304
                    // PSHS/PULS all handled bits (CC,A,B,X,Y) + BSR + JSR
                    0x34, 0x37, 0x35, 0x37, // PSHS/PULS CC,A,B,X,Y
                    0x34, 0x00, 0x35, 0x00, // empty masks (false branches!)
                    // TFR & EXG covering all register codes
                    0x1f, 0x01, // TFR D,X
                    0x1e, 0x12, // EXG X,Y
                    0x1f, 0x43, 0x1f, 0x34, // TFR S,U; TFR U,S (preserves valid S)
                    0x1f, 0x89, 0x1f, 0xa0, 0x1f, 0xb8, // A->B, CC->D, DP->A
                    0x1f, 0x9a, 0x1f, 0x8b, // B->CC, A->DP
                    // Unary A/B & direct/ext load/store & CMP
                    0x4c, 0x5c, // INCA; INCB
                    0x97, 0x20, 0x96, 0x20, // STA/LDA dp
                    0xb7, 0x03, 0x10, 0xb6, 0x03, 0x10, // STA/LDA ext
                    0xd7, 0x21, 0xd6, 0x21, // STB/LDB dp
                    0xf6, 0x03, 0x10, // LDB ext (0xf0..=0xff range!)
                    0x81, 0x00, // CMPA #0
                    0x26, 0x00, // BNE +0
                    0x27, 0x00, // BEQ +0 (not taken / taken)
                    0x16, 0x00, 0x00, // LBRA +0
                    0xbd, 0x01, 0x80, // JSR $0180
                    0x8d, 0x02, // BSR +2
                    0x20, 0x01, // BRA +1
                    0x39, // RTS
                    0x7e, 0x01, 0x90, // JMP $0190
                ],
            ),
            Ok(())
        );
        // At $0190: put $01A0 on stack via LDX #$01A0; PSHS X; PULS PC!
        assert_eq!(
            cpu.load_program(
                0x0190,
                &[
                    0x1f, 0x51, // TFR PC, X
                    0x8e, 0x01, 0xa0, // LDX #$01A0
                    0x34, 0x10, // PSHS X
                    0x35, 0x80, // PULS PC -> jumps to $01A0!
                ],
            ),
            Ok(())
        );
        // At $01A0: PSHS PC; LEAS/POP into X; TFR X, PC -> $01B0 -> SWI
        assert_eq!(
            cpu.load_program(
                0x01a0,
                &[
                    0x34, 0x80, // PSHS PC
                    0x35, 0x10, // PULS X
                    0x8e, 0x01, 0xb0, // LDX #$01B0
                    0x1f, 0x15, // TFR X, PC -> $01B0
                ],
            ),
            Ok(())
        );
        assert_eq!(cpu.load_program(0x01b0, &[0x3f]), Ok(())); // SWI
        assert_eq!(cpu.run(200).reason, HaltReason::Halted);
        assert_eq!(cpu.read_u8(0x0300), Ok(0x01));
        assert_eq!(cpu.pc, 0x01b1);
    }

    #[test]
    fn m6809_illegal_opcodes_and_step_limit() {
        for (bytes, expected) in [
            (&[0x00u8][..], "illegal m6809 opcode"),
            (&[0x10, 0x00], "illegal m6809 page2 opcode"),
            (&[0x21, 0x00], "illegal motorola branch opcode"),
            (&[0x41], "illegal motorola unary opcode"),
            (&[0x51], "illegal motorola unary opcode"),
            (&[0x82, 0x00], "illegal motorola alu opcode"),
            (&[0x87, 0x00], "illegal motorola alu opcode"),
        ] {
            let mut b = M6809::new();
            assert_eq!(b.load_program(0, bytes), Ok(()));
            assert_eq!(
                b.run(5),
                RunResult {
                    reason: HaltReason::Trap(Trap::IllegalInstruction(expected)),
                    steps: 1,
                }
            );
        }
        let mut inf = M6809::new();
        assert_eq!(inf.load_program(0, &[0x20, 0xfe]), Ok(()));
        assert_eq!(
            inf.run(5),
            RunResult {
                reason: HaltReason::StepLimit,
                steps: 5,
            }
        );
    }

    #[test]
    fn m6809_emulator_trait_contract() {
        let mut emu: Box<dyn Emulator> = Box::new(M6809::new());
        assert_eq!(emu.target(), TargetSpec::m6809());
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

        assert_eq!(
            emu.register_names(),
            &["a", "b", "d", "x", "y", "u", "s", "dp", "pc", "cc"]
        );
        assert_eq!(emu.write_reg("D", 0x1234), Ok(()));
        assert_eq!(emu.read_reg("a"), Ok(0x12));
        assert_eq!(emu.read_reg("b"), Ok(0x34));
        assert_eq!(emu.read_reg("d"), Ok(0x1234));
        assert_eq!(emu.write_reg("A", 0x56), Ok(()));
        assert_eq!(emu.write_reg("B", 0x78), Ok(()));
        assert_eq!(emu.read_reg("D"), Ok(0x5678));
        assert_eq!(emu.write_reg("X", 0xabcd), Ok(()));
        assert_eq!(emu.write_reg("y", 0xef01), Ok(()));
        assert_eq!(emu.write_reg("U", 0x0500), Ok(()));
        assert_eq!(emu.write_reg("s", 0x0600), Ok(()));
        assert_eq!(emu.write_reg("Dp", 0x20), Ok(()));
        assert_eq!(emu.write_reg("PC", 0x0100), Ok(()));
        assert_eq!(emu.write_reg("Cc", 0x0f), Ok(()));
        assert_eq!(emu.read_reg("x"), Ok(0xabcd));
        assert_eq!(emu.read_reg("Y"), Ok(0xef01));
        assert_eq!(emu.read_reg("u"), Ok(0x0500));
        assert_eq!(emu.read_reg("S"), Ok(0x0600));
        assert_eq!(emu.read_reg("dp"), Ok(0x20));
        assert_eq!(emu.read_reg("pc"), Ok(0x0100));
        assert_eq!(emu.read_reg("CC"), Ok(0x0f));

        assert_eq!(
            emu.write_reg("dp", 0x100),
            Err(EmuError::ValueOutOfRange {
                value: 0x100,
                max: 0xff,
            })
        );
        assert_eq!(
            emu.write_reg("d", 0x1_0000),
            Err(EmuError::ValueOutOfRange {
                value: 0x1_0000,
                max: 0xffff,
            })
        );
        assert_eq!(emu.read_reg("bogus"), Err(EmuError::UnknownRegister));
        assert_eq!(emu.write_reg("bogus", 1), Err(EmuError::UnknownRegister));

        // Unified memory across Code and Data spaces (big-endian)
        assert_eq!(
            emu.write_space(MemorySpace::Code, 0x0100, &[0x86, 0x2a, 0x3f]),
            Ok(())
        );
        let mut code_buf = [0u8; 3];
        assert_eq!(
            emu.read_space(MemorySpace::Data, 0x0100, &mut code_buf),
            Ok(())
        );
        assert_eq!(code_buf, [0x86, 0x2a, 0x3f]);
        assert_eq!(emu.write_u16(0x0200, 0x1234), Ok(()));
        assert_eq!(emu.read_u8(0x0200), Ok(0x12));
        assert_eq!(emu.read_u16(0x0200), Ok(0x1234));
        assert!(
            emu.read_space(MemorySpace::Data, 0xffff, &mut [0u8; 2])
                .is_err()
        );

        // Single-step execution and halt
        assert_eq!(emu.step(), StepStatus::Continue);
        assert_eq!(emu.read_reg("a"), Ok(0x2a));
        assert_eq!(emu.step(), StepStatus::Halted);

        // Reset restores power-on register defaults while preserving RAM
        emu.reset();
        assert_eq!(emu.pc(), 0);
        assert_eq!(emu.read_reg("a"), Ok(0));
        assert_eq!(emu.read_reg("b"), Ok(0));
        assert_eq!(emu.read_reg("d"), Ok(0));
        assert_eq!(emu.read_reg("x"), Ok(0));
        assert_eq!(emu.read_reg("y"), Ok(0));
        assert_eq!(emu.read_reg("u"), Ok(0));
        assert_eq!(emu.read_reg("s"), Ok(0x0400));
        assert_eq!(emu.read_reg("dp"), Ok(0));
        assert_eq!(emu.read_reg("cc"), Ok(0));
        assert_eq!(emu.read_u16(0x0200), Ok(0x1234));

        // Re-run preserved program via run()
        assert_eq!(emu.set_pc(0x0100), Ok(()));
        assert_eq!(
            emu.run(10),
            RunResult {
                reason: HaltReason::Halted,
                steps: 2,
            }
        );
        assert_eq!(emu.read_reg("a"), Ok(0x2a));
    }

    #[test]
    fn m6809_unary_alu_and_branches() {
        let mut cpu = M6809::new();
        assert_eq!(
            cpu.load_program(
                0x0200,
                &[
                    0x86, 0x05, // LDA #$05
                    0x40, // NEGA -> $FB
                    0x43, // COMA -> $04
                    0x44, // LSRA -> $02
                    0x48, // ASLA -> $04
                    0x80, 0x01, // SUBA #$01 -> $03
                    0x8a, 0xf0, // ORA  #$F0 -> $F3
                    0x88, 0x0f, // EORA #$0F -> $FC
                    0x84, 0x7f, // ANDA #$7F -> $7C (N=0, V=0, C=0)
                    0x24, 0x00, // BCC +0 (taken)
                    0x25, 0x00, // BCS +0 (not taken)
                    0x2a, 0x00, // BPL +0 (taken)
                    0x2b, 0x00, // BMI +0 (not taken)
                    0x2c, 0x00, // BGE +0 (taken)
                    0x2d, 0x00, // BLT +0 (not taken)
                    0x80, 0x80, // SUBA #$80 -> $FC (C=1, N=1, V=1)
                    0x25, 0x02, // BCS +2 (taken)
                    0x86, 0x00, // skipped
                    0x2b, 0x02, // BMI +2 (taken)
                    0x86, 0x00, // skipped
                    0x86, 0x80, // LDA #$80 (N=1, V=0)
                    0x2d, 0x02, // BLT +2 (taken)
                    0x86, 0x00, // skipped
                    0x3f, // SWI -> halt
                ],
            ),
            Ok(())
        );
        cpu.pc = 0x0200;

        let expected_a = [0x05, 0xfb, 0x04, 0x02, 0x04, 0x03, 0xf3, 0xfc, 0x7c];
        for exp in expected_a {
            assert_eq!(cpu.step(), StepStatus::Continue);
            assert_eq!(cpu.a, exp);
        }

        assert_eq!(cpu.run(30).reason, HaltReason::Halted);
        assert_eq!(cpu.a, 0x80);
    }
}
