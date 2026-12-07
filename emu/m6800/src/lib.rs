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

/// Clean-room Motorola 6800 8-bit CPU emulator.
#[derive(Clone, Debug)]
pub struct M6800 {
    /// Accumulator `A`.
    pub a: u8,
    /// Accumulator `B`.
    pub b: u8,
    /// Index register `X`.
    pub x: u16,
    /// Stack pointer `SP`.
    pub sp: u16,
    /// Program counter `PC`.
    pub pc: u16,
    /// Condition codes (`HINZVC`).
    pub cc: u8,
    ram: Ram64k,
}

impl Default for M6800 {
    fn default() -> Self {
        Self::new()
    }
}

impl M6800 {
    /// Creates a new Motorola 6800 CPU with zeroed 64 KiB RAM.
    #[must_use]
    pub fn new() -> Self {
        Self {
            a: 0,
            b: 0,
            x: 0,
            sp: 0x01ff,
            pc: 0,
            cc: 0,
            ram: Ram64k::new(),
        }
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

    fn push_u8(&mut self, val: u8) {
        self.ram.write_u8(self.sp, val);
        self.sp = self.sp.wrapping_sub(1);
    }

    fn pop_u8(&mut self) -> u8 {
        self.sp = self.sp.wrapping_add(1);
        self.ram.read_u8(self.sp)
    }

    fn push_u16(&mut self, val: u16) {
        let [hi, lo] = val.to_be_bytes();
        self.push_u8(lo);
        self.push_u8(hi);
    }

    fn pop_u16(&mut self) -> u16 {
        let hi = self.pop_u8();
        let lo = self.pop_u8();
        u16::from_be_bytes([hi, lo])
    }

    #[expect(
        clippy::too_many_lines,
        reason = "single M6800 opcode dispatch keeps addressing modes clear"
    )]
    fn step_inner(&mut self) -> Result<bool, &'static str> {
        let op = self.fetch_u8();
        match op {
            0x01 => {}                       // NOP
            0x3e | 0x3f => return Ok(false), // WAI / SWI -> halt
            0x08 => {
                self.x = self.x.wrapping_add(1);
                set_flag_u8(&mut self.cc, CC_Z, self.x == 0);
            }
            0x09 => {
                self.x = self.x.wrapping_sub(1);
                set_flag_u8(&mut self.cc, CC_Z, self.x == 0);
            }
            0x10 => self.a = moto_sub(&mut self.cc, self.a, self.b), // SBA
            0x11 => {
                let _ = moto_sub(&mut self.cc, self.a, self.b);
            } // CBA
            0x16 => {
                self.b = self.a;
                moto_nzv(&mut self.cc, self.b);
            } // TAB
            0x17 => {
                self.a = self.b;
                moto_nzv(&mut self.cc, self.a);
            } // TBA
            0x1b => self.a = moto_add(&mut self.cc, self.a, self.b), // ABA
            0x32 => self.a = self.pop_u8(),                          // PULA
            0x33 => self.b = self.pop_u8(),                          // PULB
            0x36 => self.push_u8(self.a),                            // PSHA
            0x37 => self.push_u8(self.b),                            // PSHB
            0x39 => self.pc = self.pop_u16(),                        // RTS
            0x20..=0x2f => {
                let disp = self.fetch_u8().cast_signed();
                if moto_branch_cond(self.cc, op)? {
                    self.pc = self.pc.wrapping_add_signed(i16::from(disp));
                }
            }
            0x40..=0x4f => self.a = moto_unary(&mut self.cc, op & 0x0f, self.a)?,
            0x50..=0x5f => self.b = moto_unary(&mut self.cc, op & 0x0f, self.b)?,
            0x7e => self.pc = self.fetch_u16(), // JMP ext
            0x8d => {
                let disp = self.fetch_u8().cast_signed();
                self.push_u16(self.pc);
                self.pc = self.pc.wrapping_add_signed(i16::from(disp));
            } // BSR
            0x8e => self.sp = self.fetch_u16(), // LDS imm
            0xbd => {
                let target = self.fetch_u16();
                self.push_u16(self.pc);
                self.pc = target;
            } // JSR ext
            0xce => {
                self.x = self.fetch_u16();
                set_flag_u8(&mut self.cc, CC_Z, self.x == 0);
            } // LDX imm
            0xfe => {
                let addr = self.fetch_u16();
                self.x = self.ram.read_be16(addr);
                set_flag_u8(&mut self.cc, CC_Z, self.x == 0);
            } // LDX ext
            0xff => {
                let addr = self.fetch_u16();
                self.ram.write_be16(addr, self.x);
            } // STX ext
            0x80..=0xff => {
                let is_b = op >= 0xc0;
                let mode = (op >> 4) & 0x03;
                let sub = op & 0x0f;
                if sub == 0x7 && mode != 0 {
                    let addr = match mode {
                        1 => u16::from(self.fetch_u8()),
                        2 => self.x.wrapping_add(u16::from(self.fetch_u8())),
                        _ => self.fetch_u16(),
                    };
                    let v = if is_b { self.b } else { self.a };
                    self.ram.write_u8(addr, v);
                    moto_nzv(&mut self.cc, v);
                } else {
                    let val = match mode {
                        0 => self.fetch_u8(),
                        1 => {
                            let a = u16::from(self.fetch_u8());
                            self.ram.read_u8(a)
                        }
                        2 => {
                            let a = self.x.wrapping_add(u16::from(self.fetch_u8()));
                            self.ram.read_u8(a)
                        }
                        _ => {
                            let a = self.fetch_u16();
                            self.ram.read_u8(a)
                        }
                    };
                    let cur = if is_b { self.b } else { self.a };
                    if let Some(res) = moto_alu8(&mut self.cc, sub, cur, val)? {
                        if is_b {
                            self.b = res;
                        } else {
                            self.a = res;
                        }
                    }
                }
            }
            _ => return Err("illegal m6800 opcode"),
        }
        Ok(true)
    }
}

impl Emulator for M6800 {
    fn target(&self) -> TargetSpec {
        TargetSpec::m6800()
    }

    fn pc(&self) -> u64 {
        u64::from(self.pc)
    }

    fn set_pc(&mut self, addr: u64) -> Result<(), EmuError> {
        self.pc = checked_u16(addr)?;
        Ok(())
    }

    fn register_names(&self) -> &'static [&'static str] {
        &["a", "b", "x", "sp", "pc", "cc"]
    }

    fn read_reg(&self, name: &str) -> Result<u64, EmuError> {
        if name.eq_ignore_ascii_case("a") {
            Ok(u64::from(self.a))
        } else if name.eq_ignore_ascii_case("b") {
            Ok(u64::from(self.b))
        } else if name.eq_ignore_ascii_case("x") {
            Ok(u64::from(self.x))
        } else if name.eq_ignore_ascii_case("sp") {
            Ok(u64::from(self.sp))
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
        } else if name.eq_ignore_ascii_case("x") {
            self.x = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("sp") {
            self.sp = checked_u16(value)?;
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
        self.sp = 0x01ff;
        self.pc = 0;
        self.cc = 0;
    }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;

    use super::*;

    #[test]
    fn m6800_sum_loop_and_full_ops() {
        let mut cpu = M6800 {
            pc: 0x0100,
            ..Default::default()
        };
        // Subroutine at $0190: ABA; RTS
        assert_eq!(cpu.load_program(0x0190, &[0x1b, 0x39]), Ok(()));
        assert_eq!(
            cpu.load_program(
                0x0100,
                &[
                    0x01, // NOP
                    0x8e, 0x02, 0x00, // LDS #$0200
                    0xce, 0x03, 0x00, // LDX #$0300
                    0x08, 0x09, // INX; DEX
                    0xff, 0x03, 0x10, // STX $0310
                    0xfe, 0x03, 0x10, // LDX $0310
                    0x86, 10, // LDA #10
                    0xc6, 5, // LDB #5
                    0xbd, 0x01, 0x90, // JSR $0190 -> A=15
                    0x8d, 0x02, // BSR +2 -> inline sub
                    0x20, 0x02, // BRA +2 -> skip 2-byte inline sub
                    0x1b, 0x39, // inline sub: ABA; RTS (A=20)
                    // $011C: stack, reg-reg, unary A/B, mem modes, branches
                    0x36, 0x37, 0x33, 0x32, // PSHA PSHB PULB PULA
                    0x16, 0x17, 0x10, 0x11, // TAB TBA SBA CBA
                    0x40, 0x43, 0x44, 0x48, 0x4a, 0x4c,
                    0x4f, // unary A: NEG COM LSR ASL DEC INC CLR
                    0x5c, // INCB
                    0x8b, 0x10, 0x80, 0x02, 0x81, 0x0e, 0x84, 0x0f, 0x88, 0x05, 0x8a,
                    0x10, // ALU A imm
                    0x97, 0x20, 0x96, 0x20, // STA/LDA dir
                    0xa7, 0x02, 0xa6, 0x02, // STA/LDA idx
                    0xb7, 0x03, 0x20, 0xb6, 0x03, 0x20, // STA/LDA ext
                    0xd7, 0x21, 0xd6, 0x21, // STB/LDB dir
                    0xc6, 0x05, // LDB #5
                    // Branches (all conditions, offset 0)
                    0x24, 0x00, 0x25, 0x00, 0x26, 0x00, 0x27, 0x00, 0x2a, 0x00, 0x2b, 0x00, 0x2c,
                    0x00, 0x2d, 0x00, // JMP $0180 -> SWI
                    0x7e, 0x01, 0x80,
                ],
            ),
            Ok(())
        );
        assert_eq!(cpu.load_program(0x0180, &[0x3f]), Ok(())); // SWI
        assert_eq!(cpu.run(200).reason, HaltReason::Halted);
        assert_eq!(cpu.read_u8(0x0320), Ok(0x1b));

        for (op, expected) in [
            (0x00u8, "illegal m6800 opcode"),
            (0x21, "illegal motorola branch opcode"),
            (0x41, "illegal motorola unary opcode"),
            (0x51, "illegal motorola unary opcode"),
            (0x82, "illegal motorola alu opcode"),
            (0x87, "illegal motorola alu opcode"),
        ] {
            let mut b = M6800::new();
            assert_eq!(b.load_program(0, &[op, 0]), Ok(()));
            assert_eq!(
                b.run(5),
                RunResult {
                    reason: HaltReason::Trap(Trap::IllegalInstruction(expected)),
                    steps: 1,
                }
            );
        }
        let mut inf = M6800::new();
        assert_eq!(inf.load_program(0, &[0x20, 0xfe]), Ok(())); // BRA -2
        assert_eq!(
            inf.run(5),
            RunResult {
                reason: HaltReason::StepLimit,
                steps: 5,
            }
        );
    }

    #[test]
    fn m6800_emulator_trait_contract() {
        let mut emu: Box<dyn Emulator> = Box::new(M6800::new());
        assert_eq!(emu.target(), TargetSpec::m6800());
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

        assert_eq!(emu.register_names(), &["a", "b", "x", "sp", "pc", "cc"]);
        assert_eq!(emu.write_reg("A", 0x12), Ok(()));
        assert_eq!(emu.write_reg("b", 0x34), Ok(()));
        assert_eq!(emu.write_reg("X", 0xabcd), Ok(()));
        assert_eq!(emu.write_reg("Sp", 0x02ff), Ok(()));
        assert_eq!(emu.write_reg("PC", 0x0100), Ok(()));
        assert_eq!(emu.write_reg("Cc", 0x0f), Ok(()));
        assert_eq!(emu.read_reg("a"), Ok(0x12));
        assert_eq!(emu.read_reg("B"), Ok(0x34));
        assert_eq!(emu.read_reg("x"), Ok(0xabcd));
        assert_eq!(emu.read_reg("SP"), Ok(0x02ff));
        assert_eq!(emu.read_reg("pc"), Ok(0x0100));
        assert_eq!(emu.read_reg("CC"), Ok(0x0f));

        assert_eq!(
            emu.write_reg("a", 0x100),
            Err(EmuError::ValueOutOfRange {
                value: 0x100,
                max: 0xff,
            })
        );
        assert_eq!(
            emu.write_reg("x", 0x1_0000),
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
        assert_eq!(emu.read_reg("x"), Ok(0));
        assert_eq!(emu.read_reg("sp"), Ok(0x01ff));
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
}
