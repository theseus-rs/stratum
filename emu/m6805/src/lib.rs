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
const CC_Z: u8 = 0x02;
const CC_N: u8 = 0x04;
const CC_H: u8 = 0x10;

fn set_flag_u8(cc: &mut u8, mask: u8, cond: bool) {
    if cond {
        *cc |= mask;
    } else {
        *cc &= !mask;
    }
}

fn moto_nz(cc: &mut u8, val: u8) {
    set_flag_u8(cc, CC_N, (val & 0x80) != 0);
    set_flag_u8(cc, CC_Z, val == 0);
}

fn moto_add(cc: &mut u8, a: u8, b: u8) -> u8 {
    let sum = u16::from(a) + u16::from(b);
    #[expect(clippy::cast_possible_truncation, reason = "8-bit accumulator result")]
    let res = sum as u8;
    set_flag_u8(cc, CC_H, ((a & 0x0f) + (b & 0x0f)) > 0x0f);
    set_flag_u8(cc, CC_C, sum > 0xff);
    set_flag_u8(cc, CC_N, (res & 0x80) != 0);
    set_flag_u8(cc, CC_Z, res == 0);
    res
}

fn moto_sub(cc: &mut u8, a: u8, b: u8) -> u8 {
    let res = a.wrapping_sub(b);
    set_flag_u8(cc, CC_C, a < b);
    set_flag_u8(cc, CC_N, (res & 0x80) != 0);
    set_flag_u8(cc, CC_Z, res == 0);
    res
}

fn moto_unary(cc: &mut u8, sub: u8, val: u8) -> Result<u8, &'static str> {
    let res = match sub {
        0x0 => moto_sub(cc, 0, val), // NEG
        0x3 => {
            let r = !val;
            moto_nz(cc, r);
            set_flag_u8(cc, CC_C, true);
            r
        } // COM
        0x4 => {
            set_flag_u8(cc, CC_C, (val & 1) != 0);
            let r = val >> 1;
            moto_nz(cc, r);
            r
        } // LSR
        0x8 => {
            set_flag_u8(cc, CC_C, (val & 0x80) != 0);
            let r = val << 1;
            moto_nz(cc, r);
            r
        } // ASL
        0xa => {
            let r = val.wrapping_sub(1);
            moto_nz(cc, r);
            r
        } // DEC
        0xc => {
            let r = val.wrapping_add(1);
            moto_nz(cc, r);
            r
        } // INC
        0xf => {
            moto_nz(cc, 0);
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
    let c = (cc & CC_C) != 0;
    Ok(match op {
        0x20 => true, // BRA
        0x24 => !c,   // BCC
        0x25 => c,    // BCS
        0x26 => !z,   // BNE
        0x27 => z,    // BEQ
        0x2a => !n,   // BPL
        0x2b => n,    // BMI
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
            moto_nz(cc, r);
            Some(r)
        }
        0x6 => {
            moto_nz(cc, val);
            Some(val)
        }
        0x8 => {
            let r = reg ^ val;
            moto_nz(cc, r);
            Some(r)
        }
        0xa => {
            let r = reg | val;
            moto_nz(cc, r);
            Some(r)
        }
        0xb => Some(moto_add(cc, reg, val)),
        _ => return Err("illegal motorola alu opcode"),
    })
}

/// Clean-room Motorola 6805 8-bit CPU emulator.
#[derive(Clone, Debug)]
pub struct M6805 {
    /// Accumulator `A`.
    pub a: u8,
    /// Index register `X`.
    pub x: u8,
    /// Stack pointer `SP` (low 6 bits in `0x00C0..=0x00FF`).
    pub sp: u8,
    /// Program counter `PC`.
    pub pc: u16,
    /// Condition codes (`HINZC`).
    pub cc: u8,
    ram: Ram64k,
}

impl Default for M6805 {
    fn default() -> Self {
        Self::new()
    }
}

impl M6805 {
    /// Creates a new Motorola 6805 CPU with `sp = 0xFF`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            a: 0,
            x: 0,
            sp: 0xff,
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

    fn push_u16(&mut self, val: u16) {
        let [hi, lo] = val.to_be_bytes();
        self.ram.write_u8(u16::from(self.sp), lo);
        self.sp = 0xc0 | (self.sp.wrapping_sub(1) & 0x3f);
        self.ram.write_u8(u16::from(self.sp), hi);
        self.sp = 0xc0 | (self.sp.wrapping_sub(1) & 0x3f);
    }

    fn pop_u16(&mut self) -> u16 {
        self.sp = 0xc0 | (self.sp.wrapping_add(1) & 0x3f);
        let hi = self.ram.read_u8(u16::from(self.sp));
        self.sp = 0xc0 | (self.sp.wrapping_add(1) & 0x3f);
        let lo = self.ram.read_u8(u16::from(self.sp));
        u16::from_be_bytes([hi, lo])
    }

    fn step_inner(&mut self) -> Result<bool, &'static str> {
        let op = self.fetch_u8();
        match op {
            0x9d => {}                       // NOP
            0x83 | 0x8e => return Ok(false), // SWI / STOP -> halt
            0x81 => self.pc = self.pop_u16(),
            0x97 => self.x = self.a, // TAX
            0x9f => self.a = self.x, // TXA
            0x20..=0x2b => {
                let disp = self.fetch_u8().cast_signed();
                if moto_branch_cond(self.cc, op)? {
                    self.pc = self.pc.wrapping_add_signed(i16::from(disp));
                }
            }
            0x40..=0x4f => self.a = moto_unary(&mut self.cc, op & 0x0f, self.a)?,
            0x50..=0x5f => self.x = moto_unary(&mut self.cc, op & 0x0f, self.x)?,
            0xad => {
                let disp = self.fetch_u8().cast_signed();
                self.push_u16(self.pc);
                self.pc = self.pc.wrapping_add_signed(i16::from(disp));
            }
            0xcc => self.pc = self.fetch_u16(),
            0xcd => {
                let target = self.fetch_u16();
                self.push_u16(self.pc);
                self.pc = target;
            }
            0xa3 => {
                let v = self.fetch_u8();
                let _ = moto_sub(&mut self.cc, self.x, v);
            }
            0xae | 0xbe | 0xce => {
                let v = match op {
                    0xae => self.fetch_u8(),
                    0xbe => {
                        let a = u16::from(self.fetch_u8());
                        self.ram.read_u8(a)
                    }
                    _ => {
                        let a = self.fetch_u16();
                        self.ram.read_u8(a)
                    }
                };
                self.x = v;
                moto_nz(&mut self.cc, v);
            }
            0xbf | 0xcf => {
                let a = if op == 0xbf {
                    u16::from(self.fetch_u8())
                } else {
                    self.fetch_u16()
                };
                self.ram.write_u8(a, self.x);
                moto_nz(&mut self.cc, self.x);
            }
            0xa0..=0xcf | 0xe0..=0xef => {
                let mode = op >> 4;
                let sub = op & 0x0f;
                if sub == 0x7 && mode != 0xa {
                    let a = match mode {
                        0xb => u16::from(self.fetch_u8()),
                        0xc => self.fetch_u16(),
                        _ => u16::from(self.fetch_u8().wrapping_add(self.x)),
                    };
                    self.ram.write_u8(a, self.a);
                    moto_nz(&mut self.cc, self.a);
                } else {
                    let v = match mode {
                        0xa => self.fetch_u8(),
                        0xb => {
                            let a = u16::from(self.fetch_u8());
                            self.ram.read_u8(a)
                        }
                        0xc => {
                            let a = self.fetch_u16();
                            self.ram.read_u8(a)
                        }
                        _ => {
                            let a = u16::from(self.fetch_u8().wrapping_add(self.x));
                            self.ram.read_u8(a)
                        }
                    };
                    if let Some(res) = moto_alu8(&mut self.cc, sub, self.a, v)? {
                        self.a = res;
                    }
                }
            }
            _ => return Err("illegal m6805 opcode"),
        }
        Ok(true)
    }
}

impl Emulator for M6805 {
    fn target(&self) -> TargetSpec {
        TargetSpec::m6805()
    }

    fn pc(&self) -> u64 {
        u64::from(self.pc)
    }

    fn set_pc(&mut self, addr: u64) -> Result<(), EmuError> {
        self.pc = checked_u16(addr)?;
        Ok(())
    }

    fn register_names(&self) -> &'static [&'static str] {
        &["a", "x", "sp", "pc", "cc"]
    }

    fn read_reg(&self, name: &str) -> Result<u64, EmuError> {
        if name.eq_ignore_ascii_case("a") {
            Ok(u64::from(self.a))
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
        } else if name.eq_ignore_ascii_case("x") {
            self.x = checked_u8(value)?;
        } else if name.eq_ignore_ascii_case("sp") {
            self.sp = checked_u8(value)?;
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
        self.x = 0;
        self.sp = 0xff;
        self.pc = 0;
        self.cc = 0;
    }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;

    use super::*;

    #[test]
    fn m6805_loop_subroutine_and_traps() {
        let mut cpu = M6805 {
            pc: 0x0100,
            ..Default::default()
        };
        assert_eq!(cpu.load_program(0x0160, &[0xab, 0x01, 0x81]), Ok(())); // ADD #1; RTS
        assert_eq!(
            cpu.load_program(
                0x0100,
                &[
                    0x9d, // NOP
                    0xa6, 0x05, // LDA #5
                    0x97, 0x9f, // TAX; TXA
                    0xae, 0x03, // LDX #3
                    0xbf, 0x20, // STX $20
                    0xbe, 0x20, // LDX $20
                    0xcf, 0x02, 0x20, // STX $0220
                    0xce, 0x02, 0x20, // LDX $0220
                    0xa3, 0x03, // CPX #3
                    0xcd, 0x01, 0x60, // JSR $0160
                    0xad, 0x02, // BSR +2
                    0x20, 0x01, // BRA +1
                    0x81, // RTS
                    0x4c, 0x5c, // INCA; INCX
                    0xb7, 0x21, 0xb6, 0x21, // STA/LDA dir
                    0xc7, 0x02, 0x21, 0xc6, 0x02, 0x21, // STA/LDA ext
                    0xe7, 0x20, 0xe6, 0x20, // STA/LDA idx
                    0xa1, 0x01, // CMP #1
                    0x26, 0x00, 0x27, 0x00, // BNE/BEQ
                    0xcc, 0x01, 0x80, // JMP $0180
                ],
            ),
            Ok(())
        );
        assert_eq!(cpu.load_program(0x0180, &[0x8e]), Ok(())); // STOP
        assert_eq!(cpu.run(100).reason, HaltReason::Halted);
        assert_eq!(cpu.read_u8(0x0221), Ok(7));

        for (bytes, expected) in [
            (&[0x00u8][..], "illegal m6805 opcode"),
            (&[0x21, 0x00], "illegal motorola branch opcode"),
            (&[0x41], "illegal motorola unary opcode"),
            (&[0x51], "illegal motorola unary opcode"),
            (&[0xa2, 0x00], "illegal motorola alu opcode"),
            (&[0xa7, 0x00], "illegal motorola alu opcode"),
        ] {
            let mut bad = M6805::new();
            assert_eq!(bad.load_program(0, bytes), Ok(()));
            assert_eq!(
                bad.run(5),
                RunResult {
                    reason: HaltReason::Trap(Trap::IllegalInstruction(expected)),
                    steps: 1,
                }
            );
        }

        let mut inf = M6805::new();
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
    fn m6805_emulator_trait_contract() {
        let mut emu: Box<dyn Emulator> = Box::new(M6805::new());
        assert_eq!(emu.target(), TargetSpec::m6805());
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

        assert_eq!(emu.register_names(), &["a", "x", "sp", "pc", "cc"]);
        assert_eq!(emu.write_reg("A", 0x12), Ok(()));
        assert_eq!(emu.write_reg("X", 0x34), Ok(()));
        assert_eq!(emu.write_reg("Sp", 0xd5), Ok(()));
        assert_eq!(emu.write_reg("PC", 0x0100), Ok(()));
        assert_eq!(emu.write_reg("Cc", 0x0f), Ok(()));
        assert_eq!(emu.read_reg("a"), Ok(0x12));
        assert_eq!(emu.read_reg("x"), Ok(0x34));
        assert_eq!(emu.read_reg("SP"), Ok(0xd5));
        assert_eq!(emu.read_reg("pc"), Ok(0x0100));
        assert_eq!(emu.read_reg("CC"), Ok(0x0f));

        assert_eq!(
            emu.write_reg("x", 0x100),
            Err(EmuError::ValueOutOfRange {
                value: 0x100,
                max: 0xff,
            })
        );
        assert_eq!(
            emu.write_reg("sp", 0x100),
            Err(EmuError::ValueOutOfRange {
                value: 0x100,
                max: 0xff,
            })
        );
        assert_eq!(
            emu.write_reg("pc", 0x1_0000),
            Err(EmuError::ValueOutOfRange {
                value: 0x1_0000,
                max: 0xffff,
            })
        );
        assert_eq!(emu.read_reg("bogus"), Err(EmuError::UnknownRegister));
        assert_eq!(emu.write_reg("bogus", 1), Err(EmuError::UnknownRegister));

        // Unified memory across Code and Data spaces (big-endian)
        assert_eq!(
            emu.write_space(MemorySpace::Code, 0x0100, &[0xa6, 0x2a, 0x83]),
            Ok(())
        );
        let mut code_buf = [0u8; 3];
        assert_eq!(
            emu.read_space(MemorySpace::Data, 0x0100, &mut code_buf),
            Ok(())
        );
        assert_eq!(code_buf, [0xa6, 0x2a, 0x83]);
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
        assert_eq!(emu.read_reg("x"), Ok(0));
        assert_eq!(emu.read_reg("sp"), Ok(0xff));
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
    fn m6805_cc_flag_bit_positions_match_hinzc_layout() {
        let mut cpu = M6805 {
            pc: 0x0100,
            ..Default::default()
        };
        // LDA #$0F; ADD #$01 -> A=$10, H=1(0x10), N=0, Z=0, C=0
        // ADD #$F0 -> A=$00, H=0, N=0, Z=1(0x02), C=1(0x01)
        // LDA #$80 -> N=1(0x04), Z=0, C preserved(0x01)
        assert_eq!(
            cpu.load_program(0x0100, &[0xa6, 0x0f, 0xab, 0x01, 0xab, 0xf0, 0xa6, 0x80]),
            Ok(())
        );
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.a, 0x10);
        assert_eq!(cpu.cc, CC_H);
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.a, 0x00);
        assert_eq!(cpu.cc, CC_Z | CC_C);
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.a, 0x80);
        assert_eq!(cpu.cc, CC_N | CC_C);

        // Cover remaining ALU (SUB, AND, EOR, ORA), unary (NEG, COM, LSR, ASL, DEC, CLR),
        // and branches (BCC, BCS, BPL, BMI) with exact result assertions.
        let mut alu = M6805 {
            pc: 0x0100,
            ..Default::default()
        };
        assert_eq!(
            alu.load_program(
                0x0100,
                &[
                    0xa6, 0x0f, // LDA #$0F
                    0xa0, 0x05, // SUB #$05 -> $0A
                    0xa4, 0x0c, // AND #$0C -> $08
                    0xa8, 0x03, // EOR #$03 -> $0B
                    0xaa, 0x40, // ORA #$40 -> $4B
                    0x40, // NEGA -> $B5 (C=1, N=1)
                    0x43, // COMA -> $4A (C=1, N=0)
                    0x44, // LSRA -> $25 (C=0)
                    0x48, // ASLA -> $4A (C=0)
                    0x4a, // DECA -> $49
                    0x24, 0x00, // BCC +0
                    0x25, 0x00, // BCS +0
                    0x2a, 0x00, // BPL +0
                    0x2b, 0x00, // BMI +0
                    0x4f, // CLRA -> $00 (Z=1, C=0)
                    0x8e, // STOP
                ],
            ),
            Ok(())
        );
        assert_eq!(alu.run(50).reason, HaltReason::Halted);
        assert_eq!(alu.a, 0x00);
        assert_eq!(alu.cc, CC_Z);
    }
}
