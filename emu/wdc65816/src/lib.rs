#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

pub use stratum_emu::{
    Architecture, EmuError, Emulator, Endianness, HaltReason, MemorySpace, PtrWidth, RunResult,
    StepStatus, TargetSpec, Trap,
};
use stratum_emu::{Ram64k, checked_bits, checked_u8, checked_u16};

/// Negative flag (`N`, bit 7).
pub const P816_N: u8 = 0x80;
/// Overflow flag (`V`, bit 6).
pub const P816_V: u8 = 0x40;
/// Accumulator/memory width flag (`M`, bit 5; `1` = 8-bit, `0` = 16-bit).
pub const P816_M: u8 = 0x20;
/// Index register width flag (`X`, bit 4; `1` = 8-bit, `0` = 16-bit).
pub const P816_X: u8 = 0x10;
/// Zero flag (`Z`, bit 1).
pub const P816_Z: u8 = 0x02;
/// Carry flag (`C`, bit 0).
pub const P816_C: u8 = 0x01;

const REGISTER_NAMES: &[&str] = &["c", "x", "y", "s", "d", "pc", "p", "emulation"];

/// Clean-room WDC 65C816 8/16-bit CPU emulator.
#[derive(Clone, Debug)]
pub struct Wdc65816 {
    /// 16-bit accumulator `C` (`B:A`).
    pub c: u16,
    /// 16-bit index register `X`.
    pub x: u16,
    /// 16-bit index register `Y`.
    pub y: u16,
    /// 16-bit stack pointer `S`.
    pub s: u16,
    /// 16-bit direct page base `D`.
    pub d: u16,
    /// 16-bit program counter `PC`.
    pub pc: u16,
    /// Processor status register (`NVMXDIZC`).
    pub p: u8,
    /// Emulation mode flag (`true` = 6502 emulation, `false` = 16-bit native mode).
    pub emulation: bool,
    ram: Ram64k,
}

impl Default for Wdc65816 {
    fn default() -> Self {
        Self::new()
    }
}

impl Wdc65816 {
    /// Creates a new WDC 65C816 CPU starting in emulation mode (`s = 0x01FF`, `p = M | X`).
    #[must_use]
    pub fn new() -> Self {
        Self {
            c: 0,
            x: 0,
            y: 0,
            s: 0x01ff,
            d: 0,
            pc: 0,
            p: P816_M | P816_X,
            emulation: true,
            ram: Ram64k::new(),
        }
    }

    const fn is_m16(&self) -> bool {
        !self.emulation && (self.p & P816_M) == 0
    }

    const fn is_x16(&self) -> bool {
        !self.emulation && (self.p & P816_X) == 0
    }

    fn set_flag(&mut self, mask: u8, cond: bool) {
        if cond {
            self.p |= mask;
        } else {
            self.p &= !mask;
        }
    }

    fn fetch_u8(&mut self) -> u8 {
        let v = self.ram.read_u8(self.pc);
        self.pc = self.pc.wrapping_add(1);
        v
    }

    fn fetch_u16(&mut self) -> u16 {
        let v = self.ram.read_le16(self.pc);
        self.pc = self.pc.wrapping_add(2);
        v
    }

    fn push_u8(&mut self, val: u8) {
        self.ram.write_u8(self.s, val);
        self.s = self.s.wrapping_sub(1);
    }

    fn pop_u8(&mut self) -> u8 {
        self.s = self.s.wrapping_add(1);
        self.ram.read_u8(self.s)
    }

    fn push_u16(&mut self, val: u16) {
        let [lo, hi] = val.to_le_bytes();
        self.push_u8(hi);
        self.push_u8(lo);
    }

    fn pop_u16(&mut self) -> u16 {
        let lo = self.pop_u8();
        let hi = self.pop_u8();
        u16::from_le_bytes([lo, hi])
    }

    fn set_nz(&mut self, val: u16, wide: bool) {
        let mask = if wide { 0xffff } else { 0x00ff };
        let sign = if wide { 0x8000 } else { 0x0080 };
        let v = val & mask;
        self.set_flag(P816_Z, v == 0);
        self.set_flag(P816_N, (v & sign) != 0);
    }

    fn fetch_m(&mut self) -> u16 {
        if self.is_m16() {
            self.fetch_u16()
        } else {
            u16::from(self.fetch_u8())
        }
    }

    fn fetch_x(&mut self) -> u16 {
        if self.is_x16() {
            self.fetch_u16()
        } else {
            u16::from(self.fetch_u8())
        }
    }

    fn read_m(&self, addr: u16) -> u16 {
        if self.is_m16() {
            self.ram.read_le16(addr)
        } else {
            u16::from(self.ram.read_u8(addr))
        }
    }

    fn write_m(&mut self, addr: u16, val: u16) {
        if self.is_m16() {
            self.ram.write_le16(addr, val);
        } else {
            #[expect(clippy::cast_possible_truncation, reason = "8-bit M mode")]
            self.ram.write_u8(addr, val as u8);
        }
    }

    fn read_x(&self, addr: u16) -> u16 {
        if self.is_x16() {
            self.ram.read_le16(addr)
        } else {
            u16::from(self.ram.read_u8(addr))
        }
    }

    fn write_x(&mut self, addr: u16, val: u16) {
        if self.is_x16() {
            self.ram.write_le16(addr, val);
        } else {
            #[expect(clippy::cast_possible_truncation, reason = "8-bit X mode")]
            self.ram.write_u8(addr, val as u8);
        }
    }

    fn set_a(&mut self, val: u16) {
        let wide = self.is_m16();
        if wide {
            self.c = val;
        } else {
            self.c = (self.c & 0xff00) | (val & 0x00ff);
        }
        self.set_nz(val, wide);
    }

    fn adc(&mut self, val: u16) {
        let wide = self.is_m16();
        let mask16 = if wide { 0xffffu16 } else { 0x00ffu16 };
        let mask = u32::from(mask16);
        let sign = if wide { 0x8000u16 } else { 0x0080u16 };
        let a = self.c & mask16;
        let b = val & mask16;
        let sum = u32::from(a) + u32::from(b) + u32::from(self.p & P816_C);
        #[expect(clippy::cast_possible_truncation, reason = "masked to 8 or 16 bits")]
        let res = (sum & mask) as u16;
        self.set_flag(P816_C, sum > mask);
        self.set_flag(P816_V, ((!(a ^ b)) & (a ^ res) & sign) != 0);
        self.set_a(res);
    }

    fn branch(&mut self, cond: bool) {
        let disp = self.fetch_u8().cast_signed();
        if cond {
            self.pc = self.pc.wrapping_add_signed(i16::from(disp));
        }
    }
}

impl Emulator for Wdc65816 {
    fn target(&self) -> TargetSpec {
        TargetSpec::wdc65816()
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
        if name.eq_ignore_ascii_case("c") {
            Ok(u64::from(self.c))
        } else if name.eq_ignore_ascii_case("x") {
            Ok(u64::from(self.x))
        } else if name.eq_ignore_ascii_case("y") {
            Ok(u64::from(self.y))
        } else if name.eq_ignore_ascii_case("s") || name.eq_ignore_ascii_case("sp") {
            Ok(u64::from(self.s))
        } else if name.eq_ignore_ascii_case("d") {
            Ok(u64::from(self.d))
        } else if name.eq_ignore_ascii_case("pc") {
            Ok(u64::from(self.pc))
        } else if name.eq_ignore_ascii_case("p") {
            Ok(u64::from(self.p))
        } else if name.eq_ignore_ascii_case("emulation") {
            Ok(u64::from(self.emulation))
        } else {
            Err(EmuError::UnknownRegister)
        }
    }

    fn write_reg(&mut self, name: &str, value: u64) -> Result<(), EmuError> {
        if name.eq_ignore_ascii_case("c") {
            self.c = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("x") {
            self.x = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("y") {
            self.y = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("s") || name.eq_ignore_ascii_case("sp") {
            self.s = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("d") {
            self.d = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("pc") {
            self.pc = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("p") {
            self.p = checked_u8(value)?;
        } else if name.eq_ignore_ascii_case("emulation") {
            self.emulation = checked_bits(value, 1)? != 0;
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
        clippy::cast_possible_truncation,
        reason = "single WDC 65C816 opcode dispatch keeps 8/16-bit mode switching transparent"
    )]
    fn step(&mut self) -> StepStatus {
        let op = self.fetch_u8();
        match op {
            0x00 | 0xdb => return StepStatus::Halted, // BRK / STP -> halt
            0xea => {}                                // NOP
            0x18 => self.set_flag(P816_C, false),
            0x38 => self.set_flag(P816_C, true),
            0xfb => {
                let old_c = (self.p & P816_C) != 0;
                self.set_flag(P816_C, self.emulation);
                self.emulation = old_c;
                if self.emulation {
                    self.p |= P816_M | P816_X;
                    self.x &= 0x00ff;
                    self.y &= 0x00ff;
                }
            } // XCE
            0xc2 => {
                let mask = self.fetch_u8();
                self.p &= !mask;
            } // REP
            0xe2 => {
                let mask = self.fetch_u8();
                self.p |= mask;
                if !self.is_x16() {
                    self.x &= 0x00ff;
                    self.y &= 0x00ff;
                }
            } // SEP

            // Transfers & XBA
            0xaa => {
                self.x = if self.is_x16() { self.c } else { self.c & 0xff };
                self.set_nz(self.x, self.is_x16());
            }
            0x8a => self.set_a(self.x),
            0xa8 => {
                self.y = if self.is_x16() { self.c } else { self.c & 0xff };
                self.set_nz(self.y, self.is_x16());
            }
            0x98 => self.set_a(self.y),
            0x5b => {
                self.d = self.c;
                self.set_nz(self.d, true);
            }
            0x7b => {
                self.c = self.d;
                self.set_nz(self.c, true);
            }
            0x1b => self.s = self.c,
            0x3b => {
                self.c = self.s;
                self.set_nz(self.c, true);
            }
            0xeb => {
                self.c = self.c.swap_bytes();
                self.set_nz(self.c & 0xff, false);
            }

            // Stack
            0x48 => {
                if self.is_m16() {
                    self.push_u16(self.c);
                } else {
                    self.push_u8(self.c as u8);
                }
            }
            0x68 => {
                let v = if self.is_m16() {
                    self.pop_u16()
                } else {
                    u16::from(self.pop_u8())
                };
                self.set_a(v);
            }
            0xda => {
                if self.is_x16() {
                    self.push_u16(self.x);
                } else {
                    self.push_u8(self.x as u8);
                }
            }
            0xfa => {
                self.x = if self.is_x16() {
                    self.pop_u16()
                } else {
                    u16::from(self.pop_u8())
                };
                self.set_nz(self.x, self.is_x16());
            }
            0x5a => {
                if self.is_x16() {
                    self.push_u16(self.y);
                } else {
                    self.push_u8(self.y as u8);
                }
            }
            0x7a => {
                self.y = if self.is_x16() {
                    self.pop_u16()
                } else {
                    u16::from(self.pop_u8())
                };
                self.set_nz(self.y, self.is_x16());
            }

            // Inc / Dec
            0x1a => self.set_a(self.c.wrapping_add(1)),
            0x3a => self.set_a(self.c.wrapping_sub(1)),
            0xe8 => {
                let mask = if self.is_x16() { 0xffff } else { 0x00ff };
                self.x = self.x.wrapping_add(1) & mask;
                self.set_nz(self.x, self.is_x16());
            }
            0xca => {
                let mask = if self.is_x16() { 0xffff } else { 0x00ff };
                self.x = self.x.wrapping_sub(1) & mask;
                self.set_nz(self.x, self.is_x16());
            }
            0xc8 => {
                let mask = if self.is_x16() { 0xffff } else { 0x00ff };
                self.y = self.y.wrapping_add(1) & mask;
                self.set_nz(self.y, self.is_x16());
            }
            0x88 => {
                let mask = if self.is_x16() { 0xffff } else { 0x00ff };
                self.y = self.y.wrapping_sub(1) & mask;
                self.set_nz(self.y, self.is_x16());
            }

            // Branches, JMP, JSR, RTS
            0x80 => self.branch(true),
            0x10 => self.branch((self.p & P816_N) == 0),
            0x30 => self.branch((self.p & P816_N) != 0),
            0x90 => self.branch((self.p & P816_C) == 0),
            0xb0 => self.branch((self.p & P816_C) != 0),
            0xd0 => self.branch((self.p & P816_Z) == 0),
            0xf0 => self.branch((self.p & P816_Z) != 0),
            0x4c => self.pc = self.fetch_u16(),
            0x20 => {
                let target = self.fetch_u16();
                self.push_u16(self.pc.wrapping_sub(1));
                self.pc = target;
            }
            0x60 => self.pc = self.pop_u16().wrapping_add(1),

            // LDA / STA / LDX / STX / LDY / STY
            0xa9 => {
                let v = self.fetch_m();
                self.set_a(v);
            }
            0xa5 | 0xad => {
                let a = if op == 0xa5 {
                    self.d.wrapping_add(u16::from(self.fetch_u8()))
                } else {
                    self.fetch_u16()
                };
                let v = self.read_m(a);
                self.set_a(v);
            }
            0x85 | 0x8d => {
                let a = if op == 0x85 {
                    self.d.wrapping_add(u16::from(self.fetch_u8()))
                } else {
                    self.fetch_u16()
                };
                self.write_m(a, self.c);
            }
            0xa2 | 0xa6 | 0xae => {
                self.x = match op {
                    0xa2 => self.fetch_x(),
                    0xa6 => {
                        let a = self.d.wrapping_add(u16::from(self.fetch_u8()));
                        self.read_x(a)
                    }
                    _ => {
                        let a = self.fetch_u16();
                        self.read_x(a)
                    }
                };
                self.set_nz(self.x, self.is_x16());
            }
            0x86 | 0x8e => {
                let a = if op == 0x86 {
                    self.d.wrapping_add(u16::from(self.fetch_u8()))
                } else {
                    self.fetch_u16()
                };
                self.write_x(a, self.x);
            }
            0xa0 | 0xa4 | 0xac => {
                self.y = match op {
                    0xa0 => self.fetch_x(),
                    0xa4 => {
                        let a = self.d.wrapping_add(u16::from(self.fetch_u8()));
                        self.read_x(a)
                    }
                    _ => {
                        let a = self.fetch_u16();
                        self.read_x(a)
                    }
                };
                self.set_nz(self.y, self.is_x16());
            }
            0x84 | 0x8c => {
                let a = if op == 0x84 {
                    self.d.wrapping_add(u16::from(self.fetch_u8()))
                } else {
                    self.fetch_u16()
                };
                self.write_x(a, self.y);
            }

            // ALU (imm & dp): ORA, AND, EOR, ADC, CMP, SBC
            0x09 | 0x05 | 0x29 | 0x25 | 0x49 | 0x45 | 0x69 | 0x65 | 0xc9 | 0xc5 | 0xe9 | 0xe5 => {
                let v = if (op & 0x0f) == 0x09 {
                    self.fetch_m()
                } else {
                    let a = self.d.wrapping_add(u16::from(self.fetch_u8()));
                    self.read_m(a)
                };
                match op >> 5 {
                    0 => self.set_a(self.c | v),
                    1 => self.set_a(self.c & v),
                    2 => self.set_a(self.c ^ v),
                    3 => self.adc(v),
                    6 => {
                        let wide = self.is_m16();
                        let mask = if wide { 0xffff } else { 0x00ff };
                        let lhs = self.c & mask;
                        let rhs = v & mask;
                        self.set_flag(P816_C, lhs >= rhs);
                        self.set_nz(lhs.wrapping_sub(rhs), wide);
                    }
                    _ => self.adc(!v),
                }
            }

            _ => return StepStatus::Trap(Trap::IllegalInstruction("illegal wdc65816 opcode")),
        }
        StepStatus::Continue
    }

    fn reset(&mut self) {
        self.c = 0;
        self.x = 0;
        self.y = 0;
        self.s = 0x01ff;
        self.d = 0;
        self.pc = 0;
        self.p = P816_M | P816_X;
        self.emulation = true;
    }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;

    use super::*;

    #[test]
    fn wdc65816_native_16bit_and_emulation_8bit() {
        let mut cpu = Wdc65816 {
            pc: 0x0200,
            ..Default::default()
        };
        // Subroutine at $0290: INC A; RTS
        assert_eq!(cpu.load_program(0x0290, &[0x1a, 0x60]), Ok(()));
        assert_eq!(
            cpu.load_program(
                0x0200,
                &[
                    0xea, // NOP
                    // 8-bit emulation mode ops
                    0xa9, 0x10, 0x85, 0x10, 0xa5, 0x10, // LDA #0x10; STA $10; LDA $10
                    0x18, 0x69, 0x05, 0xc9, 0x15, // 8-bit ADC & CMP
                    0xa2, 0x02, 0x86, 0x11, 0xa6, 0x11, // LDX/STX dp
                    0xa0, 0x03, 0x84, 0x12, 0xa4, 0x12, // LDY/STY dp
                    0x48, 0x68, 0xda, 0xfa, 0x5a, 0x7a, // PHA PLA PHX PLX PHY PLY (8-bit)
                    0xaa, 0xa8, 0xe8, 0xca, 0xc8, 0x88, // TAX TAY INX DEX INY DEY (8-bit)
                    // Switch to 16-bit native mode: CLC; XCE; REP #$30
                    0x18, 0xfb, 0xc2, 0x30,
                    // 16-bit arithmetic: LDA #$1000; CLC; ADC #$0234; STA $0300; JSR $0290 -> $1235
                    0xa9, 0x00, 0x10, // LDA #$1000
                    0x18, // CLC
                    0x69, 0x34, 0x02, // ADC #$0234 -> $1234
                    0x20, 0x90, 0x02, // JSR $0290 -> $1235
                    0x8d, 0x00, 0x03, // STA $0300
                    0xad, 0x00, 0x03, // LDA $0300
                    // 16-bit X/Y loads/stores/stack/inc/dec/transfers
                    0xa2, 0x11, 0x22, 0x8e, 0x02, 0x03, 0xae, 0x02, 0x03, // LDX/STX abs
                    0xa0, 0x33, 0x44, 0x8c, 0x04, 0x03, 0xac, 0x04, 0x03, // LDY/STY abs
                    0x48, 0x68, 0xda, 0xfa, 0x5a, 0x7a, // 16-bit push/pop
                    0xaa, 0x8a, 0xa8, 0x98, // TAX TXA TAY TYA
                    0x5b, 0x7b, 0x3b, 0x1b, 0xeb, // TCD TDC TSC TCS XBA
                    0xa9, 0x00, 0x00, 0x5b, // reset D = 0
                    0x1a, 0x3a, 0xe8, 0xca, 0xc8, 0x88, // INC/DEC A/X/Y (16-bit)
                    // ALU imm & dp: ORA, AND, EOR, CMP, SBC
                    0x09, 0x0f, 0x00, 0x29, 0xff, 0x00, 0x49, 0x01, 0x00, 0xc9, 0x0e, 0x00, 0x38,
                    0xe9, 0x01, 0x00, 0x05, 0x10, // ORA dp
                    // Branches (offset 0)
                    0x80, 0x00, 0x10, 0x00, 0x30, 0x00, 0x90, 0x00, 0xb0, 0x00, 0xd0, 0x00, 0xf0,
                    0x00,
                    // SEP #$20 (X stays 16-bit), SEP #$10 (X becomes 8-bit), SEC; XCE + JMP $02A0
                    0xe2, 0x20, 0xe2, 0x10, 0x38, 0xfb, 0x4c, 0xa0, 0x02,
                ],
            ),
            Ok(())
        );
        assert_eq!(cpu.load_program(0x02a0, &[0xdb]), Ok(())); // STP
        assert_eq!(cpu.run(200).reason, HaltReason::Halted);
        assert_eq!(cpu.read_u16(0x0300), Ok(0x1235));
        assert!(cpu.emulation);

        let mut bad = Wdc65816::new();
        assert_eq!(bad.load_program(0, &[0x02]), Ok(()));
        assert_eq!(
            bad.run(5),
            RunResult {
                reason: HaltReason::Trap(Trap::IllegalInstruction("illegal wdc65816 opcode")),
                steps: 1,
            }
        );

        let mut inf = Wdc65816::new();
        assert_eq!(inf.load_program(0, &[0x80, 0xfe]), Ok(())); // BRA -2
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
        let mut emu: Box<dyn Emulator> = Box::new(Wdc65816::new());
        assert_eq!(emu.target(), TargetSpec::wdc65816());
        assert_eq!(emu.pc(), 0);
        assert_eq!(emu.read_reg("s"), Ok(0x01ff));
        assert_eq!(emu.read_reg("p"), Ok(u64::from(P816_M | P816_X)));
        assert_eq!(emu.read_reg("emulation"), Ok(1));
        assert_eq!(emu.set_pc(0x0200), Ok(()));
        assert_eq!(emu.pc(), 0x0200);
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
        assert_eq!(emu.write_reg("C", 0x1234), Ok(()));
        assert_eq!(emu.read_reg("c"), Ok(0x1234));
        assert_eq!(emu.write_reg("X", 0x2345), Ok(()));
        assert_eq!(emu.read_reg("x"), Ok(0x2345));
        assert_eq!(emu.write_reg("Y", 0x3456), Ok(()));
        assert_eq!(emu.read_reg("y"), Ok(0x3456));
        assert_eq!(emu.write_reg("SP", 0x01fe), Ok(()));
        assert_eq!(emu.read_reg("s"), Ok(0x01fe));
        assert_eq!(emu.read_reg("sp"), Ok(0x01fe));
        assert_eq!(emu.write_reg("s", 0x01fc), Ok(()));
        assert_eq!(emu.read_reg("s"), Ok(0x01fc));
        assert_eq!(emu.write_reg("D", 0x0100), Ok(()));
        assert_eq!(emu.read_reg("d"), Ok(0x0100));
        assert_eq!(emu.write_reg("PC", 0x0200), Ok(()));
        assert_eq!(emu.read_reg("pc"), Ok(0x0200));
        assert_eq!(emu.write_reg("EMULATION", 0), Ok(()));
        assert_eq!(emu.read_reg("emulation"), Ok(0));
        assert_eq!(emu.write_reg("P", 0x00), Ok(()));
        assert_eq!(emu.read_reg("p"), Ok(0x00));
        assert_eq!(
            emu.write_reg("emulation", 2),
            Err(EmuError::ValueOutOfRange { value: 2, max: 1 })
        );
        assert_eq!(
            emu.write_reg("p", 0x100),
            Err(EmuError::ValueOutOfRange {
                value: 0x100,
                max: 0xff,
            })
        );
        assert_eq!(
            emu.write_reg("c", 0x1_0000),
            Err(EmuError::ValueOutOfRange {
                value: 0x1_0000,
                max: 0xffff,
            })
        );
        assert_eq!(emu.read_reg("bogus"), Err(EmuError::UnknownRegister));
        assert_eq!(emu.write_reg("bogus", 0), Err(EmuError::UnknownRegister));

        // Unified Von Neumann Code/Data spaces (16-bit native mode: LDA #$5678; STP)
        assert_eq!(
            emu.write_space(MemorySpace::Code, 0x0200, &[0xa9, 0x78, 0x56, 0xdb]),
            Ok(())
        );
        let mut buf = [0u8; 4];
        assert_eq!(emu.read_space(MemorySpace::Data, 0x0200, &mut buf), Ok(()));
        assert_eq!(buf, [0xa9, 0x78, 0x56, 0xdb]);
        assert!(emu.read_space(MemorySpace::Data, 0xffff, &mut buf).is_err());

        // Step & Run
        assert_eq!(emu.step(), StepStatus::Continue);
        assert_eq!(emu.read_reg("c"), Ok(0x5678));
        assert_eq!(emu.step(), StepStatus::Halted);

        // Reset restores power-on emulation defaults while preserving RAM
        emu.reset();
        assert_eq!(emu.pc(), 0);
        assert_eq!(emu.read_reg("c"), Ok(0));
        assert_eq!(emu.read_reg("s"), Ok(0x01ff));
        assert_eq!(emu.read_reg("p"), Ok(u64::from(P816_M | P816_X)));
        assert_eq!(emu.read_reg("emulation"), Ok(1));
        assert_eq!(emu.read_u8(0x0200), Ok(0xa9));

        // Switch back to native 16-bit mode via register writes and run loaded program
        assert_eq!(emu.write_reg("emulation", 0), Ok(()));
        assert_eq!(emu.write_reg("p", 0), Ok(()));
        assert_eq!(emu.set_pc(0x0200), Ok(()));
        assert_eq!(
            emu.run(10),
            RunResult {
                reason: HaltReason::Halted,
                steps: 2,
            }
        );
        assert_eq!(emu.read_reg("c"), Ok(0x5678));
    }
}
