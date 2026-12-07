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
/// Half-carry flag (`H`, bit 4).
pub const FLAG_H: u8 = 0x10;
/// Parity/overflow flag (`P/V`, bit 2).
pub const FLAG_PV: u8 = 0x04;
/// Subtract flag (`N`, bit 1).
pub const FLAG_N: u8 = 0x02;
/// Carry flag (`C`, bit 0).
pub const FLAG_C: u8 = 0x01;

const REGISTER_NAMES: &[&str] = &[
    "a", "f", "b", "c", "d", "e", "h", "l", "af_alt", "bc_alt", "de_alt", "hl_alt", "ix", "iy",
    "sp", "pc",
];

/// Clean-room Zilog Z80 CPU emulator.
#[derive(Clone, Debug)]
pub struct Z80 {
    /// Accumulator `A`.
    pub a: u8,
    /// Flags `F`.
    pub f: u8,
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
    /// Shadow `AF'`.
    pub af_alt: u16,
    /// Shadow `BC'`.
    pub bc_alt: u16,
    /// Shadow `DE'`.
    pub de_alt: u16,
    /// Shadow `HL'`.
    pub hl_alt: u16,
    /// Index register `IX`.
    pub ix: u16,
    /// Index register `IY`.
    pub iy: u16,
    /// Stack pointer `SP`.
    pub sp: u16,
    /// Program counter `PC`.
    pub pc: u16,
    ram: Ram64k,
}

impl Default for Z80 {
    fn default() -> Self {
        Self::new()
    }
}

impl Z80 {
    /// Creates a new Z80 CPU with zeroed 64 KiB RAM.
    #[must_use]
    pub fn new() -> Self {
        Self {
            a: 0,
            f: 0,
            b: 0,
            c: 0,
            d: 0,
            e: 0,
            h: 0,
            l: 0,
            af_alt: 0,
            bc_alt: 0,
            de_alt: 0,
            hl_alt: 0,
            ix: 0,
            iy: 0,
            sp: 0,
            pc: 0,
            ram: Ram64k::new(),
        }
    }

    /// Returns register pair `BC`.
    #[must_use]
    pub const fn bc(&self) -> u16 {
        u16::from_be_bytes([self.b, self.c])
    }

    /// Returns register pair `DE`.
    #[must_use]
    pub const fn de(&self) -> u16 {
        u16::from_be_bytes([self.d, self.e])
    }

    /// Returns register pair `HL`.
    #[must_use]
    pub const fn hl(&self) -> u16 {
        u16::from_be_bytes([self.h, self.l])
    }

    const fn af(&self) -> u16 {
        u16::from_be_bytes([self.a, self.f])
    }

    fn set_af(&mut self, val: u16) {
        let [a, f] = val.to_be_bytes();
        self.a = a;
        self.f = f;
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
            self.f |= mask;
        } else {
            self.f &= !mask;
        }
    }

    fn set_szp(&mut self, val: u8) {
        self.set_flag(FLAG_S, (val & 0x80) != 0);
        self.set_flag(FLAG_Z, val == 0);
        self.set_flag(FLAG_PV, val.count_ones().is_multiple_of(2));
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

    fn get_dd(&self, dd: u8) -> u16 {
        match dd & 0x03 {
            0 => self.bc(),
            1 => self.de(),
            2 => self.hl(),
            _ => self.sp,
        }
    }

    fn set_dd(&mut self, dd: u8, val: u16) {
        let [hi, lo] = val.to_be_bytes();
        match dd & 0x03 {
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
            0 => (self.f & FLAG_Z) == 0,  // NZ
            1 => (self.f & FLAG_Z) != 0,  // Z
            2 => (self.f & FLAG_C) == 0,  // NC
            3 => (self.f & FLAG_C) != 0,  // C
            4 => (self.f & FLAG_PV) == 0, // PO
            5 => (self.f & FLAG_PV) != 0, // PE
            6 => (self.f & FLAG_S) == 0,  // P
            _ => (self.f & FLAG_S) != 0,  // M
        }
    }

    fn alu(&mut self, op: u8, val: u8) {
        match op & 0x07 {
            0 | 1 => {
                let carry = if (op & 1) != 0 { self.f & FLAG_C } else { 0 };
                let sum = u16::from(self.a) + u16::from(val) + u16::from(carry);
                #[expect(clippy::cast_possible_truncation, reason = "8-bit ALU result")]
                let res = sum as u8;
                let overflow = ((!(self.a ^ val)) & (self.a ^ res) & 0x80) != 0;
                self.set_flag(FLAG_H, ((self.a & 0x0f) + (val & 0x0f) + carry) > 0x0f);
                self.set_flag(FLAG_C, sum > 0xff);
                self.set_flag(FLAG_N, false);
                self.set_flag(FLAG_S, (res & 0x80) != 0);
                self.set_flag(FLAG_Z, res == 0);
                self.set_flag(FLAG_PV, overflow);
                self.a = res;
            }
            2 | 3 | 7 => {
                let borrow = if (op & 0x07) == 3 { self.f & FLAG_C } else { 0 };
                let rhs = u16::from(val) + u16::from(borrow);
                let diff = u16::from(self.a).wrapping_sub(rhs);
                #[expect(clippy::cast_possible_truncation, reason = "8-bit ALU result")]
                let res = diff as u8;
                let overflow = (((self.a ^ val) & (self.a ^ res)) & 0x80) != 0;
                self.set_flag(FLAG_H, (self.a & 0x0f) < (val & 0x0f) + borrow);
                self.set_flag(FLAG_C, u16::from(self.a) < rhs);
                self.set_flag(FLAG_N, true);
                self.set_flag(FLAG_S, (res & 0x80) != 0);
                self.set_flag(FLAG_Z, res == 0);
                self.set_flag(FLAG_PV, overflow);
                if (op & 0x07) != 7 {
                    self.a = res;
                }
            }
            4 => {
                self.a &= val;
                self.set_flag(FLAG_H, true);
                self.set_flag(FLAG_N, false);
                self.set_flag(FLAG_C, false);
                self.set_szp(self.a);
            }
            5 => {
                self.a ^= val;
                self.set_flag(FLAG_H, false);
                self.set_flag(FLAG_N, false);
                self.set_flag(FLAG_C, false);
                self.set_szp(self.a);
            }
            _ => {
                self.a |= val;
                self.set_flag(FLAG_H, false);
                self.set_flag(FLAG_N, false);
                self.set_flag(FLAG_C, false);
                self.set_szp(self.a);
            }
        }
    }

    fn inc_u8(&mut self, val: u8) -> u8 {
        let res = val.wrapping_add(1);
        self.set_flag(FLAG_H, (val & 0x0f) == 0x0f);
        self.set_flag(FLAG_PV, val == 0x7f);
        self.set_flag(FLAG_N, false);
        self.set_flag(FLAG_S, (res & 0x80) != 0);
        self.set_flag(FLAG_Z, res == 0);
        res
    }

    fn dec_u8(&mut self, val: u8) -> u8 {
        let res = val.wrapping_sub(1);
        self.set_flag(FLAG_H, val.trailing_zeros() >= 4);
        self.set_flag(FLAG_PV, val == 0x80);
        self.set_flag(FLAG_N, true);
        self.set_flag(FLAG_S, (res & 0x80) != 0);
        self.set_flag(FLAG_Z, res == 0);
        res
    }

    fn jr(&mut self, cond: bool) {
        let disp = self.fetch_u8().cast_signed();
        if cond {
            self.pc = self.pc.wrapping_add_signed(i16::from(disp));
        }
    }

    fn exec_cb(&mut self) {
        let op = self.fetch_u8();
        let reg = op & 0x07;
        let bit = (op >> 3) & 0x07;
        let val = self.get_reg(reg);
        match op >> 6 {
            0 => {
                let (res, carry) = match bit {
                    0 => (val.rotate_left(1), (val & 0x80) != 0),  // RLC
                    1 => (val.rotate_right(1), (val & 0x01) != 0), // RRC
                    2 => ((val << 1) | (self.f & FLAG_C), (val & 0x80) != 0), // RL
                    3 => ((val >> 1) | ((self.f & FLAG_C) << 7), (val & 0x01) != 0), // RR
                    4 => (val << 1, (val & 0x80) != 0),            // SLA
                    5 => ((val >> 1) | (val & 0x80), (val & 0x01) != 0), // SRA
                    6 => ((val << 1) | 1, (val & 0x80) != 0),      // SLL
                    _ => (val >> 1, (val & 0x01) != 0),            // SRL
                };
                self.set_flag(FLAG_C, carry);
                self.set_flag(FLAG_H, false);
                self.set_flag(FLAG_N, false);
                self.set_szp(res);
                self.set_reg(reg, res);
            }
            1 => {
                self.set_flag(FLAG_Z, (val & (1 << bit)) == 0);
                self.set_flag(FLAG_H, true);
                self.set_flag(FLAG_N, false);
            }
            2 => self.set_reg(reg, val & !(1 << bit)),
            _ => self.set_reg(reg, val | (1 << bit)),
        }
    }

    fn exec_indexed(&mut self, use_iy: bool) -> Result<(), Trap> {
        let op = self.fetch_u8();
        let idx_val = if use_iy { self.iy } else { self.ix };
        let set_idx = |cpu: &mut Self, v: u16| {
            if use_iy {
                cpu.iy = v;
            } else {
                cpu.ix = v;
            }
        };
        match op {
            0x21 => {
                let nn = self.fetch_u16();
                set_idx(self, nn);
            }
            0x22 => {
                let nn = self.fetch_u16();
                self.ram.write_le16(nn, idx_val);
            }
            0x2a => {
                let nn = self.fetch_u16();
                let v = self.ram.read_le16(nn);
                set_idx(self, v);
            }
            0x23 => set_idx(self, idx_val.wrapping_add(1)),
            0x2b => set_idx(self, idx_val.wrapping_sub(1)),
            0x09 | 0x19 | 0x29 | 0x39 => {
                let dd = op >> 4;
                let rhs = if dd == 2 { idx_val } else { self.get_dd(dd) };
                let sum = u32::from(idx_val) + u32::from(rhs);
                self.set_flag(FLAG_C, sum > 0xffff);
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "16-bit index register result"
                )]
                set_idx(self, sum as u16);
            }
            0x34 => {
                let d = self.fetch_u8().cast_signed();
                let addr = idx_val.wrapping_add_signed(i16::from(d));
                let res = self.inc_u8(self.ram.read_u8(addr));
                self.ram.write_u8(addr, res);
            }
            0x35 => {
                let d = self.fetch_u8().cast_signed();
                let addr = idx_val.wrapping_add_signed(i16::from(d));
                let res = self.dec_u8(self.ram.read_u8(addr));
                self.ram.write_u8(addr, res);
            }
            0x36 => {
                let d = self.fetch_u8().cast_signed();
                let n = self.fetch_u8();
                let addr = idx_val.wrapping_add_signed(i16::from(d));
                self.ram.write_u8(addr, n);
            }
            0x46 | 0x4e | 0x56 | 0x5e | 0x66 | 0x6e | 0x7e => {
                let d = self.fetch_u8().cast_signed();
                let addr = idx_val.wrapping_add_signed(i16::from(d));
                let v = self.ram.read_u8(addr);
                self.set_reg((op >> 3) & 0x07, v);
            }
            0x70..=0x75 | 0x77 => {
                let d = self.fetch_u8().cast_signed();
                let addr = idx_val.wrapping_add_signed(i16::from(d));
                let v = self.get_reg(op & 0x07);
                self.ram.write_u8(addr, v);
            }
            0x86 | 0x8e | 0x96 | 0x9e | 0xa6 | 0xae | 0xb6 | 0xbe => {
                let d = self.fetch_u8().cast_signed();
                let addr = idx_val.wrapping_add_signed(i16::from(d));
                let v = self.ram.read_u8(addr);
                self.alu((op >> 3) & 0x07, v);
            }
            0xe1 => {
                let v = self.pop_u16();
                set_idx(self, v);
            }
            0xe5 => self.push_u16(idx_val),
            0xe9 => self.pc = idx_val,
            0xf9 => self.sp = idx_val,
            _ => return Err(Trap::IllegalInstruction("illegal z80 indexed opcode")),
        }
        Ok(())
    }

    fn exec_ed(&mut self) -> Result<(), Trap> {
        let op = self.fetch_u8();
        match op {
            0x44 => {
                let old = self.a;
                self.a = 0;
                self.alu(2, old);
            }
            0x42 | 0x52 | 0x62 | 0x72 => {
                let rhs = u32::from(self.get_dd((op >> 4) & 0x03)) + u32::from(self.f & FLAG_C);
                let hl = u32::from(self.hl());
                let diff = hl.wrapping_sub(rhs);
                #[expect(clippy::cast_possible_truncation, reason = "16-bit HL result")]
                let res = diff as u16;
                self.set_flag(FLAG_C, hl < rhs);
                self.set_flag(FLAG_Z, res == 0);
                self.set_flag(FLAG_S, (res & 0x8000) != 0);
                self.set_flag(FLAG_N, true);
                self.set_dd(2, res);
            }
            0x4a | 0x5a | 0x6a | 0x7a => {
                let rhs = u32::from(self.get_dd((op >> 4) & 0x03)) + u32::from(self.f & FLAG_C);
                let sum = u32::from(self.hl()) + rhs;
                #[expect(clippy::cast_possible_truncation, reason = "16-bit HL result")]
                let res = sum as u16;
                self.set_flag(FLAG_C, sum > 0xffff);
                self.set_flag(FLAG_Z, res == 0);
                self.set_flag(FLAG_S, (res & 0x8000) != 0);
                self.set_flag(FLAG_N, false);
                self.set_dd(2, res);
            }
            0x43 | 0x53 | 0x63 | 0x73 => {
                let addr = self.fetch_u16();
                let val = self.get_dd((op >> 4) & 0x03);
                self.ram.write_le16(addr, val);
            }
            0x4b | 0x5b | 0x6b | 0x7b => {
                let addr = self.fetch_u16();
                let val = self.ram.read_le16(addr);
                self.set_dd((op >> 4) & 0x03, val);
            }
            0xa0 | 0xa8 | 0xb0 | 0xb8 => {
                let dec = (op & 0x08) != 0;
                let repeat = (op & 0x10) != 0;
                let byte = self.ram.read_u8(self.hl());
                self.ram.write_u8(self.de(), byte);
                let delta = if dec { 0xffffu16 } else { 1u16 };
                self.set_dd(2, self.hl().wrapping_add(delta));
                self.set_dd(1, self.de().wrapping_add(delta));
                let bc = self.bc().wrapping_sub(1);
                self.set_dd(0, bc);
                self.set_flag(FLAG_PV, bc != 0);
                self.set_flag(FLAG_H, false);
                self.set_flag(FLAG_N, false);
                if repeat && bc != 0 {
                    self.pc = self.pc.wrapping_sub(2);
                }
            }
            0xa1 | 0xb1 => {
                let repeat = (op & 0x10) != 0;
                let val = self.ram.read_u8(self.hl());
                let diff = self.a.wrapping_sub(val);
                self.set_dd(2, self.hl().wrapping_add(1));
                let bc = self.bc().wrapping_sub(1);
                self.set_dd(0, bc);
                self.set_flag(FLAG_Z, diff == 0);
                self.set_flag(FLAG_S, (diff & 0x80) != 0);
                self.set_flag(FLAG_PV, bc != 0);
                self.set_flag(FLAG_N, true);
                if repeat && bc != 0 && diff != 0 {
                    self.pc = self.pc.wrapping_sub(2);
                }
            }
            _ => return Err(Trap::IllegalInstruction("illegal z80 ed opcode")),
        }
        Ok(())
    }
}

impl Emulator for Z80 {
    fn target(&self) -> TargetSpec {
        TargetSpec::z80()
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
        } else if name.eq_ignore_ascii_case("f") {
            Ok(u64::from(self.f))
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
        } else if name.eq_ignore_ascii_case("af_alt") {
            Ok(u64::from(self.af_alt))
        } else if name.eq_ignore_ascii_case("bc_alt") {
            Ok(u64::from(self.bc_alt))
        } else if name.eq_ignore_ascii_case("de_alt") {
            Ok(u64::from(self.de_alt))
        } else if name.eq_ignore_ascii_case("hl_alt") {
            Ok(u64::from(self.hl_alt))
        } else if name.eq_ignore_ascii_case("ix") {
            Ok(u64::from(self.ix))
        } else if name.eq_ignore_ascii_case("iy") {
            Ok(u64::from(self.iy))
        } else if name.eq_ignore_ascii_case("sp") {
            Ok(u64::from(self.sp))
        } else if name.eq_ignore_ascii_case("pc") {
            Ok(u64::from(self.pc))
        } else if name.eq_ignore_ascii_case("af") {
            Ok(u64::from(self.af()))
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
        } else if name.eq_ignore_ascii_case("f") {
            self.f = checked_u8(value)?;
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
        } else if name.eq_ignore_ascii_case("af_alt") {
            self.af_alt = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("bc_alt") {
            self.bc_alt = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("de_alt") {
            self.de_alt = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("hl_alt") {
            self.hl_alt = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("ix") {
            self.ix = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("iy") {
            self.iy = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("sp") {
            self.sp = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("pc") {
            self.pc = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("af") {
            self.set_af(checked_u16(value)?);
        } else if name.eq_ignore_ascii_case("bc") {
            self.set_dd(0, checked_u16(value)?);
        } else if name.eq_ignore_ascii_case("de") {
            self.set_dd(1, checked_u16(value)?);
        } else if name.eq_ignore_ascii_case("hl") {
            self.set_dd(2, checked_u16(value)?);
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
        reason = "single Z80 primary opcode dispatch keeps instruction layout transparent"
    )]
    fn step(&mut self) -> StepStatus {
        let op = self.fetch_u8();
        match op {
            0x00 => {}                         // NOP
            0x76 => return StepStatus::Halted, // HALT

            // Prefixes
            0xcb => self.exec_cb(),
            0xdd => {
                if let Err(trap) = self.exec_indexed(false) {
                    return StepStatus::Trap(trap);
                }
            }
            0xfd => {
                if let Err(trap) = self.exec_indexed(true) {
                    return StepStatus::Trap(trap);
                }
            }
            0xed => {
                if let Err(trap) = self.exec_ed() {
                    return StepStatus::Trap(trap);
                }
            }

            // Relative jumps & DJNZ & EX AF,AF'
            0x08 => {
                let cur = self.af();
                self.set_af(self.af_alt);
                self.af_alt = cur;
            }
            0x10 => {
                self.b = self.b.wrapping_sub(1);
                self.jr(self.b != 0);
            }
            0x18 => self.jr(true),
            0x20 => self.jr((self.f & FLAG_Z) == 0),
            0x28 => self.jr((self.f & FLAG_Z) != 0),
            0x30 => self.jr((self.f & FLAG_C) == 0),
            0x38 => self.jr((self.f & FLAG_C) != 0),

            // LD r, r' (0x40..=0x7F except 0x76)
            0x40..=0x7f => {
                let v = self.get_reg(op & 0x07);
                self.set_reg((op >> 3) & 0x07, v);
            }

            // ALU A, r (0x80..=0xBF)
            0x80..=0xbf => {
                let v = self.get_reg(op & 0x07);
                self.alu((op >> 3) & 0x07, v);
            }

            // LD r, n
            0x06 | 0x0e | 0x16 | 0x1e | 0x26 | 0x2e | 0x36 | 0x3e => {
                let v = self.fetch_u8();
                self.set_reg((op >> 3) & 0x07, v);
            }

            // INC r / DEC r
            0x04 | 0x0c | 0x14 | 0x1c | 0x24 | 0x2c | 0x34 | 0x3c => {
                let r = (op >> 3) & 0x07;
                let res = self.inc_u8(self.get_reg(r));
                self.set_reg(r, res);
            }
            0x05 | 0x0d | 0x15 | 0x1d | 0x25 | 0x2d | 0x35 | 0x3d => {
                let r = (op >> 3) & 0x07;
                let res = self.dec_u8(self.get_reg(r));
                self.set_reg(r, res);
            }

            // LD dd, nn / INC dd / DEC dd / ADD HL, dd
            0x01 | 0x11 | 0x21 | 0x31 => {
                let v = self.fetch_u16();
                self.set_dd(op >> 4, v);
            }
            0x03 | 0x13 | 0x23 | 0x33 => {
                let dd = op >> 4;
                self.set_dd(dd, self.get_dd(dd).wrapping_add(1));
            }
            0x0b | 0x1b | 0x2b | 0x3b => {
                let dd = op >> 4;
                self.set_dd(dd, self.get_dd(dd).wrapping_sub(1));
            }
            0x09 | 0x19 | 0x29 | 0x39 => {
                let sum = u32::from(self.hl()) + u32::from(self.get_dd(op >> 4));
                self.set_flag(FLAG_C, sum > 0xffff);
                self.set_flag(FLAG_N, false);
                #[expect(clippy::cast_possible_truncation, reason = "16-bit HL result")]
                self.set_dd(2, sum as u16);
            }

            // Direct & indirect loads/stores
            0x02 => self.ram.write_u8(self.bc(), self.a),
            0x12 => self.ram.write_u8(self.de(), self.a),
            0x0a => self.a = self.ram.read_u8(self.bc()),
            0x1a => self.a = self.ram.read_u8(self.de()),
            0x22 => {
                let a = self.fetch_u16();
                self.ram.write_le16(a, self.hl());
            }
            0x2a => {
                let a = self.fetch_u16();
                let v = self.ram.read_le16(a);
                self.set_dd(2, v);
            }
            0x32 => {
                let a = self.fetch_u16();
                self.ram.write_u8(a, self.a);
            }
            0x3a => {
                let a = self.fetch_u16();
                self.a = self.ram.read_u8(a);
            }

            // Rotates, CPL, SCF, CCF
            0x07 => {
                let c = (self.a & 0x80) != 0;
                self.a = self.a.rotate_left(1);
                self.set_flag(FLAG_C, c);
            }
            0x0f => {
                let c = (self.a & 0x01) != 0;
                self.a = self.a.rotate_right(1);
                self.set_flag(FLAG_C, c);
            }
            0x17 => {
                let old_c = self.f & FLAG_C;
                self.set_flag(FLAG_C, (self.a & 0x80) != 0);
                self.a = (self.a << 1) | old_c;
            }
            0x1f => {
                let old_c = (self.f & FLAG_C) << 7;
                self.set_flag(FLAG_C, (self.a & 0x01) != 0);
                self.a = (self.a >> 1) | old_c;
            }
            0x2f => self.a = !self.a,
            0x37 => self.set_flag(FLAG_C, true),
            0x3f => self.f ^= FLAG_C,

            // ALU A, n
            0xc6 | 0xce | 0xd6 | 0xde | 0xe6 | 0xee | 0xf6 | 0xfe => {
                let v = self.fetch_u8();
                self.alu((op >> 3) & 0x07, v);
            }

            // Exchanges
            0xd9 => {
                let (bc, de, hl) = (self.bc(), self.de(), self.hl());
                self.set_dd(0, self.bc_alt);
                self.set_dd(1, self.de_alt);
                self.set_dd(2, self.hl_alt);
                self.bc_alt = bc;
                self.de_alt = de;
                self.hl_alt = hl;
            }
            0xe3 => {
                let top = self.ram.read_le16(self.sp);
                self.ram.write_le16(self.sp, self.hl());
                self.set_dd(2, top);
            }
            0xeb => {
                core::mem::swap(&mut self.d, &mut self.h);
                core::mem::swap(&mut self.e, &mut self.l);
            }

            // PUSH / POP
            0xc5 | 0xd5 | 0xe5 => self.push_u16(self.get_dd((op >> 4) & 0x03)),
            0xf5 => self.push_u16(self.af()),
            0xc1 | 0xd1 | 0xe1 => {
                let v = self.pop_u16();
                self.set_dd((op >> 4) & 0x03, v);
            }
            0xf1 => {
                let v = self.pop_u16();
                self.set_af(v);
            }

            // Jumps, Calls, Returns, RST, JP (HL), LD SP,HL
            0xc3 => self.pc = self.fetch_u16(),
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

            _ => return StepStatus::Trap(Trap::IllegalInstruction("illegal z80 opcode")),
        }
        StepStatus::Continue
    }

    fn reset(&mut self) {
        self.a = 0;
        self.f = 0;
        self.b = 0;
        self.c = 0;
        self.d = 0;
        self.e = 0;
        self.h = 0;
        self.l = 0;
        self.af_alt = 0;
        self.bc_alt = 0;
        self.de_alt = 0;
        self.hl_alt = 0;
        self.ix = 0;
        self.iy = 0;
        self.sp = 0;
        self.pc = 0;
    }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;

    use super::*;

    #[test]
    fn djnz_loop_ldir_lddr_cpir_and_shadow_regs() {
        // Copy 4 bytes via LDIR, copy back in reverse via LDDR, search via CPIR, sum via DJNZ.
        let mut cpu = Z80::default();
        assert_eq!(cpu.load_program(0x0300, &[10, 20, 30, 40]), Ok(()));
        assert_eq!(
            cpu.load_program(
                0x0100,
                &[
                    0x31, 0x00, 0x20, // LD SP, $2000
                    // LDIR: copy 4 bytes from $0300 to $0400
                    0x21, 0x00, 0x03, // LD HL, $0300
                    0x11, 0x00, 0x04, // LD DE, $0400
                    0x01, 0x04, 0x00, // LD BC, 4
                    0xed, 0xb0, // LDIR
                    // LDDR: copy 4 bytes from $0403 down to $0503
                    0x21, 0x03, 0x04, 0x11, 0x03, 0x05, 0x01, 0x04, 0x00, 0xed, 0xb8, // LDDR
                    // CPIR: search for 30 in $0500..$0504
                    0x21, 0x00, 0x05, 0x01, 0x04, 0x00, 0x3e, 30, 0xed, 0xb1, // CPIR
                    // EX AF,AF' and EXX to save results, run DJNZ sum on $0400..$0404
                    0x08, // EX AF,AF'
                    0xd9, // EXX
                    0x21, 0x00, 0x04, // LD HL, $0400
                    0x06, 0x04, // LD B, 4
                    0x3e, 0x00, // LD A, 0
                    // loop at $012D:
                    0x86, // ADD A, (HL)
                    0x23, // INC HL
                    0x10, 0xfc, // DJNZ -4 -> $012D
                    0x76, // HALT
                ],
            ),
            Ok(())
        );
        cpu.pc = 0x0100;
        assert_eq!(cpu.run(200).reason, HaltReason::Halted);
        assert_eq!(cpu.a, 100);
        assert_eq!(cpu.read_u8(0x0502), Ok(30));
        assert_eq!(cpu.hl_alt, 0x0503); // CPIR stopped right past index 2 (30)
        assert_eq!(cpu.bc_alt, 1);
    }

    #[test]
    fn cb_dd_fd_ed_and_base_instructions() {
        let mut cpu = Z80::new();
        assert_eq!(cpu.load_program(0x0008, &[0xc9]), Ok(())); // RST 8 -> RET
        assert_eq!(cpu.load_program(0x0500, &[0xd0, 0xc9]), Ok(())); // RET NC; RET
        assert_eq!(cpu.load_program(0x0600, &[0x76]), Ok(())); // HALT

        assert_eq!(
            cpu.load_program(
                0x0200,
                &[
                    0x00, // NOP
                    0x31, 0x00, 0x20, // LD SP, $2000
                    0x01, 0x00, 0x04, // LD BC, $0400
                    0x11, 0x10, 0x04, // LD DE, $0410
                    0x21, 0x20, 0x04, // LD HL, $0420
                    0x3e, 0x55, // LD A, $55
                    0x47, 0x48, 0x51, 0x5a, 0x77, 0x63, 0x6c, 0x7d,
                    0x7e, // LD r,r' covering all 8
                    0x21, 0x20, 0x04, // LD HL, $0420
                    0x02, 0x12, 0x0a, 0x1a, 0x22, 0x30, 0x04, 0x2a, 0x30, 0x04, 0x32, 0x32, 0x04,
                    0x3a, 0x32, 0x04, // INC/DEC r & dd & ADD HL,dd
                    0x04, 0x05, 0x03, 0x0b, 0x09, 0x19, 0x29, 0x39, // Rotates, CPL, SCF, CCF
                    0x07, 0x0f, 0x17, 0x1f, 0x2f, 0x37, 0x3f, // ALU A,n and ALU A,r
                    0xc6, 0x10, 0x37, 0xce, 0x01, 0xd6, 0x02, 0x37, 0xde, 0x01, 0xe6, 0x0f, 0xee,
                    0x55, 0xf6, 0x02, 0xfe, 0x57, 0x80, // EX DE,HL ; PUSH/POP ; EX (SP),HL
                    0xeb, 0xc5, 0xd5, 0xe5, 0xf5, 0xe3, 0xf1, 0xe1, 0xd1, 0xc1, // RST 8
                    0xcf, // JR & JR cc (NZ, Z, NC, C - both taken and not taken)
                    0x18, 0x00, 0x3e, 0x00, 0xc6, 0x00, // Z=1, C=0
                    0x20, 0x00, 0x28, 0x00, 0x30, 0x00, 0x38, 0x00, // JR NZ/Z/NC/C
                    // CB prefix: RLC/RRC/RL/RR/SLA/SRA/SLL/SRL + BIT/RES/SET
                    0xcb, 0x07, 0xcb, 0x0f, 0xcb, 0x17, 0xcb, 0x1f, 0xcb, 0x27, 0xcb, 0x2f, 0xcb,
                    0x37, 0xcb, 0x3f, 0xcb, 0x47, 0xcb, 0x87, 0xcb, 0xc7,
                    // DD (IX) prefix: LD IX,nn; LD (nn),IX; LD IX,(nn); INC/DEC IX; ADD IX,BC/IX;
                    // LD (IX+d),n; INC/DEC (IX+d); LD (IX+d),A; LD B,(IX+d); ADD A,(IX+d); PUSH/POP IX
                    0xdd, 0x21, 0x40, 0x04, 0xdd, 0x22, 0x50, 0x04, 0xdd, 0x2a, 0x50, 0x04, 0xdd,
                    0x23, 0xdd, 0x2b, 0xdd, 0x09, 0xdd, 0x29, 0xdd, 0x21, 0x40, 0x04, 0xdd, 0x36,
                    0x02, 0x10, 0xdd, 0x34, 0x02, 0xdd, 0x35, 0x02, 0xdd, 0x70, 0x03, 0xdd, 0x77,
                    0x03, 0xdd, 0x46, 0x02, 0xdd, 0x86, 0x02, 0xdd, 0xe5, 0xdd, 0xe1,
                    // FD (IY) prefix: LD IY,nn; LD SP,IY; PUSH/POP IY
                    0xfd, 0x21, 0x00, 0x20, 0xfd, 0xf9, 0xfd, 0xe5, 0xfd, 0xe1,
                    // ED prefix: NEG, SBC HL,BC, ADC HL,DE, LD (nn),BC, LD DE,(nn), LDI, CPI, CPIR (miss)
                    0xed, 0x44, 0xed, 0x42, 0xed, 0x5a, 0xed, 0x43, 0x60, 0x04, 0xed, 0x5b, 0x60,
                    0x04, 0x01, 0x01, 0x00, 0xed, 0xa0, 0xed, 0xa1, 0x01, 0x02, 0x00, 0x3e, 0xfe,
                    0xed,
                    0xb1, // Jump to second block at $0480 for JP/CALL/RET/SP/HL/IX tests
                    0xc3, 0x80, 0x04,
                ],
            ),
            Ok(())
        );
        assert_eq!(
            cpu.load_program(
                0x0480,
                &[
                    // Flags: A=1 -> S=0, Z=0, PV=0, C=0
                    0x3e, 0x01, 0xc6, 0x00, // Z=0,C=0,PV=0,S=0
                    0xc2, 0x87, 0x04, // JP NZ (taken)
                    0xca, 0x00, 0x00, // JP Z (not taken)
                    0xd2, 0x8d, 0x04, // JP NC (taken)
                    0xda, 0x00, 0x00, // JP C (not taken)
                    0xe2, 0x93, 0x04, // JP PO (taken)
                    0xea, 0x00, 0x00, // JP PE (not taken)
                    0xf2, 0x99, 0x04, // JP P (taken)
                    0xfa, 0x00, 0x00, // JP M (not taken)
                    // Conditional CALL & RET (taken & not taken)
                    0xcc, 0x00, 0x05, // CALL Z (not taken)
                    0xc4, 0x00, 0x05, // CALL NZ (taken -> RET NC taken)
                    0x37, // SCF (C=1)
                    0xcd, 0x00, 0x05, // CALL $0500 (RET NC not taken -> RET)
                    // LD SP,HL & JP (HL) -> $04B0 -> JP (IX) -> $0600 -> HALT
                    0x21, 0x00, 0x30, 0xf9, // LD SP, $3000
                    0x21, 0xb0, 0x04, 0xe9, // JP (HL)
                ],
            ),
            Ok(())
        );
        assert_eq!(
            cpu.load_program(0x04b0, &[0xdd, 0x21, 0x00, 0x06, 0xdd, 0xe9]),
            Ok(())
        ); // LD IX,$0600; JP (IX)
        cpu.pc = 0x0200;
        assert_eq!(cpu.run(500).reason, HaltReason::Halted);
        assert_eq!(cpu.sp, 0x3000);
        assert_eq!(cpu.pc, 0x0601);
    }

    #[test]
    fn illegal_opcodes_and_step_limit() {
        // Illegal primary, indexed, and ED opcodes + StepLimit
        for (bytes, expected) in [
            (&[0xd3u8][..], "illegal z80 opcode"),
            (&[0xdd, 0x00][..], "illegal z80 indexed opcode"),
            (&[0xfd, 0x00][..], "illegal z80 indexed opcode"),
            (&[0xed, 0x00][..], "illegal z80 ed opcode"),
        ] {
            let mut bad = Z80::new();
            assert_eq!(bad.load_program(0, bytes), Ok(()));
            assert_eq!(
                bad.run(5),
                RunResult {
                    reason: HaltReason::Trap(Trap::IllegalInstruction(expected)),
                    steps: 1,
                }
            );
        }

        let mut inf = Z80::new();
        assert_eq!(inf.load_program(0, &[0x18, 0xfe]), Ok(())); // JR -2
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
        let mut emu: Box<dyn Emulator> = Box::new(Z80::new());
        assert_eq!(emu.target(), TargetSpec::z80());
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
        assert_eq!(emu.write_reg("A", 0x5a), Ok(()));
        assert_eq!(emu.read_reg("a"), Ok(0x5a));
        assert_eq!(emu.write_reg("F", 0x45), Ok(()));
        assert_eq!(emu.read_reg("f"), Ok(0x45));
        assert_eq!(emu.read_reg("af"), Ok(0x5a45));
        assert_eq!(emu.write_reg("AF", 0x1234), Ok(()));
        assert_eq!(emu.read_reg("a"), Ok(0x12));
        assert_eq!(emu.read_reg("f"), Ok(0x34));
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
        assert_eq!(emu.write_reg("IX", 0x1234), Ok(()));
        assert_eq!(emu.read_reg("ix"), Ok(0x1234));
        assert_eq!(emu.write_reg("SP", 0x4000), Ok(()));
        assert_eq!(emu.read_reg("sp"), Ok(0x4000));
        assert_eq!(emu.write_reg("PC", 0x0100), Ok(()));
        assert_eq!(emu.read_reg("pc"), Ok(0x0100));
        assert_eq!(emu.write_reg("AF_ALT", 0xbeef), Ok(()));
        assert_eq!(emu.read_reg("af_alt"), Ok(0xbeef));
        assert_eq!(emu.write_reg("BC_ALT", 0x1111), Ok(()));
        assert_eq!(emu.read_reg("bc_alt"), Ok(0x1111));
        assert_eq!(emu.write_reg("DE_ALT", 0x2222), Ok(()));
        assert_eq!(emu.read_reg("de_alt"), Ok(0x2222));
        assert_eq!(emu.write_reg("HL_ALT", 0x3333), Ok(()));
        assert_eq!(emu.read_reg("hl_alt"), Ok(0x3333));
        assert_eq!(emu.write_reg("HL", 0x4321), Ok(()));
        assert_eq!(emu.read_reg("h"), Ok(0x43));
        assert_eq!(emu.read_reg("l"), Ok(0x21));
        assert_eq!(
            emu.write_reg("a", 0x100),
            Err(EmuError::ValueOutOfRange {
                value: 0x100,
                max: 0xff,
            })
        );
        assert_eq!(
            emu.write_reg("iy", 0x1_0000),
            Err(EmuError::ValueOutOfRange {
                value: 0x1_0000,
                max: 0xffff,
            })
        );
        assert_eq!(emu.read_reg("bogus"), Err(EmuError::UnknownRegister));
        assert_eq!(emu.write_reg("bogus", 0), Err(EmuError::UnknownRegister));

        // Unified Von Neumann Code/Data spaces
        assert_eq!(
            emu.write_space(MemorySpace::Code, 0x0200, &[0x3e, 0x99, 0x76]),
            Ok(())
        );
        let mut buf = [0u8; 3];
        assert_eq!(emu.read_space(MemorySpace::Data, 0x0200, &mut buf), Ok(()));
        assert_eq!(buf, [0x3e, 0x99, 0x76]);
        assert!(emu.read_space(MemorySpace::Data, 0xffff, &mut buf).is_err());

        // Step & Run
        assert_eq!(emu.set_pc(0x0200), Ok(()));
        assert_eq!(emu.step(), StepStatus::Continue);
        assert_eq!(emu.read_reg("a"), Ok(0x99));
        assert_eq!(emu.step(), StepStatus::Halted);

        // Reset zeroes all registers while preserving RAM
        emu.reset();
        assert_eq!(emu.pc(), 0);
        assert_eq!(emu.read_reg("a"), Ok(0));
        assert_eq!(emu.read_reg("ix"), Ok(0));
        assert_eq!(emu.read_reg("af_alt"), Ok(0));
        assert_eq!(emu.read_u8(0x0200), Ok(0x3e));
        assert_eq!(emu.set_pc(0x0200), Ok(()));
        assert_eq!(
            emu.run(10),
            RunResult {
                reason: HaltReason::Halted,
                steps: 2,
            }
        );
        assert_eq!(emu.read_reg("a"), Ok(0x99));
    }
}
