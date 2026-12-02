#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

pub use stratum_emu::*;

/// PSW trace trap flag (`T`, bit 4).
pub const FLAG_T: u16 = 0x0010;
/// PSW negative condition code (`N`, bit 3).
pub const FLAG_N: u16 = 0x0008;
/// PSW zero condition code (`Z`, bit 2).
pub const FLAG_Z: u16 = 0x0004;
/// PSW overflow condition code (`V`, bit 1).
pub const FLAG_V: u16 = 0x0002;
/// PSW carry condition code (`C`, bit 0).
pub const FLAG_C: u16 = 0x0001;
/// PSW interrupt priority level field mask (`IPL`, bits 7..5).
pub const IPL_MASK: u16 = 0x00e0;

const PROCESSOR_TYPE_KDJ11: u16 = 5;
const VECTOR_BPT: u16 = 0o014;
const VECTOR_IOT: u16 = 0o020;
const VECTOR_EMT: u16 = 0o030;
const VECTOR_TRAP: u16 = 0o034;

const REG_NAMES: [&str; 9] = ["r0", "r1", "r2", "r3", "r4", "r5", "sp", "pc", "psw"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OperandLoc {
    Reg(usize),
    Mem(u16),
}

/// DEC PDP-11 16-bit CPU emulator.
#[derive(Clone, Debug)]
pub struct Pdp11 {
    regs: [u16; 8],
    psw: u16,
    ram: Ram64k,
}

impl Default for Pdp11 {
    fn default() -> Self {
        Self::new()
    }
}

impl Pdp11 {
    /// Creates a new PDP-11 CPU with zeroed registers, PSW, and 64 KiB RAM.
    #[must_use]
    pub fn new() -> Self {
        Self {
            regs: [0; 8],
            psw: 0,
            ram: Ram64k::new(),
        }
    }

    /// Reads general-purpose register `index` (`0..8`, returning `0` if out of range).
    #[must_use]
    pub fn reg(&self, index: usize) -> u16 {
        self.regs.get(index).copied().unwrap_or(0)
    }

    /// Writes general-purpose register `index` (`0..8`, ignoring out-of-range indices).
    pub fn set_reg(&mut self, index: usize, value: u16) {
        if let Some(slot) = self.regs.get_mut(index) {
            *slot = value;
        }
    }

    /// Returns the stack pointer (`R6` / `SP`).
    #[must_use]
    pub const fn sp(&self) -> u16 {
        self.regs[6]
    }

    /// Returns the 16-bit program counter (`R7` / `PC`).
    #[must_use]
    pub const fn pc_u16(&self) -> u16 {
        self.regs[7]
    }

    /// Returns `true` if the `N` (negative) condition code flag is set.
    #[must_use]
    pub const fn flag_n(&self) -> bool {
        (self.psw & FLAG_N) != 0
    }

    /// Returns `true` if the `Z` (zero) condition code flag is set.
    #[must_use]
    pub const fn flag_z(&self) -> bool {
        (self.psw & FLAG_Z) != 0
    }

    /// Returns `true` if the `V` (overflow) condition code flag is set.
    #[must_use]
    pub const fn flag_v(&self) -> bool {
        (self.psw & FLAG_V) != 0
    }

    /// Returns `true` if the `C` (carry) condition code flag is set.
    #[must_use]
    pub const fn flag_c(&self) -> bool {
        (self.psw & FLAG_C) != 0
    }

    fn set_flag(&mut self, mask: u16, on: bool) {
        if on {
            self.psw |= mask;
        } else {
            self.psw &= !mask;
        }
    }

    fn set_nzvc(&mut self, [n, z, v, c]: [bool; 4]) {
        self.set_flag(FLAG_N, n);
        self.set_flag(FLAG_Z, z);
        self.set_flag(FLAG_V, v);
        self.set_flag(FLAG_C, c);
    }

    fn set_nzv0(&mut self, n: bool, z: bool) {
        self.set_flag(FLAG_N, n);
        self.set_flag(FLAG_Z, z);
        self.set_flag(FLAG_V, false);
    }

    fn read_word(&self, addr: u16) -> Result<u16, Trap> {
        if (addr & 1) != 0 {
            return Err(Trap::MemoryOutOfBounds("unaligned 16-bit word read"));
        }
        Ok(self.ram.read_le16(addr))
    }

    fn write_word(&mut self, addr: u16, val: u16) -> Result<(), Trap> {
        if (addr & 1) != 0 {
            return Err(Trap::MemoryOutOfBounds("unaligned 16-bit word write"));
        }
        self.ram.write_le16(addr, val);
        Ok(())
    }

    fn fetch_word(&mut self) -> Result<u16, Trap> {
        let pc = self.regs[7];
        let word = self.read_word(pc)?;
        self.regs[7] = pc.wrapping_add(2);
        Ok(word)
    }

    fn push_word(&mut self, val: u16) -> Result<(), Trap> {
        let sp = self.regs[6].wrapping_sub(2);
        self.regs[6] = sp;
        self.write_word(sp, val)
    }

    fn pop_word(&mut self) -> Result<u16, Trap> {
        let sp = self.regs[6];
        let val = self.read_word(sp)?;
        self.regs[6] = sp.wrapping_add(2);
        Ok(val)
    }

    fn resolve_operand(&mut self, op6: u16, is_byte: bool) -> Result<OperandLoc, Trap> {
        let mode = (op6 >> 3) & 7;
        let r = usize::from(op6 & 7);
        let step: u16 = if !is_byte || r >= 6 { 2 } else { 1 };
        match mode {
            0 => Ok(OperandLoc::Reg(r)),
            1 => Ok(OperandLoc::Mem(self.reg(r))),
            2 => {
                let addr = self.reg(r);
                self.set_reg(r, addr.wrapping_add(step));
                Ok(OperandLoc::Mem(addr))
            }
            3 => {
                let ptr = self.reg(r);
                self.set_reg(r, ptr.wrapping_add(2));
                let ea = self.read_word(ptr)?;
                Ok(OperandLoc::Mem(ea))
            }
            4 => {
                let addr = self.reg(r).wrapping_sub(step);
                self.set_reg(r, addr);
                Ok(OperandLoc::Mem(addr))
            }
            5 => {
                let ptr = self.reg(r).wrapping_sub(2);
                self.set_reg(r, ptr);
                let ea = self.read_word(ptr)?;
                Ok(OperandLoc::Mem(ea))
            }
            6 => {
                let disp = self.fetch_word()?;
                let base = self.reg(r);
                Ok(OperandLoc::Mem(base.wrapping_add(disp)))
            }
            _ => {
                // Mode 7: index deferred (`mode = (op6 >> 3) & 7`).
                let disp = self.fetch_word()?;
                let base = self.reg(r);
                let ea = self.read_word(base.wrapping_add(disp))?;
                Ok(OperandLoc::Mem(ea))
            }
        }
    }

    fn read_loc_word(&self, loc: OperandLoc) -> Result<u16, Trap> {
        match loc {
            OperandLoc::Reg(r) => Ok(self.reg(r)),
            OperandLoc::Mem(addr) => self.read_word(addr),
        }
    }

    fn write_loc_word(&mut self, loc: OperandLoc, val: u16) -> Result<(), Trap> {
        match loc {
            OperandLoc::Reg(r) => {
                self.set_reg(r, val);
                Ok(())
            }
            OperandLoc::Mem(addr) => self.write_word(addr, val),
        }
    }

    fn read_loc_byte(&self, loc: OperandLoc) -> u8 {
        match loc {
            OperandLoc::Reg(r) => {
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "low byte of 16-bit register"
                )]
                let lo = self.reg(r) as u8;
                lo
            }
            OperandLoc::Mem(addr) => self.ram.read_u8(addr),
        }
    }

    fn write_loc_byte(&mut self, loc: OperandLoc, val: u8) {
        match loc {
            OperandLoc::Reg(r) => {
                let hi = self.reg(r) & 0xff00;
                self.set_reg(r, hi | u16::from(val));
            }
            OperandLoc::Mem(addr) => self.ram.write_u8(addr, val),
        }
    }

    fn write_loc_byte_sign_ext_reg(&mut self, loc: OperandLoc, val: u8) {
        match loc {
            OperandLoc::Reg(r) => {
                let signed = i16::from(i8::from_le_bytes([val]));
                self.set_reg(r, u16::from_le_bytes(signed.to_le_bytes()));
            }
            OperandLoc::Mem(addr) => self.ram.write_u8(addr, val),
        }
    }

    fn take_trap_vector(&mut self, vector: u16) -> Result<StepStatus, Trap> {
        let old_psw = self.psw;
        let old_pc = self.regs[7];
        self.push_word(old_psw)?;
        self.push_word(old_pc)?;
        self.regs[7] = self.read_word(vector)?;
        self.psw = self.read_word(vector.wrapping_add(2))?;
        Ok(StepStatus::Continue)
    }

    fn exec_double_word(&mut self, insn: u16) -> Result<StepStatus, Trap> {
        let op = (insn >> 12) & 0xf;
        let src6 = (insn >> 6) & 0x3f;
        let dst6 = insn & 0x3f;
        let src_loc = self.resolve_operand(src6, false)?;
        let src = self.read_loc_word(src_loc)?;
        let dst_loc = self.resolve_operand(dst6, false)?;
        let dst = self.read_loc_word(dst_loc)?;

        match op {
            1 => {
                // mov
                self.write_loc_word(dst_loc, src)?;
                self.set_nzv0((src & 0x8000) != 0, src == 0);
            }
            2 => {
                // cmp: src - dst
                let res = src.wrapping_sub(dst);
                let v = ((src ^ dst) & (src ^ res) & 0x8000) != 0;
                let c = src < dst;
                self.set_nzvc([(res & 0x8000) != 0, res == 0, v, c]);
            }
            3 => {
                // bit: src & dst
                let res = src & dst;
                self.set_nzv0((res & 0x8000) != 0, res == 0);
            }
            4 => {
                // bic: dst <- dst & !src
                let res = dst & !src;
                self.write_loc_word(dst_loc, res)?;
                self.set_nzv0((res & 0x8000) != 0, res == 0);
            }
            5 => {
                // bis: dst <- dst | src
                let res = dst | src;
                self.write_loc_word(dst_loc, res)?;
                self.set_nzv0((res & 0x8000) != 0, res == 0);
            }
            6 => {
                // add: dst <- dst + src
                let sum = u32::from(dst) + u32::from(src);
                #[expect(clippy::cast_possible_truncation, reason = "low 16 bits of sum")]
                let res = sum as u16;
                let v = (!(src ^ dst) & (dst ^ res) & 0x8000) != 0;
                let c = sum > 0xffff;
                self.write_loc_word(dst_loc, res)?;
                self.set_nzvc([(res & 0x8000) != 0, res == 0, v, c]);
            }
            _ => {
                // 0xe: sub: dst <- dst - src
                let res = dst.wrapping_sub(src);
                let v = ((dst ^ src) & (dst ^ res) & 0x8000) != 0;
                let c = dst < src;
                self.write_loc_word(dst_loc, res)?;
                self.set_nzvc([(res & 0x8000) != 0, res == 0, v, c]);
            }
        }
        Ok(StepStatus::Continue)
    }

    fn exec_double_byte(&mut self, insn: u16) -> Result<StepStatus, Trap> {
        let op = (insn >> 12) & 0xf;
        let src6 = (insn >> 6) & 0x3f;
        let dst6 = insn & 0x3f;
        let src_loc = self.resolve_operand(src6, true)?;
        let src = self.read_loc_byte(src_loc);
        let dst_loc = self.resolve_operand(dst6, true)?;
        let dst = self.read_loc_byte(dst_loc);

        match op {
            9 => {
                // movb
                self.write_loc_byte_sign_ext_reg(dst_loc, src);
                self.set_nzv0((src & 0x80) != 0, src == 0);
            }
            0xa => {
                // cmpb: src - dst
                let res = src.wrapping_sub(dst);
                let v = ((src ^ dst) & (src ^ res) & 0x80) != 0;
                let c = src < dst;
                self.set_nzvc([(res & 0x80) != 0, res == 0, v, c]);
            }
            0xb => {
                // bitb
                let res = src & dst;
                self.set_nzv0((res & 0x80) != 0, res == 0);
            }
            0xc => {
                // bicb
                let res = dst & !src;
                self.write_loc_byte(dst_loc, res);
                self.set_nzv0((res & 0x80) != 0, res == 0);
            }
            _ => {
                // 0xd: bisb
                let res = dst | src;
                self.write_loc_byte(dst_loc, res);
                self.set_nzv0((res & 0x80) != 0, res == 0);
            }
        }
        Ok(StepStatus::Continue)
    }

    fn exec_single_word_shift(&mut self, op: u16, dst_loc: OperandLoc) -> Result<StepStatus, Trap> {
        let old = self.read_loc_word(dst_loc)?;
        let (res, new_c) = match op {
            0x0c00 => {
                let c = (old & 1) != 0;
                ((u16::from(self.flag_c()) << 15) | (old >> 1), c)
            }
            0x0c40 => {
                let c = (old & 0x8000) != 0;
                ((old << 1) | u16::from(self.flag_c()), c)
            }
            0x0c80 => {
                let c = (old & 1) != 0;
                let signed = i16::from_le_bytes(old.to_le_bytes()) >> 1;
                (u16::from_le_bytes(signed.to_le_bytes()), c)
            }
            // 0x0cc0: asl
            _ => (old << 1, (old & 0x8000) != 0),
        };
        let n = (res & 0x8000) != 0;
        self.write_loc_word(dst_loc, res)?;
        self.set_nzvc([n, res == 0, n ^ new_c, new_c]);
        Ok(StepStatus::Continue)
    }

    fn exec_single_word(&mut self, insn: u16) -> Result<StepStatus, Trap> {
        let op = insn & 0xffc0;
        let dst_loc = self.resolve_operand(insn & 0x3f, false)?;

        match op {
            0x00c0 => {
                let res = self.read_loc_word(dst_loc)?.swap_bytes();
                self.write_loc_word(dst_loc, res)?;
                let lo = res & 0xff;
                self.set_nzvc([(lo & 0x80) != 0, lo == 0, false, false]);
            }
            0x0a00 => {
                self.write_loc_word(dst_loc, 0)?;
                self.set_nzvc([false, true, false, false]);
            }
            0x0a40 => {
                let res = !self.read_loc_word(dst_loc)?;
                self.write_loc_word(dst_loc, res)?;
                self.set_nzvc([(res & 0x8000) != 0, res == 0, false, true]);
            }
            0x0a80 => {
                let old = self.read_loc_word(dst_loc)?;
                let res = old.wrapping_add(1);
                self.write_loc_word(dst_loc, res)?;
                self.set_flag(FLAG_N, (res & 0x8000) != 0);
                self.set_flag(FLAG_Z, res == 0);
                self.set_flag(FLAG_V, old == 0x7fff);
            }
            0x0ac0 => {
                let old = self.read_loc_word(dst_loc)?;
                let res = old.wrapping_sub(1);
                self.write_loc_word(dst_loc, res)?;
                self.set_flag(FLAG_N, (res & 0x8000) != 0);
                self.set_flag(FLAG_Z, res == 0);
                self.set_flag(FLAG_V, old == 0x8000);
            }
            0x0b00 => {
                let old = self.read_loc_word(dst_loc)?;
                let res = 0u16.wrapping_sub(old);
                self.write_loc_word(dst_loc, res)?;
                self.set_nzvc([(res & 0x8000) != 0, res == 0, res == 0x8000, res != 0]);
            }
            0x0b40 => {
                let old = self.read_loc_word(dst_loc)?;
                let carry = u16::from(self.flag_c());
                let res = old.wrapping_add(carry);
                self.write_loc_word(dst_loc, res)?;
                self.set_nzvc([
                    (res & 0x8000) != 0,
                    res == 0,
                    carry != 0 && old == 0x7fff,
                    carry != 0 && old == 0xffff,
                ]);
            }
            0x0b80 => {
                let old = self.read_loc_word(dst_loc)?;
                let carry = u16::from(self.flag_c());
                let res = old.wrapping_sub(carry);
                self.write_loc_word(dst_loc, res)?;
                self.set_nzvc([
                    (res & 0x8000) != 0,
                    res == 0,
                    carry != 0 && old == 0x8000,
                    carry != 0 && old == 0,
                ]);
            }
            0x0bc0 => {
                let val = self.read_loc_word(dst_loc)?;
                self.set_nzvc([(val & 0x8000) != 0, val == 0, false, false]);
            }
            0x0c00 | 0x0c40 | 0x0c80 | 0x0cc0 => return self.exec_single_word_shift(op, dst_loc),
            _ => {
                // 0x0dc0: sxt
                let n = self.flag_n();
                let res = if n { 0xffff } else { 0x0000 };
                self.write_loc_word(dst_loc, res)?;
                self.set_flag(FLAG_Z, !n);
                self.set_flag(FLAG_V, false);
            }
        }
        Ok(StepStatus::Continue)
    }

    fn exec_single_byte_shift(&mut self, op: u16, dst_loc: OperandLoc) -> StepStatus {
        let old = self.read_loc_byte(dst_loc);
        let (res, new_c) = match op {
            0x8c00 => {
                let c = (old & 1) != 0;
                ((u8::from(self.flag_c()) << 7) | (old >> 1), c)
            }
            0x8c40 => {
                let c = (old & 0x80) != 0;
                ((old << 1) | u8::from(self.flag_c()), c)
            }
            0x8c80 => {
                let c = (old & 1) != 0;
                let signed = i8::from_le_bytes([old]) >> 1;
                (u8::from_le_bytes([signed.to_le_bytes()[0]]), c)
            }
            // 0x8cc0: aslb
            _ => (old << 1, (old & 0x80) != 0),
        };
        let n = (res & 0x80) != 0;
        self.write_loc_byte(dst_loc, res);
        self.set_nzvc([n, res == 0, n ^ new_c, new_c]);
        StepStatus::Continue
    }

    fn exec_single_byte(&mut self, insn: u16) -> Result<StepStatus, Trap> {
        let op = insn & 0xffc0;
        let dst_loc = self.resolve_operand(insn & 0x3f, true)?;

        match op {
            0x8a00 => {
                self.write_loc_byte(dst_loc, 0);
                self.set_nzvc([false, true, false, false]);
            }
            0x8a40 => {
                let res = !self.read_loc_byte(dst_loc);
                self.write_loc_byte(dst_loc, res);
                self.set_nzvc([(res & 0x80) != 0, res == 0, false, true]);
            }
            0x8a80 => {
                let old = self.read_loc_byte(dst_loc);
                let res = old.wrapping_add(1);
                self.write_loc_byte(dst_loc, res);
                self.set_flag(FLAG_N, (res & 0x80) != 0);
                self.set_flag(FLAG_Z, res == 0);
                self.set_flag(FLAG_V, old == 0x7f);
            }
            0x8ac0 => {
                let old = self.read_loc_byte(dst_loc);
                let res = old.wrapping_sub(1);
                self.write_loc_byte(dst_loc, res);
                self.set_flag(FLAG_N, (res & 0x80) != 0);
                self.set_flag(FLAG_Z, res == 0);
                self.set_flag(FLAG_V, old == 0x80);
            }
            0x8b00 => {
                let old = self.read_loc_byte(dst_loc);
                let res = 0u8.wrapping_sub(old);
                self.write_loc_byte(dst_loc, res);
                self.set_nzvc([(res & 0x80) != 0, res == 0, res == 0x80, res != 0]);
            }
            0x8b40 => {
                let old = self.read_loc_byte(dst_loc);
                let carry = u8::from(self.flag_c());
                let res = old.wrapping_add(carry);
                self.write_loc_byte(dst_loc, res);
                self.set_nzvc([
                    (res & 0x80) != 0,
                    res == 0,
                    carry != 0 && old == 0x7f,
                    carry != 0 && old == 0xff,
                ]);
            }
            0x8b80 => {
                let old = self.read_loc_byte(dst_loc);
                let carry = u8::from(self.flag_c());
                let res = old.wrapping_sub(carry);
                self.write_loc_byte(dst_loc, res);
                self.set_nzvc([
                    (res & 0x80) != 0,
                    res == 0,
                    carry != 0 && old == 0x80,
                    carry != 0 && old == 0,
                ]);
            }
            0x8bc0 => {
                let val = self.read_loc_byte(dst_loc);
                self.set_nzvc([(val & 0x80) != 0, val == 0, false, false]);
            }
            0x8c00 | 0x8c40 | 0x8c80 | 0x8cc0 => {
                return Ok(self.exec_single_byte_shift(op, dst_loc));
            }
            0x8d00 => {
                let val = self.read_loc_byte(dst_loc);
                self.psw = (self.psw & !0x00ef) | (u16::from(val) & 0x00ef);
            }
            0x8dc0 => {
                #[expect(clippy::cast_possible_truncation, reason = "low byte of PSW")]
                let val = self.psw as u8;
                self.write_loc_byte_sign_ext_reg(dst_loc, val);
                self.set_nzv0((val & 0x80) != 0, val == 0);
            }
            _ => {
                return Err(Trap::IllegalInstruction("invalid single-byte opcode"));
            }
        }
        Ok(StepStatus::Continue)
    }

    fn exec_branch(&mut self, insn: u16) -> StepStatus {
        let cond = match insn & 0xff00 {
            0x0100 => true,                                               // br
            0x0200 => !self.flag_z(),                                     // bne
            0x0300 => self.flag_z(),                                      // beq
            0x0400 => !(self.flag_n() ^ self.flag_v()),                   // bge
            0x0500 => self.flag_n() ^ self.flag_v(),                      // blt
            0x0600 => !(self.flag_z() | (self.flag_n() ^ self.flag_v())), // bgt
            0x0700 => self.flag_z() | (self.flag_n() ^ self.flag_v()),    // ble
            0x8000 => !self.flag_n(),                                     // bpl
            0x8100 => self.flag_n(),                                      // bmi
            0x8200 => !(self.flag_c() | self.flag_z()),                   // bhi
            0x8300 => self.flag_c() | self.flag_z(),                      // blos
            0x8400 => !self.flag_v(),                                     // bvc
            0x8500 => self.flag_v(),                                      // bvs
            0x8600 => !self.flag_c(),                                     // bcc / bhis
            _ => self.flag_c(),                                           // 0x8700: bcs / blo
        };
        if cond {
            let off8 = i8::from_le_bytes([(insn & 0xff) as u8]);
            let disp = i16::from(off8).wrapping_mul(2);
            self.regs[7] = self.regs[7].wrapping_add(u16::from_le_bytes(disp.to_le_bytes()));
        }
        StepStatus::Continue
    }

    fn exec_ash(&mut self, reg: usize, count_word: u16) {
        let raw6 = (count_word & 0x3f) as u8;
        let shift = i8::from_le_bytes([raw6 << 2]) >> 2;
        let mut cur = self.reg(reg);
        let mut c = false;
        let mut v = false;
        if shift > 0 {
            for _ in 0..shift {
                c = (cur & 0x8000) != 0;
                let next = cur << 1;
                if ((cur ^ next) & 0x8000) != 0 {
                    v = true;
                }
                cur = next;
            }
        } else if shift < 0 {
            for _ in 0..(-shift) {
                c = (cur & 1) != 0;
                let signed = i16::from_le_bytes(cur.to_le_bytes()) >> 1;
                cur = u16::from_le_bytes(signed.to_le_bytes());
            }
        }
        self.set_reg(reg, cur);
        self.set_nzvc([(cur & 0x8000) != 0, cur == 0, v, c]);
    }

    fn exec_ashc(&mut self, reg: usize, count_word: u16) {
        let raw6 = (count_word & 0x3f) as u8;
        let shift = i8::from_le_bytes([raw6 << 2]) >> 2;
        let mut cur = (u32::from(self.reg(reg)) << 16) | u32::from(self.reg(reg | 1));
        let mut c = false;
        let mut v = false;
        if shift > 0 {
            for _ in 0..shift {
                c = (cur & 0x8000_0000) != 0;
                let next = cur << 1;
                if ((cur ^ next) & 0x8000_0000) != 0 {
                    v = true;
                }
                cur = next;
            }
        } else if shift < 0 {
            for _ in 0..(-shift) {
                c = (cur & 1) != 0;
                let signed = i32::from_le_bytes(cur.to_le_bytes()) >> 1;
                cur = u32::from_le_bytes(signed.to_le_bytes());
            }
        }
        let hi = (cur >> 16) as u16;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "low 16 bits of 32-bit shift result"
        )]
        let lo = cur as u16;
        self.set_reg(reg, hi);
        self.set_reg(reg | 1, lo);
        self.set_nzvc([(cur & 0x8000_0000) != 0, cur == 0, v, c]);
    }

    fn exec_eis(&mut self, insn: u16) -> Result<StepStatus, Trap> {
        let op = insn & 0xfe00;
        let reg = usize::from((insn >> 6) & 7);

        if op == 0x7e00 {
            let off6 = (insn & 0x3f) * 2;
            let val = self.reg(reg).wrapping_sub(1);
            self.set_reg(reg, val);
            if val != 0 {
                self.regs[7] = self.regs[7].wrapping_sub(off6);
            }
            return Ok(StepStatus::Continue);
        }

        let loc = self.resolve_operand(insn & 0x3f, false)?;
        match op {
            0x7000 => {
                let src = i32::from(i16::from_le_bytes(self.read_loc_word(loc)?.to_le_bytes()));
                let lhs = i32::from(i16::from_le_bytes(self.reg(reg).to_le_bytes()));
                let prod = lhs * src;
                let prod_u32 = u32::from_le_bytes(prod.to_le_bytes());
                let hi = (prod_u32 >> 16) as u16;
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "low 16 bits of 32-bit product"
                )]
                let lo = prod_u32 as u16;
                if (reg & 1) == 0 {
                    self.set_reg(reg, hi);
                    self.set_reg(reg | 1, lo);
                } else {
                    self.set_reg(reg, lo);
                }
                self.set_nzvc([prod < 0, prod == 0, false, i16::try_from(prod).is_err()]);
            }
            0x7200 => {
                let den = i32::from(i16::from_le_bytes(self.read_loc_word(loc)?.to_le_bytes()));
                if den == 0 {
                    self.set_nzvc([false, true, true, true]);
                    return Ok(StepStatus::Continue);
                }
                let raw = (u32::from(self.reg(reg)) << 16) | u32::from(self.reg(reg | 1));
                let num = i32::from_le_bytes(raw.to_le_bytes());
                if num == i32::MIN && den == -1 {
                    self.set_nzvc([true, false, true, false]);
                    return Ok(StepStatus::Continue);
                }
                let quot = num / den;
                let rem = num % den;
                let Ok(q16) = i16::try_from(quot) else {
                    self.set_nzvc([quot < 0, false, true, false]);
                    return Ok(StepStatus::Continue);
                };
                #[expect(clippy::cast_possible_truncation, reason = "|rem| < |den| <= 32768")]
                let r16 = rem as i16;
                self.set_reg(reg, u16::from_le_bytes(q16.to_le_bytes()));
                self.set_reg(reg | 1, u16::from_le_bytes(r16.to_le_bytes()));
                self.set_nzvc([q16 < 0, q16 == 0, false, false]);
            }
            0x7400 => {
                let count = self.read_loc_word(loc)?;
                self.exec_ash(reg, count);
            }
            0x7600 => {
                let count = self.read_loc_word(loc)?;
                self.exec_ashc(reg, count);
            }
            _ => {
                // 0x7800: xor
                let res = self.read_loc_word(loc)? ^ self.reg(reg);
                self.write_loc_word(loc, res)?;
                self.set_nzv0((res & 0x8000) != 0, res == 0);
            }
        }
        Ok(StepStatus::Continue)
    }

    fn step_inner(&mut self) -> Result<StepStatus, Trap> {
        let insn = self.fetch_word()?;
        match insn {
            0x0000 => return Ok(StepStatus::Halted),
            0x0001 | 0x0005 => return Ok(StepStatus::Continue), // wait, reset
            0x0002 | 0x0006 => {
                // rti, rtt
                self.regs[7] = self.pop_word()?;
                self.psw = self.pop_word()?;
                return Ok(StepStatus::Continue);
            }
            0x0003 => return self.take_trap_vector(VECTOR_BPT),
            0x0004 => return self.take_trap_vector(VECTOR_IOT),
            0x0007 => {
                // mfpt
                self.regs[0] = PROCESSOR_TYPE_KDJ11;
                return Ok(StepStatus::Continue);
            }
            0x0040..=0x007f => {
                // jmp
                let OperandLoc::Mem(ea) = self.resolve_operand(insn & 0x3f, false)? else {
                    return Err(Trap::InvalidOperand("jmp mode 0 is illegal"));
                };
                self.regs[7] = ea;
                return Ok(StepStatus::Continue);
            }
            0x0080..=0x0087 => {
                // rts
                let r = usize::from(insn & 7);
                self.regs[7] = self.reg(r);
                let popped = self.pop_word()?;
                self.set_reg(r, popped);
                return Ok(StepStatus::Continue);
            }
            0x0098..=0x009f => {
                // spl
                let prio = (insn & 7) << 5;
                self.psw = (self.psw & !IPL_MASK) | prio;
                return Ok(StepStatus::Continue);
            }
            0x00a0..=0x00bf => {
                // condition code set/clear ops
                let cc = insn & 0x0f;
                if (insn & 0x10) != 0 {
                    self.psw |= cc;
                } else {
                    self.psw &= !cc;
                }
                return Ok(StepStatus::Continue);
            }
            0x00c0..=0x00ff | 0x0a00..=0x0cff | 0x0dc0..=0x0dff => {
                return self.exec_single_word(insn);
            }
            0x0100..=0x07ff | 0x8000..=0x87ff => return Ok(self.exec_branch(insn)),
            0x0800..=0x09ff => {
                // jsr reg, dst
                let r = usize::from((insn >> 6) & 7);
                let OperandLoc::Mem(ea) = self.resolve_operand(insn & 0x3f, false)? else {
                    return Err(Trap::InvalidOperand("jsr mode 0 is illegal"));
                };
                let link_val = self.reg(r);
                self.push_word(link_val)?;
                self.set_reg(r, self.regs[7]);
                self.regs[7] = ea;
                return Ok(StepStatus::Continue);
            }
            0x0d00..=0x0d3f => {
                // mark nn
                let nn = insn & 0x3f;
                self.regs[6] = self.regs[7].wrapping_add(nn * 2);
                self.regs[7] = self.regs[5];
                self.regs[5] = self.pop_word()?;
                return Ok(StepStatus::Continue);
            }
            0x1000..=0x6fff | 0xe000..=0xefff => return self.exec_double_word(insn),
            0x7000..=0x79ff | 0x7e00..=0x7fff => return self.exec_eis(insn),
            0x8800..=0x88ff => return self.take_trap_vector(VECTOR_EMT),
            0x8900..=0x89ff => return self.take_trap_vector(VECTOR_TRAP),
            0x8a00..=0x8dff => return self.exec_single_byte(insn),
            0x9000..=0xdfff => return self.exec_double_byte(insn),
            _ => {}
        }
        Err(Trap::IllegalInstruction(
            "illegal or unimplemented PDP-11 instruction",
        ))
    }
}

impl Emulator for Pdp11 {
    fn target(&self) -> TargetSpec {
        TargetSpec::new(Architecture::Pdp11, Endianness::Little, PtrWidth::W16)
    }

    fn pc(&self) -> u64 {
        u64::from(self.regs[7])
    }

    fn set_pc(&mut self, addr: u64) -> Result<(), EmuError> {
        let pc = checked_u16(addr)?;
        if (pc & 1) != 0 {
            return Err(EmuError::UnalignedAddress { addr, align: 2 });
        }
        self.regs[7] = pc;
        Ok(())
    }

    fn register_names(&self) -> &'static [&'static str] {
        &REG_NAMES
    }

    fn read_reg(&self, name: &str) -> Result<u64, EmuError> {
        if name.eq_ignore_ascii_case("r0") {
            Ok(u64::from(self.regs[0]))
        } else if name.eq_ignore_ascii_case("r1") {
            Ok(u64::from(self.regs[1]))
        } else if name.eq_ignore_ascii_case("r2") {
            Ok(u64::from(self.regs[2]))
        } else if name.eq_ignore_ascii_case("r3") {
            Ok(u64::from(self.regs[3]))
        } else if name.eq_ignore_ascii_case("r4") {
            Ok(u64::from(self.regs[4]))
        } else if name.eq_ignore_ascii_case("r5") {
            Ok(u64::from(self.regs[5]))
        } else if name.eq_ignore_ascii_case("r6") || name.eq_ignore_ascii_case("sp") {
            Ok(u64::from(self.regs[6]))
        } else if name.eq_ignore_ascii_case("r7") || name.eq_ignore_ascii_case("pc") {
            Ok(u64::from(self.regs[7]))
        } else if name.eq_ignore_ascii_case("psw") {
            Ok(u64::from(self.psw))
        } else {
            Err(EmuError::UnknownRegister)
        }
    }

    fn write_reg(&mut self, name: &str, value: u64) -> Result<(), EmuError> {
        if name.eq_ignore_ascii_case("r0") {
            self.regs[0] = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("r1") {
            self.regs[1] = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("r2") {
            self.regs[2] = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("r3") {
            self.regs[3] = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("r4") {
            self.regs[4] = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("r5") {
            self.regs[5] = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("r6") || name.eq_ignore_ascii_case("sp") {
            self.regs[6] = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("r7") || name.eq_ignore_ascii_case("pc") {
            self.set_pc(value)?;
        } else if name.eq_ignore_ascii_case("psw") {
            self.psw = checked_u16(value)?;
        } else {
            return Err(EmuError::UnknownRegister);
        }
        Ok(())
    }

    fn read_space(&self, space: MemorySpace, addr: u64, buf: &mut [u8]) -> Result<(), EmuError> {
        match space {
            MemorySpace::Code | MemorySpace::Data => self.ram.read_checked(space, addr, buf),
        }
    }

    fn write_space(&mut self, space: MemorySpace, addr: u64, data: &[u8]) -> Result<(), EmuError> {
        match space {
            MemorySpace::Code | MemorySpace::Data => self.ram.write_checked(space, addr, data),
        }
    }

    fn step(&mut self) -> StepStatus {
        match self.step_inner() {
            Ok(status) => status,
            Err(trap) => StepStatus::Trap(trap),
        }
    }

    fn reset(&mut self) {
        self.regs = [0; 8];
        self.psw = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Architecture, Emulator, Endianness, MemorySpace, Pdp11, PtrWidth, StepStatus, TargetSpec,
        VECTOR_BPT,
    };

    fn load_words(cpu: &mut Pdp11, base: u16, words: &[u16]) {
        let mut addr = u64::from(base);
        for &word in words {
            let bytes = word.to_le_bytes();
            assert_eq!(cpu.write_space(MemorySpace::Code, addr, &bytes), Ok(()));
            addr += 2;
        }
    }

    #[test]
    fn core_api_and_dispatch_smoke() {
        let mut cpu = Pdp11::default();
        assert_eq!(
            cpu.target(),
            TargetSpec::new(Architecture::Pdp11, Endianness::Little, PtrWidth::W16)
        );
        assert_eq!(cpu.register_names().len(), 9);
        assert_eq!(cpu.pc(), 0);
        assert_eq!(cpu.pc_u16(), 0);
        assert_eq!(cpu.sp(), 0);
        assert!(!cpu.flag_n());
        assert!(!cpu.flag_z());
        assert!(!cpu.flag_v());
        assert!(!cpu.flag_c());

        cpu.set_reg(0, 0x0082);
        assert_eq!(cpu.reg(0), 0x0082);
        cpu.set_reg(8, 0xffff);
        assert_eq!(cpu.reg(8), 0);

        assert_eq!(cpu.write_reg("sp", 0x1000), Ok(()));
        assert_eq!(cpu.read_reg("sp"), Ok(0x1000));
        assert_eq!(cpu.set_pc(0x0200), Ok(()));

        load_words(&mut cpu, VECTOR_BPT, &[0x0400, 0x0000]);
        load_words(&mut cpu, 0x0400, &[0x0002]);
        load_words(
            &mut cpu,
            0x0200,
            &[
                0x1001, 0x9002, 0x0c00, 0x8c00, 0x0100, 0x7401, 0x7601, 0x0003, 0x0000,
            ],
        );

        let mut buf = [0u8; 2];
        assert_eq!(cpu.read_space(MemorySpace::Data, 0x0200, &mut buf), Ok(()));
        assert_eq!(u16::from_le_bytes(buf), 0x1001);

        let mut status = cpu.step();
        while status == StepStatus::Continue {
            status = cpu.step();
        }
        assert_eq!(status, StepStatus::Halted);
        assert_eq!(cpu.reg(2), 0xff82);

        cpu.reset();
        assert_eq!(cpu.pc(), 0);
        assert_eq!(cpu.reg(2), 0);
    }
}
