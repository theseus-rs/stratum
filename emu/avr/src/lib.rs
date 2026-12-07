#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::vec::Vec;

pub use stratum_emu::{
    Architecture, EmuError, Emulator, Endianness, HaltReason, MemorySpace, PtrWidth, RunResult,
    StepStatus, TargetSpec, Trap,
};
use stratum_emu::{Ram64k, checked_u8, checked_u16};

/// Global interrupt enable flag (`I`, bit 7).
pub const SREG_I: u8 = 0x80;
/// Bit copy storage flag (`T`, bit 6).
pub const SREG_T: u8 = 0x40;
/// Half-carry flag (`H`, bit 5).
pub const SREG_H: u8 = 0x20;
/// Sign flag (`S = N ^ V`, bit 4).
pub const SREG_S: u8 = 0x10;
/// Two's complement overflow flag (`V`, bit 3).
pub const SREG_V: u8 = 0x08;
/// Negative flag (`N`, bit 2).
pub const SREG_N: u8 = 0x04;
/// Zero flag (`Z`, bit 1).
pub const SREG_Z: u8 = 0x02;
/// Carry flag (`C`, bit 0).
pub const SREG_C: u8 = 0x01;

const REG_NAMES: &[&str] = &[
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
    "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26", "r27",
    "r28", "r29", "r30", "r31", "sreg", "sp", "pc",
];

/// Clean-room AVR 8-bit RISC core emulator.
#[derive(Clone, Debug)]
pub struct Avr {
    /// 32 general-purpose registers `r0..r31`.
    pub regs: [u8; 32],
    /// Status register (`ITHSVNZC`).
    pub sreg: u8,
    /// Stack pointer (points to next free byte in SRAM; decrements on push).
    pub sp: u16,
    /// Program counter (16-bit word index into flash).
    pub pc: usize,
    flash: Vec<u16>,
    sram: Ram64k,
}

impl Default for Avr {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl Avr {
    /// Creates a new AVR core loaded with 16-bit program flash words.
    #[must_use]
    pub fn new(flash: Vec<u16>) -> Self {
        Self {
            regs: [0u8; 32],
            sreg: 0,
            sp: 0x08ff,
            pc: 0,
            flash,
            sram: Ram64k::new(),
        }
    }

    /// Creates a new AVR core from little-endian flash bytes.
    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Self {
        let words = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        Self::new(words)
    }

    /// Reads one byte from SRAM at `addr`.
    #[must_use]
    pub fn read_sram(&self, addr: u16) -> u8 {
        self.sram.read_u8(addr)
    }

    /// Writes `val` to SRAM at `addr`.
    pub fn write_sram(&mut self, addr: u16, val: u8) {
        self.sram.write_u8(addr, val);
    }

    fn reg(&self, idx: usize) -> u8 {
        #[expect(
            clippy::indexing_slicing,
            reason = "AVR register index masked to 0..32"
        )]
        self.regs[idx & 31]
    }

    fn set_reg(&mut self, idx: usize, val: u8) {
        #[expect(
            clippy::indexing_slicing,
            reason = "AVR register index masked to 0..32"
        )]
        {
            self.regs[idx & 31] = val;
        }
    }

    fn get_pair(&self, lo_reg: usize) -> u16 {
        u16::from_le_bytes([self.reg(lo_reg), self.reg(lo_reg + 1)])
    }

    fn set_pair(&mut self, lo_reg: usize, val: u16) {
        let [lo, hi] = val.to_le_bytes();
        self.set_reg(lo_reg, lo);
        self.set_reg(lo_reg + 1, hi);
    }

    fn fetch(&mut self) -> Result<u16, Trap> {
        let word = *self
            .flash
            .get(self.pc)
            .ok_or(Trap::MemoryOutOfBounds("avr pc out of bounds"))?;
        self.pc += 1;
        Ok(word)
    }

    fn push_u8(&mut self, val: u8) {
        self.write_sram(self.sp, val);
        self.sp = self.sp.wrapping_sub(1);
    }

    fn pop_u8(&mut self) -> u8 {
        self.sp = self.sp.wrapping_add(1);
        self.read_sram(self.sp)
    }

    fn push_pc(&mut self, pc: usize) {
        #[expect(clippy::cast_possible_truncation, reason = "AVR 16-bit return address")]
        let [lo, hi] = (pc as u16).to_le_bytes();
        self.push_u8(lo);
        self.push_u8(hi);
    }

    fn pop_pc(&mut self) -> usize {
        let hi = self.pop_u8();
        let lo = self.pop_u8();
        usize::from(u16::from_le_bytes([lo, hi]))
    }

    fn set_flag(&mut self, mask: u8, cond: bool) {
        if cond {
            self.sreg |= mask;
        } else {
            self.sreg &= !mask;
        }
    }

    fn update_svn(&mut self, res: u8, v: bool) {
        let n = (res & 0x80) != 0;
        self.set_flag(SREG_V, v);
        self.set_flag(SREG_N, n);
        self.set_flag(SREG_S, n ^ v);
    }

    fn update_add_flags(&mut self, rd: u8, rr: u8, res: u8, carry: bool) {
        let v = ((rd & rr & !res) | (!rd & !rr & res)) & 0x80 != 0;
        let h = ((rd & rr) | (rr & !res) | (!res & rd)) & 0x08 != 0;
        self.set_flag(SREG_H, h);
        self.set_flag(SREG_C, carry);
        self.set_flag(SREG_Z, res == 0);
        self.update_svn(res, v);
    }

    fn update_sub_flags(&mut self, rd: u8, rr: u8, res: u8, borrow: bool, chain_zero: bool) {
        let v = ((rd & !rr & !res) | (!rd & rr & res)) & 0x80 != 0;
        let h = ((!rd & rr) | (rr & res) | (res & !rd)) & 0x08 != 0;
        self.set_flag(SREG_H, h);
        self.set_flag(SREG_C, borrow);
        if chain_zero {
            if res != 0 {
                self.set_flag(SREG_Z, false);
            }
        } else {
            self.set_flag(SREG_Z, res == 0);
        }
        self.update_svn(res, v);
    }

    fn update_logic_flags(&mut self, res: u8) {
        self.set_flag(SREG_Z, res == 0);
        self.update_svn(res, false);
    }

    fn skip_next_instruction(&mut self) -> Result<(), Trap> {
        let next = self.fetch()?;
        if is_two_word_insn(next) {
            let _ = self.fetch()?;
        }
        Ok(())
    }

    #[expect(
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        reason = "flash word index fits in isize and target is checked against flash length"
    )]
    fn jump_rel(&mut self, delta: isize) -> Result<(), Trap> {
        let target = (self.pc as isize).wrapping_add(delta);
        if target < 0 || (target as usize) > self.flash.len() {
            return Err(Trap::MemoryOutOfBounds("avr jump out of bounds"));
        }
        self.pc = target as usize;
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        clippy::cast_possible_truncation,
        reason = "single AVR opcode dispatch table keeps 16-bit bit patterns clear"
    )]
    fn exec_step(&mut self) -> Result<bool, Trap> {
        let op = self.fetch()?;
        match op {
            0x0000 => return Ok(true),  // NOP
            0x9598 => return Ok(false), // BREAK
            0x9508 => {
                self.pc = self.pop_pc();
                return Ok(true);
            }
            _ => {}
        }

        // MOVW Rd, Rr
        if (op & 0xff00) == 0x0100 {
            let d = usize::from((op >> 4) & 0x0f) * 2;
            let r = usize::from(op & 0x0f) * 2;
            let val = self.get_pair(r);
            self.set_pair(d, val);
            return Ok(true);
        }

        // Two-register ALU: CPC, SBC, ADD/LSL, CPSE, CP, SUB, ADC/ROL, AND, EOR, OR, MOV, MUL
        let d5 = usize::from((op >> 4) & 0x1f);
        let r5 = usize::from(((op >> 5) & 0x10) | (op & 0x0f));
        match op & 0xfc00 {
            0x0400 | 0x0800 | 0x1400 | 0x1800 => {
                let with_carry = (op & 0x1000) == 0;
                let write_back = (op & 0x0800) != 0;
                let rd = self.reg(d5);
                let rr = self.reg(r5);
                let c = if with_carry {
                    u16::from(self.sreg & SREG_C)
                } else {
                    0
                };
                let rhs = u16::from(rr) + c;
                let res = u16::from(rd).wrapping_sub(rhs) as u8;
                self.update_sub_flags(rd, rr, res, u16::from(rd) < rhs, with_carry);
                if write_back {
                    self.set_reg(d5, res);
                }
                return Ok(true);
            }
            0x0c00 | 0x1c00 => {
                let with_carry = (op & 0x1000) != 0;
                let rd = self.reg(d5);
                let rr = self.reg(r5);
                let c = if with_carry {
                    u16::from(self.sreg & SREG_C)
                } else {
                    0
                };
                let sum = u16::from(rd) + u16::from(rr) + c;
                let res = sum as u8;
                self.set_reg(d5, res);
                self.update_add_flags(rd, rr, res, sum > 0xff);
                return Ok(true);
            }
            0x1000 => {
                if self.reg(d5) == self.reg(r5) {
                    self.skip_next_instruction()?;
                }
                return Ok(true);
            }
            0x2000 => {
                let res = self.reg(d5) & self.reg(r5);
                self.set_reg(d5, res);
                self.update_logic_flags(res);
                return Ok(true);
            }
            0x2400 => {
                let res = self.reg(d5) ^ self.reg(r5);
                self.set_reg(d5, res);
                self.update_logic_flags(res);
                return Ok(true);
            }
            0x2800 => {
                let res = self.reg(d5) | self.reg(r5);
                self.set_reg(d5, res);
                self.update_logic_flags(res);
                return Ok(true);
            }
            0x2c00 => {
                let v = self.reg(r5);
                self.set_reg(d5, v);
                return Ok(true);
            }
            0x9c00 => {
                let prod = u16::from(self.reg(d5)) * u16::from(self.reg(r5));
                self.set_pair(0, prod);
                self.set_flag(SREG_C, (prod & 0x8000) != 0);
                self.set_flag(SREG_Z, prod == 0);
                return Ok(true);
            }
            _ => {}
        }

        // Immediate ALU & LDI (Rd in r16..r31, K8 in bits 11..8 and 3..0)
        let d_hi = 16 + usize::from((op >> 4) & 0x0f);
        let k8 = (((op >> 4) & 0xf0) | (op & 0x0f)) as u8;
        match op & 0xf000 {
            0x3000 | 0x4000 | 0x5000 => {
                let is_sbci = (op & 0xf000) == 0x4000;
                let write_back = (op & 0xf000) != 0x3000;
                let rd = self.reg(d_hi);
                let c = if is_sbci {
                    u16::from(self.sreg & SREG_C)
                } else {
                    0
                };
                let rhs = u16::from(k8) + c;
                let res = u16::from(rd).wrapping_sub(rhs) as u8;
                self.update_sub_flags(rd, k8, res, u16::from(rd) < rhs, is_sbci);
                if write_back {
                    self.set_reg(d_hi, res);
                }
                return Ok(true);
            }
            0x6000 => {
                let res = self.reg(d_hi) | k8;
                self.set_reg(d_hi, res);
                self.update_logic_flags(res);
                return Ok(true);
            }
            0x7000 => {
                let res = self.reg(d_hi) & k8;
                self.set_reg(d_hi, res);
                self.update_logic_flags(res);
                return Ok(true);
            }
            0xe000 => {
                self.set_reg(d_hi, k8);
                return Ok(true);
            }
            0xc000 => {
                let k12 = sign_extend(op & 0x0fff, 12);
                self.jump_rel(k12)?;
                return Ok(true);
            }
            0xd000 => {
                let k12 = sign_extend(op & 0x0fff, 12);
                self.push_pc(self.pc);
                self.jump_rel(k12)?;
                return Ok(true);
            }
            _ => {}
        }

        // LDD/STD with Y+q / Z+q (also handles LD Rd,Y/Z and ST Y/Z,Rr when q=0)
        if (op & 0xd000) == 0x8000 {
            let is_store = (op & 0x0200) != 0;
            let ptr_reg = if (op & 0x0008) != 0 { 28 } else { 30 };
            let q = ((op & 0x2000) >> 8) | ((op & 0x0c00) >> 7) | (op & 0x0007);
            let addr = self.get_pair(ptr_reg).wrapping_add(q);
            if is_store {
                self.write_sram(addr, self.reg(d5));
            } else {
                let v = self.read_sram(addr);
                self.set_reg(d5, v);
            }
            return Ok(true);
        }

        // 0x9000..=0x95ff: LDS/STS, LD/ST X/Y/Z pre-dec/post-inc, PUSH/POP, single-reg ALU, JMP/CALL
        if (op & 0xfc00) == 0x9000 {
            let is_store = (op & 0x0200) != 0;
            match op & 0x000f {
                0x00 => {
                    let addr = self.fetch()?;
                    if is_store {
                        self.write_sram(addr, self.reg(d5));
                    } else {
                        let v = self.read_sram(addr);
                        self.set_reg(d5, v);
                    }
                    return Ok(true);
                }
                0x01 | 0x02 | 0x09 | 0x0a | 0x0c | 0x0d | 0x0e => {
                    let (ptr_reg, mode) = match op & 0x000f {
                        0x01 => (30, 1i8),  // Z+
                        0x02 => (30, -1i8), // -Z
                        0x09 => (28, 1i8),  // Y+
                        0x0a => (28, -1i8), // -Y
                        0x0c => (26, 0i8),  // X
                        0x0d => (26, 1i8),  // X+
                        _ => (26, -1i8),    // -X
                    };
                    let mut addr = self.get_pair(ptr_reg);
                    if mode < 0 {
                        addr = addr.wrapping_sub(1);
                        self.set_pair(ptr_reg, addr);
                    }
                    if is_store {
                        self.write_sram(addr, self.reg(d5));
                    } else {
                        let v = self.read_sram(addr);
                        self.set_reg(d5, v);
                    }
                    if mode > 0 {
                        self.set_pair(ptr_reg, addr.wrapping_add(1));
                    }
                    return Ok(true);
                }
                0x0f => {
                    if is_store {
                        self.push_u8(self.reg(d5));
                    } else {
                        let v = self.pop_u8();
                        self.set_reg(d5, v);
                    }
                    return Ok(true);
                }
                _ => {
                    return Err(Trap::IllegalInstruction("illegal avr load/store opcode"));
                }
            }
        }

        // JMP / CALL (32-bit)
        if (op & 0xfe0c) == 0x940c {
            let is_call = (op & 0x0002) != 0;
            let lo = self.fetch()?;
            let hi = (usize::from((op >> 4) & 0x1f) << 1) | usize::from(op & 1);
            let target = (hi << 16) | usize::from(lo);
            if target > self.flash.len() {
                return Err(Trap::MemoryOutOfBounds("avr jump out of bounds"));
            }
            if is_call {
                self.push_pc(self.pc);
            }
            self.pc = target;
            return Ok(true);
        }

        // Single-register ALU: COM, NEG, SWAP, INC, ASR, LSR, ROR, DEC
        if (op & 0xfe00) == 0x9400 {
            let rd = self.reg(d5);
            match op & 0x000f {
                0x00 => {
                    let res = !rd;
                    self.set_reg(d5, res);
                    self.set_flag(SREG_C, true);
                    self.update_logic_flags(res);
                }
                0x01 => {
                    let res = 0u8.wrapping_sub(rd);
                    self.set_reg(d5, res);
                    self.update_sub_flags(0, rd, res, res != 0, false);
                }
                0x02 => {
                    self.set_reg(d5, rd.rotate_left(4));
                }
                0x03 => {
                    let res = rd.wrapping_add(1);
                    self.set_reg(d5, res);
                    self.set_flag(SREG_Z, res == 0);
                    self.update_svn(res, rd == 0x7f);
                }
                0x05..=0x07 => {
                    let kind = op & 0x000f;
                    let c_in = if kind == 0x05 {
                        rd & 0x80
                    } else if kind == 0x07 {
                        (self.sreg & SREG_C) << 7
                    } else {
                        0
                    };
                    let c_out = (rd & 1) != 0;
                    let res = (rd >> 1) | c_in;
                    let n = (res & 0x80) != 0;
                    self.set_reg(d5, res);
                    self.set_flag(SREG_C, c_out);
                    self.set_flag(SREG_Z, res == 0);
                    self.update_svn(res, n ^ c_out);
                }
                0x0a => {
                    let res = rd.wrapping_sub(1);
                    self.set_reg(d5, res);
                    self.set_flag(SREG_Z, res == 0);
                    self.update_svn(res, rd == 0x80);
                }
                _ => return Err(Trap::IllegalInstruction("illegal avr unary opcode")),
            }
            return Ok(true);
        }

        // BRBS / BRBC
        if (op & 0xf800) == 0xf000 {
            let bit = op & 0x07;
            let k7 = sign_extend((op >> 3) & 0x7f, 7);
            let is_set = (self.sreg & (1 << bit)) != 0;
            let want_clear = (op & 0x0400) != 0;
            if is_set != want_clear {
                self.jump_rel(k7)?;
            }
            return Ok(true);
        }

        // SBRC / SBRS
        if (op & 0xfc08) == 0xfc00 {
            let bit = op & 0x07;
            let is_set = (self.reg(d5) & (1 << bit)) != 0;
            let want_set = (op & 0x0200) != 0;
            if is_set == want_set {
                self.skip_next_instruction()?;
            }
            return Ok(true);
        }

        Err(Trap::IllegalInstruction("illegal avr opcode"))
    }
}

impl Emulator for Avr {
    fn target(&self) -> TargetSpec {
        TargetSpec::avr()
    }

    fn pc(&self) -> u64 {
        (self.pc as u64) * 2
    }

    fn set_pc(&mut self, addr: u64) -> Result<(), EmuError> {
        if !addr.is_multiple_of(2) {
            return Err(EmuError::UnalignedAddress { addr, align: 2 });
        }
        let word_idx = usize::try_from(addr / 2)
            .ok()
            .ok_or(EmuError::ValueOutOfRange {
                value: addr,
                max: (usize::MAX as u64).saturating_mul(2),
            })?;
        self.pc = word_idx;
        Ok(())
    }

    fn register_names(&self) -> &'static [&'static str] {
        REG_NAMES
    }

    fn read_reg(&self, name: &str) -> Result<u64, EmuError> {
        if let Some(idx) = parse_gpr_index(name) {
            Ok(u64::from(self.reg(idx)))
        } else if name.eq_ignore_ascii_case("sreg") {
            Ok(u64::from(self.sreg))
        } else if name.eq_ignore_ascii_case("sp") {
            Ok(u64::from(self.sp))
        } else if name.eq_ignore_ascii_case("pc") {
            Ok(self.pc())
        } else {
            Err(EmuError::UnknownRegister)
        }
    }

    fn write_reg(&mut self, name: &str, value: u64) -> Result<(), EmuError> {
        if let Some(idx) = parse_gpr_index(name) {
            self.set_reg(idx, checked_u8(value)?);
            Ok(())
        } else if name.eq_ignore_ascii_case("sreg") {
            self.sreg = checked_u8(value)?;
            Ok(())
        } else if name.eq_ignore_ascii_case("sp") {
            self.sp = checked_u16(value)?;
            Ok(())
        } else if name.eq_ignore_ascii_case("pc") {
            self.set_pc(value)
        } else {
            Err(EmuError::UnknownRegister)
        }
    }

    fn read_space(&self, space: MemorySpace, addr: u64, buf: &mut [u8]) -> Result<(), EmuError> {
        match space {
            MemorySpace::Data => self.sram.read_checked(space, addr, buf),
            MemorySpace::Code => {
                if !addr.is_multiple_of(2) {
                    return Err(EmuError::UnalignedAddress { addr, align: 2 });
                }
                if !buf.len().is_multiple_of(2) {
                    return Err(EmuError::UnalignedAddress {
                        addr: buf.len() as u64,
                        align: 2,
                    });
                }
                let word_start =
                    usize::try_from(addr / 2)
                        .ok()
                        .ok_or(EmuError::MemoryOutOfBounds {
                            space,
                            addr,
                            len: buf.len(),
                        })?;
                let word_len = buf.len() / 2;
                let word_end =
                    word_start
                        .checked_add(word_len)
                        .ok_or(EmuError::MemoryOutOfBounds {
                            space,
                            addr,
                            len: buf.len(),
                        })?;
                let words =
                    self.flash
                        .get(word_start..word_end)
                        .ok_or(EmuError::MemoryOutOfBounds {
                            space,
                            addr,
                            len: buf.len(),
                        })?;
                for (dst, &word) in buf.as_chunks_mut::<2>().0.iter_mut().zip(words) {
                    *dst = word.to_le_bytes();
                }
                Ok(())
            }
        }
    }

    fn write_space(&mut self, space: MemorySpace, addr: u64, data: &[u8]) -> Result<(), EmuError> {
        match space {
            MemorySpace::Data => self.sram.write_checked(space, addr, data),
            MemorySpace::Code => {
                if !addr.is_multiple_of(2) {
                    return Err(EmuError::UnalignedAddress { addr, align: 2 });
                }
                if !data.len().is_multiple_of(2) {
                    return Err(EmuError::UnalignedAddress {
                        addr: data.len() as u64,
                        align: 2,
                    });
                }
                let word_start =
                    usize::try_from(addr / 2)
                        .ok()
                        .ok_or(EmuError::MemoryOutOfBounds {
                            space,
                            addr,
                            len: data.len(),
                        })?;
                let word_len = data.len() / 2;
                let word_end =
                    word_start
                        .checked_add(word_len)
                        .ok_or(EmuError::MemoryOutOfBounds {
                            space,
                            addr,
                            len: data.len(),
                        })?;
                if word_end > self.flash.len() {
                    self.flash.resize(word_end, 0);
                }
                let dst = self.flash.get_mut(word_start..word_end).ok_or(
                    EmuError::MemoryOutOfBounds {
                        space,
                        addr,
                        len: data.len(),
                    },
                )?;
                for (slot, chunk) in dst.iter_mut().zip(data.as_chunks::<2>().0) {
                    *slot = u16::from_le_bytes(*chunk);
                }
                Ok(())
            }
        }
    }

    fn step(&mut self) -> StepStatus {
        match self.exec_step() {
            Ok(true) => StepStatus::Continue,
            Ok(false) => StepStatus::Halted,
            Err(trap) => StepStatus::Trap(trap),
        }
    }

    fn reset(&mut self) {
        self.regs = [0u8; 32];
        self.sreg = 0;
        self.sp = 0x08ff;
        self.pc = 0;
    }
}

fn parse_gpr_index(name: &str) -> Option<usize> {
    let [b'r' | b'R', rest @ ..] = name.as_bytes() else {
        return None;
    };
    let idx = match rest {
        [d @ b'0'..=b'9'] => usize::from(d - b'0'),
        [d1 @ b'1'..=b'3', d2 @ b'0'..=b'9'] => {
            usize::from(d1 - b'0') * 10 + usize::from(d2 - b'0')
        }
        _ => return None,
    };
    (idx < 32).then_some(idx)
}

const fn is_two_word_insn(op: u16) -> bool {
    (op & 0xfc0f) == 0x9000 || (op & 0xfe0c) == 0x940c
}

const fn sign_extend(val: u16, bits: u32) -> isize {
    let shift = 16 - bits;
    #[expect(clippy::cast_possible_wrap, reason = "architectural sign-extension")]
    let signed = ((val << shift) as i16) >> shift;
    signed as isize
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::vec;

    use super::*;

    fn r_imm(base: u16, d: u16, k: u8) -> u16 {
        let d4 = (d - 16) & 0x0f;
        let k16 = u16::from(k);
        base | ((k16 & 0xf0) << 4) | (d4 << 4) | (k16 & 0x0f)
    }

    fn r_rr(base: u16, d: u16, r: u16) -> u16 {
        base | ((r & 0x10) << 5) | ((d & 0x1f) << 4) | (r & 0x0f)
    }

    #[test]
    fn factorial_subroutine_with_mul_rcall_and_brbc() {
        // Compute 5! = 120 via RCALL/RET + MUL + DEC + BRBC Z
        let words = vec![
            r_imm(0xe000, 16, 5),                             // 0: LDI r16, 5
            0xd003,                                           // 1: RCALL +3 -> word 5
            0x9200 | (17 << 4),                               // 2: STS $0100, r17
            0x0100,                                           // 3: addr
            0x9598,                                           // 4: BREAK
            r_imm(0xe000, 17, 1),                             // 5: LDI r17, 1
            r_rr(0x9c00, 17, 16),                             // 6: MUL r17, r16
            r_rr(0x2c00, 17, 0),                              // 7: MOV r17, r0
            0x940a | (16 << 4),                               // 8: DEC r16
            0xf401 | (((-4i16).cast_unsigned() & 0x7f) << 3), // 9: BRBC Z, -4 -> word 6
            0x9508,                                           // 10: RET
        ];
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let mut cpu = Avr::from_le_bytes(&bytes);
        assert_eq!(cpu.run(200).reason, HaltReason::Halted);
        assert_eq!(cpu.regs[17], 120);
        assert_eq!(cpu.read_sram(0x0100), 120);
    }

    #[test]
    fn full_avr_isa_coverage() {
        // Cover every ALU, shift/rotate, LD/ST/LDD/STD/LDS/STS, PUSH/POP, CPSE/SBRC/SBRS, JMP/CALL, RJMP, BRBS/BRBC
        let words = vec![
            0x0000,                  // 0: NOP
            r_imm(0xe000, 16, 0x12), // 1: LDI r16, 0x12
            r_imm(0xe000, 17, 0x34), // 2: LDI r17, 0x34
            0x0108,                  // 3: MOVW r0, r16 (r1:r0 = r17:r16)
            r_rr(0x0c00, 16, 17),    // 4: ADD r16, r17 (also LSL when d==r)
            r_rr(0x1c00, 16, 17),    // 5: ADC r16, r17 (also ROL when d==r)
            r_rr(0x1800, 16, 17),    // 6: SUB r16, r17
            r_rr(0x0800, 16, 17),    // 7: SBC r16, r17
            r_rr(0x1400, 16, 17),    // 8: CP r16, r17
            r_rr(0x0400, 16, 17),    // 9: CPC r16, r17
            r_rr(0x2000, 16, 17),    // 10: AND
            r_rr(0x2400, 16, 17),    // 11: EOR
            r_rr(0x2800, 16, 17),    // 12: OR
            r_imm(0x5000, 16, 0x01), // 13: SUBI
            r_imm(0x4000, 16, 0x01), // 14: SBCI
            r_imm(0x3000, 16, 0x00), // 15: CPI
            r_imm(0x6000, 16, 0x0f), // 16: ORI
            r_imm(0x7000, 16, 0x3f), // 17: ANDI
            // Unary ALU: COM, NEG, SWAP, INC, ASR, LSR, ROR, DEC
            0x9400 | (16 << 4), // 18: COM
            0x9401 | (16 << 4), // 19: NEG
            0x9402 | (16 << 4), // 20: SWAP
            0x9403 | (16 << 4), // 21: INC
            0x9405 | (16 << 4), // 22: ASR
            0x9406 | (16 << 4), // 23: LSR
            0x9407 | (16 << 4), // 24: ROR
            0x940a | (16 << 4), // 25: DEC
            // Set X=0x0200, Y=0x0210, Z=0x0220
            r_imm(0xe000, 26, 0x00), // 26: XL
            r_imm(0xe000, 27, 0x02), // 27: XH
            r_imm(0xe000, 28, 0x10), // 28: YL
            r_imm(0xe000, 29, 0x02), // 29: YH
            r_imm(0xe000, 30, 0x20), // 30: ZL
            r_imm(0xe000, 31, 0x02), // 31: ZH
            // ST/LD X, X+, -X, Y+, -Y, Z+, -Z
            0x920c | (16 << 4), // 32: ST X, r16
            0x900c | (18 << 4), // 33: LD r18, X
            0x920d | (16 << 4), // 34: ST X+, r16
            0x900e | (18 << 4), // 35: LD r18, -X
            0x9209 | (16 << 4), // 36: ST Y+, r16
            0x900a | (18 << 4), // 37: LD r18, -Y
            0x9201 | (16 << 4), // 38: ST Z+, r16
            0x9002 | (18 << 4), // 39: LD r18, -Z
            // STD/LDD Y+2 and Z+3
            0x8208 | (16 << 4) | 2, // 40: STD Y+2, r16
            0x8008 | (19 << 4) | 2, // 41: LDD r19, Y+2
            0x8200 | (16 << 4) | 3, // 42: STD Z+3, r16
            0x8000 | (20 << 4) | 3, // 43: LDD r20, Z+3
            // STS / LDS
            0x9200 | (16 << 4), // 44: STS $0300, r16
            0x0300,             // 45
            0x9000 | (21 << 4), // 46: LDS r21, $0300
            0x0300,             // 47
            // PUSH / POP
            0x920f | (16 << 4), // 48: PUSH r16
            0x900f | (22 << 4), // 49: POP r22
            // CPSE equal (skips 2-word JMP!) and not equal
            r_rr(0x1000, 16, 22), // 50: CPSE r16, r22 (equal -> skips 2-word JMP!)
            0x940c,               // 51: JMP 0 (skipped!)
            0x0000,               // 52: (skipped!)
            r_imm(0xe000, 23, 0x01), // 53: LDI r23, 1
            r_rr(0x1000, 23, 24), // 54: CPSE r23, r24 (not equal)
            // SBRC & SBRS (both skip and non-skip, skipping 1-word NOP)
            0xfc00 | (23 << 4) | 1, // 55: SBRC r23, 1 (bit 1 is 0 -> skips NOP)
            0x0000,                 // 56: skipped
            0xfc00 | (23 << 4),     // 57: SBRC r23, 0 (bit 0 is 1 -> no skip)
            0xfe00 | (23 << 4),     // 58: SBRS r23, 0 (bit 0 is 1 -> skips NOP)
            0x0000,                 // 59: skipped
            0xfe00 | (23 << 4) | 1, // 60: SBRS r23, 1 (bit 1 is 0 -> no skip)
            // BRBS taken & not taken
            r_imm(0x3000, 23, 1), // 61: CPI r23, 1 -> Z=1
            0xf001,               // 62: BRBS Z, +0 (taken)
            0xf000,               // 63: BRBS C, +0 (not taken)
            // RJMP +1 (skips word 65)
            0xc001, // 64: RJMP +1 -> word 66
            0x0000, // 65: skipped
            // CALL word 70 (32-bit), then JMP word 72 (32-bit)
            0x940e, // 66: CALL 70
            70,     // 67
            0x940c, // 68: JMP 72
            72,     // 69
            0x0000, // 70: subroutine: NOP
            0x9508, // 71: RET
            0x9598, // 72: BREAK
        ];
        let mut cpu = Avr::new(words);
        assert_eq!(cpu.run(200).reason, HaltReason::Halted);
        assert_eq!(cpu.regs[22], cpu.regs[16]);
        assert_eq!(cpu.regs[21], cpu.regs[16]);
        assert_eq!(cpu.regs[20], cpu.regs[16]);
        assert_eq!(cpu.regs[19], cpu.regs[16]);
    }

    #[test]
    fn avr_traps_and_step_limit() {
        // PC out of bounds
        let mut cpu = Avr::new(vec![]);
        assert_eq!(
            cpu.run(5).reason,
            HaltReason::Trap(Trap::MemoryOutOfBounds("avr pc out of bounds"))
        );

        // Step limit (RJMP -1)
        let mut cpu = Avr::new(vec![0xcfff]);
        assert_eq!(
            cpu.run(5),
            RunResult {
                reason: HaltReason::StepLimit,
                steps: 5,
            }
        );

        // Illegal opcodes & out-of-bounds jumps/skips
        let cases: &[(Vec<u16>, Trap)] = &[
            (
                vec![0x9003],
                Trap::IllegalInstruction("illegal avr load/store opcode"),
            ),
            (
                vec![0x9404],
                Trap::IllegalInstruction("illegal avr unary opcode"),
            ),
            (vec![0xb000], Trap::IllegalInstruction("illegal avr opcode")),
            (
                vec![0xc050],
                Trap::MemoryOutOfBounds("avr jump out of bounds"),
            ),
            (
                vec![0xcf00],
                Trap::MemoryOutOfBounds("avr jump out of bounds"),
            ),
            (
                vec![0xd050],
                Trap::MemoryOutOfBounds("avr jump out of bounds"),
            ),
            (
                vec![0x940c, 0x1000],
                Trap::MemoryOutOfBounds("avr jump out of bounds"),
            ),
            (
                vec![0x940c],
                Trap::MemoryOutOfBounds("avr pc out of bounds"),
            ),
            (
                vec![0x9000],
                Trap::MemoryOutOfBounds("avr pc out of bounds"),
            ),
            (
                vec![0x1000],
                Trap::MemoryOutOfBounds("avr pc out of bounds"),
            ),
            (
                vec![0x1000, 0x9000],
                Trap::MemoryOutOfBounds("avr pc out of bounds"),
            ),
            (
                vec![0xfc00],
                Trap::MemoryOutOfBounds("avr pc out of bounds"),
            ),
            (
                vec![0xf401 | (0x30 << 3)],
                Trap::MemoryOutOfBounds("avr jump out of bounds"),
            ),
        ];
        for (prog, expected) in cases {
            let mut c = Avr::new(prog.clone());
            assert_eq!(c.run(5).reason, HaltReason::Trap(*expected));
        }

        // Cover SBCI zero-flag chaining when Z=1 and res==0 (stays Z=1) and when res!=0 (clears Z)
        let mut c = Avr::new(vec![
            r_imm(0x3000, 16, 0), // CPI r16, 0 -> Z=1
            r_imm(0x4000, 16, 0), // SBCI r16, 0 -> res=0, Z stays 1
            r_imm(0x4000, 16, 1), // SBCI r16, 1 -> res=0xff, Z cleared
            0x9598,               // BREAK
        ]);
        assert_eq!(c.run(10).reason, HaltReason::Halted);
        assert_eq!(c.sreg & SREG_Z, 0);
    }

    #[test]
    fn emulator_trait_contract() {
        let mut emu: Box<dyn Emulator> = Box::new(Avr::default());
        assert_eq!(emu.target(), TargetSpec::avr());
        assert_eq!(emu.register_names().len(), 35);
        assert_eq!(emu.pc(), 0);

        // PC alignment validation
        assert_eq!(
            emu.set_pc(3),
            Err(EmuError::UnalignedAddress { addr: 3, align: 2 })
        );
        assert_eq!(emu.set_pc(4), Ok(()));
        assert_eq!(emu.pc(), 4);

        // Register read/write (case-insensitive & width-checked)
        assert_eq!(emu.write_reg("r0", 0x11), Ok(()));
        assert_eq!(emu.read_reg("R0"), Ok(0x11));
        assert_eq!(emu.write_reg("R16", 0x42), Ok(()));
        assert_eq!(emu.read_reg("r16"), Ok(0x42));
        assert_eq!(
            emu.write_reg("r16", 0x100),
            Err(EmuError::ValueOutOfRange {
                value: 0x100,
                max: 0xff,
            })
        );
        assert_eq!(emu.write_reg("SREG", u64::from(SREG_Z)), Ok(()));
        assert_eq!(emu.read_reg("sreg"), Ok(u64::from(SREG_Z)));
        assert_eq!(emu.write_reg("SP", 0x0500), Ok(()));
        assert_eq!(emu.read_reg("sp"), Ok(0x0500));
        assert_eq!(
            emu.write_reg("sp", 0x1_0000),
            Err(EmuError::ValueOutOfRange {
                value: 0x1_0000,
                max: 0xffff,
            })
        );
        assert_eq!(emu.write_reg("PC", 2), Ok(()));
        assert_eq!(emu.read_reg("pc"), Ok(2));
        assert_eq!(emu.read_reg("r32"), Err(EmuError::UnknownRegister));
        assert_eq!(emu.write_reg("r00", 0), Err(EmuError::UnknownRegister));

        // Code space alignment & growth via load_program
        assert_eq!(
            emu.write_space(MemorySpace::Code, 1, &[0, 0]),
            Err(EmuError::UnalignedAddress { addr: 1, align: 2 })
        );
        assert_eq!(
            emu.write_space(MemorySpace::Code, 0, &[0]),
            Err(EmuError::UnalignedAddress { addr: 1, align: 2 })
        );
        let prog_bytes: Vec<u8> = [r_imm(0xe000, 16, 7), 0x9598]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        assert_eq!(emu.load_program(0, &prog_bytes), Ok(()));
        // Overwriting within existing flash capacity succeeds without resizing
        assert_eq!(
            emu.write_space(MemorySpace::Code, 0, &r_imm(0xe000, 16, 7).to_le_bytes()),
            Ok(())
        );

        let mut code_buf = [0u8; 4];
        assert_eq!(emu.read_space(MemorySpace::Code, 0, &mut code_buf), Ok(()));
        assert_eq!(code_buf, prog_bytes.as_slice());
        assert_eq!(
            emu.read_space(MemorySpace::Code, 1, &mut [0u8; 2]),
            Err(EmuError::UnalignedAddress { addr: 1, align: 2 })
        );
        assert_eq!(
            emu.read_space(MemorySpace::Code, 0, &mut [0u8; 1]),
            Err(EmuError::UnalignedAddress { addr: 1, align: 2 })
        );
        assert!(emu.read_space(MemorySpace::Code, 4, &mut [0u8; 2]).is_err());

        // Data space (SRAM)
        assert_eq!(emu.write_u8(0x0100, 0xab), Ok(()));
        assert_eq!(emu.read_u8(0x0100), Ok(0xab));

        // Reset preserves flash and SRAM, zeroes CPU state
        emu.reset();
        assert_eq!(emu.pc(), 0);
        assert_eq!(emu.read_reg("r16"), Ok(0));
        assert_eq!(emu.read_reg("sreg"), Ok(0));
        assert_eq!(emu.read_reg("sp"), Ok(0x08ff));
        assert_eq!(emu.read_u8(0x0100), Ok(0xab));

        // Step & run on loaded program
        assert_eq!(emu.step(), StepStatus::Continue);
        assert_eq!(emu.read_reg("r16"), Ok(7));
        assert_eq!(emu.pc(), 2);
        assert_eq!(
            emu.run(5),
            RunResult {
                reason: HaltReason::Halted,
                steps: 1,
            }
        );
    }
}
