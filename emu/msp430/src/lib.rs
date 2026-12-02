#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

pub use stratum_emu::{
    Architecture, EmuError, Emulator, Endianness, HaltReason, MemorySpace, PtrWidth, RunResult,
    StepStatus, TargetSpec, Trap,
};
use stratum_emu::{Ram64k, checked_u16};

/// Carry flag (`C`, bit 0).
pub const SR_C: u16 = 0x0001;
/// Zero flag (`Z`, bit 1).
pub const SR_Z: u16 = 0x0002;
/// Negative flag (`N`, bit 2).
pub const SR_N: u16 = 0x0004;
/// CPU off / low-power halt bit (`CPUOFF`, bit 4).
pub const SR_CPUOFF: u16 = 0x0010;
/// Overflow flag (`V`, bit 8).
pub const SR_V: u16 = 0x0100;

const REGISTER_NAMES: &[&str] = &[
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
    "r15",
];

/// Location of a resolved MSP430 operand (either a register or a memory address).
#[derive(Clone, Copy, Debug)]
enum OperandLoc {
    Reg(usize),
    Mem(u16),
    Const(u16),
}

/// Clean-room TI MSP430 16-bit CPU emulator.
#[derive(Clone, Debug)]
pub struct Msp430 {
    /// Registers `R0(PC)`, `R1(SP)`, `R2(SR)`, `R3(CG)`, `R4..R15`.
    pub regs: [u16; 16],
    ram: Ram64k,
}

impl Default for Msp430 {
    fn default() -> Self {
        Self::new()
    }
}

impl Msp430 {
    /// Creates a new MSP430 CPU with zeroed 64 KiB RAM.
    #[must_use]
    pub fn new() -> Self {
        Self {
            regs: [0u16; 16],
            ram: Ram64k::new(),
        }
    }

    fn cpu_read_u16(&self, addr: u16) -> u16 {
        let aligned = addr & !1;
        self.ram.read_le16(aligned)
    }

    fn cpu_write_u16(&mut self, addr: u16, val: u16) {
        let aligned = addr & !1;
        self.ram.write_le16(aligned, val);
    }

    fn reg(&self, idx: usize) -> u16 {
        #[expect(clippy::indexing_slicing, reason = "register index masked to 0..16")]
        self.regs[idx & 15]
    }

    fn set_reg(&mut self, idx: usize, val: u16) {
        #[expect(clippy::indexing_slicing, reason = "register index masked to 0..16")]
        {
            self.regs[idx & 15] = val;
        }
    }

    fn reg_index(name: &str) -> Option<usize> {
        if name.eq_ignore_ascii_case("pc") {
            return Some(0);
        }
        if name.eq_ignore_ascii_case("sp") {
            return Some(1);
        }
        if name.eq_ignore_ascii_case("sr") || name.eq_ignore_ascii_case("cg1") {
            return Some(2);
        }
        if name.eq_ignore_ascii_case("cg") || name.eq_ignore_ascii_case("cg2") {
            return Some(3);
        }
        let rest = name.strip_prefix('r').or_else(|| name.strip_prefix('R'))?;
        if rest.len() > 1 && rest.starts_with('0') {
            return None;
        }
        if !rest.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let idx: usize = rest.parse().ok()?;
        (idx < 16).then_some(idx)
    }

    fn fetch_u16(&mut self) -> u16 {
        let pc = self.regs[0];
        let val = self.cpu_read_u16(pc);
        self.regs[0] = pc.wrapping_add(2);
        val
    }

    fn push_u16(&mut self, val: u16) {
        self.regs[1] = self.regs[1].wrapping_sub(2);
        self.cpu_write_u16(self.regs[1], val);
    }

    fn pop_u16(&mut self) -> u16 {
        let val = self.cpu_read_u16(self.regs[1]);
        self.regs[1] = self.regs[1].wrapping_add(2);
        val
    }

    fn set_flag(&mut self, mask: u16, cond: bool) {
        if cond {
            self.regs[2] |= mask;
        } else {
            self.regs[2] &= !mask;
        }
    }

    fn resolve_src(&mut self, reg: usize, as_mode: u16, byte: bool) -> OperandLoc {
        if reg == 3 {
            let c = match as_mode {
                0 => 0,
                1 => 1,
                2 => 2,
                _ => 0xffff,
            };
            return OperandLoc::Const(c);
        }
        if reg == 2 {
            return match as_mode {
                0 => OperandLoc::Reg(2),
                1 => OperandLoc::Mem(self.fetch_u16()),
                2 => OperandLoc::Const(4),
                _ => OperandLoc::Const(8),
            };
        }
        match as_mode {
            0 => OperandLoc::Reg(reg),
            1 => {
                let base = self.reg(reg);
                let disp = self.fetch_u16();
                OperandLoc::Mem(base.wrapping_add(disp))
            }
            2 => OperandLoc::Mem(self.reg(reg)),
            _ => {
                let addr = self.reg(reg);
                let step = if byte && reg >= 4 { 1 } else { 2 };
                self.set_reg(reg, addr.wrapping_add(step));
                OperandLoc::Mem(addr)
            }
        }
    }

    fn resolve_dst(&mut self, reg: usize, ad_mode: u16) -> OperandLoc {
        if ad_mode == 0 {
            OperandLoc::Reg(reg)
        } else {
            let base = if reg == 2 { 0 } else { self.reg(reg) };
            let disp = self.fetch_u16();
            OperandLoc::Mem(base.wrapping_add(disp))
        }
    }

    fn read_loc(&self, loc: OperandLoc, byte: bool) -> u16 {
        let raw = match loc {
            OperandLoc::Reg(r) => self.reg(r),
            OperandLoc::Mem(addr) => {
                if byte {
                    u16::from(self.ram.read_u8(addr))
                } else {
                    self.cpu_read_u16(addr)
                }
            }
            OperandLoc::Const(v) => v,
        };
        if byte { raw & 0x00ff } else { raw }
    }

    fn write_loc(&mut self, loc: OperandLoc, val: u16, byte: bool) {
        let masked = if byte { val & 0x00ff } else { val };
        match loc {
            OperandLoc::Reg(r) if r != 3 => self.set_reg(r, masked),
            OperandLoc::Mem(addr) => {
                if byte {
                    #[expect(clippy::cast_possible_truncation, reason = "masked to 8 bits")]
                    self.ram.write_u8(addr, masked as u8);
                } else {
                    self.cpu_write_u16(addr, masked);
                }
            }
            OperandLoc::Reg(_) | OperandLoc::Const(_) => {}
        }
    }

    fn update_nz(&mut self, val: u16, byte: bool) {
        let sign_bit = if byte { 0x0080 } else { 0x8000 };
        let mask = if byte { 0x00ff } else { 0xffff };
        let v = val & mask;
        self.set_flag(SR_Z, v == 0);
        self.set_flag(SR_N, (v & sign_bit) != 0);
    }

    fn add_with_carry(&mut self, a: u16, b: u16, carry_in: u16, byte: bool) -> u16 {
        let mask16 = if byte { 0x00ffu16 } else { 0xffffu16 };
        let mask = u32::from(mask16);
        let sign = if byte { 0x0080u16 } else { 0x8000u16 };
        let a_m = a & mask16;
        let b_m = b & mask16;
        let sum = u32::from(a_m) + u32::from(b_m) + u32::from(carry_in);
        #[expect(clippy::cast_possible_truncation, reason = "masked to 8 or 16 bits")]
        let res = (sum & mask) as u16;
        let overflow = ((!(a_m ^ b_m)) & (a_m ^ res) & sign) != 0;
        self.set_flag(SR_C, sum > mask);
        self.set_flag(SR_V, overflow);
        self.update_nz(res, byte);
        res
    }

    fn dadd(&mut self, a: u16, b: u16, byte: bool) -> u16 {
        let nibbles = if byte { 2 } else { 4 };
        let mut carry = self.regs[2] & SR_C;
        let mut res = 0u16;
        for i in 0..nibbles {
            let shift = i * 4;
            let mut sum = ((a >> shift) & 0x0f) + ((b >> shift) & 0x0f) + carry;
            if sum > 9 {
                sum -= 10;
                carry = 1;
            } else {
                carry = 0;
            }
            res |= (sum & 0x0f) << shift;
        }
        self.set_flag(SR_C, carry != 0);
        self.set_flag(SR_V, false);
        self.update_nz(res, byte);
        res
    }

    fn exec_format3(&mut self, op: u16) -> bool {
        if op == 0x3fff {
            return false; // JMP $-2 halt trap
        }
        let cond = (op >> 10) & 0x07;
        let sr = self.regs[2];
        let n = (sr & SR_N) != 0;
        let v = (sr & SR_V) != 0;
        let taken = match cond {
            0 => (sr & SR_Z) == 0, // JNE/JNZ
            1 => (sr & SR_Z) != 0, // JEQ/JZ
            2 => (sr & SR_C) == 0, // JNC
            3 => (sr & SR_C) != 0, // JC
            4 => n,                // JN
            5 => n == v,           // JGE
            6 => n != v,           // JL
            _ => true,             // JMP
        };
        if taken {
            #[expect(
                clippy::cast_possible_wrap,
                reason = "10-bit signed word displacement sign-extension"
            )]
            let disp = (((op & 0x03ff) << 6) as i16) >> 5;
            self.regs[0] = self.regs[0].wrapping_add_signed(disp);
        }
        true
    }

    fn exec_format2(&mut self, op: u16) -> Result<(), Trap> {
        let sub = (op >> 7) & 0x07;
        let byte = (op & 0x0040) != 0;
        let as_mode = (op >> 4) & 0x03;
        let reg = usize::from(op & 0x000f);
        match sub {
            0 => {
                // RRC
                let loc = self.resolve_src(reg, as_mode, byte);
                let val = self.read_loc(loc, byte);
                let msb = if byte { 0x0080 } else { 0x8000 };
                let c_in = if (self.regs[2] & SR_C) != 0 { msb } else { 0 };
                let c_out = (val & 1) != 0;
                let res = (val >> 1) | c_in;
                self.write_loc(loc, res, byte);
                self.set_flag(SR_C, c_out);
                self.set_flag(SR_V, false);
                self.update_nz(res, byte);
            }
            1 => {
                // SWPB
                let loc = self.resolve_src(reg, as_mode, false);
                let val = self.read_loc(loc, false).swap_bytes();
                self.write_loc(loc, val, false);
            }
            2 => {
                // RRA
                let loc = self.resolve_src(reg, as_mode, byte);
                let val = self.read_loc(loc, byte);
                let msb = if byte { val & 0x0080 } else { val & 0x8000 };
                let c_out = (val & 1) != 0;
                let res = (val >> 1) | msb;
                self.write_loc(loc, res, byte);
                self.set_flag(SR_C, c_out);
                self.set_flag(SR_V, false);
                self.update_nz(res, byte);
            }
            3 => {
                // SXT
                let loc = self.resolve_src(reg, as_mode, false);
                #[expect(clippy::cast_possible_truncation, reason = "sign-extend low byte")]
                let res =
                    i16::from((self.read_loc(loc, false) as u8).cast_signed()).cast_unsigned();
                self.write_loc(loc, res, false);
                self.set_flag(SR_C, res != 0);
                self.set_flag(SR_V, false);
                self.update_nz(res, false);
            }
            4 => {
                // PUSH
                let loc = self.resolve_src(reg, as_mode, byte);
                let val = self.read_loc(loc, byte);
                self.push_u16(val);
            }
            5 => {
                // CALL
                let loc = self.resolve_src(reg, as_mode, false);
                let target = self.read_loc(loc, false);
                self.push_u16(self.regs[0]);
                self.regs[0] = target;
            }
            6 => {
                // RETI
                self.regs[2] = self.pop_u16();
                self.regs[0] = self.pop_u16();
            }
            _ => return Err(Trap::IllegalInstruction("illegal msp430 format2 opcode")),
        }
        Ok(())
    }

    fn exec_format1(&mut self, op: u16) {
        let opcode = op >> 12;
        let src_reg = usize::from((op >> 8) & 0x0f);
        let ad = (op >> 7) & 1;
        let byte = (op & 0x0040) != 0;
        let as_mode = (op >> 4) & 3;
        let dst_reg = usize::from(op & 0x0f);

        let src_loc = self.resolve_src(src_reg, as_mode, byte);
        let src = self.read_loc(src_loc, byte);
        let dst_loc = self.resolve_dst(dst_reg, ad);
        let dst = self.read_loc(dst_loc, byte);
        let mask = if byte { 0x00ff } else { 0xffff };

        match opcode {
            4 => self.write_loc(dst_loc, src, byte), // MOV
            5 => {
                let res = self.add_with_carry(dst, src, 0, byte);
                self.write_loc(dst_loc, res, byte);
            }
            6 => {
                let c = self.regs[2] & SR_C;
                let res = self.add_with_carry(dst, src, c, byte);
                self.write_loc(dst_loc, res, byte);
            }
            7 => {
                let c = self.regs[2] & SR_C;
                let res = self.add_with_carry(dst, (!src) & mask, c, byte);
                self.write_loc(dst_loc, res, byte);
            }
            8 => {
                let res = self.add_with_carry(dst, (!src) & mask, 1, byte);
                self.write_loc(dst_loc, res, byte);
            }
            9 => {
                let _ = self.add_with_carry(dst, (!src) & mask, 1, byte);
            }
            10 => {
                let res = self.dadd(dst, src, byte);
                self.write_loc(dst_loc, res, byte);
            }
            11 => {
                let res = dst & src;
                self.set_flag(SR_C, res != 0);
                self.set_flag(SR_V, false);
                self.update_nz(res, byte);
            }
            12 => self.write_loc(dst_loc, dst & !src, byte), // BIC
            13 => self.write_loc(dst_loc, dst | src, byte),  // BIS
            14 => {
                let sign = if byte { 0x0080 } else { 0x8000 };
                let res = dst ^ src;
                self.write_loc(dst_loc, res, byte);
                self.set_flag(SR_C, res != 0);
                self.set_flag(SR_V, (dst & src & sign) != 0);
                self.update_nz(res, byte);
            }
            _ => {
                let res = dst & src;
                self.write_loc(dst_loc, res, byte);
                self.set_flag(SR_C, res != 0);
                self.set_flag(SR_V, false);
                self.update_nz(res, byte);
            }
        }
    }
}

impl Emulator for Msp430 {
    fn target(&self) -> TargetSpec {
        TargetSpec::msp430()
    }

    fn pc(&self) -> u64 {
        u64::from(self.regs[0])
    }

    fn set_pc(&mut self, addr: u64) -> Result<(), EmuError> {
        let pc = checked_u16(addr)?;
        if (pc & 1) != 0 {
            return Err(EmuError::UnalignedAddress { addr, align: 2 });
        }
        self.regs[0] = pc;
        Ok(())
    }

    fn register_names(&self) -> &'static [&'static str] {
        REGISTER_NAMES
    }

    fn read_reg(&self, name: &str) -> Result<u64, EmuError> {
        let idx = Self::reg_index(name).ok_or(EmuError::UnknownRegister)?;
        Ok(u64::from(self.reg(idx)))
    }

    fn write_reg(&mut self, name: &str, value: u64) -> Result<(), EmuError> {
        let idx = Self::reg_index(name).ok_or(EmuError::UnknownRegister)?;
        let val = checked_u16(value)?;
        self.set_reg(idx, val);
        Ok(())
    }

    fn read_space(&self, space: MemorySpace, addr: u64, buf: &mut [u8]) -> Result<(), EmuError> {
        self.ram.read_checked(space, addr, buf)
    }

    fn write_space(&mut self, space: MemorySpace, addr: u64, data: &[u8]) -> Result<(), EmuError> {
        self.ram.write_checked(space, addr, data)
    }

    fn step(&mut self) -> StepStatus {
        let op = self.fetch_u16();
        let top = op >> 12;
        if top >= 4 {
            self.exec_format1(op);
        } else if (op & 0xe000) == 0x2000 {
            if !self.exec_format3(op) {
                return StepStatus::Halted;
            }
        } else if (op & 0xfc00) == 0x1000 {
            if let Err(trap) = self.exec_format2(op) {
                return StepStatus::Trap(trap);
            }
        } else {
            return StepStatus::Trap(Trap::IllegalInstruction("illegal msp430 opcode"));
        }
        if (self.regs[2] & SR_CPUOFF) != 0 {
            StepStatus::Halted
        } else {
            StepStatus::Continue
        }
    }

    fn reset(&mut self) {
        self.regs = [0u16; 16];
    }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::vec::Vec;

    use super::*;

    fn emit_words(words: &[u16]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    fn fmt1(op: u16, src: u16, ad: u16, bw: u16, as_m: u16, dst: u16) -> u16 {
        (op << 12) | (src << 8) | (ad << 7) | (bw << 6) | (as_m << 4) | dst
    }

    #[test]
    fn fibonacci_subroutine_with_call_ret_and_cpuoff_halt() {
        // Compute fib(10) = 55 in R12 using CALL #sub, RET (MOV @SP+, PC), and BIS #CPUOFF, SR.
        let mut cpu = Msp430::default();
        cpu.regs[0] = 0x0200; // PC
        cpu.regs[1] = 0x0400; // SP
        let main_prog = emit_words(&[
            fmt1(4, 0, 0, 0, 3, 4), // MOV #10, R4
            10,
            0x12b0, // CALL #0x0220 (Format II sub=5, As=3, reg=0)
            0x0220,
            fmt1(13, 0, 0, 0, 3, 2), // BIS #SR_CPUOFF, SR (halts!)
            SR_CPUOFF,
        ]);
        let fib_prog = emit_words(&[
            fmt1(4, 3, 0, 0, 0, 12), // MOV #0 (CG), R12
            fmt1(4, 3, 0, 0, 1, 13), // MOV #1 (CG), R13
            // loop at 0x0224:
            fmt1(9, 3, 0, 0, 0, 4),   // CMP #0, R4
            0x2405,                   // JEQ +5 words -> done (0x0232)
            fmt1(4, 12, 0, 0, 0, 14), // MOV R12, R14
            fmt1(5, 13, 0, 0, 0, 14), // ADD R13, R14
            fmt1(4, 13, 0, 0, 0, 12), // MOV R13, R12
            fmt1(4, 14, 0, 0, 0, 13), // MOV R14, R13
            fmt1(8, 3, 0, 0, 1, 4),   // SUB #1, R4
            0x23f9,                   // JNE -7 words -> 0x0224
            // done at 0x0232: RET = MOV @SP+, PC
            fmt1(4, 1, 0, 0, 3, 0),
        ]);
        assert_eq!(cpu.load_program(0x0200, &main_prog), Ok(()));
        assert_eq!(cpu.load_program(0x0220, &fib_prog), Ok(()));
        assert_eq!(cpu.run(200).reason, HaltReason::Halted);
        assert_eq!(cpu.regs[12], 55);
    }

    #[test]
    fn all_formats_addressing_modes_byte_mode_cgs_and_jumps() {
        let mut cpu = Msp430::new();
        cpu.regs[0] = 0x0200;
        cpu.regs[1] = 0x0500;
        assert_eq!(cpu.write_u16(0x0300, 0x1234), Ok(()));
        assert_eq!(cpu.write_u16(0x0302, 0x5678), Ok(()));

        let prog = emit_words(&[
            // Constant generators: R3(0,1,2,-1) and R2(SR, &abs, 4, 8)
            fmt1(4, 3, 0, 0, 2, 4), // MOV #2, R4
            fmt1(4, 3, 0, 0, 3, 5), // MOV #-1, R5
            fmt1(4, 2, 0, 0, 2, 6), // MOV #4, R6
            fmt1(4, 2, 0, 0, 3, 7), // MOV #8, R7
            fmt1(4, 2, 0, 0, 0, 8), // MOV SR, R8
            fmt1(4, 2, 0, 0, 1, 9), // MOV &0x0300, R9
            0x0300,
            // Indexed & indirect & autoincrement (word and byte) + absolute dst
            fmt1(4, 0, 0, 0, 3, 10), // MOV #0x0300, R10
            0x0300,
            fmt1(4, 10, 0, 0, 2, 11), // MOV @R10, R11
            fmt1(4, 10, 0, 1, 3, 11), // MOV.B @R10+, R11 (byte autoinc += 1!)
            fmt1(4, 10, 1, 0, 1, 2),  // MOV 2(R10), &0x0310 (indexed src, abs dst)
            0x0001,
            0x0310,
            fmt1(4, 11, 1, 1, 0, 10), // MOV.B R11, 4(R10) (byte mem write, indexed dst)
            0x0004,
            fmt1(4, 0, 0, 1, 3, 11), // MOV.B #0x12, R11 (byte mode with reg=0 < 4)
            0x0012,
            fmt1(5, 3, 0, 1, 1, 11), // ADD.B #1, R11 (byte-mode add_with_carry)
            // Format I ops: ADDC, SUBC, DADD (word & byte with BCD carry), BIT, BIC, XOR, AND
            fmt1(13, 3, 0, 0, 1, 2), // BIS #1, SR (set C=1)
            fmt1(6, 6, 0, 0, 0, 7),  // ADDC R6, R7
            fmt1(7, 6, 0, 0, 0, 7),  // SUBC R6, R7
            fmt1(4, 0, 0, 0, 3, 4),  // MOV #0x0099, R4
            0x0099,
            fmt1(10, 3, 0, 1, 1, 4), // DADD.B #1, R4 -> 0x00 + carry
            fmt1(10, 3, 0, 0, 1, 4), // DADD.W #1, R4
            fmt1(11, 6, 0, 0, 0, 7), // BIT R6, R7
            fmt1(12, 6, 0, 0, 0, 7), // BIC R6, R7
            fmt1(14, 5, 0, 1, 0, 5), // XOR.B R5, R5
            fmt1(14, 5, 0, 0, 0, 7), // XOR.W R5, R7
            fmt1(15, 6, 0, 0, 0, 7), // AND R6, R7
            // Format II: RRC (word & byte), SWPB, RRA (word & byte), SXT, PUSH, RETI
            0x1007, // RRC.W R7
            0x1047, // RRC.B R7
            0x1089, // SWPB R9
            0x1109, // RRA.W R9
            0x1149, // RRA.B R9
            0x1189, // SXT R9
            0x1209, // PUSH R9
            // Write to const (discarded cleanly via RRC #0)
            0x1003, // RRC #0
            // All Format III jump conditions (taken & not taken)
            0x2000, // JNE +0
            0x2400, // JEQ +0
            0x2800, // JNC +0
            0x2c00, // JC +0
            0x3000, // JN +0
            0x3400, // JGE +0
            0x3800, // JL +0
            0x3c00, // JMP +0
            // Test RETI by pushing PC=0x0380 and SR=0 then executing RETI
            0x1230, // PUSH #0x0380
            0x0380,
            0x1203, // PUSH #0 (SR)
            0x1300, // RETI -> jumps to 0x0380
        ]);
        assert_eq!(cpu.load_program(0x0200, &prog), Ok(()));
        // 0x0380: JMP $-2 (0x3FFF) halts!
        assert_eq!(cpu.load_program(0x0380, &emit_words(&[0x3fff])), Ok(()));
        assert_eq!(cpu.run(200).reason, HaltReason::Halted);
        assert_eq!(cpu.regs[0], 0x0382);

        // Illegal Format II & primary opcodes + StepLimit
        let mut bad1 = Msp430::new();
        assert_eq!(bad1.load_program(0, &emit_words(&[0x0000])), Ok(()));
        assert_eq!(
            bad1.run(5),
            RunResult {
                reason: HaltReason::Trap(Trap::IllegalInstruction("illegal msp430 opcode")),
                steps: 1,
            }
        );

        let mut bad2 = Msp430::new();
        assert_eq!(bad2.load_program(0, &emit_words(&[0x1380])), Ok(())); // sub=7 invalid
        assert_eq!(
            bad2.run(5),
            RunResult {
                reason: HaltReason::Trap(Trap::IllegalInstruction("illegal msp430 format2 opcode")),
                steps: 1,
            }
        );

        let mut inf = Msp430::new();
        // NOP (MOV R3, R3 = 0x4303) then JMP -2 words (0x3FFE) -> loops
        assert_eq!(inf.load_program(0, &emit_words(&[0x4303, 0x3ffe])), Ok(()));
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
        let mut emu: Box<dyn Emulator> = Box::new(Msp430::new());
        assert_eq!(emu.target(), TargetSpec::msp430());
        assert_eq!(emu.pc(), 0);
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
        assert_eq!(emu.write_reg("R12", 0x1234), Ok(()));
        assert_eq!(emu.read_reg("r12"), Ok(0x1234));
        assert_eq!(emu.write_reg("SP", 0x0400), Ok(()));
        assert_eq!(emu.read_reg("r1"), Ok(0x0400));
        assert_eq!(emu.read_reg("PC"), Ok(0x0200));
        assert_eq!(emu.write_reg("SR", 0x0007), Ok(()));
        assert_eq!(emu.read_reg("r2"), Ok(0x0007));
        assert_eq!(emu.read_reg("cg1"), Ok(0x0007));
        assert_eq!(emu.read_reg("cg2"), Ok(0));
        assert_eq!(
            emu.write_reg("r4", 0x1_0000),
            Err(EmuError::ValueOutOfRange {
                value: 0x1_0000,
                max: 0xffff,
            })
        );
        assert_eq!(emu.read_reg("r16"), Err(EmuError::UnknownRegister));
        assert_eq!(emu.read_reg("r00"), Err(EmuError::UnknownRegister));
        assert_eq!(emu.write_reg("bogus", 0), Err(EmuError::UnknownRegister));

        // Unified Von Neumann Code/Data spaces
        let code = emit_words(&[fmt1(4, 3, 0, 0, 2, 4), 0x3fff]); // MOV #2, R4; JMP $-2
        assert_eq!(emu.write_space(MemorySpace::Code, 0x0200, &code), Ok(()));
        let mut buf = [0u8; 4];
        assert_eq!(emu.read_space(MemorySpace::Data, 0x0200, &mut buf), Ok(()));
        assert_eq!(buf.as_slice(), code.as_slice());
        assert!(emu.read_space(MemorySpace::Data, 0xffff, &mut buf).is_err());

        // Step & Run
        assert_eq!(emu.step(), StepStatus::Continue);
        assert_eq!(emu.read_reg("r4"), Ok(2));
        assert_eq!(emu.step(), StepStatus::Halted);

        // Reset zeroes registers while preserving RAM
        emu.reset();
        assert_eq!(emu.pc(), 0);
        assert_eq!(emu.read_reg("r4"), Ok(0));
        assert_eq!(emu.read_reg("sp"), Ok(0));
        assert_eq!(emu.read_u16(0x0200), Ok(fmt1(4, 3, 0, 0, 2, 4)));
        assert_eq!(emu.set_pc(0x0200), Ok(()));
        assert_eq!(
            emu.run(10),
            RunResult {
                reason: HaltReason::Halted,
                steps: 2,
            }
        );
        assert_eq!(emu.read_reg("r4"), Ok(2));
    }

    #[test]
    fn symbolic_pc_relative_r3_readonly_and_pc_alignment() {
        let mut cpu = Msp430::new();
        assert_eq!(
            cpu.set_pc(0x0201),
            Err(EmuError::UnalignedAddress {
                addr: 0x0201,
                align: 2,
            })
        );
        assert_eq!(cpu.set_pc(0x0200), Ok(()));
        // 0x0200: MOV 0x00FE(PC), R4 -> displacement word at 0x0202, EA = 0x0202 + 0x00FE = 0x0300
        // 0x0204: MOV R4, 0x00FC(PC) -> displacement word at 0x0206, EA = 0x0206 + 0x00FC = 0x0302
        // 0x0208: MOV #4, R3         -> write to R3 (CG2) is ignored
        // 0x020A: JMP $-2            -> halt
        assert_eq!(cpu.write_u16(0x0300, 0xbeef), Ok(()));
        let prog = emit_words(&[
            fmt1(4, 0, 0, 0, 1, 4),
            0x00fe,
            fmt1(4, 4, 1, 0, 0, 0),
            0x00fc,
            fmt1(4, 2, 0, 0, 2, 3),
            0x3fff,
        ]);
        assert_eq!(cpu.load_program(0x0200, &prog), Ok(()));
        assert_eq!(cpu.run(10).reason, HaltReason::Halted);
        assert_eq!(cpu.regs[4], 0xbeef);
        assert_eq!(cpu.read_u16(0x0302), Ok(0xbeef));
        assert_eq!(cpu.regs[3], 0);
        assert_eq!(cpu.read_reg("cg"), Ok(0));
        assert_eq!(cpu.read_reg("r1a"), Err(EmuError::UnknownRegister));
    }
}
