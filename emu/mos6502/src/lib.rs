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

/// Negative flag (`N`, bit 7).
pub const FLAG_N: u8 = 0x80;
/// Overflow flag (`V`, bit 6).
pub const FLAG_V: u8 = 0x40;
/// Unused/expansion bit (bit 5, always set on push).
pub const FLAG_U: u8 = 0x20;
/// Break flag (`B`, bit 4).
pub const FLAG_B: u8 = 0x10;
/// Decimal mode flag (`D`, bit 3).
pub const FLAG_D: u8 = 0x08;
/// Interrupt disable flag (`I`, bit 2).
pub const FLAG_I: u8 = 0x04;
/// Zero flag (`Z`, bit 1).
pub const FLAG_Z: u8 = 0x02;
/// Carry flag (`C`, bit 0).
pub const FLAG_C: u8 = 0x01;

const REGISTER_NAMES: &[&str] = &["a", "x", "y", "sp", "pc", "p"];

/// Clean-room NMOS 6502 CPU emulator.
#[derive(Clone, Debug)]
pub struct Mos6502 {
    /// Accumulator.
    pub a: u8,
    /// Index register `X`.
    pub x: u8,
    /// Index register `Y`.
    pub y: u8,
    /// Stack pointer (indexes page `0x0100..=0x01FF`).
    pub sp: u8,
    /// Program counter.
    pub pc: u16,
    /// Processor status flags (`NV-BDIZC`).
    pub p: u8,
    ram: Ram64k,
}

impl Default for Mos6502 {
    fn default() -> Self {
        Self::new()
    }
}

impl Mos6502 {
    /// Creates a new 6502 CPU with zeroed 64 KiB RAM, `sp = 0xFD`, and `p = FLAG_U | FLAG_I`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            a: 0,
            x: 0,
            y: 0,
            sp: 0xfd,
            pc: 0,
            p: FLAG_U | FLAG_I,
            ram: Ram64k::new(),
        }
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

    fn push(&mut self, val: u8) {
        self.ram.write_u8(0x0100 | u16::from(self.sp), val);
        self.sp = self.sp.wrapping_sub(1);
    }

    fn pop(&mut self) -> u8 {
        self.sp = self.sp.wrapping_add(1);
        self.ram.read_u8(0x0100 | u16::from(self.sp))
    }

    fn set_flag(&mut self, mask: u8, cond: bool) {
        if cond {
            self.p |= mask;
        } else {
            self.p &= !mask;
        }
    }

    fn set_nz(&mut self, val: u8) {
        self.set_flag(FLAG_Z, val == 0);
        self.set_flag(FLAG_N, (val & 0x80) != 0);
    }

    fn addr_zp(&mut self) -> u16 {
        u16::from(self.fetch_u8())
    }

    fn addr_zpx(&mut self) -> u16 {
        u16::from(self.fetch_u8().wrapping_add(self.x))
    }

    fn addr_zpy(&mut self) -> u16 {
        u16::from(self.fetch_u8().wrapping_add(self.y))
    }

    fn addr_abs(&mut self) -> u16 {
        self.fetch_u16()
    }

    fn addr_absx(&mut self) -> u16 {
        self.fetch_u16().wrapping_add(u16::from(self.x))
    }

    fn addr_absy(&mut self) -> u16 {
        self.fetch_u16().wrapping_add(u16::from(self.y))
    }

    fn addr_indx(&mut self) -> u16 {
        let zp = self.fetch_u8().wrapping_add(self.x);
        let lo = self.ram.read_u8(u16::from(zp));
        let hi = self.ram.read_u8(u16::from(zp.wrapping_add(1)));
        u16::from_le_bytes([lo, hi])
    }

    fn addr_indy(&mut self) -> u16 {
        let zp = self.fetch_u8();
        let lo = self.ram.read_u8(u16::from(zp));
        let hi = self.ram.read_u8(u16::from(zp.wrapping_add(1)));
        u16::from_le_bytes([lo, hi]).wrapping_add(u16::from(self.y))
    }

    fn addr_group1(&mut self, mode: u8) -> u16 {
        match mode {
            0 => self.addr_indx(),
            1 => self.addr_zp(),
            2 => {
                let a = self.pc;
                self.pc = self.pc.wrapping_add(1);
                a
            }
            3 => self.addr_abs(),
            4 => self.addr_indy(),
            5 => self.addr_zpx(),
            6 => self.addr_absy(),
            _ => self.addr_absx(),
        }
    }

    fn adc(&mut self, val: u8) {
        let carry = u16::from(self.p & FLAG_C);
        let sum = u16::from(self.a) + u16::from(val) + carry;
        #[expect(clippy::cast_possible_truncation, reason = "8-bit accumulator result")]
        let res = sum as u8;
        self.set_flag(FLAG_C, sum > 0xff);
        self.set_flag(FLAG_V, ((!(self.a ^ val)) & (self.a ^ res) & 0x80) != 0);
        self.a = res;
        self.set_nz(res);
    }

    fn compare(&mut self, reg: u8, val: u8) {
        self.set_flag(FLAG_C, reg >= val);
        self.set_nz(reg.wrapping_sub(val));
    }

    fn branch(&mut self, cond: bool) {
        let off = self.fetch_u8().cast_signed();
        if cond {
            self.pc = self.pc.wrapping_add_signed(i16::from(off));
        }
    }

    fn rmw_op(&mut self, op: u8, val: u8) -> u8 {
        match op {
            0 => {
                self.set_flag(FLAG_C, (val & 0x80) != 0);
                let res = val << 1;
                self.set_nz(res);
                res
            }
            1 => {
                let c = self.p & FLAG_C;
                self.set_flag(FLAG_C, (val & 0x80) != 0);
                let res = (val << 1) | c;
                self.set_nz(res);
                res
            }
            2 => {
                self.set_flag(FLAG_C, (val & 0x01) != 0);
                let res = val >> 1;
                self.set_nz(res);
                res
            }
            3 => {
                let c = (self.p & FLAG_C) << 7;
                self.set_flag(FLAG_C, (val & 0x01) != 0);
                let res = (val >> 1) | c;
                self.set_nz(res);
                res
            }
            6 => {
                let res = val.wrapping_sub(1);
                self.set_nz(res);
                res
            }
            _ => {
                let res = val.wrapping_add(1);
                self.set_nz(res);
                res
            }
        }
    }
}

impl Emulator for Mos6502 {
    fn target(&self) -> TargetSpec {
        TargetSpec::mos6502()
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
        } else if name.eq_ignore_ascii_case("x") {
            Ok(u64::from(self.x))
        } else if name.eq_ignore_ascii_case("y") {
            Ok(u64::from(self.y))
        } else if name.eq_ignore_ascii_case("sp") || name.eq_ignore_ascii_case("s") {
            Ok(u64::from(self.sp))
        } else if name.eq_ignore_ascii_case("pc") {
            Ok(u64::from(self.pc))
        } else if name.eq_ignore_ascii_case("p") {
            Ok(u64::from(self.p))
        } else {
            Err(EmuError::UnknownRegister)
        }
    }

    fn write_reg(&mut self, name: &str, value: u64) -> Result<(), EmuError> {
        if name.eq_ignore_ascii_case("a") {
            self.a = checked_u8(value)?;
        } else if name.eq_ignore_ascii_case("x") {
            self.x = checked_u8(value)?;
        } else if name.eq_ignore_ascii_case("y") {
            self.y = checked_u8(value)?;
        } else if name.eq_ignore_ascii_case("sp") || name.eq_ignore_ascii_case("s") {
            self.sp = checked_u8(value)?;
        } else if name.eq_ignore_ascii_case("pc") {
            self.pc = checked_u16(value)?;
        } else if name.eq_ignore_ascii_case("p") {
            self.p = checked_u8(value)?;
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
        reason = "single 6502 opcode dispatch table keeps all instruction forms clear"
    )]
    fn step(&mut self) -> StepStatus {
        let op = self.fetch_u8();
        match op {
            // Control
            0x00 => return StepStatus::Halted, // BRK -> halt
            0xea => {}                         // NOP

            // Flags
            0x18 => self.set_flag(FLAG_C, false), // CLC
            0x38 => self.set_flag(FLAG_C, true),  // SEC
            0x58 => self.set_flag(FLAG_I, false), // CLI
            0x78 => self.set_flag(FLAG_I, true),  // SEI
            0xb8 => self.set_flag(FLAG_V, false), // CLV
            0xd8 => self.set_flag(FLAG_D, false), // CLD
            0xf8 => self.set_flag(FLAG_D, true),  // SED

            // Transfers
            0xaa => {
                self.x = self.a;
                self.set_nz(self.x);
            }
            0x8a => {
                self.a = self.x;
                self.set_nz(self.a);
            }
            0xa8 => {
                self.y = self.a;
                self.set_nz(self.y);
            }
            0x98 => {
                self.a = self.y;
                self.set_nz(self.a);
            }
            0xba => {
                self.x = self.sp;
                self.set_nz(self.x);
            }
            0x9a => self.sp = self.x,

            // Index inc/dec
            0xe8 => {
                self.x = self.x.wrapping_add(1);
                self.set_nz(self.x);
            }
            0xca => {
                self.x = self.x.wrapping_sub(1);
                self.set_nz(self.x);
            }
            0xc8 => {
                self.y = self.y.wrapping_add(1);
                self.set_nz(self.y);
            }
            0x88 => {
                self.y = self.y.wrapping_sub(1);
                self.set_nz(self.y);
            }

            // Stack
            0x48 => self.push(self.a),
            0x68 => {
                let v = self.pop();
                self.a = v;
                self.set_nz(v);
            }
            0x08 => self.push(self.p | FLAG_B | FLAG_U),
            0x28 => self.p = (self.pop() & !FLAG_B) | FLAG_U,

            // Branches
            0x10 => self.branch((self.p & FLAG_N) == 0), // BPL
            0x30 => self.branch((self.p & FLAG_N) != 0), // BMI
            0x50 => self.branch((self.p & FLAG_V) == 0), // BVC
            0x70 => self.branch((self.p & FLAG_V) != 0), // BVS
            0x90 => self.branch((self.p & FLAG_C) == 0), // BCC
            0xb0 => self.branch((self.p & FLAG_C) != 0), // BCS
            0xd0 => self.branch((self.p & FLAG_Z) == 0), // BNE
            0xf0 => self.branch((self.p & FLAG_Z) != 0), // BEQ

            // Jumps & Subroutines
            0x4c => self.pc = self.fetch_u16(),
            0x6c => {
                let ptr = self.fetch_u16();
                let lo = self.ram.read_u8(ptr);
                let [ptr_lo, _] = ptr.to_le_bytes();
                let hi_addr = (ptr & 0xff00) | u16::from(ptr_lo.wrapping_add(1));
                let hi = self.ram.read_u8(hi_addr);
                self.pc = u16::from_le_bytes([lo, hi]);
            }
            0x20 => {
                let target = self.fetch_u16();
                let ret = self.pc.wrapping_sub(1);
                let [lo, hi] = ret.to_le_bytes();
                self.push(hi);
                self.push(lo);
                self.pc = target;
            }
            0x60 => {
                let lo = self.pop();
                let hi = self.pop();
                self.pc = u16::from_le_bytes([lo, hi]).wrapping_add(1);
            }

            // BIT
            0x24 | 0x2c => {
                let addr = if op == 0x24 {
                    self.addr_zp()
                } else {
                    self.addr_abs()
                };
                let v = self.ram.read_u8(addr);
                self.set_flag(FLAG_Z, (self.a & v) == 0);
                self.set_flag(FLAG_N, (v & 0x80) != 0);
                self.set_flag(FLAG_V, (v & 0x40) != 0);
            }

            // LDY / STY / CPY / CPX
            0xa0 => {
                let v = self.fetch_u8();
                self.y = v;
                self.set_nz(v);
            }
            0xa4 | 0xb4 | 0xac | 0xbc => {
                let addr = match op {
                    0xa4 => self.addr_zp(),
                    0xb4 => self.addr_zpx(),
                    0xac => self.addr_abs(),
                    _ => self.addr_absx(),
                };
                let v = self.ram.read_u8(addr);
                self.y = v;
                self.set_nz(v);
            }
            0x84 | 0x94 | 0x8c => {
                let addr = match op {
                    0x84 => self.addr_zp(),
                    0x94 => self.addr_zpx(),
                    _ => self.addr_abs(),
                };
                self.ram.write_u8(addr, self.y);
            }
            0xc0 | 0xc4 | 0xcc => {
                let v = match op {
                    0xc0 => self.fetch_u8(),
                    0xc4 => {
                        let a = self.addr_zp();
                        self.ram.read_u8(a)
                    }
                    _ => {
                        let a = self.addr_abs();
                        self.ram.read_u8(a)
                    }
                };
                self.compare(self.y, v);
            }
            0xe0 | 0xe4 | 0xec => {
                let v = match op {
                    0xe0 => self.fetch_u8(),
                    0xe4 => {
                        let a = self.addr_zp();
                        self.ram.read_u8(a)
                    }
                    _ => {
                        let a = self.addr_abs();
                        self.ram.read_u8(a)
                    }
                };
                self.compare(self.x, v);
            }

            // LDX / STX
            0xa2 => {
                let v = self.fetch_u8();
                self.x = v;
                self.set_nz(v);
            }
            0xa6 | 0xb6 | 0xae | 0xbe => {
                let addr = match op {
                    0xa6 => self.addr_zp(),
                    0xb6 => self.addr_zpy(),
                    0xae => self.addr_abs(),
                    _ => self.addr_absy(),
                };
                let v = self.ram.read_u8(addr);
                self.x = v;
                self.set_nz(v);
            }
            0x86 | 0x96 | 0x8e => {
                let addr = match op {
                    0x86 => self.addr_zp(),
                    0x96 => self.addr_zpy(),
                    _ => self.addr_abs(),
                };
                self.ram.write_u8(addr, self.x);
            }

            // Accumulator shifts/rotates: ASL/ROL/LSR/ROR A
            0x0a | 0x2a | 0x4a | 0x6a => {
                self.a = self.rmw_op(op >> 5, self.a);
            }

            // Memory RMW: ASL/ROL/LSR/ROR/DEC/INC (zp, zpx, abs, absx)
            0x06 | 0x16 | 0x0e | 0x1e | 0x26 | 0x36 | 0x2e | 0x3e | 0x46 | 0x56 | 0x4e | 0x5e
            | 0x66 | 0x76 | 0x6e | 0x7e | 0xc6 | 0xd6 | 0xce | 0xde | 0xe6 | 0xf6 | 0xee | 0xfe => {
                let addr = match (op >> 2) & 0x07 {
                    1 => self.addr_zp(),
                    3 => self.addr_abs(),
                    5 => self.addr_zpx(),
                    _ => self.addr_absx(),
                };
                let v = self.ram.read_u8(addr);
                let res = self.rmw_op(op >> 5, v);
                self.ram.write_u8(addr, res);
            }

            // Group 1 (cc == 01): ORA, AND, EOR, ADC, STA, LDA, CMP, SBC (excluding STA #imm 0x89)
            _ if (op & 0x03) == 0x01 && op != 0x89 => {
                let alu = op >> 5;
                let mode = (op >> 2) & 0x07;
                let addr = self.addr_group1(mode);
                match alu {
                    0 => {
                        self.a |= self.ram.read_u8(addr);
                        self.set_nz(self.a);
                    }
                    1 => {
                        self.a &= self.ram.read_u8(addr);
                        self.set_nz(self.a);
                    }
                    2 => {
                        self.a ^= self.ram.read_u8(addr);
                        self.set_nz(self.a);
                    }
                    3 => {
                        let v = self.ram.read_u8(addr);
                        self.adc(v);
                    }
                    4 => self.ram.write_u8(addr, self.a),
                    5 => {
                        self.a = self.ram.read_u8(addr);
                        self.set_nz(self.a);
                    }
                    6 => {
                        let v = self.ram.read_u8(addr);
                        self.compare(self.a, v);
                    }
                    _ => {
                        let v = !self.ram.read_u8(addr);
                        self.adc(v);
                    }
                }
            }

            _ => return StepStatus::Trap(Trap::IllegalInstruction("illegal 6502 opcode")),
        }
        StepStatus::Continue
    }

    fn reset(&mut self) {
        self.a = 0;
        self.x = 0;
        self.y = 0;
        self.sp = 0xfd;
        self.pc = 0;
        self.p = FLAG_U | FLAG_I;
    }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;

    use super::*;

    #[test]
    fn fibonacci_and_subroutine_call() {
        // Compute fib(10) = 55 using JSR/RTS and zero-page memory.
        // $0200: LDA #10; JSR $0210; STA $10; BRK
        // $0210 (fib): TAX; LDA #0; STA $00; LDA #1; STA $01;
        //   loop ($0219): CPX #0; BEQ done; CLC; LDA $00; ADC $01; TAY; LDA $01; STA $00; STY $01; DEX; BNE loop
        //   done: LDA $00; RTS
        let mut cpu = Mos6502::default();
        assert_eq!(
            cpu.load_program(0x0200, &[0xa9, 10, 0x20, 0x10, 0x02, 0x85, 0x10, 0x00]),
            Ok(())
        );
        assert_eq!(
            cpu.load_program(
                0x0210,
                &[
                    0xaa, // TAX
                    0xa9, 0x00, 0x85, 0x00, // LDA #0; STA $00
                    0xa9, 0x01, 0x85, 0x01, // LDA #1; STA $01
                    // loop at $0219:
                    0xe0, 0x00, // CPX #0
                    0xf0, 0x0e, // BEQ done (+14 -> $022B)
                    0x18, // CLC
                    0xa5, 0x00, // LDA $00
                    0x65, 0x01, // ADC $01
                    0xa8, // TAY
                    0xa5, 0x01, // LDA $01
                    0x85, 0x00, // STA $00
                    0x84, 0x01, // STY $01
                    0xca, // DEX
                    0xd0, 0xf2, // BNE loop (-14 -> $0219)
                    // done at $022B:
                    0xa5, 0x00, // LDA $00
                    0x60, // RTS
                ],
            ),
            Ok(())
        );
        cpu.pc = 0x0200;
        assert_eq!(cpu.run(500).reason, HaltReason::Halted);
        assert_eq!(cpu.a, 55);
        assert_eq!(cpu.read_u8(0x10), Ok(55));
        assert_eq!(cpu.read_u16(0x0202), Ok(0x1020));
    }

    #[test]
    fn all_addressing_modes_alu_rmw_stack_flags_and_branches() {
        let mut cpu = Mos6502::new();
        // Set up pointers for (zp,X), (zp),Y, and JMP (ind) with page-wrap.
        assert_eq!(cpu.load_program(0x0022, &[0x00, 0x04]), Ok(())); // ($20 + X=2) -> $0400
        assert_eq!(cpu.load_program(0x0030, &[0x00, 0x05]), Ok(())); // ($30), Y=3 -> $0503
        assert_eq!(cpu.write_u8(0x0400, 0x0f), Ok(()));
        assert_eq!(cpu.write_u8(0x0503, 0xf0), Ok(()));
        assert_eq!(cpu.write_u8(0x03ff, 0x80), Ok(())); // JMP ($03FF) low byte
        assert_eq!(cpu.write_u8(0x0300, 0x06), Ok(())); // JMP ($03FF) high byte (NMOS page wrap!) -> $0680

        assert_eq!(
            cpu.load_program(
                0x0200,
                &[
                    0xea, // NOP
                    0x18, 0x38, 0x58, 0x78, 0xb8, 0xd8, 0xf8, // CLC SEC CLI SEI CLV CLD SED
                    0xa2, 0x02, // LDX #2
                    0xa0, 0x03, // LDY #3
                    0x8a, 0x98, // TXA; TYA
                    0xba, 0x9a, // TSX; TXS
                    0xa2, 0x02, // LDX #2
                    0xe8, 0xca, 0xc8, 0x88, // INX DEX INY DEY
                    // Stack PHA/PLA/PHP/PLP
                    0xa9, 0x42, 0x48, 0xa9, 0x00, 0x68, 0x08, 0x28,
                    // Group 1 modes: (zp,X), zp, #imm, abs, (zp),Y, zp,X, abs,Y, abs,X
                    0x01, 0x20, // ORA ($20,X) -> 0x42 | 0x0f = 0x4f
                    0x25, 0x22, // AND $22 (0x00)
                    0x49, 0x55, // EOR #$55 -> 0x55
                    0x6d, 0x00, 0x04, // ADC $0400 (+C)
                    0x91, 0x30, // STA ($30),Y -> [$0503]
                    0xb5, 0x20, // LDA $20,X -> $22
                    0xd9, 0x00, 0x05, // CMP $0500,Y -> $0503
                    0xfd, 0xfe, 0x03, // SBC $03FE,X -> $0400
                    // BIT zp & abs
                    0x24, 0x22, 0x2c, 0x00, 0x04, // LDY/STY/CPY/CPX all modes
                    0xa4, 0x22, 0xb4, 0x20, 0xac, 0x00, 0x04, 0xbc, 0xfe, 0x03, 0x84, 0x40, 0x94,
                    0x40, 0x8c, 0x10, 0x04, 0xc0, 0x01, 0xc4, 0x40, 0xcc, 0x10, 0x04, 0xe4, 0x40,
                    0xec, 0x10, 0x04, // LDX/STX all modes
                    0xa6, 0x40, 0xb6, 0x3d, 0xae, 0x10, 0x04, 0xbe, 0x00, 0x04, 0x86, 0x41, 0x96,
                    0x41, 0x8e, 0x11, 0x04, // Acc shifts: ASL/ROL/LSR/ROR A
                    0xa9, 0x81, 0x0a, 0x2a, 0x4a, 0x6a,
                    // Memory RMW: zp, zpx, abs, absx + DEC/INC
                    0x06, 0x41, 0x36, 0x40, 0x4e, 0x11, 0x04, 0x7e, 0x10, 0x04, 0xc6, 0x41, 0xe6,
                    0x41, // All 8 branches (both taken and not taken via 0-offset / flag flips)
                    0xa9, 0x80, 0x10, 0x00, 0x30, 0x00, // BPL(nt), BMI(t)
                    0xa9, 0x01, 0x10, 0x00, 0x30, 0x00, // BPL(t), BMI(nt)
                    0xb8, 0x50, 0x00, 0x70, 0x00, // BVC(t), BVS(nt)
                    0x18, 0xa9, 0x7f, 0x69, 0x01, // set V (0x7f + 1 = 0x80)
                    0x50, 0x00, 0x70, 0x00, // BVC(nt), BVS(t)
                    0x18, 0x90, 0x00, 0xb0, 0x00, // BCC(t), BCS(nt)
                    0x38, 0x90, 0x00, 0xb0, 0x00, // BCC(nt), BCS(t)
                    // JMP abs -> $0600
                    0x4c, 0x00, 0x06,
                ],
            ),
            Ok(())
        );
        // $0600: JMP ($03FF) -> $0680
        assert_eq!(cpu.load_program(0x0600, &[0x6c, 0xff, 0x03]), Ok(()));
        // $0680: BRK
        assert_eq!(cpu.load_program(0x0680, &[0x00]), Ok(()));
        cpu.pc = 0x0200;
        assert_eq!(cpu.run(500).reason, HaltReason::Halted);
        assert_eq!(cpu.pc, 0x0681);
    }

    #[test]
    fn illegal_opcode_and_step_limit() {
        let mut cpu = Mos6502::new();
        assert_eq!(cpu.load_program(0x0200, &[0x02]), Ok(())); // JAM/illegal
        cpu.pc = 0x0200;
        assert_eq!(
            cpu.run(10),
            RunResult {
                reason: HaltReason::Trap(Trap::IllegalInstruction("illegal 6502 opcode")),
                steps: 1,
            }
        );

        // 0x89 is STA #imm (illegal on NMOS 6502)
        assert_eq!(cpu.load_program(0x0200, &[0x89]), Ok(()));
        cpu.pc = 0x0200;
        assert_eq!(
            cpu.run(10),
            RunResult {
                reason: HaltReason::Trap(Trap::IllegalInstruction("illegal 6502 opcode")),
                steps: 1,
            }
        );

        // Infinite JMP self -> StepLimit
        assert_eq!(cpu.load_program(0x0200, &[0x4c, 0x00, 0x02]), Ok(()));
        cpu.pc = 0x0200;
        assert_eq!(
            cpu.run(5),
            RunResult {
                reason: HaltReason::StepLimit,
                steps: 5,
            }
        );
    }

    #[test]
    fn emulator_trait_contract() {
        let mut emu: Box<dyn Emulator> = Box::new(Mos6502::new());
        assert_eq!(emu.target(), TargetSpec::mos6502());
        assert_eq!(emu.pc(), 0);
        assert_eq!(emu.read_reg("sp"), Ok(0xfd));
        assert_eq!(emu.read_reg("p"), Ok(u64::from(FLAG_U | FLAG_I)));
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
        assert_eq!(emu.write_reg("A", 0x33), Ok(()));
        assert_eq!(emu.read_reg("a"), Ok(0x33));
        assert_eq!(emu.write_reg("X", 0x11), Ok(()));
        assert_eq!(emu.read_reg("x"), Ok(0x11));
        assert_eq!(emu.write_reg("Y", 0x22), Ok(()));
        assert_eq!(emu.read_reg("y"), Ok(0x22));
        assert_eq!(emu.write_reg("SP", 0xf0), Ok(()));
        assert_eq!(emu.read_reg("s"), Ok(0xf0));
        assert_eq!(emu.write_reg("s", 0xf2), Ok(()));
        assert_eq!(emu.read_reg("sp"), Ok(0xf2));
        assert_eq!(emu.write_reg("P", 0x35), Ok(()));
        assert_eq!(emu.read_reg("p"), Ok(0x35));
        assert_eq!(emu.write_reg("PC", 0x0200), Ok(()));
        assert_eq!(emu.read_reg("pc"), Ok(0x0200));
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
        assert_eq!(emu.write_reg("bogus", 0), Err(EmuError::UnknownRegister));

        // Unified Von Neumann Code/Data spaces
        assert_eq!(
            emu.write_space(MemorySpace::Code, 0x0200, &[0xa9, 0x42, 0x00]),
            Ok(())
        );
        let mut buf = [0u8; 3];
        assert_eq!(emu.read_space(MemorySpace::Data, 0x0200, &mut buf), Ok(()));
        assert_eq!(buf, [0xa9, 0x42, 0x00]);
        assert!(emu.read_space(MemorySpace::Data, 0xffff, &mut buf).is_err());

        // Step & Run
        assert_eq!(emu.step(), StepStatus::Continue);
        assert_eq!(emu.read_reg("a"), Ok(0x42));
        assert_eq!(emu.step(), StepStatus::Halted);

        // Reset restores power-on defaults while preserving RAM
        emu.reset();
        assert_eq!(emu.pc(), 0);
        assert_eq!(emu.read_reg("a"), Ok(0));
        assert_eq!(emu.read_reg("sp"), Ok(0xfd));
        assert_eq!(emu.read_reg("p"), Ok(u64::from(FLAG_U | FLAG_I)));
        assert_eq!(emu.read_u8(0x0200), Ok(0xa9));
        assert_eq!(emu.set_pc(0x0200), Ok(()));
        assert_eq!(
            emu.run(10),
            RunResult {
                reason: HaltReason::Halted,
                steps: 2,
            }
        );
        assert_eq!(emu.read_reg("a"), Ok(0x42));
    }
}
