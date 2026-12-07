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

const REG_NAMES: &[&str] = &["a", "b", "psw", "sp", "dptr", "pc"];

const fn set_flag_u8(flags: &mut u8, mask: u8, cond: bool) {
    if cond {
        *flags |= mask;
    } else {
        *flags &= !mask;
    }
}

/// Clean-room Intel MCS-51 (`8051`) microcontroller emulator.
///
/// Halts cleanly on reserved opcode `0xA5` or a jump-to-self `SJMP $-2` (`80 FE`).
#[derive(Clone, Debug)]
pub struct Mcs51 {
    /// Accumulator `A`.
    pub a: u8,
    /// `B` register (used by `MUL AB` / `DIV AB`).
    pub b: u8,
    /// Program status word (`CY` = bit 7, `OV` = bit 2).
    pub psw: u8,
    /// Stack pointer `SP` (defaults to `0x07`).
    pub sp: u8,
    /// 16-bit data pointer `DPTR`.
    pub dptr: u16,
    /// 16-bit program counter.
    pub pc: u16,
    /// 256-byte internal RAM (`R0..R7` at `0x00..=0x07`).
    pub iram: [u8; 256],
    code: Ram64k,
    xdata: Ram64k,
}

impl Default for Mcs51 {
    fn default() -> Self {
        Self::new()
    }
}

impl Mcs51 {
    /// Creates a new MCS-51 core with `sp = 0x07`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            a: 0,
            b: 0,
            psw: 0,
            sp: 0x07,
            dptr: 0,
            pc: 0,
            iram: [0u8; 256],
            code: Ram64k::new(),
            xdata: Ram64k::new(),
        }
    }

    /// Reads one byte from external data memory (`XDATA`) at `addr`.
    #[must_use]
    pub fn read_xdata(&self, addr: u16) -> u8 {
        self.xdata.read_u8(addr)
    }

    /// Writes `val` to external data memory (`XDATA`) at `addr`.
    pub fn write_xdata(&mut self, addr: u16, val: u8) {
        self.xdata.write_u8(addr, val);
    }

    fn fetch_u8(&mut self) -> u8 {
        let v = self.code.read_u8(self.pc);
        self.pc = self.pc.wrapping_add(1);
        v
    }

    fn fetch_u16(&mut self) -> u16 {
        let v = self.code.read_be16(self.pc);
        self.pc = self.pc.wrapping_add(2);
        v
    }

    fn reg_addr(&self, r: u8) -> u8 {
        (self.psw & 0x18) | (r & 7)
    }

    fn read_iram(&self, addr: u8) -> u8 {
        #[expect(
            clippy::indexing_slicing,
            reason = "u8 index in bounds of 256-byte iram"
        )]
        self.iram[usize::from(addr)]
    }

    fn write_iram(&mut self, addr: u8, val: u8) {
        #[expect(
            clippy::indexing_slicing,
            reason = "u8 index in bounds of 256-byte iram"
        )]
        {
            self.iram[usize::from(addr)] = val;
        }
    }

    fn read_dir(&self, addr: u8) -> u8 {
        match addr {
            0x81 => self.sp,
            0x82 => self.dptr.to_le_bytes()[0],
            0x83 => self.dptr.to_le_bytes()[1],
            0xd0 => self.psw,
            0xe0 => self.a,
            0xf0 => self.b,
            _ => self.read_iram(addr),
        }
    }

    fn write_dir(&mut self, addr: u8, val: u8) {
        match addr {
            0x81 => self.sp = val,
            0x82 => self.dptr = (self.dptr & 0xff00) | u16::from(val),
            0x83 => self.dptr = (self.dptr & 0x00ff) | (u16::from(val) << 8),
            0xd0 => self.psw = val,
            0xe0 => self.a = val,
            0xf0 => self.b = val,
            _ => self.write_iram(addr, val),
        }
    }

    fn update_parity(&mut self) {
        set_flag_u8(&mut self.psw, 0x01, (self.a.count_ones() & 1) != 0);
    }

    fn push_u8(&mut self, val: u8) {
        self.sp = self.sp.wrapping_add(1);
        self.write_iram(self.sp, val);
    }

    fn pop_u8(&mut self) -> u8 {
        let v = self.read_iram(self.sp);
        self.sp = self.sp.wrapping_sub(1);
        v
    }

    fn add_a(&mut self, val: u8, with_carry: bool) {
        let a = self.a;
        let c = u8::from(with_carry && (self.psw & 0x80) != 0);
        let sum = u16::from(a) + u16::from(val) + u16::from(c);
        #[expect(clippy::cast_possible_truncation, reason = "8-bit accumulator")]
        let res = sum as u8;
        let ac = (a & 0x0f) + (val & 0x0f) + c > 0x0f;
        let ov = ((!(a ^ val)) & (a ^ res) & 0x80) != 0;
        set_flag_u8(&mut self.psw, 0x80, sum > 0xff);
        set_flag_u8(&mut self.psw, 0x40, ac);
        set_flag_u8(&mut self.psw, 0x04, ov);
        self.a = res;
    }

    fn subb_a(&mut self, val: u8) {
        let a = self.a;
        let borrow = u16::from((self.psw >> 7) & 1);
        let rhs = u16::from(val) + borrow;
        let diff = u16::from(a).wrapping_sub(rhs);
        #[expect(clippy::cast_possible_truncation, reason = "8-bit accumulator")]
        let res = diff as u8;
        let ac = u16::from(a & 0x0f) < u16::from(val & 0x0f) + borrow;
        let ov = ((a ^ val) & (a ^ res) & 0x80) != 0;
        set_flag_u8(&mut self.psw, 0x80, u16::from(a) < rhs);
        set_flag_u8(&mut self.psw, 0x40, ac);
        set_flag_u8(&mut self.psw, 0x04, ov);
        self.a = res;
    }

    #[expect(
        clippy::too_many_lines,
        reason = "single MCS-51 opcode dispatch keeps 8051 opcodes readable"
    )]
    fn exec_step(&mut self) -> Result<bool, Trap> {
        let op = self.fetch_u8();
        match op {
            0x00 => {}                // NOP
            0xa5 => return Ok(false), // Reserved halt sentinel
            0x02 => self.pc = self.fetch_u16(),
            0x03 => self.a = self.a.rotate_right(1),
            0x04 => self.a = self.a.wrapping_add(1),
            0x12 => {
                let target = self.fetch_u16();
                let [hi, lo] = self.pc.to_be_bytes();
                self.push_u8(lo);
                self.push_u8(hi);
                self.pc = target;
            }
            0x14 => self.a = self.a.wrapping_sub(1),
            0x22 => {
                let hi = self.pop_u8();
                let lo = self.pop_u8();
                self.pc = u16::from_be_bytes([hi, lo]);
            }
            0x23 => self.a = self.a.rotate_left(1),
            0x24 => {
                let n = self.fetch_u8();
                self.add_a(n, false);
            }
            0x34 => {
                let n = self.fetch_u8();
                self.add_a(n, true);
            }
            0x40 | 0x50 | 0x60 | 0x70 => {
                let disp = self.fetch_u8().cast_signed();
                let taken = match op {
                    0x40 => (self.psw & 0x80) != 0,
                    0x50 => (self.psw & 0x80) == 0,
                    0x60 => self.a == 0,
                    _ => self.a != 0,
                };
                if taken {
                    self.pc = self.pc.wrapping_add_signed(i16::from(disp));
                }
            }
            0x44 => self.a |= self.fetch_u8(),
            0x54 => self.a &= self.fetch_u8(),
            0x64 => self.a ^= self.fetch_u8(),
            0x74 => self.a = self.fetch_u8(),
            0x75 => {
                let d = self.fetch_u8();
                let n = self.fetch_u8();
                self.write_dir(d, n);
            }
            0x80 => {
                let disp = self.fetch_u8().cast_signed();
                if disp == -2 {
                    return Ok(false); // SJMP $-2 halt
                }
                self.pc = self.pc.wrapping_add_signed(i16::from(disp));
            }
            0x84 => {
                if let Some(q) = self.a.checked_div(self.b) {
                    let r = self.a % self.b;
                    self.a = q;
                    self.b = r;
                    set_flag_u8(&mut self.psw, 0x04, false);
                } else {
                    set_flag_u8(&mut self.psw, 0x04, true);
                }
                set_flag_u8(&mut self.psw, 0x80, false);
            }
            0x90 => self.dptr = self.fetch_u16(),
            0x94 => {
                let n = self.fetch_u8();
                self.subb_a(n);
            }
            0xa3 => self.dptr = self.dptr.wrapping_add(1),
            0xa4 => {
                let prod = u16::from(self.a) * u16::from(self.b);
                let [hi, lo] = prod.to_be_bytes();
                self.a = lo;
                self.b = hi;
                set_flag_u8(&mut self.psw, 0x04, hi != 0);
                set_flag_u8(&mut self.psw, 0x80, false);
            }
            0xb4 => {
                let imm = self.fetch_u8();
                let disp = self.fetch_u8().cast_signed();
                set_flag_u8(&mut self.psw, 0x80, self.a < imm);
                if self.a != imm {
                    self.pc = self.pc.wrapping_add_signed(i16::from(disp));
                }
            }
            0xc0 => {
                let d = self.fetch_u8();
                let v = self.read_dir(d);
                self.push_u8(v);
            }
            0xc4 => self.a = self.a.rotate_left(4),
            0xd0 => {
                let d = self.fetch_u8();
                let v = self.pop_u8();
                self.write_dir(d, v);
            }
            0xe0 => self.a = self.xdata.read_u8(self.dptr),
            0xe4 => self.a = 0,
            0xe5 => {
                let d = self.fetch_u8();
                self.a = self.read_dir(d);
            }
            0xe6 | 0xe7 => {
                let ptr = self.read_iram(self.reg_addr(op & 1));
                self.a = self.read_iram(ptr);
            }
            0xf0 => self.xdata.write_u8(self.dptr, self.a),
            0xf4 => self.a = !self.a,
            0xf5 => {
                let d = self.fetch_u8();
                self.write_dir(d, self.a);
            }
            0xf6 | 0xf7 => {
                let ptr = self.read_iram(self.reg_addr(op & 1));
                self.write_iram(ptr, self.a);
            }
            0x08..=0x0f => {
                let r = self.reg_addr(op);
                self.write_iram(r, self.read_iram(r).wrapping_add(1));
            }
            0x18..=0x1f => {
                let r = self.reg_addr(op);
                self.write_iram(r, self.read_iram(r).wrapping_sub(1));
            }
            0x28..=0x2f => self.add_a(self.read_iram(self.reg_addr(op)), false),
            0x38..=0x3f => self.add_a(self.read_iram(self.reg_addr(op)), true),
            0x48..=0x4f => self.a |= self.read_iram(self.reg_addr(op)),
            0x58..=0x5f => self.a &= self.read_iram(self.reg_addr(op)),
            0x68..=0x6f => self.a ^= self.read_iram(self.reg_addr(op)),
            0x78..=0x7f => {
                let n = self.fetch_u8();
                let r = self.reg_addr(op);
                self.write_iram(r, n);
            }
            0x98..=0x9f => self.subb_a(self.read_iram(self.reg_addr(op))),
            0xd8..=0xdf => {
                let disp = self.fetch_u8().cast_signed();
                let r = self.reg_addr(op);
                let next = self.read_iram(r).wrapping_sub(1);
                self.write_iram(r, next);
                if next != 0 {
                    self.pc = self.pc.wrapping_add_signed(i16::from(disp));
                }
            }
            0xe8..=0xef => self.a = self.read_iram(self.reg_addr(op)),
            0xf8..=0xff => {
                let r = self.reg_addr(op);
                self.write_iram(r, self.a);
            }
            _ => return Err(Trap::IllegalInstruction("illegal mcs51 opcode")),
        }
        self.update_parity();
        Ok(true)
    }
}

impl Emulator for Mcs51 {
    fn target(&self) -> TargetSpec {
        TargetSpec::mcs51()
    }

    fn pc(&self) -> u64 {
        u64::from(self.pc)
    }

    fn set_pc(&mut self, addr: u64) -> Result<(), EmuError> {
        self.pc = checked_u16(addr)?;
        Ok(())
    }

    fn register_names(&self) -> &'static [&'static str] {
        REG_NAMES
    }

    fn read_reg(&self, name: &str) -> Result<u64, EmuError> {
        if name.eq_ignore_ascii_case("a") {
            Ok(u64::from(self.a))
        } else if name.eq_ignore_ascii_case("b") {
            Ok(u64::from(self.b))
        } else if name.eq_ignore_ascii_case("psw") {
            Ok(u64::from(self.psw))
        } else if name.eq_ignore_ascii_case("sp") {
            Ok(u64::from(self.sp))
        } else if name.eq_ignore_ascii_case("dptr") {
            Ok(u64::from(self.dptr))
        } else if name.eq_ignore_ascii_case("pc") {
            Ok(u64::from(self.pc))
        } else {
            Err(EmuError::UnknownRegister)
        }
    }

    fn write_reg(&mut self, name: &str, value: u64) -> Result<(), EmuError> {
        if name.eq_ignore_ascii_case("a") {
            self.a = checked_u8(value)?;
            Ok(())
        } else if name.eq_ignore_ascii_case("b") {
            self.b = checked_u8(value)?;
            Ok(())
        } else if name.eq_ignore_ascii_case("psw") {
            self.psw = checked_u8(value)?;
            Ok(())
        } else if name.eq_ignore_ascii_case("sp") {
            self.sp = checked_u8(value)?;
            Ok(())
        } else if name.eq_ignore_ascii_case("dptr") {
            self.dptr = checked_u16(value)?;
            Ok(())
        } else if name.eq_ignore_ascii_case("pc") {
            self.set_pc(value)
        } else {
            Err(EmuError::UnknownRegister)
        }
    }

    fn read_space(&self, space: MemorySpace, addr: u64, buf: &mut [u8]) -> Result<(), EmuError> {
        match space {
            MemorySpace::Code => self.code.read_checked(space, addr, buf),
            MemorySpace::Data => self.xdata.read_checked(space, addr, buf),
        }
    }

    fn write_space(&mut self, space: MemorySpace, addr: u64, data: &[u8]) -> Result<(), EmuError> {
        match space {
            MemorySpace::Code => self.code.write_checked(space, addr, data),
            MemorySpace::Data => self.xdata.write_checked(space, addr, data),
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
        self.a = 0;
        self.b = 0;
        self.psw = 0;
        self.sp = 0x07;
        self.dptr = 0;
        self.pc = 0;
    }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;

    use super::*;

    #[test]
    fn mcs51_loop_mul_div_xdata_and_traps() {
        let mut cpu = Mcs51::default();
        // Subroutine at 0x0080: INC A; RET
        assert_eq!(cpu.load_program(0x0080, &[0x04, 0x22]), Ok(()));
        assert_eq!(
            cpu.load_program(
                0x0000,
                &[
                    0x00, // NOP
                    0x78, 5,    // MOV R0, #5
                    0xe4, // CLR A
                    // loop at 0x04:
                    0x28, // ADD A, R0
                    0xd8, 0xfd, // DJNZ R0, -3 -> A = 15
                    0x12, 0x00, 0x80, // LCALL 0x0080 -> A = 16
                    0x75, 0xf0, 3,    // MOV B, #3
                    0xa4, // MUL AB -> A=48, B=0
                    0x75, 0xf0, 5,    // MOV B, #5
                    0x84, // DIV AB -> A=9, B=3
                    0x75, 0xf0, 0,    // MOV B, #0
                    0x84, // DIV AB by 0 -> OV=1
                    // XDATA via DPTR
                    0x90, 0x01, 0x00, // MOV DPTR, #0x0100
                    0xf0, // MOVX @DPTR, A
                    0xa3, // INC DPTR
                    0x90, 0x01, 0x00, // reset DPTR
                    0xe0, // MOVX A, @DPTR
                    // Direct, indirect, stack, ALU, rotates, branches
                    0xf5, 0x30, 0xe5, 0x30, // MOV 0x30, A; MOV A, 0x30
                    0xf5, 0xd0, 0xe5, 0xd0, // PSW direct
                    0xf5, 0xe0, 0xe5, 0xe0, // ACC direct
                    0x75, 0xf0, 0x02, 0xe5, 0xf0, // B direct
                    0xc0, 0x30, 0xd0, 0x31, // PUSH 0x30; POP 0x31
                    0x78, 0x30, 0xf6, 0xe6, // MOV R0,#0x30; MOV @R0,A; MOV A,@R0
                    0xf9, 0x09, 0x19, 0xe9, // MOV R1,A; INC R1; DEC R1; MOV A,R1
                    0x74, 0x10, 0x24, 0x05, 0x34, 0x01, 0x94, 0x02, // MOV/ADD/ADDC/SUBB #n
                    0x38, 0x98, 0x44, 0x01, 0x54, 0xff, 0x64,
                    0x01, // ADDC/SUBB R0; ORL/ANL/XRL #n
                    0x48, 0x58, 0x68, // ORL/ANL/XRL R0
                    0x14, 0xf4, 0x23, 0x03, 0xc4, // DEC/CPL/RL/RR/SWAP A
                    // Branches: JC, JNC, JZ, JNZ, CJNE (equal & not-equal), SJMP, LJMP
                    0x40, 0x00, 0x50, 0x00, 0x60, 0x00, 0x70, 0x00, 0xb4, 0x00, 0x00, 0xb4, 0x01,
                    0x00, 0x80, 0x00, 0x02, 0x00, 0xa0, // LJMP 0x00A0
                ],
            ),
            Ok(())
        );
        assert_eq!(cpu.load_program(0x00a0, &[0xa5]), Ok(())); // Halt sentinel
        assert_eq!(cpu.run(200).reason, HaltReason::Halted);
        assert_eq!(cpu.read_xdata(0x0100), 9);

        // SJMP $-2 halt
        let mut h = Mcs51::new();
        assert_eq!(h.load_program(0, &[0x80, 0xfe]), Ok(()));
        assert_eq!(h.run(5).reason, HaltReason::Halted);

        let mut bad = Mcs51::new();
        assert_eq!(bad.load_program(0, &[0x01]), Ok(()));
        assert_eq!(
            bad.run(5).reason,
            HaltReason::Trap(Trap::IllegalInstruction("illegal mcs51 opcode"))
        );

        let mut inf = Mcs51::new();
        assert_eq!(inf.load_program(0, &[0x02, 0x00, 0x00]), Ok(())); // LJMP 0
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
        let mut emu: Box<dyn Emulator> = Box::new(Mcs51::new());
        assert_eq!(emu.target(), TargetSpec::mcs51());
        assert_eq!(emu.register_names(), &["a", "b", "psw", "sp", "dptr", "pc"]);
        assert_eq!(emu.pc(), 0);
        assert_eq!(emu.read_reg("sp"), Ok(0x07));

        // 16-bit PC validation
        assert_eq!(emu.set_pc(0x1234), Ok(()));
        assert_eq!(emu.pc(), 0x1234);
        assert_eq!(
            emu.set_pc(0x1_0000),
            Err(EmuError::ValueOutOfRange {
                value: 0x1_0000,
                max: 0xffff,
            })
        );

        // Register read/write (case-insensitive & width-checked)
        assert_eq!(emu.write_reg("A", 0x11), Ok(()));
        assert_eq!(emu.read_reg("a"), Ok(0x11));
        assert_eq!(
            emu.write_reg("a", 0x100),
            Err(EmuError::ValueOutOfRange {
                value: 0x100,
                max: 0xff,
            })
        );
        assert_eq!(emu.write_reg("B", 0x22), Ok(()));
        assert_eq!(emu.read_reg("b"), Ok(0x22));
        assert_eq!(emu.write_reg("PSW", 0x80), Ok(()));
        assert_eq!(emu.read_reg("psw"), Ok(0x80));
        assert_eq!(emu.write_reg("SP", 0x30), Ok(()));
        assert_eq!(emu.read_reg("sp"), Ok(0x30));
        assert_eq!(emu.write_reg("DPTR", 0x4567), Ok(()));
        assert_eq!(emu.read_reg("dptr"), Ok(0x4567));
        assert_eq!(
            emu.write_reg("dptr", 0x1_0000),
            Err(EmuError::ValueOutOfRange {
                value: 0x1_0000,
                max: 0xffff,
            })
        );
        assert_eq!(emu.write_reg("PC", 0x0040), Ok(()));
        assert_eq!(emu.read_reg("pc"), Ok(0x0040));
        assert_eq!(emu.read_reg("unknown"), Err(EmuError::UnknownRegister));
        assert_eq!(emu.write_reg("unknown", 0), Err(EmuError::UnknownRegister));

        // Code & Data (XDATA) spaces
        assert_eq!(emu.load_program(0x0000, &[0x74, 0x2a, 0xa5]), Ok(()));
        let mut code_buf = [0u8; 3];
        assert_eq!(emu.read_space(MemorySpace::Code, 0, &mut code_buf), Ok(()));
        assert_eq!(code_buf, [0x74, 0x2a, 0xa5]);
        assert!(
            emu.read_space(MemorySpace::Code, 0x1_0000, &mut [0u8; 1])
                .is_err()
        );

        assert_eq!(emu.write_u8(0x0200, 0x77), Ok(()));
        assert_eq!(emu.read_u8(0x0200), Ok(0x77));
        assert!(emu.read_u8(0x1_0000).is_err());

        // Reset preserves code & XDATA while resetting CPU state
        emu.reset();
        assert_eq!(emu.pc(), 0);
        assert_eq!(emu.read_reg("a"), Ok(0));
        assert_eq!(emu.read_reg("b"), Ok(0));
        assert_eq!(emu.read_reg("psw"), Ok(0));
        assert_eq!(emu.read_reg("sp"), Ok(0x07));
        assert_eq!(emu.read_reg("dptr"), Ok(0));
        assert_eq!(emu.read_u8(0x0200), Ok(0x77));

        // Step & run
        assert_eq!(emu.step(), StepStatus::Continue);
        assert_eq!(emu.read_reg("a"), Ok(0x2a));
        assert_eq!(emu.pc(), 2);
        assert_eq!(
            emu.run(5),
            RunResult {
                reason: HaltReason::Halted,
                steps: 1,
            }
        );
    }

    #[test]
    fn mcs51_psw_flags_register_banks_sfrs_and_upper_iram_indirect() {
        let mut cpu = Mcs51::new();
        // 1. ADD #0x7F + #0x01 = 0x80 -> CY=0, AC=1(0x40), OV=1(0x04), P=1(0x01)
        // 2. SUBB #0x01 -> 0x7F -> CY=0, AC=1(0x40), OV=1(0x04), P=1(0x01)
        // 3. Select bank 1 (PSW = 0x08), MOV R0, #0xE0, MOV A, #0x55, MOV @R0, A (writes upper IRAM 0xE0, NOT ACC),
        //    MOV A, #0x00, MOV A, @R0 -> reads back 0x55 from upper IRAM 0xE0
        // 4. Direct SFRs SP(0x81), DPL(0x82), DPH(0x83)
        assert_eq!(
            cpu.load_program(
                0x0000,
                &[
                    0x74, 0x7f, // MOV A, #0x7F
                    0x24, 0x01, // ADD A, #0x01 -> 0x80
                    0x94, 0x01, // SUBB A, #0x01 -> 0x7F
                    0x75, 0xd0, 0x08, // MOV PSW, #0x08 (bank 1)
                    0x78, 0xe0, // MOV R0, #0xE0 (writes iram[0x08])
                    0x74, 0x55, // MOV A, #0x55
                    0xf6, // MOV @R0, A (writes iram[0xE0])
                    0xe4, // CLR A
                    0xe6, // MOV A, @R0 (reads iram[0xE0])
                    0x75, 0x81, 0x40, // MOV SP, #0x40
                    0x75, 0x82, 0x34, // MOV DPL, #0x34
                    0x75, 0x83, 0x12, // MOV DPH, #0x12
                    0xe5, 0x81, // MOV A, SP
                    0xe5, 0x82, // MOV A, DPL
                    0xe5, 0x83, // MOV A, DPH
                    0xa5, // HALT
                ],
            ),
            Ok(())
        );
        assert_eq!(cpu.step(), StepStatus::Continue); // MOV A, #0x7F
        assert_eq!(cpu.step(), StepStatus::Continue); // ADD A, #0x01 -> 0x80
        assert_eq!(cpu.a, 0x80);
        assert_eq!(cpu.psw & 0xc5, 0x45); // AC=1, OV=1, P=1, CY=0
        assert_eq!(cpu.step(), StepStatus::Continue); // SUBB A, #0x01 -> 0x7F
        assert_eq!(cpu.a, 0x7f);
        assert_eq!(cpu.psw & 0xc5, 0x45); // AC=1, OV=1, P=1, CY=0
        assert_eq!(cpu.run(50).reason, HaltReason::Halted);
        assert_eq!(cpu.iram[0x08], 0xe0);
        assert_eq!(cpu.iram[0x00], 0x00);
        assert_eq!(cpu.iram[0xe0], 0x55);
        assert_eq!(cpu.sp, 0x40);
        assert_eq!(cpu.dptr, 0x1234);
        assert_eq!(cpu.a, 0x12);
        cpu.write_xdata(0x0200, 0x99);
        assert_eq!(cpu.read_xdata(0x0200), 0x99);
    }
}
