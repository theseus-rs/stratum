#![doc = include_str!("../README.md")]
#![no_std]

#[cfg(test)]
extern crate std;

pub use stratum_emu::*;

/// Program ROM capacity in bytes (4 KiB across two 2 KiB memory banks).
pub const ROM_SIZE: usize = 4096;

/// Internal data RAM capacity in bytes.
pub const IRAM_SIZE: usize = 256;

/// External data RAM capacity in bytes (`MOVX` address space).
pub const XRAM_SIZE: usize = 256;

/// `PSW` bit 7: Carry flag (`CY`).
pub const PSW_CY: u8 = 0x80;

/// `PSW` bit 6: Auxiliary carry flag (`AC`).
pub const PSW_AC: u8 = 0x40;

/// `PSW` bit 5: User flag 0 (`F0`).
pub const PSW_F0: u8 = 0x20;

/// `PSW` bit 4: Active register bank select (`BS`: `0` = bank 0, `1` = bank 1).
pub const PSW_BS: u8 = 0x10;

/// `PSW` bit 3: Hardwired `1` bit.
pub const PSW_ONE: u8 = 0x08;

/// `PSW` bits `2:0`: 3-bit stack pointer mask (`SP`).
pub const PSW_SP_MASK: u8 = 0x07;

/// Architectural power-on / reset value of `PSW`.
pub const PSW_RESET: u8 = PSW_ONE;

/// Reset vector address (`0x000`).
pub const VECTOR_RESET: u16 = 0x000;

/// External interrupt (`/INT`) vector address (`0x003`).
pub const VECTOR_EXT_INT: u16 = 0x003;

/// Timer/counter overflow interrupt vector address (`0x007`).
pub const VECTOR_TIMER: u16 = 0x007;

const REGISTER_NAMES: &[&str] = &[
    "a", "pc", "psw", "sp", "t", "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "bus", "p1", "p2",
    "p4", "p5", "p6", "p7", "f1", "dbf",
];

/// Operating mode of the MCS-48 8-bit timer/event counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TimerMode {
    /// Timer/counter stopped (`STOP TCNT`).
    #[default]
    Stopped,
    /// Internal timer mode (`STRT T`), clocked by machine cycles divided by 32.
    Timer,
    /// External event counter mode (`STRT CNT`), clocked by `T1` falling edges.
    Counter,
}

/// Clean-room Intel MCS-48 (8048 / 8039) 8-bit Harvard microcontroller emulator.
#[derive(Debug, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "architectural flip-flops and pin states on MCS-48"
)]
pub struct Mcs48 {
    /// 8-bit accumulator (`A`).
    pub a: u8,
    /// 12-bit program counter (`PC`).
    pub pc: u16,
    /// Program status word (`PSW`; bit 3 is hardwired to `1`).
    pub psw: u8,
    /// 8-bit timer/counter register (`T`).
    pub t: u8,
    /// 8-bit `BUS` port output latch.
    pub bus: u8,
    /// 8-bit `BUS` external input mask (default `0xFF`).
    pub bus_in: u8,
    /// 8-bit `P1` port output latch (resets to `0xFF`).
    pub p1: u8,
    /// 8-bit `P1` external input mask (default `0xFF`).
    pub p1_in: u8,
    /// 8-bit `P2` port output latch (resets to `0xFF`).
    pub p2: u8,
    /// 8-bit `P2` external input mask (default `0xFF`).
    pub p2_in: u8,
    /// 4-bit expander port latches `[P4, P5, P6, P7]`.
    pub expander: [u8; 4],
    /// User flag `F1`.
    pub f1: bool,
    /// Program memory bank flip-flop (`DBF` / `MB`: `false` = bank 0, `true` = bank 1).
    pub dbf: bool,
    /// Current timer/counter operating mode.
    pub timer_mode: TimerMode,
    /// Timer overflow flag (`TF`), cleared by `JTF` or reset.
    pub tf: bool,
    /// 5-bit timer prescaler (`0..32`).
    pub prescaler: u8,
    /// External interrupt enable flip-flop (`EN I` / `DIS I`).
    pub irq_ext_enabled: bool,
    /// Timer/counter interrupt enable flip-flop (`EN TCNTI` / `DIS TCNTI`).
    pub irq_timer_enabled: bool,
    /// Latched timer overflow interrupt request pending acknowledgment.
    pub timer_irq_pending: bool,
    /// Whether `ENT0 CLK` clock output on `T0` is enabled.
    pub t0_clk_enabled: bool,
    /// `T0` input pin level.
    pub t0_pin: bool,
    /// `T1` input pin level.
    pub t1_pin: bool,
    /// `/INT` input pin level (`true` = high/inactive, `false` = low/active).
    pub int_pin: bool,
    /// Whether the CPU is currently executing inside an interrupt service routine.
    pub in_interrupt: bool,
    /// Total machine cycles executed since reset.
    pub cycles: u64,
    rom: [u8; ROM_SIZE],
    iram: [u8; IRAM_SIZE],
    xram: [u8; XRAM_SIZE],
}

impl Default for Mcs48 {
    fn default() -> Self {
        Self::new()
    }
}

impl Mcs48 {
    /// Creates a new [`Mcs48`] instance with zeroed memories and power-on reset state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            a: 0,
            pc: VECTOR_RESET,
            psw: PSW_RESET,
            t: 0,
            bus: 0,
            bus_in: 0xFF,
            p1: 0xFF,
            p1_in: 0xFF,
            p2: 0xFF,
            p2_in: 0xFF,
            expander: [0; 4],
            f1: false,
            dbf: false,
            timer_mode: TimerMode::Stopped,
            tf: false,
            prescaler: 0,
            irq_ext_enabled: false,
            irq_timer_enabled: false,
            timer_irq_pending: false,
            t0_clk_enabled: false,
            t0_pin: false,
            t1_pin: false,
            int_pin: true,
            in_interrupt: false,
            cycles: 0,
            rom: [0; ROM_SIZE],
            iram: [0; IRAM_SIZE],
            xram: [0; XRAM_SIZE],
        }
    }

    /// Reads one byte from external data RAM (`XRAM`) at `addr`.
    #[must_use]
    pub fn read_xram(&self, addr: u8) -> u8 {
        self.xram.get(usize::from(addr)).copied().unwrap_or(0)
    }

    /// Writes `value` into external data RAM (`XRAM`) at `addr`.
    pub fn write_xram(&mut self, addr: u8, value: u8) {
        #[expect(
            clippy::indexing_slicing,
            reason = "u8 index is always in bounds of 256-byte XRAM"
        )]
        {
            self.xram[usize::from(addr)] = value;
        }
    }

    /// Returns an immutable view of external data RAM (`XRAM`).
    #[must_use]
    pub const fn xram(&self) -> &[u8; XRAM_SIZE] {
        &self.xram
    }

    /// Returns a mutable view of external data RAM (`XRAM`).
    pub const fn xram_mut(&mut self) -> &mut [u8; XRAM_SIZE] {
        &mut self.xram
    }

    /// Returns an immutable view of program `ROM`.
    #[must_use]
    pub const fn rom(&self) -> &[u8; ROM_SIZE] {
        &self.rom
    }

    /// Returns an immutable view of internal data RAM (`IRAM`).
    #[must_use]
    pub const fn iram(&self) -> &[u8; IRAM_SIZE] {
        &self.iram
    }

    /// Updates the `T1` input pin level and clocks `T` on falling edges in [`TimerMode::Counter`].
    pub fn set_t1(&mut self, level: bool) {
        let falling = self.t1_pin && !level;
        self.t1_pin = level;
        if falling && self.timer_mode == TimerMode::Counter {
            self.increment_timer();
        }
    }

    /// Returns the base offset in `IRAM` for the currently active register bank (`0x00` or `0x18`).
    #[must_use]
    pub const fn bank_base(&self) -> usize {
        if (self.psw & PSW_BS) != 0 { 0x18 } else { 0x00 }
    }

    /// Reads general-purpose register `reg` (`0..=7`) from the active register bank.
    #[must_use]
    pub fn active_reg(&self, reg: u8) -> u8 {
        let addr = self.bank_base() + usize::from(reg & 7);
        self.iram.get(addr).copied().unwrap_or(0)
    }

    /// Writes `value` to general-purpose register `reg` (`0..=7`) in the active register bank.
    pub fn set_active_reg(&mut self, reg: u8, value: u8) {
        let addr = self.bank_base() + usize::from(reg & 7);
        #[expect(
            clippy::indexing_slicing,
            reason = "active register address is in 0x00..=0x1F (< 256)"
        )]
        {
            self.iram[addr] = value;
        }
    }

    fn rom_at(&self, addr: u16) -> u8 {
        self.rom
            .get(usize::from(addr & 0x0FFF))
            .copied()
            .unwrap_or(0)
    }

    const fn next_bank_pc(pc: u16) -> u16 {
        (pc & 0x0800) | (pc.wrapping_add(1) & 0x07FF)
    }

    fn fetch_u8(&mut self) -> u8 {
        let byte = self.rom_at(self.pc);
        self.pc = Self::next_bank_pc(self.pc);
        byte
    }

    fn push_return(&mut self, return_pc: u16) {
        let sp = self.psw & PSW_SP_MASK;
        let base = 0x08 + 2 * usize::from(sp);
        let lo = (return_pc & 0xFF) as u8;
        let hi_pc = ((return_pc >> 8) & 0x0F) as u8;
        let hi = (self.psw & 0xF0) | hi_pc;

        #[expect(
            clippy::indexing_slicing,
            reason = "stack slots occupy IRAM 0x08..=0x17 (< 256)"
        )]
        {
            self.iram[base] = lo;
            self.iram[base + 1] = hi;
        }
        let next_sp = (sp + 1) & PSW_SP_MASK;
        self.psw = (self.psw & !PSW_SP_MASK) | PSW_ONE | next_sp;
    }

    fn pop_return(&mut self, restore_psw: bool) {
        let sp = (self.psw & PSW_SP_MASK).wrapping_sub(1) & PSW_SP_MASK;
        let base = 0x08 + 2 * usize::from(sp);
        let lo = self.iram.get(base).copied().unwrap_or(0);
        let hi = self.iram.get(base + 1).copied().unwrap_or(0);
        self.pc = (u16::from(hi & 0x0F) << 8) | u16::from(lo);
        if restore_psw {
            self.psw = (hi & 0xF0) | PSW_ONE | sp;
        } else {
            self.psw = (self.psw & !PSW_SP_MASK) | PSW_ONE | sp;
        }
    }

    fn add_with_carry(&mut self, rhs: u8, carry_in: bool) {
        let c = u16::from(u8::from(carry_in));
        let sum = u16::from(self.a) + u16::from(rhs) + c;
        let low_sum = (self.a & 0x0F) + (rhs & 0x0F) + u8::from(carry_in);
        self.a = (sum & 0xFF) as u8;
        if sum > 0xFF {
            self.psw |= PSW_CY;
        } else {
            self.psw &= !PSW_CY;
        }
        if low_sum > 0x0F {
            self.psw |= PSW_AC;
        } else {
            self.psw &= !PSW_AC;
        }
    }

    fn da_a(&mut self) {
        let mut val = u16::from(self.a);
        if (val & 0x0F) > 9 || (self.psw & PSW_AC) != 0 {
            val += 6;
        }
        if val > 0x99 || (self.psw & PSW_CY) != 0 {
            val += 0x60;
            self.psw |= PSW_CY;
        }
        self.a = (val & 0xFF) as u8;
    }

    fn increment_timer(&mut self) {
        let (next_t, overflow) = self.t.overflowing_add(1);
        self.t = next_t;
        if overflow {
            self.tf = true;
            self.timer_irq_pending = true;
        }
    }

    fn advance_cycles(&mut self, machine_cycles: u8) {
        self.cycles = self.cycles.wrapping_add(u64::from(machine_cycles));
        if self.timer_mode == TimerMode::Timer {
            for _ in 0..machine_cycles {
                self.prescaler += 1;
                if self.prescaler >= 32 {
                    self.prescaler = 0;
                    self.increment_timer();
                }
            }
        }
    }

    fn jump_target_11(&self, opcode: u8, lo: u8) -> u16 {
        (u16::from(self.dbf) << 11) | (u16::from(opcode >> 5) << 8) | u16::from(lo)
    }

    fn branch_if(&mut self, cond: bool) {
        let addr8 = self.fetch_u8();
        if cond {
            self.pc = (self.pc & 0x0F00) | u16::from(addr8);
        }
    }

    fn iram_indirect(&self, opcode: u8) -> u8 {
        let addr = self.active_reg(opcode & 1);
        self.iram.get(usize::from(addr)).copied().unwrap_or(0)
    }

    fn set_iram_indirect(&mut self, opcode: u8, value: u8) {
        let addr = self.active_reg(opcode & 1);
        #[expect(
            clippy::indexing_slicing,
            reason = "u8 indirect address is always in bounds of 256-byte IRAM"
        )]
        {
            self.iram[usize::from(addr)] = value;
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "complete 256-slot MCS-48 opcode execution dispatch"
    )]
    fn execute_opcode(&mut self, opcode: u8) -> Result<u8, Trap> {
        let cycles = match opcode {
            // Undefined opcodes (26 slots) trap without advancing PC.
            0x01 | 0x06 | 0x0B | 0x22 | 0x33 | 0x38 | 0x3B | 0x63 | 0x66 | 0x73 | 0x82 | 0x87
            | 0x8B | 0x9B | 0xA2 | 0xA6 | 0xB7 | 0xC0 | 0xC1 | 0xC2 | 0xC3 | 0xD6 | 0xE0 | 0xE1
            | 0xE2 | 0xF3 => {
                return Err(Trap::IllegalInstruction("undefined mcs48 opcode"));
            }

            // Control / NOP / Return
            0x00 => {
                self.pc = Self::next_bank_pc(self.pc);
                1
            }
            0x83 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.pop_return(false);
                2
            }
            0x93 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.pop_return(true);
                self.in_interrupt = false;
                2
            }

            // Long jumps & calls (11-bit + DBF)
            0x04 | 0x24 | 0x44 | 0x64 | 0x84 | 0xA4 | 0xC4 | 0xE4 => {
                self.pc = Self::next_bank_pc(self.pc);
                let lo = self.fetch_u8();
                self.pc = self.jump_target_11(opcode, lo);
                2
            }
            0x14 | 0x34 | 0x54 | 0x74 | 0x94 | 0xB4 | 0xD4 | 0xF4 => {
                self.pc = Self::next_bank_pc(self.pc);
                let lo = self.fetch_u8();
                self.push_return(self.pc);
                self.pc = self.jump_target_11(opcode, lo);
                2
            }

            // Conditional & bit intra-page branches
            0x12 | 0x32 | 0x52 | 0x72 | 0x92 | 0xB2 | 0xD2 | 0xF2 => {
                self.pc = Self::next_bank_pc(self.pc);
                let bit = (opcode >> 5) & 7;
                self.branch_if((self.a & (1 << bit)) != 0);
                2
            }
            0x16 => {
                self.pc = Self::next_bank_pc(self.pc);
                let taken = self.tf;
                self.tf = false;
                self.timer_irq_pending = false;
                self.branch_if(taken);
                2
            }
            0x26 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.branch_if(!self.t0_pin);
                2
            }
            0x36 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.branch_if(self.t0_pin);
                2
            }
            0x46 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.branch_if(!self.t1_pin);
                2
            }
            0x56 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.branch_if(self.t1_pin);
                2
            }
            0x76 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.branch_if(self.f1);
                2
            }
            0x86 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.branch_if(!self.int_pin);
                2
            }
            0x96 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.branch_if(self.a != 0);
                2
            }
            0xB6 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.branch_if((self.psw & PSW_F0) != 0);
                2
            }
            0xC6 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.branch_if(self.a == 0);
                2
            }
            0xE6 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.branch_if((self.psw & PSW_CY) == 0);
                2
            }
            0xF6 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.branch_if((self.psw & PSW_CY) != 0);
                2
            }
            0xE8..=0xEF => {
                self.pc = Self::next_bank_pc(self.pc);
                let reg = opcode & 7;
                let next = self.active_reg(reg).wrapping_sub(1);
                self.set_active_reg(reg, next);
                self.branch_if(next != 0);
                2
            }

            // Table lookup & indirect jump
            0xA3 => {
                self.pc = Self::next_bank_pc(self.pc);
                let addr = (self.pc & 0x0F00) | u16::from(self.a);
                self.a = self.rom_at(addr);
                2
            }
            0xB3 => {
                self.pc = Self::next_bank_pc(self.pc);
                let addr = (self.pc & 0x0F00) | u16::from(self.a);
                let lo = self.rom_at(addr);
                self.pc = (self.pc & 0x0F00) | u16::from(lo);
                2
            }
            0xE3 => {
                self.pc = Self::next_bank_pc(self.pc);
                let addr = 0x0300 | u16::from(self.a);
                self.a = self.rom_at(addr);
                2
            }

            // Accumulator arithmetic & unary
            0x03 => {
                self.pc = Self::next_bank_pc(self.pc);
                let imm = self.fetch_u8();
                self.add_with_carry(imm, false);
                2
            }
            0x13 => {
                self.pc = Self::next_bank_pc(self.pc);
                let imm = self.fetch_u8();
                self.add_with_carry(imm, (self.psw & PSW_CY) != 0);
                2
            }
            0x60..=0x61 => {
                self.pc = Self::next_bank_pc(self.pc);
                let rhs = self.iram_indirect(opcode);
                self.add_with_carry(rhs, false);
                1
            }
            0x68..=0x6F => {
                self.pc = Self::next_bank_pc(self.pc);
                let rhs = self.active_reg(opcode & 7);
                self.add_with_carry(rhs, false);
                1
            }
            0x70..=0x71 => {
                self.pc = Self::next_bank_pc(self.pc);
                let rhs = self.iram_indirect(opcode);
                self.add_with_carry(rhs, (self.psw & PSW_CY) != 0);
                1
            }
            0x78..=0x7F => {
                self.pc = Self::next_bank_pc(self.pc);
                let rhs = self.active_reg(opcode & 7);
                self.add_with_carry(rhs, (self.psw & PSW_CY) != 0);
                1
            }
            0x57 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.da_a();
                1
            }
            0x07 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.a = self.a.wrapping_sub(1);
                1
            }
            0x17 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.a = self.a.wrapping_add(1);
                1
            }
            0x27 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.a = 0;
                1
            }
            0x37 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.a ^= 0xFF;
                1
            }
            0x47 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.a = self.a.rotate_left(4);
                1
            }
            0x67 => {
                self.pc = Self::next_bank_pc(self.pc);
                let old_cy = if (self.psw & PSW_CY) != 0 { 0x80 } else { 0 };
                if (self.a & 0x01) != 0 {
                    self.psw |= PSW_CY;
                } else {
                    self.psw &= !PSW_CY;
                }
                self.a = (self.a >> 1) | old_cy;
                1
            }
            0x77 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.a = self.a.rotate_right(1);
                1
            }
            0xE7 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.a = self.a.rotate_left(1);
                1
            }
            0xF7 => {
                self.pc = Self::next_bank_pc(self.pc);
                let old_cy = u8::from((self.psw & PSW_CY) != 0);
                if (self.a & 0x80) != 0 {
                    self.psw |= PSW_CY;
                } else {
                    self.psw &= !PSW_CY;
                }
                self.a = (self.a << 1) | old_cy;
                1
            }

            // Logical accumulator operations
            0x40..=0x41 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.a |= self.iram_indirect(opcode);
                1
            }
            0x43 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.a |= self.fetch_u8();
                2
            }
            0x48..=0x4F => {
                self.pc = Self::next_bank_pc(self.pc);
                self.a |= self.active_reg(opcode & 7);
                1
            }
            0x50..=0x51 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.a &= self.iram_indirect(opcode);
                1
            }
            0x53 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.a &= self.fetch_u8();
                1
            }
            0x58..=0x5F => {
                self.pc = Self::next_bank_pc(self.pc);
                self.a &= self.active_reg(opcode & 7);
                1
            }
            0xD0..=0xD1 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.a ^= self.iram_indirect(opcode);
                1
            }
            0xD3 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.a ^= self.fetch_u8();
                2
            }
            0xD8..=0xDF => {
                self.pc = Self::next_bank_pc(self.pc);
                self.a ^= self.active_reg(opcode & 7);
                1
            }

            // Register & indirect RAM increment/decrement
            0x10..=0x11 => {
                self.pc = Self::next_bank_pc(self.pc);
                let next = self.iram_indirect(opcode).wrapping_add(1);
                self.set_iram_indirect(opcode, next);
                1
            }
            0x18..=0x1F => {
                self.pc = Self::next_bank_pc(self.pc);
                let reg = opcode & 7;
                let next = self.active_reg(reg).wrapping_add(1);
                self.set_active_reg(reg, next);
                1
            }
            0xC8..=0xCF => {
                self.pc = Self::next_bank_pc(self.pc);
                let reg = opcode & 7;
                let next = self.active_reg(reg).wrapping_sub(1);
                self.set_active_reg(reg, next);
                1
            }

            // Data movement & exchanges
            0x20..=0x21 => {
                self.pc = Self::next_bank_pc(self.pc);
                let val = self.iram_indirect(opcode);
                self.set_iram_indirect(opcode, self.a);
                self.a = val;
                1
            }
            0x28..=0x2F => {
                self.pc = Self::next_bank_pc(self.pc);
                let reg = opcode & 7;
                let val = self.active_reg(reg);
                self.set_active_reg(reg, self.a);
                self.a = val;
                1
            }
            0x30..=0x31 => {
                self.pc = Self::next_bank_pc(self.pc);
                let val = self.iram_indirect(opcode);
                self.set_iram_indirect(opcode, (val & 0xF0) | (self.a & 0x0F));
                self.a = (self.a & 0xF0) | (val & 0x0F);
                1
            }
            0x23 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.a = self.fetch_u8();
                2
            }
            0x42 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.a = self.t;
                1
            }
            0x62 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.t = self.a;
                1
            }
            0xA0..=0xA1 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.set_iram_indirect(opcode, self.a);
                2
            }
            0xA8..=0xAF => {
                self.pc = Self::next_bank_pc(self.pc);
                self.set_active_reg(opcode & 7, self.a);
                1
            }
            0xB0..=0xB1 => {
                self.pc = Self::next_bank_pc(self.pc);
                let imm = self.fetch_u8();
                self.set_iram_indirect(opcode, imm);
                2
            }
            0xB8..=0xBF => {
                self.pc = Self::next_bank_pc(self.pc);
                let imm = self.fetch_u8();
                self.set_active_reg(opcode & 7, imm);
                2
            }
            0xC7 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.a = self.psw | PSW_ONE;
                1
            }
            0xD7 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.psw = self.a | PSW_ONE;
                1
            }
            0xF0..=0xF1 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.a = self.iram_indirect(opcode);
                1
            }
            0xF8..=0xFF => {
                self.pc = Self::next_bank_pc(self.pc);
                self.a = self.active_reg(opcode & 7);
                1
            }

            // External RAM (MOVX)
            0x80..=0x81 => {
                self.pc = Self::next_bank_pc(self.pc);
                let addr = self.active_reg(opcode & 1);
                self.a = self.read_xram(addr);
                2
            }
            0x90..=0x91 => {
                self.pc = Self::next_bank_pc(self.pc);
                let addr = self.active_reg(opcode & 1);
                self.write_xram(addr, self.a);
                2
            }

            // Flags & bank selects
            0x85 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.psw &= !PSW_F0;
                1
            }
            0x95 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.psw ^= PSW_F0;
                1
            }
            0x97 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.psw &= !PSW_CY;
                1
            }
            0xA5 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.f1 = false;
                1
            }
            0xA7 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.psw ^= PSW_CY;
                1
            }
            0xB5 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.f1 = !self.f1;
                1
            }
            0xC5 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.psw &= !PSW_BS;
                1
            }
            0xD5 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.psw |= PSW_BS;
                1
            }
            0xE5 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.dbf = false;
                1
            }
            0xF5 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.dbf = true;
                1
            }

            // Interrupt & timer control
            0x05 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.irq_ext_enabled = true;
                1
            }
            0x15 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.irq_ext_enabled = false;
                1
            }
            0x25 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.irq_timer_enabled = true;
                1
            }
            0x35 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.irq_timer_enabled = false;
                self.timer_irq_pending = false;
                1
            }
            0x45 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.timer_mode = TimerMode::Counter;
                1
            }
            0x55 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.timer_mode = TimerMode::Timer;
                1
            }
            0x65 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.timer_mode = TimerMode::Stopped;
                1
            }
            0x75 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.t0_clk_enabled = true;
                2
            }

            // I/O & expander ports
            0x02 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.bus = self.a;
                2
            }
            0x08 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.a = self.bus & self.bus_in;
                2
            }
            0x09 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.a = self.p1 & self.p1_in;
                2
            }
            0x0A => {
                self.pc = Self::next_bank_pc(self.pc);
                self.a = self.p2 & self.p2_in;
                2
            }
            0x0C..=0x0F => {
                self.pc = Self::next_bank_pc(self.pc);
                let idx = usize::from(opcode & 3);
                #[expect(
                    clippy::indexing_slicing,
                    reason = "expander port index masked to 0..4"
                )]
                {
                    self.a = self.expander[idx] & 0x0F;
                }
                2
            }
            0x39 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.p1 = self.a;
                2
            }
            0x3A => {
                self.pc = Self::next_bank_pc(self.pc);
                self.p2 = self.a;
                2
            }
            0x3C..=0x3F => {
                self.pc = Self::next_bank_pc(self.pc);
                let idx = usize::from(opcode & 3);
                #[expect(
                    clippy::indexing_slicing,
                    reason = "expander port index masked to 0..4"
                )]
                {
                    self.expander[idx] = self.a & 0x0F;
                }
                2
            }
            0x88 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.bus |= self.fetch_u8();
                2
            }
            0x89 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.p1 |= self.fetch_u8();
                2
            }
            0x8A => {
                self.pc = Self::next_bank_pc(self.pc);
                self.p2 |= self.fetch_u8();
                2
            }
            0x8C..=0x8F => {
                self.pc = Self::next_bank_pc(self.pc);
                let idx = usize::from(opcode & 3);
                #[expect(
                    clippy::indexing_slicing,
                    reason = "expander port index masked to 0..4"
                )]
                {
                    self.expander[idx] = (self.expander[idx] | self.a) & 0x0F;
                }
                2
            }
            0x98 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.bus &= self.fetch_u8();
                2
            }
            0x99 => {
                self.pc = Self::next_bank_pc(self.pc);
                self.p1 &= self.fetch_u8();
                2
            }
            0x9A => {
                self.pc = Self::next_bank_pc(self.pc);
                self.p2 &= self.fetch_u8();
                2
            }
            0x9C..=0x9F => {
                self.pc = Self::next_bank_pc(self.pc);
                let idx = usize::from(opcode & 3);
                #[expect(
                    clippy::indexing_slicing,
                    reason = "expander port index masked to 0..4"
                )]
                {
                    self.expander[idx] = (self.expander[idx] & self.a) & 0x0F;
                }
                2
            }
        };
        Ok(cycles)
    }
}

impl Emulator for Mcs48 {
    fn target(&self) -> TargetSpec {
        TargetSpec::mcs48()
    }

    fn pc(&self) -> u64 {
        u64::from(self.pc)
    }

    fn set_pc(&mut self, addr: u64) -> Result<(), EmuError> {
        let checked = checked_bits(addr, 12)?;
        #[expect(clippy::cast_possible_truncation, reason = "checked <= 0xFFF")]
        {
            self.pc = checked as u16;
        }
        Ok(())
    }

    fn register_names(&self) -> &'static [&'static str] {
        REGISTER_NAMES
    }

    fn read_reg(&self, name: &str) -> Result<u64, EmuError> {
        if name.eq_ignore_ascii_case("a") {
            Ok(u64::from(self.a))
        } else if name.eq_ignore_ascii_case("pc") {
            Ok(u64::from(self.pc))
        } else if name.eq_ignore_ascii_case("psw") {
            Ok(u64::from(self.psw | PSW_ONE))
        } else if name.eq_ignore_ascii_case("sp") {
            Ok(u64::from(self.psw & PSW_SP_MASK))
        } else if name.eq_ignore_ascii_case("t") {
            Ok(u64::from(self.t))
        } else if name.eq_ignore_ascii_case("bus") {
            Ok(u64::from(self.bus))
        } else if name.eq_ignore_ascii_case("p1") {
            Ok(u64::from(self.p1))
        } else if name.eq_ignore_ascii_case("p2") {
            Ok(u64::from(self.p2))
        } else if name.eq_ignore_ascii_case("f1") {
            Ok(u64::from(u8::from(self.f1)))
        } else if name.eq_ignore_ascii_case("dbf") {
            Ok(u64::from(u8::from(self.dbf)))
        } else if let Some(idx) = parse_gpr_name(name) {
            Ok(u64::from(self.active_reg(idx)))
        } else if let Some(idx) = parse_expander_name(name) {
            let val = self.expander.get(usize::from(idx)).copied().unwrap_or(0);
            Ok(u64::from(val & 0x0F))
        } else {
            Err(EmuError::UnknownRegister)
        }
    }

    fn write_reg(&mut self, name: &str, value: u64) -> Result<(), EmuError> {
        if name.eq_ignore_ascii_case("a") {
            self.a = checked_u8(value)?;
            Ok(())
        } else if name.eq_ignore_ascii_case("pc") {
            self.set_pc(value)
        } else if name.eq_ignore_ascii_case("psw") {
            self.psw = checked_u8(value)? | PSW_ONE;
            Ok(())
        } else if name.eq_ignore_ascii_case("sp") {
            let sp = checked_bits(value, 3)?;
            #[expect(clippy::cast_possible_truncation, reason = "checked <= 7")]
            {
                self.psw = (self.psw & !PSW_SP_MASK) | PSW_ONE | (sp as u8);
            }
            Ok(())
        } else if name.eq_ignore_ascii_case("t") {
            self.t = checked_u8(value)?;
            Ok(())
        } else if name.eq_ignore_ascii_case("bus") {
            self.bus = checked_u8(value)?;
            Ok(())
        } else if name.eq_ignore_ascii_case("p1") {
            self.p1 = checked_u8(value)?;
            Ok(())
        } else if name.eq_ignore_ascii_case("p2") {
            self.p2 = checked_u8(value)?;
            Ok(())
        } else if name.eq_ignore_ascii_case("f1") {
            self.f1 = checked_bits(value, 1)? != 0;
            Ok(())
        } else if name.eq_ignore_ascii_case("dbf") {
            self.dbf = checked_bits(value, 1)? != 0;
            Ok(())
        } else if let Some(idx) = parse_gpr_name(name) {
            let byte = checked_u8(value)?;
            self.set_active_reg(idx, byte);
            Ok(())
        } else if let Some(idx) = parse_expander_name(name) {
            let nibble = checked_bits(value, 4)?;
            #[expect(
                clippy::indexing_slicing,
                reason = "parse_expander_name guarantees index in 0..4"
            )]
            #[expect(clippy::cast_possible_truncation, reason = "checked <= 0xF")]
            {
                self.expander[usize::from(idx)] = nibble as u8;
            }
            Ok(())
        } else {
            Err(EmuError::UnknownRegister)
        }
    }

    fn read_space(&self, space: MemorySpace, addr: u64, buf: &mut [u8]) -> Result<(), EmuError> {
        match space {
            MemorySpace::Code => read_slice_checked(&self.rom, space, addr, buf),
            MemorySpace::Data => read_slice_checked(&self.iram, space, addr, buf),
        }
    }

    fn write_space(&mut self, space: MemorySpace, addr: u64, data: &[u8]) -> Result<(), EmuError> {
        match space {
            MemorySpace::Code => write_slice_checked(&mut self.rom, space, addr, data),
            MemorySpace::Data => write_slice_checked(&mut self.iram, space, addr, data),
        }
    }

    fn step(&mut self) -> StepStatus {
        if !self.in_interrupt {
            if self.irq_ext_enabled && !self.int_pin {
                self.push_return(self.pc);
                self.pc = VECTOR_EXT_INT;
                self.in_interrupt = true;
                self.advance_cycles(2);
                return StepStatus::Continue;
            }
            if self.irq_timer_enabled && self.timer_irq_pending {
                self.timer_irq_pending = false;
                self.push_return(self.pc);
                self.pc = VECTOR_TIMER;
                self.in_interrupt = true;
                self.advance_cycles(2);
                return StepStatus::Continue;
            }
        }

        let opcode = self.rom_at(self.pc);
        match self.execute_opcode(opcode) {
            Ok(cycles) => {
                self.advance_cycles(cycles);
                StepStatus::Continue
            }
            Err(trap) => StepStatus::Trap(trap),
        }
    }

    fn reset(&mut self) {
        self.a = 0;
        self.pc = VECTOR_RESET;
        self.psw = PSW_RESET;
        self.t = 0;
        self.bus = 0;
        self.bus_in = 0xFF;
        self.p1 = 0xFF;
        self.p1_in = 0xFF;
        self.p2 = 0xFF;
        self.p2_in = 0xFF;
        self.expander = [0; 4];
        self.f1 = false;
        self.dbf = false;
        self.timer_mode = TimerMode::Stopped;
        self.tf = false;
        self.prescaler = 0;
        self.irq_ext_enabled = false;
        self.irq_timer_enabled = false;
        self.timer_irq_pending = false;
        self.t0_clk_enabled = false;
        self.t0_pin = false;
        self.t1_pin = false;
        self.int_pin = true;
        self.in_interrupt = false;
        self.cycles = 0;
    }
}

fn parse_gpr_name(name: &str) -> Option<u8> {
    let [b0, b1] = *name.as_bytes() else {
        return None;
    };
    if b0.eq_ignore_ascii_case(&b'r') && (b'0'..=b'7').contains(&b1) {
        Some(b1 - b'0')
    } else {
        None
    }
}

fn parse_expander_name(name: &str) -> Option<u8> {
    let [b0, b1] = *name.as_bytes() else {
        return None;
    };
    if b0.eq_ignore_ascii_case(&b'p') && (b'4'..=b'7').contains(&b1) {
        Some(b1 - b'4')
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn undefined_opcodes_trap_without_advancing_pc() {
        let undefined: [u8; 26] = [
            0x01, 0x06, 0x0B, 0x22, 0x33, 0x38, 0x3B, 0x63, 0x66, 0x73, 0x82, 0x87, 0x8B, 0x9B,
            0xA2, 0xA6, 0xB7, 0xC0, 0xC1, 0xC2, 0xC3, 0xD6, 0xE0, 0xE1, 0xE2, 0xF3,
        ];
        let mut cpu = Mcs48::new();
        for op in undefined {
            cpu.reset();
            assert!(cpu.load_program(0x010, &[op]).is_ok());
            assert!(cpu.set_pc(0x010).is_ok());
            assert_eq!(
                cpu.step(),
                StepStatus::Trap(Trap::IllegalInstruction("undefined mcs48 opcode"))
            );
            assert_eq!(cpu.pc(), 0x010);
        }
    }

    #[test]
    fn stack_call_ret_and_retr_preserve_and_restore_psw() {
        let mut cpu = Mcs48::new();
        // 0x000: SEL RB1 (0xD5), CLR C (0x97), CPL C (0xA7), CALL 0x020 (0x14, 0x20), INSN8 0x01
        // 0x020: CLR C (0x97), SEL RB0 (0xC5), RETR (0x93)
        // 0x030: CALL 0x040, ...
        assert!(
            cpu.load_program(0x000, &[0xD5, 0x97, 0xA7, 0x14, 0x20, 0x01])
                .is_ok()
        );
        assert!(cpu.load_program(0x020, &[0x97, 0xC5, 0x93]).is_ok());

        let res = cpu.run(20);
        assert_eq!(
            res.reason,
            HaltReason::Trap(Trap::IllegalInstruction("undefined mcs48 opcode"))
        );
        // RETR restored CY=1 and BS=1 (bank 1).
        assert_eq!(
            cpu.psw & (PSW_CY | PSW_BS | PSW_ONE),
            PSW_CY | PSW_BS | PSW_ONE
        );
        assert_eq!(cpu.bank_base(), 0x18);
        // Stack slot 0 stored return PC 0x005 + upper PSW nibble.
        assert_eq!(cpu.iram()[0x08], 0x05);
        assert_eq!(cpu.iram()[0x09] & 0x0F, 0x00);

        // Now verify RET does NOT restore PSW[7:4].
        cpu.reset();
        assert!(
            cpu.load_program(0x000, &[0xD5, 0x97, 0xA7, 0x14, 0x20, 0x01])
                .is_ok()
        );
        assert!(cpu.load_program(0x020, &[0x97, 0xC5, 0x83]).is_ok());
        let _ = cpu.run(20);
        assert_eq!(cpu.psw & (PSW_CY | PSW_BS), 0);
        assert_eq!(cpu.bank_base(), 0x00);
    }

    #[test]
    fn memory_bank_dbf_and_11bit_pc_wrap() {
        let mut cpu = Mcs48::new();
        // 0x7FF: NOP wraps to 0x000 (11-bit bank wrap)
        assert!(cpu.load_program(0x7FF, &[0x00]).is_ok());
        assert!(cpu.set_pc(0x7FF).is_ok());
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.pc(), 0x000);

        // 0xFFF: NOP wraps to 0x800
        assert!(cpu.load_program(0xFFF, &[0x00]).is_ok());
        assert!(cpu.set_pc(0xFFF).is_ok());
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.pc(), 0x800);

        // SEL MB1 (0xF5) then JMP 0x123 (0x24, 0x23) -> PC = 0x923
        cpu.reset();
        assert!(cpu.load_program(0x000, &[0xF5, 0x24, 0x23]).is_ok());
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert!(cpu.dbf);
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.pc(), 0x923);
    }

    #[test]
    fn timer_prescaler_counter_and_interrupt() {
        let mut cpu = Mcs48::new();
        // 0x000: MOV A, #0xFF; MOV T, A; EN TCNTI; STRT T; JMP 0x020
        // 0x007 (timer ISR): JTF 0x09; RETR
        // 0x020: 40 NOPs
        assert!(
            cpu.load_program(0x000, &[0x23, 0xFF, 0x62, 0x25, 0x55, 0x04, 0x20])
                .is_ok()
        );
        assert!(cpu.load_program(0x007, &[0x16, 0x09, 0x93]).is_ok());
        assert!(cpu.load_program(0x020, &[0x00; 40]).is_ok());
        let _ = cpu.run(45);
        // After 32 cycles in timer mode, T wrapped 0xFF -> 0x00, TF fired, ISR ran JTF (clearing TF) & RETR.
        assert_eq!(cpu.t, 0x00);
        assert!(!cpu.tf);
        assert!(!cpu.in_interrupt);

        // Counter mode falling edges on T1
        cpu.reset();
        cpu.set_t1(true);
        assert!(cpu.load_program(0x000, &[0x45]).is_ok()); // STRT CNT
        assert_eq!(cpu.step(), StepStatus::Continue);
        cpu.set_t1(false); // falling edge -> T = 1
        cpu.set_t1(false); // no edge
        cpu.set_t1(true); // rising edge -> no increment
        cpu.set_t1(false); // falling edge -> T = 2
        assert_eq!(cpu.t, 2);
    }

    #[test]
    fn alu_bcd_and_rotates_match_spec() {
        let mut cpu = Mcs48::new();
        // Test DA A on 0x9A -> 0x00, CY=1 and 0xFA -> 0x60, CY=1
        assert!(
            cpu.load_program(0x000, &[0x23, 0x9A, 0x57, 0x97, 0x23, 0xFA, 0x57])
                .is_ok()
        );
        assert_eq!(cpu.run(2).reason, HaltReason::StepLimit);
        assert_eq!(cpu.a, 0x00);
        assert_eq!(cpu.psw & PSW_CY, PSW_CY);
        assert_eq!(cpu.run(3).reason, HaltReason::StepLimit);
        assert_eq!(cpu.a, 0x60);
        assert_eq!(cpu.psw & PSW_CY, PSW_CY);

        // Test RLC / RRC / RL / RR / SWAP / XCHD
        cpu.reset();
        assert!(cpu.write_mem(0x20, &[0xAB]).is_ok());
        // MOV R0, #0x20; MOV A, #0x85; CLR C; RLC A; XCHD A, @R0; SWAP A
        assert!(
            cpu.load_program(0x000, &[0xB8, 0x20, 0x23, 0x85, 0x97, 0xF7, 0x30, 0x47])
                .is_ok()
        );
        let _ = cpu.run(6);
        // 0x85 << 1 = 0x0A, CY=1; XCHD with 0xAB -> A=0x0B, IRAM[0x20]=0xAA; SWAP A -> 0xB0
        assert_eq!(cpu.a, 0xB0);
        assert_eq!(cpu.psw & PSW_CY, PSW_CY);
        assert_eq!(cpu.read_u8(0x20), Ok(0xAA));
    }

    #[test]
    fn movp_and_jmpp_use_pc_plus_1_page() {
        let mut cpu = Mcs48::new();
        // Place MOVP A, @A (0xA3) at 0x0FF (end of page 0); PC+1 is 0x100 (page 1)!
        assert!(cpu.load_program(0x0FD, &[0x23, 0x42, 0xA3]).is_ok());
        assert!(cpu.load_program(0x142, &[0x99]).is_ok());
        // At 0x100: JMPP @A (0xB3) reads 0x199 -> jumps to 0x177
        assert!(cpu.load_program(0x100, &[0xB3]).is_ok());
        assert!(cpu.load_program(0x199, &[0x77]).is_ok());
        assert!(cpu.set_pc(0x0FD).is_ok());
        let _ = cpu.run(3);
        assert_eq!(cpu.a, 0x99);
        assert_eq!(cpu.pc(), 0x177);
    }

    #[test]
    fn default_memory_views_and_spaces() {
        let mut cpu = Mcs48::default();
        assert_eq!(cpu.target(), TargetSpec::mcs48());
        assert_eq!(cpu.register_names(), REGISTER_NAMES);
        assert_eq!(cpu.pc(), 0);
        assert_eq!(cpu.psw, PSW_RESET);

        cpu.xram_mut()[0x12] = 0x5A;
        assert_eq!(cpu.xram()[0x12], 0x5A);
        assert_eq!(cpu.read_xram(0x12), 0x5A);
        cpu.write_xram(0x34, 0xA5);
        assert_eq!(cpu.read_xram(0x34), 0xA5);

        assert!(
            cpu.write_space(MemorySpace::Code, 0x0010, &[0x11, 0x22])
                .is_ok()
        );
        assert_eq!(cpu.rom()[0x0010], 0x11);
        assert_eq!(cpu.rom()[0x0011], 0x22);
        let mut code_buf = [0u8; 2];
        assert!(
            cpu.read_space(MemorySpace::Code, 0x0010, &mut code_buf)
                .is_ok()
        );
        assert_eq!(code_buf, [0x11, 0x22]);

        assert!(
            cpu.write_space(MemorySpace::Data, 0x0040, &[0x33, 0x44])
                .is_ok()
        );
        assert_eq!(cpu.iram()[0x40], 0x33);
        let mut data_buf = [0u8; 2];
        assert!(
            cpu.read_space(MemorySpace::Data, 0x0040, &mut data_buf)
                .is_ok()
        );
        assert_eq!(data_buf, [0x33, 0x44]);

        assert!(cpu.set_pc(0x1000).is_err());
    }

    #[test]
    fn register_read_write_and_name_parsing() {
        let mut cpu = Mcs48::new();

        assert!(cpu.write_reg("a", 0x42).is_ok());
        assert_eq!(cpu.read_reg("A"), Ok(0x42));
        assert!(cpu.write_reg("a", 0x100).is_err());

        assert!(cpu.write_reg("pc", 0xABC).is_ok());
        assert_eq!(cpu.read_reg("PC"), Ok(0xABC));
        assert!(cpu.write_reg("pc", 0x1000).is_err());

        assert!(cpu.write_reg("psw", 0xA0).is_ok());
        assert_eq!(cpu.read_reg("PSW"), Ok(0xA8));
        assert!(cpu.write_reg("psw", 0x100).is_err());

        assert!(cpu.write_reg("sp", 5).is_ok());
        assert_eq!(cpu.read_reg("SP"), Ok(5));
        assert_eq!(cpu.read_reg("psw"), Ok(0xAD));
        assert!(cpu.write_reg("sp", 8).is_err());

        assert!(cpu.write_reg("t", 0x77).is_ok());
        assert_eq!(cpu.read_reg("T"), Ok(0x77));
        assert!(cpu.write_reg("t", 0x100).is_err());

        assert!(cpu.write_reg("bus", 0x12).is_ok());
        assert_eq!(cpu.read_reg("BUS"), Ok(0x12));
        assert!(cpu.write_reg("bus", 0x100).is_err());

        assert!(cpu.write_reg("p1", 0x34).is_ok());
        assert_eq!(cpu.read_reg("P1"), Ok(0x34));
        assert!(cpu.write_reg("p1", 0x100).is_err());

        assert!(cpu.write_reg("p2", 0x56).is_ok());
        assert_eq!(cpu.read_reg("P2"), Ok(0x56));
        assert!(cpu.write_reg("p2", 0x100).is_err());

        assert!(cpu.write_reg("f1", 1).is_ok());
        assert_eq!(cpu.read_reg("F1"), Ok(1));
        assert!(cpu.write_reg("f1", 0).is_ok());
        assert_eq!(cpu.read_reg("f1"), Ok(0));
        assert!(cpu.write_reg("f1", 2).is_err());

        assert!(cpu.write_reg("dbf", 1).is_ok());
        assert_eq!(cpu.read_reg("DBF"), Ok(1));
        assert!(cpu.write_reg("dbf", 0).is_ok());
        assert_eq!(cpu.read_reg("dbf"), Ok(0));
        assert!(cpu.write_reg("dbf", 2).is_err());

        assert!(cpu.write_reg("r0", 0x11).is_ok());
        assert!(cpu.write_reg("R7", 0x77).is_ok());
        assert_eq!(cpu.read_reg("r0"), Ok(0x11));
        assert_eq!(cpu.read_reg("r7"), Ok(0x77));
        assert!(cpu.write_reg("r0", 0x100).is_err());

        assert!(cpu.write_reg("p4", 0x0A).is_ok());
        assert!(cpu.write_reg("P7", 0x0F).is_ok());
        assert_eq!(cpu.read_reg("p4"), Ok(0x0A));
        assert_eq!(cpu.read_reg("p7"), Ok(0x0F));
        assert!(cpu.write_reg("p4", 0x10).is_err());

        for bad in ["", "x", "foo", "r8", "rx", "p3", "p8", "zz"] {
            assert_eq!(cpu.read_reg(bad), Err(EmuError::UnknownRegister));
            assert_eq!(cpu.write_reg(bad, 0), Err(EmuError::UnknownRegister));
        }
    }

    #[test]
    fn conditional_and_bit_branches() {
        let mut cpu = Mcs48::new();

        // JB0 taken (A=0x01), JB1 not taken (A=0x01)
        cpu.a = 0x01;
        assert!(cpu.load_program(0x000, &[0x12, 0x20]).is_ok());
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.pc(), 0x020);
        assert!(cpu.load_program(0x020, &[0x32, 0x40]).is_ok());
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.pc(), 0x022);

        // JTF not taken when TF=false
        cpu.tf = false;
        assert!(cpu.load_program(0x022, &[0x16, 0x50]).is_ok());
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.pc(), 0x024);

        // JNT0 (0x26) & JT0 (0x36)
        cpu.t0_pin = false;
        assert!(cpu.load_program(0x024, &[0x26, 0x30]).is_ok());
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.pc(), 0x030);
        assert!(cpu.load_program(0x030, &[0x36, 0x40]).is_ok());
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.pc(), 0x032);
        cpu.t0_pin = true;
        assert!(cpu.load_program(0x032, &[0x36, 0x40]).is_ok());
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.pc(), 0x040);

        // JNT1 (0x46) & JT1 (0x56)
        cpu.t1_pin = false;
        assert!(cpu.load_program(0x040, &[0x46, 0x50]).is_ok());
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.pc(), 0x050);
        cpu.t1_pin = true;
        assert!(cpu.load_program(0x050, &[0x56, 0x60]).is_ok());
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.pc(), 0x060);

        // JF1 (0x76) & JNI (0x86)
        cpu.f1 = true;
        assert!(cpu.load_program(0x060, &[0x76, 0x70]).is_ok());
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.pc(), 0x070);
        cpu.int_pin = false;
        assert!(cpu.load_program(0x070, &[0x86, 0x80]).is_ok());
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.pc(), 0x080);

        // JNZ (0x96), JF0 (0xB6), JZ (0xC6), JNC (0xE6), JC (0xF6)
        cpu.a = 0x01;
        assert!(cpu.load_program(0x080, &[0x96, 0x90]).is_ok());
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.pc(), 0x090);
        cpu.psw |= PSW_F0;
        assert!(cpu.load_program(0x090, &[0xB6, 0xA0]).is_ok());
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.pc(), 0x0A0);
        cpu.a = 0x00;
        assert!(cpu.load_program(0x0A0, &[0xC6, 0xB0]).is_ok());
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.pc(), 0x0B0);
        cpu.psw &= !PSW_CY;
        assert!(cpu.load_program(0x0B0, &[0xE6, 0xC0]).is_ok());
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.pc(), 0x0C0);
        cpu.psw |= PSW_CY;
        assert!(cpu.load_program(0x0C0, &[0xF6, 0xD0]).is_ok());
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.pc(), 0x0D0);

        // DJNZ R1, 0xD0 with R1=2 (taken once, then falls through)
        cpu.set_active_reg(1, 2);
        assert!(cpu.load_program(0x0D0, &[0xE9, 0xD0]).is_ok());
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.pc(), 0x0D0);
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.pc(), 0x0D2);
        assert_eq!(cpu.active_reg(1), 0);
    }

    #[test]
    fn arithmetic_unary_and_rotates() {
        let mut cpu = Mcs48::new();
        cpu.set_active_reg(0, 0x30);
        cpu.set_active_reg(1, 0x31);
        cpu.set_active_reg(2, 0x05);
        cpu.set_active_reg(3, 0x06);
        assert!(cpu.write_mem(0x30, &[0x04, 0x10]).is_ok());

        // ADD A, #0xF8 (from 0x19 -> 0x11, CY=1, AC=1); ADDC A, #0x02 (-> 0x14, CY=0, AC=0);
        // ADD A, @R0 (+0x04 -> 0x18); ADD A, R2 (+0x05 -> 0x1D);
        // CPL C (CY=1); ADDC A, @R1 (+0x10+1 -> 0x2E, CY=0); ADDC A, R3 (+0x06 -> 0x34)
        cpu.a = 0x19;
        assert!(
            cpu.load_program(
                0x000,
                &[0x03, 0xF8, 0x13, 0x02, 0x60, 0x6A, 0xA7, 0x71, 0x7B]
            )
            .is_ok()
        );
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.a, 0x11);
        assert_eq!(cpu.psw & (PSW_CY | PSW_AC), PSW_CY | PSW_AC);
        assert_eq!(cpu.run(6).reason, HaltReason::StepLimit);
        assert_eq!(cpu.a, 0x34);
        assert_eq!(cpu.psw & PSW_CY, 0);

        // DA A all branch outcomes:
        // 1) low<=9, AC=0, val<=0x99, CY=0 -> unchanged (0x25)
        cpu.reset();
        cpu.a = 0x25;
        assert!(cpu.load_program(0x000, &[0x57]).is_ok());
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.a, 0x25);
        assert_eq!(cpu.psw & PSW_CY, 0);

        // 2) low<=9, AC=1, val<=0x99, CY=0 -> +6 (0x22 -> 0x28)
        cpu.reset();
        cpu.a = 0x22;
        cpu.psw |= PSW_AC;
        assert!(cpu.load_program(0x000, &[0x57]).is_ok());
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.a, 0x28);
        assert_eq!(cpu.psw & PSW_CY, 0);

        // 3) low<=9, AC=0, val<=0x99, CY=1 -> +0x60 (0x22 -> 0x82, CY=1)
        cpu.reset();
        cpu.a = 0x22;
        cpu.psw |= PSW_CY;
        assert!(cpu.load_program(0x000, &[0x57]).is_ok());
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.a, 0x82);
        assert_eq!(cpu.psw & PSW_CY, PSW_CY);

        // Unary ops & rotates: DEC A, INC A, CLR A, CPL A, RR A, RL A
        cpu.reset();
        cpu.a = 0x10;
        assert!(
            cpu.load_program(0x000, &[0x07, 0x17, 0x27, 0x37, 0x77, 0xE7])
                .is_ok()
        );
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.a, 0x0F);
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.a, 0x10);
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.a, 0x00);
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.a, 0xFF);
        cpu.a = 0x81;
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.a, 0xC0);
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.a, 0x81);

        // RRC A (0x67) all 4 (CY, bit0) combinations + RLC A (0xF7) with bit7=0
        cpu.reset();
        assert!(
            cpu.load_program(0x000, &[0x67, 0x67, 0x67, 0x67, 0xF7])
                .is_ok()
        );
        // (CY=0, bit0=0): 0x02 -> 0x01, CY=0
        cpu.a = 0x02;
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.a, 0x01);
        assert_eq!(cpu.psw & PSW_CY, 0);
        // (CY=0, bit0=1): 0x01 -> 0x00, CY=1
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.a, 0x00);
        assert_eq!(cpu.psw & PSW_CY, PSW_CY);
        // (CY=1, bit0=0): 0x02 -> 0x81, CY=0
        cpu.a = 0x02;
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.a, 0x81);
        assert_eq!(cpu.psw & PSW_CY, 0);
        // (CY=1, bit0=1): 0x03 -> 0x81, CY=1
        cpu.psw |= PSW_CY;
        cpu.a = 0x03;
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.a, 0x81);
        assert_eq!(cpu.psw & PSW_CY, PSW_CY);
        // RLC A with bit7=0, CY=1: 0x41 -> 0x83, CY=0
        cpu.a = 0x41;
        assert_eq!(cpu.step(), StepStatus::Continue);
        assert_eq!(cpu.a, 0x83);
        assert_eq!(cpu.psw & PSW_CY, 0);
    }

    #[test]
    fn logical_inc_dec_and_data_moves() {
        let mut cpu = Mcs48::new();
        cpu.set_active_reg(0, 0x20);
        cpu.set_active_reg(1, 0x21);
        cpu.set_active_reg(2, 0x0F);
        assert!(cpu.write_mem(0x20, &[0x30, 0x55]).is_ok());

        // Logical: ORL @R0, ORL #imm, ORL R2, ANL @R0, ANL #imm, ANL R2, XRL @R0, XRL #imm, XRL R2
        cpu.a = 0x00;
        assert!(
            cpu.load_program(
                0x000,
                &[
                    0x40, 0x43, 0xC0, 0x4A, 0x50, 0x53, 0xF0, 0x5A, 0xD0, 0xD3, 0xFF, 0xDA
                ]
            )
            .is_ok()
        );
        assert_eq!(cpu.run(9).reason, HaltReason::StepLimit);
        // (((((0|0x30)|0xC0)|0x0F)&0x30)&0xF0)&0x0F = 0; then ((0^0x30)^0xFF)^0x0F = 0xC0
        assert_eq!(cpu.a, 0xC0);

        // INC @R0 (0x10), INC R2 (0x1A), DEC R2 (0xCA), XCH A, @R0 (0x20), XCH A, R2 (0x2A)
        cpu.reset();
        cpu.set_active_reg(0, 0x20);
        cpu.set_active_reg(1, 0x21);
        cpu.set_active_reg(2, 0x10);
        assert!(cpu.write_mem(0x20, &[0x40, 0x00]).is_ok());
        cpu.a = 0xAA;
        assert!(
            cpu.load_program(0x000, &[0x10, 0x1A, 0xCA, 0x20, 0x2A])
                .is_ok()
        );
        assert_eq!(cpu.run(5).reason, HaltReason::StepLimit);
        assert_eq!(cpu.read_u8(0x20), Ok(0xAA));
        assert_eq!(cpu.active_reg(2), 0x41);
        assert_eq!(cpu.a, 0x10);

        // MOV A,T; MOV @R0,A; MOV R2,A; MOV @R1,#imm; MOV A,PSW; MOV PSW,A; MOV A,@R0; MOV A,R2;
        // MOVX @R0,A; MOVX A,@R0; MOVP3 A,@A
        cpu.reset();
        cpu.t = 0x5A;
        cpu.set_active_reg(0, 0x25);
        cpu.set_active_reg(1, 0x26);
        assert!(cpu.load_program(0x35A, &[0x99]).is_ok());
        assert!(
            cpu.load_program(
                0x000,
                &[
                    0x42, 0xA0, 0xAA, 0xB1, 0x7E, 0xC7, 0xD7, 0xF0, 0xFA, 0x90, 0x80, 0xE3
                ]
            )
            .is_ok()
        );
        assert_eq!(cpu.run(11).reason, HaltReason::StepLimit);
        assert_eq!(cpu.read_u8(0x25), Ok(0x5A));
        assert_eq!(cpu.read_u8(0x26), Ok(0x7E));
        assert_eq!(cpu.read_xram(0x25), 0x5A);
        assert_eq!(cpu.a, 0x99);
    }

    #[test]
    fn flags_control_interrupts_and_ports() {
        let mut cpu = Mcs48::new();

        // Falling T1 edge while stopped does not increment T.
        cpu.set_t1(true);
        cpu.set_t1(false);
        assert_eq!(cpu.t, 0);

        // Flags, banks, timer/irq control, ENT0 CLK
        // CPL F0 (95), CLR F0 (85), CPL F1 (B5), CLR F1 (A5), SEL MB1 (F5), SEL MB0 (E5),
        // EN I (05), DIS I (15), EN TCNTI (25), DIS TCNTI (35), STRT T (55), STOP TCNT (65), ENT0 CLK (75)
        assert!(
            cpu.load_program(
                0x000,
                &[
                    0x95, 0x85, 0xB5, 0xA5, 0xF5, 0xE5, 0x05, 0x15, 0x25, 0x35, 0x55, 0x65, 0x75
                ]
            )
            .is_ok()
        );
        assert_eq!(cpu.run(13).reason, HaltReason::StepLimit);
        assert_eq!(cpu.psw & PSW_F0, 0);
        assert!(!cpu.f1);
        assert!(!cpu.dbf);
        assert!(!cpu.irq_ext_enabled);
        assert!(!cpu.irq_timer_enabled);
        assert_eq!(cpu.timer_mode, TimerMode::Stopped);
        assert!(cpu.t0_clk_enabled);

        // External interrupt: enabled with int_pin=true (no IRQ), then int_pin=false (takes IRQ to 0x003)
        cpu.reset();
        assert!(cpu.load_program(0x000, &[0x05, 0x00, 0x00]).is_ok()); // EN I; NOP; NOP
        assert!(cpu.load_program(0x003, &[0x93]).is_ok()); // RETR
        assert_eq!(cpu.step(), StepStatus::Continue); // EN I
        assert!(cpu.irq_ext_enabled);
        assert_eq!(cpu.step(), StepStatus::Continue); // NOP (int_pin high -> no IRQ)
        assert_eq!(cpu.pc(), 0x002);
        cpu.int_pin = false;
        assert_eq!(cpu.step(), StepStatus::Continue); // External IRQ taken -> PC = 0x003
        assert_eq!(cpu.pc(), u64::from(VECTOR_EXT_INT));
        assert!(cpu.in_interrupt);
        assert_eq!(cpu.step(), StepStatus::Continue); // RETR -> PC = 0x002
        assert_eq!(cpu.pc(), 0x002);
        assert!(!cpu.in_interrupt);

        // I/O ports & expander ports
        cpu.reset();
        cpu.bus_in = 0xF0;
        cpu.p1_in = 0x0F;
        cpu.p2_in = 0xAA;
        cpu.a = 0x5A;
        assert!(
            cpu.load_program(
                0x000,
                &[
                    0x02, // OUTL BUS, A -> bus=0x5A
                    0x88, 0x05, // ORL BUS, #0x05 -> bus=0x5F
                    0x98, 0xCF, // ANL BUS, #0xCF -> bus=0x4F
                    0x08, // INS A, BUS -> A = 0x4F & 0xF0 = 0x40
                    0x39, // OUTL P1, A -> p1=0x40
                    0x89, 0x0B, // ORL P1, #0x0B -> p1=0x4B
                    0x99, 0x07, // ANL P1, #0x07 -> p1=0x03
                    0x09, // IN A, P1 -> A = 0x03 & 0x0F = 0x03
                    0x3A, // OUTL P2, A -> p2=0x03
                    0x8A, 0xF0, // ORL P2, #0xF0 -> p2=0xF3
                    0x9A, 0xCC, // ANL P2, #0xCC -> p2=0xC0
                    0x0A, // IN A, P2 -> A = 0xC0 & 0xAA = 0x80
                    0x23, 0x05, // MOV A, #0x05
                    0x3C, // MOVD P4, A -> expander[0] = 0x05
                    0x23, 0x0A, // MOV A, #0x0A
                    0x8C, // ORLD P4, A -> expander[0] = 0x0F
                    0x23, 0x06, // MOV A, #0x06
                    0x9C, // ANLD P4, A -> expander[0] = 0x06
                    0x0C, // MOVD A, P4 -> A = 0x06
                ]
            )
            .is_ok()
        );
        assert_eq!(cpu.run(19).reason, HaltReason::StepLimit);
        assert_eq!(cpu.bus, 0x4F);
        assert_eq!(cpu.p1, 0x03);
        assert_eq!(cpu.p2, 0xC0);
        assert_eq!(cpu.expander[0], 0x06);
        assert_eq!(cpu.a, 0x06);
    }
}
