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
use stratum_emu::{read_slice_checked, write_slice_checked};

/// Base virtual address of the 512-byte eBPF stack (`r10` starts at `STACK_BASE + STACK_SIZE`).
pub const STACK_BASE: u64 = 0x1000_0000;

/// Size in bytes of the architectural eBPF stack frame.
pub const STACK_SIZE: usize = 512;

/// Helper function signature for eBPF `CALL` (`src = 0`) instructions.
pub type BpfHelper = fn(u64, u64, u64, u64, u64) -> u64;

const REG_NAMES: &[&str] = &[
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "pc",
];

/// Decoded 64-bit eBPF instruction slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Insn {
    opcode: u8,
    dst: usize,
    src: usize,
    off: i16,
    imm: i32,
}

/// Clean-room RFC 9669 eBPF virtual machine.
#[derive(Clone, Debug)]
pub struct BpfVm {
    regs: [u64; 11],
    stack: [u8; STACK_SIZE],
    memory: Vec<u8>,
    program: Vec<u8>,
    endianness: Endianness,
    pc: usize,
    call_stack: Vec<(usize, [u64; 4])>,
    helpers: Vec<(i32, BpfHelper)>,
}

impl BpfVm {
    /// Creates a new eBPF VM for `program` in the given byte order with `memory` mapped at `0`.
    #[must_use]
    pub fn new(program: Vec<u8>, memory: Vec<u8>, endianness: Endianness) -> Self {
        let mut regs = [0u64; 11];
        regs[1] = 0;
        regs[2] = memory.len() as u64;
        regs[10] = STACK_BASE + STACK_SIZE as u64;
        Self {
            regs,
            stack: [0u8; STACK_SIZE],
            memory,
            program,
            endianness,
            pc: 0,
            call_stack: Vec::new(),
            helpers: Vec::new(),
        }
    }

    /// Creates a little-endian eBPF VM with an empty linear memory region.
    #[must_use]
    pub fn new_le(program: Vec<u8>) -> Self {
        Self::new(program, Vec::new(), Endianness::Little)
    }

    /// Creates a big-endian eBPF VM with an empty linear memory region.
    #[must_use]
    pub fn new_be(program: Vec<u8>) -> Self {
        Self::new(program, Vec::new(), Endianness::Big)
    }

    /// Registers a host helper callback for `CALL` (`src = 0`) with immediate `id`.
    pub fn register_helper(&mut self, id: i32, helper: BpfHelper) {
        self.helpers.push((id, helper));
    }

    /// Returns a shared slice of registers `r0..r10`.
    #[must_use]
    pub const fn regs(&self) -> &[u64; 11] {
        &self.regs
    }

    /// Returns a mutable slice of registers `r0..r10`.
    pub const fn regs_mut(&mut self) -> &mut [u64; 11] {
        &mut self.regs
    }

    /// Returns the return-value register `r0`.
    #[must_use]
    pub const fn r0(&self) -> u64 {
        self.regs[0]
    }

    /// Returns the linear memory slice.
    #[must_use]
    pub fn memory(&self) -> &[u8] {
        &self.memory
    }

    /// Returns the 512-byte stack buffer.
    #[must_use]
    pub const fn stack(&self) -> &[u8; STACK_SIZE] {
        &self.stack
    }

    fn insn_count(&self) -> usize {
        self.program.len() / 8
    }

    fn fetch(&self, slot: usize) -> Result<Insn, Trap> {
        let base = slot
            .checked_mul(8)
            .ok_or(Trap::MemoryOutOfBounds("bpf pc out of bounds"))?;
        let end = base
            .checked_add(8)
            .ok_or(Trap::MemoryOutOfBounds("bpf pc out of bounds"))?;
        let bytes = self
            .program
            .get(base..end)
            .ok_or(Trap::MemoryOutOfBounds("bpf pc out of bounds"))?;
        #[expect(
            clippy::indexing_slicing,
            reason = "bytes slice is guaranteed to have length 8"
        )]
        let (opcode, regs_byte, off_bytes, imm_bytes) = (
            bytes[0],
            bytes[1],
            [bytes[2], bytes[3]],
            [bytes[4], bytes[5], bytes[6], bytes[7]],
        );
        let (dst, src, off, imm) = match self.endianness {
            Endianness::Little => (
                usize::from(regs_byte & 0x0f),
                usize::from(regs_byte >> 4),
                i16::from_le_bytes(off_bytes),
                i32::from_le_bytes(imm_bytes),
            ),
            Endianness::Big => (
                usize::from(regs_byte >> 4),
                usize::from(regs_byte & 0x0f),
                i16::from_be_bytes(off_bytes),
                i32::from_be_bytes(imm_bytes),
            ),
        };
        if dst > 10 || src > 10 {
            return Err(Trap::InvalidOperand("invalid bpf register"));
        }
        Ok(Insn {
            opcode,
            dst,
            src,
            off,
            imm,
        })
    }

    fn reg(&self, idx: usize) -> u64 {
        #[expect(
            clippy::indexing_slicing,
            reason = "register indices are validated to be <= 10"
        )]
        self.regs[idx]
    }

    fn set_reg(&mut self, idx: usize, val: u64) {
        #[expect(
            clippy::indexing_slicing,
            reason = "register indices are validated to be <= 10"
        )]
        {
            self.regs[idx] = val;
        }
    }

    fn mem_read(&self, addr: u64, size: usize) -> Result<u64, Trap> {
        let slice = self.resolve_read_slice(addr, size)?;
        Ok(decode_mem_val(slice, self.endianness))
    }

    fn mem_write(&mut self, addr: u64, size: usize, val: u64) -> Result<(), Trap> {
        let endianness = self.endianness;
        let slice = self.resolve_write_slice(addr, size)?;
        encode_mem_val(slice, val, endianness);
        Ok(())
    }

    fn resolve_bounds(
        len: usize,
        offset: u64,
        size: usize,
    ) -> Result<core::ops::Range<usize>, Trap> {
        let start = usize::try_from(offset)
            .ok()
            .ok_or(Trap::MemoryOutOfBounds("bpf memory out of bounds"))?;
        let end = start
            .checked_add(size)
            .ok_or(Trap::MemoryOutOfBounds("bpf memory out of bounds"))?;
        if end > len {
            return Err(Trap::MemoryOutOfBounds("bpf memory out of bounds"));
        }
        Ok(start..end)
    }

    fn resolve_read_slice(&self, addr: u64, size: usize) -> Result<&[u8], Trap> {
        if let Some(off) = addr.checked_sub(STACK_BASE) {
            let range = Self::resolve_bounds(self.stack.len(), off, size)?;
            return self
                .stack
                .get(range)
                .ok_or(Trap::MemoryOutOfBounds("bpf memory out of bounds"));
        }
        let range = Self::resolve_bounds(self.memory.len(), addr, size)?;
        self.memory
            .get(range)
            .ok_or(Trap::MemoryOutOfBounds("bpf memory out of bounds"))
    }

    fn resolve_write_slice(&mut self, addr: u64, size: usize) -> Result<&mut [u8], Trap> {
        if let Some(off) = addr.checked_sub(STACK_BASE) {
            let range = Self::resolve_bounds(self.stack.len(), off, size)?;
            return self
                .stack
                .get_mut(range)
                .ok_or(Trap::MemoryOutOfBounds("bpf memory out of bounds"));
        }
        let range = Self::resolve_bounds(self.memory.len(), addr, size)?;
        self.memory
            .get_mut(range)
            .ok_or(Trap::MemoryOutOfBounds("bpf memory out of bounds"))
    }

    #[expect(
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::cast_possible_truncation,
        reason = "pc fits in i64 and target is bounds-checked against insn_count()"
    )]
    fn jump_rel(&mut self, delta: i64) -> Result<(), Trap> {
        let target = (self.pc as i64).wrapping_add(1).wrapping_add(delta);
        if target < 0 || (target as usize) > self.insn_count() {
            return Err(Trap::MemoryOutOfBounds("bpf jump out of bounds"));
        }
        self.pc = target as usize;
        Ok(())
    }

    /// Executes a single eBPF instruction. Returns `Ok(true)` to continue or `Ok(false)` on EXIT.
    fn exec_step(&mut self) -> Result<bool, Trap> {
        let insn = self.fetch(self.pc)?;
        let class = insn.opcode & 0x07;
        match class {
            0x00 => self.exec_ld(insn),
            0x01 => self.exec_ldx(insn),
            0x02 => self.exec_st(insn),
            0x03 => self.exec_stx(insn),
            0x04 => self.exec_alu32(insn),
            0x05 => self.exec_jmp(insn, false),
            0x06 => self.exec_jmp(insn, true),
            _ => self.exec_alu64(insn),
        }
    }

    fn exec_ld(&mut self, insn: Insn) -> Result<bool, Trap> {
        if insn.opcode != 0x18 {
            return Err(Trap::IllegalInstruction("unsupported bpf ld opcode"));
        }
        let next_slot = self
            .pc
            .checked_add(1)
            .ok_or(Trap::MemoryOutOfBounds("bpf pc out of bounds"))?;
        let next = self.fetch(next_slot)?;
        #[expect(
            clippy::cast_sign_loss,
            reason = "LDDW combines raw 32-bit bit patterns"
        )]
        let val = u64::from(insn.imm as u32) | (u64::from(next.imm as u32) << 32);
        self.set_reg(insn.dst, val);
        self.pc += 2;
        Ok(true)
    }

    fn exec_ldx(&mut self, insn: Insn) -> Result<bool, Trap> {
        let size = mem_size(insn.opcode)?;
        let addr = self.reg(insn.src).wrapping_add_signed(i64::from(insn.off));
        let val = self.mem_read(addr, size)?;
        self.set_reg(insn.dst, val);
        self.pc += 1;
        Ok(true)
    }

    fn exec_st(&mut self, insn: Insn) -> Result<bool, Trap> {
        let size = mem_size(insn.opcode)?;
        let addr = self.reg(insn.dst).wrapping_add_signed(i64::from(insn.off));
        #[expect(
            clippy::cast_sign_loss,
            reason = "BPF_ST sign-extends 32-bit immediate to 64-bit bit pattern"
        )]
        let val = i64::from(insn.imm) as u64;
        self.mem_write(addr, size, val)?;
        self.pc += 1;
        Ok(true)
    }

    fn exec_stx(&mut self, insn: Insn) -> Result<bool, Trap> {
        let size = mem_size(insn.opcode)?;
        let addr = self.reg(insn.dst).wrapping_add_signed(i64::from(insn.off));
        self.mem_write(addr, size, self.reg(insn.src))?;
        self.pc += 1;
        Ok(true)
    }

    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        reason = "ALU32 performs architectural 32-bit truncating and signed/unsigned reinterpretations"
    )]
    fn exec_alu32(&mut self, insn: Insn) -> Result<bool, Trap> {
        let op = insn.opcode & 0xf0;
        let is_reg = (insn.opcode & 0x08) != 0;
        let dst = self.reg(insn.dst) as u32;
        let src = if is_reg {
            self.reg(insn.src) as u32
        } else {
            insn.imm as u32
        };

        if op == 0xd0 {
            let need_swap = match (is_reg, self.endianness) {
                (false, Endianness::Big) | (true, Endianness::Little) => true,
                (false, Endianness::Little) | (true, Endianness::Big) => false,
            };
            let res = apply_endian_swap(self.reg(insn.dst), insn.imm, need_swap)?;
            self.set_reg(insn.dst, res);
            self.pc += 1;
            return Ok(true);
        }

        let res: u32 = match op {
            0x00 => dst.wrapping_add(src),
            0x10 => dst.wrapping_sub(src),
            0x20 => dst.wrapping_mul(src),
            0x30 => match insn.off {
                0 => dst.checked_div(src).unwrap_or(0),
                1 => sdiv32(dst as i32, src as i32) as u32,
                _ => return Err(Trap::InvalidOperand("invalid bpf div offset")),
            },
            0x40 => dst | src,
            0x50 => dst & src,
            0x60 => dst.wrapping_shl(src & 31),
            0x70 => dst.wrapping_shr(src & 31),
            0x80 => 0u32.wrapping_sub(dst),
            0x90 => match insn.off {
                0 => dst.checked_rem(src).unwrap_or(0),
                1 => smod32(dst as i32, src as i32) as u32,
                _ => return Err(Trap::InvalidOperand("invalid bpf mod offset")),
            },
            0xa0 => dst ^ src,
            0xb0 => match insn.off {
                0 => src,
                8 => i32::from(src as i8) as u32,
                16 => i32::from(src as i16) as u32,
                _ => return Err(Trap::InvalidOperand("invalid bpf movsx offset")),
            },
            0xc0 => ((dst as i32).wrapping_shr(src & 31)) as u32,
            _ => return Err(Trap::IllegalInstruction("unsupported bpf alu32 opcode")),
        };
        self.set_reg(insn.dst, u64::from(res));
        self.pc += 1;
        Ok(true)
    }

    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        reason = "ALU64 performs architectural 64-bit signed/unsigned reinterpretations"
    )]
    fn exec_alu64(&mut self, insn: Insn) -> Result<bool, Trap> {
        let op = insn.opcode & 0xf0;
        let is_reg = (insn.opcode & 0x08) != 0;
        let dst = self.reg(insn.dst);
        let src = if is_reg {
            self.reg(insn.src)
        } else {
            i64::from(insn.imm) as u64
        };

        let res: u64 = match op {
            0x00 => dst.wrapping_add(src),
            0x10 => dst.wrapping_sub(src),
            0x20 => dst.wrapping_mul(src),
            0x30 => match insn.off {
                0 => dst.checked_div(src).unwrap_or(0),
                1 => sdiv64(dst as i64, src as i64) as u64,
                _ => return Err(Trap::InvalidOperand("invalid bpf div offset")),
            },
            0x40 => dst | src,
            0x50 => dst & src,
            0x60 => dst.wrapping_shl((src & 63) as u32),
            0x70 => dst.wrapping_shr((src & 63) as u32),
            0x80 => 0u64.wrapping_sub(dst),
            0x90 => match insn.off {
                0 => dst.checked_rem(src).unwrap_or(0),
                1 => smod64(dst as i64, src as i64) as u64,
                _ => return Err(Trap::InvalidOperand("invalid bpf mod offset")),
            },
            0xa0 => dst ^ src,
            0xb0 => match insn.off {
                0 => src,
                8 => i64::from(src as i8) as u64,
                16 => i64::from(src as i16) as u64,
                32 => i64::from(src as i32) as u64,
                _ => return Err(Trap::InvalidOperand("invalid bpf movsx offset")),
            },
            0xc0 => ((dst as i64).wrapping_shr((src & 63) as u32)) as u64,
            0xd0 => apply_endian_swap(dst, insn.imm, true)?,
            _ => return Err(Trap::IllegalInstruction("unsupported bpf alu64 opcode")),
        };
        self.set_reg(insn.dst, res);
        self.pc += 1;
        Ok(true)
    }

    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        reason = "JMP/JMP32 compare architectural signed and unsigned 64-bit/32-bit operands"
    )]
    fn exec_jmp(&mut self, insn: Insn, is_jmp32: bool) -> Result<bool, Trap> {
        let op = insn.opcode & 0xf0;
        let is_reg = (insn.opcode & 0x08) != 0;

        if op == 0x00 {
            let delta = if is_jmp32 {
                i64::from(insn.imm)
            } else {
                i64::from(insn.off)
            };
            self.jump_rel(delta)?;
            return Ok(true);
        }

        if !is_jmp32 && op == 0x80 {
            if insn.src == 1 {
                let saved = [self.regs[6], self.regs[7], self.regs[8], self.regs[9]];
                self.call_stack.push((self.pc + 1, saved));
                self.jump_rel(i64::from(insn.imm))?;
                return Ok(true);
            }
            let helper = self
                .helpers
                .iter()
                .find(|&&(id, _)| id == insn.imm)
                .map(|&(_, f)| f)
                .ok_or(Trap::Other("unknown bpf helper"))?;
            let result = helper(
                self.regs[1],
                self.regs[2],
                self.regs[3],
                self.regs[4],
                self.regs[5],
            );
            self.regs[0] = result;
            self.pc += 1;
            return Ok(true);
        }

        if !is_jmp32 && op == 0x90 {
            if let Some((ret_pc, saved)) = self.call_stack.pop() {
                self.regs[6] = saved[0];
                self.regs[7] = saved[1];
                self.regs[8] = saved[2];
                self.regs[9] = saved[3];
                self.pc = ret_pc;
                return Ok(true);
            }
            return Ok(false);
        }

        let (udst, usrc, signed_dst, signed_src) = if is_jmp32 {
            let d = self.reg(insn.dst) as u32;
            let s = if is_reg {
                self.reg(insn.src) as u32
            } else {
                insn.imm as u32
            };
            (
                u64::from(d),
                u64::from(s),
                i64::from(d as i32),
                i64::from(s as i32),
            )
        } else {
            let d = self.reg(insn.dst);
            let s = if is_reg {
                self.reg(insn.src)
            } else {
                i64::from(insn.imm) as u64
            };
            (d, s, d as i64, s as i64)
        };

        let taken = match op {
            0x10 => udst == usrc,
            0x20 => udst > usrc,
            0x30 => udst >= usrc,
            0x40 => (udst & usrc) != 0,
            0x50 => udst != usrc,
            0x60 => signed_dst > signed_src,
            0x70 => signed_dst >= signed_src,
            0xa0 => udst < usrc,
            0xb0 => udst <= usrc,
            0xc0 => signed_dst < signed_src,
            0xd0 => signed_dst <= signed_src,
            _ => return Err(Trap::IllegalInstruction("unsupported bpf jmp opcode")),
        };

        if taken {
            self.jump_rel(i64::from(insn.off))?;
        } else {
            self.pc += 1;
        }
        Ok(true)
    }
}

impl Emulator for BpfVm {
    fn target(&self) -> TargetSpec {
        TargetSpec::new(Architecture::Bpf, self.endianness, PtrWidth::W64)
    }

    fn pc(&self) -> u64 {
        (self.pc as u64) * 8
    }

    fn set_pc(&mut self, addr: u64) -> Result<(), EmuError> {
        if !addr.is_multiple_of(8) {
            return Err(EmuError::UnalignedAddress { addr, align: 8 });
        }
        let slot = usize::try_from(addr / 8)
            .ok()
            .ok_or(EmuError::ValueOutOfRange {
                value: addr,
                max: (usize::MAX as u64).saturating_mul(8),
            })?;
        self.pc = slot;
        Ok(())
    }

    fn register_names(&self) -> &'static [&'static str] {
        REG_NAMES
    }

    fn read_reg(&self, name: &str) -> Result<u64, EmuError> {
        if let Some(idx) = parse_bpf_reg(name) {
            Ok(self.reg(idx))
        } else if name.eq_ignore_ascii_case("pc") {
            Ok(self.pc())
        } else {
            Err(EmuError::UnknownRegister)
        }
    }

    fn write_reg(&mut self, name: &str, value: u64) -> Result<(), EmuError> {
        if let Some(idx) = parse_bpf_reg(name) {
            self.set_reg(idx, value);
            Ok(())
        } else if name.eq_ignore_ascii_case("pc") {
            self.set_pc(value)
        } else {
            Err(EmuError::UnknownRegister)
        }
    }

    fn read_space(&self, space: MemorySpace, addr: u64, buf: &mut [u8]) -> Result<(), EmuError> {
        match space {
            MemorySpace::Code => read_slice_checked(&self.program, space, addr, buf),
            MemorySpace::Data => {
                if let Some(off) = addr.checked_sub(STACK_BASE) {
                    return read_slice_checked(&self.stack, space, off, buf).map_err(|_| {
                        EmuError::MemoryOutOfBounds {
                            space,
                            addr,
                            len: buf.len(),
                        }
                    });
                }
                read_slice_checked(&self.memory, space, addr, buf)
            }
        }
    }

    fn write_space(&mut self, space: MemorySpace, addr: u64, data: &[u8]) -> Result<(), EmuError> {
        match space {
            MemorySpace::Code => {
                if !addr.is_multiple_of(8) {
                    return Err(EmuError::UnalignedAddress { addr, align: 8 });
                }
                if !data.len().is_multiple_of(8) {
                    return Err(EmuError::UnalignedAddress {
                        addr: data.len() as u64,
                        align: 8,
                    });
                }
                let start = usize::try_from(addr)
                    .ok()
                    .ok_or(EmuError::MemoryOutOfBounds {
                        space,
                        addr,
                        len: data.len(),
                    })?;
                let end = start
                    .checked_add(data.len())
                    .ok_or(EmuError::MemoryOutOfBounds {
                        space,
                        addr,
                        len: data.len(),
                    })?;
                if end > self.program.len() {
                    self.program.resize(end, 0);
                }
                let dst = self
                    .program
                    .get_mut(start..end)
                    .ok_or(EmuError::MemoryOutOfBounds {
                        space,
                        addr,
                        len: data.len(),
                    })?;
                dst.copy_from_slice(data);
                Ok(())
            }
            MemorySpace::Data => {
                if let Some(off) = addr.checked_sub(STACK_BASE) {
                    return write_slice_checked(&mut self.stack, space, off, data).map_err(|_| {
                        EmuError::MemoryOutOfBounds {
                            space,
                            addr,
                            len: data.len(),
                        }
                    });
                }
                write_slice_checked(&mut self.memory, space, addr, data)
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
        self.regs = [0u64; 11];
        self.regs[1] = 0;
        self.regs[2] = self.memory.len() as u64;
        self.regs[10] = STACK_BASE + STACK_SIZE as u64;
        self.pc = 0;
        self.call_stack.clear();
    }
}

fn parse_bpf_reg(name: &str) -> Option<usize> {
    match name.as_bytes() {
        [b'r' | b'R', d @ b'0'..=b'9'] => Some(usize::from(d - b'0')),
        [b'r' | b'R', b'1', b'0'] => Some(10),
        _ => None,
    }
}

fn mem_size(opcode: u8) -> Result<usize, Trap> {
    if (opcode & 0xe0) != 0x60 {
        return Err(Trap::IllegalInstruction("unsupported bpf memory mode"));
    }
    Ok(match opcode & 0x18 {
        0x00 => 4,
        0x08 => 2,
        0x10 => 1,
        _ => 8,
    })
}

fn decode_mem_val(slice: &[u8], endianness: Endianness) -> u64 {
    let mut acc = 0u64;
    match endianness {
        Endianness::Little => {
            for (i, &b) in slice.iter().enumerate() {
                acc |= u64::from(b) << (i * 8);
            }
        }
        Endianness::Big => {
            for &b in slice {
                acc = (acc << 8) | u64::from(b);
            }
        }
    }
    acc
}

fn encode_mem_val(slice: &mut [u8], val: u64, endianness: Endianness) {
    let len = slice.len();
    match endianness {
        Endianness::Little => {
            for (i, byte) in slice.iter_mut().enumerate() {
                #[expect(clippy::cast_possible_truncation, reason = "extracting low byte")]
                {
                    *byte = (val >> (i * 8)) as u8;
                }
            }
        }
        Endianness::Big => {
            for (i, byte) in slice.iter_mut().enumerate() {
                #[expect(clippy::cast_possible_truncation, reason = "extracting low byte")]
                {
                    *byte = (val >> ((len - 1 - i) * 8)) as u8;
                }
            }
        }
    }
}

fn sdiv32(a: i32, b: i32) -> i32 {
    if b == 0 { 0 } else { a.wrapping_div(b) }
}

fn smod32(a: i32, b: i32) -> i32 {
    if b == 0 { 0 } else { a.wrapping_rem(b) }
}

fn sdiv64(a: i64, b: i64) -> i64 {
    if b == 0 { 0 } else { a.wrapping_div(b) }
}

fn smod64(a: i64, b: i64) -> i64 {
    if b == 0 { 0 } else { a.wrapping_rem(b) }
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "endianness swap masks to 16 or 32 bits per RFC 9669"
)]
fn apply_endian_swap(val: u64, width: i32, swap: bool) -> Result<u64, Trap> {
    match width {
        16 => {
            let v = val as u16;
            Ok(u64::from(if swap { v.swap_bytes() } else { v }))
        }
        32 => {
            let v = val as u32;
            Ok(u64::from(if swap { v.swap_bytes() } else { v }))
        }
        64 => Ok(if swap { val.swap_bytes() } else { val }),
        _ => Err(Trap::InvalidOperand("invalid bpf swap width")),
    }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::vec;

    use super::*;

    fn emit_le(opcode: u8, dst: u8, src: u8, off: i16, imm: i32) -> [u8; 8] {
        let off_b = off.to_le_bytes();
        let imm_b = imm.to_le_bytes();
        [
            opcode,
            (src << 4) | (dst & 0x0f),
            off_b[0],
            off_b[1],
            imm_b[0],
            imm_b[1],
            imm_b[2],
            imm_b[3],
        ]
    }

    fn emit_be(opcode: u8, dst: u8, src: u8, off: i16, imm: i32) -> [u8; 8] {
        let off_b = off.to_be_bytes();
        let imm_b = imm.to_be_bytes();
        [
            opcode,
            (dst << 4) | (src & 0x0f),
            off_b[0],
            off_b[1],
            imm_b[0],
            imm_b[1],
            imm_b[2],
            imm_b[3],
        ]
    }

    fn prog_le(insns: &[[u8; 8]]) -> Vec<u8> {
        insns.iter().flat_map(|i| *i).collect()
    }

    #[test]
    fn fibonacci_loop_and_local_call() {
        // Compute fib(10) = 55 via a BPF-to-BPF local function call.
        let prog = prog_le(&[
            emit_le(0xb7, 1, 0, 0, 10),     // 0: mov64 r1, 10
            emit_le(0xb7, 6, 0, 0, 0x1234), // 1: mov64 r6, 0x1234
            emit_le(0x85, 0, 1, 0, 1),      // 2: call +1 (slot 4)
            emit_le(0x95, 0, 0, 0, 0),      // 3: exit
            // fib (slot 4):
            emit_le(0xb7, 6, 0, 0, 999), // 4: clobber r6 (must be restored on return)
            emit_le(0xb7, 0, 0, 0, 0),   // 5: r0 = 0
            emit_le(0xb7, 2, 0, 0, 1),   // 6: r2 = 1
            emit_le(0x15, 1, 0, 5, 0),   // 7: jeq r1, 0, +5 -> slot 13
            emit_le(0xbf, 3, 0, 0, 0),   // 8: r3 = r0
            emit_le(0x0f, 3, 2, 0, 0),   // 9: r3 += r2
            emit_le(0xbf, 0, 2, 0, 0),   // 10: r0 = r2
            emit_le(0xbf, 2, 3, 0, 0),   // 11: r2 = r3
            emit_le(0x17, 1, 0, 0, 1),   // 12: r1 -= 1
            emit_le(0x55, 1, 0, -6, 0),  // 13: jne r1, 0, -6 -> slot 8
            emit_le(0x95, 0, 0, 0, 0),   // 14: exit (returns to slot 3)
        ]);
        let mut vm = BpfVm::new_le(prog);
        let res = vm.run(200);
        assert_eq!(res.reason, HaltReason::Halted);
        assert_eq!(vm.r0(), 55);
        assert_eq!(vm.regs()[6], 0x1234);
    }

    #[test]
    fn alu64_all_ops_and_lddw_and_stack_memory() {
        let mut vm = BpfVm::new(
            prog_le(&[
                // LDDW r1 = 0x11223344_55667788
                emit_le(0x18, 1, 0, 0, 0x5566_7788),
                emit_le(0x00, 0, 0, 0, 0x1122_3344),
                // STX DW [r10 - 8], r1 ; LDX DW r2, [r10 - 8]
                emit_le(0x7b, 10, 1, -8, 0),
                emit_le(0x79, 2, 10, -8, 0),
                // ST W/H/B to linear memory [r3 + off]
                emit_le(0xb7, 3, 0, 0, 0),
                emit_le(0x62, 3, 0, 0, 0x0102_0304), // ST W
                emit_le(0x6a, 3, 0, 4, 0x0506),      // ST H
                emit_le(0x72, 3, 0, 6, 0x77),        // ST B
                emit_le(0x7a, 3, 0, 8, -1),          // ST DW (-1)
                // LDX W/H/B from linear memory
                emit_le(0x61, 4, 3, 0, 0),
                emit_le(0x69, 5, 3, 4, 0),
                emit_le(0x71, 6, 3, 6, 0),
                // ALU64 arithmetic
                emit_le(0xb7, 0, 0, 0, 100),  // mov 100
                emit_le(0x07, 0, 0, 0, 20),   // add 20 -> 120
                emit_le(0x17, 0, 0, 0, 10),   // sub 10 -> 110
                emit_le(0x27, 0, 0, 0, 3),    // mul 3 -> 330
                emit_le(0x37, 0, 0, 0, 10),   // div 10 -> 33
                emit_le(0x37, 0, 0, 0, 0),    // div 0 -> 0
                emit_le(0xb7, 0, 0, 0, -25),  // mov -25
                emit_le(0x37, 0, 0, 1, 4),    // sdiv 4 -> -6
                emit_le(0x37, 0, 0, 1, 0),    // sdiv 0 -> 0
                emit_le(0xb7, 0, 0, 0, 25),   // mov 25
                emit_le(0x97, 0, 0, 0, 7),    // mod 7 -> 4
                emit_le(0x97, 0, 0, 0, 0),    // mod 0 -> 0
                emit_le(0xb7, 0, 0, 0, -25),  // mov -25
                emit_le(0x97, 0, 0, 1, 7),    // smod 7 -> -4
                emit_le(0x97, 0, 0, 1, 0),    // smod 0 -> 0
                emit_le(0x47, 0, 0, 0, 0x0f), // or
                emit_le(0x57, 0, 0, 0, 0xff), // and
                emit_le(0xa7, 0, 0, 0, 0x05), // xor -> 0x0a
                emit_le(0x67, 0, 0, 0, 4),    // lsh 4 -> 0xa0
                emit_le(0x77, 0, 0, 0, 1),    // rsh 1 -> 0x50
                emit_le(0x87, 0, 0, 0, 0),    // neg -> -80
                emit_le(0xc7, 0, 0, 0, 2),    // arsh 2 -> -20
                emit_le(0xbf, 7, 0, 8, 0),    // movsx8
                emit_le(0xbf, 7, 0, 16, 0),   // movsx16
                emit_le(0xbf, 7, 0, 32, 0),   // movsx32
                emit_le(0xd7, 2, 0, 0, 64),   // bswap64 r2
                emit_le(0x95, 0, 0, 0, 0),    // exit
            ]),
            vec![0u8; 32],
            Endianness::Little,
        );
        assert_eq!(vm.run(200).reason, HaltReason::Halted);
        assert_eq!(vm.regs()[2], 0x8877_6655_4433_2211);
        assert_eq!(vm.regs()[4], 0x0102_0304);
        assert_eq!(vm.regs()[5], 0x0506);
        assert_eq!(vm.regs()[6], 0x77);
        assert_eq!(vm.memory().get(6).copied(), Some(0x77));
        assert_eq!(vm.stack()[STACK_SIZE - 8], 0x88);
    }

    #[test]
    fn alu32_and_endian_swaps_le_and_be() {
        let prog_l = prog_le(&[
            emit_le(0xb4, 0, 0, 0, 40),
            emit_le(0xb4, 1, 0, 0, 5),
            emit_le(0x0c, 0, 1, 0, 0),  // add32 reg -> 45
            emit_le(0x14, 0, 0, 0, 5),  // sub32 imm -> 40
            emit_le(0x24, 0, 0, 0, 3),  // mul32 -> 120
            emit_le(0x34, 0, 0, 0, 10), // div32 -> 12
            emit_le(0x34, 0, 0, 0, 0),  // div32 0 -> 0
            emit_le(0xb4, 0, 0, 0, -15),
            emit_le(0x34, 0, 0, 1, 4), // sdiv32 -> -3
            emit_le(0x34, 0, 0, 1, 0), // sdiv32 0 -> 0
            emit_le(0xb4, 0, 0, 0, 17),
            emit_le(0x94, 0, 0, 0, 5), // mod32 -> 2
            emit_le(0x94, 0, 0, 0, 0), // mod32 0 -> 0
            emit_le(0xb4, 0, 0, 0, -17),
            emit_le(0x94, 0, 0, 1, 5), // smod32 -> -2
            emit_le(0x94, 0, 0, 1, 0), // smod32 0 -> 0
            emit_le(0x44, 0, 0, 0, 0x10),
            emit_le(0x54, 0, 0, 0, 0xff),
            emit_le(0xa4, 0, 0, 0, 0x01),
            emit_le(0x64, 0, 0, 0, 2),
            emit_le(0x74, 0, 0, 0, 1),
            emit_le(0x84, 0, 0, 0, 0), // neg32
            emit_le(0xc4, 0, 0, 0, 1), // arsh32
            emit_le(0xbc, 2, 0, 8, 0), // movsx32 8
            emit_le(0xbc, 3, 0, 16, 0),
            // END TO_LE (no-op on LE) and TO_BE (swaps on LE) for 16/32/64
            emit_le(0xb4, 4, 0, 0, 0x1234_5678),
            emit_le(0xd4, 4, 0, 0, 16), // to_le 16 -> 0x5678
            emit_le(0xdc, 4, 0, 0, 16), // to_be 16 -> 0x7856
            emit_le(0xb4, 5, 0, 0, 0x1234_5678),
            emit_le(0xd4, 5, 0, 0, 32), // to_le 32
            emit_le(0xdc, 5, 0, 0, 32), // to_be 32 -> 0x78563412
            emit_le(0xd4, 5, 0, 0, 64), // to_le 64
            emit_le(0x95, 0, 0, 0, 0),
        ]);
        let mut vm = BpfVm::new_le(prog_l);
        assert_eq!(vm.run(200).reason, HaltReason::Halted);
        assert_eq!(vm.regs()[4], 0x7856);
        assert_eq!(vm.regs()[5], 0x7856_3412);

        // Big-endian VM: decode, memory read/write, TO_LE (swaps) and TO_BE (no-op).
        let prog_b: Vec<u8> = [
            emit_be(0xb7, 1, 0, 0, 0x1234),
            emit_be(0x6b, 10, 1, -2, 0), // STX H [r10 - 2], r1
            emit_be(0x69, 2, 10, -2, 0), // LDX H r2, [r10 - 2]
            emit_be(0xd4, 2, 0, 0, 16),  // TO_LE 16 -> 0x3412
            emit_be(0xdc, 1, 0, 0, 16),  // TO_BE 16 -> 0x1234
            emit_be(0xbf, 0, 2, 0, 0),
            emit_be(0x95, 0, 0, 0, 0),
        ]
        .iter()
        .flat_map(|i| *i)
        .collect();
        let mut vm_be = BpfVm::new_be(prog_b);
        assert_eq!(vm_be.run(50).reason, HaltReason::Halted);
        assert_eq!(vm_be.r0(), 0x3412);
        assert_eq!(vm_be.regs()[1], 0x1234);
    }

    #[test]
    fn all_jmp_and_jmp32_conditions_and_helpers() {
        fn add_five(r1: u64, r2: u64, r3: u64, r4: u64, r5: u64) -> u64 {
            r1.wrapping_add(r2)
                .wrapping_add(r3)
                .wrapping_add(r4)
                .wrapping_add(r5)
        }

        // Exercise every JMP/JMP32 condition both taken and not-taken + JA + JMP32 JA + helper.
        let prog = prog_le(&[
            emit_le(0xb7, 1, 0, 0, 10),
            emit_le(0xb7, 2, 0, 0, 5),
            emit_le(0xb7, 3, 0, 0, -5),
            emit_le(0x05, 0, 0, 1, 0),   // JA +1 (skip next)
            emit_le(0xb7, 0, 0, 0, 999), // skipped
            emit_le(0x06, 0, 0, 0, 1),   // JMP32 JA +1
            emit_le(0xb7, 0, 0, 0, 999), // skipped
            // JEQ / JNE / JGT / JGE / JSET / JSGT / JSGE / JLT / JLE / JSLT / JSLE
            emit_le(0x1d, 1, 2, 1, 0), // JEQ reg (not taken)
            emit_le(0x25, 1, 0, 0, 5), // JGT imm (taken +0)
            emit_le(0x35, 1, 0, 0, 10),
            emit_le(0x45, 1, 0, 0, 2), // JSET
            emit_le(0x55, 1, 0, 0, 10),
            emit_le(0x65, 1, 0, 0, -1), // JSGT
            emit_le(0x75, 3, 0, 0, -5), // JSGE
            emit_le(0xa5, 2, 0, 0, 10), // JLT
            emit_le(0xb5, 2, 0, 0, 5),  // JLE
            emit_le(0xc5, 3, 0, 0, 0),  // JSLT
            emit_le(0xd5, 3, 0, 0, -5), // JSLE
            // JMP32 reg & imm variants
            emit_le(0x16, 1, 0, 0, 10), // JEQ32 imm
            emit_le(0x2e, 1, 2, 0, 0),  // JGT32 reg
            // Helper call id=7
            emit_le(0xb7, 4, 0, 0, 1),
            emit_le(0xb7, 5, 0, 0, 2),
            emit_le(0x85, 0, 0, 0, 7),
            emit_le(0x95, 0, 0, 0, 0),
        ]);
        let mut vm = BpfVm::new_le(prog);
        vm.register_helper(7, add_five);
        assert_eq!(vm.run(100).reason, HaltReason::Halted);
        assert_eq!(
            vm.r0(),
            10u64.wrapping_add(5).wrapping_add((-5i64).cast_unsigned()) + 1 + 2
        );
    }

    #[test]
    #[expect(clippy::too_many_lines, reason = "comprehensive trap coverage test")]
    fn trap_and_step_limit_paths() {
        // Step limit (infinite JA -1 loop)
        let mut vm = BpfVm::new_le(prog_le(&[emit_le(0x05, 0, 0, -1, 0)]));
        assert_eq!(
            vm.run(5),
            RunResult {
                reason: HaltReason::StepLimit,
                steps: 5,
            }
        );

        // PC out of bounds (empty program)
        let mut vm = BpfVm::new_le(Vec::new());
        assert_eq!(
            vm.run(5).reason,
            HaltReason::Trap(Trap::MemoryOutOfBounds("bpf pc out of bounds"))
        );

        // Invalid register (>10)
        let mut vm = BpfVm::new_le(prog_le(&[emit_le(0xb7, 11, 0, 0, 0)]));
        assert_eq!(
            vm.run(5).reason,
            HaltReason::Trap(Trap::InvalidOperand("invalid bpf register"))
        );
        let mut vm = BpfVm::new_le(prog_le(&[emit_le(0xbf, 0, 12, 0, 0)]));
        assert_eq!(
            vm.run(5).reason,
            HaltReason::Trap(Trap::InvalidOperand("invalid bpf register"))
        );

        // Unsupported LD / LDX / ST / STX memory mode / ALU32 / ALU64 / JMP / offsets / swap width / helper
        let bad_cases: &[([u8; 8], Trap)] = &[
            (
                emit_le(0x00, 0, 0, 0, 0),
                Trap::IllegalInstruction("unsupported bpf ld opcode"),
            ),
            (
                emit_le(0x01, 0, 0, 0, 0),
                Trap::IllegalInstruction("unsupported bpf memory mode"),
            ),
            (
                emit_le(0x02, 0, 0, 0, 0),
                Trap::IllegalInstruction("unsupported bpf memory mode"),
            ),
            (
                emit_le(0x03, 0, 0, 0, 0),
                Trap::IllegalInstruction("unsupported bpf memory mode"),
            ),
            (
                emit_le(0x7a, 10, 0, 8, 0),
                Trap::MemoryOutOfBounds("bpf memory out of bounds"),
            ),
            (
                emit_le(0x34, 0, 0, 2, 1),
                Trap::InvalidOperand("invalid bpf div offset"),
            ),
            (
                emit_le(0x94, 0, 0, 2, 1),
                Trap::InvalidOperand("invalid bpf mod offset"),
            ),
            (
                emit_le(0xb4, 0, 0, 2, 1),
                Trap::InvalidOperand("invalid bpf movsx offset"),
            ),
            (
                emit_le(0xe4, 0, 0, 0, 0),
                Trap::IllegalInstruction("unsupported bpf alu32 opcode"),
            ),
            (
                emit_le(0xd4, 0, 0, 0, 24),
                Trap::InvalidOperand("invalid bpf swap width"),
            ),
            (
                emit_le(0xd7, 0, 0, 0, 24),
                Trap::InvalidOperand("invalid bpf swap width"),
            ),
            (
                emit_le(0x37, 0, 0, 2, 1),
                Trap::InvalidOperand("invalid bpf div offset"),
            ),
            (
                emit_le(0x97, 0, 0, 2, 1),
                Trap::InvalidOperand("invalid bpf mod offset"),
            ),
            (
                emit_le(0xb7, 0, 0, 2, 1),
                Trap::InvalidOperand("invalid bpf movsx offset"),
            ),
            (
                emit_le(0xe7, 0, 0, 0, 0),
                Trap::IllegalInstruction("unsupported bpf alu64 opcode"),
            ),
            (
                emit_le(0xe5, 0, 0, 0, 0),
                Trap::IllegalInstruction("unsupported bpf jmp opcode"),
            ),
            (
                emit_le(0x85, 0, 0, 0, 99),
                Trap::Other("unknown bpf helper"),
            ),
            (
                emit_le(0x85, 0, 1, 0, 99),
                Trap::MemoryOutOfBounds("bpf jump out of bounds"),
            ),
            (
                emit_le(0x15, 0, 0, 99, 0),
                Trap::MemoryOutOfBounds("bpf jump out of bounds"),
            ),
            (
                emit_le(0x05, 0, 0, -5, 0),
                Trap::MemoryOutOfBounds("bpf jump out of bounds"),
            ),
            (
                emit_le(0x05, 0, 0, 10, 0),
                Trap::MemoryOutOfBounds("bpf jump out of bounds"),
            ),
        ];
        for &(insn, expected) in bad_cases {
            let mut vm = BpfVm::new_le(prog_le(&[insn]));
            assert_eq!(vm.run(5).reason, HaltReason::Trap(expected));
        }

        // Memory out-of-bounds read/write on both stack and linear memory
        let oob = HaltReason::Trap(Trap::MemoryOutOfBounds("bpf memory out of bounds"));
        let mut vm = BpfVm::new_le(prog_le(&[emit_le(0x79, 0, 10, 8, 0)]));
        assert_eq!(vm.run(5).reason, oob);

        let mut vm = BpfVm::new_le(prog_le(&[emit_le(0x7b, 10, 0, 8, 0)]));
        assert_eq!(vm.run(5).reason, oob);

        let mut vm = BpfVm::new_le(prog_le(&[emit_le(0x79, 0, 1, 0, 0)]));
        assert_eq!(vm.run(5).reason, oob);

        let mut vm = BpfVm::new_le(prog_le(&[emit_le(0x7b, 1, 0, 0, 0)]));
        assert_eq!(vm.run(5).reason, oob);

        // Address overflow paths in resolve_read_slice / resolve_write_slice
        let mut vm = BpfVm::new_le(prog_le(&[emit_le(0x79, 0, 1, 0, 0)]));
        vm.regs_mut()[1] = u64::MAX;
        assert_eq!(vm.run(5).reason, oob);

        let mut vm = BpfVm::new_le(prog_le(&[emit_le(0x7b, 1, 0, 0, 0)]));
        vm.regs_mut()[1] = u64::MAX;
        assert_eq!(vm.run(5).reason, oob);

        // Truncated LDDW at end of program
        let mut vm = BpfVm::new_le(prog_le(&[emit_le(0x18, 1, 0, 0, 0)]));
        assert_eq!(
            vm.run(5).reason,
            HaltReason::Trap(Trap::MemoryOutOfBounds("bpf pc out of bounds"))
        );
    }

    #[test]
    fn emulator_trait_contract() {
        fn const_helper(_: u64, _: u64, _: u64, _: u64, _: u64) -> u64 {
            99
        }

        let mut vm = BpfVm::new(Vec::new(), vec![0u8; 64], Endianness::Little);
        vm.register_helper(1, const_helper);
        let mut emu: Box<dyn Emulator> = Box::new(vm);

        assert_eq!(
            emu.target(),
            TargetSpec::new(Architecture::Bpf, Endianness::Little, PtrWidth::W64)
        );
        let be_emu: Box<dyn Emulator> = Box::new(BpfVm::new_be(Vec::new()));
        assert_eq!(
            be_emu.target(),
            TargetSpec::new(Architecture::Bpf, Endianness::Big, PtrWidth::W64)
        );
        assert_eq!(
            emu.register_names(),
            &[
                "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "pc"
            ]
        );
        assert_eq!(emu.pc(), 0);
        assert_eq!(emu.read_reg("r2"), Ok(64));
        assert_eq!(emu.read_reg("r10"), Ok(STACK_BASE + STACK_SIZE as u64));

        // PC alignment validation (8-byte slots)
        assert_eq!(
            emu.set_pc(4),
            Err(EmuError::UnalignedAddress { addr: 4, align: 8 })
        );
        assert_eq!(emu.set_pc(16), Ok(()));
        assert_eq!(emu.pc(), 16);

        // Register read/write (case-insensitive, full 64-bit)
        let big_val = 0xfedc_ba98_7654_3210;
        assert_eq!(emu.write_reg("R3", big_val), Ok(()));
        assert_eq!(emu.read_reg("r3"), Ok(big_val));
        assert_eq!(emu.write_reg("R10", 0x1000_0100), Ok(()));
        assert_eq!(emu.read_reg("r10"), Ok(0x1000_0100));
        assert_eq!(emu.write_reg("PC", 8), Ok(()));
        assert_eq!(emu.read_reg("pc"), Ok(8));
        assert_eq!(emu.read_reg("r11"), Err(EmuError::UnknownRegister));
        assert_eq!(emu.write_reg("r11", 0), Err(EmuError::UnknownRegister));

        // Code space alignment & growth via load_program
        assert_eq!(
            emu.write_space(MemorySpace::Code, 4, &[0; 8]),
            Err(EmuError::UnalignedAddress { addr: 4, align: 8 })
        );
        assert_eq!(
            emu.write_space(MemorySpace::Code, 0, &[0; 4]),
            Err(EmuError::UnalignedAddress { addr: 4, align: 8 })
        );
        let prog = prog_le(&[
            emit_le(0x85, 0, 0, 0, 1), // call helper 1 -> r0 = 99
            emit_le(0x95, 0, 0, 0, 0), // exit
        ]);
        assert_eq!(emu.load_program(0, &prog), Ok(()));
        // Overwriting within existing program buffer succeeds without resizing
        assert_eq!(
            emu.write_space(MemorySpace::Code, 0, &prog_le(&[emit_le(0x85, 0, 0, 0, 1)])),
            Ok(())
        );
        let mut code_buf = [0u8; 16];
        assert_eq!(emu.read_space(MemorySpace::Code, 0, &mut code_buf), Ok(()));
        assert_eq!(code_buf, prog.as_slice());

        // Data space: linear memory (0..64) and stack (STACK_BASE..STACK_BASE+STACK_SIZE)
        assert_eq!(emu.write_u64(8, 0x0102_0304_0506_0708), Ok(()));
        assert_eq!(emu.read_u64(8), Ok(0x0102_0304_0506_0708));
        assert_eq!(emu.write_u64(STACK_BASE + 16, 0xdead_beef), Ok(()));
        assert_eq!(emu.read_u64(STACK_BASE + 16), Ok(0xdead_beef));
        assert!(emu.read_u8(64).is_err());
        assert_eq!(
            emu.read_u8(STACK_BASE + STACK_SIZE as u64),
            Err(EmuError::MemoryOutOfBounds {
                space: MemorySpace::Data,
                addr: STACK_BASE + STACK_SIZE as u64,
                len: 1,
            })
        );
        assert_eq!(
            emu.write_u8(STACK_BASE + STACK_SIZE as u64, 0xff),
            Err(EmuError::MemoryOutOfBounds {
                space: MemorySpace::Data,
                addr: STACK_BASE + STACK_SIZE as u64,
                len: 1,
            })
        );

        // Reset restores ABI defaults while preserving program, memory, stack, and helpers
        emu.reset();
        assert_eq!(emu.pc(), 0);
        assert_eq!(emu.read_reg("r3"), Ok(0));
        assert_eq!(emu.read_reg("r1"), Ok(0));
        assert_eq!(emu.read_reg("r2"), Ok(64));
        assert_eq!(emu.read_reg("r10"), Ok(STACK_BASE + STACK_SIZE as u64));
        assert_eq!(emu.read_u64(8), Ok(0x0102_0304_0506_0708));
        assert_eq!(emu.read_u64(STACK_BASE + 16), Ok(0xdead_beef));

        // Step & run (helper still registered after reset)
        assert_eq!(emu.step(), StepStatus::Continue);
        assert_eq!(emu.read_reg("r0"), Ok(99));
        assert_eq!(emu.pc(), 8);
        assert_eq!(
            emu.run(5),
            RunResult {
                reason: HaltReason::Halted,
                steps: 1,
            }
        );
    }
}
