//! Common object-safe [`Emulator`] trait and [`MemorySpace`] selector.

use core::fmt;

use stratum_oir::{Endianness, TargetSpec};

use crate::{EmuError, HaltReason, RunResult, StepStatus};

/// Logical address space targeted by [`Emulator::read_space`] and [`Emulator::write_space`].
///
/// Von Neumann architectures map both [`Code`](Self::Code) and [`Data`](Self::Data) to unified
/// RAM, whereas Harvard architectures and segmented VMs route them to distinct backing stores.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MemorySpace {
    /// Executable program / instruction store (flash, ROM, code space, or unified RAM).
    Code,
    /// Data store (SRAM, XDATA, IRAM, linear memory, or unified RAM).
    Data,
}

impl fmt::Display for MemorySpace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Code => f.write_str("code"),
            Self::Data => f.write_str("data"),
        }
    }
}

/// Common object-safe interface implemented by all in-process Stratum CPU and VM emulators.
///
/// All addresses exposed through this trait ([`pc`](Self::pc), [`set_pc`](Self::set_pc),
/// [`read_space`](Self::read_space), [`write_space`](Self::write_space), and convenience helpers)
/// are normalized byte addresses (`u64`), even on word- or slot-addressed architectures such as
/// AVR (2-byte aligned) and eBPF (8-byte aligned).
///
/// Implementors supply target metadata ([`TargetSpec`]), register access, [`MemorySpace`] I/O,
/// single-instruction [`step`](Self::step) returning [`StepStatus`], and [`reset`](Self::reset);
/// bounded execution ([`run`](Self::run) returning [`RunResult`] / [`HaltReason`]), program
/// loading ([`load_program`](Self::load_program)), and endianness-aware integer accessors are
/// provided by default.
pub trait Emulator: fmt::Debug {
    /// Returns the target specification (architecture, endianness, and pointer width).
    fn target(&self) -> TargetSpec;

    /// Returns the current program counter as a byte address.
    fn pc(&self) -> u64;

    /// Sets the program counter to a byte address.
    ///
    /// # Errors
    /// Returns [`EmuError::ValueOutOfRange`] if `addr` exceeds the architecture's address width,
    /// or [`EmuError::UnalignedAddress`] if `addr` violates instruction alignment requirements.
    fn set_pc(&mut self, addr: u64) -> Result<(), EmuError>;

    /// Returns the canonical lowercase names of all inspectable registers.
    fn register_names(&self) -> &'static [&'static str];

    /// Reads an architectural register by name (case-insensitive).
    ///
    /// # Errors
    /// Returns [`EmuError::UnknownRegister`] if `name` is not recognized.
    fn read_reg(&self, name: &str) -> Result<u64, EmuError>;

    /// Writes an architectural register by name (case-insensitive).
    ///
    /// # Errors
    /// Returns [`EmuError::UnknownRegister`] if `name` is not recognized, or
    /// [`EmuError::ValueOutOfRange`] if `value` does not fit the register's bit width.
    fn write_reg(&mut self, name: &str, value: u64) -> Result<(), EmuError>;

    /// Reads bytes from `space` starting at byte address `addr` into `buf`.
    ///
    /// # Errors
    /// Returns [`EmuError::MemoryOutOfBounds`], [`EmuError::UnalignedAddress`], or
    /// [`EmuError::UnsupportedSpace`] if the read cannot be satisfied.
    fn read_space(&self, space: MemorySpace, addr: u64, buf: &mut [u8]) -> Result<(), EmuError>;

    /// Writes `data` into `space` starting at byte address `addr`.
    ///
    /// # Errors
    /// Returns [`EmuError::MemoryOutOfBounds`], [`EmuError::UnalignedAddress`], or
    /// [`EmuError::UnsupportedSpace`] if the write cannot be satisfied.
    fn write_space(&mut self, space: MemorySpace, addr: u64, data: &[u8]) -> Result<(), EmuError>;

    /// Executes a single instruction and returns its [`StepStatus`].
    fn step(&mut self) -> StepStatus;

    /// Performs an architectural CPU reset: resets registers, flags, PC, SP, and call stack
    /// to power-on defaults while preserving loaded code and memory.
    fn reset(&mut self);

    /// Executes up to `max_steps` instructions until halted, trapped, or budget exhausted.
    fn run(&mut self, max_steps: usize) -> RunResult {
        let mut steps = 0;
        while steps < max_steps {
            steps += 1;
            match self.step() {
                StepStatus::Continue => {}
                StepStatus::Halted => {
                    return RunResult {
                        reason: HaltReason::Halted,
                        steps,
                    };
                }
                StepStatus::Trap(trap) => {
                    return RunResult {
                        reason: HaltReason::Trap(trap),
                        steps,
                    };
                }
            }
        }
        RunResult {
            reason: HaltReason::StepLimit,
            steps,
        }
    }

    /// Loads program bytes into [`MemorySpace::Code`] starting at byte address `addr`.
    ///
    /// # Errors
    /// Propagates any [`EmuError`] returned by [`Self::write_space`].
    fn load_program(&mut self, addr: u64, bytes: &[u8]) -> Result<(), EmuError> {
        self.write_space(MemorySpace::Code, addr, bytes)
    }

    /// Reads bytes from [`MemorySpace::Data`] starting at byte address `addr`.
    ///
    /// # Errors
    /// Propagates any [`EmuError`] returned by [`Self::read_space`].
    fn read_mem(&self, addr: u64, buf: &mut [u8]) -> Result<(), EmuError> {
        self.read_space(MemorySpace::Data, addr, buf)
    }

    /// Writes bytes to [`MemorySpace::Data`] starting at byte address `addr`.
    ///
    /// # Errors
    /// Propagates any [`EmuError`] returned by [`Self::write_space`].
    fn write_mem(&mut self, addr: u64, data: &[u8]) -> Result<(), EmuError> {
        self.write_space(MemorySpace::Data, addr, data)
    }

    /// Reads a single byte from [`MemorySpace::Data`] at `addr`.
    ///
    /// # Errors
    /// Propagates any [`EmuError`] returned by [`Self::read_mem`].
    fn read_u8(&self, addr: u64) -> Result<u8, EmuError> {
        let mut buf = [0u8; 1];
        self.read_mem(addr, &mut buf)?;
        Ok(buf[0])
    }

    /// Writes a single byte to [`MemorySpace::Data`] at `addr`.
    ///
    /// # Errors
    /// Propagates any [`EmuError`] returned by [`Self::write_mem`].
    fn write_u8(&mut self, addr: u64, value: u8) -> Result<(), EmuError> {
        self.write_mem(addr, &[value])
    }

    /// Reads a 16-bit integer from [`MemorySpace::Data`] using `self.target().endian`.
    ///
    /// # Errors
    /// Propagates any [`EmuError`] returned by [`Self::read_mem`].
    fn read_u16(&self, addr: u64) -> Result<u16, EmuError> {
        let mut buf = [0u8; 2];
        self.read_mem(addr, &mut buf)?;
        Ok(match self.target().endian {
            Endianness::Little => u16::from_le_bytes(buf),
            Endianness::Big => u16::from_be_bytes(buf),
        })
    }

    /// Writes a 16-bit integer to [`MemorySpace::Data`] using `self.target().endian`.
    ///
    /// # Errors
    /// Propagates any [`EmuError`] returned by [`Self::write_mem`].
    fn write_u16(&mut self, addr: u64, value: u16) -> Result<(), EmuError> {
        let bytes = match self.target().endian {
            Endianness::Little => value.to_le_bytes(),
            Endianness::Big => value.to_be_bytes(),
        };
        self.write_mem(addr, &bytes)
    }

    /// Reads a 32-bit integer from [`MemorySpace::Data`] using `self.target().endian`.
    ///
    /// # Errors
    /// Propagates any [`EmuError`] returned by [`Self::read_mem`].
    fn read_u32(&self, addr: u64) -> Result<u32, EmuError> {
        let mut buf = [0u8; 4];
        self.read_mem(addr, &mut buf)?;
        Ok(match self.target().endian {
            Endianness::Little => u32::from_le_bytes(buf),
            Endianness::Big => u32::from_be_bytes(buf),
        })
    }

    /// Writes a 32-bit integer to [`MemorySpace::Data`] using `self.target().endian`.
    ///
    /// # Errors
    /// Propagates any [`EmuError`] returned by [`Self::write_mem`].
    fn write_u32(&mut self, addr: u64, value: u32) -> Result<(), EmuError> {
        let bytes = match self.target().endian {
            Endianness::Little => value.to_le_bytes(),
            Endianness::Big => value.to_be_bytes(),
        };
        self.write_mem(addr, &bytes)
    }

    /// Reads a 64-bit integer from [`MemorySpace::Data`] using `self.target().endian`.
    ///
    /// # Errors
    /// Propagates any [`EmuError`] returned by [`Self::read_mem`].
    fn read_u64(&self, addr: u64) -> Result<u64, EmuError> {
        let mut buf = [0u8; 8];
        self.read_mem(addr, &mut buf)?;
        Ok(match self.target().endian {
            Endianness::Little => u64::from_le_bytes(buf),
            Endianness::Big => u64::from_be_bytes(buf),
        })
    }

    /// Writes a 64-bit integer to [`MemorySpace::Data`] using `self.target().endian`.
    ///
    /// # Errors
    /// Propagates any [`EmuError`] returned by [`Self::write_mem`].
    fn write_u64(&mut self, addr: u64, value: u64) -> Result<(), EmuError> {
        let bytes = match self.target().endian {
            Endianness::Little => value.to_le_bytes(),
            Endianness::Big => value.to_be_bytes(),
        };
        self.write_mem(addr, &bytes)
    }
}
