//! Architecture-neutral memory primitives shared across Stratum emulators.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use stratum_oir::Endianness;

use crate::{EmuError, MemorySpace, Trap};

/// Fixed 64 KiB flat RAM for 16-bit-addressed architectures.
///
/// Provides wrapping 16-bit byte/word helpers for CPU internals alongside bounds-checked
/// [`Ram64k::read_checked`] and [`Ram64k::write_checked`] methods for implementing
/// [`Emulator::read_space`](crate::Emulator::read_space) and
/// [`Emulator::write_space`](crate::Emulator::write_space).
#[derive(Clone, Debug)]
pub struct Ram64k {
    data: Box<[u8]>,
}

impl Default for Ram64k {
    fn default() -> Self {
        Self::new()
    }
}

impl Ram64k {
    /// Size in bytes of a 16-bit flat address space (64 KiB).
    pub const SIZE: usize = 65_536;

    /// Creates a zero-initialized 64 KiB flat RAM buffer.
    #[must_use]
    pub fn new() -> Self {
        Self {
            data: vec![0u8; Self::SIZE].into_boxed_slice(),
        }
    }

    /// Returns the backing 64 KiB byte slice.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    /// Returns a mutable reference to the backing 64 KiB byte slice.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.data
    }

    /// Reads one byte from `addr`.
    #[must_use]
    pub fn read_u8(&self, addr: u16) -> u8 {
        #[expect(
            clippy::indexing_slicing,
            reason = "u16 index is always in bounds of 65536-byte RAM"
        )]
        self.data[usize::from(addr)]
    }

    /// Writes `val` to `addr`.
    pub fn write_u8(&mut self, addr: u16, val: u8) {
        #[expect(
            clippy::indexing_slicing,
            reason = "u16 index is always in bounds of 65536-byte RAM"
        )]
        {
            self.data[usize::from(addr)] = val;
        }
    }

    /// Reads a little-endian 16-bit word from `addr` (wrapping at 64 KiB).
    #[must_use]
    pub fn read_le16(&self, addr: u16) -> u16 {
        u16::from_le_bytes([self.read_u8(addr), self.read_u8(addr.wrapping_add(1))])
    }

    /// Writes a little-endian 16-bit word to `addr` (wrapping at 64 KiB).
    pub fn write_le16(&mut self, addr: u16, val: u16) {
        let [lo, hi] = val.to_le_bytes();
        self.write_u8(addr, lo);
        self.write_u8(addr.wrapping_add(1), hi);
    }

    /// Reads a big-endian 16-bit word from `addr` (wrapping at 64 KiB).
    #[must_use]
    pub fn read_be16(&self, addr: u16) -> u16 {
        u16::from_be_bytes([self.read_u8(addr), self.read_u8(addr.wrapping_add(1))])
    }

    /// Writes a big-endian 16-bit word to `addr` (wrapping at 64 KiB).
    pub fn write_be16(&mut self, addr: u16, val: u16) {
        let [hi, lo] = val.to_be_bytes();
        self.write_u8(addr, hi);
        self.write_u8(addr.wrapping_add(1), lo);
    }

    /// Loads `bytes` starting at `addr`, wrapping at 64 KiB.
    pub fn load_wrapping(&mut self, addr: u16, bytes: &[u8]) {
        for (i, &byte) in bytes.iter().enumerate() {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "16-bit address space wraps"
            )]
            self.write_u8(addr.wrapping_add(i as u16), byte);
        }
    }

    /// Bounds-checked read into `buf` from `addr`.
    ///
    /// # Errors
    /// Returns [`EmuError::MemoryOutOfBounds`] if `addr..addr + buf.len()` exceeds 64 KiB.
    pub fn read_checked(
        &self,
        space: MemorySpace,
        addr: u64,
        buf: &mut [u8],
    ) -> Result<(), EmuError> {
        let range = checked_range(space, addr, buf.len(), self.data.len())?;
        let slice = self.data.get(range).ok_or(EmuError::MemoryOutOfBounds {
            space,
            addr,
            len: buf.len(),
        })?;
        buf.copy_from_slice(slice);
        Ok(())
    }

    /// Bounds-checked write of `data` starting at `addr`.
    ///
    /// # Errors
    /// Returns [`EmuError::MemoryOutOfBounds`] if `addr..addr + data.len()` exceeds 64 KiB.
    pub fn write_checked(
        &mut self,
        space: MemorySpace,
        addr: u64,
        data: &[u8],
    ) -> Result<(), EmuError> {
        let range = checked_range(space, addr, data.len(), self.data.len())?;
        let slice = self
            .data
            .get_mut(range)
            .ok_or(EmuError::MemoryOutOfBounds {
                space,
                addr,
                len: data.len(),
            })?;
        slice.copy_from_slice(data);
        Ok(())
    }
}

/// Bounds-checked linear byte memory with configurable [`Endianness`] (used by 32-bit cores).
///
/// CPU-facing `read_u*`/`write_u*` helpers return [`Trap::MemoryOutOfBounds`] on out-of-range
/// accesses, while host-facing [`LinearMemory::read_checked`] and
/// [`LinearMemory::write_checked`] return [`EmuError::MemoryOutOfBounds`].
#[derive(Clone, Debug)]
pub struct LinearMemory {
    data: Vec<u8>,
    endianness: Endianness,
}

impl LinearMemory {
    /// Creates a zero-initialized linear memory of `size` bytes with the given `endianness`.
    #[must_use]
    pub fn new(size: usize, endianness: Endianness) -> Self {
        Self {
            data: vec![0u8; size],
            endianness,
        }
    }

    /// Returns the total size in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.data.len()
    }

    /// Returns `true` if the memory region has zero length.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Returns the configured byte order.
    #[must_use]
    pub const fn endianness(&self) -> Endianness {
        self.endianness
    }

    /// Returns the backing byte slice.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    /// Returns a mutable reference to the backing byte slice.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.data
    }

    /// Reads one byte at `addr`.
    ///
    /// # Errors
    /// Returns [`Trap::MemoryOutOfBounds`] if `addr` is out of range.
    pub fn read_u8(&self, addr: u32) -> Result<u8, Trap> {
        self.data
            .get(addr as usize)
            .copied()
            .ok_or(Trap::MemoryOutOfBounds("memory address out of bounds"))
    }

    /// Reads a 16-bit word at `addr` using the configured endianness.
    ///
    /// # Errors
    /// Returns [`Trap::MemoryOutOfBounds`] if `addr..addr + 2` is out of range.
    pub fn read_u16(&self, addr: u32) -> Result<u16, Trap> {
        let start = addr as usize;
        let end = start
            .checked_add(2)
            .ok_or(Trap::MemoryOutOfBounds("memory address out of bounds"))?;
        let slice = self
            .data
            .get(start..end)
            .ok_or(Trap::MemoryOutOfBounds("memory address out of bounds"))?;
        #[expect(clippy::indexing_slicing, reason = "slice has length 2")]
        let bytes = [slice[0], slice[1]];
        Ok(match self.endianness {
            Endianness::Little => u16::from_le_bytes(bytes),
            Endianness::Big => u16::from_be_bytes(bytes),
        })
    }

    /// Reads a 32-bit word at `addr` using the configured endianness.
    ///
    /// # Errors
    /// Returns [`Trap::MemoryOutOfBounds`] if `addr..addr + 4` is out of range.
    pub fn read_u32(&self, addr: u32) -> Result<u32, Trap> {
        let start = addr as usize;
        let end = start
            .checked_add(4)
            .ok_or(Trap::MemoryOutOfBounds("memory address out of bounds"))?;
        let slice = self
            .data
            .get(start..end)
            .ok_or(Trap::MemoryOutOfBounds("memory address out of bounds"))?;
        #[expect(clippy::indexing_slicing, reason = "slice has length 4")]
        let bytes = [slice[0], slice[1], slice[2], slice[3]];
        Ok(match self.endianness {
            Endianness::Little => u32::from_le_bytes(bytes),
            Endianness::Big => u32::from_be_bytes(bytes),
        })
    }

    /// Writes one byte at `addr`.
    ///
    /// # Errors
    /// Returns [`Trap::MemoryOutOfBounds`] if `addr` is out of range.
    pub fn write_u8(&mut self, addr: u32, val: u8) -> Result<(), Trap> {
        let slot = self
            .data
            .get_mut(addr as usize)
            .ok_or(Trap::MemoryOutOfBounds("memory address out of bounds"))?;
        *slot = val;
        Ok(())
    }

    /// Writes a 16-bit word at `addr` using the configured endianness.
    ///
    /// # Errors
    /// Returns [`Trap::MemoryOutOfBounds`] if `addr..addr + 2` is out of range.
    pub fn write_u16(&mut self, addr: u32, val: u16) -> Result<(), Trap> {
        let start = addr as usize;
        let end = start
            .checked_add(2)
            .ok_or(Trap::MemoryOutOfBounds("memory address out of bounds"))?;
        let slot = self
            .data
            .get_mut(start..end)
            .ok_or(Trap::MemoryOutOfBounds("memory address out of bounds"))?;
        let bytes = match self.endianness {
            Endianness::Little => val.to_le_bytes(),
            Endianness::Big => val.to_be_bytes(),
        };
        slot.copy_from_slice(&bytes);
        Ok(())
    }

    /// Writes a 32-bit word at `addr` using the configured endianness.
    ///
    /// # Errors
    /// Returns [`Trap::MemoryOutOfBounds`] if `addr..addr + 4` is out of range.
    pub fn write_u32(&mut self, addr: u32, val: u32) -> Result<(), Trap> {
        let start = addr as usize;
        let end = start
            .checked_add(4)
            .ok_or(Trap::MemoryOutOfBounds("memory address out of bounds"))?;
        let slot = self
            .data
            .get_mut(start..end)
            .ok_or(Trap::MemoryOutOfBounds("memory address out of bounds"))?;
        let bytes = match self.endianness {
            Endianness::Little => val.to_le_bytes(),
            Endianness::Big => val.to_be_bytes(),
        };
        slot.copy_from_slice(&bytes);
        Ok(())
    }

    /// Bounds-checked read into `buf` from `addr`.
    ///
    /// # Errors
    /// Returns [`EmuError::MemoryOutOfBounds`] if `addr..addr + buf.len()` exceeds memory size.
    pub fn read_checked(
        &self,
        space: MemorySpace,
        addr: u64,
        buf: &mut [u8],
    ) -> Result<(), EmuError> {
        let range = checked_range(space, addr, buf.len(), self.data.len())?;
        let slice = self.data.get(range).ok_or(EmuError::MemoryOutOfBounds {
            space,
            addr,
            len: buf.len(),
        })?;
        buf.copy_from_slice(slice);
        Ok(())
    }

    /// Bounds-checked write of `data` starting at `addr`.
    ///
    /// # Errors
    /// Returns [`EmuError::MemoryOutOfBounds`] if `addr..addr + data.len()` exceeds memory size.
    pub fn write_checked(
        &mut self,
        space: MemorySpace,
        addr: u64,
        data: &[u8],
    ) -> Result<(), EmuError> {
        let range = checked_range(space, addr, data.len(), self.data.len())?;
        let slice = self
            .data
            .get_mut(range)
            .ok_or(EmuError::MemoryOutOfBounds {
                space,
                addr,
                len: data.len(),
            })?;
        slice.copy_from_slice(data);
        Ok(())
    }
}

/// Validates that `addr..addr + len` fits within a slice of `capacity` bytes.
///
/// # Errors
/// Returns [`EmuError::MemoryOutOfBounds`] on overflow or out-of-range access.
pub fn checked_range(
    space: MemorySpace,
    addr: u64,
    len: usize,
    capacity: usize,
) -> Result<core::ops::Range<usize>, EmuError> {
    let start = usize::try_from(addr)
        .ok()
        .ok_or(EmuError::MemoryOutOfBounds { space, addr, len })?;
    let end = start
        .checked_add(len)
        .ok_or(EmuError::MemoryOutOfBounds { space, addr, len })?;
    if end > capacity {
        return Err(EmuError::MemoryOutOfBounds { space, addr, len });
    }
    Ok(start..end)
}

/// Bounds-checked read from an arbitrary byte slice `backing`.
///
/// # Errors
/// Returns [`EmuError::MemoryOutOfBounds`] if `addr..addr + buf.len()` exceeds `backing.len()`.
pub fn read_slice_checked(
    backing: &[u8],
    space: MemorySpace,
    addr: u64,
    buf: &mut [u8],
) -> Result<(), EmuError> {
    let range = checked_range(space, addr, buf.len(), backing.len())?;
    let slice = backing.get(range).ok_or(EmuError::MemoryOutOfBounds {
        space,
        addr,
        len: buf.len(),
    })?;
    buf.copy_from_slice(slice);
    Ok(())
}

/// Bounds-checked write into an arbitrary mutable byte slice `backing`.
///
/// # Errors
/// Returns [`EmuError::MemoryOutOfBounds`] if `addr..addr + data.len()` exceeds `backing.len()`.
pub fn write_slice_checked(
    backing: &mut [u8],
    space: MemorySpace,
    addr: u64,
    data: &[u8],
) -> Result<(), EmuError> {
    let range = checked_range(space, addr, data.len(), backing.len())?;
    let slice = backing.get_mut(range).ok_or(EmuError::MemoryOutOfBounds {
        space,
        addr,
        len: data.len(),
    })?;
    slice.copy_from_slice(data);
    Ok(())
}
