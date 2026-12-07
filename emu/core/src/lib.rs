#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod emulator;
mod error;
mod memory;

pub use emulator::{Emulator, MemorySpace};
pub use error::{
    EmuError, HaltReason, RunResult, StepStatus, Trap, checked_bits, checked_u8, checked_u16,
    checked_u32,
};
pub use memory::{LinearMemory, Ram64k, checked_range, read_slice_checked, write_slice_checked};
pub use stratum_oir::{Architecture, Endianness, PtrWidth, TargetSpec};

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::format;

    use super::*;

    #[derive(Debug)]
    struct DummyEmu {
        target: TargetSpec,
        pc: u64,
        r0: u8,
        ram: Ram64k,
    }

    impl DummyEmu {
        fn new(endianness: Endianness) -> Self {
            Self {
                target: TargetSpec::new(Architecture::Mos6502, endianness, PtrWidth::W16),
                pc: 0,
                r0: 0,
                ram: Ram64k::new(),
            }
        }
    }

    impl Emulator for DummyEmu {
        fn target(&self) -> TargetSpec {
            self.target
        }

        fn pc(&self) -> u64 {
            self.pc
        }

        fn set_pc(&mut self, addr: u64) -> Result<(), EmuError> {
            self.pc = u64::from(checked_u16(addr)?);
            Ok(())
        }

        fn register_names(&self) -> &'static [&'static str] {
            &["r0", "pc"]
        }

        fn read_reg(&self, name: &str) -> Result<u64, EmuError> {
            if name.eq_ignore_ascii_case("r0") {
                Ok(u64::from(self.r0))
            } else if name.eq_ignore_ascii_case("pc") {
                Ok(self.pc)
            } else {
                Err(EmuError::UnknownRegister)
            }
        }

        fn write_reg(&mut self, name: &str, value: u64) -> Result<(), EmuError> {
            if name.eq_ignore_ascii_case("r0") {
                self.r0 = checked_u8(value)?;
                Ok(())
            } else if name.eq_ignore_ascii_case("pc") {
                self.set_pc(value)
            } else {
                Err(EmuError::UnknownRegister)
            }
        }

        fn read_space(
            &self,
            space: MemorySpace,
            addr: u64,
            buf: &mut [u8],
        ) -> Result<(), EmuError> {
            self.ram.read_checked(space, addr, buf)
        }

        fn write_space(
            &mut self,
            space: MemorySpace,
            addr: u64,
            data: &[u8],
        ) -> Result<(), EmuError> {
            self.ram.write_checked(space, addr, data)
        }

        fn step(&mut self) -> StepStatus {
            let Ok(op) = self.read_u8(self.pc) else {
                return StepStatus::Trap(Trap::MemoryOutOfBounds("pc out of bounds"));
            };
            self.pc += 1;
            match op {
                0x00 => StepStatus::Halted,
                0x01 => {
                    self.r0 = self.r0.wrapping_add(1);
                    StepStatus::Continue
                }
                _ => StepStatus::Trap(Trap::IllegalInstruction("bad opcode")),
            }
        }

        fn reset(&mut self) {
            self.pc = 0;
            self.r0 = 0;
        }
    }

    #[test]
    fn dyn_emulator_run_memory_and_registers() {
        let mut emu: Box<dyn Emulator> = Box::new(DummyEmu::new(Endianness::Little));
        assert_eq!(emu.load_program(0x0100, &[0x01, 0x01, 0x00]), Ok(()));
        assert_eq!(emu.set_pc(0x0100), Ok(()));

        let res = emu.run(10);
        assert_eq!(
            res,
            RunResult {
                reason: HaltReason::Halted,
                steps: 3,
            }
        );
        assert_eq!(emu.register_names(), &["r0", "pc"]);
        assert_eq!(emu.read_reg("R0"), Ok(2));
        assert_eq!(emu.read_reg("pc"), Ok(0x0103));
        assert_eq!(emu.write_reg("r0", 5), Ok(()));
        assert_eq!(emu.read_reg("r0"), Ok(5));
        assert_eq!(emu.write_reg("pc", 0x0100), Ok(()));
        assert_eq!(emu.pc(), 0x0100);
        assert_eq!(emu.write_reg("nope", 0), Err(EmuError::UnknownRegister));
        assert_eq!(
            emu.write_reg("r0", 0x100),
            Err(EmuError::ValueOutOfRange {
                value: 0x100,
                max: 0xff
            })
        );
        assert_eq!(emu.read_reg("nope"), Err(EmuError::UnknownRegister));

        // Reset preserves loaded code and zeroes CPU state
        emu.reset();
        assert_eq!(emu.pc(), 0);
        assert_eq!(emu.read_reg("r0"), Ok(0));
        assert_eq!(emu.set_pc(0x0100), Ok(()));
        assert_eq!(
            emu.run(1),
            RunResult {
                reason: HaltReason::StepLimit,
                steps: 1
            }
        );

        // Trap propagation (illegal opcode and PC out of bounds)
        assert_eq!(emu.load_program(0x0200, &[0xff]), Ok(()));
        assert_eq!(emu.set_pc(0x0200), Ok(()));
        assert_eq!(
            emu.run(5),
            RunResult {
                reason: HaltReason::Trap(Trap::IllegalInstruction("bad opcode")),
                steps: 1,
            }
        );
        assert_eq!(emu.load_program(0xffff, &[0x01]), Ok(()));
        assert_eq!(emu.set_pc(0xffff), Ok(()));
        assert_eq!(
            emu.run(5),
            RunResult {
                reason: HaltReason::Trap(Trap::MemoryOutOfBounds("pc out of bounds")),
                steps: 2,
            }
        );

        // Endianness-aware typed helpers (LE and BE)
        assert_eq!(emu.write_u16(0x0300, 0x1234), Ok(()));
        assert_eq!(emu.read_u16(0x0300), Ok(0x1234));
        assert_eq!(emu.write_u32(0x0310, 0x1234_5678), Ok(()));
        assert_eq!(emu.read_u32(0x0310), Ok(0x1234_5678));
        assert_eq!(emu.write_u64(0x0320, 0x0102_0304_0506_0708), Ok(()));
        assert_eq!(emu.read_u64(0x0320), Ok(0x0102_0304_0506_0708));

        let mut be = DummyEmu::new(Endianness::Big);
        assert_eq!(be.write_u16(0x0010, 0x1234), Ok(()));
        assert_eq!(be.read_u8(0x0010), Ok(0x12));
        assert_eq!(be.read_u16(0x0010), Ok(0x1234));
        assert_eq!(be.write_u32(0x0020, 0x1234_5678), Ok(()));
        assert_eq!(be.read_u32(0x0020), Ok(0x1234_5678));
        assert_eq!(be.write_u64(0x0030, 0x0102_0304_0506_0708), Ok(()));
        assert_eq!(be.read_u64(0x0030), Ok(0x0102_0304_0506_0708));
    }

    #[test]
    fn memory_primitives_and_error_display() {
        let mut ram = Ram64k::default();
        ram.write_le16(0xffff, 0xabcd);
        assert_eq!(ram.read_le16(0xffff), 0xabcd);
        ram.write_be16(0x0010, 0x1234);
        assert_eq!(ram.read_be16(0x0010), 0x1234);
        assert_eq!(ram.as_slice().len(), Ram64k::SIZE);
        for first in ram.as_mut_slice().iter_mut().take(1) {
            *first = 0x55;
        }
        assert_eq!(ram.read_u8(0), 0x55);
        ram.load_wrapping(0xffff, &[0xde, 0xad]);
        assert_eq!(ram.read_u8(0xffff), 0xde);
        assert_eq!(ram.read_u8(0x0000), 0xad);

        let mut lin = LinearMemory::new(16, Endianness::Big);
        assert_eq!(lin.len(), 16);
        assert!(!lin.is_empty());
        assert_eq!(lin.endianness(), Endianness::Big);
        assert_eq!(lin.as_slice().len(), 16);
        for first in lin.as_mut_slice().iter_mut().take(1) {
            *first = 0x99;
        }
        assert_eq!(lin.as_slice().first(), Some(&0x99));
        assert_eq!(lin.write_u8(0, 0xaa), Ok(()));
        assert_eq!(lin.read_u8(0), Ok(0xaa));
        assert_eq!(lin.write_u16(2, 0x1234), Ok(()));
        assert_eq!(lin.read_u16(2), Ok(0x1234));
        assert_eq!(lin.write_u32(4, 0xdead_beef), Ok(()));
        assert_eq!(lin.read_u32(4), Ok(0xdead_beef));
        assert!(lin.read_u32(14).is_err());
        assert_eq!(
            lin.write_checked(MemorySpace::Data, 8, &[0x10, 0x20, 0x30, 0x40]),
            Ok(())
        );
        let mut lin_buf = [0u8; 4];
        assert_eq!(lin.read_checked(MemorySpace::Data, 8, &mut lin_buf), Ok(()));
        assert_eq!(lin_buf, [0x10, 0x20, 0x30, 0x40]);
        assert!(lin.write_checked(MemorySpace::Data, 14, &[0; 4]).is_err());
        assert!(
            lin.read_checked(MemorySpace::Data, 14, &mut lin_buf)
                .is_err()
        );

        let mut le_lin = LinearMemory::new(8, Endianness::Little);
        assert_eq!(le_lin.write_u16(0, 0x1234), Ok(()));
        assert_eq!(le_lin.read_u16(0), Ok(0x1234));
        assert_eq!(le_lin.write_u32(4, 0x1122_3344), Ok(()));
        assert_eq!(le_lin.read_u32(4), Ok(0x1122_3344));

        assert_eq!(checked_u8(0xff), Ok(0xff));
        assert!(checked_u8(0x100).is_err());
        assert_eq!(checked_u16(0xffff), Ok(0xffff));
        assert!(checked_u16(0x1_0000).is_err());
        assert_eq!(checked_u32(0xffff_ffff), Ok(0xffff_ffff));
        assert!(checked_u32(0x1_0000_0000).is_err());
        assert_eq!(checked_bits(0xfff, 12), Ok(0xfff));
        assert!(checked_bits(0x1000, 12).is_err());
        assert_eq!(checked_bits(u64::MAX, 64), Ok(u64::MAX));

        assert!(format!("{}", Trap::IllegalInstruction("x")).contains("illegal"));
        assert!(format!("{}", Trap::MemoryOutOfBounds("x")).contains("bounds"));
        assert!(format!("{}", Trap::DivisionByZero("x")).contains("zero"));
        assert!(format!("{}", Trap::StackError("x")).contains("stack"));
        assert!(format!("{}", Trap::InvalidOperand("x")).contains("operand"));
        assert!(format!("{}", Trap::Other("x")).contains("trap"));
        assert_eq!(Trap::Other("hi").message(), "hi");

        assert!(format!("{}", EmuError::UnknownRegister).contains("register"));
        assert!(
            format!(
                "{}",
                EmuError::ValueOutOfRange {
                    value: 0x100,
                    max: 0xff,
                }
            )
            .contains("exceeds maximum")
        );
        assert!(format!("{}", EmuError::UnsupportedSpace(MemorySpace::Code)).contains("code"));
        assert!(
            format!("{}", EmuError::UnalignedAddress { addr: 3, align: 2 }).contains("aligned")
        );
        assert!(
            format!(
                "{}",
                EmuError::MemoryOutOfBounds {
                    space: MemorySpace::Data,
                    addr: 4,
                    len: 2,
                }
            )
            .contains("data")
        );
    }
}
