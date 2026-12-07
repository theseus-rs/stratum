//! The symmetric read/write seam every executable format implements.

use crate::alloc_prelude::*;
use crate::error::Result;
use crate::model::ObjectModule;

/// The contract a concrete container format fulfils to join the object pipeline.
///
/// `OirBridge` is the binary-end mirror of the frontend's `HirBridge`: [`read`](Self::read)
/// is the convergence direction (format bytes → neutral [`ObjectModule`]) and
/// [`write`](Self::write) is the emit direction (neutral [`ObjectModule`] → format bytes).
///
/// Implementors are typically zero-sized markers (e.g. `ELF`, `MachO`, `PE`, `WASM`) that build
/// on [`ByteReader`](crate::ByteReader) and [`ByteWriter`](crate::ByteWriter); the format is the
/// type while all payload and [`FormatFacts`](crate::FormatFacts) live inside the
/// [`ObjectModule`].
///
/// # Examples
///
/// ```
/// use stratum_oir::{BinaryFormat, ByteReader, ByteWriter, Endianness, Error, ObjectModule, OirBridge, Result, TargetSpec};
///
/// struct StubFormat;
///
/// impl OirBridge for StubFormat {
///     fn read(&self, bytes: &[u8]) -> Result<ObjectModule> {
///         let mut reader = ByteReader::new(bytes, Endianness::Little);
///         if reader.read_bytes(4)? != b"STUB" {
///             return Err(Error::BadMagic);
///         }
///         let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
///         module.set_entry(reader.read_u64()?);
///         Ok(module)
///     }
///
///     fn write(&self, module: &ObjectModule) -> Result<Vec<u8>> {
///         let mut writer = ByteWriter::new(Endianness::Little);
///         writer.write_bytes(b"STUB");
///         writer.write_u64(module.entry().unwrap_or(0));
///         writer.finish()
///     }
/// }
///
/// let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
/// module.set_entry(0x1000);
/// let encoded = StubFormat.write(&module).unwrap();
/// let decoded = StubFormat.read(&encoded).unwrap();
/// assert_eq!(decoded.entry(), Some(0x1000));
/// ```
pub trait OirBridge {
    /// Parses `bytes` into a neutral [`ObjectModule`].
    ///
    /// # Errors
    ///
    /// Returns an error if `bytes` are not a valid image of this format.
    fn read(&self, bytes: &[u8]) -> Result<ObjectModule>;

    /// Serializes `module` into this format's byte encoding.
    ///
    /// # Errors
    ///
    /// Returns an error if `module` cannot be represented in this format.
    fn write(&self, module: &ObjectModule) -> Result<Vec<u8>>;
}
