//! Optional target [`DataLayout`] used for layout-dependent constant folding and interpretation.
//!
//! MIR itself keeps aggregate types, field projections, and `sizeof`/`alignof` symbolic so that
//! middle-end passes remain target-neutral. Supplying a [`DataLayout`] computes deterministic ABI
//! sizes, alignments, and struct/bit-field offsets for a concrete target profile.

use crate::alloc_prelude::Vec;
use crate::model::MirModule;
use crate::types::{FloatKind, IntBits, MirType, MirTypeId, StructField};
use stratum_utils::HashMap;

/// Target byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Endian {
    /// Least-significant byte first.
    Little,
    /// Most-significant byte first.
    Big,
}

impl Endian {
    /// Canonical lowercase textual name (`"little"` or `"big"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Little => "little",
            Self::Big => "big",
        }
    }
}

/// Bit-field placement inside a [`MirType::Struct`] computed by [`DataLayout::bitfield_layout`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BitFieldLayout {
    /// Byte offset of the storage unit from the start of the struct.
    pub unit_offset: u64,
    /// Size in bytes of the backing integer storage unit.
    pub unit_bytes: u64,
    /// Bit offset from the least-significant bit of the storage unit.
    pub bit_offset: u32,
    /// Width of the bit-field in bits.
    pub bit_width: u32,
}

/// Cached `(checked_byte_size, align)` results keyed by [`MirTypeId`] for sharing layout
/// computations across deep aggregate traversals without `O(D^2)` recomputation.
pub(crate) type LayoutSizeMemo = HashMap<MirTypeId, (Option<u128>, u64)>;

/// Target ABI data layout rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DataLayout {
    /// Target endianness.
    pub endian: Endian,
    /// Pointer size in bytes (`1`, `2`, `4`, or `8`).
    pub pointer_bytes: u8,
    /// Pointer alignment in bytes (power of two).
    pub pointer_align: u8,
    /// Maximum natural alignment for scalar integer types (e.g. `8` on LP64, `4` on i386).
    pub max_int_align: u8,
    /// Alignment of `f128` in bytes.
    pub f128_align: u8,
}

impl DataLayout {
    /// Standard 64-bit Unix / System V LP64 little-endian layout (`x86_64`, AArch64, RISC-V 64).
    #[must_use]
    pub const fn lp64() -> Self {
        Self {
            endian: Endian::Little,
            pointer_bytes: 8,
            pointer_align: 8,
            max_int_align: 8,
            f128_align: 16,
        }
    }

    /// 64-bit big-endian LP64 layout (`s390x`, SPARC64, `PowerPC64` BE).
    #[must_use]
    pub const fn lp64_be() -> Self {
        Self {
            endian: Endian::Big,
            pointer_bytes: 8,
            pointer_align: 8,
            max_int_align: 8,
            f128_align: 16,
        }
    }

    /// 64-bit Windows LLP64 little-endian layout.
    #[must_use]
    pub const fn llp64() -> Self {
        Self::lp64()
    }

    /// Standard 32-bit little-endian ILP32 layout (ARM32, RISC-V 32, Wasm32).
    #[must_use]
    pub const fn ilp32() -> Self {
        Self {
            endian: Endian::Little,
            pointer_bytes: 4,
            pointer_align: 4,
            max_int_align: 8,
            f128_align: 16,
        }
    }

    /// 32-bit x86 (i386 System V) layout where 64-bit scalars have 4-byte alignment.
    #[must_use]
    pub const fn ilp32_x86() -> Self {
        Self {
            endian: Endian::Little,
            pointer_bytes: 4,
            pointer_align: 4,
            max_int_align: 4,
            f128_align: 16,
        }
    }

    /// 32-bit big-endian ILP32 layout (MIPS BE, `PowerPC32`, SPARC32).
    #[must_use]
    pub const fn ilp32_be() -> Self {
        Self {
            endian: Endian::Big,
            pointer_bytes: 4,
            pointer_align: 4,
            max_int_align: 8,
            f128_align: 16,
        }
    }

    /// Compact 16-bit little-endian layout (AVR, MSP430).
    #[must_use]
    pub const fn avr16() -> Self {
        Self {
            endian: Endian::Little,
            pointer_bytes: 2,
            pointer_align: 1,
            max_int_align: 1,
            f128_align: 1,
        }
    }

    /// Parses a named layout preset (`"lp64"`, `"lp64-be"`, `"llp64"`, `"ilp32"`, `"ilp32-x86"`,
    /// `"ilp32-be"`, `"avr16"`).
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "lp64" => Some(Self::lp64()),
            "lp64-be" => Some(Self::lp64_be()),
            "llp64" => Some(Self::llp64()),
            "ilp32" => Some(Self::ilp32()),
            "ilp32-x86" => Some(Self::ilp32_x86()),
            "ilp32-be" => Some(Self::ilp32_be()),
            "avr16" => Some(Self::avr16()),
            _ => None,
        }
    }

    /// Returns `true` if all layout parameters are structurally valid (`pointer_bytes` in
    /// `{1, 2, 4, 8}`, all alignments non-zero powers of two, `pointer_align <= pointer_bytes`,
    /// and `f128_align <= 16`).
    #[must_use]
    pub const fn is_valid(self) -> bool {
        matches!(self.pointer_bytes, 1 | 2 | 4 | 8)
            && self.pointer_align.is_power_of_two()
            && self.pointer_align <= self.pointer_bytes
            && self.max_int_align.is_power_of_two()
            && self.f128_align.is_power_of_two()
            && self.f128_align <= 16
    }

    /// Worst-case upper-bound layout covering all valid [`DataLayout`] configurations.
    ///
    /// Every type's size, alignment, array stride, and struct field offset under any layout
    /// satisfying [`Self::is_valid`] is less than or equal to the value computed under this
    /// layout, making it sound for target-neutral overflow checks when `module.data_layout()`
    /// is `None`.
    #[must_use]
    pub const fn worst_case_upper_bound() -> Self {
        Self {
            endian: Endian::Little,
            pointer_bytes: 8,
            pointer_align: 8,
            max_int_align: 128,
            f128_align: 16,
        }
    }

    /// Converts this MIR target layout into the corresponding [`stratum_hir::ResolveLayout`].
    #[must_use]
    pub const fn hir_resolve_layout(self) -> stratum_hir::ResolveLayout {
        stratum_hir::ResolveLayout {
            pointer_bytes: self.pointer_bytes,
            pointer_align: self.pointer_align,
            max_int_align: self.max_int_align,
            f128_align: self.f128_align,
            int_width: if self.pointer_bytes <= 2 {
                stratum_hir::IntWidth::W16
            } else {
                stratum_hir::IntWidth::W32
            },
        }
    }

    /// Converts this MIR target layout into the corresponding [`stratum_hir::ResolveLayout`],
    /// preserving any explicit target C `int` width recorded on `hir`.
    #[must_use]
    pub const fn hir_resolve_layout_for(
        self,
        hir: &stratum_hir::HirContext,
    ) -> stratum_hir::ResolveLayout {
        let mut rl = self.hir_resolve_layout();
        if let Some(int_width) = hir.int_width() {
            rl.int_width = int_width;
        }
        rl
    }

    /// Returns the integer bit width corresponding to a pointer on this layout.
    #[must_use]
    pub const fn pointer_int_bits(self) -> IntBits {
        match self.pointer_bytes {
            1 => IntBits::I8,
            2 => IntBits::I16,
            4 => IntBits::I32,
            _ => IntBits::I64,
        }
    }

    /// Computes the ABI size in bytes of `ty` (saturating at `u64::MAX` on overflow).
    #[must_use]
    pub fn size_of(self, module: &MirModule, ty: MirTypeId) -> u64 {
        self.size_and_align_u128(module, ty)
            .0
            .map_or(u64::MAX, sat_u64)
    }

    /// Computes the ABI size in bytes of `ty`, returning `None` if `ty` is out of bounds or the
    /// size exceeds `u64::MAX`.
    #[must_use]
    pub fn checked_size_of(self, module: &MirModule, ty: MirTypeId) -> Option<u64> {
        let _ = module.get_ty(ty)?;
        self.size_and_align_u128(module, ty)
            .0
            .and_then(|s| u64::try_from(s).ok())
    }

    /// Computes the ABI alignment in bytes of `ty` (always `>= 1`).
    #[must_use]
    pub fn align_of(self, module: &MirModule, ty: MirTypeId) -> u64 {
        self.size_and_align_u128(module, ty).1
    }

    /// Computes the byte offset of `field_index` inside a [`MirType::Struct`] or
    /// [`MirType::Union`].
    #[must_use]
    pub fn field_offset(
        self,
        module: &MirModule,
        record_ty: MirTypeId,
        field_index: usize,
    ) -> Option<u64> {
        match module.get_ty(record_ty)? {
            MirType::Struct { fields, packed, .. } => {
                if field_index >= fields.len() {
                    return None;
                }
                let layout = self.struct_layout(module, fields, *packed);
                layout.offsets.get(field_index).copied().flatten()
            }
            MirType::Union { fields, .. } => (field_index < fields.len()).then_some(0),
            _ => None,
        }
    }

    /// Returns the bit-field placement for `field_index` if that field is a bit-field inside a
    /// [`MirType::Struct`] or [`MirType::Union`].
    #[must_use]
    pub fn bitfield_layout(
        self,
        module: &MirModule,
        record_ty: MirTypeId,
        field_index: usize,
    ) -> Option<BitFieldLayout> {
        match module.get_ty(record_ty)? {
            MirType::Struct { fields, packed, .. } => {
                let layout = self.struct_layout(module, fields, *packed);
                layout.bitfields.get(field_index).copied().flatten()
            }
            MirType::Union { fields, .. } => self.union_bitfield_layout(fields, field_index),
            _ => None,
        }
    }

    /// Computes the ABI size in bytes of `ty`, reusing `memo` across calls.
    #[must_use]
    pub(crate) fn checked_size_of_with_memo(
        self,
        module: &MirModule,
        ty: MirTypeId,
        memo: &mut LayoutSizeMemo,
    ) -> Option<u64> {
        let _ = module.get_ty(ty)?;
        if !memo.contains_key(&ty) {
            self.populate_size_and_align_memo(module, &[ty], memo);
        }
        memo.get(&ty)
            .copied()
            .and_then(|(sz, _)| sz)
            .and_then(|s| u64::try_from(s).ok())
    }

    /// Computes the ABI stride (size rounded up to alignment) in bytes of `ty`, reusing `memo`
    /// across calls.
    #[must_use]
    pub(crate) fn checked_stride_of_with_memo(
        self,
        module: &MirModule,
        ty: MirTypeId,
        memo: &mut LayoutSizeMemo,
    ) -> Option<u64> {
        let _ = module.get_ty(ty)?;
        if !memo.contains_key(&ty) {
            self.populate_size_and_align_memo(module, &[ty], memo);
        }
        let (sz, align) = memo.get(&ty).copied().unwrap_or((Some(0), 1));
        sz.and_then(|s| checked_align_up_u128(s, u128::from(align.max(1))))
            .and_then(|s| u64::try_from(s).ok())
    }

    /// Returns the bit-field placement for `field_index`, reusing `memo` across calls.
    #[must_use]
    pub(crate) fn bitfield_layout_with_memo(
        self,
        module: &MirModule,
        record_ty: MirTypeId,
        field_index: usize,
        memo: &mut LayoutSizeMemo,
    ) -> Option<BitFieldLayout> {
        match module.get_ty(record_ty)? {
            MirType::Struct { fields, packed, .. } => {
                let layout = self.struct_layout_with_memo(module, fields, *packed, memo);
                layout.bitfields.get(field_index).copied().flatten()
            }
            MirType::Union { fields, .. } => self.union_bitfield_layout(fields, field_index),
            _ => None,
        }
    }

    fn union_bitfield_layout(
        self,
        fields: &[StructField],
        field_index: usize,
    ) -> Option<BitFieldLayout> {
        let field = fields.get(field_index)?;
        let bit_width = field.bit_width?;
        if bit_width == 0 {
            return Some(BitFieldLayout {
                unit_offset: 0,
                unit_bytes: 0,
                bit_offset: 0,
                bit_width: 0,
            });
        }
        let span_bytes = bit_width.div_ceil(8);
        let unit_bits = span_bytes.saturating_mul(8);
        let bit_offset = match self.endian {
            Endian::Little => 0,
            Endian::Big => unit_bits.saturating_sub(bit_width),
        };
        Some(BitFieldLayout {
            unit_offset: 0,
            unit_bytes: u64::from(span_bytes),
            bit_offset,
            bit_width,
        })
    }

    /// Computes all field offsets and bit-field descriptors for a [`MirType::Struct`] in one
    /// memoized pass.
    #[must_use]
    pub(crate) fn struct_layout(
        self,
        module: &MirModule,
        fields: &[StructField],
        packed: bool,
    ) -> StructLayout {
        let mut memo = LayoutSizeMemo::default();
        self.struct_layout_with_memo(module, fields, packed, &mut memo)
    }

    /// Computes all field offsets and bit-field descriptors for a [`MirType::Struct`], reusing
    /// `memo` across calls.
    #[must_use]
    pub(crate) fn struct_layout_with_memo(
        self,
        module: &MirModule,
        fields: &[StructField],
        packed: bool,
        memo: &mut LayoutSizeMemo,
    ) -> StructLayout {
        for field in fields {
            if !memo.contains_key(&field.ty) {
                self.populate_size_and_align_memo(module, &[field.ty], memo);
            }
        }
        let mut layout = StructLayout {
            offsets: Vec::with_capacity(fields.len()),
            bitfields: Vec::with_capacity(fields.len()),
        };
        let _ = self.compute_struct_layout_from_memo(fields, packed, memo, Some(&mut layout));
        layout
    }

    fn size_and_align_u128(self, module: &MirModule, ty: MirTypeId) -> (Option<u128>, u64) {
        let mut memo = HashMap::default();
        self.populate_size_and_align_memo(module, &[ty], &mut memo);
        memo.get(&ty).copied().unwrap_or((Some(0), 1))
    }

    fn populate_size_and_align_memo(
        self,
        module: &MirModule,
        roots: &[MirTypeId],
        memo: &mut HashMap<MirTypeId, (Option<u128>, u64)>,
    ) {
        let mut stack: Vec<(MirTypeId, usize)> = Vec::new();
        for &root in roots {
            if memo.contains_key(&root) {
                continue;
            }
            memo.insert(root, (Some(0), 1));
            stack.push((root, 0));
            while let Some((tid, idx)) = stack.last_mut() {
                let next_child = match module.get_ty(*tid) {
                    Some(MirType::Vector { elem, .. } | MirType::Array { elem, .. })
                        if *idx == 0 =>
                    {
                        *idx = 1;
                        Some(*elem)
                    }
                    Some(MirType::Struct { fields, .. } | MirType::Union { fields, .. }) => {
                        if let Some(field) = fields.get(*idx) {
                            *idx += 1;
                            Some(field.ty)
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                if let Some(child) = next_child {
                    if !memo.contains_key(&child) {
                        memo.insert(child, (Some(0), 1));
                        stack.push((child, 0));
                    }
                } else {
                    let done = *tid;
                    let _ = stack.pop();
                    let res = self.compute_type_size_and_align_from_memo(module, done, memo);
                    memo.insert(done, res);
                }
            }
        }
    }

    fn compute_type_size_and_align_from_memo(
        self,
        module: &MirModule,
        ty: MirTypeId,
        memo: &HashMap<MirTypeId, (Option<u128>, u64)>,
    ) -> (Option<u128>, u64) {
        let Some(ty_data) = module.get_ty(ty) else {
            return (Some(0), 1);
        };
        let max_int = u64::from(self.max_int_align.max(1));
        match ty_data {
            MirType::Void | MirType::Func { .. } => (Some(0), 1),
            MirType::Ptr => (
                Some(u128::from(self.pointer_bytes)),
                u64::from(self.pointer_align.max(1)),
            ),
            MirType::Int(bits) => {
                let sz = scalar_int_bytes(*bits);
                (Some(u128::from(sz)), sz.min(max_int).max(1))
            }
            MirType::Float(kind) => {
                let sz = kind.byte_size();
                let align = match kind {
                    FloatKind::F32 => 4_u64.min(max_int).max(1),
                    FloatKind::F64 => 8_u64.min(max_int).max(1),
                    FloatKind::F128 => u64::from(self.f128_align.max(1)),
                };
                (Some(u128::from(sz)), align)
            }
            MirType::Vector { elem, lanes } => {
                let (elem_size, _) = memo.get(elem).copied().unwrap_or((Some(0), 1));
                let total = elem_size.and_then(|es| es.checked_mul(u128::from(*lanes)));
                let align = total
                    .map_or(16, |t| sat_u64(t).min(16))
                    .next_power_of_two()
                    .max(1);
                let aligned = total.and_then(|t| checked_align_up_u128(t, u128::from(align)));
                (aligned, align)
            }
            MirType::Array { elem, len } => {
                let (elem_size, elem_align) = memo.get(elem).copied().unwrap_or((Some(0), 1));
                let total = elem_size
                    .and_then(|es| checked_align_up_u128(es, u128::from(elem_align)))
                    .and_then(|stride| stride.checked_mul(u128::from(*len)));
                (total, elem_align)
            }
            MirType::Struct { fields, packed, .. } => {
                self.compute_struct_layout_from_memo(fields, *packed, memo, None)
            }
            MirType::Union { fields, .. } => {
                let mut max_size: Option<u128> = Some(0);
                let mut max_align = 1_u64;
                for field in fields {
                    let (fs, fa) = memo.get(&field.ty).copied().unwrap_or((Some(0), 1));
                    let eff_size = match (field.name, field.bit_width) {
                        (None, Some(bw)) => Some(u128::from(bw.div_ceil(8))),
                        _ => fs,
                    };
                    max_size = match (max_size, eff_size) {
                        (Some(m), Some(es)) => Some(m.max(es)),
                        _ => None,
                    };
                    if (field.bit_width.is_none() || field.name.is_some()) && fa > max_align {
                        max_align = fa;
                    }
                }
                (
                    max_size.and_then(|m| checked_align_up_u128(m, u128::from(max_align))),
                    max_align,
                )
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "checked u128 struct and bit-field layout preserves exact ABI placement and rejects overflowing offsets"
    )]
    fn compute_struct_layout_from_memo(
        self,
        fields: &[StructField],
        packed: bool,
        memo: &HashMap<MirTypeId, (Option<u128>, u64)>,
        mut out: Option<&mut StructLayout>,
    ) -> (Option<u128>, u64) {
        let mut bit_cursor: Option<u128> = Some(0);
        let mut max_align = 1_u64;

        for field in fields {
            let (f_size, f_nat_align) = memo.get(&field.ty).copied().unwrap_or((Some(0), 1));
            let f_align = if packed { 1 } else { f_nat_align };

            if let Some(bw) = field.bit_width {
                if field.name.is_some() && f_align > max_align {
                    max_align = f_align;
                }
                if bw == 0 {
                    // Per SysV/Clang/GCC ABI, a zero-width bit-field aligns the cursor to the
                    // field type's natural alignment even inside a packed struct, and occupies
                    // zero storage bits/bytes.
                    let align_bits = u128::from(f_nat_align).checked_mul(8);
                    bit_cursor = bit_cursor
                        .and_then(|c| align_bits.and_then(|ab| checked_align_up_u128(c, ab)));
                    let byte_off = bit_cursor.and_then(|c| u64::try_from(c / 8).ok());
                    if let Some(sl) = out.as_deref_mut() {
                        sl.offsets.push(byte_off);
                        sl.bitfields
                            .push(byte_off.map(|unit_offset| BitFieldLayout {
                                unit_offset,
                                unit_bytes: 0,
                                bit_offset: 0,
                                bit_width: 0,
                            }));
                    }
                    continue;
                }
                let unit_bits = f_size.and_then(|s| s.max(1).checked_mul(8));
                if !packed {
                    let align_bits = u128::from(f_nat_align.max(1)).checked_mul(8);
                    bit_cursor = bit_cursor.and_then(|c| {
                        let ub = unit_bits?;
                        let ab = align_bits?;
                        let used = (c % ab).checked_add(u128::from(bw));
                        if used.is_none_or(|u| u > ub) {
                            checked_align_up_u128(c, ab)
                        } else {
                            Some(c)
                        }
                    });
                }
                let start_bit_opt = bit_cursor;
                let end_bit_opt = start_bit_opt.and_then(|s| s.checked_add(u128::from(bw) - 1));
                bit_cursor = start_bit_opt.and_then(|s| s.checked_add(u128::from(bw)));
                if let Some(sl) = out.as_deref_mut() {
                    let bf_entry =
                        start_bit_opt
                            .zip(end_bit_opt)
                            .and_then(|(start_bit, end_bit)| {
                                let start_byte = start_bit / 8;
                                let end_byte = end_bit / 8;
                                let span_bytes =
                                    end_byte.checked_sub(start_byte)?.checked_add(1)?;
                                let unit_offset = u64::try_from(start_byte).ok()?;
                                let unit_bytes = u64::try_from(span_bytes).ok()?;
                                let _ = unit_offset.checked_add(unit_bytes)?;
                                let bit_in_byte = u32::try_from(start_bit % 8).ok()?;
                                let span_bits = u32::try_from(span_bytes).ok()?.checked_mul(8)?;
                                if bit_in_byte.checked_add(bw)? > span_bits {
                                    return None;
                                }
                                let bit_offset = match self.endian {
                                    Endian::Little => bit_in_byte,
                                    Endian::Big => {
                                        span_bits.checked_sub(bit_in_byte.checked_add(bw)?)?
                                    }
                                };
                                Some((
                                    unit_offset,
                                    BitFieldLayout {
                                        unit_offset,
                                        unit_bytes,
                                        bit_offset,
                                        bit_width: bw,
                                    },
                                ))
                            });
                    if let Some((unit_offset, bf)) = bf_entry {
                        sl.offsets.push(Some(unit_offset));
                        sl.bitfields.push(Some(bf));
                    } else {
                        sl.offsets.push(None);
                        sl.bitfields.push(None);
                    }
                }
            } else {
                if f_align > max_align {
                    max_align = f_align;
                }
                let byte_off_u128 = bit_cursor
                    .and_then(|c| checked_align_up_u128(c.div_ceil(8), u128::from(f_align)));
                let byte_off = byte_off_u128.and_then(|o| u64::try_from(o).ok());
                if let Some(sl) = out.as_deref_mut() {
                    sl.offsets.push(byte_off);
                    sl.bitfields.push(None);
                }
                bit_cursor = byte_off_u128
                    .and_then(|o| f_size.and_then(|fs| o.checked_add(fs)))
                    .and_then(|end_bytes| end_bytes.checked_mul(8));
            }
        }
        let size =
            bit_cursor.and_then(|c| checked_align_up_u128(c.div_ceil(8), u128::from(max_align)));
        (size, max_align)
    }
}

impl Default for DataLayout {
    fn default() -> Self {
        Self::lp64()
    }
}

pub(crate) struct StructLayout {
    pub(crate) offsets: Vec<Option<u64>>,
    pub(crate) bitfields: Vec<Option<BitFieldLayout>>,
}

const fn scalar_int_bytes(bits: IntBits) -> u64 {
    let raw = bits.byte_size();
    if raw <= 1 {
        1
    } else if raw <= 2 {
        2
    } else if raw <= 4 {
        4
    } else if raw <= 8 {
        8
    } else {
        16
    }
}

fn sat_u64(v: u128) -> u64 {
    u64::try_from(v).unwrap_or(u64::MAX)
}

const fn checked_align_up_u128(value: u128, align: u128) -> Option<u128> {
    if align <= 1 {
        Some(value)
    } else {
        let rem = value % align;
        if rem == 0 {
            Some(value)
        } else {
            value.checked_add(align - rem)
        }
    }
}

/// Rounds `value` up to the next multiple of `align` (`align >= 1`), returning `None` on `u64`
/// overflow.
#[must_use]
pub const fn checked_align_up(value: u64, align: u64) -> Option<u64> {
    if align <= 1 {
        Some(value)
    } else {
        let rem = value % align;
        if rem == 0 {
            Some(value)
        } else {
            value.checked_add(align - rem)
        }
    }
}

/// Rounds `value` up to the next multiple of `align` (`align >= 1`), clamping to the largest
/// aligned `u64` on overflow.
#[must_use]
pub const fn align_up(value: u64, align: u64) -> u64 {
    if align <= 1 {
        value
    } else {
        let rem = value % align;
        if rem == 0 {
            value
        } else if let Some(aligned) = value.checked_add(align - rem) {
            aligned
        } else {
            value - rem
        }
    }
}
