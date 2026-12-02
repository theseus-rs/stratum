#!/usr/bin/env python3
"""Generate the CR16C codec table from the neutral clean-room assignment manifest."""

from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
MANIFEST = ROOT / "be/asm/cr16/tests/cr16c-v3.1-assignments.tsv"

CONDITIONS = [
    "eq", "ne", "cs", "cc", "hi", "ls", "gt", "le",
    "fs", "fc", "lo", "hs", "lt", "ge", "always", "uc",
]
PROCESSOR_REGISTERS = [
    "dbs", "dsr", "dcrl", "dcrh", "car0l", "car0h", "car1l", "car1h",
    "cfg", "psr", "intbasel", "intbaseh", "ispl", "isph", "uspl", "usph",
]
DOUBLE_PROCESSOR_REGISTERS = [
    "dbs", "dsr", "dcr", "", "car0", "", "car1", "",
    "cfg", "psr", "intbase", "", "isp", "", "usp", "",
]
DOUBLE_PROCESSOR_ALLOWED = [0, 1, 2, 4, 6, 8, 9, 10, 12, 14]
SHORT_IMMEDIATE_ALLOWED = [*range(0, 9), 10, *range(12, 16)]


@dataclass(frozen=True)
class Parameter:
    width: int
    role: str
    mode: str


@dataclass(frozen=True)
class Row:
    key: str
    pattern: str
    label: str
    parameters: tuple[Parameter, ...]
    format: str
    words: int


@dataclass(frozen=True)
class Slot:
    number: int
    capacity: int
    slices: tuple[tuple[int, int, int], ...]


@dataclass(frozen=True)
class Operand:
    kind: str
    slices: tuple[tuple[int, int, int], ...]
    signed: bool = False
    scale: int = 1
    bias: int = 0
    minimum: int | None = None
    maximum: int | None = None
    allowed: tuple[int, ...] = ()
    names: tuple[str, ...] = ()
    prefix: str = ""
    register_class: str | None = None
    memory: bool = False


@dataclass(frozen=True)
class ConcreteForm:
    mnemonic: str
    source_key: str
    size: int
    mask: int
    value: int
    operands: tuple[Operand, ...]


def parse_manifest(raw: bytes) -> list[Row]:
    rows: list[Row] = []
    for line in raw.decode("utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        columns = line.split("\t")
        if len(columns) != 5:
            raise ValueError(f"malformed manifest row: {line}")
        pattern, label, parameter_text, format_name, words_text = columns
        if len(pattern) != 16 or set(pattern) - {"0", "1", "x"}:
            raise ValueError(f"invalid first-word pattern: {pattern}")
        parameters: list[Parameter] = []
        if parameter_text != "-":
            tokens = parameter_text.split()
            if len(tokens) % 3:
                raise ValueError(f"malformed parameter triples: {line}")
            for index in range(0, len(tokens), 3):
                parameters.append(
                    Parameter(int(tokens[index]), tokens[index + 1], tokens[index + 2])
                )
        if "/" in words_text and format_name != "15/16":
            raise ValueError(f"unexpected alternative word count: {line}")
        rows.append(
            Row(
                key=line,
                pattern=pattern,
                label=label,
                parameters=tuple(parameters),
                format=format_name,
                words=int(words_text.split("/")[0]),
            )
        )
    if len(rows) != 270:
        raise ValueError(f"expected 270 assignment rows, found {len(rows)}")
    return rows


def contiguous(instruction_lsb: int, width: int) -> tuple[tuple[int, int, int], ...]:
    return ((instruction_lsb, 0, width),)


def slots(format_name: str) -> tuple[Slot, ...]:
    layouts: dict[str, tuple[Slot, ...]] = {
        "1": tuple(Slot(index + 1, 4, contiguous(16 + index * 4, 4)) for index in range(4)),
        "2": (
            Slot(1, 4, contiguous(16, 4)),
            Slot(2, 4, contiguous(20, 4)),
            Slot(3, 20, ((32, 0, 16), (24, 16, 4))),
            Slot(4, 4, contiguous(28, 4)),
        ),
        "3": (
            Slot(1, 24, ((32, 0, 16), (24, 16, 4), (16, 20, 4))),
            Slot(2, 4, contiguous(20, 4)),
            Slot(4, 4, contiguous(28, 4)),
        ),
        "3a": (
            Slot(1, 23, ((33, 0, 15), (24, 15, 4), (16, 19, 4))),
            Slot(2, 4, contiguous(20, 4)),
            Slot(4, 4, contiguous(28, 4)),
        ),
        "4": (),
        "5": (Slot(1, 23, ((17, 0, 15), (0, 15, 8))),),
        "6": (Slot(1, 3, contiguous(0, 3)),),
        "7": (Slot(1, 20, ((16, 0, 16), (0, 16, 4))), Slot(2, 3, contiguous(4, 3))),
        "8": (
            Slot(1, 20, ((16, 0, 16), (0, 16, 4))),
            Slot(2, 3, contiguous(4, 3)),
            Slot(3, 1, contiguous(7, 1)),
        ),
        "9": (Slot(1, 4, contiguous(0, 4)), Slot(2, 3, contiguous(4, 3))),
        "10": (
            Slot(1, 4, contiguous(0, 4)),
            Slot(2, 3, contiguous(4, 3)),
            Slot(3, 16, contiguous(16, 16)),
        ),
        "11": (Slot(1, 4, contiguous(0, 4)),),
        "12": (Slot(1, 20, ((16, 0, 16), (0, 16, 4))), Slot(2, 4, contiguous(4, 4))),
        "13": (
            Slot(1, 20, ((16, 0, 16), (0, 16, 4))),
            Slot(2, 4, contiguous(4, 4)),
            Slot(3, 1, contiguous(8, 1)),
        ),
        "14": (
            Slot(1, 4, contiguous(0, 4)),
            Slot(2, 3, contiguous(4, 3)),
            Slot(3, 1, contiguous(7, 1)),
        ),
        "15": (Slot(1, 4, contiguous(0, 4)), Slot(2, 4, contiguous(4, 4))),
        "16": (
            Slot(1, 4, contiguous(0, 4)),
            Slot(2, 4, contiguous(4, 4)),
            Slot(3, 16, contiguous(16, 16)),
        ),
        "17": (
            Slot(1, 4, contiguous(0, 4)),
            Slot(2, 4, contiguous(20, 4)),
            Slot(3, 14, ((16, 0, 4), (4, 4, 2), (30, 6, 2), (24, 8, 6))),
        ),
        "18": tuple(Slot(index + 1, 4, contiguous(index * 4, 4)) for index in range(3)),
        "19": (
            Slot(1, 4, contiguous(0, 4)),
            Slot(2, 4, contiguous(4, 4)),
            Slot(3, 4, contiguous(8, 4)),
            Slot(4, 16, contiguous(16, 16)),
        ),
        "20": (Slot(1, 4, contiguous(0, 4)), Slot(2, 5, contiguous(4, 5))),
        "21": (Slot(1, 8, ((0, 0, 4), (8, 4, 4))), Slot(2, 4, contiguous(4, 4))),
        "22": (
            Slot(1, 8, ((0, 0, 4), (8, 4, 4))),
            Slot(2, 4, contiguous(4, 4)),
            Slot(3, 15, contiguous(17, 15)),
        ),
        "23": (Slot(1, 4, contiguous(0, 4)), Slot(2, 32, contiguous(16, 32))),
    }
    try:
        return layouts[format_name]
    except KeyError as error:
        raise ValueError(f"unknown CR16 format {format_name}") from error


def parameter_slot_assignments(row: Row, format_name: str) -> tuple[tuple[Parameter, Slot], ...]:
    pattern_mask, _ = pattern_mask_value(row.pattern)
    available = slots(format_name)
    best: tuple[int, tuple[tuple[Parameter, Slot], ...]] | None = None

    def search(parameter_index: int, slot_index: int, chosen: list[tuple[Parameter, Slot]], score: int) -> None:
        nonlocal best
        if parameter_index == len(row.parameters):
            candidate = (score, tuple(chosen))
            if best is None or candidate[0] > best[0]:
                best = candidate
            return
        parameter = row.parameters[parameter_index]
        remaining = len(row.parameters) - parameter_index - 1
        for index in range(slot_index, len(available)):
            slot = available[index]
            conceptual_width = parameter.width
            fixed_by_pattern = bits_mask(slot.slices) & ~pattern_mask == 0
            compatible = conceptual_width <= slot.capacity or (
                format_name in {"3a", "22"} and conceptual_width == slot.capacity + 1
            )
            if (
                not compatible
                or (fixed_by_pattern and parameter.role not in {"ope", "res"})
                or len(available) - index - 1 < remaining
            ):
                continue
            preference = slot.number * (100 if parameter.role == "ope" else -1)
            chosen.append((parameter, slot))
            search(parameter_index + 1, index + 1, chosen, score + preference)
            chosen.pop()

    search(0, 0, [], 0)
    if best is None:
        raise ValueError(f"cannot assign {row.label} parameters to format {format_name}")
    return best[1]


def pattern_mask_value(pattern: str) -> tuple[int, int]:
    mask = 0
    value = 0
    for index, character in enumerate(pattern):
        bit = 15 - index
        if character != "x":
            mask |= 1 << bit
            if character == "1":
                value |= 1 << bit
    return mask, value


def bits_mask(slices: tuple[tuple[int, int, int], ...]) -> int:
    result = 0
    for instruction_lsb, _, width in slices:
        result |= ((1 << width) - 1) << instruction_lsb
    return result


def trim_slices(slot: Slot, width: int, format_name: str) -> tuple[tuple[int, int, int], ...]:
    if format_name in {"3a", "22"} and width == slot.capacity + 1:
        return slot.slices
    remaining = width
    output: list[tuple[int, int, int]] = []
    for instruction_lsb, value_lsb, slice_width in slot.slices:
        if remaining <= value_lsb:
            continue
        used = min(slice_width, remaining - value_lsb)
        output.append((instruction_lsb, value_lsb, used))
    if sum(width for _, _, width in output) != width:
        raise ValueError(f"cannot trim slot p{slot.number} to {width} bits")
    return tuple(output)


def parse_fixed(mode: str) -> int:
    return int(mode, 16 if any(character in "abcdefABCDEF" for character in mode) else 10)


def canonical_mnemonic(label: str) -> str:
    if label.startswith("cinv ["):
        suffix = label.removeprefix("cinv [").removesuffix("]").replace(",", "")
        return f"cinv.{suffix}"
    return label.split()[0].lower()


def register_properties(mode: str) -> tuple[str, str, tuple[str, ...], tuple[int, ...], int]:
    plain = mode.strip("()")
    if plain == "reg":
        return "r", "gpr", (), (), 0
    if plain in {"rp", "rp*2"}:
        return "rp", "gpr-pair", (), (), 0
    if plain == "prp":
        return "prp", "pair-or-reduced", (), (), 0
    if plain == "rrp":
        return "rrp", "reduced-pair", (), (), 0
    if plain == "rs":
        return "r", "gpr", (), (), 12
    if plain == "pr":
        return "", "processor", tuple(PROCESSOR_REGISTERS), (), 0
    if plain == "prd":
        return (
            "",
            "processor-pair",
            tuple(DOUBLE_PROCESSOR_REGISTERS),
            tuple(DOUBLE_PROCESSOR_ALLOWED),
            0,
        )
    raise ValueError(f"unknown CR16 register mode {mode}")


def operand_for(row: Row, parameter: Parameter, slices_: tuple[tuple[int, int, int], ...], variant: str) -> Operand:
    mode = parameter.mode
    if mode in {"reg", "rp", "rp*2", "pr", "prd", "rs"}:
        prefix, register_class, names, allowed, bias = register_properties(mode)
        return Operand(
            kind="Register",
            slices=slices_,
            bias=bias,
            allowed=allowed,
            names=names,
            prefix=prefix,
            register_class=register_class,
        )
    if mode in {"(reg)", "(rp)", "(prp)", "(rrp)"}:
        prefix, register_class, names, allowed, bias = register_properties(mode)
        return Operand(
            kind="Memory",
            slices=slices_,
            bias=bias,
            allowed=allowed,
            names=names,
            prefix=prefix,
            register_class=register_class,
            memory=True,
        )
    if parameter.role == "cond":
        return Operand(
            kind="ConditionCode",
            slices=slices_,
            allowed=tuple(range(16)),
            names=tuple(CONDITIONS),
        )
    if mode in {"disp", "disp*2", "disp*2+", "abs"}:
        if mode == "disp*2+":
            return Operand(kind="Expression", slices=slices_, scale=2, bias=2, minimum=2, maximum=32)
        if mode == "disp*2":
            return Operand(kind="Expression", slices=slices_, signed=True, scale=2)
        if mode == "disp" and "-disp20" in row.label:
            return Operand(
                kind="Expression",
                slices=slices_,
                scale=-1,
                minimum=-(1 << parameter.width),
                maximum=-1,
            )
        return Operand(kind="Expression", slices=slices_)
    if mode != "imm":
        raise ValueError(f"unknown CR16 operand mode {mode} in {row.label}")
    if variant == "short-normal" and parameter.width == 4 and parameter.role == "src":
        return Operand(
            kind="Immediate",
            slices=slices_,
            allowed=tuple(SHORT_IMMEDIATE_ALLOWED),
        )
    if variant == "short-minus-one" and parameter.width == 4 and parameter.role == "src":
        return Operand(kind="Immediate", slices=(), allowed=(-1,))
    if parameter.role == "count" and "(right -)" in row.label:
        return Operand(
            kind="Immediate",
            slices=slices_,
            scale=-1,
            minimum=-((1 << parameter.width) - 1),
            maximum=0,
        )
    logical = canonical_mnemonic(row.label).rstrip(".") in {"andb", "andw", "andd", "orb", "orw", "ord", "xorb", "xorw", "xord"}
    signed = parameter.width in {16, 32} and not logical
    return Operand(kind="Immediate", slices=slices_, signed=signed)


def add_fixed(mask: int, value: int, slices_: tuple[tuple[int, int, int], ...], fixed: int) -> tuple[int, int]:
    for instruction_lsb, value_lsb, width in slices_:
        part_mask = ((1 << width) - 1) << instruction_lsb
        part_value = ((fixed >> value_lsb) & ((1 << width) - 1)) << instruction_lsb
        if mask & part_mask and value & part_mask != part_value:
            raise ValueError("conflicting fixed CR16 field")
        mask |= part_mask
        value = (value & ~part_mask) | part_value
    return mask, value


def concrete(row: Row, format_name: str, words: int, variant: str) -> ConcreteForm:
    mask, value = pattern_mask_value(row.pattern)
    format_slots = slots(format_name)
    assignments = parameter_slot_assignments(row, format_name)
    assigned_numbers = {slot.number for _, slot in assignments}
    operands: list[Operand] = []

    if format_name == "3a":
        mask |= 1 << 32
    elif format_name == "5":
        mask |= 1 << 16
    elif format_name == "22":
        mask |= 1 << 16

    for slot in format_slots:
        if slot.number not in assigned_numbers:
            if variant == "long" and slot.number == 3:
                continue
            mask |= bits_mask(slot.slices)

    for parameter, slot in assignments:
        slices_ = trim_slices(slot, parameter.width, format_name)
        unused = bits_mask(slot.slices) & ~bits_mask(slices_)
        mask |= unused
        if parameter.role in {"ope", "res"}:
            fixed = 0 if parameter.role == "res" else parse_fixed(parameter.mode)
            mask, value = add_fixed(mask, value, slices_, fixed)
            continue
        if variant == "short-minus-one" and parameter.mode == "imm" and parameter.role == "src":
            mask, value = add_fixed(mask, value, slices_, 9)
            operands.append(operand_for(row, parameter, (), variant))
            continue
        if variant == "long" and parameter.mode == "imm" and parameter.role == "src":
            short_slot = next(candidate for candidate in format_slots if candidate.number == slot.number)
            mask, value = add_fixed(mask, value, short_slot.slices, 11)
            long_slices = contiguous(16, 16)
            operands.append(operand_for(row, replace(parameter, width=16), long_slices, variant))
            continue
        operands.append(operand_for(row, parameter, slices_, variant))

    full_mask = (1 << (words * 16)) - 1
    occupied = mask
    for operand in operands:
        operand_mask = bits_mask(operand.slices)
        if occupied & operand_mask:
            raise ValueError(f"overlapping fields in {row.label} ({variant})")
        occupied |= operand_mask
    if occupied != full_mask:
        missing = full_mask & ~occupied
        raise ValueError(f"unaccounted bits 0x{missing:x} in {row.label} format {format_name}")
    if value & ~mask:
        raise ValueError(f"value outside mask in {row.label}")
    return ConcreteForm(
        mnemonic=canonical_mnemonic(row.label),
        source_key=row.key,
        size=words * 2,
        mask=mask,
        value=value,
        operands=tuple(operands),
    )


def expand(rows: list[Row]) -> list[ConcreteForm]:
    forms: list[ConcreteForm] = []
    for row in rows:
        if row.format == "15/16":
            forms.append(concrete(row, "15", 1, "short-normal"))
            forms.append(concrete(row, "15", 1, "short-minus-one"))
            forms.append(concrete(row, "16", 2, "long"))
        else:
            forms.append(concrete(row, row.format, row.words, "normal"))
    if len(forms) != 320:
        raise ValueError(f"expected 320 concrete CR16 forms, found {len(forms)}")
    return forms


def rust_string(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def rust_array(values: tuple[int, ...]) -> str:
    return "&[" + ", ".join(str(value) for value in values) + "]"


def rust_names(values: tuple[str, ...]) -> str:
    return "&[" + ", ".join(rust_string(value) for value in values) + "]"


def operand_rust(operand: Operand) -> str:
    parts = ["OperandCodec {", f"kind: OperandKind::{operand.kind},"]
    if operand.memory:
        parts.extend(["value: None,", "memory_base: Some(ValueCodec {"])
    else:
        parts.extend(["value: Some(ValueCodec {"])
    slices = ", ".join(
        f"BitSlice {{ instruction_lsb: {instruction_lsb}, value_lsb: {value_lsb}, width: {width} }}"
        for instruction_lsb, value_lsb, width in operand.slices
    )
    parts.extend(
        [
            f"slices: &[{slices}],",
            f"signed: {str(operand.signed).lower()},",
            f"scale: {operand.scale},",
            f"bias: {operand.bias},",
            f"minimum: {'None' if operand.minimum is None else f'Some({operand.minimum})'},",
            f"maximum: {'None' if operand.maximum is None else f'Some({operand.maximum})'},",
            f"allowed: {rust_array(operand.allowed)},",
            f"names: {rust_names(operand.names)},",
            f"register_prefix: {rust_string(operand.prefix)},",
        ]
    )
    class_value = "None" if operand.register_class is None else f"Some({rust_string(operand.register_class)})"
    parts.extend([f"register_class: {class_value},", "}),"])
    if operand.memory:
        parts.extend(
            [
                "memory_index: None,",
                "memory_displacement: None,",
                "memory_scale: 1,",
            ]
        )
    else:
        parts.extend(
            [
                "memory_base: None,",
                "memory_index: None,",
                "memory_displacement: None,",
                "memory_scale: 0,",
            ]
        )
    parts.append("}")
    return " ".join(parts)


def main() -> None:
    raw = MANIFEST.read_bytes()
    rows = parse_manifest(raw)
    forms = expand(rows)

    print("//! Generated neutral CR16C instruction-form table; do not edit by hand.")
    print("//!")
    print("//! Source: tests/cr16c-v3.1-assignments.tsv")
    print(f"//! Source SHA-256: {hashlib.sha256(raw).hexdigest()}")
    print()
    print("#![expect(")
    print("    clippy::unreadable_literal,")
    print('    reason = "generated masks retain reviewed bit positions"')
    print(")]")
    print()
    print("use stratum_asm::{")
    print("    BitSlice, CodecEndianness, CodecInstructionDef, OperandCodec, OperandKind, ValueCodec,")
    print("};")
    print()
    print("#[cfg(test)]")
    print(f"pub(super) const MANUAL_ROWS: usize = {len(rows)};")
    print(f"pub(super) const STRUCTURED_FORMS: usize = {len(forms) + 1};")
    print("#[cfg(test)]")
    print("pub(super) const MANUAL_ROW_KEYS: &[&str] = &[")
    for row in rows:
        print(f"    {rust_string(row.key)},")
    print("];")
    print()

    print("const NOP_OPERANDS: &[OperandCodec] = &[];")
    for index, form in enumerate(forms, start=2):
        operands = ", ".join(operand_rust(operand) for operand in form.operands)
        print("#[rustfmt::skip]")
        print(f"const FORM_{index}_OPERANDS: &[OperandCodec] = &[{operands}];")
        print()

    print("#[rustfmt::skip]")
    print("pub(super) const FORMS: &[CodecInstructionDef] = &[")
    print('    CodecInstructionDef { opcode: 1, mnemonic: "nop", size: 2, endian: CodecEndianness::Little, mask: 0xffff, value: 0x2c00, operands: NOP_OPERANDS, mode: None, features: &[] },')
    for index, form in enumerate(forms, start=2):
        print(
            "    CodecInstructionDef { "
            f"opcode: {index}, mnemonic: {rust_string(form.mnemonic)}, size: {form.size}, "
            f"endian: CodecEndianness::Little, mask: 0x{form.mask:x}, value: 0x{form.value:x}, "
            f"operands: FORM_{index}_OPERANDS, mode: None, features: &[] "
            "},"
        )
    print("];")
    print()
    print("#[rustfmt::skip]")
    print("pub(super) const DECODE_FORMS: &[CodecInstructionDef] = &[")
    decode_forms: list[tuple[int, ConcreteForm | None]] = [(1, None)]
    decode_forms.extend(enumerate(forms, start=2))
    decode_forms.sort(
        key=lambda item: (
            -(2 if item[1] is None else item[1].size),
            -(0xffff if item[1] is None else item[1].mask).bit_count(),
            item[0],
        )
    )
    for index, form in decode_forms:
        if form is None:
            print('    CodecInstructionDef { opcode: 1, mnemonic: "nop", size: 2, endian: CodecEndianness::Little, mask: 0xffff, value: 0x2c00, operands: NOP_OPERANDS, mode: None, features: &[] },')
        else:
            print(
                "    CodecInstructionDef { "
                f"opcode: {index}, mnemonic: {rust_string(form.mnemonic)}, size: {form.size}, "
                f"endian: CodecEndianness::Little, mask: 0x{form.mask:x}, value: 0x{form.value:x}, "
                f"operands: FORM_{index}_OPERANDS, mode: None, features: &[] "
                "},"
            )
    print("];")


if __name__ == "__main__":
    main()
