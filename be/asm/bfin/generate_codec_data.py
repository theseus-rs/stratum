#!/usr/bin/env python3
"""Generate the reviewed Blackfin Revision 2.2 core-16 codec inventory."""

from __future__ import annotations

import csv
import hashlib
import io
import subprocess
import sys
from contextlib import redirect_stdout
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
SPEC = ROOT / "be/asm/bfin/spec/blackfin-rev2.2-core16.tsv"
EXPECTED_ROWS = 31
OPERANDS = {
    "none": (0x0000, "NO_OPERANDS"),
    "dreg": (0x0007, "DREG_OPERAND"),
    "preg": (0x0007, "PREG_OPERAND"),
    "preg0_5": (0x0007, "PREG0_5_OPERAND"),
    "uimm4": (0x000F, "UIMM4_OPERAND"),
}


def fail(message: str) -> None:
    raise SystemExit(f"Blackfin codec generator: {message}")


def load_rows() -> tuple[bytes, list[dict[str, str]]]:
    raw = SPEC.read_bytes()
    lines = [line for line in raw.decode("utf-8").splitlines() if not line.startswith("#")]
    rows = list(csv.DictReader(lines, delimiter="\t", fieldnames=[
        "opcode", "mnemonic", "mask", "value", "operand", "syntax", "sheet"
    ]))
    if len(rows) != EXPECTED_ROWS:
        fail(f"expected {EXPECTED_ROWS} rows, found {len(rows)}")
    return raw, rows


def validate(rows: list[dict[str, str]]) -> None:
    seen_mnemonics: set[str] = set()
    patterns: list[tuple[int, int, str]] = []
    for expected_opcode, row in enumerate(rows, start=1):
        try:
            opcode = int(row["opcode"], 10)
            mask = int(row["mask"], 0)
            value = int(row["value"], 0)
            sheet = int(row["sheet"], 10)
        except (TypeError, ValueError) as error:
            fail(f"row {expected_opcode}: malformed integer: {error}")
        mnemonic = row["mnemonic"]
        operand = row["operand"]
        if opcode != expected_opcode:
            fail(f"row {expected_opcode}: opcode is {opcode}")
        if not mnemonic or mnemonic in seen_mnemonics:
            fail(f"row {expected_opcode}: missing or duplicate mnemonic {mnemonic!r}")
        seen_mnemonics.add(mnemonic)
        if operand not in OPERANDS:
            fail(f"{mnemonic}: unsupported operand contract {operand!r}")
        if not row["syntax"] or sheet not in {1, 2, 3}:
            fail(f"{mnemonic}: missing source syntax or invalid sheet")
        if not 0 <= value <= 0xFFFF or not 0 <= mask <= 0xFFFF:
            fail(f"{mnemonic}: mask/value exceeds one halfword")
        if value & ~mask:
            fail(f"{mnemonic}: value sets bits outside its mask")
        variable_mask, _ = OPERANDS[operand]
        if mask | variable_mask != 0xFFFF or mask & variable_mask:
            fail(f"{mnemonic}: mask and operand do not partition the halfword")
        patterns.append((mask, value, mnemonic))

    for index, (left_mask, left_value, left_name) in enumerate(patterns):
        for right_mask, right_value, right_name in patterns[index + 1:]:
            common = left_mask & right_mask
            if (left_value & common) == (right_value & common):
                fail(f"overlapping assignments: {left_name} and {right_name}")


def emit(raw: bytes, rows: list[dict[str, str]]) -> None:
    print("//! Generated neutral Blackfin Revision 2.2 core-16 assignments; do not edit.")
    print("//!")
    print("//! Source: be/asm/bfin/spec/blackfin-rev2.2-core16.tsv")
    print(f"//! Source SHA-256: {hashlib.sha256(raw).hexdigest()}")
    print()
    print("use stratum_asm::{")
    print("    BitSlice, CodecEndianness, CodecInstructionDef, OperandCodec, OperandKind, ValueCodec,")
    print("};")
    print()
    print("const LOW3: &[BitSlice] = &[BitSlice { instruction_lsb: 0, value_lsb: 0, width: 3 }];")
    print("const LOW4: &[BitSlice] = &[BitSlice { instruction_lsb: 0, value_lsb: 0, width: 4 }];")
    print("const PREG0_5: &[i128] = &[0, 1, 2, 3, 4, 5];")
    print()
    print("const DREG_VALUE: ValueCodec = register_value(LOW3, \"r\", \"dreg\", &[]);")
    print("const PREG_VALUE: ValueCodec = register_value(LOW3, \"p\", \"preg\", &[]);")
    print("const PREG0_5_VALUE: ValueCodec = register_value(LOW3, \"p\", \"preg\", PREG0_5);")
    print("const UIMM4_VALUE: ValueCodec = ValueCodec::unsigned(LOW4);")
    print()
    print("const NO_OPERANDS: &[OperandCodec] = &[];")
    print("const DREG_OPERAND: &[OperandCodec] = &[OperandCodec::scalar(OperandKind::Register, DREG_VALUE)];")
    print("const PREG_OPERAND: &[OperandCodec] = &[OperandCodec::scalar(OperandKind::Register, PREG_VALUE)];")
    print("const PREG0_5_OPERAND: &[OperandCodec] = &[OperandCodec::scalar(OperandKind::Register, PREG0_5_VALUE)];")
    print("const UIMM4_OPERAND: &[OperandCodec] = &[OperandCodec::scalar(OperandKind::Immediate, UIMM4_VALUE)];")
    print()
    print("const fn register_value(")
    print("    slices: &'static [BitSlice],")
    print("    prefix: &'static str,")
    print("    class: &'static str,")
    print("    allowed: &'static [i128],")
    print(") -> ValueCodec {")
    print("    ValueCodec {")
    print("        slices, signed: false, scale: 1, bias: 0, minimum: None, maximum: None,")
    print("        allowed, names: &[], register_prefix: prefix, register_class: Some(class),")
    print("    }")
    print("}")
    print()
    print("const fn form(")
    print("    opcode: u32,")
    print("    mnemonic: &'static str,")
    print("    mask: u128,")
    print("    value: u128,")
    print("    operands: &'static [OperandCodec],")
    print(") -> CodecInstructionDef {")
    print("    CodecInstructionDef {")
    print("        opcode, mnemonic, size: 2, endian: CodecEndianness::Little, mask, value,")
    print("        operands, mode: None, features: &[],")
    print("    }")
    print("}")
    print()
    print("#[cfg(test)]")
    print("pub(super) fn exercise_builders() -> (ValueCodec, CodecInstructionDef) {")
    print("    let value = register_value(")
    print("        LOW3,")
    print("        core::hint::black_box(\"q\"),")
    print("        \"runtime-register\",")
    print("        PREG0_5,")
    print("    );")
    print("    let definition = form(")
    print("        core::hint::black_box(99),")
    print("        \"runtime\",")
    print("        0xffff,")
    print("        0,")
    print("        NO_OPERANDS,")
    print("    );")
    print("    (value, definition)")
    print("}")
    print()
    print(f"pub(super) const STRUCTURED_FORMS: usize = {EXPECTED_ROWS};")
    print("pub(super) const FORMS: &[CodecInstructionDef] = &[")
    for row in rows:
        _, operand_name = OPERANDS[row["operand"]]
        print(
            f"    form({int(row['opcode'])}, {row['mnemonic']!r}, "
            f"{int(row['mask'], 0):#06x}, {int(row['value'], 0):#06x}, {operand_name}),"
            .replace("'", '"')
        )
    print("];")


def main() -> None:
    raw, rows = load_rows()
    validate(rows)
    generated = io.StringIO()
    with redirect_stdout(generated):
        emit(raw, rows)
    formatted = subprocess.run(
        ["rustfmt", "--edition", "2024"],
        input=generated.getvalue().encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if formatted.returncode != 0:
        fail(formatted.stderr.decode("utf-8", errors="replace").strip())
    sys.stdout.buffer.write(formatted.stdout)


if __name__ == "__main__":
    main()
