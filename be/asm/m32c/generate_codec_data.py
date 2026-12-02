#!/usr/bin/env python3
"""Emit the reviewed M32C/80 form inventory consumed by the family codec.

The input is the neutral clean-room record extracted from the official Renesas
software manual.  This generator deliberately carries the reviewed graphical
bit expression and source citation into the Rust artifact; the family codec is
responsible for interpreting the M32C variable-length address extensions.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
import tomllib


ROOT = Path(__file__).resolve().parents[3]
SPEC = ROOT / "docs/provenance/cleanroom/m32c.toml"


def rust_string(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def integer(value: str | int) -> int:
    if isinstance(value, int):
        return value
    return int(value.replace("_", ""), 0)


def main() -> None:
    raw = SPEC.read_bytes()
    spec = tomllib.loads(raw.decode("utf-8"))
    forms = spec["forms"]
    if len(forms) != 203:
        raise SystemExit(f"expected 203 reviewed M32C forms, found {len(forms)}")

    print("//! Generated neutral M32C/80 form inventory; do not edit by hand.")
    print("//!")
    print("//! Source: docs/provenance/cleanroom/m32c.toml")
    print(f"//! Source SHA-256: {hashlib.sha256(raw).hexdigest()}")
    print()
    print("#![expect(")
    print("    clippy::unreadable_literal,")
    print('    reason = "generated masks preserve the reviewed hexadecimal values"')
    print(")]")
    print()
    print("use super::{FormData, OperandData};")
    print()

    for index, form in enumerate(forms, start=1):
        operands = form.get("operands", [])
        if not operands:
            print(f"const FORM_{index}_OPERANDS: &[OperandData] = &[];")
            print()
            continue
        if len(operands) == 1:
            print(f"const FORM_{index}_OPERANDS: &[OperandData] = &[OperandData {{")
            operand = operands[0]
            print(f"    name: {rust_string(str(operand['name']))},")
            print(f"    kind: {rust_string(str(operand['kind']))},")
            print(f"    bits: {rust_string(str(operand['bits']))},")
            print("}];")
            print()
            continue
        print(f"const FORM_{index}_OPERANDS: &[OperandData] = &[")
        for operand in operands:
            print("    OperandData {")
            print(f"        name: {rust_string(str(operand['name']))},")
            print(f"        kind: {rust_string(str(operand['kind']))},")
            print(f"        bits: {rust_string(str(operand['bits']))},")
            print("    },")
        print("];")
        print()

    print("pub(super) const FORMS: &[FormData] = &[")
    for index, form in enumerate(forms, start=1):
        print("    FormData {")
        print(f"        opcode: {index},")
        print(f"        mnemonic: {rust_string(str(form['mnemonic']))},")
        print(f"        syntax: {rust_string(str(form['syntax']))},")
        print(f"        minimum_size: {integer(form['size'])},")
        print(f"        mask: 0x{integer(form['mask']):x},")
        print(f"        value: 0x{integer(form['value']):x},")
        print(f"        encoding_bits: {rust_string(str(form['encoding_bits']))},")
        print(f"        source: {rust_string(str(form['source']))},")
        print(f"        operands: FORM_{index}_OPERANDS,")
        print("    },")
    print("];")


if __name__ == "__main__":
    main()
