#!/usr/bin/env python3
"""Run with Python 3.11+: check fixed encodings and simple single-operand layouts."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
FAMILIES = (
    "crx d10v d30v dlx epiphany fr30 frv h8300 ip2k iq2000 kvx m32c m32r "
    "m68hc11 mcore mep metag microblaze mn10200 mn10300 mt"
).split()


def mn_field(spec, form):
    # The only variable bits are in the last byte: either part of the
    # most-significant-byte-first prefix or a separate trailing byte.
    if spec.get("opcode_order") != "most-significant-byte-first":
        raise ValueError(f"unhandled MN prefix order: {form}")
    match form.get("operands"):
        case [{"name": "dn", "kind": "register", "bits": "prefix[1:0]"}]:
            field, mask, trailing = "Register", 0x03, 0
        case [{"name": "dn", "kind": "register", "bits": "prefix[3:2]"}]:
            field, mask, trailing = "Register", 0x0C, 0
        case [{"name": "disp8", "kind": "branch", "bits": "trailing_byte_0"}]:
            field, mask, trailing = "Branch", 0xFF, 1
        case _:
            raise ValueError(f"unhandled MN operand: {form}")
    prefix_mask = int(form["mask"], 0)
    full_mask = (1 << (8 * form["size"])) - 1
    if (
        form["syntax"].strip().lower() != f"{form['mnemonic'].lower()} <{form['operands'][0]['name']}>"
        or form["size"] - trailing not in (1, 2)
        or (prefix_mask << (8 * trailing)) != (full_mask ^ mask)
        or int(form["value"], 0) & ~prefix_mask
    ):
        raise ValueError(f"inconsistent MN field layout: {form}")
    return field, mask, trailing


def numeric_field(spec, form):
    (operand,) = form["operands"]
    kind = operand["kind"]
    syntax = f"{form['mnemonic']} <{operand['name']}>"
    if kind not in ("register", "branch", "immediate"):
        return None
    if form["syntax"] != syntax and not (
        kind == "immediate" and form["syntax"] == syntax.replace("<", "#<")
    ):
        return None  # Additional literal operands, ranges, memory syntax, etc.
    location = re.fullmatch(r"([0-9]+):([0-9]+)", operand["bits"])
    if spec.get("bit_numbering") != "lsb0" or not location:
        return None
    high, low = map(int, location.groups())
    width = 8 * form["size"]
    if not 0 <= low <= high < width <= 32:
        raise ValueError(f"invalid field bounds: {form}")
    mask = ((1 << (high - low + 1)) - 1) << low
    fixed, value = int(form["mask"], 0), int(form["value"], 0)
    if fixed != (((1 << width) - 1) ^ mask) or value & ~fixed:
        return None
    # Identical layouts are grouped below. Avoid choosing a precedence for
    # overlapping forms, including MCore jmp vs the fixed rts encoding.
    for other in spec["forms"]:
        if other["size"] != form["size"]:
            continue
        other_mask = int(other["mask"], 0)
        difference = value ^ int(other["value"], 0)
        if other_mask != fixed and difference & fixed & other_mask == 0:
            return None
    return kind.title(), mask, 0


def sample_count(mask):
    width = mask.bit_count()
    if width > 19:
        raise ValueError(f"field too wide for exhaustive checking: {mask:#x}")
    return 1 << width


def variants(spec, form, trailing):
    family = spec["family"]
    endian, feature = form["endian"], form["feature"]
    value = int(form["value"], 0)
    if family == "crx" and form["size"] != 2:
        raise ValueError(f"unhandled CRX multi-halfword layout: {form}")
    if endian == "target":
        if family not in ("mcore", "mep") or form["size"] != 2:
            raise ValueError(f"unhandled target byte layout: {family} {form}")
        orders = ("little", "big")
    else:
        orders = (endian,)

    modes = ("",)
    if family == "kvx":
        # Only complete, standalone syllables; the full mask fixes the bundle bit.
        if form["size"] != 4 or value & int(spec["bundling"]["parallel_bit_mask"], 0):
            raise ValueError(f"unhandled KVX bundle: {form}")
        mode_names = {"kv3-1": "kv3-v1", "kv3-2": "kv3-v2"}
        modes = tuple(mode_names[v] for v in feature.split(","))
        feature = ""
    elif feature in (family, "base", "alias"):
        feature = ""
    elif (family, feature) not in (("m68hc11", "test-mode"), ("m32r", "dsp"), ("mt", "ms1")):
        raise ValueError(f"unhandled feature: {family} {feature}")

    # M32R's parallel NOP is the second halfword, not a word-aligned instruction.
    address = 2 if family == "m32r" and form.get("alias_of") == "nop" else 0
    for order in orders:
        # For a fully fixed instruction the prefix is the entire encoding.
        # This does not change the target's byte order for data or operands.
        opcode_order = spec.get("opcode_order")
        prefix = {None: order, "most-significant-byte-first": "big"}[opcode_order]
        data = value.to_bytes(form["size"] - trailing, prefix) + bytes(trailing)
        for mode in modes:
            yield order, mode, feature, address, data


def cases(family):
    path = ROOT / "docs/provenance/cleanroom" / f"{family}.toml"
    with path.open("rb") as source:
        spec = tomllib.load(source)
    if spec["family"] != family or spec["status"] != "approved":
        raise ValueError(f"not an approved {family} manifest: {path}")
    eligible = 0
    inputs = {}
    for form in spec["forms"]:
        operands = form.get("operands", [])
        if family in ("mn10200", "mn10300") and len(operands) == 1:
            field, mask, trailing = mn_field(spec, form)
        elif family in ("fr30", "ip2k", "mcore", "iq2000", "metag", "mep") and len(operands) == 1:
            layout = numeric_field(spec, form)
            if layout is None:
                continue
            field, mask, trailing = layout
        else:
            # Do not fill unspecified bits (including packet bits) or append operands.
            if int(form["mask"], 0) != (1 << (8 * form["size"])) - 1:
                continue
            if operands or form["syntax"].strip().lower() != form["mnemonic"].lower():
                continue
            field, mask, trailing = "Fixed", 0, 0
        name = form["mnemonic"].lower()
        eligible += 1
        for key in variants(spec, form, trailing):
            # Same complete bytes in the same context: e.g. M68HC11 ASLA/LSLA.
            inputs.setdefault((*key, field, mask), []).append(name)
    return len(spec["forms"]), eligible, inputs


def build(directory, families):
    crates = ["stratum_asm", "stratum_oir", *(f"stratum_asm_{f}" for f in families)]
    command = [
        "cargo", "build", "--offline", "--locked", "--message-format=json", "--lib", "--quiet",
        "--target-dir", str(directory / "target"),
    ]
    for crate in crates:
        command.extend(["-p", crate])
    result = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE, text=True)
    libs = {}
    dependencies = set()
    for line in result.stdout.splitlines():
        event = json.loads(line)
        if event["reason"] == "compiler-message":
            print(event["message"]["rendered"])
        if event["reason"] == "compiler-artifact":
            for filename in event["filenames"]:
                if filename.endswith(".rlib"):
                    libs[event["target"]["name"]] = Path(filename)
                    dependencies.add(Path(filename).parent)
    result.check_returncode()
    args = [f"-Ldependency={path}" for path in sorted(dependencies)]
    for crate in crates:
        args.extend(["--extern", f"{crate}={libs[crate]}"])
    return args


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("families", nargs="*", metavar="FAMILY", help="default: all 21 families")
    families = list(dict.fromkeys(parser.parse_args().families)) or FAMILIES
    for family in families:
        if family not in FAMILIES:
            parser.error(f"unknown family: {family}")

    # Feed individual tests to rustc in memory. No generated tables or workspace edits.
    tests = [Path(__file__).with_suffix(".rs").read_text(encoding="utf-8")]
    scanned = total = distinct = 0
    for family in families:
        count, eligible, inputs = cases(family)
        num_inputs = sum(sample_count(mask) for *_, mask in inputs)
        print(f"{family:12} {eligible:3}/{count:3} eligible forms, {num_inputs:4} distinct inputs")
        scanned += count
        total += eligible
        distinct += num_inputs
        for (order, mode, feature, address, data, field, mask), names in inputs.items():
            context = "_".join(s for s in (order, mode, feature) if s).replace("-", "_")
            # MN fields are always in the last byte, independent of target order.
            shift = (mask & -mask).bit_length() - 1 if mask else 0
            if family in ("mn10200", "mn10300") and order == "little":
                shift += 8 * (len(data) - 1)
            tests.append(f"""
#[test]
fn {family}_{context}_{address}_{data.hex()}() {{
    check(&stratum_asm_{family}::backend(), TargetSpec::{family}(),
          Endianness::{order.title()}, "{mode}", "{feature}", {address},
          &{list(data)}, &{json.dumps(names)}, Field::{field}, {shift}, {sample_count(mask)});
}}""")
    print(f"Total: {total}/{scanned} eligible forms, {distinct} distinct inputs", flush=True)
    if not total:
        raise ValueError("no eligible forms")
    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / "check-cleanroom-codecs"
        args = build(Path(tmp), families)
        subprocess.run(
            ["rustc", "--edition=2024", "--test", "-", "-o", binary, *args],
            cwd=ROOT, input="\n".join(tests), text=True, check=True,
        )
        return subprocess.run([binary, "--quiet"], cwd=ROOT).returncode


if __name__ == "__main__":
    raise SystemExit(main())
