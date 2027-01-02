#!/usr/bin/env python3
"""Offline Team A review only. Exit 0: match, 1: byte differences, 2: probe error.

--dry-run lists the neutral inventory without accessing any assembler.
Comparison runs report only differences and errors. No .text padding is ignored.
Default: fixed multi-byte zero-operand forms and one nonzero sample for each
selected single-syllable KVX ALU/MAU/LSU form, independently in v1 and v2.
--extended instead checks only recorded sizes and fixed bits for CRX and
Epiphany. A match does not verify operands or resolve unspecified bits.
--registers instead measures two-register layouts for Team A review. It
does not edit the neutral records or accept guessed opcode/operand values.
"""

import argparse
from math import gcd
from pathlib import Path
import re
import runpy
import struct
import subprocess
import sys
import tempfile
import tomllib


RECORDS = Path(__file__).resolve().parents[1] / "docs/provenance/cleanroom"
BIN = Path("/opt/oracle/toolchains/bin")
# All selected configure-target names in oracle/targets.tsv are <family>-elf.
FIXED_COUNTS = {"mn10200": 1, "mn10300": 5, "kvx": 15}
EXTENDED = {"crx": "approved-black-box", "epiphany": "public-spec-plus-approved-black-box"}
REGISTER_FAMILIES = {
    "crx": "approved-black-box",
    "fr30": "approved-black-box",
    "iq2000": "public-spec-plus-approved-black-box",
    "mcore": "public-spec-plus-approved-black-box",
    "mep": "public-spec-plus-approved-black-box",
    "mn10300": "approved-black-box",
}
REGISTER_PROBES = Path(__file__).with_name("cleanroom-register-probes.py")
# Original inputs by approved syntax. Neither register pair asserts a width.
EPIPHANY_SAMPLES = {
    "FABS <rd>,<rn>": ((2, 4), ("fabs r2,r5", "fabs r11,r13")),
    "BITR <rd>,<rn>": ((2, 4), ("bitr r2,r5", "bitr r11,r13")),
    "TRAP <imm>": ((2,), ("trap 0", "trap 31")),
    "TESTSET <rd>,[<rn>,+/-<rm>]": ((4,), ("testset r2,[r5,+r3]", "testset r2,[r5,-r3]")),
    "UNIMPL": ((2,), ("unimpl",)),
}
# kvx.toml [elf].observed_elf_flags for the two -march modes (ELF64).
KVX_FLAGS = {"kv3-1": 0x1308, "kv3-2": 0x2308}
# One-based form selectors only; syntax and field placement come from kvx.toml.
KVX_IDS = {
    *range(41, 45), *range(61, 66), 67, 69, 71, *range(115, 119),
    *range(138, 143), 144, 146, 148, *range(190, 194), *range(376, 390),
}


def kvx_sample(form, gpr):
    """One positive, nonzero sample; no extensions, split fields or modifiers."""
    asm, ops = form["syntax"], form["operands"]
    mask, value = int(form["mask"], 0), int(form["value"], 0)
    if (form["eu"] not in ("ALU", "MAU", "LSU") or len(ops) not in (2, 3)
            or not asm.startswith(form["mnemonic"] + " ") or value & ~mask):
        raise ValueError(f"unsupported KVX sample: {asm}")

    for op, number in zip(ops, (11, 23, 44)):
        field, = op["fields"]
        pos, skip, width = field["instruction_lsb"], field["value_lsb"], field["width"]
        token = "<" + op["name"] + ">"
        if (asm.count(token) != 1 or not 0 <= pos < pos + width <= 31
                or op["bits"] != f"{pos + width - 1}:{pos}" or not 0 <= skip <= 2):
            raise ValueError(f"unsupported KVX field: {op}")
        if op["kind"] == "register":
            group = {"gpr": 1, "gpr_pair": 2, "gpr_quad": 4}[op["register_class"]]
            if (group != 1 << skip or width + skip != 6 or number % group
                    or op["register_prefix"] != "$r"):
                raise ValueError(f"unsupported KVX register: {op}")
            # [registers] spells consecutive groups with a single leading '$'.
            text = "$" + "".join(gpr[i].removeprefix("$") for i in range(number, number + group))
        elif op["kind"] == "immediate":
            number = 352  # Also aligned for every selected store displacement.
            if (skip or not op["signed"] or not op["minimum"] <= number <= op["maximum"]
                    or number >= 1 << (width - 1)):
                raise ValueError(f"unsupported KVX immediate: {op}")
            text = str(number)
        else:
            raise ValueError(f"unsupported KVX operand: {op}")
        bits = ((1 << width) - 1) << pos
        if mask & bits:
            raise ValueError(f"overlapping KVX field: {op}")
        mask |= bits
        value |= (number >> skip) << pos
        asm = asm.replace(token, text)
    if mask != 0xffffffff or not re.fullmatch(r"[a-z][a-z0-9.]* [0-9$r, =\[\]]+", asm):
        raise ValueError(f"incomplete KVX sample: {asm}")
    return asm, value


def approved_record(family, basis):
    with (RECORDS / f"{family}.toml").open("rb") as source:
        record = tomllib.load(source)
    if ((record["family"], record["status"], record["source_basis"]) != (family, "approved", basis)
            or record.get("cleanroom_policy") != "two-team-black-box"):
        raise ValueError(f"{family}: expected approved black-box record")
    return record


def extended_inventory():
    for family, basis in EXTENDED.items():
        record = approved_record(family, basis)
        forms = {}
        for index, form in enumerate(record["forms"], 1):
            name, syntax, size = form["mnemonic"], form["syntax"], form["size"]
            if family == "crx":
                if size != 2 or syntax != f"{name} <rs>,<rd>":
                    continue
                feature = "crx"
            elif syntax not in EPIPHANY_SAMPLES:
                continue
            else:
                feature = "fpu" if name == "fabs" else "base"
            mask, value = int(form["mask"], 0), int(form["value"], 0)
            checks = forms.setdefault(syntax, {})
            if (not re.fullmatch(r"[a-z]+", name) or syntax.split()[0].lower() != name
                    or form["feature"] != feature or form["endian"] != "little"
                    or size not in (2, 4) or size in checks
                    or not 0 < mask < 1 << (8 * size) or value & ~mask):
                raise ValueError(f"{family}: invalid or duplicate form #{index}: {syntax}")
            checks[size] = index, mask, value

        if len(forms) != (33 if family == "crx" else len(EPIPHANY_SAMPLES)):
            raise ValueError(f"{family}: unexpected probe inventory")
        for syntax, checks in forms.items():
            if family == "crx":
                sizes, samples = (2,), (syntax.replace("<rs>,<rd>", "r3,r6"),)
            else:
                sizes, samples = EPIPHANY_SAMPLES[syntax]
            if checks.keys() != set(sizes):
                raise ValueError(f"{family}: unexpected sizes for {syntax}")
            tag = "size/mask only: " + " or ".join(
                f"#{index} {size}B & {mask:#x}={value:#x}"
                for size, (index, mask, value) in checks.items()
            )
            for asm in samples:
                yield family, family, tag, asm, checks


def inventory():
    for family, count in FIXED_COUNTS.items():
        record = approved_record(family, "approved-black-box")

        kvx = family == "kvx"
        if kvx:
            observed = record["elf"]["observed_elf_flags"]
            for mode, flags in KVX_FLAGS.items():
                if int(observed[mode.replace("-", "_") + "_64"], 0) != flags:
                    raise ValueError(f"{mode}: unexpected approved ELF64 flags")
        elif record.get("opcode_order") != "most-significant-byte-first":
            raise ValueError(f"{family}: missing or unsupported opcode_order")

        modes = tuple(KVX_FLAGS) if kvx else (family,)
        samples = KVX_IDS if kvx else set()
        forms = {}
        for index, form in enumerate(record["forms"], 1):
            name, size = form["mnemonic"], form["size"]
            if index not in samples and (size == 1 or form["syntax"] != name):
                continue
            if (not re.fullmatch(r"[a-z][a-z0-9.]*", name)
                    or form["feature"] != ",".join(modes)
                    or size != (4 if kvx else 2)
                    or (kvx and form["endian"] != "little")):
                raise ValueError(f"{family}: unexpected standalone form {name!r}")
            if index in samples:
                asm, value = kvx_sample(form, record["registers"]["gpr"])
            else:
                if form.get("operands") or int(form["mask"], 0) != (1 << (8 * size)) - 1:
                    raise ValueError(f"{family}: not a fixed form: {name}")
                asm, value = name, int(form["value"], 0)
            if asm in forms or (kvx and value >> 31):
                raise ValueError(f"{family}: duplicate or non-standalone probe: {asm}")
            # MN opcode_order applies to the entire fixed opcode, not data.
            order = form["endian"] if kvx else "big"
            label = f"#{index} {form['eu']}" if kvx else f"#{index}"
            forms[asm] = label, value.to_bytes(size, order)
        if len(forms) != count + len(samples):
            raise ValueError(f"{family}: expected {count + len(samples)} forms, got {len(forms)}")
        for mode in modes:
            for asm, (label, expected) in forms.items():
                tag = f"v{mode[-1]} {label}" if kvx else label
                yield family, mode, tag, asm, expected


def run(binary, *args, source=b""):
    result = subprocess.run(
        [binary, *args], input=source, capture_output=True, timeout=10, env={"LC_ALL": "C"}
    )
    if result.returncode or result.stderr or (source and result.stdout):
        raise ValueError(f"{binary.name} exit {result.returncode}: "
                         f"{(result.stderr or result.stdout)[:500]!r}")
    return result.stdout


def assembler(family):
    binary = BIN / f"{family}-elf-as"
    lines = run(binary, "--version").decode("ascii").splitlines()
    # The KVX record also identifies the dated 2.47 oracle build.
    if not lines or not re.fullmatch(r"GNU assembler \(GNU Binutils\) 2\.47(?:\.20260726)?", lines[0]):
        raise ValueError(f"{binary}: expected GNU assembler 2.47, got {lines[:1]!r}")
    targets = [line for line in lines if line.startswith("This assembler was configured")]
    banner = rf"This assembler was configured for a target of [`']{family}-elf'\."
    if targets != [lines[-1]] or not re.fullmatch(banner, lines[-1]):
        raise ValueError(f"{binary}: unexpected target banner {lines[-1]!r}")
    return binary


def text_bytes(data, mode, order="little"):
    """Read one executable .text from an ELF relocatable object."""
    kvx = mode in KVX_FLAGS
    prefix, encoding = {"little": ("<", 1), "big": (">", 2)}[order]
    word = "Q" if kvx else "I"
    header = struct.Struct(prefix + "16sHHI" + word * 3 + "I6H")
    section = struct.Struct(prefix + "II" + word * 4 + "II" + word * 2)
    (ident, kind, machine, version, entry, phoff, table, flags, hsize, _, phnum, stride,
     count, names) = header.unpack_from(data)
    if (ident[:7] != b"\x7fELF" + bytes([2 if kvx else 1, encoding, 1])
            or kind != 1 or version != 1 or not machine or entry or phoff or phnum
            or hsize != header.size
            or stride != section.size or not 0 < names < count
            or table < hsize or table + count * stride != len(data)):
        raise ValueError("invalid ELF header or section table")
    if kvx and (order != "little" or machine != 256 or flags != KVX_FLAGS[mode]):
        raise ValueError(f"unexpected KVX machine {machine} or mode flags {flags:#x}")

    sections = [section.unpack_from(data, table + i * stride) for i in range(count)]
    if any(sections[0]):
        raise ValueError("invalid ELF null section")
    # In these assembler objects, file-backed sections precede the section table.
    end = hsize
    for s in sorted(sections, key=lambda s: s[4]):
        _, typ, _, _, offset, size, _, _, align, _ = s
        if typ == 8 or not size:  # SHT_NOBITS or empty
            continue
        if (offset < end or offset + size > table
                or (align and (align & (align - 1) or offset % align))):
            raise ValueError("overlapping, misaligned or out-of-bounds ELF section")
        end = offset + size

    def contents(index, section_type):
        _, typ, _, _, offset, size, *_ = sections[index]
        if typ != section_type or not size:
            raise ValueError(f"invalid ELF section {index}")
        return data[offset:offset + size]

    strings = contents(names, 3)  # SHT_STRTAB
    if strings[0] or strings[-1] or any(s[0] >= len(strings) for s in sections):
        raise ValueError("invalid ELF section names")
    matches = [i for i, s in enumerate(sections) if strings.startswith(b".text\0", s[0])]
    if len(matches) != 1:
        raise ValueError("expected exactly one .text")
    index = matches[0]
    if sections[index][2] != 6 or any(s[1] in (4, 9) and s[7] == index for s in sections):
        raise ValueError("unexpected .text flags or relocations")
    return contents(index, 1)  # SHT_PROGBITS


def prepare(mode, asm):
    if mode in KVX_FLAGS:
        return [f"-march={mode}"], f"{asm}\n;;"
    return [], asm


def assemble(binary, args, body):
    source = f".text\n\t{body}\n"
    with tempfile.TemporaryDirectory() as tmp:
        obj = Path(tmp) / "probe.o"
        run(binary, *args, "--fatal-warnings", "-o", obj, "-", source=source.encode("ascii"))
        return obj.read_bytes()


def probe(binary, mode, asm):
    args, body = prepare(mode, asm)
    return text_bytes(assemble(binary, args, body), mode)


def register_positions(samples, data, size, width):
    """Match each input bit's variation across samples to exactly one output bit.

    Positions are in the byte stream: bit 0 is the low bit of the first byte.
    A changed bit must directly encode a register bit, not e.g. a tied operand,
    parity bit, alternate instruction selection or partial register class.
    """
    if not samples or len(data) != size * len(samples):
        raise ValueError("unexpected register sample lengths")
    words = [int.from_bytes(data[i:i + size], "little") for i in range(0, len(data), size)]
    varying = {}
    for bit in range(8 * size):
        signature = tuple((word >> bit) & 1 for word in words)
        if len(set(signature)) == 2:
            varying.setdefault(signature, []).append(bit)
    positions = []
    for operand in (0, 1):
        for bit in range(width):
            signature = tuple((pair[operand] >> bit) & 1 for pair in samples)
            matches = varying.pop(signature, [])
            if len(matches) != 1:
                raise ValueError(f"operand {operand + 1} bit {bit}: no unique direct mapping")
            positions.append(matches[0])
    if varying:
        raise ValueError("additional variable bits")
    return positions


def register_layout(family, form, samples, data, order):
    """Require a unique serialization consistent with the recorded fixed bits."""
    size = form["size"]
    width = 5 if family == "iq2000" else 4
    positions = register_positions(samples, data, size, width)
    variable = sum(1 << bit for bit in positions)
    observed_mask = ((1 << (size * 8)) - 1) ^ variable
    observed_word = int.from_bytes(data[:size], "little") & observed_mask
    mask, value = int(form["mask"], 0), int(form["value"], 0)
    if family == "mn10300":
        # The two prefix bytes exclude the final operand byte.
        encodings = {"prefix": ((mask << 8).to_bytes(3, "big"), (value << 8).to_bytes(3, "big"))}
    else:
        encodings = {order: (mask.to_bytes(size, order), value.to_bytes(size, order))}
        if family == "crx" and size == 4:
            encodings["halfword-swapped"] = tuple(b[2:] + b[:2] for b in encodings[order])
    fixed = observed_mask.to_bytes(size, "little"), observed_word.to_bytes(size, "little")
    matches = [key for key, pair in encodings.items() if pair == fixed]
    if len(matches) != 1:
        raise ValueError(f"unconfirmed fixed encoding: mask={fixed[0].hex()} value={fixed[1].hex()}")
    return matches[0], positions[:width], positions[width:]


def measure_registers(binary, flags, family, form, samples):
    # Repeat the block to fill a multiple of four bytes. Do not silently
    # discard padding, relocations or relaxation bytes.
    length = form["size"] * len(samples)
    repeats = 4 // gcd(length, 4)
    obj = assemble(binary, flags, "\n\t".join(list(samples.values()) * repeats))
    order = form["endian"]
    if order == "target":
        order = {1: "little", 2: "big"}.get(obj[5] if len(obj) > 5 else None)
        if not order:
            raise ValueError("missing ELF byte order")
    data = text_bytes(obj, family, order)
    if len(data) != repeats * length or data != data[:length] * repeats:
        raise ValueError("variable instruction length or unexpected padding")
    return order, data[:length]


def check_registers(families, dry_run):
    # Load only the explicitly mounted Team A sample designer, including under -I.
    register_probes = runpy.run_path(str(REGISTER_PROBES))["register_probes"]
    status = 0
    for family in families:
        record = approved_record(family, REGISTER_FAMILIES[family])
        binary = None if dry_run else assembler(family)
        if family == "mn10300" and record.get("opcode_order") != "most-significant-byte-first":
            raise ValueError("unrecognized MN10300 prefix order")
        width = 5 if family == "iq2000" else 4
        groups = list(register_probes(record, width))
        controls = {index: samples for index, _, samples in register_probes(record, width, exhaustive=True)}
        if not groups:
            raise ValueError(f"{family}: no register probes")
        for index, flags, samples in groups:
            form = record["forms"][index - 1]
            label = f"Team A: {family} #{index} {form['syntax']} {flags}"
            complete = controls[index]
            if (len(complete) != 1 << (2 * width) or len(set(complete.values())) != len(complete)
                    or not samples.items() <= complete.items()):
                raise ValueError(f"{family}: incomplete register controls for form #{index}")
            if dry_run:
                print(f"{label}: {'; '.join(samples.values())} (then all {len(complete)} pairs)")
                continue
            try:
                order, data = measure_registers(binary, flags, family, form, samples)
                try:
                    candidate = register_layout(family, form, samples, data, order)
                except ValueError as exc:
                    print(f"{label}: {exc}")
                    status = max(status, 1)
                    continue
                second_order, control = measure_registers(binary, flags, family, form, complete)
            except (OSError, ValueError, struct.error, subprocess.TimeoutExpired) as exc:
                print(f"{label}: {exc}", file=sys.stderr)
                status = 2
                continue
            try:
                layout = register_layout(family, form, complete, control, second_order)
                if order != second_order or layout != candidate:
                    raise ValueError("inconsistent candidate on exhaustive register controls")
                print(f"{label}: {order} {len(complete)} pairs; candidate stream bits (low first)={layout}")
            except ValueError as exc:
                print(f"{label}: {exc}")
                status = max(status, 1)
    return status


def container_status(result):
    # Docker can itself exit 1 before starting the image. Only the probe
    # reports a byte disagreement on stdout.
    if result.returncode == 1 and result.stdout.startswith(b"Team A: "):
        return 1
    return 0 if result.returncode == 0 else 2


def run_isolated(extended=False, registers=None):
    """Expose only Team A's neutral inputs to the already-built local image."""
    root = RECORDS.parents[2]
    script = Path(__file__).resolve()
    args = [
        "docker", "run", "--rm", "--pull=never", "--network=none", "--read-only",
        "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m",
    ]
    families = registers or (EXTENDED if extended else FIXED_COUNTS)
    paths = [script, *(RECORDS / f"{name}.toml" for name in families)]
    if registers:
        paths.append(REGISTER_PROBES)
    for path in paths:
        args.extend(["--mount", f"type=bind,src={path},dst=/work/{path.relative_to(root)},readonly"])
    args.extend([
        "--entrypoint", "python3", "stratum-gas-oracle:2.47",
        "-I", "-B", f"/work/{script.relative_to(root)}",
    ])
    if extended:
        args.append("--extended")
    if registers:
        args.extend(["--registers", *registers])
    result = subprocess.run(args, check=False, stdout=subprocess.PIPE)
    sys.stdout.buffer.write(result.stdout)
    return container_status(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="list probes without executing them")
    mode.add_argument("--docker", action="store_true", help="use the local offline 2.47 image")
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--extended", action="store_true", help="only CRX and Epiphany size/mask probes")
    scope.add_argument("--registers", nargs="+", choices=REGISTER_FAMILIES,
                       help="measure candidate register fields in selected families")
    args = parser.parse_args()
    try:
        if args.registers:
            args.registers = list(dict.fromkeys(args.registers))
        if args.docker:
            return run_isolated(args.extended, args.registers)
        if args.registers:
            return check_registers(args.registers, args.dry_run)
        probes = list(extended_inventory() if args.extended else inventory())
        if args.dry_run:
            for family, mode, tag, asm, _ in probes:
                flags, body = prepare(mode, asm)
                print(f"{family}-elf-as", *flags, f"[{tag}]:", body.replace("\n", " "))
            return 0
        families = EXTENDED if args.extended else FIXED_COUNTS
        binaries = {family: assembler(family) for family in families}
    except (OSError, ValueError, LookupError, TypeError, OverflowError, subprocess.TimeoutExpired) as exc:
        print(f"Team A: preflight failed: {exc}", file=sys.stderr)
        return 2

    status = 0
    for family, mode, tag, asm, expected in probes:
        label = f"Team A: {mode} [{tag}] {asm}"
        try:
            actual = probe(binaries[family], mode, asm)
        except (OSError, ValueError, struct.error, subprocess.TimeoutExpired) as exc:
            print(f"{label}: {exc}", file=sys.stderr)
            status = 2
            continue
        if args.extended:
            if len(actual) in expected:
                _, mask, value = expected[len(actual)]
                if int.from_bytes(actual, "little") & mask == value:
                    continue
            print(f"{label}: .text={actual.hex()}")
        elif actual != expected:
            print(f"{label}: record={expected.hex()} .text={actual.hex()}")
        else:
            continue
        status = max(status, 1)
    return status


if __name__ == "__main__":
    sys.exit(main())
