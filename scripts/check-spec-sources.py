#!/usr/bin/env python3
"""Check manual research records against the approved ISA source inventory."""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from itertools import combinations
from pathlib import Path
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parents[1]
PROVENANCE = ROOT / "docs/provenance"
ORIGINAL = set(
    "crx d10v d30v dlx epiphany fr30 frv h8300 ip2k iq2000 kvx m32c m32r "
    "m68hc11 mcore mep metag microblaze mn10200 mn10300 mt".split()
)
REQUIRED = ORIGINAL | {"csky", "loongarch"}
# These records locate the sole variable field using the complement of the
# mask. Other families can leave reserved or packet bits outside the operands.
SINGLE_FIELD = {"d10v", "fr30", "ip2k", "iq2000", "mcore", "mep", "metag"}
NUMBERED = SINGLE_FIELD | {"dlx", "m32r", "microblaze"}
FORBIDDEN = re.compile(
    r"binutils|gnu\s+(?:assembler|as|compiler collection)|(?:^|[^a-z0-9])gas(?:[^a-z0-9]|$)"
    r"|opcodes|fixtures/gas|gpl", re.IGNORECASE
)


def require(condition: object, message: str) -> None:
    if not condition:
        raise ValueError(message)


def validate_record(family: str, record: dict, inventory: dict) -> set[tuple[str, str]]:
    """Return only the pins approved for instruction-level facts, not background sources."""
    require(record.get("family") == family, "family does not match filename")
    status = record.get("status")
    require(status in ("official", "public-mirror", "mixed", "unlocated", "approval-required"),
            f"unsupported status: {status!r}")
    usable = record.get("implementation_usable")
    require(isinstance(usable, bool), "implementation_usable must be a boolean")
    require(isinstance(record.get("retrieved"), str) and record["retrieved"].strip(),
            "missing retrieved date")
    sources = record.get("sources")
    require(isinstance(sources, list) and sources, "expected [[sources]]")
    if usable:
        require(status in ("official", "mixed"), f"cannot use sources with status {status}")
        require(inventory["source_basis"] == "public-specification",
                "manual use not approved by backend inventory")

    pins = set()
    for index, source in enumerate(sources, 1):
        where = f"source {index}"
        require(isinstance(source, dict), f"{where}: expected a table")
        for key in ("title", "publisher", "version", "url", "access", "rights", "notes"):
            require(isinstance(source.get(key), str) and source[key].strip(),
                    f"{where}: missing or invalid {key}")
        for key in ("opcode_level", "use_for_implementation"):
            require(isinstance(source.get(key), bool), f"{where}: {key} must be a boolean")
        if not source["use_for_implementation"]:
            continue

        require(usable, f"{where}: use_for_implementation conflicts with implementation_usable")
        require(not FORBIDDEN.search("\n".join(map(str, source.values()))),
                f"{where}: forbidden implementation source")
        url = source["url"]
        parsed = urlsplit(url)
        require(parsed.scheme in ("http", "https") and parsed.hostname, f"{where}: invalid URL")
        archival = (
            family == "parisc" and parsed.hostname == "parisc.docs.kernel.org"
            and source["access"] == "official legacy archival exception (parisc.docs.kernel.org)"
        )
        require(source["access"] == "official" or archival, f"{where}: unapproved access")
        digest = source.get("sha256")
        require(isinstance(digest, str) and re.fullmatch("[0-9a-f]{64}", digest),
                f"{where}: expected a reviewed SHA-256")
        # Version text may also pin a ZIP or a generated manifest. Neither
        # authenticates a PDF. Reader URLs follow the download URL in parentheses.
        if family in REQUIRED:
            require(any(
                entry["basis"] == "public-specification"
                and re.search(rf"\bPDF SHA-256 {digest}\b", entry["version"])
                and url in entry["locator"].rstrip(")").split()
                for entry in inventory["sources"]
            ), f"{where}: manual not pinned in backend inventory")
        if source["opcode_level"]:
            pins.add((url, digest))
    require(not usable or pins, "implementation_usable requires an opcode-level source")
    return pins


def validate_binding(family: str, spec: dict, inventory: dict, pins: set[tuple[str, str]]) -> None:
    """Keep source approval separate from the publication status of the backend."""
    require(spec.get("family") == family and spec.get("status") == "approved",
            "expected approved neutral specification")
    require(spec.get("implementation") in ("handwritten", "hybrid", "generated"),
            "expected a clean-room implementation")
    require(isinstance(spec.get("sources"), list) and spec["sources"], "missing neutral sources")
    require(isinstance(spec.get("forms"), list) and spec["forms"], "missing neutral forms")
    if inventory["source_basis"] == "cleanroom-black-box":
        require(not pins and spec.get("cleanroom_policy") == "two-team-black-box"
                and spec.get("source_basis") in ("approved-black-box", "public-spec-plus-approved-black-box"),
                "expected two-team black-box approval, not direct manual use")
        require(any(
            entry["basis"] == "cleanroom-black-box"
            and entry["locator"] == f"docs/provenance/cleanroom/{family}.toml"
            for entry in inventory["sources"]
        ), "backend inventory does not reference this neutral specification")
        return

    require(inventory["source_basis"] == "public-specification" and pins
            and spec.get("source_basis") == "public-spec" and "cleanroom_policy" not in spec,
            "expected approved public specification")
    for index, source in enumerate(spec["sources"], 1):
        require(isinstance(source, dict), f"neutral source {index}: expected a table")
        digest = source.get("sha256", source.get("artifact_sha256"))
        require(source.get("artifact_sha256", digest) == digest
                and (source.get("url"), digest) in pins,
                f"neutral source {index}: URL and SHA-256 must match one approved opcode source")


def operand_ranges(bits: str, numbering: str, width: int):
    """Yield instruction LSB and width, including discontiguous modifier bits."""
    require(isinstance(bits, str), "expected a bit range")
    for part in bits.split(","):
        match = re.fullmatch(r"(?:\w+\[)?(\d+)(?::(\d+))?\]?", part)
        require(match and ("[" in part) == ("]" in part), f"invalid bit range {part!r}")
        start, end = int(match[1]), int(match[2] or match[1])
        if numbering == "msb0":
            start, end = width - 1 - start, width - 1 - end
        yield end, start - end + 1


def validate_form(form: dict, numbering: str | None, *, single_field: bool = False) -> None:
    require(isinstance(form, dict), "invalid form")
    for key in ("mnemonic", "feature", "syntax"):
        require(isinstance(form.get(key), str) and form[key].strip(), f"invalid {key}")
    size = form["size"]
    # Bound bit shifts before constructing masks. The largest current diagram
    # is 96 bits (M32C with optional extensions).
    require(type(size) is int and 0 < size <= 16, "invalid size")
    width = size * 8
    # M32C diagrams can show optional extensions or omit trailing operands.
    if form.get("size_kind") == "minimum-from-byte-cycle-table":
        width = form["encoding_bit_count"]
        require(type(width) is int and 0 < width <= 128, "invalid diagram width")
    require(form["endian"] in ("little", "big", "target"), "invalid byte order")
    for key in ("mask", "value"):
        require(isinstance(form.get(key), str) and re.fullmatch(r"0x[0-9a-fA-F]+", form[key]),
                f"invalid {key}")
    mask, value = (int(form[k], 16) for k in ("mask", "value"))
    require(mask > 0 and mask.bit_length() <= width, "mask outside encoding")
    require(value >= 0 and value & ~mask == 0, "value sets bits outside fixed mask")
    require(numbering in (None, "lsb0", "msb0"), "invalid bit numbering")
    used = mask
    operands = form.get("operands", [])
    require(isinstance(operands, list), "expected operand tables")
    names = set()
    for operand in operands:
        require(isinstance(operand, dict) and all(isinstance(operand.get(key), str)
                and operand[key].strip() for key in ("name", "kind")), "invalid operand")
        require(operand["name"] not in names, f"duplicate operand: {operand['name']}")
        names.add(operand["name"])
        require(operand["kind"] in ("register", "immediate", "memory", "branch",
                                    "register-list", "modifier"), "unknown operand kind")
        if "bits" in operand:
            require(isinstance(operand["bits"], str) and operand["bits"].strip(), "invalid bits")
        elif "fields" not in operand:
            require("constant" in operand, "missing operand layout")
            continue
        if "fields" in operand:
            require(isinstance(operand["fields"], list) and operand["fields"], "empty fields")
            value_bits = 0
            for field in operand["fields"]:
                require(isinstance(field, dict), "invalid field")
                low, length = field.get("value_lsb"), field.get("width")
                require(type(low) is int and type(length) is int and low >= 0
                        and length > 0 and low + length <= 128, "invalid operand value range")
                part = ((1 << length) - 1) << low
                require(not value_bits & part, "overlapping operand value fields")
                value_bits |= part
            ranges = ((f["instruction_lsb"], f["width"]) for f in operand["fields"])
        elif numbering:
            ranges = operand_ranges(operand["bits"], numbering, width)
        else:
            # Named diagram fields and byte tokens require family-specific lowering.
            continue
        for low, length in ranges:
            require(type(low) is int and type(length) is int and low >= 0
                    and length > 0 and low + length <= width,
                    f"{operand['name']}: invalid instruction bit range")
            part = ((1 << length) - 1) << low
            require(not used & part, f"{operand['name']}: field overlaps fixed or operand bits")
            used |= part
    if numbering == "lsb0" and operands:
        require(names == set(re.findall(r"<([^>]+)>", form["syntax"])),
                "operand names do not match syntax")
    if single_field and len(operands) == 1:
        require(used == (1 << width) - 1, "sole field does not cover the variable bits")


def validate_prefixes(spec: dict) -> None:
    """Check the documented unambiguous, mask-width opcode-prefix convention."""
    require(spec.get("opcode_order") == "most-significant-byte-first", "missing opcode order")
    prefixes = []
    for form in spec["forms"]:
        mask, value = (int(form[k], 16) for k in ("mask", "value"))
        width = (mask.bit_length() + 7) // 8
        # Align the leading bytes. Any trailing operand bytes are unconstrained
        # by this record, even when they are part of the instruction's size.
        shift = (2 - width) * 8
        require(width in (1, 2) and width <= form["size"], "unsupported opcode prefix")
        for operand in form.get("operands", []):
            if operand["bits"] == "trailing_byte_0":
                require(form["size"] == width + 1 and mask == (1 << (8 * width)) - 1
                        and len(form["operands"]) == 1 and operand["name"] == "disp8"
                        and operand["kind"] == "branch"
                        and form["syntax"] == form["mnemonic"] + " <disp8>",
                        "expected one trailing operand byte after a fixed prefix")
            else:
                require(form["size"] == width and isinstance(operand["bits"], str)
                        and operand["bits"].startswith("prefix[") and operand["kind"] == "register",
                        "expected prefix-relative field")
                validate_form(form, "lsb0", single_field=True)
        prefixes.append((form["mnemonic"], mask << shift, value << shift))
    for (a, am, av), (b, bm, bv) in combinations(prefixes, 2):
        require((av ^ bv) & am & bm, f"ambiguous opcode prefixes: {a} and {b}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coverage", action="store_true", help="report the original 21 ISA manifests")
    parser.add_argument("--require-full-isa", action="store_true",
                        help="fail on declared subsets or syntax placeholders without operand tables")
    args = parser.parse_args()
    directory = PROVENANCE / "spec-sources"
    data = json.loads((PROVENANCE / "backends/families.json").read_text(encoding="utf-8"))
    registry = tomllib.loads((ROOT / "targets/isa-support.toml").read_text(encoding="utf-8"))
    inventory = {f["name"]: f for f in data["families"]}
    registered = {f["name"] for f in registry["families"]}
    failures = []
    if not (directory / "README.md").is_file():
        failures.append("missing spec-sources/README.md")
    families = {path.stem for path in directory.glob("*.toml")} | REQUIRED
    if args.coverage:
        print("Family       Source      ISA scope     Forms   Missing tables   Unresolved fields")
    for family in sorted(families):
        try:
            require(family in registered and family in inventory, "unregistered family")
            entry = inventory[family]
            record = tomllib.loads((directory / f"{family}.toml").read_text(encoding="utf-8"))
            pins = validate_record(family, record, entry)
            if family not in REQUIRED:
                continue
            spec = tomllib.loads((PROVENANCE / "cleanroom" / f"{family}.toml").read_text(encoding="utf-8"))
            validate_binding(family, spec, entry, pins)
            if family not in ORIGINAL:
                continue
            forms = spec["forms"]
            if family in NUMBERED:
                numbering = "msb0" if family == "microblaze" else "lsb0"
                require(spec.get("bit_numbering") == numbering, f"expected {numbering} bit numbering")
            for index, form in enumerate(forms, 1):
                try:
                    validate_form(form, spec.get("bit_numbering"), single_field=family in SINGLE_FIELD)
                except (ValueError, KeyError, TypeError) as error:
                    raise ValueError(f"form {index}: {error}") from error
            if family in ("mn10200", "mn10300"):
                validate_prefixes(spec)
            missing = sum(1 for f in forms if not f.get("operands")
                          and f["syntax"].strip().lower() != f["mnemonic"].lower())
            unresolved = sum(op["name"].startswith("unresolved_")
                             for f in forms for op in f.get("operands", []))
            scope = entry["isa_completeness"]
            if args.coverage:
                basis = "manual" if pins else "two-team"
                print(f"{family:12} {basis:11} {scope:13} {len(forms):5} {missing:8} {unresolved:17}")
            if args.require_full_isa:
                require(scope == "full-isa" and entry["declared_scope_completeness"] == "complete"
                        and not missing and not unresolved,
                        f"{scope}; {missing} forms missing operand tables; {unresolved} unresolved fields")
        except (OSError, ValueError, KeyError, TypeError) as error:
            failures.append(f"{family}: {error}")
    for error in failures:
        print(f"spec source check: {error}", file=sys.stderr)
    if failures:
        return 1
    print(f"spec source check: ok ({len(families)} records, {len(REQUIRED)} source bindings)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
