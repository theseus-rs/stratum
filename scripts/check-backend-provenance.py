#!/usr/bin/env python3
"""Validate the authoritative be/asm provenance inventory."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tomllib
from datetime import date
from pathlib import Path
from typing import Any, NoReturn
from urllib.parse import urlparse


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "docs/provenance/backends/families.json"
REGISTRY = ROOT / "targets/isa-support.toml"
EXPECTED_FAMILY_COUNT = 83
GAS_DIR_ALIASES = {
    "parisc": "hppa",
    "powerpc": "ppc",
    "superh": "sh",
    "systemz": "s390",
}

DOCUMENT_FIELDS = {"schema_version", "families"}
FAMILY_FIELDS = {
    "name",
    "inventory_cutoff",
    "inventory_status",
    "source_basis",
    "implementation_status",
    "implementation_license",
    "declared_scope_completeness",
    "isa_completeness",
    "evidence",
    "declared_modes",
    "declared_extensions",
    "sources",
    "validation",
    "explicit_exclusions",
}
SOURCE_FIELDS = {"basis", "source", "version", "rights", "locator", "sections"}
VALIDATION_FIELDS = {
    "kind",
    "oracle",
    "toolchain_family",
    "version",
    "target",
    "locator",
    "scope",
}

INVENTORY_STATUSES = {"recorded", "blocked"}
SOURCE_BASES = {
    "public-specification",
    "cleanroom-black-box",
    "first-party-implementation",
    "mixed",
    "pending-approved-source",
}
IMPLEMENTATION_STATUSES = {
    "spec-derived",
    "cleanroom-handwritten",
    "first-party",
    "mixed",
    "blocked-derived-table",
}
DECLARED_SCOPE_COMPLETENESS_STATUSES = {
    "complete",
    "partial",
    "not-demonstrated",
    "blocked",
}
ISA_COMPLETENESS_TIERS = {
    "full-isa",
    "core-subset",
    "narrow-subset",
    "raw-transport-only",
}
VALIDATION_KINDS = {"black-box-output"}

FORBIDDEN_IMPLEMENTATION_REFERENCES = (
    re.compile(r"\bfixtures?\b", re.IGNORECASE),
    re.compile(r"\bgnu\b", re.IGNORECASE),
    re.compile(r"\bgas\b", re.IGNORECASE),
    re.compile(r"\bbinutils\b", re.IGNORECASE),
    re.compile(r"\bgpl(?:\b|[-+ ./_])", re.IGNORECASE),
)

RESTRICTIVE_SOURCE_RIGHTS = (
    "cc by-nc-nd",
    "cc-by-nc-nd",
    "cc by-nc",
    "cc-by-nc",
    "cc by-nd",
    "cc-by-nd",
    "non-commercial",
    "no derivatives",
    "sun community source license",
    "exclusive property",
    "nda-only",
    "nda only",
    "confidential",
)

UNSUITABLE_RELEASE_SOURCE_REFERENCES = (
    "approval pending",
    "pending approval",
    "pending-approved",
    "not approved",
    "do not use",
    "nda-only",
    "nda only",
    "private specification",
)

FORBIDDEN_DATASET_REFERENCES = re.compile(
    r"intel-xed-|intelxed|intel\s+xed|aarchmrs|riscv-opcodes|power-fv|sail-cheri-mips|sail\s+cheri-mips|wasmparser",
    re.IGNORECASE,
)

SHA256_HEX_RE = re.compile(r"\b[0-9a-f]{64}\b")
URL_RE = re.compile(r"https?://[^\s)>'\";,]+")


def is_family_publishable(name: str | None) -> bool:
    """Return True if any crate for `name` is publishable (or if `name` is synthetic)."""
    if not name:
        return True
    gas_dir = GAS_DIR_ALIASES.get(name, name)
    manifests = [
        ROOT / "be/asm" / name / "Cargo.toml",
        ROOT / "fe/gas" / gas_dir / "Cargo.toml",
        ROOT / "emu" / name / "Cargo.toml",
    ]
    existing = [path for path in manifests if path.is_file()]
    if not existing:
        return True
    for manifest in existing:
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        if data.get("package", {}).get("publish") is not False:
            return True
    return False


def prohibited_tier1_url_host(url: str, family_name: str | None) -> str | None:
    """Return the banned host if `url` is a third-party/archive/university mirror."""
    if family_name == "mmix" and url.startswith("https://cs.stanford.edu/~knuth/"):
        return None
    if family_name == "parisc" and url.startswith("https://parisc.docs.kernel.org/"):
        return None
    host = (urlparse(url).hostname or "").lower()
    if not host:
        return None
    if (
        host == "bitsavers.org"
        or host.endswith(".bitsavers.org")
        or host == "web.archive.org"
        or host == "csd.uoc.gr"
        or host.endswith(".csd.uoc.gr")
        or host == "kernel.org"
        or host.endswith(".kernel.org")
        or host.endswith(".edu")
        or re.search(r"\.ac\.[a-z]{2,}$", host)
    ):
        return host
    return None


def family_has_external_oracle(family: dict[str, Any]) -> bool:
    """Return True if the family declares a compiled external black-box oracle."""
    if family.get("validation"):
        return True
    name = family.get("name")
    if not isinstance(name, str) or not name:
        return False
    vintage_tsv = ROOT / "oracle/vintage-targets.tsv"
    if vintage_tsv.is_file():
        for line in vintage_tsv.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.split("\t", 1)[0] == name:
                return True
    emulator_df = ROOT / "oracle/emulator/Dockerfile"
    if emulator_df.is_file():
        df_text = emulator_df.read_text(encoding="utf-8")
        if name == "nios2" and "qemu-user" in df_text and "nios2" in df_text:
            return True
    return False


def fail(message: str) -> NoReturn:
    print(f"backend provenance error: {message}", file=sys.stderr)
    raise SystemExit(1)


def require_exact_fields(value: dict[str, Any], expected: set[str], where: str) -> None:
    actual = set(value)
    missing = sorted(expected - actual)
    unknown = sorted(actual - expected)
    if missing:
        fail(f"{where}: missing fields: {', '.join(missing)}")
    if unknown:
        fail(f"{where}: unknown fields: {', '.join(unknown)}")


def require_string(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        fail(f"{where}: expected a non-empty string")
    return value


def require_enum(value: Any, choices: set[str], where: str) -> str:
    string = require_string(value, where)
    if string not in choices:
        fail(f"{where}: invalid value {string!r}; expected one of {sorted(choices)}")
    return string


def require_string_list(value: Any, where: str, *, allow_empty: bool = False) -> list[str]:
    if not isinstance(value, list) or (not value and not allow_empty):
        qualifier = "a" if allow_empty else "a non-empty"
        fail(f"{where}: expected {qualifier} list of strings")
    strings = [require_string(item, f"{where}[{index}]") for index, item in enumerate(value)]
    if len(strings) != len(set(strings)):
        fail(f"{where}: duplicate values are not allowed")
    return strings


def walk_strings(value: Any, path: str = "family") -> list[tuple[str, str]]:
    strings: list[tuple[str, str]] = []
    if isinstance(value, str):
        strings.append((path, value))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            strings.extend(walk_strings(item, f"{path}[{index}]"))
    elif isinstance(value, dict):
        for key, item in value.items():
            if key == "validation":
                continue
            strings.extend(walk_strings(item, f"{path}.{key}"))
    return strings


def validate_source(source: Any, where: str) -> None:
    if not isinstance(source, dict):
        fail(f"{where}: expected a table")
    require_exact_fields(source, SOURCE_FIELDS, where)
    basis = require_enum(source["basis"], SOURCE_BASES, f"{where}.basis")
    for field in ("source", "version", "rights", "locator"):
        require_string(source[field], f"{where}.{field}")
    rights = source["rights"]
    if basis == "first-party-implementation":
        if rights != "Apache-2.0 OR MIT":
            fail(f"{where}.rights: first-party source must use the exact workspace license")
    elif "Apache-2.0 OR MIT" in rights:
        fail(
            f"{where}.rights: specification/source rights must not be conflated "
            "with Stratum's implementation license"
        )
    require_string_list(source["sections"], f"{where}.sections")


def validate_validation(
    validation: Any,
    where: str,
    registry_family: dict[str, Any],
    oracle_version: str,
) -> None:
    if not isinstance(validation, dict):
        fail(f"{where}: expected a table")
    require_exact_fields(validation, VALIDATION_FIELDS, where)
    require_enum(validation["kind"], VALIDATION_KINDS, f"{where}.kind")
    for field in VALIDATION_FIELDS - {"kind"}:
        require_string(validation[field], f"{where}.{field}")
    if validation["oracle"] != "GNU as" or validation["toolchain_family"] != "binutils":
        fail(f"{where}: the registry oracle must be recorded as GNU as/binutils")
    if validation["version"] != oracle_version:
        fail(f"{where}.version: expected registry baseline {oracle_version!r}")
    if validation["target"] != registry_family["binutils_target"]:
        fail(
            f"{where}.target: expected registry target "
            f"{registry_family['binutils_target']!r}"
        )


def validate_family(
    family: Any,
    index: int,
    registry_family: dict[str, Any],
    oracle_version: str,
) -> None:
    where = f"families[{index}]"
    if not isinstance(family, dict):
        fail(f"{where}: expected a table")
    require_exact_fields(family, FAMILY_FIELDS, where)

    name = require_string(family["name"], f"{where}.name")
    if name != registry_family["name"]:
        fail(
            f"{where}.name: expected registry-order family "
            f"{registry_family['name']!r}, found {name!r}"
        )
    try:
        date.fromisoformat(require_string(family["inventory_cutoff"], f"{where}.inventory_cutoff"))
    except ValueError as error:
        fail(f"{where}.inventory_cutoff: expected ISO date: {error}")

    inventory_status = require_enum(
        family["inventory_status"], INVENTORY_STATUSES, f"{where}.inventory_status"
    )
    require_enum(family["source_basis"], SOURCE_BASES, f"{where}.source_basis")
    implementation_status = require_enum(
        family["implementation_status"],
        IMPLEMENTATION_STATUSES,
        f"{where}.implementation_status",
    )
    implementation_license = require_string(
        family["implementation_license"], f"{where}.implementation_license"
    )
    if implementation_license != "Apache-2.0 OR MIT":
        fail(
            f"{where}.implementation_license: expected the workspace dual-license policy"
        )
    declared_scope_completeness = require_enum(
        family["declared_scope_completeness"],
        DECLARED_SCOPE_COMPLETENESS_STATUSES,
        f"{where}.declared_scope_completeness",
    )
    isa_completeness = require_enum(
        family["isa_completeness"],
        ISA_COMPLETENESS_TIERS,
        f"{where}.isa_completeness",
    )
    if (inventory_status == "blocked") != (
        implementation_status == "blocked-derived-table"
    ):
        fail(f"{where}: blocked inventory and implementation statuses must agree")
    if inventory_status == "blocked" and declared_scope_completeness == "complete":
        fail(f"{where}: a blocked implementation cannot claim complete declared-scope status")
    if inventory_status == "blocked" and isa_completeness == "full-isa":
        fail(f"{where}: a blocked implementation cannot claim full-isa completeness")

    evidence = require_string_list(family["evidence"], f"{where}.evidence")
    for evidence_index, item in enumerate(evidence):
        locator = item.split(" (", 1)[0]
        path = Path(locator)
        if path.is_absolute() or ".." in path.parts:
            fail(f"{where}.evidence[{evidence_index}]: expected a repository-relative path")
        if not (ROOT / path).exists():
            fail(f"{where}.evidence[{evidence_index}]: path does not exist: {locator}")
    declared_modes = require_string_list(
        family["declared_modes"], f"{where}.declared_modes", allow_empty=True
    )
    is_raw_only_mode = bool(declared_modes) and all(
        "raw" in mode for mode in declared_modes
    )
    if is_raw_only_mode and isa_completeness != "raw-transport-only":
        fail(
            f"{where}: raw-only declared modes {declared_modes!r} must use "
            "isa_completeness='raw-transport-only'"
        )
    if not is_raw_only_mode and isa_completeness == "raw-transport-only":
        fail(
            f"{where}: isa_completeness='raw-transport-only' requires raw-only declared_modes"
        )
    require_string_list(family["declared_extensions"], f"{where}.declared_extensions")
    require_string_list(family["explicit_exclusions"], f"{where}.explicit_exclusions")

    sources = family["sources"]
    if not isinstance(sources, list) or not sources:
        fail(f"{where}.sources: expected at least one source record")
    for source_index, source in enumerate(sources):
        validate_source(source, f"{where}.sources[{source_index}]")

    validations = family["validation"]
    if not isinstance(validations, list):
        fail(f"{where}.validation: expected a list")
    registry_target = registry_family["binutils_target"]
    if registry_target and not validations:
        fail(f"{where}.validation: registry oracle target requires a validation record")
    if not registry_target and validations:
        fail(f"{where}.validation: registry declares no black-box oracle target")
    for validation_index, validation in enumerate(validations):
        validate_validation(
            validation,
            f"{where}.validation[{validation_index}]",
            registry_family,
            oracle_version,
        )

    for path, string in walk_strings(family):
        for pattern in FORBIDDEN_IMPLEMENTATION_REFERENCES:
            if pattern.search(string):
                fail(
                    f"{path}: forbidden implementation-source reference {string!r}; "
                    "black-box references are allowed only under validation"
                )
        if FORBIDDEN_DATASET_REFERENCES.search(string):
            fail(
                f"{path}: prohibited upstream dataset or wasmparser reference {string!r}"
            )


def release_blockers(family: dict[str, Any]) -> list[str]:
    """Return reasons a validated family is not ready for a provenance-clean release."""
    blockers: list[str] = []
    raw_byte_transport = (
        family.get("declared_modes") == ["raw-byte-transport"]
        and family.get("declared_extensions") == ["raw-byte-transport"]
    )
    cleanroom_black_box = family.get("source_basis") == "cleanroom-black-box" or any(
        source.get("basis") == "cleanroom-black-box" for source in family.get("sources", [])
    )
    family_name = family.get("name") if isinstance(family.get("name"), str) else None
    publishable = is_family_publishable(family_name)
    if family["inventory_status"] != "recorded":
        blockers.append(f"inventory={family['inventory_status']}")
    if family["declared_scope_completeness"] != "complete":
        blockers.append(f"declared_scope_completeness={family['declared_scope_completeness']}")
    if raw_byte_transport and family.get("isa_completeness") != "raw-transport-only":
        blockers.append(f"transport-isa_completeness={family.get('isa_completeness')}")

    if raw_byte_transport:
        if family["source_basis"] != "first-party-implementation":
            blockers.append(f"transport-source_basis={family['source_basis']}")
        if family["implementation_status"] != "first-party":
            blockers.append(f"transport-implementation={family['implementation_status']}")
        if any(source["basis"] != "first-party-implementation" for source in family["sources"]):
            blockers.append("transport-sources=not-exclusively-first-party")
        if not any(
            item == "ir/asm/src/backend.rs (RawByteTargetBackend exhaustive proof)"
            for item in family.get("evidence", [])
        ):
            blockers.append("transport-evidence=missing-shared-exhaustive-proof")
        if not any(
            "transport convention" in exclusion.lower()
            for exclusion in family.get("explicit_exclusions", [])
        ):
            blockers.append("transport-exclusions=missing-non-isa-boundary")
    elif cleanroom_black_box:
        if family["implementation_status"] != "cleanroom-handwritten":
            blockers.append(f"cleanroom-implementation={family['implementation_status']}")
        if not any(source["basis"] == "cleanroom-black-box" for source in family["sources"]):
            blockers.append("cleanroom-sources=missing-cleanroom-black-box")
        name = family.get("name")
        if isinstance(name, str) and name:
            for required_doc in (f"be/asm/{name}/AUDIT.md", f"be/asm/{name}/THIRD_PARTY_NOTICES.md"):
                if not (ROOT / required_doc).is_file():
                    blockers.append(f"cleanroom-doc=missing-{required_doc}")
                elif required_doc not in family.get("evidence", []):
                    blockers.append(f"cleanroom-evidence=missing-{required_doc}")
            if publishable:
                if not (ROOT / "docs/provenance/cleanroom" / f"{name}.toml").is_file():
                    blockers.append(
                        f"cleanroom-spec=missing-docs/provenance/cleanroom/{name}.toml"
                    )
                if not family_has_external_oracle(family):
                    blockers.append("cleanroom-oracle=missing-external-oracle")
    else:
        if family["source_basis"] not in {"public-specification", "mixed"}:
            blockers.append(f"source_basis={family['source_basis']}")
        if family["implementation_status"] not in {"spec-derived", "mixed"}:
            blockers.append(f"implementation={family['implementation_status']}")
        if not any(source["basis"] == "public-specification" for source in family["sources"]):
            blockers.append("sources=no-public-specification")

    for source_index, source in enumerate(family["sources"]):
        if source["basis"] == "pending-approved-source":
            blockers.append(f"sources[{source_index}].basis=pending-approved-source")
        for field in ("source", "version", "rights", "locator"):
            if source[field].strip().lower().startswith("not-recorded"):
                blockers.append(f"sources[{source_index}].{field}=not-recorded")
        if source["basis"] == "public-specification":
            locator = source["locator"].strip()
            if "http://" not in locator and "https://" not in locator:
                blockers.append(f"sources[{source_index}].locator=missing-external-url")
            if "neutral architectural facts" in source["version"].strip().lower():
                blockers.append(f"sources[{source_index}].version=placeholder")
            if publishable:
                for url in URL_RE.findall(locator):
                    if banned_host := prohibited_tier1_url_host(url, family_name):
                        blockers.append(
                            f"sources[{source_index}].locator=prohibited-mirror:{banned_host}"
                        )
                sha_haystack = " ".join(
                    [locator, source["version"], *source["sections"]]
                )
                if not SHA256_HEX_RE.search(sha_haystack):
                    blockers.append(
                        f"sources[{source_index}].sha256=missing-verified-sha256"
                    )
        if any(section.strip().lower().startswith("not-recorded") for section in source["sections"]):
            blockers.append(f"sources[{source_index}].sections=not-recorded")
        for section in source["sections"]:
            for match in re.finditer(
                r"\b((?:be/asm|docs/provenance)/[^\s,;]+)\s+SHA-256\s+([0-9a-f]{64})\b",
                section,
            ):
                rel_path, expected_sha = match.group(1), match.group(2)
                target_file = ROOT / rel_path
                if not target_file.is_file():
                    blockers.append(f"sources[{source_index}].sha256=missing-file:{rel_path}")
                else:
                    actual_sha = hashlib.sha256(target_file.read_bytes()).hexdigest()
                    if actual_sha != expected_sha:
                        blockers.append(
                            f"sources[{source_index}].sha256=mismatch:{rel_path}"
                        )
        release_text = " ".join(
            [source["source"], source["rights"], source["locator"], *source["sections"]]
        ).lower()
        for phrase in UNSUITABLE_RELEASE_SOURCE_REFERENCES:
            if phrase in release_text:
                blockers.append(f"sources[{source_index}]=unsuitable:{phrase}")
                break
        rights_lower = source["rights"].lower()
        # Allow standard "Non-Confidential" notices on public Arm manuals while blocking
        # genuinely confidential / NDA / non-commercial / no-derivatives / SCSL sources.
        rights_checked = rights_lower.replace("non-confidential", "")
        if any(marker in rights_checked for marker in RESTRICTIVE_SOURCE_RIGHTS):
            name = family.get("name")
            if isinstance(name, str) and name:
                gas_dir = GAS_DIR_ALIASES.get(name, name)
                for crate_manifest in (
                    ROOT / "be/asm" / name / "Cargo.toml",
                    ROOT / "fe/gas" / gas_dir / "Cargo.toml",
                    ROOT / "emu" / name / "Cargo.toml",
                ):
                    if crate_manifest.is_file():
                        manifest_data = tomllib.loads(
                            crate_manifest.read_text(encoding="utf-8")
                        )
                        if manifest_data.get("package", {}).get("publish") is not False:
                            blockers.append(
                                f"restrictive-source-publish={crate_manifest.relative_to(ROOT)}-must-be-publish-false"
                            )
    return blockers


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--release",
        action="store_true",
        help="also require every family to be complete and precisely spec-sourced or an exact first-party raw-byte transport",
    )
    arguments = parser.parse_args()

    try:
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        registry = tomllib.loads(REGISTRY.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, tomllib.TOMLDecodeError) as error:
        fail(str(error))

    if not isinstance(manifest, dict):
        fail("manifest root must be an object")
    require_exact_fields(manifest, DOCUMENT_FIELDS, "manifest")
    if manifest["schema_version"] != 3:
        fail("manifest.schema_version: expected 3")

    registry_families = registry.get("families")
    if not isinstance(registry_families, list):
        fail("registry: missing families array")
    registry_names = [family.get("name") for family in registry_families]
    if len(registry_names) != EXPECTED_FAMILY_COUNT:
        fail(
            f"registry: expected exactly {EXPECTED_FAMILY_COUNT} families, "
            f"found {len(registry_names)}"
        )
    if len(registry_names) != len(set(registry_names)):
        fail("registry: duplicate family names")

    families = manifest["families"]
    if not isinstance(families, list):
        fail("manifest.families: expected a list")
    if len(families) != EXPECTED_FAMILY_COUNT:
        fail(
            f"manifest: expected exactly {EXPECTED_FAMILY_COUNT} families, "
            f"found {len(families)}"
        )
    manifest_names = [
        family.get("name") if isinstance(family, dict) else None for family in families
    ]
    if len(manifest_names) != len(set(manifest_names)):
        fail("manifest: duplicate family names")
    if set(manifest_names) != set(registry_names):
        missing = sorted(set(registry_names) - set(manifest_names))
        extra = sorted(set(manifest_names) - set(registry_names))
        fail(f"manifest/registry mismatch; missing={missing}, extra={extra}")

    baseline = registry.get("baselines", {}).get("binutils")
    oracle_version = require_string(baseline, "registry.baselines.binutils")
    for index, (family, registry_family) in enumerate(zip(families, registry_families)):
        validate_family(family, index, registry_family, oracle_version)

    if arguments.release:
        blocked = []
        for family in families:
            blockers = release_blockers(family)
            if blockers:
                blocked.append((family["name"], blockers))
        if blocked:
            print(
                f"backend provenance release gate: {len(blocked)} of {len(families)} "
                "families are not ready",
                file=sys.stderr,
            )
            for name, reasons in blocked:
                print(f"  {name}: {', '.join(reasons)}", file=sys.stderr)
            raise SystemExit(1)

    print(
        f"backend provenance: validated {len(families)} families"
        f"{' for release' if arguments.release else ''} "
        f"against {REGISTRY.relative_to(ROOT)}"
    )


if __name__ == "__main__":
    main()
