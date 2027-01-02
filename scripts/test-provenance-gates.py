#!/usr/bin/env python3
"""Adversarial self-tests for the provenance release and source-binding gates."""

from __future__ import annotations

import copy
import importlib.util
import re
import struct
import subprocess
import tempfile
from pathlib import Path
from types import ModuleType


ROOT = Path(__file__).resolve().parents[1]


def load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def expect_blocker(module: ModuleType, family: dict[str, object], fragment: str) -> None:
    blockers = module.release_blockers(family)
    if not any(fragment in blocker for blocker in blockers):
        raise AssertionError(f"missing blocker {fragment!r}: {blockers}")


def package(
    name: str,
    publish: list[str] | None,
    dependencies: list[dict[str, object]] | None = None,
) -> dict[str, object]:
    """Build a minimal cargo-metadata workspace package fixture."""
    return {
        "id": f"path+file:///workspace/{name}#0.1.0",
        "name": name,
        "publish": publish,
        "dependencies": dependencies or [],
    }


def dependency(
    name: str, kind: str | None = None, req: str | None = None
) -> dict[str, object]:
    """Build a local cargo-metadata dependency fixture."""
    item: dict[str, object] = {"name": name, "path": f"/workspace/{name}", "kind": kind}
    if req is not None:
        item["req"] = req
    return item


def metadata(*packages: dict[str, object]) -> dict[str, object]:
    """Build a minimal cargo-metadata workspace fixture."""
    return {
        "workspace_members": [item["id"] for item in packages],
        "packages": list(packages),
    }


def test_source_bindings(checker: ModuleType) -> None:
    """A usable flag, a plausible URL, or a hash elsewhere is not approval."""
    url = "https://publisher.invalid/manual.pdf"
    digest = "a" * 64
    source = {
        "title": "Reference", "publisher": "Publisher", "url": url, "version": "1",
        "sha256": digest, "rights": "Vendor copyright", "access": "official",
        "notes": "Instruction layouts", "opcode_level": True, "use_for_implementation": True,
    }
    record = {
        "family": "m32r", "status": "official", "implementation_usable": True,
        "retrieved": "2026-12-01", "sources": [source],
    }
    entry = {
        "basis": "public-specification", "locator": url,
        "version": f"verified PDF SHA-256 {digest}; manifest SHA-256 " + "b" * 64,
    }
    inventory = {"source_basis": "public-specification", "sources": [entry]}
    spec = {
        "family": "m32r", "status": "approved", "implementation": "handwritten",
        "source_basis": "public-spec", "sources": [{"url": url, "sha256": digest}],
        "forms": [{"mnemonic": "test"}],
    }

    def check(research: dict, neutral: dict, backend: dict) -> None:
        pins = checker.validate_record("m32r", research, backend)
        checker.validate_binding("m32r", neutral, backend, pins)

    def reject(fragment: str, research=record, neutral=spec, backend=inventory) -> None:
        try:
            check(research, neutral, backend)
        except ValueError as error:
            if fragment in str(error):
                return
            raise
        raise AssertionError(f"source checker did not reject {fragment}")

    check(record, spec, inventory)
    reject("must be a boolean", record | {"sources": [source | {"opcode_level": "true"}]})
    reject("unapproved access", record | {"sources": [source | {"access": "mirror"}]})
    reject("not pinned", record | {"sources": [source | {"sha256": "b" * 64}]})
    reject("not pinned", record | {"sources": [source | {"url": url + ".other"}]})
    reject("opcode-level", record | {"sources": [source | {"opcode_level": False}]})
    reject("conflicts", record | {
        "implementation_usable": False, "sources": [source | {"opcode_level": False}],
    })
    reject("forbidden", record | {
        "sources": [source, source | {"opcode_level": False, "notes": "fixtures/gas/"}],
    })
    reject("URL and SHA-256", neutral=spec | {
        "sources": [{"url": url + ".other", "sha256": digest}],
    })
    reject("URL and SHA-256", neutral=spec | {
        "sources": [{"url": url, "sha256": "b" * 64}],
    })
    reject("implementation", neutral=spec | {"implementation": "pending"})

    research = record | {
        "implementation_usable": False, "status": "approval-required",
        "sources": [source | {"access": "mirror", "use_for_implementation": False}],
    }
    black_box = {
        "source_basis": "cleanroom-black-box",
        "sources": [{"basis": "cleanroom-black-box", "locator": "docs/provenance/cleanroom/m32r.toml"}],
    }
    neutral = spec | {
        "source_basis": "approved-black-box", "cleanroom_policy": "two-team-black-box",
        "sources": [{"name": "Neutral facts"}],
    }
    check(research, neutral, black_box)
    reject("manual use not approved", record, neutral, black_box)
    reject("two-team", research, spec, black_box)
    reject("does not reference", research, neutral, black_box | {"sources": []})

    form = {
        "mnemonic": "add", "feature": "base", "syntax": "add <rd>",
        "size": 2, "endian": "target", "mask": "0xf000", "value": "0x8000",
    }
    reg = {"name": "rd", "kind": "register"}
    checker.validate_form(form | {"operands": [reg | {"bits": "rd[11:8]"}]}, "lsb0")
    checker.validate_form(form | {"operands": [reg | {"bits": "4,6:8"}]}, "msb0")
    checker.validate_form(form | {
        "size": 1, "size_kind": "minimum-from-byte-cycle-table", "encoding_bit_count": 16,
    }, None)
    checker.validate_form(form | {
        "size": 4, "size_kind": "minimum-from-byte-cycle-table", "encoding_bit_count": 16,
    }, None)
    high = {"instruction_lsb": 8, "value_lsb": 4, "width": 4}
    low = {"instruction_lsb": 0, "value_lsb": 0, "width": 4}
    checker.validate_form(form | {"operands": [reg | {"fields": [high, low]}]}, None)
    checker.validate_form(form | {"operands": [reg | {"bits": "11:0"}]}, "lsb0", single_field=True)
    try:
        checker.validate_form(form | {"operands": [reg | {"bits": "11:1"}]}, "lsb0", single_field=True)
    except ValueError as error:
        if "sole field" not in str(error):
            raise
    else:
        raise AssertionError("accepted a truncated sole field")
    for change, numbering in (
        ({"value": "0x8001"}, None),
        ({"size": 1}, None),
        ({"size": 1 << 40}, "lsb0"),
        ({"size_kind": "minimum-from-byte-cycle-table", "encoding_bit_count": 1 << 40}, None),
        ({"operands": [reg]}, None),
        ({"operands": [reg | {"bits": "", "kind": "register"}]}, None),
        ({"operands": [reg | {"bits": "11:0", "kind": "unknown"}]}, "lsb0"),
        ({"operands": [reg | {"bits": "3:7"}]}, "msb0"),
        ({"operands": [reg | {"bits": "3:7"}]}, "lsb0"),
        ({"operands": [reg | {"bits": "3:1,1"}]}, "lsb0"),
        ({"operands": [reg | {"bits": "16:15"}]}, "lsb0"),
        ({"operands": [reg | {"fields": [high | {"instruction_lsb": 11}]}]}, None),
        ({"operands": [reg | {"fields": [high | {"value_lsb": -1}]}]}, None),
        ({"operands": [reg | {"fields": [high, low | {"value_lsb": 1}]}]}, None),
    ):
        try:
            checker.validate_form(form | change, numbering)
        except ValueError:
            continue
        raise AssertionError(f"accepted inconsistent instruction layout: {change}")

    short = {"mnemonic": "branch", "size": 2, "mask": "0xff", "value": "0xc0"}
    long = {"mnemonic": "system", "size": 2, "mask": "0xffff", "value": "0xf0c0"}
    spec = {"opcode_order": "most-significant-byte-first", "forms": [short, long]}
    checker.validate_prefixes(spec)
    try:
        checker.validate_prefixes(spec | {"forms": [short, long | {"value": "0xc0f0"}]})
    except ValueError as error:
        if "ambiguous opcode prefixes" not in str(error):
            raise
    else:
        raise AssertionError("accepted a fixed word that also matches a branch prefix")


def test_register_probes(probe: ModuleType) -> None:
    """Synthetic stream layouts; no compiler, assembler or backend input."""
    designer = load("register_samples", probe.REGISTER_PROBES)
    form = {
        "syntax": "demo <rs>,<rd>", "mnemonic": "demo", "size": 2,
        "feature": "fr30", "mask": "0xff00", "value": "0x7300",
    }
    record = {"family": "fr30", "forms": [form]}
    (index, flags, samples), = designer.register_probes(record, 4)
    if index != 1 or flags or len(samples) != 13:
        raise AssertionError("unexpected probe selection")
    variable = bytes((a << 4) | b for a, b in samples)
    data = b"".join(bytes([0x73, value]) for value in variable)
    layout = probe.register_layout("fr30", form, samples, data, "big")
    if layout != ("big", [12, 13, 14, 15], [8, 9, 10, 11]):
        raise AssertionError(f"wrong big-endian stream bit order: {layout}")
    wide = form | {"feature": "iq2000", "syntax": "demo <rd>,<rt>",
                   "size": 4, "mask": "0xfffffc00", "value": "0x12340000"}
    for exhaustive, count in ((False, 17), (True, 1024)):
        (_, _, pairs), = designer.register_probes({"family": "iq2000", "forms": [wide]}, 5,
                                                  exhaustive=exhaustive)
        words = b"".join((0x12340000 | (a << 5) | b).to_bytes(4, "big") for a, b in pairs)
        layout = probe.register_layout("iq2000", wide, pairs, words, "big")
        if len(pairs) != count or layout != ("big", [29, 30, 31, 16, 17], [24, 25, 26, 27, 28]):
            raise AssertionError(f"wrong cross-byte field order: {layout}")
    for family, prefix, mask, value, expected, offset in (
        ("crx", b"\xab\x12", "0xffffff00", "0x12ab7300", "halfword-swapped", 16),
        ("mn10300", b"\x12\xab", "0xffff", "0x12ab", "prefix", 16),
    ):
        words = b"".join(prefix + bytes([v]) + (b"\x73" if family == "crx" else b"")
                         for v in variable)
        synthetic = {"size": len(words) // len(samples), "mask": mask, "value": value}
        layout = probe.register_layout(family, synthetic, samples, words, "little")
        if layout != (expected, list(range(offset + 4, offset + 8)), list(range(offset, offset + 4))):
            raise AssertionError(f"incorrect multi-byte layout: {layout}")
    for malformed in (
        data[:-1], data + b"\0", bytes(len(data)),
        b"".join(bytes([0x72, v]) for v in variable),  # Different fixed bits.
        b"".join(bytes([0x73, (v & 15) * 17]) for v in variable),  # Tied operands.
        b"".join(bytes([0x73 ^ (v & 1), v]) for v in variable),  # Duplicated bit.
        b"".join(bytes([0x73 ^ (v.bit_count() & 1), v]) for v in variable),
    ):
        try:
            probe.register_layout("fr30", form, samples, malformed, "big")
        except ValueError:
            continue
        raise AssertionError("accepted ambiguous, truncated or contradictory probe observations")

    # Synthetic big-endian ELF32 with .text followed by .shstrtab.
    names = b"\0.text\0.shstrtab\0"
    table = (52 + len(data) + len(names) + 3) & ~3
    obj = bytearray(table + 120)
    struct.pack_into(">16sHHIIIII6H", obj, 0, b"\x7fELF\x01\x02\x01",
                     1, 1, 1, 0, 0, table, 0, 52, 0, 0, 40, 3, 2)
    obj[52:52 + len(data + names)] = data + names
    struct.pack_into(">10I", obj, table + 40, 1, 1, 6, 0, 52, len(data), 0, 0, 2, 0)
    struct.pack_into(">10I", obj, table + 80, 7, 3, 0, 0, 52 + len(data), len(names), 0, 0, 1, 0)
    if probe.text_bytes(obj, "fr30", "big") != data:
        raise AssertionError("wrong ELF32 payload")
    try:
        probe.text_bytes(obj, "fr30", "little")
    except ValueError:
        pass
    else:
        raise AssertionError("accepted contradictory ELF byte order")


def main() -> None:
    test_source_bindings(load("spec_sources", ROOT / "scripts/check-spec-sources.py"))
    provenance = load(
        "backend_provenance", ROOT / "scripts/check-backend-provenance.py"
    )
    separation = load(
        "backend_source_separation",
        ROOT / "scripts/check-backend-source-separation.py",
    )
    publish_closure = load(
        "publish_closure", ROOT / "scripts/check-publish-closure.py"
    )
    release_gates = load(
        "release_provenance_gates", ROOT / "scripts/check-release-provenance-gates.py"
    )

    published_leaf = package("published_leaf", None)
    unpublished_leaf = package("unpublished_leaf", [])
    unpublished_owner = package(
        "unpublished_owner", [], [dependency("unpublished_leaf")]
    )
    dev_owner = package(
        "dev_owner", None, [dependency("unpublished_leaf", "dev")]
    )
    valid_publish_metadata = metadata(
        published_leaf, unpublished_leaf, unpublished_owner, dev_owner
    )
    if blockers := publish_closure.publication_blockers(valid_publish_metadata):
        raise AssertionError(f"valid publication closure was blocked: {blockers}")

    normal_owner = package(
        "normal_owner", None, [dependency("unpublished_leaf")]
    )
    build_owner = package(
        "build_owner", None, [dependency("unpublished_leaf", "build")]
    )
    versioned_dev_owner = package(
        "versioned_dev_owner", None, [dependency("unpublished_leaf", "dev", "^0.1.0")]
    )
    transitive_owner = package(
        "transitive_owner", None, [dependency("unpublished_owner")]
    )
    invalid_publish_metadata = metadata(
        unpublished_leaf,
        unpublished_owner,
        normal_owner,
        build_owner,
        versioned_dev_owner,
        transitive_owner,
    )
    blockers = publish_closure.publication_blockers(invalid_publish_metadata)
    for fragment in (
        "normal_owner is publishable but its normal workspace dependency unpublished_leaf",
        "build_owner is publishable but its build workspace dependency unpublished_leaf",
        "versioned_dev_owner is publishable but its versioned dev workspace dependency unpublished_leaf",
        "transitive_owner is publishable but its normal workspace dependency unpublished_owner",
    ):
        if not any(fragment in blocker for blocker in blockers):
            raise AssertionError(f"missing publication blocker {fragment!r}: {blockers}")

    valid: dict[str, object] = {
        "inventory_status": "recorded",
        "source_basis": "public-specification",
        "implementation_status": "spec-derived",
        "declared_scope_completeness": "complete",
        "isa_completeness": "full-isa",
        "sources": [
            {
                "basis": "public-specification",
                "source": "Official public ISA manual",
                "version": "Revision 1, 2026-01-01",
                "rights": "Official publicly downloadable specification; neutral facts only",
                "locator": "https://example.invalid/manual.pdf",
                "sections": ["Chapter 4 opcode map (SHA-256 " + ("a" * 64) + ")"],
            }
        ],
    }
    if blockers := provenance.release_blockers(valid):
        raise AssertionError(f"valid release fixture was blocked: {blockers}")

    transport: dict[str, object] = {
        "inventory_status": "recorded",
        "source_basis": "first-party-implementation",
        "implementation_status": "first-party",
        "declared_scope_completeness": "complete",
        "isa_completeness": "raw-transport-only",
        "declared_modes": ["raw-byte-transport"],
        "declared_extensions": ["raw-byte-transport"],
        "evidence": [
            "ir/asm/src/backend.rs (RawByteTargetBackend exhaustive proof)"
        ],
        "explicit_exclusions": [
            "The one-byte boundary is a transport convention, not an ISA fact."
        ],
        "sources": [
            {
                "basis": "first-party-implementation",
                "source": "Stratum architecture-neutral byte transport",
                "version": "2026-07-11 exhaustive proof",
                "rights": "Apache-2.0 OR MIT",
                "locator": "ir/asm/src/backend.rs",
                "sections": ["All 256 byte values"],
            }
        ],
    }
    if blockers := provenance.release_blockers(transport):
        raise AssertionError(f"valid first-party transport was blocked: {blockers}")

    fixture = copy.deepcopy(transport)
    fixture["evidence"] = []
    expect_blocker(provenance, fixture, "transport-evidence=missing")

    fixture = copy.deepcopy(transport)
    fixture["explicit_exclusions"] = []
    expect_blocker(provenance, fixture, "transport-exclusions=missing")

    fixture = copy.deepcopy(transport)
    fixture["sources"][0]["basis"] = "public-specification"  # type: ignore[index]
    expect_blocker(provenance, fixture, "transport-sources=not-exclusively-first-party")

    fixture = copy.deepcopy(transport)
    fixture["isa_completeness"] = "full-isa"
    expect_blocker(provenance, fixture, "transport-isa_completeness=full-isa")

    fixture = copy.deepcopy(valid)
    fixture["declared_scope_completeness"] = "partial"
    expect_blocker(provenance, fixture, "declared_scope_completeness=partial")

    fixture = copy.deepcopy(valid)
    fixture["source_basis"] = "pending-approved-source"
    expect_blocker(provenance, fixture, "source_basis=pending-approved-source")

    fixture = copy.deepcopy(valid)
    fixture["implementation_status"] = "first-party"
    expect_blocker(provenance, fixture, "implementation=first-party")

    fixture = copy.deepcopy(valid)
    fixture["sources"][0]["basis"] = "pending-approved-source"  # type: ignore[index]
    expect_blocker(provenance, fixture, "basis=pending-approved-source")
    expect_blocker(provenance, fixture, "no-public-specification")

    fixture = copy.deepcopy(valid)
    fixture["sources"][0]["rights"] = "Approval pending; do not use"  # type: ignore[index]
    expect_blocker(provenance, fixture, "unsuitable:approval pending")

    fixture = copy.deepcopy(valid)
    fixture["sources"][0]["version"] = "not-recorded"  # type: ignore[index]
    expect_blocker(provenance, fixture, "version=not-recorded")

    fixture = copy.deepcopy(valid)
    fixture["sources"][0]["locator"] = "be/asm/example/README.md"  # type: ignore[index]
    expect_blocker(provenance, fixture, "locator=missing-external-url")

    fixture = copy.deepcopy(valid)
    fixture["sources"][0]["version"] = "2026-12-01; neutral architectural facts"  # type: ignore[index]
    expect_blocker(provenance, fixture, "version=placeholder")

    fixture = copy.deepcopy(valid)
    fixture["sources"][0]["sections"] = [  # type: ignore[index]
        "Checked manifest be/asm/cris/spec/cris-v32-scope.tsv SHA-256 " + ("0" * 64)
    ]
    expect_blocker(provenance, fixture, "sha256=mismatch:be/asm/cris/spec/cris-v32-scope.tsv")

    cleanroom: dict[str, object] = {
        "name": "crx",
        "inventory_status": "recorded",
        "source_basis": "cleanroom-black-box",
        "implementation_status": "cleanroom-handwritten",
        "declared_scope_completeness": "complete",
        "isa_completeness": "core-subset",
        "evidence": [
            "be/asm/crx/AUDIT.md",
            "be/asm/crx/THIRD_PARTY_NOTICES.md",
        ],
        "validation": [{"kind": "black-box-output"}],
        "sources": [
            {
                "basis": "cleanroom-black-box",
                "source": "Stratum two-team clean-room specification",
                "version": "2026-12-02",
                "rights": "Clean-room neutral architectural facts; audited in AUDIT.md",
                "locator": "docs/provenance/cleanroom/crx.toml",
                "sections": ["Core instruction encodings"],
            }
        ],
    }
    if blockers := provenance.release_blockers(cleanroom):
        raise AssertionError(f"valid cleanroom-black-box fixture was blocked: {blockers}")

    fixture = copy.deepcopy(cleanroom)
    fixture["implementation_status"] = "spec-derived"
    expect_blocker(provenance, fixture, "cleanroom-implementation=spec-derived")

    fixture = copy.deepcopy(cleanroom)
    fixture["evidence"] = ["be/asm/crx/AUDIT.md"]
    expect_blocker(provenance, fixture, "cleanroom-evidence=missing-be/asm/crx/THIRD_PARTY_NOTICES.md")

    fixture = copy.deepcopy(cleanroom)
    fixture["sources"][0]["basis"] = "public-specification"  # type: ignore[index]
    expect_blocker(provenance, fixture, "cleanroom-sources=missing-cleanroom-black-box")

    mixed_cleanroom = copy.deepcopy(cleanroom)
    mixed_cleanroom["source_basis"] = "mixed"
    mixed_cleanroom["implementation_status"] = "mixed"
    expect_blocker(provenance, mixed_cleanroom, "cleanroom-implementation=mixed")

    # Tier 1 official-host-only mirror bans + mmix/parisc allowlists + verified SHA-256 requirement.
    for mirror_url, expected_host in (
        ("https://bitsavers.org/pdf/foo.pdf", "bitsavers.org"),
        ("https://web.archive.org/web/2020/https://example.invalid/foo.pdf", "web.archive.org"),
        ("https://ece.lsu.edu/ee4720/alphav4.pdf", "ece.lsu.edu"),
        ("https://www.csd.uoc.gr/~hy425/dlx.html", "www.csd.uoc.gr"),
        ("https://cs.ox.ac.uk/people/foo/isa.pdf", "cs.ox.ac.uk"),
        ("https://parisc.docs.kernel.org/en/latest/foo.pdf", "parisc.docs.kernel.org"),
    ):
        fixture = copy.deepcopy(valid)
        fixture["sources"][0]["locator"] = mirror_url  # type: ignore[index]
        expect_blocker(provenance, fixture, f"prohibited-mirror:{expected_host}")

    mmix_fixture = copy.deepcopy(valid)
    mmix_fixture["name"] = "mmix"
    mmix_fixture["sources"][0]["locator"] = "https://cs.stanford.edu/~knuth/mmop.html"  # type: ignore[index]
    if blockers := provenance.release_blockers(mmix_fixture):
        raise AssertionError(f"mmix allowlisted locator was blocked: {blockers}")

    parisc_fixture = copy.deepcopy(valid)
    parisc_fixture["name"] = "parisc"
    parisc_fixture["sources"][0]["locator"] = "https://parisc.docs.kernel.org/en/latest/_downloads/Pa11_acd.pdf"  # type: ignore[index]
    parisc_fixture["sources"][0]["rights"] = "Copyright Hewlett-Packard Company. All rights reserved; bare hardware encoding facts only."  # type: ignore[index]
    if blockers := provenance.release_blockers(parisc_fixture):
        raise AssertionError(f"parisc allowlisted locator / standard copyright notice was blocked: {blockers}")

    non_mmix_knuth = copy.deepcopy(valid)
    non_mmix_knuth["name"] = "synthetic_other"
    non_mmix_knuth["sources"][0]["locator"] = "https://cs.stanford.edu/~knuth/mmop.html"  # type: ignore[index]
    expect_blocker(provenance, non_mmix_knuth, "prohibited-mirror:cs.stanford.edu")

    non_parisc_kernel = copy.deepcopy(valid)
    non_parisc_kernel["name"] = "synthetic_other"
    non_parisc_kernel["sources"][0]["locator"] = "https://parisc.docs.kernel.org/en/latest/Pa11_acd.pdf"  # type: ignore[index]
    expect_blocker(provenance, non_parisc_kernel, "prohibited-mirror:parisc.docs.kernel.org")

    standard_arr = copy.deepcopy(valid)
    standard_arr["sources"][0]["rights"] = "Copyright Vendor (Non-Confidential). All rights reserved; bare hardware encoding facts only."  # type: ignore[index]
    if blockers := provenance.release_blockers(standard_arr):
        raise AssertionError(f"standard copyright notice on official Tier 1 spec was blocked: {blockers}")

    no_sha = copy.deepcopy(valid)
    no_sha["sources"][0]["sections"] = ["Chapter 4 opcode map"]  # type: ignore[index]
    expect_blocker(provenance, no_sha, "sha256=missing-verified-sha256")

    # Tier 2 missing cleanroom/<family>.toml / missing external oracle + restrictive-source-publish.
    orig_root = provenance.ROOT
    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            (tmp_root / "be/asm/synth").mkdir(parents=True)
            (tmp_root / "be/asm/synth/Cargo.toml").write_text(
                '[package]\nname = "stratum_asm_synth"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (tmp_root / "be/asm/synth/AUDIT.md").write_text("# Audit\n", encoding="utf-8")
            (tmp_root / "be/asm/synth/THIRD_PARTY_NOTICES.md").write_text(
                "# Notices\nCopyright Stratum\n", encoding="utf-8"
            )
            (tmp_root / "docs/provenance/cleanroom").mkdir(parents=True)
            provenance.ROOT = tmp_root

            restrictive_published = copy.deepcopy(valid)
            restrictive_published["name"] = "synth"
            restrictive_published["sources"][0]["rights"] = "Copyright Vendor; CC BY-NC-ND 4.0"  # type: ignore[index]
            expect_blocker(provenance, restrictive_published, "restrictive-source-publish")

            (tmp_root / "be/asm/synth_locked").mkdir(parents=True)
            (tmp_root / "be/asm/synth_locked/Cargo.toml").write_text(
                '[package]\nname = "stratum_asm_synth_locked"\nversion = "0.1.0"\npublish = false\n',
                encoding="utf-8",
            )
            restrictive_locked = copy.deepcopy(valid)
            restrictive_locked["name"] = "synth_locked"
            restrictive_locked["sources"][0]["rights"] = "Copyright Vendor; CC BY-NC-ND 4.0"  # type: ignore[index]
            if any("restrictive-source-publish" in b for b in provenance.release_blockers(restrictive_locked)):
                raise AssertionError("publish=false crate should not trigger restrictive-source-publish")

            tier2_synth = copy.deepcopy(cleanroom)
            tier2_synth["name"] = "synth"
            tier2_synth["evidence"] = [
                "be/asm/synth/AUDIT.md",
                "be/asm/synth/THIRD_PARTY_NOTICES.md",
            ]
            expect_blocker(
                provenance,
                tier2_synth,
                "cleanroom-spec=missing-docs/provenance/cleanroom/synth.toml",
            )

            (tmp_root / "docs/provenance/cleanroom/synth.toml").write_text(
                'family = "synth"\nstatus = "approved"\n', encoding="utf-8"
            )
            tier2_no_oracle = copy.deepcopy(tier2_synth)
            tier2_no_oracle["validation"] = []
            expect_blocker(
                provenance, tier2_no_oracle, "cleanroom-oracle=missing-external-oracle"
            )
            if blockers := provenance.release_blockers(tier2_synth):
                raise AssertionError(f"valid synthetic Tier 2 fixture was blocked: {blockers}")
    finally:
        provenance.ROOT = orig_root

    # Manifest hex scanner coverage (splitting on ':' / whitespace rather than '\t').
    manifest_pat = re.compile(
        r"copyright|free software foundation|\bgpl\b|\bdg-(?:do|options|error|warning|final)\b|gas/testsuite",
        re.IGNORECASE,
    )
    def scan_manifest_text(content: str) -> list[str]:
        hits: list[str] = []
        for line in content.splitlines():
            for field in re.split(r"[\s:]+", line):
                if len(field) >= 8 and len(field) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", field):
                    decoded = bytes.fromhex(field).decode("utf-8", errors="ignore")
                    if manifest_pat.search(decoded):
                        hits.append(decoded)
        return hits

    clean_manifest = (
        f"binutils_version: {b'GNU assembler 2.47'.hex()}\n"
        f"source: {b'.text\\n\\tnop\\n'.hex()}\n"
    )
    if hits := scan_manifest_text(clean_manifest):
        raise AssertionError(f"clean manifest triggered hex scanner: {hits}")
    tainted_manifest = f"source: {b'# dg-do assemble\\n# Free Software Foundation\\n'.hex()}\n"
    if not scan_manifest_text(tainted_manifest):
        raise AssertionError("tainted colon-separated manifest hex payload bypassed scanner")

    # ELF64 .o scanner: allow .note.gnu.property ('GNU\0'), reject .comment and GPL/FSF strings.
    def make_elf64(sections: list[tuple[str, int, bytes]]) -> bytes:
        shstrtab = bytearray(b"\x00")
        name_offsets: list[int] = [0]
        for sec_name, _, _ in sections:
            name_offsets.append(len(shstrtab))
            shstrtab.extend(sec_name.encode("ascii") + b"\x00")
        name_offsets.append(len(shstrtab))
        shstrtab.extend(b".shstrtab\x00")

        all_sections = [("", 0, b"")] + list(sections) + [(".shstrtab", 3, bytes(shstrtab))]
        ehdr_size = 64
        payload = bytearray(b"\x00" * ehdr_size)
        sec_metas: list[tuple[int, int, int, int]] = []
        for idx, (_, sh_type, data_bytes) in enumerate(all_sections):
            off = len(payload) if idx > 0 else 0
            payload.extend(data_bytes)
            sec_metas.append((name_offsets[idx], sh_type, off, len(data_bytes)))
        e_shoff = len(payload)
        for sh_name, sh_type, sh_off, sh_size in sec_metas:
            payload.extend(
                struct.pack("<IIQQQQIIQQ", sh_name, sh_type, 0, 0, sh_off, sh_size, 0, 0, 1, 0)
            )
        ehdr = struct.pack(
            "<16sHHIQQQIHHHHHH",
            b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
            1, 62, 1, 0, 0, e_shoff, 0, ehdr_size, 0, 0, 64, len(all_sections), len(all_sections) - 1,
        )
        payload[:ehdr_size] = ehdr
        return bytes(payload)

    def scan_elf_object(raw: bytes) -> str | None:
        marker_re = re.compile(
            r"free software foundation|gnu general public license|\bgpl\b|\bgplv?[23]\b|\bdg-(?:do|options|error|warning|final)\b|gnu assembler|gnu binutils",
            re.IGNORECASE,
        )
        e_shoff = struct.unpack_from("<Q", raw, 40)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
        sh_fmt = "<IIQQQQIIQQ"
        str_hdr = struct.unpack_from(sh_fmt, raw, e_shoff + e_shstrndx * e_shentsize)
        strtab = raw[str_hdr[4] : str_hdr[4] + str_hdr[5]]
        masked = bytearray(raw)
        for idx in range(e_shnum):
            hdr = struct.unpack_from(sh_fmt, raw, e_shoff + idx * e_shentsize)
            name_idx, sh_type, sh_off, sh_size = hdr[0], hdr[1], hdr[4], hdr[5]
            end = strtab.find(b"\x00", name_idx)
            sec_name = strtab[name_idx : (end if end >= 0 else len(strtab))].decode("ascii", "replace")
            if sec_name == ".comment":
                return "forbidden .comment section"
            if sec_name == ".note.gnu.property" and sh_size > 0:
                masked[sh_off : sh_off + sh_size] = b"\x00" * sh_size
        for run in re.findall(rb"[ -~]{4,}", bytes(masked)):
            text = run.decode("ascii", "ignore")
            if marker_re.search(text):
                return f"forbidden marker: {text}"
        return None

    clean_elf = make_elf64([(".text", 1, b"\x90\xc3"), (".note.gnu.property", 7, b"\x04\x00\x00\x00GNU\x00")])
    # Check the offline Team A probe parser with a synthetic object, not oracle data.
    probe = load("probe_cleanroom_oracle", ROOT / "scripts/probe-cleanroom-oracle.py")
    test_register_probes(probe)
    for code, stdout, expected in (
        (0, b"", 0), (1, b"", 2), (1, b"Team A: mismatch", 1), (2, b"Team A: mismatch", 2),
    ):
        if probe.container_status(subprocess.CompletedProcess([], code, stdout)) != expected:
            raise AssertionError(f"incorrect probe status for {code}, {stdout!r}")
    payload = b"\x01\x02\x03\x04"
    obj = bytearray(make_elf64([(".text", 1, payload)]))
    table = struct.unpack_from("<Q", obj, 40)[0]
    struct.pack_into("<H", obj, 18, 256)
    struct.pack_into("<I", obj, 48, probe.KVX_FLAGS["kv3-1"])
    struct.pack_into("<Q", obj, table + 48, 0)  # Null section has no alignment.
    struct.pack_into("<Q", obj, table + 64 + 8, 6)  # Executable, allocated .text.
    if probe.text_bytes(obj, "kv3-1") != payload:
        raise AssertionError("oracle probe did not preserve the complete .text")
    for data, mode in ((obj, "kv3-2"), (obj[:-1], "kv3-1"), (clean_elf, "kv3-1")):
        try:
            probe.text_bytes(data, mode)
        except ValueError:
            continue
        raise AssertionError("oracle probe accepted wrong mode or malformed object")

    if err := scan_elf_object(clean_elf):
        raise AssertionError(f"clean .note.gnu.property ELF false-positived: {err}")
    comment_elf = make_elf64([(".text", 1, b"\x90"), (".comment", 1, b"GCC: (Ubuntu) 13.0\x00")])
    if not scan_elf_object(comment_elf):
        raise AssertionError(".comment ELF section was not rejected")
    gpl_elf = make_elf64([(".rodata", 1, b"Free Software Foundation\x00")])
    if not scan_elf_object(gpl_elf):
        raise AssertionError("GPL/FSF string in ELF .rodata was not rejected")

    # web.yml gate & axodotdev header validation.
    valid_web = (ROOT / ".github/workflows/web.yml").read_text(encoding="utf-8")
    release_gates.validate_web_workflow(valid_web)
    release_gates.validate_axodotdev_header(
        (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8"),
        "2022-2024",
        ".github/workflows/release.yml",
    )
    for bad_web, desc in (
        (valid_web.replace("run: cargo deny check", "run: true"), "missing cargo deny check"),
        (valid_web.replace("RELEASE_ISA_PROVENANCE=1 ", ""), "missing RELEASE_ISA_PROVENANCE=1"),
        (valid_web.replace("cp LICENSE-APACHE LICENSE-MIT THIRD_PARTY_NOTICES.md public/", "true"), "missing public/ copy"),
        (valid_web.replace("Modified by Stratum contributors (Apache-2.0 §4(b))", "Modified"), "missing axodotdev §4(b) header"),
    ):
        try:
            release_gates.validate_web_workflow(bad_web)
        except SystemExit:
            pass
        else:
            raise AssertionError(f"validate_web_workflow accepted invalid input ({desc})")

    if not separation.CLEANROOM_VENDOR_MANUAL_SOURCE.search(
        "Stratum two-team clean-room specification (Altera/Intel Nios II Classic Processor Reference Handbook)"
    ):
        raise AssertionError("cleanroom source regex failed to reject vendor manual citation")
    if separation.CLEANROOM_VENDOR_MANUAL_SOURCE.search(
        "Stratum two-team clean-room specification (Altera/Intel Nios II Classic neutral architecture facts; see AUDIT.md)"
    ):
        raise AssertionError("cleanroom source regex rejected valid neutral clean-room citation")
    if not separation.CLEANROOM_VENDOR_MANUAL_README.search(
        "Neutral instruction encoding facts are derived from the publicly available Foo Manual."
    ):
        raise AssertionError("cleanroom README regex failed to reject vendor manual claim")

    rust = r'''
const QUOTE: char = '"';
const URL: &str = "https://example.invalid/manual";
// TableProvenance { source: "Stratum fake", license: "Apache-2.0 OR MIT", baseline: "fake" }
/* outer /* TableProvenance { source: "Stratum nested fake" } */ comment */
const PROVENANCE: &[TableProvenance] = &[TableProvenance {
    source: "Stratum live",
    license: "Apache-2.0 OR MIT",
    baseline: "live",
}];
'''
    cleaned = separation.without_comments(rust)
    records = list(separation.RECORD.finditer(cleaned))
    if len(records) != 1 or "Stratum live" not in records[0]["body"]:
        raise AssertionError("comment stripping admitted a spoofed provenance record")
    if "https://example.invalid/manual" not in cleaned:
        raise AssertionError("comment stripping corrupted a URL inside a Rust string")

    print("provenance gate self-test: ok")


if __name__ == "__main__":
    main()
