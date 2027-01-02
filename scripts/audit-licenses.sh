#!/usr/bin/env bash
set -euo pipefail

repo_root="$(git rev-parse --show-toplevel)"
cd "$repo_root"

failures=0

fail() {
    printf 'license audit: %s\n' "$*" >&2
    failures=$((failures + 1))
}

case "${RELEASE_ISA_PROVENANCE:-0}" in
    0 | 1) ;;
    *) fail "RELEASE_ISA_PROVENANCE must be exactly 0 or 1" ;;
esac

require_tool() {
    command -v "$1" >/dev/null 2>&1 || fail "missing required tool: $1"
}

toml_publish_is_false() {
    python3 - "$1" <<'PY'
import pathlib, sys, tomllib
data = tomllib.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if data.get("package", {}).get("publish") is not False:
    raise SystemExit(1)
PY
}

gas_dir_for_family() {
    case "$1" in
        parisc) printf 'hppa\n' ;;
        powerpc) printf 'ppc\n' ;;
        superh) printf 'sh\n' ;;
        systemz) printf 's390\n' ;;
        *) printf '%s\n' "$1" ;;
    esac
}

require_tool cargo
require_tool cmp
require_tool git
require_tool jq
require_tool python3
require_tool rg

metadata="$(mktemp)"
trap 'rm -f "$metadata"' EXIT
cargo metadata --locked --no-deps --format-version 1 >"$metadata"

if [[ -f scripts/check-publish-closure.py ]]; then
    python3 scripts/check-publish-closure.py "$metadata" ||
        fail "workspace package publication graph is not dependency-closed"
else
    fail "missing publication closure checker: scripts/check-publish-closure.py"
fi

[[ -f LICENSE-APACHE ]] || fail "workspace root is missing LICENSE-APACHE"
[[ -f LICENSE-MIT ]] || fail "workspace root is missing LICENSE-MIT"

while IFS=$'\t' read -r name dir declared_license publishable; do
    [[ -n "$name" && -n "$dir" ]] || continue
    [[ "$declared_license" == "Apache-2.0 OR MIT" ]] ||
        fail "$name package license must be exactly Apache-2.0 OR MIT"
    [[ -f "$dir/LICENSE-APACHE" ]] ||
        fail "$name package is missing LICENSE-APACHE"
    [[ ! -f "$dir/LICENSE-APACHE" ]] || cmp -s LICENSE-APACHE "$dir/LICENSE-APACHE" ||
        fail "$name package LICENSE-APACHE differs from the workspace license"
    [[ -f "$dir/LICENSE-MIT" ]] ||
        fail "$name package is missing LICENSE-MIT"
    [[ ! -f "$dir/LICENSE-MIT" ]] || cmp -s LICENSE-MIT "$dir/LICENSE-MIT" ||
        fail "$name package LICENSE-MIT differs from the workspace license"
    if [[ "$publishable" == "true" ]]; then
        if ! python3 - "$dir/Cargo.toml" <<'PY'; then
import fnmatch, pathlib, sys, tomllib
manifest = pathlib.Path(sys.argv[1])
data = tomllib.loads(manifest.read_text(encoding="utf-8"))
pkg = data.get("package", {})
includes = pkg.get("include")
excludes = pkg.get("exclude", [])
required = ["LICENSE-APACHE", "LICENSE-MIT"]
for optional_doc in ("THIRD_PARTY_NOTICES.md", "AUDIT.md"):
    if (manifest.parent / optional_doc).is_file():
        required.append(optional_doc)
def matches(pat: str, name: str) -> bool:
    p = pat.lstrip("/")
    return fnmatch.fnmatch(name, p) or fnmatch.fnmatch(f"/{name}", pat)
for lic in required:
    if any(matches(item, lic) for item in excludes):
        raise SystemExit(1)
    if includes is not None and not any(matches(item, lic) for item in includes):
        raise SystemExit(1)
PY
            fail "$name Cargo.toml include/exclude rules must not omit LICENSE-APACHE, LICENSE-MIT, AUDIT.md, or THIRD_PARTY_NOTICES.md"
        fi
    fi
    while IFS= read -r object; do
        [[ -n "$object" ]] || continue
        fail "$name package root contains an object artifact: $object"
    done < <(find "$dir" -name '*.o' -type f -print)
done < <(
    jq -r '
      .workspace_root as $root
      | .packages[]
      | select(.source == null)
      | [
          .name,
          (.manifest_path | sub("/Cargo.toml$"; "")),
          (.license // ""),
          (if .publish == [] then "false" else "true" end)
        ]
      | @tsv
    ' "$metadata"
)

while IFS= read -r family; do
    [[ -n "$family" ]] || continue
    manifest="be/asm/$family/Cargo.toml"
    if ! python3 - "$manifest" <<'PY'; then
import pathlib, sys, tomllib
data = tomllib.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
excludes = set(data.get("package", {}).get("exclude", []))
required = {"spec/", "cleanroom/", "tests/*.tsv", "*.py"}
if not required.issubset(excludes):
    raise SystemExit(1)
PY
        fail "$manifest must exclude spec/, cleanroom/, tests/*.tsv, and *.py"
    fi
done < <(jq -r '.families[].name' docs/provenance/backends/families.json)

if jq -e 'any(.families[]; .declared_scope_completeness != "complete")' \
    docs/provenance/backends/families.json >/dev/null; then
    while IFS= read -r family; do
        [[ -n "$family" ]] || continue
        manifest="be/asm/$family/Cargo.toml"
        toml_publish_is_false "$manifest" ||
            fail "$manifest must remain non-publishable until the family declared scope is complete"
    done < <(jq -r '.families[] | select(.declared_scope_completeness != "complete") | .name' docs/provenance/backends/families.json)
    toml_publish_is_false be/asm/targets/Cargo.toml ||
        fail "be/asm/targets/Cargo.toml must remain non-publishable while any family declared scope is incomplete"
fi

while IFS= read -r path; do
    [[ -n "$path" && -e "$path" ]] || continue
    fail "tracked scratch artifact is not redistributable package input: $path"
done < <(git ls-files 'fe/gas/emit/scratch/*')

if [[ -e fe/c/driver/wix ]]; then
    fail "fe/c/driver/wix/ must not exist"
fi
if python3 -c '
import pathlib, tomllib
data = tomllib.loads(pathlib.Path("fe/c/driver/Cargo.toml").read_text(encoding="utf-8"))
if "wix" in data.get("package", {}).get("metadata", {}):
    raise SystemExit(0)
raise SystemExit(1)
'; then
    fail "fe/c/driver/Cargo.toml must not retain [package.metadata.wix] configuration"
fi
for doc in README.md fe/c/driver/README.md fe/c/driver/Cargo.toml THIRD_PARTY_NOTICES.md; do
    if rg -qi 'Christopher R\. Field|Apache-2\.0-only|Apache-2\.0 only|cargo-wix|main\.wxs' "$doc" ||
        rg -q 'SPDX-License-Identifier:\s*Apache-2\.0$' "$doc"; then
        fail "$doc must not retain any Apache-2.0-only WiX exception or main.wxs reference"
    fi
done

[[ -f THIRD_PARTY_NOTICES.md ]] ||
    fail "workspace root is missing THIRD_PARTY_NOTICES.md"
for mirror in \
    fe/c/driver/THIRD_PARTY_NOTICES.md \
    mir/driver/THIRD_PARTY_NOTICES.md \
    lir/driver/THIRD_PARTY_NOTICES.md \
    be/asm/targets/THIRD_PARTY_NOTICES.md \
    fe/asm/driver/THIRD_PARTY_NOTICES.md \
    fe/gas/as/THIRD_PARTY_NOTICES.md \
    fe/gas/pipeline/THIRD_PARTY_NOTICES.md \
    fe/gas/emit/THIRD_PARTY_NOTICES.md \
    utils/THIRD_PARTY_NOTICES.md; do
    [[ -f "$mirror" ]] || fail "missing THIRD_PARTY_NOTICES.md copy: $mirror"
    [[ ! -f "$mirror" ]] || cmp -s THIRD_PARTY_NOTICES.md "$mirror" ||
        fail "$mirror differs from workspace THIRD_PARTY_NOTICES.md"
done

external_deps="$(
    cargo metadata --locked --format-version 1 | jq -r '
      .packages[]
      | select(.source != null)
      | [.name, .version]
      | @tsv
    ' | sort -u
)"
while IFS=$'\t' read -r dep_name dep_ver; do
    [[ -n "$dep_name" && -n "$dep_ver" ]] || continue
    rg -Fq "\`$dep_name\` \`$dep_ver\`" THIRD_PARTY_NOTICES.md ||
        fail "THIRD_PARTY_NOTICES.md is missing external dependency entry for $dep_name $dep_ver"
done <<<"$external_deps"
while IFS=$'\t' read -r noticed_name noticed_ver; do
    [[ -n "$noticed_name" && -n "$noticed_ver" ]] || continue
    grep -Fxq "$(printf '%s\t%s' "$noticed_name" "$noticed_ver")" <<<"$external_deps" ||
        fail "THIRD_PARTY_NOTICES.md lists stale external dependency not in Cargo.lock: $noticed_name $noticed_ver"
done < <(
    awk '
        /^## 1\./ { in_s1 = 1; next }
        /^---/ && in_s1 { exit }
        in_s1 && /^- `[^`]+` `[^`]+`/ {
            line = $0
            sub(/^- `/, "", line)
            name = line
            sub(/`.*/, "", name)
            sub(/^[^`]+` `/, "", line)
            ver = line
            sub(/`.*/, "", ver)
            printf "%s\t%s\n", name, ver
        }
    ' THIRD_PARTY_NOTICES.md
)
for required_notice in \
    "Amanieu d'Antras" \
    "Permission is hereby granted, free of charge" \
    "CC-BY-4.0 Section 5" \
    "without warranty of any kind" \
    "The Rust Project Developers" \
    "UNICODE LICENSE V3" \
    "LLVM-exception" \
    "Rich Felker, et al." \
    "mingw-w64 project" \
    "GCC-exception-3.1"; do
    rg -Fq "$required_notice" THIRD_PARTY_NOTICES.md ||
        fail "THIRD_PARTY_NOTICES.md is missing required upstream dependency notice text: $required_notice"
done

rg -Fq 'include = ["LICENSE-APACHE", "LICENSE-MIT", "THIRD_PARTY_NOTICES.md"]' dist-workspace.toml ||
    fail "dist-workspace.toml must explicitly bundle LICENSE-APACHE, LICENSE-MIT, and THIRD_PARTY_NOTICES.md into cargo-dist release archives"

rg -Fq 'cp LICENSE-APACHE LICENSE-MIT THIRD_PARTY_NOTICES.md public/' .github/workflows/web.yml ||
    fail ".github/workflows/web.yml must copy LICENSE-APACHE, LICENSE-MIT, and THIRD_PARTY_NOTICES.md into public/"

rg -Fq "include: LICENSE-APACHE,LICENSE-MIT,THIRD_PARTY_NOTICES.md" \
    .github/workflows/release-post-announce.yml ||
    fail "release-post-announce.yml does not bundle LICENSE-APACHE, LICENSE-MIT, and THIRD_PARTY_NOTICES.md"

while IFS= read -r noticed_crate; do
    [[ -n "$noticed_crate" ]] || continue
    gas_dir="$(gas_dir_for_family "$noticed_crate")"
    for crate_root in "be/asm/$noticed_crate" "fe/gas/$gas_dir" "emu/$noticed_crate"; do
        [[ -f "$crate_root/Cargo.toml" ]] || continue
        notice_file="$crate_root/THIRD_PARTY_NOTICES.md"
        [[ -f "$notice_file" ]] || fail "missing upstream attribution file: $notice_file"
        [[ ! -f "$notice_file" ]] || rg -qi 'copyright' "$notice_file" ||
            fail "$notice_file is missing an explicit copyright attribution line"
    done
    if [[ -f "fe/gas/$gas_dir/THIRD_PARTY_NOTICES.md" ]]; then
        if rg -Fq 'manifest, verifier' "fe/gas/$gas_dir/THIRD_PARTY_NOTICES.md"; then
            fail "fe/gas/$gas_dir/THIRD_PARTY_NOTICES.md retains copy-pasted be/asm 'manifest, verifier' wording"
        fi
    fi
done < <(jq -r '.families[].name' docs/provenance/backends/families.json)
[[ -f be/object/wasm/THIRD_PARTY_NOTICES.md ]] && rg -qi 'copyright' be/object/wasm/THIRD_PARTY_NOTICES.md ||
    fail "be/object/wasm/THIRD_PARTY_NOTICES.md is missing or lacks copyright attribution"

if rg -qi 'neutral selector table|170 RFC 9669 semantic assignments|semantic assignments plus raw preservation' fe/gas/*/THIRD_PARTY_NOTICES.md emu/*/THIRD_PARTY_NOTICES.md; then
    fail "fe/gas/*/THIRD_PARTY_NOTICES.md or emu/*/THIRD_PARTY_NOTICES.md retains copy-pasted be/asm wording"
fi

if ! python3 - <<'PY'; then
import pathlib, re

root = pathlib.Path(".")
md_link = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
for area in ("fe/gas", "emu"):
    for fname in ("THIRD_PARTY_NOTICES.md", "README.md"):
        for doc in sorted((root / area).glob(f"*/{fname}")):
            txt = doc.read_text(encoding="utf-8", errors="replace")
            for match in md_link.finditer(txt):
                target = match.group(1).strip()
                if target.startswith(("http://", "https://", "#")):
                    continue
                if "AUDIT.md" in target:
                    raise SystemExit(f"{doc}: relative AUDIT.md link {target!r} breaks in crates.io tarballs")
                if not (doc.parent / target).exists():
                    raise SystemExit(f"{doc}: broken relative markdown link {target!r}")
PY
    fail "standalone crate README.md or THIRD_PARTY_NOTICES.md contains broken relative AUDIT.md or markdown links"
fi

for cli_lib in fe/c/driver/src/lib.rs mir/driver/src/lib.rs lir/driver/src/lib.rs fe/asm/driver/src/lib.rs fe/gas/as/src/lib.rs; do
    rg -Fq -- '--license' "$cli_lib" && rg -Fq -- '--third-party-notices' "$cli_lib" ||
        fail "$cli_lib must support --license and --third-party-notices"
done

for deleted_dataset_path in \
    be/asm/x86/spec \
    be/asm/x86/src/xed_table.rs \
    be/asm/x86/src/xed_codec.rs \
    be/asm/aarch64/spec \
    be/asm/aarch64/src/generated.rs \
    be/asm/arm/cleanroom \
    be/asm/arm/src/generated.rs \
    be/asm/riscv/cleanroom \
    be/asm/riscv/src/generated_tables.rs \
    be/asm/powerpc/spec \
    be/asm/powerpc/src/generated.rs \
    be/asm/mips/cleanroom \
    be/asm/mips/src/generated.rs; do
    if [[ -e "$deleted_dataset_path" ]]; then
        fail "deleted dataset artifact must not exist: $deleted_dataset_path"
    fi
done

if rg -qi 'intel-xed-|intelxed|intel xed|aarchmrs|riscv-opcodes|power-fv|sail-cheri-mips|sail cheri-mips|wasmparser' \
    THIRD_PARTY_NOTICES.md \
    README.md \
    be/asm/README.md \
    be/asm/targets/README.md \
    targets/isa-support.toml \
    docs/provenance/README.md \
    docs/provenance/backends/families.json \
    be/asm fe/gas emu \
    --glob '!**/tests/provenance.rs' \
    --glob '!**/target/**'; then
    fail "repository retains prohibited upstream dataset or wasmparser provenance citations/artifacts"
fi

if rg -qi 'testsuite source|branch testsuite forms|metacore12=|footext|invokevirtiual_quick_w|\bbad_ba\b|sipush -20317|\bemt 69\b|ldcld \$0x3977|streamini\.s \$r0,\$r31,77' fixtures/gas/*/insn/core.txt ||
    rg -q '^\s*#\s*(as|objdump|readelf|name|source|warning_output|error_output|pass):' fixtures/gas --glob '!*.o' --glob '!README.md' ||
    rg -qi 'copyright|free software foundation|\bgpl\b|\bdg-(do|options|error|warning|final)\b' fixtures/gas --glob '!*.o' --glob '!README.md'; then
    fail "fixtures/gas/ contains GNU gas/testsuite provenance, copyright/GPL notices, or DejaGnu markers"
fi
if ! python3 - <<'PY'; then
import pathlib, re
pat = re.compile(r"copyright|free software foundation|\bgpl\b|\bdg-(?:do|options|error|warning|final)\b|gas/testsuite", re.IGNORECASE)
for manifest in pathlib.Path("fixtures/gas").rglob("*.manifest"):
    for line in manifest.read_text(encoding="utf-8", errors="replace").splitlines():
        for field in re.split(r"[\s:]+", line):
            if len(field) >= 8 and len(field) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", field):
                decoded = bytes.fromhex(field).decode("utf-8", errors="ignore")
                if pat.search(decoded):
                    raise SystemExit(f"forbidden notice/DejaGnu marker in {manifest}: {decoded!r}")
PY
    fail "fixtures/gas/**/*.manifest hex payloads contain forbidden copyright/GPL/DejaGnu markers"
fi
if ! python3 - <<'PY'; then
import pathlib, re, struct

MARKER_RE = re.compile(
    r"free software foundation|gnu general public license|\bgpl\b|\bgplv?[23]\b|\bdg-(?:do|options|error|warning|final)\b|gnu assembler|gnu binutils",
    re.IGNORECASE,
)

def parse_elf_sections(data: bytes) -> list[tuple[str, int, int]]:
    if len(data) < 52 or data[:4] != b"\x7fELF":
        raise ValueError("not an ELF object")
    ei_class, ei_data = data[4], data[5]
    endian = "<" if ei_data == 1 else ">"
    if ei_class == 2:
        e_shoff = struct.unpack_from(endian + "Q", data, 40)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(endian + "HHH", data, 58)
        sh_fmt = endian + "IIQQQQIIQQ"
    elif ei_class == 1:
        e_shoff = struct.unpack_from(endian + "I", data, 32)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(endian + "HHH", data, 46)
        sh_fmt = endian + "IIIIIIIIII"
    else:
        raise ValueError(f"unsupported ELF class {ei_class}")
    if not e_shoff or not e_shnum or e_shstrndx >= e_shnum:
        return []
    str_hdr = struct.unpack_from(sh_fmt, data, e_shoff + e_shstrndx * e_shentsize)
    str_off, str_size = str_hdr[4], str_hdr[5]
    strtab = data[str_off : str_off + str_size]
    sections: list[tuple[str, int, int]] = []
    for idx in range(e_shnum):
        hdr = struct.unpack_from(sh_fmt, data, e_shoff + idx * e_shentsize)
        name_idx, sh_type, sh_off, sh_size = hdr[0], hdr[1], hdr[4], hdr[5]
        end = strtab.find(b"\x00", name_idx)
        name = strtab[name_idx : (end if end >= 0 else len(strtab))].decode("ascii", "replace")
        if sh_type == 8:  # SHT_NOBITS
            sh_size = 0
        sections.append((name, sh_off, sh_size))
    return sections

for obj in sorted(pathlib.Path("fixtures").rglob("*.o")):
    raw = obj.read_bytes()
    sections = parse_elf_sections(raw)
    masked = bytearray(raw)
    for sec_name, sec_off, sec_size in sections:
        if sec_name == ".comment":
            raise SystemExit(f"forbidden .comment ELF section in {obj}")
        if sec_name == ".note.gnu.property" and sec_size > 0:
            masked[sec_off : sec_off + sec_size] = b"\x00" * sec_size
    for run in re.findall(rb"[ -~]{4,}", bytes(masked)):
        text = run.decode("ascii", "ignore")
        if MARKER_RE.search(text):
            raise SystemExit(f"forbidden GPL/FSF/DejaGnu string in {obj}: {text!r}")
PY
    fail "fixtures/**/*.o contains forbidden .comment section or GPL/FSF/DejaGnu strings"
fi
if ! python3 - <<'PY'; then
import pathlib, re

GENERAL_FORBIDDEN = re.compile(
    r"free software foundation|gnu general public license|\bgplv?[23]\b|SPDX-License-Identifier:\s*GPL|\bdg-(?:do|options|error|warning|final)\b|this file is part of gas|gas/testsuite",
    re.IGNORECASE,
)
RS_FORBIDDEN = re.compile(
    r"\bgpl\b|^\s*(?://|/\*|#)\s*(?:as|objdump|readelf|name|source|warning_output|error_output|pass):",
    re.IGNORECASE | re.MULTILINE,
)

for root_dir in (pathlib.Path("be/asm"), pathlib.Path("fe/gas")):
    for p in sorted(root_dir.rglob("*")):
        if not p.is_file() or p.suffix in (".png", ".jpg", ".o"):
            continue
        if any(part in ("target", "__pycache__") for part in p.parts):
            continue
        txt = p.read_text(encoding="utf-8", errors="replace")
        if GENERAL_FORBIDDEN.search(txt):
            raise SystemExit(f"forbidden GPL/FSF/DejaGnu marker in {p}")
        if p.suffix == ".rs" and p.name != "provenance.rs" and RS_FORBIDDEN.search(txt):
            raise SystemExit(f"forbidden GPL/DejaGnu marker in Rust source {p}")
PY
    fail "be/asm/ or fe/gas/ contains forbidden GPL/FSF/DejaGnu markers"
fi
if ! python3 - <<'PY'; then
import pathlib, re
bad = re.compile(r"[\uFB00-\uFB04]|\u2013{3,}")
for root in (pathlib.Path("be/asm"), pathlib.Path("docs/provenance/cleanroom")):
    for p in root.rglob("*"):
        if p.suffix not in (".rs", ".toml") or not p.is_file():
            continue
        txt = p.read_text(encoding="utf-8", errors="replace")
        if bad.search(txt):
            raise SystemExit(f"PDF-extraction artifact (ligature/en-dash sequence) found in {p}")
PY
    fail "be/asm/ or docs/provenance/cleanroom/ contains PDF-scraped ligatures or bit-diagram en-dash artifacts"
fi

while IFS= read -r object; do
    source="${object%.o}.s"
    [[ -f "$source" ]] || fail "object fixture lacks matching source assembly: $object"
done < <(git ls-files 'fixtures/gas/**/*.o')

fixture_files="$(
    {
        rg -l 'fixtures/gas' be/asm -g '*.rs' || true
        rg -l '^// Generated from fixtures/gas/' be/asm -g '*.rs' || true
    } | sort -u
)"

if [[ -n "$fixture_files" ]]; then
    while IFS= read -r path; do
        [[ -n "$path" ]] && fail "production backend still derives from compatibility-capture data: $path"
    done <<<"$fixture_files"
fi

if [[ -f scripts/check-gas-source-separation.py ]]; then
    python3 scripts/check-gas-source-separation.py ||
        fail "GAS production source still references compatibility-capture data"
else
    fail "missing GAS fixture source-separation checker: scripts/check-gas-source-separation.py"
fi

while IFS= read -r family; do
    [[ -n "$family" ]] || continue
    gas_dir="$(gas_dir_for_family "$family")"
    [[ -f "be/asm/$family/AUDIT.md" ]] ||
        fail "cleanroom-black-box crate is missing be/asm/$family/AUDIT.md"
    [[ -f "be/asm/$family/THIRD_PARTY_NOTICES.md" ]] ||
        fail "cleanroom-black-box crate is missing be/asm/$family/THIRD_PARTY_NOTICES.md"
    if [[ -f "fe/gas/$gas_dir/Cargo.toml" ]]; then
        [[ -f "fe/gas/$gas_dir/THIRD_PARTY_NOTICES.md" ]] ||
            fail "cleanroom-black-box GAS crate is missing fe/gas/$gas_dir/THIRD_PARTY_NOTICES.md"
    fi
done < <(
    jq -r '
      .families[]
      | select(.source_basis == "cleanroom-black-box")
      | .name
    ' docs/provenance/backends/families.json
)

if ! python3 - <<'PY'; then
import json, pathlib, re, sys, tomllib
from urllib.parse import urlparse

root = pathlib.Path(".")
aliases = {"parisc": "hppa", "powerpc": "ppc", "superh": "sh", "systemz": "s390"}
families = json.loads((root / "docs/provenance/backends/families.json").read_text(encoding="utf-8"))["families"]
sha256_re = re.compile(r"\b[0-9a-f]{64}\b")
url_re = re.compile(r"https?://[^\s)>'\";,]+")

vintage_targets = set()
vintage_tsv = root / "oracle/vintage-targets.tsv"
if vintage_tsv.is_file():
    for line in vintage_tsv.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            vintage_targets.add(line.split("\t", 1)[0])
emulator_df_text = (root / "oracle/emulator/Dockerfile").read_text(encoding="utf-8") if (root / "oracle/emulator/Dockerfile").is_file() else ""

errors = []
for fam in families:
    name = fam["name"]
    gas_dir = aliases.get(name, name)
    manifests = [
        root / "be/asm" / name / "Cargo.toml",
        root / "fe/gas" / gas_dir / "Cargo.toml",
        root / "emu" / name / "Cargo.toml",
    ]
    publishable = any(
        tomllib.loads(m.read_text(encoding="utf-8")).get("package", {}).get("publish") is not False
        for m in manifests
        if m.is_file()
    )
    if not publishable:
        continue

    for idx, src in enumerate(fam.get("sources", [])):
        if src.get("basis") == "public-specification":
            locator = src.get("locator", "")
            for url in url_re.findall(locator):
                if name == "mmix" and url.startswith("https://cs.stanford.edu/~knuth/"):
                    continue
                if name == "parisc" and url.startswith("https://parisc.docs.kernel.org/"):
                    continue
                host = (urlparse(url).hostname or "").lower()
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
                    errors.append(f"{name}.sources[{idx}]: prohibited Tier 1 mirror URL {url!r}")
            sha_haystack = " ".join([locator, src.get("version", ""), *src.get("sections", [])])
            if not sha256_re.search(sha_haystack):
                errors.append(f"{name}.sources[{idx}]: Tier 1 source missing verified SHA-256")

    is_tier2 = fam.get("source_basis") == "cleanroom-black-box" or any(
        s.get("basis") == "cleanroom-black-box" for s in fam.get("sources", [])
    )
    if is_tier2:
        cr_toml = root / "docs/provenance/cleanroom" / f"{name}.toml"
        if not cr_toml.is_file():
            errors.append(f"{name}: publishable Tier 2 crate missing {cr_toml}")
        has_oracle = bool(fam.get("validation")) or (name in vintage_targets) or (
            name == "nios2" and "qemu-user" in emulator_df_text and "nios2" in emulator_df_text
        )
        if not has_oracle:
            errors.append(f"{name}: publishable Tier 2 crate missing external black-box oracle")

if errors:
    for err in errors:
        print(f"publishable provenance gate: {err}", file=sys.stderr)
    raise SystemExit(1)
PY
    fail "publishable Tier 1 / Tier 2 provenance gate failed"
fi

while IFS= read -r family; do
    [[ -n "$family" ]] || continue
    gas_dir="$(gas_dir_for_family "$family")"
    for manifest in "be/asm/$family/Cargo.toml" "fe/gas/$gas_dir/Cargo.toml" "emu/$family/Cargo.toml"; do
        [[ -f "$manifest" ]] || continue
        toml_publish_is_false "$manifest" ||
            fail "$manifest must remain publish = false under restrictive source rights policy"
    done
done < <(
    jq -r '
      .families[]
      | select(any(.sources[]; (.rights | ascii_downcase | gsub("non-confidential"; "")) | test("cc[- ]by-nc-nd|cc[- ]by-nc|cc[- ]by-nd|non-commercial|no derivatives|sun community source license|exclusive property|nda[- ]only|\\bconfidential\\b")))
      | .name
    ' docs/provenance/backends/families.json
)

for family in mep mt metag; do
    [[ -f "docs/provenance/sources/$family/SOURCE.toml" ]] ||
        fail "missing approved-source resolution record for $family"
done

if [[ -x scripts/check-cleanroom-specs.sh ]]; then
    scripts/check-cleanroom-specs.sh || fail "clean-room spec check failed"
else
    fail "missing executable clean-room spec checker: scripts/check-cleanroom-specs.sh"
fi

if [[ -x scripts/check-spec-sources.sh ]]; then
    scripts/check-spec-sources.sh || fail "spec source check failed"
else
    fail "missing executable spec source checker: scripts/check-spec-sources.sh"
fi

manifest_verifier_count=0
while IFS= read -r verifier; do
    [[ -n "$verifier" ]] || continue
    manifest_verifier_count=$((manifest_verifier_count + 1))
    python3 "$verifier" || fail "local manifest verifier failed: $verifier"
done < <(
    find be/asm -type f \
        \( -path '*/spec/verify_manifest.py' \
        -o -path '*/cleanroom/verify_manifest.py' \
        -o -path '*/spec/verify_*_manifest.py' \
        -o -path '*/cleanroom/verify_*_manifest.py' \) \
        -print | sort
)
((manifest_verifier_count > 0)) || fail "no local backend manifest verifiers found"

if [[ -x scripts/check-backend-provenance.py ]]; then
    if [[ -f scripts/test-provenance-gates.py ]]; then
        python3 scripts/test-provenance-gates.py || fail "provenance gate self-test failed"
    else
        fail "missing provenance gate self-test: scripts/test-provenance-gates.py"
    fi
    scripts/check-backend-provenance.py || fail "backend provenance inventory check failed"
    if [[ "${RELEASE_ISA_PROVENANCE:-0}" == "1" ]]; then
        while IFS= read -r unpublished_pkg; do
            [[ -n "$unpublished_pkg" ]] || continue
            fail "RELEASE_ISA_PROVENANCE=1 requires all 218 crates publishable, but $unpublished_pkg has publish = false"
        done < <(
            jq -r '
              .workspace_members as $m
              | .packages[]
              | select(.id as $id | $m | index($id))
              | select(.publish == [])
              | .name
            ' "$metadata"
        )
        scripts/check-backend-provenance.py --release ||
            fail "backend provenance release gate failed"
    fi
else
    fail "missing executable backend provenance checker: scripts/check-backend-provenance.py"
fi

if [[ -x scripts/check-backend-source-separation.py ]]; then
    scripts/check-backend-source-separation.py ||
        fail "backend source and implementation license separation check failed"
else
    fail "missing executable backend source separation checker: scripts/check-backend-source-separation.py"
fi

if [[ -f scripts/check-release-provenance-gates.py ]]; then
    python3 scripts/check-release-provenance-gates.py ||
        fail "automated publishing provenance/publication gate check failed"
else
    fail "missing publishing provenance gate checker: scripts/check-release-provenance-gates.py"
fi

if [[ -x oracle/check-targets.sh ]]; then
    oracle/check-targets.sh || fail "oracle target inventory check failed"
else
    fail "missing executable oracle target checker: oracle/check-targets.sh"
fi

if ((failures > 0)); then
    exit 1
fi

printf 'license audit: ok\n'
