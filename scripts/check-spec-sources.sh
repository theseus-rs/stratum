#!/usr/bin/env bash
set -euo pipefail

repo_root="$(git rev-parse --show-toplevel)"
cd "$repo_root"

failures=0

fail() {
    printf 'spec source check: %s\n' "$*" >&2
    failures=$((failures + 1))
}

require_tool() {
    command -v "$1" >/dev/null 2>&1 || fail "missing required tool: $1"
}

read_toml_string() {
    local path="$1"
    local key="$2"
    sed -nE "s/^[[:space:]]*$key[[:space:]]*=[[:space:]]*\"([^\"]*)\"[[:space:]]*$/\\1/p" "$path" | head -n 1
}

read_toml_bool() {
    local path="$1"
    local key="$2"
    sed -nE "s/^[[:space:]]*$key[[:space:]]*=[[:space:]]*(true|false)[[:space:]]*$/\\1/p" "$path" | head -n 1
}

registered_families=""
is_registered_family() {
    grep -Fxq "$1" <<<"$registered_families"
}

source_count() {
    local path="$1"
    local count
    count="$(rg -c '^\[\[sources\]\]' "$path" || true)"
    printf '%s\n' "${count:-0}"
}

usable_opcode_source_count() {
    local path="$1"
    awk '
        function finish_entry() {
            if (in_source && opcode == "true" && usable == "true") {
                count += 1
            }
            opcode = ""
            usable = ""
        }

        /^\[\[/ {
            finish_entry()
            in_source = ($0 == "[[sources]]")
            next
        }

        in_source && /^[[:space:]]*opcode_level[[:space:]]*=/ {
            value = $0
            sub(/^[^=]*=[[:space:]]*/, "", value)
            sub(/[[:space:]]*$/, "", value)
            opcode = value
        }

        in_source && /^[[:space:]]*use_for_implementation[[:space:]]*=/ {
            value = $0
            sub(/^[^=]*=[[:space:]]*/, "", value)
            sub(/[[:space:]]*$/, "", value)
            usable = value
        }

        END {
            finish_entry()
            print count + 0
        }
    ' "$path"
}

validate_source_fields() {
    local path="$1"

    awk '
        function reset_seen() {
            delete seen
        }

        function finish_entry() {
            if (!in_source) {
                return
            }
            split("title publisher version url access rights opcode_level use_for_implementation notes", req, " ")
            for (i in req) {
                if (!(req[i] in seen)) {
                    printf "%s [[sources]] entry %d is missing %s\n", path, entry, req[i] > "/dev/stderr"
                    failures = 1
                }
            }
        }

        /^\[\[/ {
            finish_entry()
            in_source = ($0 == "[[sources]]")
            if (in_source) {
                entry += 1
                reset_seen()
            }
            next
        }

        in_source && /^[[:space:]]*[A-Za-z0-9_.-]+[[:space:]]*=/ {
            key = $0
            sub(/^[[:space:]]*/, "", key)
            sub(/[[:space:]]*=.*/, "", key)
            value = $0
            sub(/^[^=]*=[[:space:]]*/, "", value)
            if (value !~ /^""[[:space:]]*$/) {
                seen[key] = 1
            }
        }

        END {
            finish_entry()
            exit failures
        }
    ' path="$path" "$path"
}

forbidden_usable_source_re='binutils|sourceware\.org/binutils|GNU[[:space:]]+(assembler|as|Compiler Collection|Binutils)|(^|[^[:alnum:]])GAS([^[:alnum:]]|$)|opcodes|fixtures/gas|GPL'

has_forbidden_usable_source() {
    local path="$1"
    python3 - "$path" <<'PY'
import pathlib, re, sys, tomllib

forbidden = re.compile(
    r"binutils|sourceware\.org/binutils|gnu\s+(?:assembler|as|compiler collection|binutils)|(?:^|[^a-z0-9])gas(?:[^a-z0-9]|$)|opcodes|fixtures/gas|gpl",
    re.IGNORECASE,
)
data = tomllib.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
for entry in data.get("sources", []):
    if entry.get("opcode_level") is True and entry.get("use_for_implementation") is True:
        blob = "\n".join(str(v) for v in entry.values())
        if forbidden.search(blob):
            raise SystemExit(0)
raise SystemExit(1)
PY
}

require_tool git
require_tool python3
require_tool rg

registered_families="$(
    python3 -c '
import pathlib, tomllib
data = tomllib.loads(pathlib.Path("targets/isa-support.toml").read_text(encoding="utf-8"))
for fam in data["families"]:
    print(fam["name"])
'
)"

spec_dir="docs/provenance/spec-sources"
families=(
    csky
    crx
    d10v
    d30v
    dlx
    epiphany
    fr30
    frv
    h8300
    ip2k
    iq2000
    kvx
    loongarch
    m32c
    m32r
    m68hc11
    mcore
    mep
    metag
    microblaze
    mn10200
    mn10300
    mt
)

[[ -d "$spec_dir" ]] || fail "missing $spec_dir"
[[ -f "$spec_dir/README.md" ]] || fail "missing $spec_dir/README.md"

discovered_families=()
while IFS= read -r path; do
    [[ -n "$path" ]] || continue
    base="$(basename "$path" .toml)"
    is_registered_family "$base" || fail "unexpected spec source file (not in targets/isa-support.toml): $path"
    discovered_families+=("$base")
done < <(find "$spec_dir" -maxdepth 1 -name '*.toml' -type f -print | sort)

for family in "${families[@]}"; do
    [[ -f "$spec_dir/$family.toml" ]] ||
        fail "missing required baseline spec source record: $spec_dir/$family.toml"
done

for family in "${discovered_families[@]}"; do
    path="$spec_dir/$family.toml"

    file_family="$(read_toml_string "$path" family)"
    status="$(read_toml_string "$path" status)"
    implementation_usable="$(read_toml_bool "$path" implementation_usable)"
    retrieved="$(read_toml_string "$path" retrieved)"

    [[ "$file_family" == "$family" ]] || fail "$path family field is '$file_family', expected '$family'"

    case "$status" in
        official | public-mirror | mixed | unlocated | approval-required) ;;
        "") fail "$path is missing status" ;;
        *) fail "$path has unsupported status: $status" ;;
    esac

    case "$implementation_usable" in
        true | false) ;;
        "") fail "$path is missing implementation_usable" ;;
        *) fail "$path has unsupported implementation_usable: $implementation_usable" ;;
    esac

    [[ -n "$retrieved" ]] || fail "$path is missing retrieved date"
    [[ "$(source_count "$path")" -gt 0 ]] || fail "$path must contain at least one [[sources]] entry"
    validate_source_fields "$path" || failures=$((failures + 1))

    if [[ "$implementation_usable" == "true" ]]; then
        [[ "$status" != "unlocated" && "$status" != "approval-required" ]] ||
            fail "$path cannot be implementation_usable with status $status"
        [[ "$(usable_opcode_source_count "$path")" -gt 0 ]] ||
            fail "$path implementation_usable requires an opcode-level implementation source"
        ! has_forbidden_usable_source "$path" ||
            fail "$path marks a forbidden GNU/binutils/GAS/fixture source as implementation-usable"
    else
        [[ "$(usable_opcode_source_count "$path")" -eq 0 ]] ||
            fail "$path has implementation_usable = false but still marks a [[sources]] entry use_for_implementation = true"
    fi
done

if ((failures > 0)); then
    exit 1
fi

printf 'spec source check: ok\n'
