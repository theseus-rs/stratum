#!/usr/bin/env bash
set -euo pipefail

repo_root="$(git rev-parse --show-toplevel)"
cd "$repo_root"

failures=0

fail() {
    printf 'cleanroom spec check: %s\n' "$*" >&2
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

require_tool git
require_tool python3
require_tool rg

spec_dir="docs/provenance/cleanroom"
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

forbidden_citation_re='fixtures/gas|generated[[:space:]_-]*fixture|binutils|opcodes|gas/testsuite|testsuite/gas|GNU[[:space:]]+as|GNU[[:space:]]+assembler|(^|[^[:alnum:]])GAS([^[:alnum:]]|$)|GPL[[:space:]]+assembler'

registered_families="$(
    python3 -c '
import pathlib, tomllib
data = tomllib.loads(pathlib.Path("targets/isa-support.toml").read_text(encoding="utf-8"))
for fam in data["families"]:
    print(fam["name"])
'
)"

is_registered_family() {
    grep -Fxq "$1" <<<"$registered_families"
}

count_toml_tables() {
    local path="$1"
    local table="$2"
    local count
    count="$(rg -c "^\\[\\[$table\\]\\]" "$path" || true)"
    printf '%s\n' "${count:-0}"
}

toml_has_scalar_key() {
    local path="$1"
    local key="$2"
    awk -v key="$key" '
        /^\[/ {
            exit
        }
        {
            line = $0
            sub(/^[[:space:]]*/, "", line)
            if (line ~ ("^" key "[[:space:]]*=")) {
                found = 1
                exit
            }
        }
        END {
            exit found ? 0 : 1
        }
    ' "$path"
}

validate_table_fields() {
    local path="$1"
    local table="$2"
    shift 2

    awk -v table="$table" -v required="$*" '
        BEGIN {
            split(required, req, " ")
        }

        function reset_seen() {
            delete seen
        }

        function finish_entry() {
            if (!in_entry) {
                return
            }
            for (i in req) {
                if (!(req[i] in seen)) {
                    printf "%s [[%s]] entry %d is missing %s\n", path, table, entry, req[i] > "/dev/stderr"
                    failures = 1
                }
            }
        }

        /^\[\[/ {
            finish_entry()
            in_entry = ($0 == "[[" table "]]")
            if (in_entry) {
                entry += 1
                reset_seen()
            }
            next
        }

        in_entry && /^[[:space:]]*[A-Za-z0-9_.-]+[[:space:]]*=/ {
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

[[ -d "$spec_dir" ]] || fail "missing $spec_dir"
[[ -f "$spec_dir/README.md" ]] || fail "missing $spec_dir/README.md"
[[ -f "$spec_dir/schema.md" ]] || fail "missing $spec_dir/schema.md"

discovered_families=()
while IFS= read -r path; do
    [[ -n "$path" ]] || continue
    base="$(basename "$path" .toml)"
    is_registered_family "$base" || fail "unexpected clean-room spec file (not in targets/isa-support.toml): $path"
    discovered_families+=("$base")
done < <(find "$spec_dir" -maxdepth 1 -name '*.toml' -type f -print | sort)

for family in "${families[@]}"; do
    [[ -f "$spec_dir/$family.toml" ]] ||
        fail "missing required baseline clean-room spec: $spec_dir/$family.toml"
done

for family in "${discovered_families[@]}"; do
    path="$spec_dir/$family.toml"

    file_family="$(read_toml_string "$path" family)"
    status="$(read_toml_string "$path" status)"
    source_basis="$(read_toml_string "$path" source_basis)"
    implementation="$(read_toml_string "$path" implementation)"

    [[ "$file_family" == "$family" ]] || fail "$path family field is '$file_family', expected '$family'"

    case "$status" in
        pending | pending-approval | draft | approved) ;;
        "") fail "$path is missing status" ;;
        *) fail "$path has unsupported status: $status" ;;
    esac

    case "$source_basis" in
        public-spec | licensed-source | approved-black-box | public-spec-plus-approved-black-box | pending-approved-source-or-black-box | public-spec-plus-pending-approved-source-or-black-box) ;;
        "") fail "$path is missing source_basis" ;;
        *) fail "$path has unsupported source_basis: $source_basis" ;;
    esac

    case "$implementation" in
        legacy-fixture-derived | pending | generated | hybrid | handwritten) ;;
        "") fail "$path is missing implementation" ;;
        *) fail "$path has unsupported implementation: $implementation" ;;
    esac

    if ! rg -q '^(source[[:space:]]*=|\[\[sources\]\])' "$path"; then
        fail "$path must record at least one source or source placeholder"
    fi

    if rg -qi "$forbidden_citation_re" "$path"; then
        fail "$path cites a forbidden implementation or fixture source"
    fi

    if [[ "$status" == "approved" ]]; then
        [[ "$implementation" != "legacy-fixture-derived" ]] ||
            fail "$path is approved while still marked legacy-fixture-derived"
        [[ "$source_basis" != *pending* ]] ||
            fail "$path is approved but still uses pending source_basis: $source_basis"
        ! toml_has_scalar_key "$path" source ||
            fail "$path approved specs must not use placeholder scalar source"
        ! toml_has_scalar_key "$path" blocker ||
            fail "$path approved specs must not retain a blocker key"
        [[ "$(count_toml_tables "$path" sources)" -gt 0 ]] ||
            fail "$path approved specs must contain structured [[sources]] entries"
        validate_table_fields "$path" sources name version rights pages ||
            failures=$((failures + 1))
        cleanroom_policy="$(read_toml_string "$path" cleanroom_policy)"
        if [[ "$cleanroom_policy" == "two-team-black-box" ]]; then
            [[ -f "be/asm/$family/AUDIT.md" ]] ||
                fail "$path two-team clean-room backend is missing be/asm/$family/AUDIT.md"
            [[ -f "be/asm/$family/THIRD_PARTY_NOTICES.md" ]] ||
                fail "$path two-team clean-room backend is missing be/asm/$family/THIRD_PARTY_NOTICES.md"
        fi
        [[ "$(count_toml_tables "$path" forms)" -gt 0 ]] ||
            fail "$path approved specs must contain at least one [[forms]] entry"
        validate_table_fields "$path" forms mnemonic size endian mask value feature syntax ||
            failures=$((failures + 1))
        if rg -q '^[[:space:]]*size_kind[[:space:]]*=[[:space:]]*"minimum-from-byte-cycle-table"' "$path"; then
            if ! rg -q '^[[:space:]]*generator_contract[[:space:]]*=[[:space:]]*"variable-length-reviewed"' "$path"; then
                fail "$path uses variable-length byte/cycle forms without generator_contract = \"variable-length-reviewed\""
            fi
        fi
    fi
done

python3 - <<'PY' || failures=$((failures + 1))
import pathlib, sys, tomllib

errors = []
for path in sorted(pathlib.Path("docs/provenance/cleanroom").glob("*.toml")):
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        errors.append(f"{path}: invalid TOML ({exc})")
        continue
    for idx, src in enumerate(data.get("sources", []), 1):
        rights = str(src.get("rights", ""))
        if "apache-2.0 or mit" in rights.lower():
            errors.append(
                f"{path} [[sources]] entry {idx}: rights must describe the upstream source, "
                f"not Stratum's crate license ('Apache-2.0 OR MIT')"
            )
if errors:
    for err in errors:
        print(f"cleanroom spec check: {err}", file=sys.stderr)
    sys.exit(1)
PY

if [[ -f scripts/check-cleanroom-generation.py ]]; then
    python3 scripts/check-cleanroom-generation.py || fail "reproducible generation check failed"
else
    fail "missing reproducible generation checker: scripts/check-cleanroom-generation.py"
fi

if ((failures > 0)); then
    exit 1
fi

printf 'cleanroom spec check: ok\n'
