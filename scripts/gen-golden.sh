#!/usr/bin/env bash
#
# gen-golden.sh -- OFFLINE GAS golden-fixture generator for Stratum.
#
# This script is the offline oracle for the `stratum_gas_golden` fixtures. It is NOT a
# workspace member, is NOT linted or covered, and is NEVER run in CI. Run it locally on a host
# that has the relevant cross binutils installed (e.g. `x86_64-linux-gnu-as`). It assembles a
# per-ISA corpus of `.s` files with a real `as`, captures byte-exact object output for
# successes and exit code + stderr for failures, and emits one manifest in the exact
# line-oriented, hex-encoded text format that `stratum_gas_golden::parse_manifest` consumes:
#
#   # stratum gas golden manifest v1
#   binutils_version: <hex>
#   generated_by: <hex>
#
#   [case]
#   name: <hex>
#   target: <hex>
#   flag: <hex>            # zero or more
#   kind: positive|negative
#   source: <hex>
#   exit_code: <decimal>
#   object: <hex>          # positive cases only
#   stderr_contains: <hex> # zero or more, negative cases only
#
# Textual values and object bytes are hex-encoded with lowercase bytes and no separators.
#
# Usage:
#   scripts/gen-golden.sh <target-triple> <as-binary> <corpus-dir> <output-manifest>
#
#   <target-triple>     Target name recorded in each case, e.g. x86_64-linux-gnu.
#   <as-binary>         Cross assembler to invoke, e.g. x86_64-linux-gnu-as
#                       (an absolute path also works).
#   <corpus-dir>        Directory of `*.s` inputs. It may be flat, or may contain optional
#                       category subdirectories:
#                         insn/ directives/ expr/ macros/ cond/ cfi/ sections/ symbols/ errors/
#                       The generator reads flat `*.s` files directly under <corpus-dir> and
#                       recurses through any category subdirectories that are present. Category
#                       cases use a relative case name such as `directives/align`.
#                       Optional per-case sidecar files live next to each `*.s` input:
#                         <name>.flags     One assembler flag per line.
#                         <name>.negative  Marker: the case is expected to FAIL.
#                         <name>.stderr    Required stderr substrings, one per line
#                                          (negative cases only).
#   <output-manifest>   Path to write the generated manifest text.
#
set -euo pipefail

if [[ $# -ne 4 ]]; then
    echo "usage: $0 <target-triple> <as-binary> <corpus-dir> <output-manifest>" >&2
    exit 2
fi

target="$1"
as_bin="$2"
corpus_dir="$3"
out_manifest="$4"
invocation=("$0" "$@")

corpus_dir="${corpus_dir%/}"

category_dirs=(
    insn
    directives
    expr
    macros
    cond
    cfi
    sections
    symbols
    errors
)

if ! command -v "$as_bin" >/dev/null 2>&1 && [[ ! -x "$as_bin" ]]; then
    echo "error: assembler '$as_bin' not found or not executable" >&2
    exit 1
fi
if [[ ! -d "$corpus_dir" ]]; then
    echo "error: corpus directory '$corpus_dir' not found" >&2
    exit 1
fi

# Hex-encode stdin as a single lowercase string with no separators.
hex_encode() {
    od -An -v -tx1 | tr -d ' \n'
}

binutils_version="$("$as_bin" --version | head -n 1)"
printf -v generated_by '%q ' "${invocation[@]}"
generated_by="${generated_by% }"

out_dir="$(dirname "$out_manifest")"
if [[ ! -d "$out_dir" ]]; then
    echo "error: output directory '$out_dir' not found" >&2
    exit 1
fi

work_dir="$out_dir/.gen-golden.$$.work"
if [[ -e "$work_dir" ]]; then
    echo "error: work directory '$work_dir' already exists" >&2
    exit 1
fi
mkdir "$work_dir"
trap 'rm -rf "$work_dir"' EXIT

discover_sorted_sources() {
    local search_dir="$1"
    find "$search_dir" -type f -name '*.s' -print | sort
}

case_sources=()

shopt -s nullglob
flat_sources=("$corpus_dir"/*.s)
if ((${#flat_sources[@]} > 0)); then
    while IFS= read -r src; do
        case_sources+=("$src")
    done < <(printf '%s\n' "${flat_sources[@]}" | sort)
fi

for category in "${category_dirs[@]}"; do
    category_dir="$corpus_dir/$category"
    if [[ -d "$category_dir" ]]; then
        while IFS= read -r src; do
            case_sources+=("$src")
        done < <(discover_sorted_sources "$category_dir")
    fi
done
shopt -u nullglob

{
    printf '# stratum gas golden manifest v1\n'
    printf 'binutils_version: %s\n' "$(printf '%s' "$binutils_version" | hex_encode)"
    printf 'generated_by: %s\n' "$(printf '%s' "$generated_by" | hex_encode)"

    case_index=0
    for src in ${case_sources[@]+"${case_sources[@]}"}; do
        rel_src="${src#"$corpus_dir"/}"
        case_name="${rel_src%.s}"
        src_dir="$(dirname "$src")"
        base="$(basename "$src" .s)"
        flags_file="$src_dir/$base.flags"
        negative_marker="$src_dir/$base.negative"
        stderr_file="$src_dir/$base.stderr"

        # Assemble per-case flags into an array.
        flags=()
        if [[ -f "$flags_file" ]]; then
            while IFS= read -r flag || [[ -n "$flag" ]]; do
                [[ -z "$flag" ]] && continue
                flags+=("$flag")
            done <"$flags_file"
        fi

        obj="$work_dir/case-$case_index.o"
        stderr_capture="$work_dir/case-$case_index.stderr"
        case_index=$((case_index + 1))
        set +e
        "$as_bin" ${flags[@]+"${flags[@]}"} -o "$obj" "$src" 2>"$stderr_capture"
        exit_code=$?
        set -e

        printf '\n[case]\n'
        printf 'name: %s\n' "$(printf '%s' "$case_name" | hex_encode)"
        printf 'target: %s\n' "$(printf '%s' "$target" | hex_encode)"
        for flag in ${flags[@]+"${flags[@]}"}; do
            printf 'flag: %s\n' "$(printf '%s' "$flag" | hex_encode)"
        done
        if [[ -f "$negative_marker" ]]; then
            printf 'kind: negative\n'
            printf 'source: %s\n' "$(hex_encode <"$src")"
            printf 'exit_code: %d\n' "$exit_code"
            if [[ -f "$stderr_file" ]]; then
                while IFS= read -r needle || [[ -n "$needle" ]]; do
                    [[ -z "$needle" ]] && continue
                    printf 'stderr_contains: %s\n' "$(printf '%s' "$needle" | hex_encode)"
                done <"$stderr_file"
            fi
        else
            if [[ $exit_code -ne 0 ]]; then
                echo "error: positive case '$case_name' failed to assemble (exit $exit_code):" >&2
                cat "$stderr_capture" >&2
                exit 1
            fi
            printf 'kind: positive\n'
            printf 'source: %s\n' "$(hex_encode <"$src")"
            printf 'exit_code: %d\n' "$exit_code"
            printf 'object: %s\n' "$(hex_encode <"$obj")"
        fi
    done
} >"$work_dir/manifest"

mv "$work_dir/manifest" "$out_manifest"

echo "wrote manifest: $out_manifest ($binutils_version)" >&2
