#!/usr/bin/env bash
# Fails when a gate tool version in a workflow or a composite action differs
# from the tool's reference pin, so that every job runs the same version.
#
# TOOLS gives each tool's reference file and exact pin count. Each
# reference line uses `tool: <tool>@<version>` and may end in a YAML comment.
# The first reference pin supplies the reference version, and every further
# reference pin carries it. Every other
# workflow and composite action pins a tool only on `tool: <tool>@<version>`
# lines, each at the reference version. A line names a tool with a version
# when it holds `<tool>@`, or the tool name and `--version` or its alias
# `--vers`. Any such line outside these shapes fails the check, so the check
# compares every version it finds. It ignores YAML comment lines and reports
# every problem before it exits.
set -euo pipefail
shopt -s nullglob

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORKFLOW_DIR="$ROOT/.github/workflows"
ACTION_DIR="$ROOT/.github/actions"

# Each gate tool, the YAML file that holds its reference pins, and their count.
TOOLS=(cargo-llvm-cov=workflows/coverage.yml:2 cargo-machete=workflows/ci.yml:1 cargo-deny=workflows/ci.yml:1 cargo-nextest=workflows/ci.yml:2
  cargo-about=actions/third-party-licenses/action.yml:1)
VERSION_RE='([0-9][0-9A-Za-z.+-]*)'
FAILED=0

# Sets PINS to the `<line> <version>` pairs of tool `$2` in the YAML file `$1`,
# by the line pattern `$3`. Reports another line that names a version of the
# tool as outside the `$4` form.
collect_pins() {
  local file="$1" tool="$2" pattern="$3" shape="$4" named stray line
  named=$(grep -nE "(^|[^[:alnum:]_-])${tool}([^[:alnum:]_-]|$)" "$file" |
    grep -E "${tool}@|--vers" | grep -vE '^[0-9]+:[[:space:]]*#' || true)
  stray=$(printf '%s\n' "$named" | grep -E . | grep -vE "^[0-9]+:${pattern}$" |
    cut -d: -f1 || true)
  for line in $stray; do
    echo "error: ${file#"$ROOT"/}:${line} names ${tool} with a version outside the '${shape}' form" >&2
    FAILED=1
  done
  PINS=$(printf '%s\n' "$named" | sed -nE "s/^([0-9]+):${pattern}$/\1 \2/p")
}

# Sets REF_LINE and REF_VERSION from the first pair in PINS when file `$1`
# holds exactly `$3` pairs, which `$4` spells as a word. Otherwise reports
# the expected `$2` pins in file `$1` and returns 1.
reference_pins() {
  local file="$1" shape="$2" expected="$3" word="$4" count noun=pins
  count=$(printf '%s' "$PINS" | awk 'END { print NR }')
  if [ "$count" -eq "$expected" ]; then
    read -r REF_LINE REF_VERSION <<<"$PINS"
    return 0
  fi
  [ "$count" -ne 1 ] || noun=pin
  if [ "$count" -eq 0 ]; then
    echo "error: no '${shape}' pin found in ${file#"$ROOT"/}" >&2
  else
    echo "error: ${count} '${shape}' ${noun} found in ${file#"$ROOT"/}, expected ${word}" >&2
  fi
  FAILED=1
  return 1
}

# Reports that tool `$1` has version `$3` on `$2` and version `$5` on `$4`,
# each location a `<file>:<line>`.
report_mismatch() {
  echo "error: $1 version mismatch:" >&2
  echo "  $2 pins $3" >&2
  echo "  $4 pins $5" >&2
  FAILED=1
}

for entry in "${TOOLS[@]}"; do
  tool=${entry%%=*}
  reference=${entry#*=}
  ref_file="$ROOT/.github/${reference%:*}"
  ref_count=${reference##*:}
  ref_word=one
  [ "$ref_count" -ne 2 ] || ref_word=two
  pin_re="[[:space:]]*tool: ${tool}@${VERSION_RE}[[:space:]]*(#.*)?"
  pin_shape="tool: ${tool}@<version>"

  # A missing reference pin skips the comparisons only. Every file's line
  # shapes are still checked.
  ref_version=""
  collect_pins "$ref_file" "$tool" "$pin_re" "$pin_shape"
  if reference_pins "$ref_file" "$pin_shape" "$ref_count" "$ref_word"; then
    ref_at="${ref_file#"$ROOT"/}:${REF_LINE}"
    ref_version=$REF_VERSION
    while read -r line version; do
      if [ "$version" != "$ref_version" ]; then
        report_mismatch "$tool" "$ref_at" "$ref_version" "${ref_file#"$ROOT"/}:${line}" "$version"
      fi
    done < <(printf '%s\n' "$PINS" | sed 1d)
  fi

  for file in "$WORKFLOW_DIR"/*.yml "$WORKFLOW_DIR"/*.yaml \
    "$ACTION_DIR"/*/action.yml "$ACTION_DIR"/*/action.yaml; do
    [ "$file" != "$ref_file" ] || continue
    collect_pins "$file" "$tool" "$pin_re" "$pin_shape"
    while read -r line version; do
      if [ -n "$line" ] && [ -n "$ref_version" ] && [ "$version" != "$ref_version" ]; then
        report_mismatch "$tool" "$ref_at" "$ref_version" "${file#"$ROOT"/}:${line}" "$version"
      fi
    done <<<"$PINS"
  done
done

if [ "$FAILED" -ne 0 ]; then
  exit 1
fi

echo "gate tool versions match the reference file pins in the workflows and the actions"
