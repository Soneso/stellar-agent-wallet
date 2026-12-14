#!/usr/bin/env bash
# Offline release body checks in a temporary repository root.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
tmp_root=${TMPDIR:-/tmp}
TMP=$(mktemp -d "${tmp_root%/}/test-release-notes.XXXXXX")
DONE=0
rc=0
trap 'rc=$?; rm -rf "$TMP"; [ "$rc" -ne 0 ] || [ "${DONE:-}" = 1 ] || rc=70; exit "$rc"' EXIT
mkdir -p "$TMP/.github/scripts/release" "$TMP/.github/release-notes"
cp "$ROOT/.github/scripts/release/notes.sh" "$TMP/.github/scripts/release/notes.sh"
SCRIPT="$TMP/.github/scripts/release/notes.sh"
OUT="$TMP/out"
NOTES="$TMP/.github/release-notes"
PREFACE='> Alpha software - no warranty, use at your own risk. See LICENSE (Apache-2.0, sections 7-8) and SECURITY.md.'
failures=0
fail() {
  echo "FAIL $1: $2" >&2
  failures=$((failures + 1))
}
refuse() {
  local label=$1 version=$2 expected=$3 status=0
  bash "$SCRIPT" "$version" "$OUT" > "$TMP/stdout" 2> "$TMP/stderr" || status=$?
  if [ "$status" -ne 1 ]; then
    fail "$label" "expected exit 1, got $status"
  elif [ -s "$TMP/stdout" ]; then
    fail "$label" 'expected empty stdout'
  elif [ "$(wc -l < "$TMP/stderr" | tr -d '[:space:]')" -ne 1 ] || ! grep -qF -- "$expected" "$TMP/stderr"; then
    fail "$label" "expected one diagnostic line containing $expected"
  else
    echo "ok   $label"
  fi
}
unchanged() {
  local label=$1 version=$2
  if ! bash "$SCRIPT" "$version" "$OUT"; then
    fail "$label" 'notes refused'
  elif ! cmp -s "$TMP/expected" "$OUT"; then
    fail "$label" 'body bytes differ'
  else
    echo "ok   $label"
  fi
}
# Run outside the fixture root to check script-relative input resolution.
cd "$TMP/.github"
refuse 'missing file' 1.0.0 "$NOTES/1.0.0.md"
printf ' \t\r\n\v\f' > "$NOTES/1.0.0.md"
refuse 'whitespace-only file' 1.0.0 "$NOTES/1.0.0.md"
printf '\n# Release notes\n\nWritten body with no final newline.' > "$NOTES/1.0.0.md"
cp "$NOTES/1.0.0.md" "$NOTES/1.0.0-alpha.1.md"
{ printf '%s\n\n' "$PREFACE"; cat "$NOTES/1.0.0.md"; } > "$TMP/expected"
unchanged 'prerelease preface and body' 1.0.0-alpha.1
cp "$NOTES/1.0.0.md" "$TMP/expected"
unchanged 'stable body unchanged' 1.0.0
# Boundaries include the preface and count UTF-8 bytes, not characters.
for version in 1.0.0 1.0.0-alpha.1; do
  python3 - "$NOTES/$version.md" "$TMP/expected" "$version" "$PREFACE" <<'PY'
from pathlib import Path
import sys
prefix = (sys.argv[4] + '\n\n').encode() if '-' in sys.argv[3] else b''
size = 125000 - len(prefix)
body = 'é'.encode() * (size // 2) + b'x' * (size % 2)
Path(sys.argv[1]).write_bytes(body)
Path(sys.argv[2]).write_bytes(prefix + body)
PY
  unchanged "$version exactly 125000 bytes" "$version"
  printf x >> "$NOTES/$version.md"
  rm -f "$OUT"
  refuse "$version 125001 bytes" "$version" 'Release body is 125001 bytes; limit is 125000 bytes'
  [ ! -e "$OUT" ] || fail "$version size refusal" 'output exists after refusal'
done
if [ "$failures" -ne 0 ]; then
  echo "$failures release notes case(s) failed" >&2
  exit 1
fi
echo 'release notes tests passed'
DONE=1
