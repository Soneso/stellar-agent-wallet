#!/usr/bin/env bash
# Build the written release body and enforce the limit of 125000 bytes that
# this script sets.
set -euo pipefail
if [ "$#" -ne 2 ]; then
  echo 'usage: notes.sh VERSION OUT' >&2
  exit 2
fi
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
VERSION=$1
OUT=$2
NOTES="$ROOT/.github/release-notes/$VERSION.md"
LIMIT=125000

if [ ! -f "$NOTES" ] || ! LC_ALL=C grep -q '[^[:space:]]' "$NOTES"; then
  echo "$NOTES: release notes missing or blank" >&2
  exit 1
fi
BODY=$(mktemp "$(dirname "$OUT")/.release-notes.XXXXXX")
trap 'rm -f "$BODY"' EXIT
{
  if [[ "$VERSION" == *-* ]]; then
    printf '%s\n\n' '> Alpha software - no warranty, use at your own risk. See LICENSE (Apache-2.0, sections 7-8) and SECURITY.md.'
  fi
  cat "$NOTES"
} > "$BODY"
BYTES=$(wc -c < "$BODY" | tr -d '[:space:]')
if [ "$BYTES" -gt "$LIMIT" ]; then
  echo "Release body is $BYTES bytes; limit is $LIMIT bytes" >&2
  exit 1
fi
mv -- "$BODY" "$OUT"
