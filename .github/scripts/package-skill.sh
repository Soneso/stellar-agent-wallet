#!/usr/bin/env bash
# Validate skill source, or deterministically build or verify its archive.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SOURCE="$ROOT/skills/stellar-agent-wallet"
ARCHIVE="$ROOT/skills/stellar-agent-wallet.zip"
MODE="build"
if [ "$#" -gt 1 ]; then
  echo "usage: $0 [--check|--check-source]" >&2
  exit 2
fi
if [ "$#" -eq 1 ]; then
  case "$1" in
    --check) MODE="check" ;;
    --check-source) MODE="source" ;;
    *) echo "usage: $0 [--check|--check-source]" >&2; exit 2 ;;
  esac
fi

if [ ! -d "$SOURCE" ]; then
  echo "skill source is not a directory: $SOURCE" >&2
  exit 1
fi

command -v python3 >/dev/null || {
  echo "required command not found: python3" >&2
  exit 2
}

invalid_source=$(find "$SOURCE" \( -type l -o -name '.DS_Store' -o -name 'Thumbs.db' -o -name '__MACOSX' \) -print -quit)
if [ -n "$invalid_source" ]; then
  echo "skill source contains a symlink or platform-junk entry" >&2
  exit 1
fi

python3 - "$SOURCE" <<'PY'
import os
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1]).resolve()
cr_files = sorted(
    [path.relative_to(root).as_posix() for path in root.rglob("*")
     if path.is_file() and b"\r" in path.read_bytes()],
    key=os.fsencode,
)
if cr_files:
    for path in cr_files:
        print(f"skill source contains a CR byte: {path}", file=sys.stderr)
    print("The repository stores LF; check out the skill folder with LF line endings before rebuilding.",
          file=sys.stderr)
    raise SystemExit(1)

missing = []
for document in root.rglob("*.md"):
    text = document.read_text(encoding="utf-8")
    for target in re.findall(r"\[[^\]]*\]\(([^)]+)\)", text):
        target = target.strip().split("#", 1)[0]
        if not target or "://" in target or target.startswith(("mailto:", "/")):
            continue
        resolved = (document.parent / target).resolve()
        if root not in (resolved, *resolved.parents) or not resolved.exists():
            missing.append(f"{document.relative_to(root)} -> {target}")
if missing:
    print("broken relative skill links:\n" + "\n".join(missing), file=sys.stderr)
    raise SystemExit(1)
PY

if [ "$MODE" = "source" ]; then
  echo "skill source checks pass"
  exit 0
fi

for command in zip unzip zipinfo shasum; do
  command -v "$command" >/dev/null || {
    echo "required command not found: $command" >&2
    exit 2
  }
done

tmp_root=${TMPDIR:-/tmp}
TMP=$(mktemp -d "${tmp_root%/}/package-skill.XXXXXX")
DONE=0
# shellcheck disable=SC2154 # rc is assigned inside the trap.
trap 'rc=$?; rm -rf "$TMP"; [ "$rc" -ne 0 ] || [ "${DONE:-}" = 1 ] || rc=70; exit "$rc"' EXIT

# Writes the skill archive $1 from a staged copy in $2. The fixed file times, the
# C-locale order and zip -X make equal sources give equal bytes, which --check
# compares with the committed archive.
build_archive() {
  local output=$1 stage=$2
  mkdir -p "$stage/stellar-agent-wallet"
  cp -R "$SOURCE/." "$stage/stellar-agent-wallet/"
  find "$stage/stellar-agent-wallet" -exec touch -t 198001010000 {} +
  (
    cd "$stage"
    find stellar-agent-wallet -type f -print | LC_ALL=C sort | zip -X -q "$output" -@
  )
}

build_archive "$TMP/first.zip" "$TMP/stage-one"
build_archive "$TMP/second.zip" "$TMP/stage-two"
if [ "$(shasum -a 256 "$TMP/first.zip" | awk '{print $1}')" != \
     "$(shasum -a 256 "$TMP/second.zip" | awk '{print $1}')" ]; then
  echo "two clean skill builds produced different SHA-256 values" >&2
  exit 1
fi

mkdir "$TMP/extracted"
unzip -q "$TMP/first.zip" -d "$TMP/extracted"
if [ "$(find "$TMP/extracted" -mindepth 1 -maxdepth 1 -print)" != \
     "$TMP/extracted/stellar-agent-wallet" ]; then
  echo "skill archive must contain exactly one root directory" >&2
  exit 1
fi
diff -r "$SOURCE" "$TMP/extracted/stellar-agent-wallet" >/dev/null || {
  echo "skill archive does not have exact source byte parity" >&2
  exit 1
}
archive_entries=$(zipinfo -1 "$TMP/first.zip")
if grep -E '(^|/)(\.DS_Store|Thumbs\.db|__MACOSX)(/|$)' <<<"$archive_entries" >/dev/null; then
  echo "skill archive contains platform junk" >&2
  exit 1
fi

if [ "$MODE" = "check" ]; then
  cmp -s "$TMP/first.zip" "$ARCHIVE" || {
    echo "skill archive is stale; run .github/scripts/package-skill.sh" >&2
    exit 1
  }
  echo "skill archive is deterministic and matches source"
else
  mv "$TMP/first.zip" "$ARCHIVE"
  echo "built skills/stellar-agent-wallet.zip ($(shasum -a 256 "$ARCHIVE" | awk '{print $1}'))"
fi
DONE=1
