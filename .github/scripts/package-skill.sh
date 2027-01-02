#!/usr/bin/env bash
# Validate the source of the wallet skills, or deterministically build or verify
# one archive for each of them.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SKILLS=(stellar-agent-wallet stellar-agent-wallet-setup)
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

for skill in "${SKILLS[@]}"; do
  if [ ! -d "$ROOT/skills/$skill" ]; then
    echo "skill source is not a directory: $ROOT/skills/$skill" >&2
    exit 1
  fi
done

command -v python3 >/dev/null || {
  echo "required command not found: python3" >&2
  exit 2
}

check_source() {
  local source=$1 invalid_source
  invalid_source=$(find "$source" \( -type l -o -name '.DS_Store' -o -name 'Thumbs.db' -o -name '__MACOSX' \) -print -quit)
  if [ -n "$invalid_source" ]; then
    echo "skill source contains a symlink or platform-junk entry" >&2
    exit 1
  fi

  python3 - "$source" <<'PY'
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
}

for skill in "${SKILLS[@]}"; do
  check_source "$ROOT/skills/$skill"
done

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

# Writes the skill $1 as the archive $2, from a copy that it stages in the folder
# $3. Fixed file modes and times, C-locale order, and zip -X make equal
# sources give equal bytes, which --check compares with the committed archive.
build_archive() {
  local skill=$1 output=$2 stage=$3
  mkdir -p "$stage/$skill"
  cp -R "$ROOT/skills/$skill/." "$stage/$skill/"
  find "$stage/$skill" -type f -exec chmod 0644 {} +
  find "$stage/$skill" -exec touch -t 198001010000 {} +
  (
    cd "$stage"
    find "$skill" -type f -print | LC_ALL=C sort | zip -X -q "$output" -@
  )
}

for skill in "${SKILLS[@]}"; do
  WORK="$TMP/$skill"
  mkdir "$WORK"
  build_archive "$skill" "$WORK/first.zip" "$WORK/stage-one"
  build_archive "$skill" "$WORK/second.zip" "$WORK/stage-two"
  if [ "$(shasum -a 256 "$WORK/first.zip" | awk '{print $1}')" != \
       "$(shasum -a 256 "$WORK/second.zip" | awk '{print $1}')" ]; then
    echo "two clean skill builds produced different SHA-256 values" >&2
    exit 1
  fi

  mkdir "$WORK/extracted"
  unzip -q "$WORK/first.zip" -d "$WORK/extracted"
  if [ "$(find "$WORK/extracted" -mindepth 1 -maxdepth 1 -print)" != \
       "$WORK/extracted/$skill" ]; then
    echo "skill archive must contain exactly one root directory" >&2
    exit 1
  fi
  diff -r "$ROOT/skills/$skill" "$WORK/extracted/$skill" >/dev/null || {
    echo "skill archive does not have exact source byte parity" >&2
    exit 1
  }
  archive_entries=$(zipinfo -1 "$WORK/first.zip")
  if grep -E '(^|/)(\.DS_Store|Thumbs\.db|__MACOSX)(/|$)' <<<"$archive_entries" >/dev/null; then
    echo "skill archive contains platform junk" >&2
    exit 1
  fi
  if [ "$MODE" = "check" ]; then
    cmp -s "$WORK/first.zip" "$ROOT/skills/$skill.zip" || {
      echo "skill archive is stale: skills/$skill.zip; run .github/scripts/package-skill.sh" >&2
      exit 1
    }
  fi
done

if [ "$MODE" = "check" ]; then
  echo "skill archives are deterministic and match source"
else
  # Every archive passed its checks, so a failure above leaves all of them unchanged.
  for skill in "${SKILLS[@]}"; do
    ARCHIVE="$ROOT/skills/$skill.zip"
    mv "$TMP/$skill/first.zip" "$ARCHIVE"
    echo "built skills/$skill.zip ($(shasum -a 256 "$ARCHIVE" | awk '{print $1}'))"
  done
fi
DONE=1
