#!/usr/bin/env bash
# Verify the version line, feature marker, and absence of test overrides.
set -euo pipefail
if [ "$#" -ne 3 ] || { [ "$2" != on ] && [ "$2" != off ]; }; then
  echo 'usage: check-binary-marker.sh <binary> <on|off> <expected-line-1>' >&2
  exit 2
fi
binary=$1
expected=$2
opposite=on
[ "$expected" != on ] || opposite=off
prefix=STELLAR_AGENT_BUILD_MAINNET_WRITE=
version=$("$binary" --version)
line1=$(printf '%s\n' "$version" | sed -n '1p')
if [ "${line1%$'\r'}" != "$3" ]; then
  echo "marker: version line 1 differs from $3" >&2
  exit 1
fi
line=$(printf '%s\n' "$version" | sed -n '2p' | tr -d '\r')
if [ "$line" != "$prefix$expected" ]; then
  echo "marker: version line 2 differs from $prefix$expected" >&2
  exit 1
fi
if LC_ALL=C grep -aFq "$prefix$opposite" "$binary"; then
  echo 'marker: opposite literal is embedded' >&2
  exit 1
fi
if ! LC_ALL=C grep -aFq "$prefix$expected" "$binary"; then
  echo 'marker: expected literal is absent' >&2
  exit 1
fi
# These literals exist only in a build with test helpers, whose environment
# variables can redirect the wallet home.
for literal in STELLAR_AGENT_HOME STELLAR_AGENT_TEST_ .stellar-agent-test-sandbox; do
  if LC_ALL=C grep -aFq "$literal" "$binary"; then
    echo "marker: test override literal $literal is embedded" >&2
    exit 1
  fi
done
printf 'marker: %s is %s\n' "$binary" "$expected"
