#!/usr/bin/env bash
# One root-owned process group bounds each index update and package install.
set -euo pipefail

if (($# == 0)); then
  echo 'usage: install-packages.sh PACKAGE...' >&2
  exit 2
fi

status=0
for attempt in 1 2; do
  if sudo timeout --signal=TERM --kill-after=5s 120s bash -euo pipefail -c '
    apt-get -o Acquire::Retries=3 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 update
    apt-get -o Acquire::Retries=3 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 install -y "$@"
  ' -- "$@"; then
    exit 0
  else
    status=$?
  fi
  if ((attempt < 2)); then
    sleep 5
  fi
done
echo "package mirror wait: exhausted 2 attempts; last status $status" >&2
exit "$status"
