#!/usr/bin/env bash
# Shared retained attempts and test-harness result classification.

record_attempt() {
  local crate="$1" feature="$2" target="$3" number=1 log status metrics
  local directory="${TESTNET_ATTEMPT_DIR:-target/tmp/testnet-attempts}"
  LAST_SECONDS=0
  LAST_SKIPS=0
  RECORD_ERROR=""
  if ! mkdir -p "$directory"; then
    RECORD_ERROR="attempt directory setup failed: $directory"
    echo "error: $RECORD_ERROR" >&2
    return 3
  fi
  while [ -e "$directory/$target.attempt-$number.log" ] || [ -e "$directory/$target.attempt-$number.status" ] || [ -e "$directory/$target.attempt-$number.metrics" ]; do
    number=$((number + 1))
  done
  log="$directory/$target.attempt-$number.log"
  status="$directory/$target.attempt-$number.status"
  metrics="$directory/$target.attempt-$number.metrics"
  # Noclobber also refuses a collision with another writer.
  if ! (set -C; : > "$log" && : > "$status" && : > "$metrics"); then
    RECORD_ERROR="attempt record reservation failed: $log, $status or $metrics"
    echo "error: $RECORD_ERROR" >&2
    return 3
  fi
  # The pipeline streams output; the sidecar carries its subshell's measurements.
  {
    run_suite "$crate" "$feature" "$target"
    printf '%s\n' "$?" >> "$status"
    printf '%s %s\n' "$LAST_SECONDS" "$LAST_SKIPS" >> "$metrics"
  } 2>&1 | tee "$log"
  read -r LAST_STATUS < "$status"
  read -r LAST_SECONDS LAST_SKIPS < "$metrics"
  ATTEMPT_STATUSES="${ATTEMPT_STATUSES:+$ATTEMPT_STATUSES, }attempt $number: $LAST_STATUS"
  return "$LAST_STATUS"
}


assess_attempt() {
  local log="$1" status="$2" crate="$3" target="$4" summary executed deterministic
  # Last harness summary line, e.g.:
  #   test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; ...
  summary=$(grep -E '^test result:' "$log" | tail -1)
  executed=$(echo "$summary" | sed -nE 's/^test result: [^.]+\. ([0-9]+) passed; ([0-9]+) failed.*/\1 \2/p' \
    | awk '{ print $1 + $2 }')
  LAST_SKIPS=$(grep -cE '\bSKIP\b' "$log")
  deterministic=0
  if grep -qE '^error(\[E[0-9]+\])?: (could not compile|no test target)|does not contain (this|these) feature' "$log"; then
    deterministic=1
  fi
  if [ "$status" -ne 0 ]; then
    if [ "$deterministic" -eq 1 ]; then
      return 3
    fi
    return 1
  fi
  if [ -z "${executed:-}" ] || [ "$executed" -eq 0 ]; then
    echo "error: $crate/$target passed but executed zero tests (broken feature gating?)" >&2
    return 2
  fi
  return 0
}
