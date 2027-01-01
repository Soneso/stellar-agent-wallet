#!/usr/bin/env bash
# Executes the prebuilt oracle outcome artifact through record_attempt. The
# metadata must match this run, but it does not prove who built the artifact.
# The caller must supply the one that the build job of this workflow run made.
set -u -o pipefail
REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd) || exit 1
# shellcheck source=.github/scripts/run-testnet-attempt.sh
# shellcheck disable=SC1091 # The single-file gate does not follow sourced helpers.
. "$REPO_ROOT/.github/scripts/run-testnet-attempt.sh"

refuse() {
  run_suite() { echo 'oracle outcome prebuilt prerequisite failed' >&2; LAST_SECONDS=0; LAST_SKIPS=0; return 1; }
  ATTEMPT_STATUSES=''
  if [ -n "${TESTNET_ATTEMPT_DIR-}" ]; then
    record_attempt stellar-agent-network '' oracle_outcome_testnet_acceptance
  else
    # shellcheck disable=SC2119 # This refusal callback takes no arguments.
    run_suite
  fi
  exit 1
}
[ -n "${ORACLE_ARTIFACT-}" ] && [ -n "${TESTNET_ATTEMPT_DIR-}" ] || refuse
[[ "${EXPECTED_REVISION-}" =~ ^[0-9a-f]{40}$ ]] || refuse
[[ "${MAINNET_WRITE-}" =~ ^(off|on)$ ]] || refuse
[ -z "${SHARE-}" ] || refuse
[ -n "${FILTER+x}" ] && [[ "$FILTER" =~ ^[a-zA-Z0-9_./-]{0,128}$ ]] || refuse
[[ "${STELLAR_AGENT_TEST_KEYRING-}" =~ ^(headless|platform)$ ]] || refuse
[[ "${STELLAR_AGENT_ACCEPTANCE_ENVIRONMENT-}" =~ ^[a-zA-Z0-9_.-]{1,128}$ ]] || refuse
[ -f "$ORACLE_ARTIFACT/metadata" ] || refuse
{
  IFS= read -r revision && IFS= read -r state && IFS= read -r share &&
  IFS= read -r filter && IFS= read -r selected && IFS= read -r target
} < "$ORACLE_ARTIFACT/metadata" || refuse
[ "$revision" = "$EXPECTED_REVISION" ] && [ "$state" = "$MAINNET_WRITE" ] &&
  [ "$share" = '' ] && [ "$filter" = "$FILTER" ] &&
  [ "$target" = oracle_outcome_testnet_acceptance ] || refuse
expected=no
if [[ "stellar-agent-network/$target" == *"$FILTER"* ]]; then expected=yes; fi
[ "$selected" = "$expected" ] || refuse
if [ "$selected" = no ]; then echo 'oracle outcome not selected by filter'; exit 0; fi
[ -x "$ORACLE_ARTIFACT/oracle-outcome" ] || refuse
# An empty CI slot means an absent binding. A nonempty slot stays set, and the
# harness refuses one that the manifest declares public.
for role in PRIMARY SECONDARY ORACLE; do
  for kind in SECRET_REF CREDENTIAL; do
    slot="STELLAR_AGENT_ACCEPTANCE_${role}_${kind}"
    if [ "${!slot-}" = '' ]; then unset "$slot"; fi
  done
done

# shellcheck disable=SC2120,SC2329 # record_attempt invokes this callback with suite arguments.
run_suite() {
  local start=$SECONDS status
  # The exit trap runs after this function returns in the attempt subshell.
  ORACLE_ATTEMPT_LOG=$(mktemp "$TESTNET_ATTEMPT_DIR/output.XXXXXX") || return 3
  trap 'rm -f -- "$ORACLE_ATTEMPT_LOG"' EXIT
  trap 'exit 1' HUP INT TERM
  "$ORACLE_ARTIFACT/oracle-outcome" production_verifier_classifies_live_testnet_answers --exact --test-threads=1 --nocapture > "$ORACLE_ATTEMPT_LOG" 2>&1
  status=$?
  cat "$ORACLE_ATTEMPT_LOG"
  # shellcheck disable=SC2034 # record_attempt reads this measurement after the callback.
  LAST_SECONDS=$((SECONDS - start))
  assess_attempt "$ORACLE_ATTEMPT_LOG" "$status" "$1" "$3"
  status=$?
  [ "$LAST_SKIPS" -eq 0 ] || return 1
  return "$status"
}
ATTEMPT_STATUSES=''
record_attempt stellar-agent-network '' "$target"
first=$?
if [ "$first" -eq 1 ]; then
  sleep "${RETRY_COOLDOWN:-60}"
  record_attempt stellar-agent-network '' "$target"
fi
echo "oracle outcome: $ATTEMPT_STATUSES"
# A retry is diagnostic: the first status decides the result.
exit "$first"
