#!/usr/bin/env bash
# Serialized driver for the live testnet-acceptance suites.
#
# Runs every live suite one binary at a time (and --test-threads=1 inside each
# binary) with a pause between suites: the suites share the public testnet's
# Friendbot and RPC load balancer, and back-to-back fund/deploy bursts trip
# rate limits and eventual-consistency windows that have nothing to do with
# the code under test. For the same reason a failing suite is retried once
# after a cooldown. The first failure remains a failure; every attempt has
# a retained log and exit status, including a successful diagnostic retry.
#
# A suite that executes zero tests fails the run: several test files are
# compiled empty when their feature flag is missing, so an empty test binary
# would otherwise report a vacuous pass.
#
# Environment:
#   SHARE           k/N selects registry indices i where i % N == k - 1.
#                   Unset or empty selects all entries; FILTER applies within it.
#   FILTER          only run suites whose "<crate>/<target>" contains this
#                   substring (empty runs everything)
#   STELLAR_AGENT_KEYRING_BACKEND
#                   keyring backend for the spawned binary. Unset selects the
#                   encrypted headless store with a key generated for this
#                   run, so no suite reaches the machine's own keyring.
#   STELLAR_AGENT_TEST_KEYRING
#                   headless (the default) or platform. With platform, the driver unsets
#                   STELLAR_AGENT_KEYRING_BACKEND and
#                   STELLAR_AGENT_HEADLESS_KEYRING_KEY and skips the headless
#                   default. Declared native routes use the session keyring;
#                   fixture routes retain their own stores. Any other value, the empty one included,
#                   fails the run before the first suite. Unfiltered local headless
#                   execution refuses the protected provisioning and browser-origin targets.
#   MAINNET_WRITE   on or off (default off). With on, every suite of a crate
#                   that declares a mainnet-write feature builds with that
#                   feature beside the suite's own, which is the build the
#                   binaries ship by default; a crate without the feature
#                   builds as with off. Any other value fails the run before
#                   the first suite.
#   PACE            seconds to sleep between suites (default 30)
#   RETRY_COOLDOWN  seconds to sleep before the single retry (default 60)
#   TESTNET_ATTEMPT_DIR  retained attempt logs and statuses (default $REPO_ROOT/target/tmp/testnet-attempts)
#
# Each result line, the summary, and the step summary carry the wall seconds
# of the last attempt, and for a retried suite the
# seconds of all its attempts; the summary closes with the leg's wall time.
#
# The WebAuthn suite (smart_account_rules_webauthn_testnet_acceptance), the
# remote-approval browser suite (remote_approval_browser_testnet_acceptance),
# and the rule-proposal remote browser suite
# (rule_proposal_remote_browser_testnet_acceptance) each launch a headless
# Chromium and need chromium/google-chrome on PATH or the CHROME env var
# pointing at the executable. The ergonomics suite
# (smart_account_ergonomics_testnet_acceptance) has the same Chromium
# dependency for its ONE `#[ignore]`d passkey-genesis test only — its other
# five tests need no browser. The operator-enroll browser acceptance suite
# (operator_enroll_browser_acceptance) has the same Chromium dependency for
# its one browser-driven test only; its two negative-path tests drive the
# real HTTP surface directly and need no browser. The presence browser
# suite (presence_browser_acceptance) has the same Chromium
# dependency. Both suites need no testnet or RPC. Their loopback cases serve
# plain HTTP; their HTTPS cases serve a signed origin whose certificate a
# test authority issues. Before each attempt the driver generates that
# authority and installs it into fresh NSS databases that only the suite's
# Chromium reads, so these suites run on Linux only and need openssl and
# certutil (libnss3-tools) on PATH. Chromium validates the certificates
# itself: no certificate error is ignored and no host trust store changes.
# The protected browser-origin suite (browser_origin_testnet_acceptance) also
# launches headless Chromium with a fresh CDP virtual authenticator on Linux
# using certutil (libnss3-tools), the operator-configured origin and per-run TLS
# material; it requires platform storage and fails when prerequisites are absent.
# It makes one payment between two accounts that Friendbot funds.
#
# Every suite that signs a smart-account authorization needs
# secondary.url from the inline TOML in STELLAR_AGENT_ACCEPTANCE_PROVIDERS,
# on a host other than the primary's, for the ledger witness and cross-RPC
# check. Such a suite fails when the manifest is unset or invalid.
#
# The oracle outcome suite (oracle_outcome_testnet_acceptance) reads the
# manifest's primary and oracle roles and their credential slots. Under
# --delegate-provider-preflight both shares delegate it, with the provider,
# platform and browser targets, to a credentialed execution of the binary
# that --build-oracle-outcome builds without credentials.
#
# The multicall suites deploy the vendored router themselves. The library
# suite (smart_account_multicall_testnet_acceptance) also reads an optional
# override: STELLAR_AGENT_TESTNET_MULTICALL_ROUTER_ADDRESS names a deployed
# router to use instead. An override that does not parse fails the suite.

set -u -o pipefail

PACE="${PACE:-30}"
RETRY_COOLDOWN="${RETRY_COOLDOWN:-60}"
BROWSER_RETRY_COOLDOWN="${BROWSER_RETRY_COOLDOWN:-90}"
FILTER="${FILTER:-}"
SHARE="${SHARE:-}"
# Unset means off; a value set to the empty string is refused like any other
# value that is not on or off.
MAINNET_WRITE="${MAINNET_WRITE-off}"

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd) || exit 1
storage_root="$REPO_ROOT/target/tmp/test-sandboxes"
# Each attempt of a trusted browser suite gets a fresh directory below it.
trust_root=${storage_root%/*}/browser-trust

# Creates a fresh directory with the name prefix $2 below $1 and sets
# CREATED_DIR to it. The exit cleanup of the attempt, or of the driver outside
# an attempt, removes it. Returns 3 with an error that names the path when it
# cannot be created.
create_temporary_directory() {
  if ! mkdir -p "$1"; then
    echo "error: cannot create $1" >&2
    return 3
  fi
  if ! CREATED_DIR=$(mktemp -d "$1/$2.XXXXXX"); then
    echo "error: cannot create a directory below $1" >&2
    return 3
  fi
  TEMP_PATHS+=("$CREATED_DIR")
}

# Legacy suites use this marked wallet home. Protected attempts own their home in Rust.
# Returns 3 without exporting a new home when the home or its marker cannot be created.
prepare_legacy_home() {
  local marker
  create_temporary_directory "$storage_root" acceptance || return
  marker="$CREATED_DIR/.stellar-agent-test-sandbox"
  if ! touch "$marker"; then
    echo "error: cannot create $marker" >&2
    return 3
  fi
  export STELLAR_AGENT_HOME="$CREATED_DIR"
}

# Legacy native-capable routes use the selected headless or platform store.
# Selected protected provisioning and browser-origin targets require platform
# and own a fresh session. Other suites retain their explicit fixture storage.
if [ "${STELLAR_AGENT_TEST_KEYRING-}" = platform ]; then
  unset STELLAR_AGENT_KEYRING_BACKEND STELLAR_AGENT_HEADLESS_KEYRING_KEY
  export STELLAR_AGENT_TEST_LIVE_PLATFORM_KEYRING=real-platform-keyring
elif [ -z "${STELLAR_AGENT_KEYRING_BACKEND:-}" ]; then
  export STELLAR_AGENT_KEYRING_BACKEND=headless-env
  # 32 random bytes, URL-safe base64, unpadded: the key format the headless
  # store requires. The store decodes the value strictly, as the encoding of
  # exactly 32 bytes, so the key is encoded from the bytes. It lives for this
  # run only, so the store it protects is discarded with it.
  STELLAR_AGENT_HEADLESS_KEYRING_KEY="${STELLAR_AGENT_HEADLESS_KEYRING_KEY:-$(
    head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n'
  )}"
  export STELLAR_AGENT_HEADLESS_KEYRING_KEY
fi

# Suites that launch a headless Chromium (see the module comment above for
# which test within each suite actually drives the browser). Page-load
# failures in a headless Chromium under CI load are a distinct environmental
# flake from the rest of the suites' RPC/Friendbot flakiness, so these get
# ONE additional retry beyond the universal retry-once default, preceded by
# BROWSER_RETRY_COOLDOWN instead of RETRY_COOLDOWN.
BROWSER_SUITE_TARGETS=(
  "smart_account_rules_webauthn_testnet_acceptance"
  "smart_account_ergonomics_testnet_acceptance"
  "operator_enroll_browser_acceptance"
  "presence_browser_acceptance"
  "remote_approval_browser_testnet_acceptance"
  "rule_proposal_remote_browser_testnet_acceptance"
  "browser_origin_testnet_acceptance"
)

# Whether the first argument equals one of the others. A pipe into `grep -q`
# can answer wrongly under pipefail: grep ends at the hit, and the writer then
# dies of SIGPIPE.
is_listed() {
  local wanted="$1" entry
  shift
  for entry in "$@"; do
    [ "$entry" = "$wanted" ] && return 0
  done
  return 1
}

is_browser_suite() {
  is_listed "$1" "${BROWSER_SUITE_TARGETS[@]}"
}

# MCP suites that compile the shared tests/common module, whose child-driver
# tests start the stellar-agent executable of stellar-agent-cli. Before such a
# suite, the driver builds the tests of both packages with the suite's feature
# list, so that executable exists with the features of this run.
CHILD_DRIVER_SUITES=(
  "create_account_testnet_acceptance"
  "trustline_classic_testnet_acceptance"
  "policy_value_descriptor_testnet_acceptance"
  "pay_commit_testnet_acceptance"
  "toolset_sign_payment_gated_testnet_acceptance"
)

needs_server_child() {
  local crate="$1" target="$2"
  [ "$crate" = stellar-agent-mcp ] && is_listed "$target" "${CHILD_DRIVER_SUITES[@]}"
}

# Browser suites whose HTTPS cases need a test certificate authority that
# Chromium trusts. Before each attempt of such a suite, the driver prepares a
# fresh private directory and passes it to cargo as
# STELLAR_AGENT_BROWSER_TRUST_DIR; nothing else in the environment changes.
TRUSTED_BROWSER_SUITES=(
  "operator_enroll_browser_acceptance"
  "presence_browser_acceptance"
)
# The DNS names of the leaf certificates: the signed host of the suites'
# fixtures and a host of another RP. The suites map both to loopback.
BROWSER_TRUST_HOST=approve.example.invalid
BROWSER_TRUST_FOREIGN_HOST=foreign.example.invalid

needs_browser_trust() {
  is_listed "$1" "${TRUSTED_BROWSER_SUITES[@]}"
}

# Writes a certificate authority and a leaf it signs for both trust hosts:
# <dir>/<name>-ca.pem, <name>-chain.pem (leaf, then the authority) and
# <name>-key.pem, readable only by the owner.
make_test_chain() {
  local dir="$1" name="$2"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj "/CN=stellar-agent $name test authority" -keyout "$dir/$name-ca-key.pem" -out "$dir/$name-ca.pem" \
    -addext 'basicConstraints=critical,CA:true' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    && openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$BROWSER_TRUST_HOST" \
      -keyout "$dir/$name-key.pem" -out "$dir/$name.csr" \
    && printf 'subjectAltName=DNS:%s,DNS:%s\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:false\n' \
      "$BROWSER_TRUST_HOST" "$BROWSER_TRUST_FOREIGN_HOST" > "$dir/$name.ext" \
    && openssl x509 -req -in "$dir/$name.csr" -CA "$dir/$name-ca.pem" -CAkey "$dir/$name-ca-key.pem" \
      -CAcreateserial -days 2 -extfile "$dir/$name.ext" -out "$dir/$name-leaf.pem" \
    && cat "$dir/$name-leaf.pem" "$dir/$name-ca.pem" > "$dir/$name-chain.pem" \
    && chmod 600 "$dir/$name-key.pem" "$dir/$name-ca-key.pem"
}

# Prepares <dir> for one attempt of a trusted browser suite: a trusted chain
# whose authority is the only anchor of two fresh NSS databases below
# <dir>/home, and an untrusted chain from an authority no database holds.
# <dir>/<name>.pin holds the SHA-256 of each leaf's SubjectPublicKeyInfo.
# Chromium reads the databases only when a suite starts it with
# HOME=<dir>/home.
prepare_browser_trust() {
  local dir="$1" tool db name
  if [ "$(uname -s)" != Linux ]; then
    echo "error: the HTTPS browser suites trust their test authority through NSS databases, which only Linux Chromium reads" >&2
    return 1
  fi
  for tool in openssl certutil; do
    if ! command -v "$tool" > /dev/null; then
      echo "error: the HTTPS browser suites need $tool on PATH (certutil comes from libnss3-tools)" >&2
      return 1
    fi
  done
  (umask 077 && make_test_chain "$dir" trusted && make_test_chain "$dir" untrusted) > /dev/null 2>&1 || {
    echo "error: generating the browser test certificates failed" >&2
    return 1
  }
  for name in trusted untrusted; do
    openssl x509 -in "$dir/$name-leaf.pem" -pubkey -noout | openssl pkey -pubin -outform DER \
      | openssl dgst -sha256 -r | cut -c1-64 > "$dir/$name.pin"
    if ! grep -qxE '[0-9a-f]{64}' "$dir/$name.pin"; then
      echo "error: deriving the $name browser test leaf pin failed" >&2
      return 1
    fi
  done
  for db in "$dir/home/.pki/nssdb" "$dir/home/.local/share/pki/nssdb"; do
    mkdir -p "$db"
    if ! certutil -N --empty-password -d "sql:$db" \
      || ! certutil -A -d "sql:$db" -n stellar-agent-test-ca -t 'C,,' -i "$dir/trusted-ca.pem"; then
      echo "error: installing the browser test authority into $db failed" >&2
      return 1
    fi
  done
}

# Completeness guard: every live test file on disk, a *testnet* file or a
# *_browser_acceptance file, must be listed in SUITES below. The per-suite
# zero-tests guard cannot catch a file that is never invoked at all, so an
# unlisted file would silently not execute while the run reports green.
# Match repository-relative paths so checkout directory names do not affect discovery.
# Failed discovery refuses the run; a successful empty listing is valid.
check_suite_completeness() {
  local missing=0 files
  if ! files=$(cd "$REPO_ROOT" && find crates -path '*/tests/*' \( -name '*testnet*.rs' -o -name '*_browser_acceptance.rs' \) \
    -not -path '*fixtures*' | sort); then
    echo "error: suite discovery failed in $REPO_ROOT" >&2
    return 1
  fi
  if [ -n "$files" ]; then
    while IFS= read -r f; do
      local target
      target="$(basename "$f" .rs)"
      if ! printf '%s\n' "${SUITES[@]}" | grep " ${target}$" > /dev/null; then
        echo "ERROR: ${f} is not listed in SUITES; add it, or rename it away from the *testnet* and *_browser_acceptance patterns if it is not a live suite" >&2
        missing=1
      fi
    done <<< "$files"
  fi
  return "$missing"
}

# Refuses a MAINNET_WRITE value other than on or off, so a misspelled value
# never runs the leg against a build the caller did not ask for.
check_mainnet_write() {
  case "$MAINNET_WRITE" in
    on | off) return 0 ;;
  esac
  echo "error: MAINNET_WRITE must be on or off, not '${MAINNET_WRITE}'" >&2
  return 1
}

# Refuses an unknown STELLAR_AGENT_TEST_KEYRING selection, so a
# misspelled value never runs the leg against a keyring the caller did not
# ask for.
check_test_keyring() {
  if [ "${STELLAR_AGENT_TEST_KEYRING-headless}" = headless ] || [ "${STELLAR_AGENT_TEST_KEYRING-}" = platform ]; then
    return 0
  fi
  echo "error: STELLAR_AGENT_TEST_KEYRING must be headless, platform or unset, not '${STELLAR_AGENT_TEST_KEYRING}'" >&2
  return 1
}

# Audited storage routes; a crate feature alone does not grant native access.
suite_storage() {
  case "$1/$2" in
    stellar-agent-cli/provider_preflight_testnet_acceptance) echo no-keyring ;;
    stellar-agent-cli/platform_provisioning_testnet_acceptance) echo native-capable ;;
    stellar-agent-cli/browser_origin_testnet_acceptance) echo native-capable ;;
    stellar-agent-sep10/sep10_round_trip_testnet_acceptance) echo no-keyring ;;
    stellar-agent-sep10/sep10_replay_adversarial) echo no-keyring ;;
    stellar-agent-sep43/sep43_sdk_v17_interop_testnet_acceptance) echo no-keyring ;;
    stellar-agent-sep48/sep48_preview_testnet_acceptance) echo no-keyring ;;
    stellar-agent-sep7/sep7_testnet_acceptance) echo no-keyring ;;
    stellar-agent-anchor/anchor_testnet_acceptance) echo no-keyring ;;
    stellar-agent-x402-identity/sep10_gate_testnet_acceptance) echo no-keyring ;;
    stellar-agent-network/oracle_outcome_testnet_acceptance) echo no-keyring ;;
    stellar-agent-pool/pool_testnet_init) echo fixture ;;
    stellar-agent-pool/pool_concurrent_testnet) echo fixture ;;
    stellar-agent-pool/load_testnet) echo fixture ;;
    stellar-agent-stablecoin/trustline_testnet_acceptance) echo no-keyring ;;
    stellar-agent-x402/x402_exact_testnet_acceptance) echo no-keyring ;;
    stellar-agent-mpp/sponsored_testnet_acceptance) echo fixture ;;
    stellar-agent-dex/dex_swap_testnet_acceptance) echo no-keyring ;;
    stellar-agent-defindex/defindex_vault_testnet_acceptance) echo no-keyring ;;
    stellar-agent-defindex/defindex_deposit_submit_testnet_acceptance) echo no-keyring ;;
    stellar-agent-mcp/pay_commit_testnet_acceptance) echo fixture ;;
    stellar-agent-mcp/create_account_testnet_acceptance) echo fixture ;;
    stellar-agent-mcp/trustline_classic_testnet_acceptance) echo fixture ;;
    stellar-agent-mcp/policy_value_descriptor_testnet_acceptance) echo fixture ;;
    stellar-agent-mcp/rule_create_commit_testnet_acceptance) echo fixture ;;
    stellar-agent-mcp/sep43_sign_and_submit_transaction_testnet_acceptance) echo fixture ;;
    stellar-agent-mcp/toolset_sign_payment_gated_testnet_acceptance) echo fixture ;;
    stellar-agent-mcp/x402_create_payment_testnet_acceptance) echo fixture ;;
    stellar-agent-mcp/x402_authenticated_payment_testnet_acceptance) echo fixture ;;
    stellar-agent-mcp/claim_commit_testnet_acceptance) echo fixture ;;
    stellar-agent-mcp/approve_serve_testnet_acceptance) echo fixture ;;
    stellar-agent-mcp/dex_quote_wire_testnet_acceptance) echo fixture ;;
    stellar-agent-mcp/transaction_status_testnet_acceptance) echo fixture ;;
    stellar-agent-cli/claim_testnet_acceptance) echo native-capable ;;
    stellar-agent-cli/pay_policy_v1_testnet_acceptance) echo native-capable ;;
    stellar-agent-cli/pay_timeout_reconcile_testnet_acceptance) echo native-capable ;;
    stellar-agent-cli/cli_submit_only_network_binding_testnet_acceptance) echo native-capable ;;
    stellar-agent-cli/profile_init_enroll_signer_testnet_acceptance) echo native-capable ;;
    stellar-agent-cli/smart_account_execute_testnet_acceptance) echo native-capable ;;
    stellar-agent-cli/smart_account_multicall_cli_testnet_acceptance) echo fixture ;;
    stellar-agent-cli/cap85_external_ref_cli_testnet_acceptance) echo native-capable ;;
    stellar-agent-cli/status_receipt_testnet_acceptance) echo fixture ;;
    stellar-agent-smart-account/deploy_c_testnet_acceptance) echo no-keyring ;;
    stellar-agent-smart-account/quorum_authorization_info_testnet_acceptance) echo fixture ;;
    stellar-agent-smart-account/smart_account_caps_testnet_acceptance) echo fixture ;;
    stellar-agent-smart-account/smart_account_signers_testnet_acceptance) echo fixture ;;
    stellar-agent-smart-account/smart_account_rules_testnet_acceptance) echo fixture ;;
    stellar-agent-smart-account/smart_account_rules_pinning_testnet_acceptance) echo fixture ;;
    stellar-agent-smart-account/smart_account_list_rules_testnet_acceptance) echo fixture ;;
    stellar-agent-smart-account/smart_account_policy_mutators_testnet_acceptance) echo fixture ;;
    stellar-agent-smart-account/smart_account_session_rule_expiry_testnet_acceptance) echo fixture ;;
    stellar-agent-smart-account/smart_account_session_rule_horizon_testnet_acceptance) echo fixture ;;
    stellar-agent-smart-account/smart_account_sim_audit_testnet_acceptance) echo fixture ;;
    stellar-agent-smart-account/smart_account_migrate_verifier_testnet_acceptance) echo fixture ;;
    stellar-agent-smart-account-acceptance/cap85_external_ref_testnet_acceptance) echo fixture ;;
    stellar-agent-smart-account/smart_account_multicall_testnet_acceptance) echo fixture ;;
    stellar-agent-smart-account/smart_account_timelock_testnet_acceptance) echo fixture ;;
    stellar-agent-smart-account-acceptance/smart_account_rules_webauthn_testnet_acceptance) echo fixture ;;
    stellar-agent-smart-account/smart_account_delegation_testnet_acceptance) echo fixture ;;
    stellar-agent-smart-account-acceptance/smart_account_policy_observability_testnet_acceptance) echo fixture ;;
    stellar-agent-smart-account-acceptance/smart_account_ergonomics_testnet_acceptance) echo fixture ;;
    stellar-agent-approval-remote/operator_enroll_browser_acceptance) echo fixture ;;
    stellar-agent-approval-remote/presence_browser_acceptance) echo fixture ;;
    stellar-agent-approval-remote/remote_approval_browser_testnet_acceptance) echo fixture ;;
    stellar-agent-approval-remote/rule_proposal_remote_browser_testnet_acceptance) echo fixture ;;
    *) echo "error: unclassified acceptance suite $1/$2" >&2; return 1 ;;
  esac
}

# Prints each suite's features for the selected mainnet and storage modes.
suite_features() {
  local crate="$1" feature="$2" target="$3" storage
  storage=$(suite_storage "$crate" "$target") || return 1
  if [ "$storage" = native-capable ]; then
    if ! grep -qE '^live-platform-keyring *=' "$REPO_ROOT/crates/$crate/Cargo.toml"; then
      echo "error: native suite $crate/$target lacks live-platform-keyring" >&2
      return 1
    fi
    if [ "${STELLAR_AGENT_TEST_KEYRING-headless}" = platform ] && [[ ",$feature," != *,live-platform-keyring,* ]]; then
      feature="$feature,live-platform-keyring"
    fi
  fi
  if [ "$MAINNET_WRITE" = "on" ] && grep -qE '^mainnet-write *=' "$REPO_ROOT/crates/$crate/Cargo.toml"; then
    printf 'mainnet-write,%s\n' "$feature"
  else
    printf '%s\n' "$feature"
  fi
}

# "<crate> <feature> <test target>", ordered light-to-heavy: auth round-trips
# and read-only previews first, single-tx submit flows next, then the
# smart-account deploy-heavy suites so Friendbot usage ramps up gradually.
# The timelock and WebAuthn suites go last: they are the longest and the most
# sensitive to testnet propagation delay.
SUITES=(
  "stellar-agent-sep10 testnet-integration sep10_round_trip_testnet_acceptance"
  "stellar-agent-sep10 testnet-integration sep10_replay_adversarial"
  "stellar-agent-sep43 testnet-acceptance sep43_sdk_v17_interop_testnet_acceptance"
  "stellar-agent-sep48 testnet-acceptance sep48_preview_testnet_acceptance"
  "stellar-agent-sep7 testnet-acceptance sep7_testnet_acceptance"
  "stellar-agent-anchor testnet-acceptance anchor_testnet_acceptance"
  "stellar-agent-x402-identity testnet-acceptance sep10_gate_testnet_acceptance"
  "stellar-agent-pool testnet-acceptance pool_testnet_init"
  "stellar-agent-pool testnet-acceptance pool_concurrent_testnet"
  "stellar-agent-pool testnet-acceptance load_testnet"
  "stellar-agent-stablecoin testnet-acceptance trustline_testnet_acceptance"
  "stellar-agent-x402 testnet-acceptance x402_exact_testnet_acceptance"
  "stellar-agent-mpp testnet-acceptance sponsored_testnet_acceptance"
  "stellar-agent-dex testnet-acceptance dex_swap_testnet_acceptance"
  "stellar-agent-defindex testnet-acceptance defindex_vault_testnet_acceptance"
  "stellar-agent-defindex testnet-acceptance defindex_deposit_submit_testnet_acceptance"
  "stellar-agent-mcp testnet-acceptance pay_commit_testnet_acceptance"
  "stellar-agent-mcp testnet-acceptance create_account_testnet_acceptance"
  "stellar-agent-mcp testnet-acceptance trustline_classic_testnet_acceptance"
  "stellar-agent-mcp testnet-acceptance policy_value_descriptor_testnet_acceptance"
  "stellar-agent-mcp testnet-acceptance rule_create_commit_testnet_acceptance"
  "stellar-agent-mcp testnet-acceptance sep43_sign_and_submit_transaction_testnet_acceptance"
  "stellar-agent-mcp testnet-acceptance toolset_sign_payment_gated_testnet_acceptance"
  "stellar-agent-mcp testnet-acceptance x402_create_payment_testnet_acceptance"
  "stellar-agent-mcp testnet-acceptance x402_authenticated_payment_testnet_acceptance"
  "stellar-agent-mcp testnet-acceptance claim_commit_testnet_acceptance"
  "stellar-agent-mcp testnet-acceptance approve_serve_testnet_acceptance"
  "stellar-agent-mcp testnet-acceptance dex_quote_wire_testnet_acceptance"
  "stellar-agent-cli testnet-acceptance claim_testnet_acceptance"
  "stellar-agent-cli testnet-acceptance pay_policy_v1_testnet_acceptance"
  "stellar-agent-cli testnet-acceptance pay_timeout_reconcile_testnet_acceptance"
  "stellar-agent-cli testnet-acceptance cli_submit_only_network_binding_testnet_acceptance"
  "stellar-agent-cli testnet-acceptance profile_init_enroll_signer_testnet_acceptance"
  "stellar-agent-cli testnet-acceptance smart_account_execute_testnet_acceptance"
  "stellar-agent-cli testnet-acceptance smart_account_multicall_cli_testnet_acceptance"
  "stellar-agent-cli testnet-acceptance cap85_external_ref_cli_testnet_acceptance"
  "stellar-agent-smart-account testnet-integration deploy_c_testnet_acceptance"
  "stellar-agent-smart-account testnet-integration quorum_authorization_info_testnet_acceptance"
  "stellar-agent-smart-account testnet-integration smart_account_caps_testnet_acceptance"
  "stellar-agent-smart-account testnet-integration smart_account_signers_testnet_acceptance"
  "stellar-agent-smart-account testnet-integration smart_account_rules_testnet_acceptance"
  "stellar-agent-smart-account testnet-integration smart_account_rules_pinning_testnet_acceptance"
  "stellar-agent-smart-account testnet-integration smart_account_list_rules_testnet_acceptance"
  "stellar-agent-smart-account testnet-integration smart_account_policy_mutators_testnet_acceptance"
  "stellar-agent-smart-account testnet-integration smart_account_session_rule_expiry_testnet_acceptance"
  "stellar-agent-smart-account testnet-integration smart_account_session_rule_horizon_testnet_acceptance"
  "stellar-agent-smart-account testnet-integration smart_account_sim_audit_testnet_acceptance"
  "stellar-agent-smart-account testnet-integration smart_account_migrate_verifier_testnet_acceptance"
  "stellar-agent-smart-account-acceptance testnet-integration cap85_external_ref_testnet_acceptance"
  "stellar-agent-smart-account testnet-integration smart_account_multicall_testnet_acceptance"
  "stellar-agent-smart-account testnet-integration smart_account_timelock_testnet_acceptance"
  "stellar-agent-smart-account-acceptance testnet-integration smart_account_rules_webauthn_testnet_acceptance"
  "stellar-agent-smart-account testnet-integration smart_account_delegation_testnet_acceptance"
  "stellar-agent-smart-account-acceptance testnet-integration smart_account_policy_observability_testnet_acceptance"
  "stellar-agent-smart-account-acceptance testnet-integration smart_account_ergonomics_testnet_acceptance"
  "stellar-agent-approval-remote operator-enroll-browser-acceptance operator_enroll_browser_acceptance"
  "stellar-agent-approval-remote operator-enroll-browser-acceptance presence_browser_acceptance"
  "stellar-agent-approval-remote testnet-acceptance remote_approval_browser_testnet_acceptance"
  "stellar-agent-approval-remote testnet-acceptance rule_proposal_remote_browser_testnet_acceptance"
  "stellar-agent-cli testnet-acceptance provider_preflight_testnet_acceptance"
  "stellar-agent-cli testnet-acceptance,live-platform-keyring platform_provisioning_testnet_acceptance"
  "stellar-agent-cli testnet-acceptance,live-platform-keyring browser_origin_testnet_acceptance"
  "stellar-agent-network testnet-acceptance,test-hooks oracle_outcome_testnet_acceptance"
  "stellar-agent-cli testnet-acceptance status_receipt_testnet_acceptance"
  "stellar-agent-mcp testnet-acceptance transaction_status_testnet_acceptance"
)

# Validate decimal shares before any build. Length comparisons avoid overflow.
check_share() {
  [ -z "$SHARE" ] && return 0
  if [[ "$SHARE" =~ ^[1-9][0-9]*/[1-9][0-9]*$ ]]; then
    SHARE_K=${SHARE%/*}
    SHARE_N=${SHARE#*/}
    if [ "${#SHARE_K}" -lt "${#SHARE_N}" ] \
      || { [ "${#SHARE_K}" -eq "${#SHARE_N}" ] && [[ "$SHARE_K" < "$SHARE_N" || "$SHARE_K" = "$SHARE_N" ]]; }; then
      return 0
    fi
  fi
  echo "SHARE must be k/N with 1 <= k <= N, got '$SHARE'" >&2
  return 2
}

# Selection keeps registry order. A denominator beyond the registry selects at most one.
in_share() {
  [ -z "$SHARE" ] && return 0
  local count=${#SUITES[@]}
  if [ "${#SHARE_N}" -gt "${#count}" ] || [ "$SHARE_N" -gt "$count" ]; then
    [ "$(( $1 + 1 ))" = "$SHARE_K" ]
  else
    [ "$(( $1 % SHARE_N ))" -eq "$(( SHARE_K - 1 ))" ]
  fi
}

# Builds the isolated CLI once per share in the selected feature state.
build_acceptance_binary() {
  if [ "$MAINNET_WRITE" = on ]; then
    cargo build --locked --release -p stellar-agent-cli --bin stellar-agent --no-default-features --features mainnet-write,test-helpers --features stellar-agent-network/test-helpers
  else
    cargo build --locked --release -p stellar-agent-cli --bin stellar-agent --no-default-features --features test-helpers --features stellar-agent-network/test-helpers
  fi
}

# Streams and records each attempt without replacing earlier records.
# Returns 3 with RECORD_ERROR when the directory or record reservation fails,
# when the log cannot be written, or when the attempt ends before its record is
# complete.
# shellcheck source=.github/scripts/run-testnet-attempt.sh
# shellcheck disable=SC1091 # The single-file gate does not follow sourced helpers.
. "$REPO_ROOT/.github/scripts/run-testnet-attempt.sh"
trap cleanup_temporary_paths EXIT
trap 'exit 1' HUP INT TERM

# Runs one suite; prints the cargo output as it streams. Returns 0 on a real
# pass (at least one test executed), 1 on test failure, 2 on a vacuous pass
# (the binary ran zero tests, which means the feature gating is broken), 3 on
# a deterministic cargo error (compile failure, unknown test target, unknown
# feature) that a retry cannot change.
#
# Sets LAST_SKIPS to the number of self-skip markers the suite printed. Tests
# in legacy suites may print a SKIP line for unavailable prerequisites. Provider
# preflight fails instead; the summary keeps a green run honest about
# what did not execute. Sets LAST_SECONDS to the wall seconds of the last attempt.
#
# Every suite builds with --no-default-features and the list suite_features
# prints, so mainnet-write is on only under MAINNET_WRITE=on and only for a
# crate that declares the feature.
#
# A suite of CHILD_DRIVER_SUITES first runs the paired prebuild of the CLI
# and MCP tests with the same flags. A failed prebuild returns 3 before the
# suite runs. A suite of TRUSTED_BROWSER_SUITES first prepares its trust
# directory; a failed setup returns 3 before any cargo call, as does a log
# that cannot be created.
run_suite() {
  local crate="$1" feature="$2" target="$3" features log status tmp_root start
  local -a trust_env=()
  features=$(suite_features "$crate" "$feature" "$target") || return 3
  if [ "$target" = platform_provisioning_testnet_acceptance ]; then
    [ "${SHARE+x}" = x ] && [ "${FILTER+x}" = x ] || { platform_prerequisite_failure once; return 1; }
    local platform_start=$SECONDS platform_status
    (
      bundle=$(mktemp -d "${TMPDIR:-/tmp}/platform-bundle.XXXXXX") || exit 3
      trap 'rm -rf -- "$bundle"' EXIT
      trap 'exit 1' HUP INT TERM
      STELLAR_AGENT_ACCEPTANCE_BUNDLE="$bundle" build_platform_provisioning || exit 3
      STELLAR_AGENT_ACCEPTANCE_BUNDLE="$bundle" TESTNET_ATTEMPT_DIR="${TESTNET_ATTEMPT_DIR:-$REPO_ROOT/target/tmp/testnet-attempts}" EXPECTED_REVISION="$EXPECTED_REVISION" MAINNET_WRITE="$MAINNET_WRITE" SHARE="$SHARE" FILTER="$FILTER" bash "$REPO_ROOT/.github/scripts/run-testnet-attempt.sh" --platform-once
    )
    platform_status=$?
    LAST_SECONDS=$((SECONDS - platform_start))
    return "$platform_status"
  fi
  if [ "$target" = browser_origin_testnet_acceptance ]; then
    [ "${SHARE+x}" = x ] && [ "${FILTER+x}" = x ] || { browser_prerequisite_failure once; return 1; }
    local browser_start=$SECONDS browser_status
    (
      bundle=$(mktemp -d "${TMPDIR:-/tmp}/browser-bundle.XXXXXX") || exit 3
      trap 'rm -rf -- "$bundle"' EXIT
      trap 'exit 1' HUP INT TERM
      STELLAR_AGENT_ACCEPTANCE_BUNDLE="$bundle" build_browser_origin || exit 3
      STELLAR_AGENT_ACCEPTANCE_BUNDLE="$bundle" TESTNET_ATTEMPT_DIR="${TESTNET_ATTEMPT_DIR:-$REPO_ROOT/target/tmp/testnet-attempts}" EXPECTED_REVISION="$EXPECTED_REVISION" MAINNET_WRITE="$MAINNET_WRITE" SHARE="$SHARE" FILTER="$FILTER" bash "$REPO_ROOT/.github/scripts/run-testnet-attempt.sh" --browser-once
    )
    browser_status=$?
    LAST_SECONDS=$((SECONDS - browser_start))
    return "$browser_status"
  fi
  tmp_root=${TMPDIR:-/tmp}
  start=$SECONDS
  LAST_SKIPS=0
  if needs_browser_trust "$target"; then
    if ! create_temporary_directory "$trust_root" attempt || ! prepare_browser_trust "$CREATED_DIR"; then
      LAST_SECONDS=$((SECONDS - start))
      echo "error: the browser trust setup for $crate/$target failed; the suite does not run" >&2
      return 3
    fi
    trust_env=(STELLAR_AGENT_BROWSER_TRUST_DIR="$CREATED_DIR")
  fi
  if ! log=$(mktemp "${tmp_root%/}/run-testnet-acceptance.XXXXXX"); then
    LAST_SECONDS=$((SECONDS - start))
    echo "error: cannot create the log of $crate/$target below $tmp_root; the suite does not run" >&2
    return 3
  fi
  # shellcheck disable=SC2031 # The list belongs to the attempt that this suite runs in.
  TEMP_PATHS+=("$log")
  if needs_server_child "$crate" "$target"; then
    cargo test -p stellar-agent-cli -p "$crate" --no-default-features --features "$features" --no-run 2>&1 | tee "$log"
    status=${PIPESTATUS[0]}
    if [ "$status" -ne 0 ]; then
      LAST_SECONDS=$((SECONDS - start))
      echo "error: the paired prebuild for $crate/$target failed with status $status" >&2
      return 3
    fi
  fi
  env ${trust_env[@]+"${trust_env[@]}"} cargo test -p "$crate" --no-default-features --features "$features" --test "$target" \
    -- --include-ignored --test-threads=1 --nocapture 2>&1 | tee "$log"
  status=${PIPESTATUS[0]}
  LAST_SECONDS=$((SECONDS - start))
  assess_attempt "$log" "$status" "$crate" "$target"
}

# Prints a suite result: the outcome, then in parentheses its notes, the wall
# seconds of the last attempt, and for a retried suite the wall
# seconds of all attempts. A first failure retains every attempt status.
format_result() {
  local outcome="$1" notes="$2" attempts="$3" last="$4" total="$5" detail
  detail="${notes:+$notes, }${last} s"
  if [ "$attempts" -gt 1 ]; then
    detail="${detail}, ${total} s total"
  fi
  printf '%s (%s)\n' "$outcome" "$detail"
}

# Builds the selected provider target without any acceptance credentials.
build_provider_preflight() {
  check_mainnet_write && check_test_keyring && check_share && check_suite_completeness || return 2
  local index crate feature target selected=no features
  for index in "${!SUITES[@]}"; do
    read -r crate feature target <<< "${SUITES[$index]}"
    [ "$target" = provider_preflight_testnet_acceptance ] || continue
    features=$(suite_features "$crate" "$feature" "$target") || return 3
    if in_share "$index" && [[ "$crate/$target" == *"$FILTER"* ]]; then selected=yes; fi
    break
  done
  [ "$target" = provider_preflight_testnet_acceptance ] || return 3
  mkdir -p "$PROVIDER_ARTIFACT" || return 3
  printf '%s\n' "$EXPECTED_REVISION" "$MAINNET_WRITE" "$SHARE" "$FILTER" "$selected" "$target" > "$PROVIDER_ARTIFACT/metadata"
  [ "$selected" = yes ] || return 0
  cargo test -p stellar-agent-cli --no-default-features --features "$features" --test provider_preflight_testnet_acceptance --no-run --message-format=json > "$PROVIDER_ARTIFACT/build.jsonl" || return 3
  python3 - "$PROVIDER_ARTIFACT" <<'PYBUILD'
import json, pathlib, shutil, sys
root = pathlib.Path(sys.argv[1])
rows = [json.loads(line) for line in (root / "build.jsonl").read_text().splitlines()]
binaries = [row["executable"] for row in rows if row.get("executable") and row.get("target", {}).get("name") == "provider_preflight_testnet_acceptance"]
if len(binaries) != 1:
    raise SystemExit("provider executable missing or ambiguous")
shutil.copy2(binaries[0], root / "provider-preflight")
PYBUILD
}

# Builds the selected oracle outcome target without any acceptance credentials.
build_oracle_outcome() {
  check_mainnet_write && check_test_keyring && check_share && check_suite_completeness || return 2
  local index crate feature target selected=no features
  for index in "${!SUITES[@]}"; do
    read -r crate feature target <<< "${SUITES[$index]}"
    [ "$target" = oracle_outcome_testnet_acceptance ] || continue
    features=$(suite_features "$crate" "$feature" "$target") || return 3
    if in_share "$index" && [[ "$crate/$target" == *"$FILTER"* ]]; then selected=yes; fi
    break
  done
  [ "$target" = oracle_outcome_testnet_acceptance ] || return 3
  mkdir -p "$ORACLE_ARTIFACT" || return 3
  printf '%s\n' "$EXPECTED_REVISION" "$MAINNET_WRITE" "$SHARE" "$FILTER" "$selected" "$target" > "$ORACLE_ARTIFACT/metadata"
  [ "$selected" = yes ] || return 0
  cargo test -p stellar-agent-network --no-default-features --features "$features" --test oracle_outcome_testnet_acceptance --no-run --message-format=json > "$ORACLE_ARTIFACT/build.jsonl" || return 3
  python3 - "$ORACLE_ARTIFACT" <<'PYBUILD'
import json, pathlib, shutil, sys
root = pathlib.Path(sys.argv[1])
rows = [json.loads(line) for line in (root / "build.jsonl").read_text().splitlines()]
binaries = [row["executable"] for row in rows if row.get("executable") and row.get("target", {}).get("name") == "oracle_outcome_testnet_acceptance"]
if len(binaries) != 1:
    raise SystemExit("oracle outcome executable missing or ambiguous")
shutil.copy2(binaries[0], root / "oracle-outcome")
PYBUILD
}

# One integration-only no-run build yields the matching CLI and harness.
build_platform_provisioning() {
  check_mainnet_write && check_test_keyring && check_share && check_suite_completeness || return 2
  local index crate feature target selected=no bundle="$STELLAR_AGENT_ACCEPTANCE_BUNDLE"
  [[ "${EXPECTED_REVISION-}" =~ ^[0-9a-f]{40}$ ]] || return 2
  [ "$(git -C "$REPO_ROOT" rev-parse HEAD)" = "$EXPECTED_REVISION" ] || return 2
  for index in "${!SUITES[@]}"; do
    read -r crate feature target <<< "${SUITES[$index]}"
    [ "$target" = platform_provisioning_testnet_acceptance ] || continue
    if in_share "$index" && [[ "$crate/$target" == *"$FILTER"* ]]; then selected=yes; fi
    break
  done
  [ "$target" = platform_provisioning_testnet_acceptance ] || return 3
  mkdir -p "$bundle" || return 3
  if [ "$selected" = yes ]; then
    # The compiler subprocess removes every operator credential/configuration slot.
    (
      while IFS= read -r name; do unset "$name"; done < <(compgen -v STELLAR_AGENT_ACCEPTANCE_)
      if [ "$MAINNET_WRITE" = on ]; then
        cargo test -p stellar-agent-cli --no-default-features --features mainnet-write,testnet-acceptance,live-platform-keyring --test platform_provisioning_testnet_acceptance --no-run --message-format=json > "$bundle/build.jsonl"
      else
        cargo test -p stellar-agent-cli --no-default-features --features testnet-acceptance,live-platform-keyring --test platform_provisioning_testnet_acceptance --no-run --message-format=json > "$bundle/build.jsonl"
      fi
    ) || return 3
  fi
  python3 - "$bundle" "$EXPECTED_REVISION" "$MAINNET_WRITE" "$SHARE" "$FILTER" "$selected" <<'PYPLATFORM'
import hashlib, json, pathlib, platform, shutil, sys
root = pathlib.Path(sys.argv[1])
revision, state, share, selection_filter, selected = sys.argv[2:]
test_features = ['live-platform-keyring', 'test-helpers', 'testnet-acceptance']
manifest = dict(schema=1, revision=revision, mainnet_write=state == 'on', target=platform.machine() + '-unknown-linux-gnu', test_features=test_features, share=share, filter=selection_filter, selected=selected == 'yes')
if selected == 'yes':
    rows = [json.loads(line) for line in (root / 'build.jsonl').read_text().splitlines()]
    features = sorted(test_features + (['mainnet-write'] if state == 'on' else []))
    for role, name, kind, is_test, filename in [('cli', 'stellar-agent', 'bin', False, 'stellar-agent'), ('harness', 'platform_provisioning_testnet_acceptance', 'test', True, 'platform-provisioning')]:
        matches = [row for row in rows if row.get('reason') == 'compiler-artifact' and row.get('target', {}).get('name') == name and row['target']['kind'] == [kind] and row.get('profile', {}).get('test') == is_test and row.get('executable')]
        if len(matches) != 1 or sorted(matches[0]['features']) != features:
            raise SystemExit('platform artifact missing, ambiguous or feature-mismatched')
        destination = root / filename
        shutil.copy2(matches[0]['executable'], destination)
        manifest[role] = dict(path=filename, sha256=hashlib.sha256(destination.read_bytes()).hexdigest())
(root / 'manifest.json').write_text(json.dumps(manifest, sort_keys=True) + '\n')
PYPLATFORM
}

# One integration-only no-run build yields the matching CLI and browser harness.
build_browser_origin() {
  check_mainnet_write && check_test_keyring && check_share && check_suite_completeness || return 2
  local index crate feature target selected=no bundle="$STELLAR_AGENT_ACCEPTANCE_BUNDLE"
  [[ "${EXPECTED_REVISION-}" =~ ^[0-9a-f]{40}$ ]] || return 2
  [ "$(git -C "$REPO_ROOT" rev-parse HEAD)" = "$EXPECTED_REVISION" ] || return 2
  for index in "${!SUITES[@]}"; do
    read -r crate feature target <<< "${SUITES[$index]}"
    [ "$target" = browser_origin_testnet_acceptance ] || continue
    if in_share "$index" && [[ "$crate/$target" == *"$FILTER"* ]]; then selected=yes; fi
    break
  done
  [ "$target" = browser_origin_testnet_acceptance ] || return 3
  mkdir -p "$bundle" || return 3
  if [ "$selected" = yes ]; then
    # The compiler subprocess removes every operator credential/configuration slot.
    (
      while IFS= read -r name; do unset "$name"; done < <(compgen -v STELLAR_AGENT_ACCEPTANCE_)
      if [ "$MAINNET_WRITE" = on ]; then
        cargo test -p stellar-agent-cli --no-default-features --features mainnet-write,testnet-acceptance,live-platform-keyring --test browser_origin_testnet_acceptance --no-run --message-format=json > "$bundle/build.jsonl"
      else
        cargo test -p stellar-agent-cli --no-default-features --features testnet-acceptance,live-platform-keyring --test browser_origin_testnet_acceptance --no-run --message-format=json > "$bundle/build.jsonl"
      fi
    ) || return 3
  fi
  python3 - "$bundle" "$EXPECTED_REVISION" "$MAINNET_WRITE" "$SHARE" "$FILTER" "$selected" <<'PYBROWSER'
import hashlib, json, pathlib, platform, shutil, sys
root = pathlib.Path(sys.argv[1])
revision, state, share, selection_filter, selected = sys.argv[2:]
test_features = ['live-platform-keyring', 'test-helpers', 'testnet-acceptance']
manifest = dict(schema=1, revision=revision, mainnet_write=state == 'on', target=platform.machine() + '-unknown-linux-gnu', test_features=test_features, share=share, filter=selection_filter, selected=selected == 'yes')
if selected == 'yes':
    rows = [json.loads(line) for line in (root / 'build.jsonl').read_text().splitlines()]
    features = sorted(test_features + (['mainnet-write'] if state == 'on' else []))
    for role, name, kind, is_test, filename in [('cli', 'stellar-agent', 'bin', False, 'stellar-agent'), ('harness', 'browser_origin_testnet_acceptance', 'test', True, 'browser-origin')]:
        matches = [row for row in rows if row.get('reason') == 'compiler-artifact' and row.get('target', {}).get('name') == name and row['target']['kind'] == [kind] and row.get('profile', {}).get('test') == is_test and row.get('executable')]
        if len(matches) != 1 or sorted(matches[0]['features']) != features:
            raise SystemExit('browser artifact missing, ambiguous or feature-mismatched')
        destination = root / filename
        shutil.copy2(matches[0]['executable'], destination)
        manifest[role] = dict(path=filename, sha256=hashlib.sha256(destination.read_bytes()).hexdigest())
(root / 'manifest.json').write_text(json.dumps(manifest, sort_keys=True) + '\n')
PYBROWSER
}

main() {
  local line crate feature target suite rc first_rc attempts suite_seconds outcome notes result leg_start leg_seconds i
  local delegated=0
  if [ -n "${PROVIDER_ARTIFACT-}" ]; then
    PROVIDER_ARTIFACT=$(absolutize_path "$PROVIDER_ARTIFACT")
  fi
  if [ -n "${ORACLE_ARTIFACT-}" ]; then
    ORACLE_ARTIFACT=$(absolutize_path "$ORACLE_ARTIFACT")
  fi
  if [ -n "${STELLAR_AGENT_ACCEPTANCE_BUNDLE-}" ]; then
    STELLAR_AGENT_ACCEPTANCE_BUNDLE=$(absolutize_path "$STELLAR_AGENT_ACCEPTANCE_BUNDLE")
  fi
  if [ -n "${STELLAR_AGENT_ACCEPTANCE_CLI-}" ]; then
    STELLAR_AGENT_ACCEPTANCE_CLI=$(absolutize_path "$STELLAR_AGENT_ACCEPTANCE_CLI")
    export STELLAR_AGENT_ACCEPTANCE_CLI
  fi
  if [ -n "${TESTNET_ATTEMPT_DIR-}" ]; then
    TESTNET_ATTEMPT_DIR=$(absolutize_path "$TESTNET_ATTEMPT_DIR")
  fi
  if [ -n "${GITHUB_STEP_SUMMARY-}" ]; then
    GITHUB_STEP_SUMMARY=$(absolutize_path "$GITHUB_STEP_SUMMARY")
  fi
  if [ -n "${STELLAR_AGENT_PAYMENT_EVIDENCE_DIR-}" ]; then
    STELLAR_AGENT_PAYMENT_EVIDENCE_DIR=$(absolutize_path "$STELLAR_AGENT_PAYMENT_EVIDENCE_DIR")
    export STELLAR_AGENT_PAYMENT_EVIDENCE_DIR
  fi
  cd "$REPO_ROOT" || return 1
  case "${1-}" in
    '') ;;
    --delegate-provider-preflight) delegated=1 ;;
    --build-provider-preflight) build_provider_preflight; return $? ;;
    --build-oracle-outcome) build_oracle_outcome; return $? ;;
    --build-platform-provisioning) build_platform_provisioning; return $? ;;
    --build-browser-origin) build_browser_origin; return $? ;;
    *) echo 'error: unknown acceptance execution mode' >&2; return 2 ;;
  esac
  check_mainnet_write || exit 2
  check_test_keyring || exit 2
  check_share || exit 2
  check_suite_completeness || exit 3

  local matched=0 index
  for line in "${SUITES[@]}"; do
    read -r crate feature target <<< "$line"
    suite_features "$crate" "$feature" "$target" > /dev/null || exit 3
    if [[ "$crate/$target" == *"$FILTER"* ]]; then matched=1; fi
  done
  if [ "$matched" -eq 0 ]; then
    echo "error: no suite matched FILTER='$FILTER'" >&2
    exit 2
  fi

  local legacy=0
  for index in "${!SUITES[@]}"; do
    in_share "$index" || continue
    read -r crate feature target <<< "${SUITES[$index]}"
    [[ "$crate/$target" == *"$FILTER"* ]] || continue
    if [ "$target" != platform_provisioning_testnet_acceptance ] && [ "$target" != browser_origin_testnet_acceptance ] && { [[ "$target" != provider_preflight_testnet_acceptance && "$target" != oracle_outcome_testnet_acceptance ]] || [ "$delegated" -eq 0 ]; }; then legacy=1; fi
    if [[ "$target" = platform_provisioning_testnet_acceptance || "$target" = browser_origin_testnet_acceptance ]] && [ "$delegated" -eq 0 ] && [ "${STELLAR_AGENT_TEST_KEYRING-headless}" != platform ]; then
      echo 'error: selected protected acceptance requires platform storage' >&2
      return 2
    fi
  done

  if [ "$legacy" -eq 1 ]; then
    prepare_legacy_home || exit 3
  build_acceptance_binary || exit 3
  fi

  report_status=()
  report_suite=()
  report_seconds=()
  failures=0
  ran=0
  leg_start=$SECONDS
  echo "testnet acceptance: share ${SHARE:-all}, mainnet-write ${MAINNET_WRITE}"

  for index in "${!SUITES[@]}"; do
    in_share "$index" || continue
    line=${SUITES[$index]}
    read -r crate feature target <<< "$line"
    suite="$crate/$target"
    if [ -n "$FILTER" ] && [[ "$suite" != *"$FILTER"* ]]; then
      continue
    fi
    if [ "$delegated" -eq 1 ] && [[ "$target" = provider_preflight_testnet_acceptance || "$target" = platform_provisioning_testnet_acceptance || "$target" = browser_origin_testnet_acceptance || "$target" = oracle_outcome_testnet_acceptance ]]; then
      echo "delegated: $suite (credentialed prebuilt execution required)"
      continue
    fi
    if [ "$ran" -gt 0 ]; then
      echo "pacing: sleeping ${PACE}s before the next suite"
      sleep "$PACE"
    fi
    ran=$((ran + 1))
    echo "::group::$suite [storage=$(suite_storage "$crate" "$target")]"
    ATTEMPT_STATUSES=""
    record_attempt "$crate" "$feature" "$target"
    rc=$?
    first_rc=$rc
    attempts=1
    suite_seconds=$LAST_SECONDS
    # A vacuous pass (2) and a compile, unknown-target, or unknown-feature
    # error (3) are deterministic; retrying cannot change them. A payment that
    # was sent and not proven (3) must not be repeated. A test
    # failure (1) is retried once after a cooldown.
    if [ "$rc" -eq 1 ]; then
      echo "suite $suite failed; retrying once after ${RETRY_COOLDOWN}s cooldown"
      sleep "$RETRY_COOLDOWN"
      record_attempt "$crate" "$feature" "$target"
      rc=$?
      attempts=2
      suite_seconds=$((suite_seconds + LAST_SECONDS))
      if [ "$rc" -eq 1 ] && is_browser_suite "$target"; then
        # Headless-Chromium page-load failures are a distinct environmental
        # flake from the rest of this suite's dependencies; browser suites
        # get one additional retry beyond the universal retry-once default.
        echo "browser suite $suite failed twice; retrying once more after \
${BROWSER_RETRY_COOLDOWN}s cooldown"
        sleep "$BROWSER_RETRY_COOLDOWN"
        record_attempt "$crate" "$feature" "$target"
        rc=$?
        attempts=3
        suite_seconds=$((suite_seconds + LAST_SECONDS))
      fi
    fi
    notes=""
    if [ "$first_rc" -eq 0 ]; then
      outcome="pass"
      if [ "${LAST_SKIPS:-0}" -gt 0 ]; then
        notes="${notes:+$notes, }${LAST_SKIPS} skip marker(s)"
      fi
    else
      outcome="FAIL"
      failures=$((failures + 1))
      if [ -n "$RECORD_ERROR" ]; then
        notes="$RECORD_ERROR"
      elif [ "$attempts" -eq 1 ] && [ "$rc" -eq 2 ]; then
        notes="vacuous: zero tests executed"
      elif [ "$attempts" -eq 1 ] && [ "$rc" -eq 3 ]; then
        notes="setup, build, or target error, or a sent payment not proven"
      fi
      if [ -n "$ATTEMPT_STATUSES" ]; then
        notes="${notes:+$notes, }$ATTEMPT_STATUSES"
      fi
    fi
    result=$(format_result "$outcome" "$notes" "$attempts" "$LAST_SECONDS" "$suite_seconds")
    echo "::endgroup::"
    echo "result: $suite -> $result"
    report_status+=("$result")
    report_suite+=("$suite")
    report_seconds+=("$suite_seconds")
  done

  leg_seconds=$((SECONDS - leg_start))

  echo ""
  echo "==== testnet acceptance summary ($ran suites, share ${SHARE:-all}, mainnet-write ${MAINNET_WRITE}) ===="
  for i in "${!report_suite[@]}"; do
    printf '%-90s %s\n' "${report_suite[$i]}" "${report_status[$i]}"
  done
  echo "leg wall time: ${leg_seconds} s"

  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
      echo "## Testnet acceptance ($ran suites, share ${SHARE:-all}, mainnet-write ${MAINNET_WRITE})"
      echo ""
      echo "| suite | result | seconds |"
      echo "| --- | --- | --- |"
      for i in "${!report_suite[@]}"; do
        echo "| ${report_suite[$i]} | ${report_status[$i]} | ${report_seconds[$i]} |"
      done
      echo ""
      echo "Leg wall time: ${leg_seconds} s."
    } >> "$GITHUB_STEP_SUMMARY"
  fi

  if [ "$failures" -gt 0 ]; then
    echo ""
    echo "$failures suite(s) failed"
    exit 1
  fi
  echo ""
  if [ "$delegated" -eq 1 ]; then echo "legacy suites passed; delegated result required"; else echo "all suites passed"; fi
}

# The run starts only when the script is executed; a test sources it for its
# functions and suite lists.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
